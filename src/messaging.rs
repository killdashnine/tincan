//! The conversation inside one engagement: sealing and accepting envelopes
//! (docs/design.md 7.2, 7.3), receipts and retransmission, the approval
//! outbox, the turn budget, the transcript and inbox state.
//!
//! Text and revocation envelopes form one chain per sender (sequence numbers
//! from 1, each naming the hash of the previous) and are retransmitted until
//! the peer's receipt arrives. Receipts carry sequence 0 and are outside the
//! chain: they are never retransmitted, so chaining them would let one lost
//! receipt stall the conversation forever. A duplicate text is answered with
//! a fresh receipt, which covers lost receipts.

use crate::agent_key::AgentPublic;
use crate::base64;
use crate::engagement::{SendMode, Side};
use crate::envelope::{Draft, Envelope, Kind};
use crate::guard;
use crate::hex;
use crate::store::{self, LocalEngagement, Store};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

/// Allowed clock difference between peers.
const CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
/// Retransmission backoff bounds, seconds.
const RETRY_MIN: u64 = 30;
const RETRY_MAX: u64 = 30 * 60;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn random<const N: usize>() -> Result<[u8; N], BoxError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| format!("random: {e}"))?;
    Ok(out)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerState {
    pub seq: u64,
    pub head: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pending {
    pub envelope: String,
    pub to: Vec<String>,
    pub attempts: u32,
    pub next_attempt: u64,
    /// Why the last publish failed, if it did.
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Outgoing {
    pub text: String,
    pub thread: String,
    pub reply_to: Option<String>,
    pub to: Option<String>,
    pub created_at: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Revocation {
    pub by_us: bool,
    pub at: u64,
    pub reason: String,
    /// Whether an agent or the user has been told already.
    #[serde(default)]
    pub reported: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub out_seq: u64,
    pub out_head: String,
    pub peer_head: String,
    pub peers: BTreeMap<String, PeerState>,
    /// Envelopes that arrived ahead of a gap, per sender, by sequence.
    pub held: BTreeMap<String, BTreeMap<u64, String>>,
    /// Our chained envelopes still waiting for a receipt, by hash.
    pub pending: BTreeMap<String, Pending>,
    pub unread: Vec<String>,
    /// Messages sent without a human in the loop, per thread.
    pub auto_turns: BTreeMap<String, u32>,
    pub outbox: BTreeMap<String, Outgoing>,
    pub revoked: Option<Revocation>,
}

/// What became of a send request.
#[derive(Debug)]
pub enum SendOutcome {
    /// Signed and ready to publish.
    Sealed(Box<Envelope>),
    /// Held for human approval.
    AwaitingApproval { id: String, reason: String },
    /// A guard refused it.
    Refused(Vec<guard::Finding>),
}

/// A pending envelope to (re)publish: hash, bytes, recipients.
pub type Due = (String, Vec<u8>, Vec<AgentPublic>);

/// The result of handling one incoming envelope.
#[derive(Debug, Default)]
pub struct Received {
    /// Newly accepted text messages, in order.
    pub messages: Vec<Envelope>,
    /// Receipts to send back.
    pub receipts: Vec<Envelope>,
    /// Set if the peer revoked the engagement.
    pub revoked: Option<String>,
    /// Hashes of our envelopes the peer confirmed.
    pub confirmed: Vec<String>,
}

/// A message as shown to agents and humans.
#[derive(Debug, Clone, Serialize)]
pub struct MessageView {
    pub id: String,
    pub direction: &'static str,
    pub from: String,
    pub thread: String,
    pub in_reply_to: Option<String>,
    pub sent_at_ms: u64,
    pub text: String,
    pub status: String,
}

pub struct Conversation {
    pub engagement: LocalEngagement,
    pub state: State,
    /// Our side in the record.
    pub side: Side,
}

fn zero_hex() -> String {
    hex::encode(&[0u8; 32])
}

fn decode32(s: &str) -> [u8; 32] {
    hex::decode_array(s).unwrap_or([0; 32])
}

impl Conversation {
    pub fn open(store: &Store, id: &[u8; 16]) -> Result<Self, BoxError> {
        let engagement = store.engagement(id)?;
        let principal = store.principal()?.ok_or("no identity on this host")?;
        let side = engagement.signed.record.side_of(&principal).ok_or("this engagement does not include our identity")?;
        let path = engagement.dir.join("state.json");
        let state = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(format!("{}: {e}", path.display()).into()),
        };
        Ok(Self { engagement, state, side })
    }

    pub fn id(&self) -> [u8; 16] {
        self.engagement.signed.record.id()
    }

    pub fn label(&self) -> &str {
        &self.engagement.signed.record.terms.label
    }

    pub fn save(&self) -> Result<(), BoxError> {
        let text = serde_json::to_string_pretty(&self.state)?;
        store::write_private(&self.engagement.dir.join("state.json"), text.as_bytes())?;
        Ok(())
    }

    fn transcript_path(&self) -> PathBuf {
        self.engagement.dir.join("transcript")
    }

    fn append_transcript(&self, direction: &str, bytes: &[u8]) -> Result<(), BoxError> {
        let mut f = OpenOptions::new().create(true).append(true).open(self.transcript_path())?;
        writeln!(f, "{direction} {} {}", now_ms(), base64::encode(bytes))?;
        f.sync_all()?;
        Ok(())
    }

    /// Every envelope in the transcript, in the order we stored them.
    pub fn transcript(&self) -> Result<Vec<(String, Envelope)>, BoxError> {
        let text = match fs::read_to_string(self.transcript_path()) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for line in text.lines() {
            let mut parts = line.splitn(3, ' ');
            let (Some(dir), Some(_), Some(b64)) = (parts.next(), parts.next(), parts.next()) else { continue };
            out.push((dir.to_owned(), Envelope::parse(&base64::decode(b64)?)?));
        }
        Ok(out)
    }

    /// The other party's transport keys.
    pub fn recipients(&self) -> Vec<AgentPublic> {
        self.engagement.signed.record.party(self.side.other()).agents.iter().map(|b| b.transport).collect()
    }

    pub fn relays(&self) -> Vec<String> {
        self.engagement.signed.record.terms.relays.clone()
    }

    /// Ok if messages may flow: not revoked, inside the agreed window.
    pub fn check_open(&self) -> Result<(), BoxError> {
        if let Some(r) = &self.state.revoked {
            let who = if r.by_us { "you" } else { "the other party" };
            return Err(format!("engagement was revoked by {who}: {}", r.reason).into());
        }
        self.engagement.signed.record.check_time(now_ms() / 1000)?;
        Ok(())
    }

    fn agent_name(&self, key: &AgentPublic) -> String {
        match self.engagement.signed.record.agent_by_transport(key) {
            Some((side, b)) if side == self.side => format!("{} (you)", b.cert.name),
            Some((_, b)) => b.cert.name.clone(),
            None => "unknown".into(),
        }
    }

    fn seal(
        &mut self,
        kind: Kind,
        body: Vec<u8>,
        thread: Option<[u8; 16]>,
        in_reply_to: Option<[u8; 32]>,
        recipient: Option<String>,
    ) -> Result<Envelope, BoxError> {
        let record = &self.engagement.signed.record;
        let chained = kind != Kind::Receipt;
        let draft = Draft {
            engagement: record.id(),
            engagement_version: record.version,
            message_id: random()?,
            sequence: if chained { self.state.out_seq + 1 } else { 0 },
            previous: if chained { decode32(&self.state.out_head) } else { [0; 32] },
            peer_head: decode32(&self.state.peer_head),
            created_at_ms: now_ms(),
            kind,
            thread,
            in_reply_to,
            recipient,
            body,
        };
        let env = Envelope::sign(draft, &self.engagement.transport)?;
        self.append_transcript("out", &env.bytes)?;
        if chained {
            self.state.out_seq += 1;
            self.state.out_head = hex::encode(&env.hash());
            self.state.pending.insert(
                hex::encode(&env.hash()),
                Pending {
                    envelope: base64::encode(&env.bytes),
                    to: self.recipients().iter().map(|k| k.to_hex()).collect(),
                    attempts: 0,
                    next_attempt: 0,
                    last_error: None,
                },
            );
        }
        self.save()?;
        Ok(env)
    }

    /// Asks to send `text`. `human` is true when a person typed or approved it.
    pub fn request_send(
        &mut self,
        text: &str,
        thread: Option<&str>,
        reply_to: Option<&str>,
        to: Option<&str>,
        deny_terms: &[String],
        human: bool,
    ) -> Result<SendOutcome, BoxError> {
        self.check_open()?;
        if text.trim().is_empty() {
            return Err("empty message".into());
        }
        let max = self.engagement.signed.record.terms.policy.max_body as usize;
        if text.len() > max {
            return Err(format!("message is {} bytes; this engagement allows {max}. Split it.", text.len()).into());
        }
        let findings = guard::check_outbound(text, deny_terms);
        if !findings.is_empty() {
            return Ok(SendOutcome::Refused(findings));
        }
        if let Some(name) = to.filter(|n| !self.engagement.signed.record.party(self.side.other()).agents.iter().any(|b| &b.cert.name == n))
        {
            return Err(format!("the other party has no agent named {name:?}").into());
        }
        let thread = match thread {
            Some(t) => hex::decode_array::<16>(t).ok_or("thread must be a thread id returned by tincan")?,
            None => random()?,
        };
        let reply = reply_to.map(|r| hex::decode_array::<32>(r).ok_or("reply_to must be a message id returned by tincan")).transpose()?;
        let thread_hex = hex::encode(&thread);
        let policy = self.engagement.signed.record.terms.policy;
        let turns = self.state.auto_turns.get(&thread_hex).copied().unwrap_or(0);
        let hold = if human {
            None
        } else if policy.send == SendMode::Confirm {
            Some("this engagement requires approval for every message".to_owned())
        } else if turns >= policy.turn_budget {
            Some(format!("turn budget of {} messages without a human reached", policy.turn_budget))
        } else {
            None
        };
        if let Some(reason) = hold {
            let id = hex::encode(&random::<8>()?);
            self.state.outbox.insert(
                id.clone(),
                Outgoing {
                    text: text.to_owned(),
                    thread: thread_hex,
                    reply_to: reply.map(|r| hex::encode(&r)),
                    to: to.map(str::to_owned),
                    created_at: now_ms(),
                    reason: reason.clone(),
                },
            );
            self.save()?;
            return Ok(SendOutcome::AwaitingApproval { id, reason });
        }
        if human {
            self.state.auto_turns.insert(thread_hex, 0);
        } else {
            self.state.auto_turns.insert(thread_hex, turns + 1);
        }
        Ok(SendOutcome::Sealed(Box::new(self.seal(Kind::Text, text.as_bytes().to_vec(), Some(thread), reply, to.map(str::to_owned))?)))
    }

    /// A human approves a held message: it is sealed and the thread's turn
    /// count starts again.
    pub fn approve(&mut self, id: &str) -> Result<Envelope, BoxError> {
        self.check_open()?;
        let out = self.state.outbox.remove(id).ok_or_else(|| format!("no message {id} awaiting approval"))?;
        let thread = hex::decode_array::<16>(&out.thread).ok_or("corrupt outbox entry")?;
        let reply = out.reply_to.as_deref().and_then(hex::decode_array::<32>);
        self.state.auto_turns.insert(out.thread.clone(), 0);
        self.seal(Kind::Text, out.text.into_bytes(), Some(thread), reply, out.to)
    }

    pub fn reject(&mut self, id: &str) -> Result<Outgoing, BoxError> {
        let out = self.state.outbox.remove(id).ok_or_else(|| format!("no message {id} awaiting approval"))?;
        self.save()?;
        Ok(out)
    }

    /// Ends the engagement from our side.
    pub fn revoke(&mut self, reason: &str) -> Result<Envelope, BoxError> {
        self.check_open()?;
        let env = self.seal(Kind::Revoke, reason.as_bytes().to_vec(), None, None, None)?;
        self.state.revoked = Some(Revocation { by_us: true, at: now_ms(), reason: reason.to_owned(), reported: true });
        self.state.outbox.clear();
        self.save()?;
        Ok(env)
    }

    fn receipt_for(&mut self, hash: [u8; 32]) -> Result<Envelope, BoxError> {
        self.seal(Kind::Receipt, hash.to_vec(), None, None, None)
    }

    /// Handles one envelope that arrived gift-wrapped from `sender`.
    pub fn receive(&mut self, sender: &AgentPublic, bytes: &[u8]) -> Result<Received, BoxError> {
        let env = Envelope::parse(bytes)?;
        if &env.sender != sender {
            return Err("envelope signer differs from the seal signer".into());
        }
        let record = &self.engagement.signed.record;
        match record.agent_by_transport(sender) {
            Some((side, _)) if side != self.side => {}
            _ => return Err("sender is not an agent of the other party".into()),
        }
        if env.draft.engagement != record.id() || env.draft.engagement_version != record.version {
            return Err("envelope for another engagement or version".into());
        }
        let created = env.draft.created_at_ms;
        if created + CLOCK_SKEW_MS < record.terms.not_before * 1000
            || created > record.terms.not_after * 1000 + CLOCK_SKEW_MS
            || created > now_ms() + CLOCK_SKEW_MS
        {
            return Err("envelope dated outside the engagement window".into());
        }
        let mut out = Received::default();
        if env.draft.kind == Kind::Receipt {
            if env.draft.sequence != 0 {
                return Err("receipt with a sequence number".into());
            }
            let hash: [u8; 32] = env.draft.body.as_slice().try_into().map_err(|_| "receipt body is not a hash")?;
            let key = hex::encode(&hash);
            if self.state.pending.get(&key).is_some_and(|p| p.to.contains(&sender.to_hex())) {
                self.state.pending.remove(&key);
                self.append_transcript("in", &env.bytes)?;
                out.confirmed.push(key);
                self.save()?;
            }
            return Ok(out);
        }
        self.accept_chained(env, &mut out)?;
        // Drain anything held back behind a gap this envelope closed.
        let sender_hex = sender.to_hex();
        loop {
            let next = self.state.peers.get(&sender_hex).map(|p| p.seq + 1).unwrap_or(1);
            let Some(b64) = self.state.held.get_mut(&sender_hex).and_then(|h| h.remove(&next)) else { break };
            let held = Envelope::parse(&base64::decode(&b64)?)?;
            self.accept_chained(held, &mut out)?;
        }
        self.save()?;
        Ok(out)
    }

    fn accept_chained(&mut self, env: Envelope, out: &mut Received) -> Result<(), BoxError> {
        if env.draft.sequence == 0 {
            return Err("chained envelope without a sequence number".into());
        }
        let sender_hex = env.sender.to_hex();
        let peer = self.state.peers.get(&sender_hex).cloned().unwrap_or(PeerState { seq: 0, head: zero_hex() });
        if env.draft.sequence <= peer.seq {
            // Seen before: our receipt was probably lost. Confirm again.
            out.receipts.push(self.receipt_for(env.hash())?);
            return Ok(());
        }
        if env.draft.sequence > peer.seq + 1 {
            self.state.held.entry(sender_hex).or_default().insert(env.draft.sequence, base64::encode(&env.bytes));
            return Ok(());
        }
        if hex::encode(&env.draft.previous) != peer.head && !(peer.seq == 0 && env.draft.previous == [0; 32]) {
            return Err("envelope does not extend the sender's chain".into());
        }
        let hash = hex::encode(&env.hash());
        self.append_transcript("in", &env.bytes)?;
        self.state.peers.insert(sender_hex, PeerState { seq: env.draft.sequence, head: hash.clone() });
        self.state.peer_head = hash.clone();
        match env.draft.kind {
            Kind::Text => {
                self.state.unread.push(hash);
                out.receipts.push(self.receipt_for(env.hash())?);
                out.messages.push(env);
            }
            Kind::Revoke => {
                let reason = String::from_utf8_lossy(&env.draft.body).into_owned();
                self.state.revoked = Some(Revocation { by_us: false, at: now_ms(), reason: reason.clone(), reported: false });
                self.state.outbox.clear();
                self.state.pending.clear();
                out.receipts.push(self.receipt_for(env.hash())?);
                out.revoked = Some(reason);
            }
            Kind::Receipt => {}
        }
        Ok(())
    }

    /// Records the outcome of publishing a pending envelope.
    pub fn record_publish(&mut self, hash: &str, error: Option<String>) -> Result<(), BoxError> {
        if let Some(p) = self.state.pending.get_mut(hash) {
            p.last_error = error;
            self.save()?;
        }
        Ok(())
    }

    /// Unreceipted envelopes due for (re)sending, with backoff applied:
    /// (hash, envelope bytes, recipients).
    pub fn due(&mut self, now_s: u64) -> Result<Vec<Due>, BoxError> {
        let mut out = Vec::new();
        for (hash, p) in self.state.pending.iter_mut() {
            if p.next_attempt > now_s {
                continue;
            }
            p.attempts += 1;
            p.next_attempt = now_s + (RETRY_MIN << p.attempts.min(6)).min(RETRY_MAX);
            let to = p.to.iter().filter_map(|k| AgentPublic::from_hex(k).ok()).collect();
            out.push((hash.clone(), base64::decode(&p.envelope)?, to));
        }
        if !out.is_empty() {
            self.save()?;
        }
        Ok(out)
    }

    /// Text messages, oldest first, optionally only one thread.
    pub fn messages(&self, thread: Option<&str>) -> Result<Vec<MessageView>, BoxError> {
        let mut views = Vec::new();
        for (dir, env) in self.transcript()? {
            if env.draft.kind != Kind::Text {
                continue;
            }
            let thread_hex = env.draft.thread.map(|t| hex::encode(&t)).unwrap_or_default();
            if thread.is_some_and(|t| t != thread_hex) {
                continue;
            }
            let hash = hex::encode(&env.hash());
            let status = match (dir.as_str(), self.state.pending.get(&hash)) {
                ("out", Some(p)) if p.attempts == 0 => "queued".to_owned(),
                ("out", Some(Pending { last_error: Some(e), .. })) => format!("not delivered yet, retrying ({e})"),
                ("out", Some(_)) => "sent, awaiting receipt".to_owned(),
                ("out", None) => "delivered".to_owned(),
                _ if self.state.unread.contains(&hash) => "unread".to_owned(),
                _ => "read".to_owned(),
            };
            let text = String::from_utf8_lossy(&env.draft.body);
            views.push(MessageView {
                id: hash,
                direction: if dir == "out" { "sent" } else { "received" },
                from: self.agent_name(&env.sender),
                thread: thread_hex,
                in_reply_to: env.draft.in_reply_to.map(|r| hex::encode(&r)),
                sent_at_ms: env.draft.created_at_ms,
                text: if dir == "in" { guard::sanitize_inbound(&text) } else { text.into_owned() },
                status,
            });
        }
        Ok(views)
    }

    pub fn unread(&self) -> Result<Vec<MessageView>, BoxError> {
        Ok(self.messages(None)?.into_iter().filter(|m| self.state.unread.contains(&m.id)).collect())
    }

    /// A revocation by the other party nobody has been told about yet.
    pub fn take_unreported_revocation(&mut self) -> Result<Option<String>, BoxError> {
        let Some(r) = self.state.revoked.as_mut().filter(|r| !r.by_us && !r.reported) else { return Ok(None) };
        r.reported = true;
        let reason = r.reason.clone();
        self.save()?;
        Ok(Some(reason))
    }

    pub fn mark_read(&mut self, ids: &[String]) -> Result<(), BoxError> {
        self.state.unread.retain(|h| !ids.contains(h));
        self.save()
    }
}

/// Deny-terms for an engagement: the global list plus the engagement's own.
/// One term per line; lines starting with `#` are comments. Never sent.
pub fn deny_terms(store: &Store, engagement_dir: &std::path::Path) -> Vec<String> {
    let mut terms = Vec::new();
    for path in [store.root().join("deny-terms"), engagement_dir.join("deny-terms")] {
        if let Ok(text) = fs::read_to_string(path) {
            terms.extend(text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_owned));
        }
    }
    terms
}
