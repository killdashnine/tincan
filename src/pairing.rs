//! Pairing over Nostr (docs/design.md section 5.1).
//!
//! ```text
//! inviter                                   joiner
//!   invite code (out of band) ------------>
//!   <-- JoinRequest, HMAC(secret), to the rendezvous key
//!   (human confirms, inviter signs record)
//!   Offer: record + inviter signature ---->  (human checks safety number)
//!   <-- Accept: joiner signature
//! ```
//! Every message is a gift-wrapped rumor of [`RUMOR_KIND`] whose content is
//! the base64 of a tincan object.

use crate::agent_key::{AgentPublic, AgentSecret};
use crate::base64;
use crate::engagement::{self, Binding, Invite, JoinRequest, Party, Record, Signed, Terms};
use crate::nostr::Event;
use crate::nostr::giftwrap::{self, GIFT_WRAP};
use crate::ssh::PublicKey;
use crate::ssh::agent::Agent;
use crate::store::{LocalAgent, Store};
use crate::transport::Pool;
use std::time::Duration;

/// Kind of every tincan rumor. Only ever seen inside encryption.
pub const RUMOR_KIND: u32 = 4242;
/// How long an invite code stays usable.
pub const INVITE_TTL: u64 = 24 * 60 * 60;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn random<const N: usize>() -> Result<[u8; N], BoxError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| format!("random: {e}"))?;
    Ok(out)
}

/// Gift-wraps `payload` from `from` to each of `to` and publishes it.
pub async fn send(pool: &Pool, relays: &[String], from: &AgentSecret, to: &[AgentPublic], payload: &[u8]) -> Result<(), BoxError> {
    let rumor = Event::unsigned(&from.public(), now(), RUMOR_KIND, Vec::new(), base64::encode(payload));
    for recipient in to {
        let wrap = giftwrap::wrap(from, recipient, &rumor, now())?;
        pool.publish(relays, &wrap, Some(from)).await?;
    }
    Ok(())
}

/// Opens an incoming wrap with whichever of `keys` it is addressed to.
/// Returns the sender and the decoded payload, or `None` if it is not ours,
/// not a tincan rumor, or does not verify.
pub fn open(event: &Event, keys: &[AgentSecret]) -> Option<(AgentPublic, Vec<u8>)> {
    if event.kind != GIFT_WRAP {
        return None;
    }
    let to = event.tag("p")?;
    let key = keys.iter().find(|k| k.public().to_hex() == to)?;
    let opened = giftwrap::unwrap(key, event).ok()?;
    if opened.rumor.kind != RUMOR_KIND {
        return None;
    }
    Some((opened.sender, base64::decode(&opened.rumor.content).ok()?))
}

/// Our side of an engagement before it exists: identity, the local agent
/// taking part, and its new transport key.
pub struct Local {
    pub principal: PublicKey,
    pub agent: LocalAgent,
    pub transport: AgentSecret,
}

impl Local {
    pub fn load(store: &Store, agent_name: Option<&str>) -> Result<Self, BoxError> {
        let principal = store.principal()?.ok_or("no identity on this host yet: run tincan init first")?;
        let names = store.agent_names()?;
        let name = match (agent_name, names.as_slice()) {
            (Some(n), _) => n.to_owned(),
            (None, [only]) => only.clone(),
            (None, []) => return Err("no agent on this host: run tincan init first".into()),
            (None, _) => return Err(format!("several agents here ({}); choose one with --agent", names.join(", ")).into()),
        };
        let agent = store.agent(&name)?;
        let cert = agent.cert.as_ref().ok_or_else(|| format!("agent {name} is not certified yet"))?;
        cert.check_time(now())?;
        if cert.principal != principal {
            return Err(format!("agent {name} is certified by another identity").into());
        }
        Ok(Self { principal, agent, transport: AgentSecret::generate()? })
    }

    fn party(&self, engagement: &[u8; 16]) -> Result<Party, BoxError> {
        let cert_text = self.agent.cert_text.as_deref().ok_or("agent has no certificate")?;
        let binding = Binding::create(engagement, cert_text, &self.agent.secret, &self.transport.public())?;
        Ok(Party { principal: self.principal.clone(), agents: vec![binding] })
    }
}

/// What a human is asked to confirm.
pub struct Peer<'a> {
    pub label: &'a str,
    pub principal: &'a PublicKey,
    pub agents: Vec<String>,
    pub safety_number: Option<String>,
}

fn peer_view<'a>(label: &'a str, party: &'a Party, safety_number: Option<String>) -> Peer<'a> {
    Peer { label, principal: &party.principal, agents: party.agents.iter().map(|b| b.cert.name.clone()).collect(), safety_number }
}

/// Creates an invite for `terms`, hands the code to `show_code`, then waits up
/// to `wait` for the joiner and completes the engagement. `confirm` decides
/// whether to accept the joiner that answered.
pub async fn invite(
    store: &Store,
    ssh: &mut Agent,
    local: Local,
    terms: Terms,
    wait: Duration,
    show_code: impl FnOnce(&str),
    confirm: impl Fn(&Peer) -> bool,
) -> Result<Signed, BoxError> {
    terms.validate()?;
    let rendezvous = AgentSecret::generate()?;
    let secret = random::<16>()?;
    let invite = Invite {
        terms: terms.clone(),
        inviter: local.principal.clone(),
        rendezvous: rendezvous.public(),
        secret,
        expires: now() + INVITE_TTL,
    };
    let keys = vec![rendezvous.clone(), local.transport.clone()];
    let (pool, mut incoming) = Pool::start(&terms.relays, keys.clone(), now());
    show_code(&invite.to_code()?);

    let deadline = tokio::time::Instant::now() + wait;
    let mut seen = std::collections::HashSet::new();
    let mut offered: Option<(Signed, Vec<AgentPublic>)> = None;
    loop {
        let item = tokio::time::timeout_at(deadline, incoming.recv()).await.map_err(|_| "nobody accepted the invite in time")?;
        let item = item.ok_or("relay connections ended")?;
        if !seen.insert(item.event.id.clone()) {
            continue;
        }
        let Some((sender, payload)) = open(&item.event, &keys) else { continue };
        match (&offered, payload.get(..3)) {
            (None, Some(m)) if m == engagement::JOIN_MAGIC => {
                let Ok(join) = JoinRequest::decode(&payload, &secret) else { continue };
                if join.engagement != terms.id || !join.joiner.agents.iter().any(|b| b.transport == sender) {
                    continue;
                }
                if join.joiner.agents.iter().any(|b| b.cert.check_time(now()).is_err()) {
                    continue;
                }
                let record = match Record::build(terms.clone(), local.party(&terms.id)?, join.joiner.clone()) {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                if !confirm(&peer_view(&terms.label, &record.joiner, Some(record.safety_number()?))) {
                    return Err("declined".into());
                }
                let sig = ssh.sshsig(&local.principal, engagement::NAMESPACE, &record.bytes)?;
                let signed = Signed::new(record, sig)?;
                let to: Vec<AgentPublic> = signed.record.joiner.agents.iter().map(|b| b.transport).collect();
                send(&pool, &terms.relays, &local.transport, &to, &engagement::encode_offer(&signed)?).await?;
                offered = Some((signed, to));
            }
            (Some((signed, joiner_keys)), Some(m)) if m == engagement::ACCEPT_MAGIC && joiner_keys.contains(&sender) => {
                let Ok((id, sig)) = engagement::decode_accept(&payload) else { continue };
                if id != terms.id {
                    continue;
                }
                let mut signed = signed.clone();
                if signed.add_joiner_sig(sig).is_err() {
                    continue;
                }
                store.save_engagement(&signed, &local.agent.name, &local.transport)?;
                return Ok(signed);
            }
            _ => continue,
        }
    }
}

/// Answers an invite and waits up to `wait` for the inviter's signed offer.
/// `confirm` sees the inviter with the safety number before we sign.
pub async fn accept(
    store: &Store,
    ssh: &mut Agent,
    local: Local,
    invite: &Invite,
    wait: Duration,
    confirm: impl Fn(&Peer) -> bool,
) -> Result<Signed, BoxError> {
    if now() >= invite.expires {
        return Err("this invite code has expired; ask for a new one".into());
    }
    if invite.inviter == local.principal {
        return Err("this is your own invite".into());
    }
    let ours = local.party(&invite.terms.id)?;
    let join = JoinRequest { engagement: invite.terms.id, joiner: ours.clone() };
    let keys = vec![local.transport.clone()];
    let relays = invite.terms.relays.clone();
    let (pool, mut incoming) = Pool::start(&relays, keys.clone(), now());
    send(&pool, &relays, &local.transport, &[invite.rendezvous], &join.encode(&invite.secret)?).await?;

    let deadline = tokio::time::Instant::now() + wait;
    let mut seen = std::collections::HashSet::new();
    loop {
        let item = tokio::time::timeout_at(deadline, incoming.recv())
            .await
            .map_err(|_| "the inviter did not answer in time; are they still running tincan invite?")?;
        let item = item.ok_or("relay connections ended")?;
        if !seen.insert(item.event.id.clone()) {
            continue;
        }
        let Some((sender, payload)) = open(&item.event, &keys) else { continue };
        if payload.get(..3) != Some(&engagement::OFFER_MAGIC[..]) {
            continue;
        }
        let Ok(mut signed) = engagement::decode_offer(&payload) else { continue };
        if !signed.record.inviter.agents.iter().any(|b| b.transport == sender) {
            continue;
        }
        engagement::check_offer(&signed, invite, &ours)?;
        if !confirm(&peer_view(&invite.terms.label, &signed.record.inviter, Some(signed.record.safety_number()?))) {
            return Err("declined".into());
        }
        let sig = ssh.sshsig(&local.principal, engagement::NAMESPACE, &signed.record.bytes)?;
        signed.add_joiner_sig(sig.clone())?;
        let to: Vec<AgentPublic> = signed.record.inviter.agents.iter().map(|b| b.transport).collect();
        send(&pool, &relays, &local.transport, &to, &engagement::encode_accept(&invite.terms.id, &sig)?).await?;
        store.save_engagement(&signed, &local.agent.name, &local.transport)?;
        return Ok(signed);
    }
}
