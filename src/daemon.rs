//! The tincan daemon: holds relay connections for all engagements, receives
//! and acknowledges envelopes, retransmits until receipted, raises desktop
//! notifications, and serves the CLI and MCP server over a local socket.
//!
//! Locking rule: the state mutex is never held across network I/O. Handlers
//! seal envelopes under the lock; the sender task publishes after.

use crate::agent_key::{AgentPublic, AgentSecret};
use crate::engagement::{self, SendMode};
use crate::envelope::Envelope;
use crate::hex;
use crate::ipc::{self, BoxError};
use crate::messaging::{self, Conversation, MessageView, SendOutcome};
use crate::nostr::Event;
use crate::nostr::giftwrap::GIFT_WRAP;
use crate::pairing;
use crate::store::{self, Store};
use crate::transport::{Incoming, Pool};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, mpsc};

const RETRY_TICK: Duration = Duration::from_secs(10);
const MAX_WAIT: u64 = 3600;
/// Look back this far on start for messages that arrived while we were down.
const START_LOOKBACK: u64 = 30 * 24 * 60 * 60;

struct Inner {
    store: Store,
    conversations: HashMap<[u8; 16], Conversation>,
    /// Transport public key (hex) -> engagement.
    by_key: HashMap<String, [u8; 16]>,
    pool: Option<Arc<Pool>>,
    relays: Vec<String>,
    seen: HashSet<String>,
}

#[derive(Clone)]
pub struct Daemon {
    inner: Arc<Mutex<Inner>>,
    /// Woken when new messages arrive.
    arrived: Arc<Notify>,
    /// Woken when there is something to publish now.
    outgoing: Arc<Notify>,
    incoming: mpsc::Sender<Incoming>,
}

fn now_s() -> u64 {
    messaging::now_ms() / 1000
}

fn log(msg: &str) {
    eprintln!("{} {msg}", now_s());
}

/// Best effort; never contains message text.
fn notify_desktop(title: &str, body: &str) {
    let clean = |s: &str| s.chars().filter(|c| !c.is_control() && *c != '"' && *c != '\\').collect::<String>();
    let (title, body) = (clean(title), clean(body));
    let result = if cfg!(target_os = "macos") {
        std::process::Command::new("osascript").arg("-e").arg(format!("display notification \"{body}\" with title \"{title}\"")).spawn()
    } else {
        std::process::Command::new("notify-send").args(["--app-name=tincan", &title, &body]).spawn()
    };
    if let Ok(mut child) = result {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

impl Daemon {
    /// Runs until the process is killed.
    pub async fn run(store: Store) -> Result<(), BoxError> {
        let socket_path = ipc::socket_path(store.root());
        ipc::check_socket_path(&socket_path)?;
        if let Some(dir) = socket_path.parent() {
            std::fs::DirBuilder::new().recursive(true).mode_private().create(dir)?;
        }
        if ipc::request(&socket_path, json!({"op": "ping"})).await.is_ok() {
            return Err("a tincan daemon is already running".into());
        }
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;

        let (incoming_tx, mut incoming_rx) = mpsc::channel::<Incoming>(1024);
        let daemon = Daemon {
            inner: Arc::new(Mutex::new(Inner {
                store,
                conversations: HashMap::new(),
                by_key: HashMap::new(),
                pool: None,
                relays: Vec::new(),
                seen: HashSet::new(),
            })),
            arrived: Arc::new(Notify::new()),
            outgoing: Arc::new(Notify::new()),
            incoming: incoming_tx,
        };
        daemon.reload().await?;
        log(&format!("listening on {}", socket_path.display()));

        let d = daemon.clone();
        tokio::spawn(async move {
            while let Some(item) = incoming_rx.recv().await {
                if let Err(e) = d.handle_incoming(item).await {
                    log(&format!("incoming: {e}"));
                }
            }
        });
        let d = daemon.clone();
        tokio::spawn(async move {
            loop {
                d.publish_due().await;
                tokio::select! {
                    _ = tokio::time::sleep(RETRY_TICK) => {}
                    _ = d.outgoing.notified() => {}
                }
            }
        });
        loop {
            let (stream, _) = listener.accept().await?;
            let d = daemon.clone();
            tokio::spawn(async move {
                if let Err(e) = d.serve(stream).await {
                    log(&format!("client: {e}"));
                }
            });
        }
    }

    /// (Re)loads engagements from disk and points the relay pool at them.
    async fn reload(&self) -> Result<usize, BoxError> {
        let mut inner = self.inner.lock().await;
        let ids = inner.store.engagement_ids()?;
        for id in ids {
            if inner.conversations.contains_key(&id) {
                continue;
            }
            match Conversation::open(&inner.store, &id) {
                Ok(c) => {
                    inner.by_key.insert(c.engagement.transport.public().to_hex(), id);
                    inner.conversations.insert(id, c);
                }
                Err(e) => log(&format!("engagement {}: {e}", engagement::id_hex(&id))),
            }
        }
        let keys: Vec<AgentSecret> = inner.conversations.values().map(|c| c.engagement.transport.clone()).collect();
        let mut relays: Vec<String> = inner.conversations.values().flat_map(|c| c.relays()).collect();
        relays.sort();
        relays.dedup();
        let since = inner
            .conversations
            .values()
            .map(|c| c.engagement.signed.record.terms.not_before)
            .min()
            .unwrap_or(0)
            .max(now_s().saturating_sub(START_LOOKBACK));
        if relays != inner.relays || inner.pool.is_none() {
            let (pool, mut rx) = Pool::start(&relays, keys, since);
            let forward = self.incoming.clone();
            tokio::spawn(async move {
                while let Some(item) = rx.recv().await {
                    if forward.send(item).await.is_err() {
                        break;
                    }
                }
            });
            inner.pool = Some(Arc::new(pool));
            inner.relays = relays;
        } else if let Some(pool) = &inner.pool {
            pool.set_keys(keys);
        }
        let count = inner.conversations.len();
        drop(inner);
        self.outgoing.notify_one();
        Ok(count)
    }

    async fn handle_incoming(&self, item: Incoming) -> Result<(), BoxError> {
        let event: Event = item.event;
        if event.kind != GIFT_WRAP {
            return Ok(());
        }
        let mut inner = self.inner.lock().await;
        if !inner.seen.insert(event.id.clone()) {
            return Ok(());
        }
        let Some(id) = event.tag("p").and_then(|p| inner.by_key.get(p)).copied() else { return Ok(()) };
        let Some(conv) = inner.conversations.get_mut(&id) else { return Ok(()) };
        let Some((sender, payload)) = pairing::open(&event, std::slice::from_ref(&conv.engagement.transport)) else { return Ok(()) };
        if payload.get(..3) != Some(b"TCN".as_slice()) {
            return Ok(()); // pairing traffic; the CLI handles that
        }
        let received = match conv.receive(&sender, &payload) {
            Ok(r) => r,
            Err(e) => {
                log(&format!("{}: refused envelope: {e}", conv.label()));
                return Ok(());
            }
        };
        let label = conv.label().to_owned();
        let from = conv.engagement.signed.record.agent_by_transport(&sender).map(|(_, b)| b.cert.name.clone()).unwrap_or_default();
        let transport = conv.engagement.transport.clone();
        let relays = conv.relays();
        let pool_relays = relays.clone();
        drop(inner);
        if !received.messages.is_empty() {
            notify_desktop("tincan", &format!("{label}: {} new message(s) from {from}", received.messages.len()));
            self.arrived.notify_waiters();
        }
        if let Some(reason) = &received.revoked {
            notify_desktop("tincan", &format!("{label}: the other party ended the engagement ({} chars of reason)", reason.len()));
            self.arrived.notify_waiters();
        }
        for receipt in received.receipts {
            self.publish(&pool_relays, &transport, &[sender], &receipt.bytes).await.ok();
        }
        Ok(())
    }

    async fn publish(&self, relays: &[String], from: &AgentSecret, to: &[AgentPublic], payload: &[u8]) -> Result<(), BoxError> {
        // Clone what is needed so the lock is not held while publishing.
        let inner = self.inner.lock().await;
        let Some(pool) = inner.pool.clone() else { return Err("no relay pool".into()) };
        drop(inner);
        pairing::send(&pool, relays, from, to, payload).await
    }

    /// Publishes everything due: first sends and retransmissions.
    async fn publish_due(&self) {
        let mut work = Vec::new();
        {
            let mut inner = self.inner.lock().await;
            for (id, conv) in inner.conversations.iter_mut() {
                if conv.state.revoked.as_ref().is_some_and(|r| !r.by_us) {
                    continue;
                }
                match conv.due(now_s()) {
                    Ok(items) => {
                        for (hash, bytes, to) in items {
                            work.push((*id, hash, bytes, to, conv.engagement.transport.clone(), conv.relays()));
                        }
                    }
                    Err(e) => log(&format!("{}: {e}", conv.label())),
                }
            }
        }
        for (id, hash, bytes, to, from, relays) in work {
            let result = self.publish(&relays, &from, &to, &bytes).await;
            let mut inner = self.inner.lock().await;
            if let Some(conv) = inner.conversations.get_mut(&id) {
                let _ = conv.record_publish(&hash, result.err().map(|e| e.to_string()));
            }
        }
    }

    async fn serve(&self, stream: UnixStream) -> Result<(), BoxError> {
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        while let Some(line) = lines.next_line().await? {
            let response = match serde_json::from_str::<Value>(&line) {
                Ok(request) => match self.handle(&request).await {
                    Ok(result) => json!({ "result": result }),
                    Err(e) => json!({ "error": e.to_string() }),
                },
                Err(e) => json!({ "error": format!("bad request: {e}") }),
            };
            let mut out = response.to_string();
            out.push('\n');
            write.write_all(out.as_bytes()).await?;
        }
        Ok(())
    }

    fn find(inner: &Inner, query: &str) -> Result<[u8; 16], BoxError> {
        let matches: Vec<[u8; 16]> = inner
            .conversations
            .iter()
            .filter(|(id, c)| hex::encode(id.as_slice()).starts_with(query) || c.label() == query)
            .map(|(id, _)| *id)
            .collect();
        match matches.as_slice() {
            [id] => Ok(*id),
            [] => Err(format!("no engagement matches {query:?}; list them with tincan_engagements").into()),
            _ => Err(format!("{query:?} matches several engagements; use the id").into()),
        }
    }

    async fn handle(&self, req: &Value) -> Result<Value, BoxError> {
        let s = |k: &str| req.get(k).and_then(Value::as_str);
        match s("op").unwrap_or("") {
            "ping" => Ok(json!("pong")),
            "shutdown" => {
                log("shutting down on request");
                tokio::spawn(async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    std::process::exit(0);
                });
                Ok(json!("bye"))
            }
            "reload" => Ok(json!({ "engagements": self.reload().await? })),
            "engagements" => self.engagements().await,
            "send" => {
                self.send(
                    s("engagement").ok_or("engagement is required")?,
                    s("text").ok_or("text is required")?,
                    s("thread"),
                    s("reply_to"),
                    s("to"),
                    req["human"].as_bool().unwrap_or(false),
                )
                .await
            }
            "outbox" => self.outbox().await,
            "approve" => self.approve(s("engagement").ok_or("engagement is required")?, s("id").ok_or("id is required")?).await,
            "reject" => {
                let mut inner = self.inner.lock().await;
                let id = Self::find(&inner, s("engagement").ok_or("engagement is required")?)?;
                let conv = inner.conversations.get_mut(&id).ok_or("engagement vanished")?;
                conv.reject(s("id").ok_or("id is required")?)?;
                Ok(json!({ "status": "rejected" }))
            }
            "inbox" => self.inbox(s("engagement"), None, true).await.map(|m| json!(m)),
            "wait" => {
                let timeout = req["timeout"].as_u64().unwrap_or(60).min(MAX_WAIT);
                let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout);
                loop {
                    let notified = self.arrived.notified();
                    let messages = self.inbox(s("engagement"), s("thread"), true).await?;
                    if !messages.is_empty() {
                        return Ok(json!(messages));
                    }
                    if tokio::time::timeout_at(deadline, notified).await.is_err() {
                        return Ok(json!([]));
                    }
                }
            }
            "thread" => {
                let inner = self.inner.lock().await;
                let id = Self::find(&inner, s("engagement").ok_or("engagement is required")?)?;
                let conv = inner.conversations.get(&id).ok_or("engagement vanished")?;
                let messages = conv.messages(s("thread"))?;
                Ok(json!({ "label": conv.label(), "messages": messages }))
            }
            "revoke" => {
                let mut inner = self.inner.lock().await;
                let id = Self::find(&inner, s("engagement").ok_or("engagement is required")?)?;
                let conv = inner.conversations.get_mut(&id).ok_or("engagement vanished")?;
                conv.revoke(s("reason").unwrap_or("ended"))?;
                drop(inner);
                self.outgoing.notify_one();
                Ok(json!({ "status": "revoked" }))
            }
            other => Err(format!("unknown op {other:?}").into()),
        }
    }

    async fn engagements(&self) -> Result<Value, BoxError> {
        let inner = self.inner.lock().await;
        let mut list = Vec::new();
        for (id, c) in &inner.conversations {
            let r = &c.engagement.signed.record;
            let other = r.party(c.side.other());
            let status = match (&c.state.revoked, r.check_time(now_s())) {
                (Some(rv), _) => format!("revoked by {}", if rv.by_us { "us" } else { "them" }),
                (None, Err(_)) => "expired".into(),
                (None, Ok(())) => "active".into(),
            };
            list.push(json!({
                "id": hex::encode(id),
                "label": r.terms.label,
                "status": status,
                "other_party": store::fingerprint(&other.principal),
                "their_agents": other.agents.iter().map(|b| b.cert.name.clone()).collect::<Vec<_>>(),
                "our_agent": c.engagement.agent,
                "sending": match r.terms.policy.send { SendMode::Confirm => "every message needs human approval", SendMode::Auto => "automatic within the turn budget" },
                "turn_budget": r.terms.policy.turn_budget,
                "max_bytes": r.terms.policy.max_body,
                "until_unix": r.terms.not_after,
                "unread": c.state.unread.len(),
                "awaiting_approval": c.state.outbox.len(),
            }));
        }
        Ok(json!(list))
    }

    async fn send(
        &self,
        query: &str,
        text: &str,
        thread: Option<&str>,
        reply_to: Option<&str>,
        to: Option<&str>,
        human: bool,
    ) -> Result<Value, BoxError> {
        let mut inner = self.inner.lock().await;
        let id = Self::find(&inner, query)?;
        let root = inner.store.root().to_path_buf();
        let conv = inner.conversations.get_mut(&id).ok_or("engagement vanished")?;
        let deny = messaging::deny_terms(&Store::open(root)?, &conv.engagement.dir);
        let label = conv.label().to_owned();
        match conv.request_send(text, thread, reply_to, to, &deny, human)? {
            SendOutcome::Sealed(env) => {
                drop(inner);
                self.outgoing.notify_one();
                Ok(sent(&env))
            }
            SendOutcome::AwaitingApproval { id: outbox, reason } => {
                drop(inner);
                notify_desktop("tincan", &format!("{label}: a message is waiting for your approval"));
                Ok(json!({ "status": "awaiting_approval", "approval_id": outbox, "engagement": hex::encode(&id), "reason": reason }))
            }
            SendOutcome::Refused(findings) => Ok(json!({
                "status": "refused",
                "findings": findings.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
                "hint": "Remove or rephrase the flagged content and send again. tincan never edits messages itself.",
            })),
        }
    }

    async fn approve(&self, query: &str, outbox: &str) -> Result<Value, BoxError> {
        let mut inner = self.inner.lock().await;
        let id = Self::find(&inner, query)?;
        let conv = inner.conversations.get_mut(&id).ok_or("engagement vanished")?;
        let env = conv.approve(outbox)?;
        drop(inner);
        self.outgoing.notify_one();
        Ok(sent(&env))
    }

    async fn outbox(&self) -> Result<Value, BoxError> {
        let inner = self.inner.lock().await;
        let mut list = Vec::new();
        for (id, c) in &inner.conversations {
            for (oid, o) in &c.state.outbox {
                list.push(json!({ "engagement": hex::encode(id), "label": c.label(), "id": oid, "text": o.text, "to": o.to, "reason": o.reason, "thread": o.thread }));
            }
        }
        Ok(json!(list))
    }

    async fn inbox(&self, query: Option<&str>, thread: Option<&str>, mark_read: bool) -> Result<Vec<Value>, BoxError> {
        let mut inner = self.inner.lock().await;
        let ids: Vec<[u8; 16]> = match query {
            Some(q) => vec![Self::find(&inner, q)?],
            None => inner.conversations.keys().copied().collect(),
        };
        let mut out = Vec::new();
        for id in ids {
            let Some(conv) = inner.conversations.get_mut(&id) else { continue };
            let unread: Vec<MessageView> = conv.unread()?.into_iter().filter(|m| thread.is_none_or(|t| m.thread == t)).collect();
            if mark_read && !unread.is_empty() {
                conv.mark_read(&unread.iter().map(|m| m.id.clone()).collect::<Vec<_>>())?;
            }
            let record = &conv.engagement.signed.record;
            let principal = store::fingerprint(&record.party(conv.side.other()).principal);
            let label = conv.label().to_owned();
            for m in unread {
                out.push(json!({ "engagement": hex::encode(&id), "label": label, "principal": principal, "message": m }));
            }
            let revoked = if mark_read { conv.take_unreported_revocation()? } else { None };
            if let Some(reason) = revoked {
                out.push(json!({ "engagement": hex::encode(&id), "label": label, "revoked": reason }));
            }
        }
        Ok(out)
    }
}

fn sent(env: &Envelope) -> Value {
    json!({
        "status": "sent",
        "message_id": hex::encode(&env.hash()),
        "thread": env.draft.thread.map(|t| hex::encode(&t)),
    })
}

trait PrivateDir {
    fn mode_private(&mut self) -> &mut Self;
}

impl PrivateDir for std::fs::DirBuilder {
    fn mode_private(&mut self) -> &mut Self {
        std::os::unix::fs::DirBuilderExt::mode(self, 0o700)
    }
}
