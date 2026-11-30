//! A pool of relay connections: one task per relay that reconnects with
//! backoff, authenticates with every key we listen on (NIP-42), keeps a
//! subscription for gift wraps addressed to those keys, and publishes on
//! request. Incoming events from all relays arrive on one channel; callers
//! deduplicate by event id (the same wrap comes from every relay).

use crate::agent_key::AgentSecret;
use crate::nostr::giftwrap::{GIFT_WRAP, MAX_BACKDATE};
use crate::nostr::{Error, Event, Filter, Relay, RelayMessage};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

const MAX_BACKOFF: Duration = Duration::from_secs(60);
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(25);
/// Extra look-back on (re)subscribe, on top of NIP-59's backdating window.
const LOOKBACK_SLACK: u64 = 10 * 60;

#[derive(Debug, Clone)]
pub struct Incoming {
    pub relay: String,
    pub event: Event,
}

enum Command {
    Publish { event: Event, auth: Option<AgentSecret>, reply: oneshot::Sender<Result<(), Error>> },
}

struct RelayHandle {
    url: String,
    commands: mpsc::Sender<Command>,
}

pub struct Pool {
    relays: Vec<RelayHandle>,
    keys: watch::Sender<Vec<AgentSecret>>,
}

impl Pool {
    /// Starts one task per relay URL. Events for `keys` go to the returned
    /// receiver. `since` is the earliest wrap timestamp of interest; it is
    /// pushed back by the NIP-59 backdating window.
    pub fn start(urls: &[String], keys: Vec<AgentSecret>, since: u64) -> (Self, mpsc::Receiver<Incoming>) {
        let (events_tx, events_rx) = mpsc::channel(1024);
        let (keys_tx, keys_rx) = watch::channel(keys);
        let mut relays = Vec::new();
        let mut unique: Vec<&String> = urls.iter().collect();
        unique.sort();
        unique.dedup();
        for url in unique {
            let (tx, rx) = mpsc::channel(64);
            tokio::spawn(run_relay(url.clone(), rx, keys_rx.clone(), events_tx.clone(), since));
            relays.push(RelayHandle { url: url.clone(), commands: tx });
        }
        (Self { relays, keys: keys_tx }, events_rx)
    }

    /// Replaces the set of keys we listen on; every relay resubscribes.
    pub fn set_keys(&self, keys: Vec<AgentSecret>) {
        let _ = self.keys.send(keys);
    }

    pub fn urls(&self) -> Vec<String> {
        self.relays.iter().map(|r| r.url.clone()).collect()
    }

    /// Publishes to every relay in `urls` that this pool serves. Succeeds if
    /// at least one relay accepted; the error lists every failure otherwise.
    pub async fn publish(&self, urls: &[String], event: &Event, auth: Option<&AgentSecret>) -> Result<Vec<String>, Error> {
        let mut pending = Vec::new();
        for relay in self.relays.iter().filter(|r| urls.contains(&r.url)) {
            let (reply, rx) = oneshot::channel();
            let command = Command::Publish { event: event.clone(), auth: auth.cloned(), reply };
            if relay.commands.send(command).await.is_ok() {
                pending.push((relay.url.clone(), rx));
            }
        }
        let mut accepted = Vec::new();
        let mut failures = Vec::new();
        for (url, rx) in pending {
            match tokio::time::timeout(PUBLISH_TIMEOUT, rx).await {
                Ok(Ok(Ok(()))) => accepted.push(url),
                Ok(Ok(Err(e))) => failures.push(e.to_string()),
                Ok(Err(_)) => failures.push(format!("{url}: relay task ended")),
                Err(_) => failures.push(format!("{url}: no answer in time (offline?)")),
            }
        }
        if accepted.is_empty() {
            let detail = if failures.is_empty() { "no relay configured".to_owned() } else { failures.join("; ") };
            return Err(Error::Rejected(detail));
        }
        Ok(accepted)
    }
}

async fn run_relay(
    url: String,
    mut commands: mpsc::Receiver<Command>,
    mut keys: watch::Receiver<Vec<AgentSecret>>,
    events: mpsc::Sender<Incoming>,
    since: u64,
) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let mut relay = match Relay::connect(&url).await {
            Ok(relay) => relay,
            Err(_) => {
                // Fail queued publishes fast instead of letting them time out.
                while let Ok(Command::Publish { reply, .. }) = commands.try_recv() {
                    let _ = reply.send(Err(Error::Connection(format!("{url}: unreachable"))));
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };
        backoff = Duration::from_secs(1);
        let outcome = session(&mut relay, &mut commands, &mut keys, &events, since).await;
        relay.close().await;
        if outcome.is_none() {
            return; // pool dropped
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn filter_for(keys: &[AgentSecret], since: u64) -> Filter {
    Filter {
        kinds: vec![GIFT_WRAP],
        recipients: keys.iter().map(|k| k.public().to_hex()).collect(),
        since: Some(since.saturating_sub(MAX_BACKDATE + LOOKBACK_SLACK)),
    }
}

async fn authenticate_all(relay: &mut Relay, keys: &[AgentSecret]) {
    for key in keys {
        // A relay that refuses one key may still serve the others.
        let _ = relay.authenticate(key).await;
    }
}

/// One connected session. Returns `None` when the pool is gone, `Some(())`
/// when the connection broke and should be re-established.
async fn session(
    relay: &mut Relay,
    commands: &mut mpsc::Receiver<Command>,
    keys: &mut watch::Receiver<Vec<AgentSecret>>,
    events: &mpsc::Sender<Incoming>,
    since: u64,
) -> Option<()> {
    let mut current = keys.borrow_and_update().clone();
    if !current.is_empty() && relay.subscribe("tincan", &filter_for(&current, since)).await.is_err() {
        return Some(());
    }
    loop {
        tokio::select! {
            command = commands.recv() => {
                let Command::Publish { event, auth, reply } = command?;
                let result = relay.publish(&event, auth.as_ref()).await;
                let broken = matches!(result, Err(Error::Connection(_)) | Err(Error::Timeout(_)));
                let _ = reply.send(result);
                if broken {
                    return Some(());
                }
            }
            changed = keys.changed() => {
                changed.ok()?;
                current = keys.borrow_and_update().clone();
                let _ = relay.close_subscription("tincan").await;
                if !current.is_empty() && relay.subscribe("tincan", &filter_for(&current, since)).await.is_err() {
                    return Some(());
                }
            }
            message = relay.next() => {
                match message {
                    Ok(Some(RelayMessage::Event { event, .. })) => {
                        if events.send(Incoming { relay: relay.url().to_owned(), event }).await.is_err() {
                            return None;
                        }
                    }
                    Ok(Some(RelayMessage::Auth { .. })) => authenticate_all(relay, &current).await,
                    Ok(Some(RelayMessage::Closed { message, .. })) if message.starts_with("auth-required") => {
                        authenticate_all(relay, &current).await;
                        if relay.subscribe("tincan", &filter_for(&current, since)).await.is_err() {
                            return Some(());
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => return Some(()),
                }
            }
        }
    }
}
