//! One connection to one Nostr relay (NIP-01), with NIP-42 authentication.
//!
//! Deliberately small: publish, subscribe, and a stream of what the relay
//! sends. Reconnects, fan-out over several relays and retries belong to the
//! caller, which knows what still needs delivering.

use super::Error;
use super::event::Event;
use crate::agent_key::AgentSecret;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::Once;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

pub const AUTH_KIND: u32 = 22242;
const IO_TIMEOUT: Duration = Duration::from_secs(20);
/// Relays commonly cap events around 64-128 KiB; refuse anything absurd.
const MAX_FRAME: usize = 1 << 20;

/// Something a relay told us.
#[derive(Debug, Clone, PartialEq)]
pub enum RelayMessage {
    Event { subscription: String, event: Event },
    EndOfStored { subscription: String },
    Ok { event_id: String, accepted: bool, message: String },
    Closed { subscription: String, message: String },
    Notice(String),
    Auth { challenge: String },
}

/// A subscription filter (NIP-01), limited to what tincan uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub kinds: Vec<u32>,
    pub recipients: Vec<String>,
    pub since: Option<u64>,
}

impl Filter {
    fn to_json(&self) -> Value {
        let mut f = serde_json::Map::new();
        if !self.kinds.is_empty() {
            f.insert("kinds".into(), json!(self.kinds));
        }
        if !self.recipients.is_empty() {
            f.insert("#p".into(), json!(self.recipients));
        }
        if let Some(since) = self.since {
            f.insert("since".into(), json!(since));
        }
        Value::Object(f)
    }

    /// Whether `event` matches, as a relay would decide.
    pub fn matches(&self, event: &Event) -> bool {
        (self.kinds.is_empty() || self.kinds.contains(&event.kind))
            && (self.recipients.is_empty() || event.tags.iter().any(|t| t.len() >= 2 && t[0] == "p" && self.recipients.contains(&t[1])))
            && self.since.is_none_or(|s| event.created_at >= s)
    }

    pub fn from_json(value: &Value) -> Self {
        let strings =
            |v: &Value| v.as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect()).unwrap_or_default();
        Filter {
            kinds: value["kinds"]
                .as_array()
                .map(|a| a.iter().filter_map(|k| k.as_u64()).filter_map(|k| u32::try_from(k).ok()).collect())
                .unwrap_or_default(),
            recipients: strings(&value["#p"]),
            since: value["since"].as_u64(),
        }
    }
}

fn parse(text: &str) -> Result<RelayMessage, Error> {
    let v: Value = serde_json::from_str(text).map_err(|e| Error::Json(e.to_string()))?;
    let a = v.as_array().ok_or_else(|| Error::Protocol(format!("not an array: {text}")))?;
    let s =
        |i: usize| a.get(i).and_then(Value::as_str).map(str::to_owned).ok_or_else(|| Error::Protocol(format!("bad relay message: {text}")));
    match a.first().and_then(Value::as_str) {
        Some("EVENT") => {
            let event = serde_json::from_value(a.get(2).cloned().unwrap_or(Value::Null)).map_err(|e| Error::Json(e.to_string()))?;
            Ok(RelayMessage::Event { subscription: s(1)?, event })
        }
        Some("EOSE") => Ok(RelayMessage::EndOfStored { subscription: s(1)? }),
        Some("OK") => Ok(RelayMessage::Ok {
            event_id: s(1)?,
            accepted: a.get(2).and_then(Value::as_bool).ok_or_else(|| Error::Protocol(format!("bad OK: {text}")))?,
            message: s(3).unwrap_or_default(),
        }),
        Some("CLOSED") => Ok(RelayMessage::Closed { subscription: s(1)?, message: s(2).unwrap_or_default() }),
        Some("NOTICE") => Ok(RelayMessage::Notice(s(1)?)),
        Some("AUTH") => Ok(RelayMessage::Auth { challenge: s(1)? }),
        _ => Err(Error::Protocol(format!("unknown relay message: {text}"))),
    }
}

fn install_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // Fails only if a provider is already installed, which is fine.
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub struct Relay {
    url: String,
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    /// Messages read while waiting for something else (an OK, an AUTH).
    backlog: VecDeque<RelayMessage>,
    /// The latest AUTH challenge the relay sent.
    challenge: Option<String>,
}

impl Relay {
    pub async fn connect(url: &str) -> Result<Self, Error> {
        if !(url.starts_with("wss://") || url.starts_with("ws://")) {
            return Err(Error::Protocol(format!("relay URL must start with wss:// (or ws:// for local tests): {url}")));
        }
        install_crypto_provider();
        let (socket, _) = tokio::time::timeout(IO_TIMEOUT, tokio_tungstenite::connect_async(url))
            .await
            .map_err(|_| Error::Timeout(url.to_owned()))?
            .map_err(|e| Error::Connection(format!("{url}: {e}")))?;
        Ok(Self { url: url.to_owned(), socket, backlog: VecDeque::new(), challenge: None })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    async fn send(&mut self, value: Value) -> Result<(), Error> {
        let text = value.to_string();
        tokio::time::timeout(IO_TIMEOUT, self.socket.send(Message::text(text)))
            .await
            .map_err(|_| Error::Timeout(self.url.clone()))?
            .map_err(|e| Error::Connection(format!("{}: {e}", self.url)))
    }

    /// Reads the next message from the socket, skipping pings and frames
    /// that do not parse (relays do send junk; one bad frame must not end
    /// the connection). Returns `None` when the relay closed.
    async fn read(&mut self) -> Result<Option<RelayMessage>, Error> {
        loop {
            let Some(frame) = self.socket.next().await else { return Ok(None) };
            match frame.map_err(|e| Error::Connection(format!("{}: {e}", self.url)))? {
                Message::Text(text) if text.len() <= MAX_FRAME => match parse(&text) {
                    Ok(RelayMessage::Auth { challenge }) => {
                        self.challenge = Some(challenge.clone());
                        return Ok(Some(RelayMessage::Auth { challenge }));
                    }
                    Ok(message) => return Ok(Some(message)),
                    Err(_) => continue,
                },
                Message::Close(_) => return Ok(None),
                _ => continue,
            }
        }
    }

    /// The next message, backlog first. `None` means the relay hung up.
    pub async fn next(&mut self) -> Result<Option<RelayMessage>, Error> {
        if let Some(m) = self.backlog.pop_front() {
            return Ok(Some(m));
        }
        self.read().await
    }

    /// Publishes `event` and waits for the relay's verdict. If the relay
    /// demands authentication and `auth` is given, authenticates and retries
    /// once.
    pub async fn publish(&mut self, event: &Event, auth: Option<&AgentSecret>) -> Result<(), Error> {
        let event_json = serde_json::to_value(event).map_err(|e| Error::Json(e.to_string()))?;
        self.send(json!(["EVENT", event_json])).await?;
        let (accepted, message) = self.await_ok(&event.id).await?;
        if accepted {
            return Ok(());
        }
        if let (true, Some(key)) = (message.starts_with("auth-required:"), auth) {
            self.authenticate(key).await?;
            self.send(json!(["EVENT", event_json])).await?;
            let (accepted, message) = self.await_ok(&event.id).await?;
            if accepted {
                return Ok(());
            }
            return Err(Error::Rejected(format!("{}: {message}", self.url)));
        }
        Err(Error::Rejected(format!("{}: {message}", self.url)))
    }

    async fn await_ok(&mut self, id: &str) -> Result<(bool, String), Error> {
        let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
        loop {
            let message = tokio::time::timeout_at(deadline, self.read()).await.map_err(|_| Error::Timeout(self.url.clone()))??;
            match message {
                Some(RelayMessage::Ok { event_id, accepted, message }) if event_id == id => return Ok((accepted, message)),
                Some(other) => self.backlog.push_back(other),
                None => return Err(Error::Connection(format!("{} closed the connection", self.url))),
            }
        }
    }

    /// Answers the relay's AUTH challenge (NIP-42) with `key`.
    pub async fn authenticate(&mut self, key: &AgentSecret) -> Result<(), Error> {
        if self.challenge.is_none() {
            // Some relays send the challenge only on demand; give it a moment.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while self.challenge.is_none() {
                match tokio::time::timeout_at(deadline, self.read()).await {
                    Ok(Ok(Some(RelayMessage::Auth { .. }))) => {}
                    Ok(Ok(Some(other))) => self.backlog.push_back(other),
                    Ok(Ok(None)) => return Err(Error::Connection(format!("{} closed the connection", self.url))),
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Err(Error::Rejected(format!("{}: requires auth but sent no challenge", self.url))),
                }
            }
        }
        let challenge = self.challenge.clone().unwrap_or_default();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let auth = Event::signed(
            key,
            now,
            AUTH_KIND,
            vec![vec!["relay".into(), self.url.clone()], vec!["challenge".into(), challenge]],
            String::new(),
        )?;
        let auth_json = serde_json::to_value(&auth).map_err(|e| Error::Json(e.to_string()))?;
        self.send(json!(["AUTH", auth_json])).await?;
        let (accepted, message) = self.await_ok(&auth.id).await?;
        if accepted { Ok(()) } else { Err(Error::Rejected(format!("{}: auth refused: {message}", self.url))) }
    }

    pub async fn subscribe(&mut self, subscription: &str, filter: &Filter) -> Result<(), Error> {
        self.send(json!(["REQ", subscription, filter.to_json()])).await
    }

    pub async fn close_subscription(&mut self, subscription: &str) -> Result<(), Error> {
        self.send(json!(["CLOSE", subscription])).await
    }

    pub async fn close(mut self) {
        let _ = self.socket.close(None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_relay_messages() {
        assert_eq!(parse(r#"["EOSE","s"]"#).unwrap(), RelayMessage::EndOfStored { subscription: "s".into() });
        assert_eq!(
            parse(r#"["OK","ab",false,"auth-required: please"]"#).unwrap(),
            RelayMessage::Ok { event_id: "ab".into(), accepted: false, message: "auth-required: please".into() }
        );
        assert_eq!(parse(r#"["AUTH","xyz"]"#).unwrap(), RelayMessage::Auth { challenge: "xyz".into() });
        assert_eq!(parse(r#"["NOTICE","hi"]"#).unwrap(), RelayMessage::Notice("hi".into()));
        assert!(parse(r#"["WHAT"]"#).is_err());
        assert!(parse("{}").is_err());
    }

    #[test]
    fn filter_matches_like_a_relay() {
        let key = AgentSecret::generate().unwrap();
        let e = Event::signed(&key, 100, 1059, vec![vec!["p".into(), "aa".into()]], String::new()).unwrap();
        let f = |kinds: Vec<u32>, p: &[&str], since| Filter { kinds, recipients: p.iter().map(|s| s.to_string()).collect(), since };
        assert!(f(vec![1059], &["aa"], Some(100)).matches(&e));
        assert!(!f(vec![1], &["aa"], None).matches(&e));
        assert!(!f(vec![1059], &["bb"], None).matches(&e));
        assert!(!f(vec![1059], &["aa"], Some(101)).matches(&e));
        let json = f(vec![1059], &["aa"], Some(5)).to_json();
        assert_eq!(json, json!({"kinds":[1059],"#p":["aa"],"since":5}));
        assert_eq!(Filter::from_json(&json), f(vec![1059], &["aa"], Some(5)));
    }
}
