//! A minimal in-process Nostr relay for tests: stores events, serves REQ with
//! kinds/#p/since filters, forwards live events, and can demand NIP-42 auth
//! before serving or accepting kind 1059, as privacy-minded relays do.

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tincan::nostr::{Event, Filter};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_tungstenite::tungstenite::Message;

#[derive(Clone)]
pub struct TestRelay {
    pub url: String,
    events: Arc<Mutex<Vec<Event>>>,
}

impl TestRelay {
    /// Starts a relay on a free local port. With `require_auth`, kind 1059
    /// events may only be published or read by a connection that has
    /// authenticated, and are served only to their `p`-tagged recipient.
    pub async fn start(require_auth: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let events = Arc::new(Mutex::new(Vec::new()));
        let (live, _) = broadcast::channel::<Event>(1024);
        let relay = Self { url: url.clone(), events: events.clone() };
        tokio::spawn(async move {
            let mut n = 0u64;
            while let Ok((stream, _)) = listener.accept().await {
                n += 1;
                let (events, live, url) = (events.clone(), live.clone(), url.clone());
                tokio::spawn(async move {
                    if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                        serve(ws, events, live, require_auth, format!("challenge-{n}"), url).await;
                    }
                });
            }
        });
        relay
    }

    pub fn stored(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }
}

async fn serve(
    ws: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    events: Arc<Mutex<Vec<Event>>>,
    live: broadcast::Sender<Event>,
    require_auth: bool,
    challenge: String,
    url: String,
) {
    let (mut tx, mut rx) = ws.split();
    let mut feed = live.subscribe();
    let mut subs: Vec<(String, Filter)> = Vec::new();
    let mut authed: std::collections::HashSet<String> = std::collections::HashSet::new();
    if require_auth {
        let _ = tx.send(Message::text(json!(["AUTH", challenge]).to_string())).await;
    }
    // NIP-42: one connection may authenticate several keys.
    let visible = |e: &Event, authed: &std::collections::HashSet<String>| {
        !require_auth || e.kind != 1059 || e.tag("p").is_some_and(|p| authed.contains(p))
    };
    loop {
        tokio::select! {
            frame = rx.next() => {
                let Some(Ok(Message::Text(text))) = frame else { return };
                let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
                match v[0].as_str() {
                    Some("EVENT") => {
                        let Ok(event) = serde_json::from_value::<Event>(v[1].clone()) else { continue };
                        let (ok, msg) = if event.verify().is_err() {
                            (false, "invalid: bad signature".to_owned())
                        } else if require_auth && event.kind == 1059 && authed.is_empty() {
                            (false, "auth-required: gift wraps need auth".to_owned())
                        } else {
                            events.lock().unwrap().push(event.clone());
                            let _ = live.send(event.clone());
                            (true, String::new())
                        };
                        let _ = tx.send(Message::text(json!(["OK", event.id, ok, msg]).to_string())).await;
                    }
                    Some("REQ") => {
                        let sub = v[1].as_str().unwrap_or("").to_owned();
                        let filter = Filter::from_json(&v[2]);
                        if require_auth && filter.kinds.contains(&1059) && authed.is_empty() {
                            let _ = tx.send(Message::text(json!(["CLOSED", sub, "auth-required: log in first"]).to_string())).await;
                            continue;
                        }
                        let stored: Vec<Event> = events.lock().unwrap().iter().filter(|e| filter.matches(e) && visible(e, &authed)).cloned().collect();
                        for e in stored {
                            let _ = tx.send(Message::text(json!(["EVENT", sub, e]).to_string())).await;
                        }
                        let _ = tx.send(Message::text(json!(["EOSE", sub]).to_string())).await;
                        subs.retain(|(s, _)| *s != sub);
                        subs.push((sub, filter));
                    }
                    Some("CLOSE") => subs.retain(|(s, _)| Some(s.as_str()) != v[1].as_str()),
                    Some("AUTH") => {
                        let Ok(event) = serde_json::from_value::<Event>(v[1].clone()) else { continue };
                        let ok = event.verify().is_ok() && event.kind == 22242
                            && event.tag("challenge") == Some(challenge.as_str()) && event.tag("relay") == Some(url.as_str());
                        if ok {
                            authed.insert(event.pubkey.clone());
                        }
                        let _ = tx.send(Message::text(json!(["OK", event.id, ok, if ok { "" } else { "invalid: bad auth" }]).to_string())).await;
                    }
                    _ => {}
                }
            }
            Ok(event) = feed.recv() => {
                for (sub, filter) in &subs {
                    if filter.matches(&event) && visible(&event, &authed) {
                        let _ = tx.send(Message::text(json!(["EVENT", sub, event]).to_string())).await;
                    }
                }
            }
        }
    }
}
