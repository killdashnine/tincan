//! Relay client against an in-process relay, and (ignored by default) against
//! public relays.

mod common;

use common::relay::TestRelay;
use tincan::agent_key::AgentSecret;
use tincan::nostr::giftwrap::{self, GIFT_WRAP};
use tincan::nostr::{Event, Filter, Relay, RelayMessage};

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

async fn next_event(relay: &mut Relay) -> Event {
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(10), relay.next()).await.unwrap().unwrap() {
            Some(RelayMessage::Event { event, .. }) => return event,
            Some(_) => continue,
            None => panic!("relay closed"),
        }
    }
}

async fn wait_eose(relay: &mut Relay) {
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(10), relay.next()).await.unwrap().unwrap() {
            Some(RelayMessage::EndOfStored { .. }) => return,
            Some(RelayMessage::Closed { message, .. }) => panic!("subscription closed: {message}"),
            Some(_) => continue,
            None => panic!("relay closed"),
        }
    }
}

async fn gift_wrap_round_trip(url: &str, auth: bool) {
    let (alice, bob) = (AgentSecret::generate().unwrap(), AgentSecret::generate().unwrap());
    let mut bob_conn = Relay::connect(url).await.unwrap();
    if auth {
        bob_conn.authenticate(&bob).await.unwrap();
    }
    let filter =
        Filter { kinds: vec![GIFT_WRAP], recipients: vec![bob.public().to_hex()], since: Some(now() - giftwrap::MAX_BACKDATE - 60) };
    bob_conn.subscribe("inbox", &filter).await.unwrap();
    wait_eose(&mut bob_conn).await;

    let rumor = Event::unsigned(&alice.public(), now(), 4242, Vec::new(), "hello from alice".into());
    let wrapped = giftwrap::wrap(&alice, &bob.public(), &rumor, now()).unwrap();
    let mut alice_conn = Relay::connect(url).await.unwrap();
    // Publishing with the one-time key's companion: auth uses the sender's agent key.
    alice_conn.publish(&wrapped, Some(&alice)).await.unwrap();

    let received = next_event(&mut bob_conn).await;
    assert_eq!(received.id, wrapped.id);
    let opened = giftwrap::unwrap(&bob, &received).unwrap();
    assert_eq!(opened.sender, alice.public());
    assert_eq!(opened.rumor.content, "hello from alice");
    alice_conn.close().await;
    bob_conn.close().await;
}

#[tokio::test]
async fn round_trip_through_open_relay() {
    let relay = TestRelay::start(false).await;
    gift_wrap_round_trip(&relay.url, false).await;
    assert_eq!(relay.stored().len(), 1);
}

#[tokio::test]
async fn round_trip_through_auth_relay() {
    let relay = TestRelay::start(true).await;
    gift_wrap_round_trip(&relay.url, true).await;
}

#[tokio::test]
async fn auth_relay_refuses_unauthenticated_reader() {
    let relay = TestRelay::start(true).await;
    let bob = AgentSecret::generate().unwrap();
    let mut conn = Relay::connect(&relay.url).await.unwrap();
    let filter = Filter { kinds: vec![GIFT_WRAP], recipients: vec![bob.public().to_hex()], since: None };
    conn.subscribe("inbox", &filter).await.unwrap();
    loop {
        match conn.next().await.unwrap() {
            Some(RelayMessage::Closed { message, .. }) => {
                assert!(message.starts_with("auth-required"));
                break;
            }
            Some(_) => continue,
            None => panic!("closed"),
        }
    }
}

#[tokio::test]
async fn stored_events_are_served_on_subscribe() {
    let relay = TestRelay::start(false).await;
    let (alice, bob) = (AgentSecret::generate().unwrap(), AgentSecret::generate().unwrap());
    let rumor = Event::unsigned(&alice.public(), now(), 4242, Vec::new(), "sent while bob was offline".into());
    let wrapped = giftwrap::wrap(&alice, &bob.public(), &rumor, now()).unwrap();
    let mut alice_conn = Relay::connect(&relay.url).await.unwrap();
    alice_conn.publish(&wrapped, None).await.unwrap();

    let mut bob_conn = Relay::connect(&relay.url).await.unwrap();
    let filter =
        Filter { kinds: vec![GIFT_WRAP], recipients: vec![bob.public().to_hex()], since: Some(now() - giftwrap::MAX_BACKDATE - 60) };
    bob_conn.subscribe("inbox", &filter).await.unwrap();
    let received = next_event(&mut bob_conn).await;
    assert_eq!(giftwrap::unwrap(&bob, &received).unwrap().rumor.content, "sent while bob was offline");
}

#[tokio::test]
async fn relay_rejects_forged_event() {
    let relay = TestRelay::start(false).await;
    let key = AgentSecret::generate().unwrap();
    let mut event = Event::signed(&key, now(), 1, Vec::new(), "x".into()).unwrap();
    event.content = "y".into();
    let mut conn = Relay::connect(&relay.url).await.unwrap();
    assert!(conn.publish(&event, None).await.is_err());
}

/// Against real public relays. Needs network; run with
/// `cargo test --test relay -- --ignored`.
#[tokio::test]
#[ignore]
async fn public_relays() {
    let urls = std::env::var("TINCAN_TEST_RELAYS").unwrap_or_else(|_| "wss://nos.lol wss://nostr.mom wss://offchain.pub".into());
    for url in urls.split_whitespace() {
        gift_wrap_round_trip(url, false).await;
        eprintln!("{url}: ok");
    }
}
