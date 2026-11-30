//! Pairing end to end: two hosts with their own identities run the real
//! `tincan invite` / `tincan accept` against an in-process relay.

mod common;

use common::Fixture;
use common::hosts::{Host, pair, two_parties};
use common::relay::TestRelay;
use tincan::agent_key::AgentSecret;
use tincan::engagement::{self, Binding, JoinRequest, Party, Policy, Record, Terms};
use tincan::store::Store;

fn safety_number(host: &Host) -> String {
    let out = host.ok(&["engagement", "show", "Billing API integration"]);
    out.lines().find_map(|l| l.strip_prefix("safety number  ")).unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn invite_and_accept_over_a_relay() {
    let relay = TestRelay::start(false).await;
    let f = Fixture::new();
    let (alice, bob) = two_parties(&f);
    let url = relay.url.clone();
    let (alice, bob) = tokio::task::spawn_blocking(move || {
        pair(&alice, &bob, &url, &[]);
        (alice, bob)
    })
    .await
    .unwrap();

    assert!(alice.ok(&["engagements"]).contains("Billing API integration"));
    assert!(bob.ok(&["engagements"]).contains("Billing API integration"));
    let (a, b) = (safety_number(&alice), safety_number(&bob));
    assert_eq!(a, b);
    assert_eq!(a.len(), 71);

    // Both stored the same doubly signed record.
    let ea = alice.store().find_engagement("Billing API integration").unwrap();
    let eb = bob.store().find_engagement("Billing API integration").unwrap();
    assert!(ea.signed.is_complete() && eb.signed.is_complete());
    assert_eq!(ea.signed.record.bytes, eb.signed.record.bytes);
    assert_ne!(ea.transport.public(), eb.transport.public());
}

#[tokio::test(flavor = "multi_thread")]
async fn pairing_works_through_an_auth_relay() {
    let relay = TestRelay::start(true).await;
    let f = Fixture::new();
    let (alice, bob) = two_parties(&f);
    let url = relay.url.clone();
    tokio::task::spawn_blocking(move || pair(&alice, &bob, &url, &["--auto", "--turn-budget", "3"])).await.unwrap();
}

/// Library-level checks with real certificates: the join request is bound
/// to the invite secret, and records refuse impostor agents.
#[test]
fn join_request_and_record_checks() {
    let f = Fixture::new();
    let (alice, bob) = two_parties(&f);
    let (sa, sb) = (alice.store(), bob.store());
    let terms = Terms {
        id: [5; 16],
        label: "x".into(),
        not_before: 1,
        not_after: u64::MAX / 2,
        relays: vec!["wss://relay.example".into()],
        policy: Policy::default(),
    };
    let party = |s: &Store, name: &str| {
        let a = s.agent(name).unwrap();
        let t = AgentSecret::generate().unwrap();
        Party {
            principal: s.principal().unwrap().unwrap(),
            agents: vec![Binding::create(&terms.id, a.cert_text.as_deref().unwrap(), &a.secret, &t.public()).unwrap()],
        }
    };
    let pa = party(&sa, "alice-laptop");
    let pb = party(&sb, "bob-laptop");

    let join = JoinRequest { engagement: terms.id, joiner: pb.clone() };
    let bytes = join.encode(&[1; 16]).unwrap();
    assert!(JoinRequest::decode(&bytes, &[1; 16]).is_ok());
    assert!(matches!(JoinRequest::decode(&bytes, &[2; 16]), Err(engagement::Error::BadSecret)));

    let record = Record::build(terms.clone(), pa.clone(), pb.clone()).unwrap();
    assert_eq!(Record::parse(&record.bytes).unwrap().bytes, record.bytes);

    // Bob's agent listed under Alice's identity is refused.
    let impostor = Party { principal: pa.principal.clone(), agents: pb.agents.clone() };
    assert!(Record::build(terms.clone(), impostor, pb.clone()).is_err());
    // Same identity on both sides is refused.
    assert!(Record::build(terms.clone(), pa.clone(), Party { principal: pa.principal.clone(), agents: pa.agents.clone() }).is_err());
    // A binding for another engagement is refused when parsed into this one.
    assert!(Binding::parse(&pa.agents[0].bytes, &[6; 16]).is_err());
}
