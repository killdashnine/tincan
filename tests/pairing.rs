//! Pairing end to end: two hosts with their own identities run the real
//! `tincan invite` / `tincan accept` against an in-process relay.

mod common;

use common::Fixture;
use common::relay::TestRelay;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use tincan::agent_key::AgentSecret;
use tincan::engagement::{self, Binding, JoinRequest, Party, Policy, Record, Terms};
use tincan::store::Store;

pub struct Host {
    pub data: PathBuf,
    pub socket: PathBuf,
    pub runtime: PathBuf,
}

impl Host {
    pub fn new(f: &Fixture, name: &str) -> Self {
        let runtime = f.dir.join(format!("{name}-run"));
        std::fs::create_dir_all(&runtime).unwrap();
        Self { data: f.dir.join(name), socket: f.socket.clone(), runtime }
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tincan"));
        c.args(args).env("XDG_DATA_HOME", &self.data).env("XDG_RUNTIME_DIR", &self.runtime).env("SSH_AUTH_SOCK", &self.socket);
        c
    }

    pub fn ok(&self, args: &[&str]) -> String {
        let out = self.cmd(args).output().unwrap();
        assert!(out.status.success(), "tincan {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    pub fn store(&self) -> Store {
        Store::open(self.data.join("tincan")).unwrap()
    }
}

/// Two people, each with an identity in the shared test ssh-agent and an
/// initialised host.
pub fn two_parties(f: &Fixture) -> (Host, Host) {
    let mut fps = Vec::new();
    for name in ["id_alice", "id_bob"] {
        let key = f.keygen(name, "ed25519");
        f.add(&key);
        fps.push(f.public_key(&key).fingerprint().unwrap());
    }
    let alice = Host::new(f, "alice");
    let bob = Host::new(f, "bob");
    alice.ok(&["init", "--key", &fps[0], "--name", "alice-laptop"]);
    bob.ok(&["init", "--key", &fps[1], "--name", "bob-laptop"]);
    (alice, bob)
}

/// Runs invite on `alice` and accept on `bob`; returns when both finished.
pub fn pair(alice: &Host, bob: &Host, relay: &str, extra: &[&str]) {
    let mut args = vec!["invite", "--label", "Billing API integration", "--relays", relay, "--yes", "--wait-minutes", "1"];
    args.extend_from_slice(extra);
    let mut inviter = alice.cmd(&args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut code = String::new();
    BufReader::new(inviter.stdout.take().unwrap()).read_line(&mut code).unwrap();
    assert!(code.starts_with("tincan-invite:"), "{code}");
    let out = bob.cmd(&["accept", code.trim(), "--yes", "--wait-minutes", "1"]).output().unwrap();
    assert!(out.status.success(), "accept: {}", String::from_utf8_lossy(&out.stderr));
    let out = inviter.wait_with_output().unwrap();
    assert!(out.status.success(), "invite: {}", String::from_utf8_lossy(&out.stderr));
}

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
