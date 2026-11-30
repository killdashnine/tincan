//! Acceptance rules (design 7.2) on a really paired engagement, driven
//! through the library with the daemons stopped.

mod common;

use common::Fixture;
use common::hosts::{pair, two_parties};
use common::relay::TestRelay;
use tincan::envelope::{Draft, Envelope, Kind};
use tincan::messaging::{Conversation, SendOutcome};

const LABEL: &str = "Billing API integration";

fn sealed(c: &mut Conversation, text: &str) -> Envelope {
    match c.request_send(text, None, None, None, &[], true).unwrap() {
        SendOutcome::Sealed(e) => *e,
        other => panic!("not sealed: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ordering_duplicates_forgery_and_receipts() {
    let relay = TestRelay::start(false).await;
    let url = relay.url.clone();
    tokio::task::spawn_blocking(move || {
        let f = Fixture::new();
        let (alice, bob) = two_parties(&f);
        pair(&alice, &bob, &url, &[]);
        alice.ok(&["daemon", "stop"]);
        bob.ok(&["daemon", "stop"]);
        std::thread::sleep(std::time::Duration::from_millis(300));

        let (sa, sb) = (alice.store(), bob.store());
        let id = sa.find_engagement(LABEL).unwrap().signed.record.id();
        let mut a = Conversation::open(&sa, &id).unwrap();
        let mut b = Conversation::open(&sb, &id).unwrap();
        let alice_key = a.engagement.transport.public();

        let e1 = sealed(&mut a, "one");
        let e2 = sealed(&mut a, "two");
        let e3 = sealed(&mut a, "three");
        assert_eq!((e1.draft.sequence, e2.draft.sequence, e3.draft.sequence), (1, 2, 3));
        assert_eq!(e2.draft.previous, e1.hash());

        // Out of order: held until the gap closes, then delivered in order.
        assert!(b.receive(&alice_key, &e3.bytes).unwrap().messages.is_empty());
        assert!(b.receive(&alice_key, &e2.bytes).unwrap().messages.is_empty());
        let r = b.receive(&alice_key, &e1.bytes).unwrap();
        let bodies: Vec<&[u8]> = r.messages.iter().map(|m| m.draft.body.as_slice()).collect();
        assert_eq!(bodies, vec![&b"one"[..], b"two", b"three"]);
        assert_eq!(r.receipts.len(), 3);
        assert_eq!(b.unread().unwrap().len(), 3);

        // A duplicate is not delivered again but receipted again.
        let dup = b.receive(&alice_key, &e2.bytes).unwrap();
        assert!(dup.messages.is_empty());
        assert_eq!(dup.receipts.len(), 1);

        // Receipts clear Alice's pending entries, only from the right sender.
        let bob_key = b.engagement.transport.public();
        assert_eq!(a.state.pending.len(), 3);
        let first_receipt = &r.receipts[0];
        assert!(a.receive(&alice_key, &first_receipt.bytes).is_err(), "seal signer must match envelope signer");
        let confirmed = a.receive(&bob_key, &first_receipt.bytes).unwrap();
        assert_eq!(confirmed.confirmed.len(), 1);
        assert_eq!(a.state.pending.len(), 2);

        // Bob cannot inject an envelope as if from Alice: it is signed by Bob.
        let mut forged = e3.draft.clone();
        forged.sequence = 4;
        forged.previous = e3.hash();
        let by_bob = Envelope::sign(forged.clone(), &b.engagement.transport).unwrap();
        assert!(b.receive(&alice_key, &by_bob.bytes).is_err());

        // A next envelope that does not extend Alice's chain is refused.
        let mut broken: Draft = forged;
        broken.previous = [9; 32];
        let bad = Envelope::sign(broken, &a.engagement.transport).unwrap();
        assert!(b.receive(&alice_key, &bad.bytes).is_err());

        // An envelope for another engagement is refused.
        let mut other: Draft = e1.draft.clone();
        other.engagement = [0xaa; 16];
        other.sequence = 4;
        other.previous = e3.hash();
        other.kind = Kind::Text;
        let foreign = Envelope::sign(other, &a.engagement.transport).unwrap();
        assert!(b.receive(&alice_key, &foreign.bytes).is_err());

        // The transcript holds everything that was accepted, both ways.
        let t = b.transcript().unwrap();
        assert_eq!(t.iter().filter(|(d, _)| d == "in").count(), 3);
        assert_eq!(t.iter().filter(|(d, e)| d == "out" && e.draft.kind == Kind::Receipt).count(), 4);
    })
    .await
    .unwrap();
}
