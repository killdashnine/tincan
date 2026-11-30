//! Transcript export and offline verification after a real conversation.

mod common;

use common::Fixture;
use common::hosts::{pair, two_parties};
use common::relay::TestRelay;
use std::process::Command;
use std::time::{Duration, Instant};
use tincan::envelope::Kind;
use tincan::messaging::Conversation;
use tincan::transcript;

const LABEL: &str = "Billing API integration";

#[tokio::test(flavor = "multi_thread")]
async fn export_verify_and_detect_tampering() {
    let relay = TestRelay::start(false).await;
    let url = relay.url.clone();
    tokio::task::spawn_blocking(move || {
        let f = Fixture::new();
        let (alice, bob) = two_parties(&f);
        pair(&alice, &bob, &url, &[]);

        alice.ok(&["send", LABEL, "which payload version?"]);
        let deadline = Instant::now() + Duration::from_secs(20);
        while !bob.ok(&["inbox"]).contains("which payload version?") {
            assert!(Instant::now() < deadline, "bob never got it");
            std::thread::sleep(Duration::from_millis(200));
        }
        bob.ok(&["send", LABEL, "v2"]);
        // Wait until both messages are receipted on Alice's side.
        let id = alice.store().find_engagement(LABEL).unwrap().signed.record.id();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let c = Conversation::open(&alice.store(), &id).unwrap();
            let t = c.transcript().unwrap();
            let got_reply = t.iter().any(|(d, e)| d == "in" && e.draft.kind == Kind::Text);
            if got_reply && c.state.pending.is_empty() {
                break;
            }
            assert!(Instant::now() < deadline, "conversation did not settle");
            std::thread::sleep(Duration::from_millis(200));
        }

        let out = f.dir.join("t.tincan-transcript");
        alice.ok(&["transcript", "export", LABEL, "--out", out.to_str().unwrap()]);
        let ossh = f.dir.join("openssh");
        let report = alice.ok(&["transcript", "verify", out.to_str().unwrap(), "--openssh-dir", ossh.to_str().unwrap()]);
        assert!(report.contains("verified: 2 message(s)"), "{report}");
        assert!(report.contains("inviter alice-laptop #1 (receipted)"), "{report}");
        assert!(report.contains("joiner bob-laptop #1"), "{report}");

        // OpenSSH alone confirms both identity signatures on the engagement.
        for who in ["inviter", "joiner"] {
            let ok = Command::new("ssh-keygen")
                .args(["-Y", "verify", "-f", "allowed_signers", "-I", who, "-n", "tincan-engagement@v1", "-s", &format!("{who}.sig")])
                .current_dir(&ossh)
                .stdin(std::fs::File::open(ossh.join("engagement.bin")).unwrap())
                .output()
                .unwrap();
            assert!(ok.status.success(), "{who}: {}", String::from_utf8_lossy(&ok.stderr));
        }

        // Any edit to the transcript is caught.
        let text = std::fs::read_to_string(&out).unwrap();
        let mut bad = text.clone().into_bytes();
        let i = bad.len() / 2;
        bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
        let bad = String::from_utf8(bad).unwrap();
        assert!(transcript::verify(&bad).map(|r| !r.is_clean()).unwrap_or(true));

        // Leaving out a message shows up as a gap, not as silence.
        alice.ok(&["send", LABEL, "second"]);
        alice.ok(&["send", LABEL, "third"]);
        let a = Conversation::open(&alice.store(), &id).unwrap();
        let envelopes: Vec<_> = a.transcript().unwrap().into_iter().map(|(_, e)| e).filter(|e| e.draft.body != b"second").collect();
        let partial = transcript::export(&a.engagement.signed, &envelopes, 0).unwrap();
        let report = transcript::verify(&partial).unwrap();
        assert!(report.issues.iter().any(|i| i.contains("missing")), "{:?}", report.issues);
        assert!(!report.is_clean());
    })
    .await
    .unwrap();
}
