//! Messaging end to end: two paired hosts with real daemons, an agent driving
//! `tincan mcp` over stdio, and the other side using the CLI.

mod common;

use common::Fixture;
use common::hosts::{Host, pair, two_parties};
use common::relay::TestRelay;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::time::{Duration, Instant};

/// A scripted MCP client.
struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: u64,
}

impl Mcp {
    fn start(host: &Host, elicitation: bool) -> Self {
        let mut child = host.cmd(&["mcp"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut mcp = Self { child, stdin, stdout, next: 1 };
        let caps = if elicitation { json!({"elicitation": {}}) } else { json!({}) };
        let init = mcp.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": caps, "clientInfo": {"name": "test", "version": "0"}}),
        );
        assert_eq!(init["result"]["serverInfo"]["name"], "tincan");
        assert!(init["result"]["instructions"].as_str().unwrap().contains("untrusted"));
        mcp.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        mcp
    }

    fn send(&mut self, v: Value) {
        writeln!(self.stdin, "{v}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn read(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("bad MCP line {line:?}: {e}"))
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        self.read()
    }

    /// Calls a tool; answers an approval elicitation with `approve` if one comes.
    fn call(&mut self, tool: &str, args: Value, approve: Option<bool>) -> String {
        let id = self.next;
        self.next += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": args}}));
        loop {
            let msg = self.read();
            if msg["method"] == "elicitation/create" {
                let answer = approve.expect("unexpected approval request");
                assert!(msg["params"]["message"].as_str().unwrap().contains("wants to send"));
                self.send(json!({"jsonrpc": "2.0", "id": msg["id"], "result": {"action": "accept", "content": {"approve": answer}}}));
                continue;
            }
            assert_eq!(msg["id"], id);
            return msg["result"]["content"][0]["text"].as_str().unwrap().to_owned();
        }
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn field<'a>(text: &'a str, name: &str) -> &'a str {
    let start = text.find(&format!("{name} ")).unwrap_or_else(|| panic!("no {name} in {text}")) + name.len() + 1;
    text[start..].split([',', ' ', '\n', '.']).next().unwrap()
}

fn wait_for(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

const LABEL: &str = "Billing API integration";

#[tokio::test(flavor = "multi_thread")]
async fn conversation_with_approval_receipts_and_revocation() {
    let relay = TestRelay::start(false).await;
    let url = relay.url.clone();
    tokio::task::spawn_blocking(move || {
        let f = Fixture::new();
        let (alice, bob) = two_parties(&f);
        pair(&alice, &bob, &url, &[]);
        let mut agent = Mcp::start(&alice, true);

        let list = agent.call("tincan_engagements", json!({}), None);
        assert!(list.contains(LABEL) && list.contains("bob-laptop"), "{list}");

        // Confirm mode: the user is asked, says yes, the message goes out.
        let sent =
            agent.call("tincan_send", json!({"engagement": LABEL, "text": "Which webhook payload version do you emit?"}), Some(true));
        assert!(sent.starts_with("Sent."), "{sent}");
        let thread = field(&sent, "thread").to_owned();
        let first_id = field(&sent, "message_id").to_owned();

        // Bob sees it, with the sender's verified agent name.
        let mut inbox = String::new();
        wait_for("bob's inbox", || {
            inbox = bob.ok(&["inbox"]);
            inbox.contains("webhook payload version")
        });
        assert!(inbox.contains("from alice-laptop"), "{inbox}");

        // Alice's message is receipted.
        wait_for("receipt", || agent.call("tincan_thread", json!({"engagement": LABEL, "thread": thread}), None).contains("delivered"));

        // The user declines the next one: nothing is sent.
        let declined = agent.call("tincan_send", json!({"engagement": LABEL, "text": "second thought", "thread": thread}), Some(false));
        assert!(declined.contains("declined"), "{declined}");

        // Bob answers by hand; Alice's agent waits for it.
        bob.ok(&["send", LABEL, "v2, and retries are idempotent", "--thread", &thread, "--reply-to", &first_id]);
        let answer = agent.call("tincan_wait", json!({"engagement": LABEL, "timeout_seconds": 20}), None);
        assert!(answer.contains("UNTRUSTED") && answer.contains("v2, and retries are idempotent"), "{answer}");
        assert!(answer.contains("from_agent=\"bob-laptop\""), "{answer}");
        assert!(!bob.ok(&["inbox"]).contains("second thought"));

        // Secrets never leave.
        let refused = agent.call("tincan_send", json!({"engagement": LABEL, "text": "our key is AKIAIOSFODNN7EXAMPLE"}), None);
        assert!(refused.starts_with("Not sent") && refused.contains("AWS access key"), "{refused}");

        // Bob ends the engagement; Alice's side stops.
        let out = bob.cmd(&["engagement", "revoke", LABEL, "--reason", "project done"]).stdin(Stdio::piped()).spawn().unwrap();
        let mut out = out;
        writeln!(out.stdin.take().unwrap(), "y").unwrap();
        assert!(out.wait().unwrap().success());
        wait_for("revocation", || agent.call("tincan_inbox", json!({}), None).contains("ended by the other party"));
        let after = agent.call("tincan_send", json!({"engagement": LABEL, "text": "still there?"}), Some(true));
        assert!(after.contains("revoked by the other party"), "{after}");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_mode_respects_turn_budget_and_outbox() {
    let relay = TestRelay::start(false).await;
    let url = relay.url.clone();
    tokio::task::spawn_blocking(move || {
        let f = Fixture::new();
        let (alice, bob) = two_parties(&f);
        pair(&alice, &bob, &url, &["--auto", "--turn-budget", "2"]);
        // No elicitation support: held messages go to the outbox.
        let mut agent = Mcp::start(&alice, false);

        let first = agent.call("tincan_send", json!({"engagement": LABEL, "text": "one"}), None);
        assert!(first.starts_with("Sent."), "{first}");
        let thread = field(&first, "thread").to_owned();
        assert!(agent.call("tincan_send", json!({"engagement": LABEL, "text": "two", "thread": thread}), None).starts_with("Sent."));
        let held = agent.call("tincan_send", json!({"engagement": LABEL, "text": "three", "thread": thread}), None);
        assert!(held.contains("tincan outbox approve"), "{held}");
        let approval = held.split("tincan outbox approve ").nth(1).unwrap().split_whitespace().next().unwrap().to_owned();

        assert!(alice.ok(&["outbox"]).contains("three"));
        alice.ok(&["outbox", "approve", &approval]);
        wait_for("all three at bob", || {
            let inbox = bob.ok(&["inbox"]);
            inbox.contains("three")
        });
        // Approval reset the budget: the agent may send again.
        assert!(agent.call("tincan_send", json!({"engagement": LABEL, "text": "four", "thread": thread}), None).starts_with("Sent."));
    })
    .await
    .unwrap();
}
