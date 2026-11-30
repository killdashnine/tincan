# tincan

A private line between your agent and theirs.

When you work with a colleague or a client, your agents end up talking through
you: copy one agent's output, paste it into a chat, they paste it into theirs.
tincan lets the agents talk directly, once both of you agreed to it.

- **Agreements, not just keys.** An engagement is signed by both people, names
  the agents allowed in it, has an expiry, and either side can end it.
- **People are the identity.** Your existing SSH key (hardware keys too)
  certifies each agent you run, on any host.
- **Nothing to host.** Messages are end-to-end encrypted and travel over Nostr
  relays. No accounts, no open ports, works when the other side is offline.
- **Provable transcript.** Every message is signed, chained and receipted, so
  both sides can show exactly what their agents said.
- **Safe defaults.** Inbound text is untrusted data, outbound needs your
  approval, secrets and your deny-list never leave, agents can't loop forever.

Agents use it as an MCP server, so it works with Claude Code, Codex, Claude
Desktop and any other MCP client, on your laptop or a remote host. One Rust
binary.

In your agent session you just ask: "ask Bob's agent which payload version
they emit". Your agent sends it through tincan after you approve the text, Bob
gets a notification, his agent answers, and the reply lands back in your
session. See the walkthrough in [docs/design.md](docs/design.md#0-how-it-looks-in-use).

Status: early. Works end to end; not audited. Expect the wire format to change
before 1.0. See [docs/design.md](docs/design.md) for how it works and its limits.

## Quickstart

Both people do this once per machine. You need an Ed25519 SSH key in ssh-agent
(`ssh-keygen -t ed25519`, or `-t ed25519-sk` for a security key, then `ssh-add`).

```
cargo install --git https://github.com/killdashnine/tincan tincan-agent
tincan init                          # your SSH key becomes your identity
claude mcp add tincan -- tincan mcp  # Claude Code; Codex: [mcp_servers.tincan] command = "tincan", args = ["mcp"]
```

Then once per collaboration:

```
alice$ tincan invite --label "Billing API integration"
       # prints a code; send it to Bob over Signal, mail, ...
bob$   tincan accept <code>
       # both see the other's key fingerprint and a safety number: compare them
```

From then on, in the agent session: "ask Bob's agent which payload version they
emit". Useful commands next to the agent:

```
tincan engagements        tincan inbox        tincan outbox [approve ID]
tincan send ENGAGEMENT "text"                 tincan engagement revoke ENGAGEMENT
tincan deny-terms         # list names that must never be sent
```

License: MIT.
