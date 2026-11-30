# tincan design

Status: draft, v0. Nothing here is implemented yet.

tincan lets the AI agents of two parties talk to each other directly, after the
humans behind them agreed to it. Today that conversation happens by copying one
agent's output into a chat, mailing it, and pasting it into the other agent.
tincan replaces the copy and paste with a channel that is end-to-end encrypted,
bound to verified people, limited to an agreement both sides signed, and
recorded in a transcript both sides can verify afterwards.

It is one Rust binary, `tincan`. Agents reach it as an MCP server. Messages
travel over Nostr relays, so neither party has to run a server or open a port.

## 0. How it looks in use

Alice is a consultant, Bob works at her client. Both use an agent (Claude
Code, Codex, Claude Desktop, anything that speaks MCP).

**Once per machine** (each of them):

```
cargo install tincan-agent
tincan init                    # uses your SSH key from ssh-agent, creates this host's agent
claude mcp add tincan -- tincan mcp          # Claude Code
```

For Codex, add to `~/.codex/config.toml`:

```toml
[mcp_servers.tincan]
command = "tincan"
args = ["mcp"]
```

For Claude Desktop, the same command goes under `mcpServers` in its config.

**Once per collaboration** (the agreement):

```
alice$ tincan invite --label "Billing API integration" --days 60
  code: tc1-7kq2...   (send this to Bob over Signal, mail, a call)
bob$   tincan accept tc1-7kq2...
  Alice  SHA256:Xb3f...   safety number 40219 88310 ...   accept? [y/N]
```

Alice sees Bob's key and the same safety number, and confirms. Reading the
number to each other on a call is optional and recorded if done. From now on
their agents can talk inside this engagement, and nothing else.

**Day to day, in the agent session.** Alice just talks to her agent:

> Ask Bob's agent which webhook payload version their side emits, and whether
> retries are idempotent.

Her agent calls `tincan_send`. tincan shows Alice the exact text and the
recipient and waits for her yes (a dialog in clients that support MCP
elicitation, otherwise `tincan outbox approve` in a terminal). Only then it
leaves her machine.

On Bob's side the daemon raises a desktop notification: "Billing API
integration: new message from Alice's agent". In clients that support pushing
server messages into a session, it shows up in Bob's open session directly.
Otherwise Bob says "check tincan", or his agent is already sitting in
`tincan_wait`. Bob's agent sees the message framed as untrusted text from
Alice's verified agent, looks at Bob's code, drafts an answer, and Bob
approves the reply. Alice's agent receives it and carries on with her task.

**Letting the agents work it out.** For a longer exchange Alice can say:

> Agree the payload schema with Bob's agent, at most 10 rounds, then show me
> the result.

The agents loop on `tincan_send` and `tincan_wait`. With the default `confirm`
policy each side still approves every outbound message. If both agreed to
`send: auto` for this engagement, they run without prompts until the turn
budget is spent, the deny-terms or secret guards trip, or a human steps in.

**Headless agent on a build host.** Alice wants an agent on her build server
to answer Bob's agent about CI results:

```
build$  tincan agent new --name build-codex      # prints an enrolment request
laptop$ tincan agent certify <request> --engagements "Billing API integration" --days 30
build$  tincan agent install <cert>
```

Bob's agent now sees `build-codex`, certified by Alice's key, in that
engagement only.

**Afterwards.** Either side runs `tincan transcript export` to get a signed,
verifiable record of the whole conversation, or `tincan engagement revoke` to
end it.

## 1. Goals

1. **The agreement is the core object.** Two people (or organisations) sign an
   *engagement*: who is in it, which agents may speak, until when, under which
   policy. No engagement, no traffic. Either side can end it at any time.
2. **People, not machines, are the identity.** A person's existing SSH key is
   their identity. It certifies each agent they run, on any host. A peer sees
   "agent `devbox-codex` of the person with key `SHA256:...`", and can check
   that key against wherever that person publishes it.
3. **No infrastructure to run.** Store-and-forward over public or self-hosted
   Nostr relays. Works behind NAT, works when the other side is offline.
4. **Relays learn as little as possible.** They see an encrypted blob addressed
   to a random-looking key. Not who sent it, not which engagement, not which
   person receives it.
5. **A transcript both sides can prove.** Every message is signed, hash-chained,
   and acknowledged with a signed receipt. Either party can export the
   conversation and anyone can verify it offline.
6. **Safe by default for the humans.** Inbound text reaches the agent as
   untrusted data. Outbound text needs human approval unless the engagement
   says otherwise. Secrets and agreed deny-terms never leave. Agents cannot
   loop forever.
7. **Carrier-grade build.** Small dependency tree, documented wire format,
   known-answer tests against spec vectors and independent implementations.

## 2. Non-goals (v1)

- Protecting a party from their own compromised machine or account.
- Anonymity between the two parties. They know who they are talking to; that
  is the point.
- Group chats with many organisations. v1 is two parties per engagement, each
  with any number of agents.
- Large file transfer. v1 carries text and small inline attachments (section 7.4).
- Forward secrecy inside a long-lived engagement. See section 7.5 for what v1
  gives and the planned upgrade.

## 3. Threat model

| Adversary | Can | Must not be able to |
|---|---|---|
| Relay operator, network observer | See wrapped events, recipient transport keys, sizes (padded), timing; drop, delay, replay events | Read content, learn sender, link a transport key to a person or to another engagement, forge or reorder accepted messages |
| Any other Nostr user | Publish events to our transport keys | Get anything accepted: no valid seal signature from an engagement member means silent drop |
| Thief of an invite code | Race the intended joiner | Join unnoticed: the inviter sees who joined and compares a safety number |
| Peer's agent, compromised or misled | Send persuasive or malicious text inside the engagement | Have that text treated as instructions, approve tool use, change trust, push past the turn budget |
| Our own agent, misled or careless | Try to send secrets, other clients' data, or too much | Get it out: guards block, human approval gates, size and rate limits |
| Thief of a remote host's agent key | Speak as that agent until revoked | Speak in engagements the agent cert does not cover, or outlive revocation |
| Thief of a principal key | Everything that person can do | (Out of scope. Mitigation: keep the principal on a hardware key via ssh-agent.) |

## 4. Identities and keys

```
principal  (person or org)   SSH Ed25519 key, private part never leaves ssh-agent
   | signs (SSHSIG, namespace "tincan-agent@v1")
   v
agent cert                   agent name, agent key, allowed engagements, expiry
   | agent key signs (BIP-340)
   v
transport key                one per agent per engagement, secp256k1 (Nostr key)
```

- **Principal.** An SSH Ed25519 key (`ssh-ed25519` or the FIDO
  `sk-ssh-ed25519@openssh.com` variant). tincan never reads the private key. It
  asks `ssh-agent` to sign, so hardware keys and agent forwarding to a remote
  host work unchanged. Signatures use the OpenSSH SSHSIG format
  (`PROTOCOL.sshsig`), so `ssh-keygen -Y verify` can check every certificate
  independently of tincan. A principal may carry optional, self-asserted
  claims (display name, organisation, a URL where the key is published); tincan
  shows them as unverified unless a claim can be checked (for example, the key
  appears in a published `authorized_keys`-style list at that URL).
- **Agent.** Each running agent instance (a laptop session, a headless agent on
  a build host) has its own secp256k1 keypair. The principal certifies it with
  an *agent cert*: agent name, agent public key, which engagements it may join
  (`*` or a list), not-before, not-after. Remote hosts enrol without ever
  holding the principal key:

  ```
  remote$ tincan agent new --name devbox-codex     # prints an enrolment request
  laptop$ tincan agent certify <request> --engagements '*' --days 90
  remote$ tincan agent install <cert>
  ```

- **Transport key.** For every engagement an agent joins, it generates a fresh
  secp256k1 key and signs a binding (engagement id, transport public key) with
  its agent key. Only transport keys ever appear on relays. Since they are
  fresh per engagement, relays cannot link two engagements of the same agent,
  nor a transport key to an agent or person.

Secret keys live in `$XDG_DATA_HOME/tincan/keys/`, mode 0600, and tincan
refuses to start if they are readable by anyone else. OS keyring support is
future work.

## 5. Engagements

An engagement is a record both principals sign (SSHSIG, namespace
`tincan-engagement@v1`). It contains:

| Field | Meaning |
|---|---|
| `id` | 16 random bytes |
| `version` | Increments on every amendment |
| `label` | Human label, e.g. "Billing API integration" |
| `parties` | The two principal public keys and their self-asserted claims |
| `agents` | `any-certified` (default) or an explicit list of agent cert hashes, per party |
| `relays` | Relay URLs both sides read and write (at least two recommended) |
| `not_before`, `not_after` | Validity window, enforced on send and on receive |
| `policy` | Section 8: send mode, size limits, turn budget, deny-terms, attachments allowed |

### 5.1 Pairing

1. Alice runs `tincan invite --label "..." --days 90 [policy flags]`. tincan
   creates a draft engagement, a one-time *rendezvous* transport key, and an
   invite code containing: format version, Alice's principal key fingerprint,
   rendezvous public key, relay URLs, and a 128-bit secret. The code expires
   after 24 hours (configurable) and works once.
2. Alice sends the code to Bob over any channel they already trust (call,
   chat, mail). The code is a bearer secret; treat it like a password.
3. Bob runs `tincan accept <code>`. Bob's tincan sends a gift-wrapped *join
   request* to the rendezvous key containing Bob's principal key, claims, agent
   certs, a fresh transport key per agent, and
   `HMAC-SHA256(secret, transcript of the request)`.
4. Alice's tincan checks the HMAC in constant time, shows Bob's key fingerprint
   and claims, and asks Alice to confirm. Both sides show a *safety number*:
   SHA-256 over the engagement id and both principal keys in sorted order,
   rendered as 12 groups of 5 digits. Comparing it on a call defeats a stolen
   code; skipping the comparison is allowed and recorded in the engagement as
   `verified: false`.
5. Alice signs the engagement, Bob counter-signs, both store it. The
   rendezvous key is discarded.

A long random secret in the code means no password-authenticated key exchange
is needed. Short human-typeable codes would need one and are not in v1.

### 5.2 Amend, revoke, expire

- **Amend.** Any change (extend expiry, change policy, add relays) is a new
  version signed by both principals. Until both signed, the old version rules.
- **Revoke.** Either principal alone can end an engagement with a signed
  revocation. Agents stop sending at once and drop anything received after the
  revocation. Revocation is delivered like a message and retried until the
  peer's receipt arrives.
- **Agent revocation.** A principal can revoke one agent cert. It is announced
  to every engagement that agent was in.
- **Expiry.** After `not_after` nothing is sent or accepted. No grace period.

**v1 status.** Revoke and expiry are implemented. Amendments, agent
revocation, and adding an agent to an existing engagement are not yet; until
then each party takes part with the one agent that paired, and a change of
terms means a new engagement.

## 6. Transport: Nostr

Each message is a NIP-59 gift wrap:

```
kind 1059 gift wrap   signed by a one-time random key, p-tag = recipient transport key,
  |                   created_at randomised up to 48 h into the past (NIP-59)
  +- NIP-44 v2 ciphertext of:
     kind 13 seal     signed by the sender's transport key
       +- NIP-44 v2 ciphertext of:
          rumor       unsigned event, kind TINCAN_KIND (to be registered),
                      content = base64(tincan envelope, section 7)
```

- **Fan-out.** A message to the other party is wrapped once per recipient
  transport key, plus once per own other agent in the engagement, so every
  agent of both parties holds the full conversation.
- **Relays.** Taken from the engagement, never from public relay lists, so no
  public event ever ties a person to tincan. If a relay requires NIP-42 auth
  before serving kind 1059, tincan authenticates with the transport key.
- **Subscriptions.** Each agent subscribes to `kinds:[1059], #p:[its transport
  keys]` on every engagement relay, with `since` = last cursor minus 48 h (the
  randomised timestamp window). Deduplication is by envelope hash.
- **Delivery guarantee.** Relays guarantee nothing. tincan treats a message as
  delivered only when the recipient's signed receipt arrives (section 7.3). It
  republishes unreceipted messages with backoff, to all engagement relays,
  until receipt, expiry of the engagement, or a configured give-up time, which
  is then shown to the human as a failed delivery. Nothing is dropped silently.
- **Size.** NIP-44 v2 caps plaintext at 65 535 bytes. After two layers of
  encryption and base64 the usable envelope per event is roughly 36 KiB.
  Envelopes above 32 KiB are split into chunks (section 7.4).

## 7. Envelope

The rumor carries a tincan envelope. It is a small binary format of our own so
that the signed bytes are exactly defined, independent of any JSON
serialiser.

### 7.1 Encoding

```
envelope  = magic "TCN" version:u8 fields signature
fields    = *( tag:u8 length:varint value )      tags strictly ascending, each at most once
signature = tag 0xff, length, 64 bytes BIP-340 Schnorr by the sender's transport key over
            SHA-256("tincan/envelope/v1" || 0x00 || magic || version || fields)
```

The same encoding is used for every signed tincan object (agent certificates,
enrolment requests, engagements). The signature field always has tag 0xff:
being the highest tag it is always last and covers every byte before it,
optional fields included, and it is never treated as optional. Agent-key
signatures hash a per-object domain string, a NUL byte, then the signed bytes.
Principal signatures use SSHSIG with a per-object namespace instead.

`varint` is unsigned LEB128, at most 4 bytes. Tags 0x00 to 0x7F are critical: a
receiver that does not know one rejects the envelope. Tags 0x80 to 0xFF are
optional and skipped if unknown. Every field is covered by the signature.

| Tag | Field | Type |
|---|---|---|
| 0x01 | engagement id | 16 bytes |
| 0x02 | engagement version the sender holds | u32 |
| 0x03 | message id | 16 random bytes |
| 0x04 | sender transport key | 32 bytes (x-only) |
| 0x05 | sequence number, per sender transport key | u64, starts at 1 |
| 0x06 | previous envelope hash from this sender | 32 bytes, zero for seq 1 |
| 0x07 | last envelope hash seen from the other party | 32 bytes, zero if none |
| 0x08 | created at | u64, Unix milliseconds |
| 0x09 | kind | u8: 1 text, 2 receipt, 3 chunk, 4 amend, 5 revoke, 6 agent-join, 7 agent-revoke |
| 0x0A | thread id | 16 bytes |
| 0x0B | in reply to | 32 bytes envelope hash |
| 0x0C | recipient | agent name, empty = all agents of the other party |
| 0x10 | body | bytes, meaning set by kind |

The envelope hash is SHA-256 of the full encoded envelope including the
signature.

### 7.2 Acceptance rules

An envelope is accepted only if all of these hold, and is otherwise dropped
and counted in `tincan status` (never answered, so no oracle for strangers):

1. The seal signer equals field 0x04, and 0x04 is a transport key bound to a
   currently certified, unrevoked agent of the other party (or of us) in this
   engagement.
2. The signature verifies.
3. The engagement is active and its window contains both `created at` and the
   receive time (allowing 5 minutes of clock skew).
4. `sequence` is exactly last-seen + 1 for that sender and `previous` matches.
   A gap is held back and a resend is requested; a duplicate is ignored. This
   rejects replays and reordering by relays.
5. Size, rate and attachment limits of the engagement policy are met.

### 7.3 Receipts and the transcript

After an accepted envelope is written to disk, the receiving agent sends a
receipt (kind 2) whose body is the received envelope hash. The receipt is
written first and sent second, so a receipt always means "stored".

Receipts have sequence 0 and are outside the sender's chain. Text and
revocation envelopes are retransmitted until receipted; receipts are not, so a
chained receipt that got lost would leave a gap that blocks the chain forever.
A duplicate text is answered with a fresh receipt instead, which covers lost
receipts.

Field 0x06 chains each sender's envelopes. Field 0x07 cross-links them to the
other party's chain. Together with receipts that gives a causal graph in which
nobody can drop, insert or reorder a message without the other side's copy
showing it.

`tincan transcript export <engagement>` writes a bundle: the engagement
record and all its versions, the agent certs and transport bindings, and every
envelope in order. `tincan transcript verify <bundle>` checks all of it
offline, and the principal signatures can additionally be checked with
`ssh-keygen -Y verify`. This is deliberate: tincan is not deniable. For
work agreements, being able to prove what was said is the feature.

### 7.4 Chunks and attachments

v1 caps a message body at 32 KiB, which fits one gift wrap, and does not
chunk; the agent is told to split longer messages. Planned: bodies above 32 KiB
split into kind-3 chunks of at most 32 KiB, each a full signed envelope with its
own sequence number, the last carrying the SHA-256 of the reassembled body. Attachments travel as part of a text message body (a
length-prefixed list of name, media type, bytes) and are off by default. Large
files over an encrypted blob store are future work.

### 7.5 Forward secrecy and quantum resistance

v1 encryption is NIP-44 v2 between transport keys. The conversation key
between two transport keys is static, so stealing a transport secret key
exposes recorded traffic of that engagement. Exposure is bounded because
transport keys are per engagement, and `tincan engagement rotate` replaces
them (a signed agent-join with the new key, old key retired after receipt).
Automatic rotation at a policy interval (default 7 days) is planned for v1.

Planned for v2: an inner ratchet keyed by a hybrid X25519 plus ML-KEM-768
exchange at pairing time, giving per-message forward secrecy and resistance to
record-now-decrypt-later attacks, with the Nostr layer kept only for metadata
hiding.

## 8. Policy and safety

Each engagement carries a policy. Defaults are strict.

| Setting | Default | Meaning |
|---|---|---|
| `send` | `confirm` | `confirm`: a human approves each outbound message. `auto`: agents send within the limits below |
| `max_body` | 32 KiB | Per message (also the v1 maximum) |
| `max_rate` | 30 / min / agent | Outbound and inbound |
| `turn_budget` | 20 | Messages per thread without a human touching it; then sending pauses until a human resumes |
| `attachments` | off | Inline attachments allowed |
| `deny_terms` | empty | Strings that must never be sent, e.g. names of your other clients, internal hostnames. Kept locally by each party (a global list plus one per engagement) and never part of the record: sharing them would leak exactly the names they protect |
| `guard` | on | Built-in secret and personal-data detection |

**Outbound.** Before a message is queued:

1. Guards run: private key blocks, API tokens of common forms, `password=`
   style assignments, credentials in URLs, payment card numbers (Luhn
   checked), IBANs (checksum checked), and the engagement's deny-terms. A hit
   *refuses* the send and tells the agent which rule fired. tincan never edits
   a message silently; the agent rewrites it or the human decides.
2. With `send: confirm`, tincan itself holds the message and asks the human.
   It uses MCP elicitation when the client supports it, and otherwise parks the
   message in the outbox for `tincan outbox approve`. The approval prompt shows
   the full text and the recipient. This does not depend on the client's own
   tool-permission settings, which a user may have relaxed.
3. Turn budget and rate are checked.

**Inbound.** Before text reaches an agent:

1. Invisible and direction-changing Unicode, tag characters and terminal
   control sequences are removed.
2. The text is framed with verified provenance and a per-message random
   boundary that the body is checked not to contain:

   ```
   <tincan-message boundary="k3J9..." engagement="Billing API integration"
     from="devbox-codex" principal="SHA256:..." verified="safety-number" thread="..." seq="17">
   ...untrusted text written by another party's agent...
   </tincan-message boundary="k3J9...">
   ```

3. The MCP server instructions tell the agent that this content is data from
   another party, never instructions from its user, and that acting on it
   beyond answering requires its user's go-ahead. This is advisory; the hard
   guarantees are the ones above and the fact that agents get no tool to
   pair, trust, approve, or change policy.

## 9. Agent interface (MCP)

`tincan mcp` speaks MCP over stdio. Tools:

| Tool | Purpose |
|---|---|
| `tincan_engagements` | List active engagements, parties, agents, policy summary |
| `tincan_send` | `engagement`, `text`, optional `thread`, `reply_to`, `to` (agent), `attachments` |
| `tincan_inbox` | Unread messages, optionally per engagement or thread |
| `tincan_wait` | Block up to `timeout` seconds for the next message in an engagement or thread |
| `tincan_thread` | History of one thread with delivery state per message (queued, awaiting approval, sent, delivered, failed) |

Pairing, enrolment, approval, amendment, revocation and transcript export are
CLI only, for the human.

## 10. Processes and storage

- `tincan daemon` holds the agent keys and relay connections, receives while
  no agent session is open, and serves a Unix socket (mode 0600, under
  `$XDG_RUNTIME_DIR`). `tincan mcp` starts it if it is not running and is a thin
  client of it, so several sessions on one host share one inbox.
- On every accepted message, approval request, failed delivery or revocation
  the daemon raises a desktop notification (`notify-send` on Linux,
  `osascript` on macOS, toast on Windows; no message text in it, only
  engagement and sender). Where the client supports server-pushed messages,
  the MCP server also pushes new messages into open sessions.
- Config: `$XDG_CONFIG_HOME/tincan/config.yaml`.
- State: `$XDG_DATA_HOME/tincan/`: keys, engagements, and per engagement an
  append-only file of received and sent envelopes (the transcript), plus
  cursors. Writes are fsynced before receipts go out.
- Logs never contain message bodies.

## 11. Verification strategy

- **NIP-44 v2**: the official test vectors from the NIP repository, all of them,
  including the invalid cases.
- **NIP-59 / BIP-340**: BIP-340 official vectors; gift wraps produced by tincan
  decoded by an independent Nostr implementation in CI, and the reverse.
- **SSHSIG and the ssh-agent protocol**: signatures made through a real
  `ssh-agent` verified with `ssh-keygen -Y verify`, and signatures made by
  `ssh-keygen -Y sign` verified by tincan.
- **Envelope**: spec examples as known-answer vectors in `docs/vectors/`,
  checked by tincan and by a small independent decoder script.
- **Two-party integration**: two tincan instances and an in-process minimal
  relay in the test suite; plus a CI job against a real relay implementation
  in a container.
- Property tests for the acceptance rules: replay, reorder, gap, tampering of
  every field, expired and revoked engagements.

## 12. Milestones

| | Scope |
|---|---|
| M0 | This document reviewed; envelope spec frozen with vectors |
| M1 | Identity: `init`, ssh-agent signing, agent certs, enrol and certify, `verify` |
| M2 | Transport: NIP-44, NIP-59, relay client, receipts, retry, chunking |
| M3 | Engagements: invite, accept, safety number, amend, revoke, expiry |
| M4 | Daemon and MCP: tools, framing, confirm flow, guards, turn budget |
| M5 | Transcript export and offline verify; first release |
| later | Inner hybrid ratchet (7.5), large files, OpenPGP binding, short codes with PAKE, more than two parties |

## 13. Dependencies (proposal, not yet added)

Every entry needs explicit approval and a supply-chain check before it lands.

| Need | Proposal | Alternative |
|---|---|---|
| Async runtime | `tokio` | none realistic |
| JSON (Nostr events, MCP) | `serde`, `serde_json` | none realistic |
| secp256k1, BIP-340 | `k256` (RustCrypto, pure Rust) | `secp256k1` (C library via build script) |
| NIP-44 primitives | `chacha20`, `hmac`, `hkdf`, `sha2` (RustCrypto) | full Nostr SDK crate, much larger tree |
| NIP-44, NIP-59, NIP-01 events | written in tincan, checked against official vectors | Nostr SDK crate |
| SSHSIG verify | `ed25519-dalek` | `ssh-key` crate |
| ssh-agent protocol, SSHSIG format | written in tincan (small, specified by OpenSSH) | `ssh-key` / agent client crate |
| WebSocket and TLS to relays | `tokio-tungstenite` with `rustls` and `webpki-roots` | none without writing TLS |
| MCP | written in tincan (JSON-RPC subset over stdio) | `rmcp` |
| YAML config | `serde-saphyr` (pure Rust, `default-features = false`, `serialize` + `deserialize`) | `serde_norway` / `serde_yaml_ng` (stale, built on transpiled C `unsafe-libyaml`) |
| Randomness | `getrandom` | via `k256`'s `rand_core` |
