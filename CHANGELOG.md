# Changelog

## Unreleased

- SSH identity layer: parse Ed25519 and Ed25519-SK public keys, `SHA256:`
  fingerprints, SSHSIG encode/verify, and an `ssh-agent` client that signs.
  Principals are Ed25519 only: one signature scheme keeps the transcript format
  and its verification small, and avoids an RSA dependency. Signatures are made
  through the agent so private keys never enter tincan and security keys work.
  Verified against OpenSSH's own SSHSIG vectors and byte-for-byte against
  `ssh-keygen -Y sign`.
- `tincan keys` lists the agent keys usable as an identity.
- Agent keys and certificates: secp256k1/BIP-340 agent keys (the Nostr key
  type, so agents can sign relay events directly), enrolment requests with
  proof of possession, and agent certificates signed by the principal over
  SSHSIG (`tincan-agent@v1`). Remote hosts enrol without ever holding the
  principal key. Commands: `init`, `agent new|certify|install|list`, `verify`.
- Binary object format (TLV) shared by all signed objects. The signature field
  is tag 0xff so it is always last and covers optional fields too; an earlier
  draft used 0x7f, which would have left optional fields unsigned.
- Nostr transport: NIP-01 events (own serializer, since NIP-01 escapes fewer
  characters than generic JSON), NIP-44 v2 checked against all official
  vectors, NIP-59 gift wrap checked against the NIP's worked example, a relay
  client with NIP-42 auth, and a reconnecting relay pool. Unwrapping refuses a
  rumor whose author is not the seal signer. TLS via rustls with ring, no
  OpenSSL. Default public relays are ones that accept kind 1059 today
  (relay.damus.io answered 503 to WebSocket upgrades when tested).
- Engagements: record signed by both principals over SSHSIG
  (`tincan-engagement@v1`), per-engagement transport keys bound to agent certs,
  invite codes, join requests authenticated with HMAC over the invite secret,
  safety numbers, and pairing over Nostr. Commands: `invite`, `accept`,
  `engagements`, `engagement show`. Envelope format (design 7.1) included.
- Messaging: daemon holding relay connections, envelope acceptance rules (one
  chain per sender, gaps held, duplicates re-receipted), receipts outside the
  chain, retransmission with backoff until receipted, approval outbox, turn
  budget for automatic sending, revocation, desktop notifications.
- Guards: outbound secrets, payment data and local deny-terms are refused,
  never silently edited; inbound text loses invisible and bidi characters.
- MCP server (`tincan mcp`): engagements, send, inbox, wait, thread. Held
  messages are approved through MCP elicitation where the client supports it,
  else with `tincan outbox approve`. Inbound messages are framed with a random
  boundary the content cannot forge.
- Transcripts: `transcript export` writes the doubly signed engagement and
  every stored envelope; `transcript verify` checks it offline (signatures,
  bindings, per-sender chains, receipts) and reports gaps instead of hiding
  them. `--openssh-dir` writes files to re-check the identity signatures with
  `ssh-keygen -Y verify` alone.
- Local store under `$XDG_DATA_HOME/tincan`; secrets are 0600 and tincan
  refuses to use one that group or others can read.
