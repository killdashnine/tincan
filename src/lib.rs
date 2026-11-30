//! tincan: signed agreements and end-to-end encrypted messaging between the
//! agents of different people. See `docs/design.md`.

pub mod agent_key;
pub mod base64;
pub mod cert;
pub mod daemon;
pub mod engagement;
pub mod envelope;
pub mod guard;
pub mod hex;
pub mod ipc;
pub mod mcp;
pub mod messaging;
pub mod nip44;
pub mod nostr;
pub mod pairing;
pub mod ssh;
pub mod store;
pub mod tlv;
pub mod transcript;
pub mod transport;
