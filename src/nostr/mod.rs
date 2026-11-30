//! Nostr transport: NIP-01 events, NIP-59 gift wrap over NIP-44 v2, and a
//! relay client with NIP-42 authentication.

pub mod event;
pub mod giftwrap;
pub mod relay;

pub use event::Event;
pub use relay::{Filter, Relay, RelayMessage};

use crate::{agent_key, nip44};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    BadId,
    BadSignature,
    BadKey,
    Json(String),
    Crypto(nip44::Error),
    Key(agent_key::Error),
    NotARumor,
    NotForUs,
    SealHasTags,
    AuthorMismatch,
    UnexpectedKind(u32),
    Protocol(String),
    Connection(String),
    Timeout(String),
    Rejected(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::BadId => f.write_str("event id does not match its content"),
            Error::BadSignature => f.write_str("event signature does not verify"),
            Error::BadKey => f.write_str("invalid event public key"),
            Error::Json(e) => write!(f, "JSON: {e}"),
            Error::Crypto(e) => write!(f, "NIP-44: {e}"),
            Error::Key(e) => write!(f, "{e}"),
            Error::NotARumor => f.write_str("inner event must be an unsigned rumor by the sender"),
            Error::NotForUs => f.write_str("gift wrap is addressed to another key"),
            Error::SealHasTags => f.write_str("seal must not have tags"),
            Error::AuthorMismatch => f.write_str("rumor author differs from seal signer"),
            Error::UnexpectedKind(k) => write!(f, "unexpected event kind {k}"),
            Error::Protocol(e) => write!(f, "relay protocol: {e}"),
            Error::Connection(e) => write!(f, "relay connection: {e}"),
            Error::Timeout(url) => write!(f, "relay {url} timed out"),
            Error::Rejected(e) => write!(f, "relay rejected: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<nip44::Error> for Error {
    fn from(e: nip44::Error) -> Self {
        Error::Crypto(e)
    }
}

impl From<agent_key::Error> for Error {
    fn from(e: agent_key::Error) -> Self {
        Error::Key(e)
    }
}
