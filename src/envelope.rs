//! Message envelopes (docs/design.md section 7): what one agent says to the
//! other party inside an engagement, signed by its transport key and chained
//! to its previous envelope.

use crate::agent_key::{self, AgentPublic, AgentSecret};
use crate::tlv::{self, SIGNATURE, Writer};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 3] = b"TCN";
const VERSION: u8 = 1;
const DOMAIN: &str = "tincan/envelope/v1";

const ENGAGEMENT: u8 = 0x01;
const ENGAGEMENT_VERSION: u8 = 0x02;
const MESSAGE_ID: u8 = 0x03;
const SENDER: u8 = 0x04;
const SEQUENCE: u8 = 0x05;
const PREVIOUS: u8 = 0x06;
const PEER_HEAD: u8 = 0x07;
const CREATED_AT: u8 = 0x08;
const KIND: u8 = 0x09;
const THREAD: u8 = 0x0a;
const IN_REPLY_TO: u8 = 0x0b;
const RECIPIENT: u8 = 0x0c;
const BODY: u8 = 0x10;
const KNOWN: [u8; 14] = [
    ENGAGEMENT,
    ENGAGEMENT_VERSION,
    MESSAGE_ID,
    SENDER,
    SEQUENCE,
    PREVIOUS,
    PEER_HEAD,
    CREATED_AT,
    KIND,
    THREAD,
    IN_REPLY_TO,
    RECIPIENT,
    BODY,
    SIGNATURE,
];

/// Largest body v1 carries in one envelope. NIP-44 caps a payload at 64 KiB
/// and the envelope goes through two layers of encryption and base64.
pub const MAX_BODY: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    /// Body: the 32-byte hash of the envelope being acknowledged.
    Receipt,
    /// Body: UTF-8 reason. Ends the engagement.
    Revoke,
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Kind::Text => 1,
            Kind::Receipt => 2,
            Kind::Revoke => 5,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Kind::Text),
            2 => Some(Kind::Receipt),
            5 => Some(Kind::Revoke),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Text => "text",
            Kind::Receipt => "receipt",
            Kind::Revoke => "revoke",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Format(tlv::Error),
    Signature,
    UnknownKind(u8),
    BodyTooLarge(usize),
    Key(agent_key::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Format(e) => write!(f, "envelope: {e}"),
            Error::Signature => f.write_str("envelope signature does not verify"),
            Error::UnknownKind(k) => write!(f, "unknown envelope kind {k}"),
            Error::BodyTooLarge(n) => write!(f, "message body of {n} bytes exceeds {MAX_BODY}"),
            Error::Key(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<tlv::Error> for Error {
    fn from(e: tlv::Error) -> Self {
        Error::Format(e)
    }
}

/// The content of an envelope, before signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    pub engagement: [u8; 16],
    pub engagement_version: u32,
    pub message_id: [u8; 16],
    pub sequence: u64,
    pub previous: [u8; 32],
    pub peer_head: [u8; 32],
    pub created_at_ms: u64,
    pub kind: Kind,
    pub thread: Option<[u8; 16]>,
    pub in_reply_to: Option<[u8; 32]>,
    /// Agent name of the intended recipient; `None` for all of them.
    pub recipient: Option<String>,
    pub body: Vec<u8>,
}

/// A signed, verified envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub draft: Draft,
    pub sender: AgentPublic,
    /// The full encoded envelope, signature included.
    pub bytes: Vec<u8>,
}

pub fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

impl Envelope {
    pub fn sign(draft: Draft, key: &AgentSecret) -> Result<Self, Error> {
        if draft.body.len() > MAX_BODY {
            return Err(Error::BodyTooLarge(draft.body.len()));
        }
        let sender = key.public();
        let mut w = Writer::new(MAGIC, VERSION);
        w.field(ENGAGEMENT, &draft.engagement)?
            .field(ENGAGEMENT_VERSION, &draft.engagement_version.to_be_bytes())?
            .field(MESSAGE_ID, &draft.message_id)?
            .field(SENDER, sender.as_bytes())?
            .u64(SEQUENCE, draft.sequence)?
            .field(PREVIOUS, &draft.previous)?
            .field(PEER_HEAD, &draft.peer_head)?
            .u64(CREATED_AT, draft.created_at_ms)?
            .field(KIND, &[draft.kind.code()])?;
        if let Some(thread) = &draft.thread {
            w.field(THREAD, thread)?;
        }
        if let Some(reply) = &draft.in_reply_to {
            w.field(IN_REPLY_TO, reply)?;
        }
        if let Some(recipient) = &draft.recipient {
            w.field(RECIPIENT, recipient.as_bytes())?;
        }
        w.field(BODY, &draft.body)?;
        let signature = key.sign(DOMAIN, w.bytes()).map_err(Error::Key)?;
        w.field(SIGNATURE, &signature)?;
        Ok(Self { draft, sender, bytes: w.finish() })
    }

    /// Decodes and checks the signature against the sender key it names.
    /// Whether that sender belongs to the engagement is the caller's check.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let f = tlv::parse(bytes, MAGIC, VERSION, &KNOWN)?;
        let sender = AgentPublic::from_bytes(&f.fixed(SENDER)?).map_err(Error::Key)?;
        let signature: [u8; 64] = f.fixed(SIGNATURE)?;
        sender.verify(DOMAIN, &bytes[..f.signed_len()], &signature).map_err(|_| Error::Signature)?;
        let code = f.fixed::<1>(KIND)?[0];
        let kind = Kind::from_code(code).ok_or(Error::UnknownKind(code))?;
        let body = f.require(BODY)?.to_vec();
        if body.len() > MAX_BODY {
            return Err(Error::BodyTooLarge(body.len()));
        }
        let recipient = match f.get(RECIPIENT) {
            Some(r) => Some(std::str::from_utf8(r).map_err(|_| tlv::Error::BadField(RECIPIENT))?.to_owned()),
            None => None,
        };
        let draft = Draft {
            engagement: f.fixed(ENGAGEMENT)?,
            engagement_version: u32::from_be_bytes(f.fixed(ENGAGEMENT_VERSION)?),
            message_id: f.fixed(MESSAGE_ID)?,
            sequence: f.u64(SEQUENCE)?,
            previous: f.fixed(PREVIOUS)?,
            peer_head: f.fixed(PEER_HEAD)?,
            created_at_ms: f.u64(CREATED_AT)?,
            kind,
            thread: f.get(THREAD).map(|_| f.fixed(THREAD)).transpose()?,
            in_reply_to: f.get(IN_REPLY_TO).map(|_| f.fixed(IN_REPLY_TO)).transpose()?,
            recipient,
            body,
        };
        Ok(Self { draft, sender, bytes: bytes.to_vec() })
    }

    pub fn hash(&self) -> [u8; 32] {
        hash(&self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> Draft {
        Draft {
            engagement: [1; 16],
            engagement_version: 1,
            message_id: [2; 16],
            sequence: 1,
            previous: [0; 32],
            peer_head: [0; 32],
            created_at_ms: 1_700_000_000_000,
            kind: Kind::Text,
            thread: Some([3; 16]),
            in_reply_to: None,
            recipient: None,
            body: b"which payload version do you emit?".to_vec(),
        }
    }

    #[test]
    fn round_trip() {
        let key = AgentSecret::generate().unwrap();
        let env = Envelope::sign(draft(), &key).unwrap();
        let parsed = Envelope::parse(&env.bytes).unwrap();
        assert_eq!(parsed, env);
        assert_eq!(parsed.sender, key.public());
        let mut d = draft();
        d.thread = None;
        d.in_reply_to = Some([9; 32]);
        d.recipient = Some("build-codex".into());
        d.kind = Kind::Receipt;
        let env = Envelope::sign(d.clone(), &key).unwrap();
        assert_eq!(Envelope::parse(&env.bytes).unwrap().draft, d);
    }

    #[test]
    fn every_signed_byte_is_covered() {
        let key = AgentSecret::generate().unwrap();
        let env = Envelope::sign(draft(), &key).unwrap();
        for i in 4..env.bytes.len() {
            let mut bad = env.bytes.clone();
            bad[i] ^= 0x01;
            assert!(Envelope::parse(&bad).is_err(), "byte {i}");
        }
    }

    #[test]
    fn body_limit() {
        let key = AgentSecret::generate().unwrap();
        let mut d = draft();
        d.body = vec![b'x'; MAX_BODY + 1];
        assert_eq!(Envelope::sign(d, &key).unwrap_err(), Error::BodyTooLarge(MAX_BODY + 1));
    }
}
