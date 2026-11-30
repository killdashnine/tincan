//! Agent enrolment requests and agent certificates (docs/design.md section 4).
//!
//! A host that wants to run an agent creates a key and an *enrolment request*
//! proving it holds that key. The person's principal SSH key (through
//! ssh-agent, on whatever machine holds it) turns the request into an *agent
//! certificate*. Both travel as one line of text so they can be copied
//! between terminals.

use crate::agent_key::{self, AgentPublic, AgentSecret};
use crate::base64;
use crate::ssh::agent::{Agent, AgentError};
use crate::ssh::{self, PublicKey, Signature};
use crate::tlv::{self, SIGNATURE, Writer};

/// SSHSIG namespace of agent certificates.
pub const CERT_NAMESPACE: &str = "tincan-agent@v1";
const ENROL_DOMAIN: &str = "tincan/enrol/v1";

const ENROL_MAGIC: &[u8; 3] = b"TCE";
const CERT_MAGIC: &[u8; 3] = b"TCC";
const VERSION: u8 = 1;
const ENROL_PREFIX: &str = "tincan-enrol:";
const CERT_PREFIX: &str = "tincan-cert:";

const ENROL_NAME: u8 = 0x01;
const ENROL_KEY: u8 = 0x02;

const CERT_SERIAL: u8 = 0x01;
const CERT_NAME: u8 = 0x02;
const CERT_AGENT_KEY: u8 = 0x03;
const CERT_PRINCIPAL: u8 = 0x04;
const CERT_NOT_BEFORE: u8 = 0x05;
const CERT_NOT_AFTER: u8 = 0x06;

/// Longest validity a certificate may be issued with.
pub const MAX_DAYS: u64 = 3650;
const DAY: u64 = 24 * 60 * 60;

#[derive(Debug)]
pub enum Error {
    Format(tlv::Error),
    Encoding,
    BadPrefix(&'static str),
    InvalidName(String),
    AgentKey(agent_key::Error),
    Principal(ssh::Error),
    Signing(AgentError),
    InvalidDays(u64),
    NotYetValid { not_before: u64 },
    Expired { not_after: u64 },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Format(e) => write!(f, "{e}"),
            Error::Encoding => f.write_str("not valid base64"),
            Error::BadPrefix(p) => write!(f, "expected text starting with {p:?}"),
            Error::InvalidName(n) => write!(f, "invalid agent name {n:?}: use 1-32 of a-z, 0-9 and '-', not starting or ending with '-'"),
            Error::AgentKey(e) => write!(f, "{e}"),
            Error::Principal(e) => write!(f, "principal signature: {e}"),
            Error::Signing(e) => write!(f, "{e}"),
            Error::InvalidDays(d) => write!(f, "validity of {d} days is outside 1..={MAX_DAYS}"),
            Error::NotYetValid { not_before } => write!(f, "certificate not valid before {not_before} (Unix time)"),
            Error::Expired { not_after } => write!(f, "certificate expired at {not_after} (Unix time)"),
        }
    }
}

impl std::error::Error for Error {}

impl From<tlv::Error> for Error {
    fn from(e: tlv::Error) -> Self {
        Error::Format(e)
    }
}

impl From<agent_key::Error> for Error {
    fn from(e: agent_key::Error) -> Self {
        Error::AgentKey(e)
    }
}

/// Agent names are shown to the other party, so they are kept plain.
pub fn validate_name(name: &str) -> Result<(), Error> {
    let ok = (1..=32).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if ok { Ok(()) } else { Err(Error::InvalidName(name.to_owned())) }
}

fn decode_text<'a>(text: &'a str, prefix: &'static str) -> Result<Vec<u8>, Error> {
    let body: &'a str = text.trim().strip_prefix(prefix).ok_or(Error::BadPrefix(prefix))?;
    base64::decode(body).map_err(|_| Error::Encoding)
}

/// A request to certify an agent key, signed by that key (proof of possession).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolmentRequest {
    pub name: String,
    pub agent_key: AgentPublic,
}

impl EnrolmentRequest {
    pub fn create(name: &str, secret: &AgentSecret) -> Result<String, Error> {
        validate_name(name)?;
        let mut w = Writer::new(ENROL_MAGIC, VERSION);
        w.field(ENROL_NAME, name.as_bytes())?.field(ENROL_KEY, secret.public().as_bytes())?;
        let signature = secret.sign(ENROL_DOMAIN, w.bytes())?;
        w.field(SIGNATURE, &signature)?;
        Ok(format!("{ENROL_PREFIX}{}", base64::encode(&w.finish())))
    }

    /// Parses a request and checks its proof of possession.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let data = decode_text(text, ENROL_PREFIX)?;
        let f = tlv::parse(&data, ENROL_MAGIC, VERSION, &[ENROL_NAME, ENROL_KEY, SIGNATURE])?;
        let name = f.utf8(ENROL_NAME)?.to_owned();
        validate_name(&name)?;
        let agent_key = AgentPublic::from_bytes(&f.fixed(ENROL_KEY)?)?;
        agent_key.verify(ENROL_DOMAIN, &data[..f.signed_len()], &f.fixed(SIGNATURE)?)?;
        Ok(Self { name, agent_key })
    }
}

/// A principal's statement that `agent_key` belongs to its agent `name`
/// between `not_before` and `not_after` (Unix seconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCert {
    pub serial: [u8; 16],
    pub name: String,
    pub agent_key: AgentPublic,
    pub principal: PublicKey,
    pub not_before: u64,
    pub not_after: u64,
    /// The certificate bytes the principal signed.
    pub signed: Vec<u8>,
    pub signature: Signature,
}

impl AgentCert {
    /// Issues a certificate for `request`, valid from `now` for `days`, signed
    /// by `principal` through ssh-agent.
    pub fn issue(request: &EnrolmentRequest, principal: &PublicKey, now: u64, days: u64, agent: &mut Agent) -> Result<String, Error> {
        if !(1..=MAX_DAYS).contains(&days) {
            return Err(Error::InvalidDays(days));
        }
        let mut serial = [0u8; 16];
        getrandom::fill(&mut serial).map_err(|_| Error::AgentKey(agent_key::Error::Random))?;
        let mut w = Writer::new(CERT_MAGIC, VERSION);
        w.field(CERT_SERIAL, &serial)?
            .field(CERT_NAME, request.name.as_bytes())?
            .field(CERT_AGENT_KEY, request.agent_key.as_bytes())?
            .field(CERT_PRINCIPAL, &principal.to_blob().map_err(Error::Principal)?)?
            .u64(CERT_NOT_BEFORE, now)?
            .u64(CERT_NOT_AFTER, now + days * DAY)?;
        let signature = agent.sshsig(principal, CERT_NAMESPACE, w.bytes()).map_err(Error::Signing)?;
        w.field(SIGNATURE, &signature.to_blob().map_err(Error::Principal)?)?;
        Ok(format!("{CERT_PREFIX}{}", base64::encode(&w.finish())))
    }

    /// Parses a certificate and verifies the principal's signature. Says
    /// nothing about whether that principal is trusted, or about time; see
    /// [`AgentCert::check_time`].
    pub fn parse(text: &str) -> Result<Self, Error> {
        let data = decode_text(text, CERT_PREFIX)?;
        let known = [CERT_SERIAL, CERT_NAME, CERT_AGENT_KEY, CERT_PRINCIPAL, CERT_NOT_BEFORE, CERT_NOT_AFTER, SIGNATURE];
        let f = tlv::parse(&data, CERT_MAGIC, VERSION, &known)?;
        let name = f.utf8(CERT_NAME)?.to_owned();
        validate_name(&name)?;
        let principal = PublicKey::from_blob(f.require(CERT_PRINCIPAL)?).map_err(Error::Principal)?;
        let signature = Signature::from_blob(f.require(SIGNATURE)?).map_err(Error::Principal)?;
        let signed = data[..f.signed_len()].to_vec();
        signature.verify(&principal, CERT_NAMESPACE, &signed).map_err(Error::Principal)?;
        let not_before = f.u64(CERT_NOT_BEFORE)?;
        let not_after = f.u64(CERT_NOT_AFTER)?;
        if not_after <= not_before {
            return Err(Error::Format(tlv::Error::BadField(CERT_NOT_AFTER)));
        }
        Ok(Self {
            serial: f.fixed(CERT_SERIAL)?,
            name,
            agent_key: AgentPublic::from_bytes(&f.fixed(CERT_AGENT_KEY)?)?,
            principal,
            not_before,
            not_after,
            signed,
            signature,
        })
    }

    pub fn check_time(&self, now: u64) -> Result<(), Error> {
        if now < self.not_before {
            return Err(Error::NotYetValid { not_before: self.not_before });
        }
        if now >= self.not_after {
            return Err(Error::Expired { not_after: self.not_after });
        }
        Ok(())
    }

    pub fn serial_hex(&self) -> String {
        self.serial.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for good in ["laptop", "build-codex", "a", "x1", &"a".repeat(32)] {
            validate_name(good).unwrap();
        }
        for bad in ["", "-a", "a-", "Laptop", "a_b", "a b", "é", &"a".repeat(33)] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn enrolment_round_trip_and_proof_of_possession() {
        let secret = AgentSecret::generate().unwrap();
        let text = EnrolmentRequest::create("devbox", &secret).unwrap();
        let request = EnrolmentRequest::parse(&text).unwrap();
        assert_eq!(request, EnrolmentRequest { name: "devbox".into(), agent_key: secret.public() });

        // Swap in another key: the proof of possession no longer matches.
        let other = AgentSecret::generate().unwrap();
        let mut data = decode_text(&text, ENROL_PREFIX).unwrap();
        let key_at = data.windows(32).position(|w| w == secret.public().as_bytes()).unwrap();
        data[key_at..key_at + 32].copy_from_slice(other.public().as_bytes());
        let forged = format!("{ENROL_PREFIX}{}", base64::encode(&data));
        assert!(matches!(EnrolmentRequest::parse(&forged), Err(Error::AgentKey(agent_key::Error::BadSignature))));
    }

    #[test]
    fn enrolment_rejects_wrong_prefix_and_bad_name() {
        let secret = AgentSecret::generate().unwrap();
        let text = EnrolmentRequest::create("devbox", &secret).unwrap();
        assert!(matches!(EnrolmentRequest::parse(&text.replace(ENROL_PREFIX, CERT_PREFIX)), Err(Error::BadPrefix(_))));
        assert!(matches!(EnrolmentRequest::create("Bad Name", &secret), Err(Error::InvalidName(_))));
    }

    #[test]
    fn time_window() {
        let cert = AgentCert {
            serial: [0; 16],
            name: "a".into(),
            agent_key: AgentSecret::generate().unwrap().public(),
            principal: PublicKey::Ed25519([0; 32]),
            not_before: 100,
            not_after: 200,
            signed: Vec::new(),
            signature: Signature {
                public_key: PublicKey::Ed25519([0; 32]),
                namespace: CERT_NAMESPACE.into(),
                reserved: Vec::new(),
                hash: ssh::HashAlgorithm::Sha512,
                signature: ssh::sshsig::RawSignature::Ed25519([0; 64]),
            },
        };
        assert!(matches!(cert.check_time(99), Err(Error::NotYetValid { not_before: 100 })));
        cert.check_time(100).unwrap();
        cert.check_time(199).unwrap();
        assert!(matches!(cert.check_time(200), Err(Error::Expired { not_after: 200 })));
    }
}
