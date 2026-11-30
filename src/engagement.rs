//! Engagements (docs/design.md section 5): the agreement two principals sign
//! before their agents may talk, and the objects exchanged while pairing.

use crate::agent_key::{self, AgentPublic, AgentSecret};
use crate::base64;
use crate::cert::{self, AgentCert};
use crate::ssh::{self, PublicKey, Signature};
use crate::tlv::{self, SIGNATURE, Writer};
use hmac::{KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};

/// SSHSIG namespace of engagement records.
pub const NAMESPACE: &str = "tincan-engagement@v1";
const TRANSPORT_DOMAIN: &str = "tincan/transport/v1";
const SAFETY_DOMAIN: &[u8] = b"tincan/safety/v1\0";

const BINDING_MAGIC: &[u8; 3] = b"TCT";
const RECORD_MAGIC: &[u8; 3] = b"TCG";
const SIGNED_MAGIC: &[u8; 3] = b"TCX";
const INVITE_MAGIC: &[u8; 3] = b"TCI";
pub const JOIN_MAGIC: &[u8; 3] = b"TCJ";
pub const OFFER_MAGIC: &[u8; 3] = b"TCO";
pub const ACCEPT_MAGIC: &[u8; 3] = b"TCK";
const VERSION: u8 = 1;
const INVITE_PREFIX: &str = "tincan-invite:";

#[derive(Debug)]
pub enum Error {
    Format(tlv::Error),
    Encoding,
    BadPrefix,
    Cert(cert::Error),
    Key(agent_key::Error),
    Principal(ssh::Error),
    Binding(&'static str),
    BadSecret,
    Mismatch(&'static str),
    Invalid(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Format(e) => write!(f, "{e}"),
            Error::Encoding => f.write_str("not valid base64"),
            Error::BadPrefix => write!(f, "an invite code starts with {INVITE_PREFIX:?}"),
            Error::Cert(e) => write!(f, "agent certificate: {e}"),
            Error::Key(e) => write!(f, "{e}"),
            Error::Principal(e) => write!(f, "principal signature: {e}"),
            Error::Binding(why) => write!(f, "transport key binding: {why}"),
            Error::BadSecret => f.write_str("join request does not prove knowledge of the invite secret"),
            Error::Mismatch(what) => write!(f, "engagement does not match the invite: {what}"),
            Error::Invalid(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

impl From<tlv::Error> for Error {
    fn from(e: tlv::Error) -> Self {
        Error::Format(e)
    }
}
impl From<cert::Error> for Error {
    fn from(e: cert::Error) -> Self {
        Error::Cert(e)
    }
}
impl From<agent_key::Error> for Error {
    fn from(e: agent_key::Error) -> Self {
        Error::Key(e)
    }
}

pub fn id_hex(id: &[u8; 16]) -> String {
    crate::hex::encode(id)
}

/// Appends `u32 length || item` for each item.
pub fn put_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(&(item.len() as u32).to_be_bytes());
        out.extend_from_slice(item);
    }
    out
}

pub fn get_list(mut data: &[u8], tag: u8) -> Result<Vec<&[u8]>, Error> {
    let mut items = Vec::new();
    while !data.is_empty() {
        let len = data.get(..4).ok_or(tlv::Error::BadField(tag))?;
        let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
        let item = data.get(4..4 + len).ok_or(tlv::Error::BadField(tag))?;
        items.push(item);
        data = &data[4 + len..];
    }
    Ok(items)
}

fn utf8(data: &[u8], tag: u8) -> Result<String, Error> {
    Ok(std::str::from_utf8(data).map_err(|_| tlv::Error::BadField(tag))?.to_owned())
}

// ---------------------------------------------------------------- bindings

/// An agent's certificate plus the transport key it uses in one engagement,
/// signed by the agent key so the principal's certificate extends to it.
#[derive(Debug, Clone)]
pub struct Binding {
    pub cert: AgentCert,
    pub cert_text: String,
    pub transport: AgentPublic,
    pub bytes: Vec<u8>,
}

impl Binding {
    pub fn create(engagement: &[u8; 16], cert_text: &str, agent: &AgentSecret, transport: &AgentPublic) -> Result<Self, Error> {
        let cert = AgentCert::parse(cert_text)?;
        if cert.agent_key != agent.public() {
            return Err(Error::Binding("certificate is for another agent key"));
        }
        let mut w = Writer::new(BINDING_MAGIC, VERSION);
        w.field(0x01, engagement)?.field(0x02, cert_text.trim().as_bytes())?.field(0x03, transport.as_bytes())?;
        let sig = agent.sign(TRANSPORT_DOMAIN, w.bytes())?;
        w.field(SIGNATURE, &sig)?;
        Ok(Self { cert, cert_text: cert_text.trim().to_owned(), transport: *transport, bytes: w.finish() })
    }

    pub fn parse(bytes: &[u8], engagement: &[u8; 16]) -> Result<Self, Error> {
        let f = tlv::parse(bytes, BINDING_MAGIC, VERSION, &[0x01, 0x02, 0x03, SIGNATURE])?;
        if &f.fixed::<16>(0x01)? != engagement {
            return Err(Error::Binding("bound to another engagement"));
        }
        let cert_text = utf8(f.require(0x02)?, 0x02)?;
        let cert = AgentCert::parse(&cert_text)?;
        let transport = AgentPublic::from_bytes(&f.fixed(0x03)?)?;
        cert.agent_key.verify(TRANSPORT_DOMAIN, &bytes[..f.signed_len()], &f.fixed(SIGNATURE)?).map_err(|_| Error::Binding("signature"))?;
        Ok(Self { cert, cert_text, transport, bytes: bytes.to_vec() })
    }
}

// ---------------------------------------------------------------- policy

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendMode {
    /// A human approves every outbound message.
    Confirm,
    /// Agents send on their own, within the turn budget.
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub send: SendMode,
    pub max_body: u32,
    pub turn_budget: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Policy { send: SendMode::Confirm, max_body: crate::envelope::MAX_BODY as u32, turn_budget: 20 }
    }
}

impl Policy {
    fn write(&self, w: &mut Writer, send: u8, max_body: u8, budget: u8) -> Result<(), Error> {
        w.field(send, &[if self.send == SendMode::Auto { 1 } else { 0 }])?
            .field(max_body, &self.max_body.to_be_bytes())?
            .field(budget, &self.turn_budget.to_be_bytes())?;
        Ok(())
    }

    fn read(f: &tlv::Fields, send: u8, max_body: u8, budget: u8) -> Result<Self, Error> {
        let mode = match f.fixed::<1>(send)?[0] {
            0 => SendMode::Confirm,
            1 => SendMode::Auto,
            _ => return Err(tlv::Error::BadField(send).into()),
        };
        let policy =
            Policy { send: mode, max_body: u32::from_be_bytes(f.fixed(max_body)?), turn_budget: u32::from_be_bytes(f.fixed(budget)?) };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.max_body == 0 || self.max_body as usize > crate::envelope::MAX_BODY {
            return Err(Error::Invalid(format!("max message size must be 1..={} bytes", crate::envelope::MAX_BODY)));
        }
        if self.turn_budget == 0 {
            return Err(Error::Invalid("turn budget must be at least 1".into()));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- terms

/// What both parties agree to, apart from who they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    pub id: [u8; 16],
    pub label: String,
    pub not_before: u64,
    pub not_after: u64,
    pub relays: Vec<String>,
    pub policy: Policy,
}

impl Terms {
    pub fn validate(&self) -> Result<(), Error> {
        if self.label.trim().is_empty() || self.label.len() > 200 || self.label.chars().any(char::is_control) {
            return Err(Error::Invalid("label must be 1-200 printable characters".into()));
        }
        if self.not_after <= self.not_before {
            return Err(Error::Invalid("engagement ends before it starts".into()));
        }
        if self.relays.is_empty() || self.relays.iter().any(|r| !(r.starts_with("wss://") || r.starts_with("ws://")) || r.contains('\n')) {
            return Err(Error::Invalid("need at least one relay URL starting with wss://".into()));
        }
        self.policy.validate()
    }
}

// ---------------------------------------------------------------- record

#[derive(Debug, Clone)]
pub struct Party {
    pub principal: PublicKey,
    pub agents: Vec<Binding>,
}

/// The engagement both principals sign.
#[derive(Debug, Clone)]
pub struct Record {
    pub terms: Terms,
    pub version: u32,
    pub inviter: Party,
    pub joiner: Party,
    pub bytes: Vec<u8>,
}

impl Record {
    pub fn build(terms: Terms, inviter: Party, joiner: Party) -> Result<Self, Error> {
        terms.validate()?;
        let version = 1u32;
        let mut w = Writer::new(RECORD_MAGIC, VERSION);
        w.field(0x01, &terms.id)?
            .field(0x02, &version.to_be_bytes())?
            .field(0x03, terms.label.as_bytes())?
            .u64(0x04, terms.not_before)?
            .u64(0x05, terms.not_after)?
            .field(0x06, terms.relays.join("\n").as_bytes())?;
        terms.policy.write(&mut w, 0x07, 0x08, 0x09)?;
        let list = |p: &Party| put_list(&p.agents.iter().map(|b| b.bytes.clone()).collect::<Vec<_>>());
        w.field(0x10, &inviter.principal.to_blob().map_err(Error::Principal)?)?
            .field(0x11, &list(&inviter))?
            .field(0x12, &joiner.principal.to_blob().map_err(Error::Principal)?)?
            .field(0x13, &list(&joiner))?;
        let record = Self { terms, version, inviter, joiner, bytes: w.finish() };
        record.check_parties()?;
        Ok(record)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let known = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10, 0x11, 0x12, 0x13];
        let f = tlv::parse(bytes, RECORD_MAGIC, VERSION, &known)?;
        let id: [u8; 16] = f.fixed(0x01)?;
        let terms = Terms {
            id,
            label: utf8(f.require(0x03)?, 0x03)?,
            not_before: f.u64(0x04)?,
            not_after: f.u64(0x05)?,
            relays: utf8(f.require(0x06)?, 0x06)?.split('\n').map(str::to_owned).collect(),
            policy: Policy::read(&f, 0x07, 0x08, 0x09)?,
        };
        terms.validate()?;
        let party = |key_tag: u8, list_tag: u8| -> Result<Party, Error> {
            Ok(Party {
                principal: PublicKey::from_blob(f.require(key_tag)?).map_err(Error::Principal)?,
                agents: get_list(f.require(list_tag)?, list_tag)?.into_iter().map(|b| Binding::parse(b, &id)).collect::<Result<_, _>>()?,
            })
        };
        let record = Self {
            terms,
            version: u32::from_be_bytes(f.fixed(0x02)?),
            inviter: party(0x10, 0x11)?,
            joiner: party(0x12, 0x13)?,
            bytes: bytes.to_vec(),
        };
        record.check_parties()?;
        Ok(record)
    }

    /// Every agent is certified by its own party's principal; the two
    /// principals differ; no transport key appears twice.
    fn check_parties(&self) -> Result<(), Error> {
        if self.inviter.principal == self.joiner.principal {
            return Err(Error::Invalid("both parties use the same identity key".into()));
        }
        let mut seen = std::collections::HashSet::new();
        for party in [&self.inviter, &self.joiner] {
            if party.agents.is_empty() {
                return Err(Error::Invalid("each party needs at least one agent".into()));
            }
            for b in &party.agents {
                if b.cert.principal != party.principal {
                    return Err(Error::Binding("agent certified by another principal"));
                }
                if !seen.insert(b.transport) {
                    return Err(Error::Binding("transport key used twice"));
                }
            }
        }
        Ok(())
    }

    pub fn id(&self) -> [u8; 16] {
        self.terms.id
    }

    /// The safety number both sides compare: 12 groups of 5 digits from
    /// SHA-512 over the engagement id and both principal keys, sorted.
    pub fn safety_number(&self) -> Result<String, Error> {
        safety_number(&self.terms.id, &self.inviter.principal, &self.joiner.principal)
    }

    /// Which party a transport key belongs to, and the binding.
    pub fn agent_by_transport(&self, key: &AgentPublic) -> Option<(Side, &Binding)> {
        for (side, party) in [(Side::Inviter, &self.inviter), (Side::Joiner, &self.joiner)] {
            if let Some(b) = party.agents.iter().find(|b| &b.transport == key) {
                return Some((side, b));
            }
        }
        None
    }

    pub fn party(&self, side: Side) -> &Party {
        match side {
            Side::Inviter => &self.inviter,
            Side::Joiner => &self.joiner,
        }
    }

    pub fn side_of(&self, principal: &PublicKey) -> Option<Side> {
        if &self.inviter.principal == principal {
            Some(Side::Inviter)
        } else if &self.joiner.principal == principal {
            Some(Side::Joiner)
        } else {
            None
        }
    }

    /// Ok if `now` is inside the agreed window.
    pub fn check_time(&self, now: u64) -> Result<(), Error> {
        if now < self.terms.not_before {
            return Err(Error::Invalid("engagement has not started yet".into()));
        }
        if now >= self.terms.not_after {
            return Err(Error::Invalid("engagement has expired".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Inviter,
    Joiner,
}

impl Side {
    pub fn other(self) -> Self {
        match self {
            Side::Inviter => Side::Joiner,
            Side::Joiner => Side::Inviter,
        }
    }
}

pub fn safety_number(id: &[u8; 16], a: &PublicKey, b: &PublicKey) -> Result<String, Error> {
    let mut keys = [a.to_blob().map_err(Error::Principal)?, b.to_blob().map_err(Error::Principal)?];
    keys.sort();
    let mut h = Sha512::new();
    h.update(SAFETY_DOMAIN);
    h.update(id);
    for k in &keys {
        h.update((k.len() as u32).to_be_bytes());
        h.update(k);
    }
    let digest = h.finalize();
    let groups: Vec<String> = digest
        .chunks(5)
        .take(12)
        .map(|c| {
            let n = c.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
            format!("{:05}", n % 100_000)
        })
        .collect();
    Ok(groups.join(" "))
}

// ---------------------------------------------------------------- signed

/// A record with the principals' signatures. Complete once both signed.
#[derive(Debug, Clone)]
pub struct Signed {
    pub record: Record,
    pub inviter_sig: Signature,
    pub joiner_sig: Option<Signature>,
}

impl Signed {
    pub fn new(record: Record, inviter_sig: Signature) -> Result<Self, Error> {
        inviter_sig.verify(&record.inviter.principal, NAMESPACE, &record.bytes).map_err(Error::Principal)?;
        Ok(Self { record, inviter_sig, joiner_sig: None })
    }

    pub fn add_joiner_sig(&mut self, sig: Signature) -> Result<(), Error> {
        sig.verify(&self.record.joiner.principal, NAMESPACE, &self.record.bytes).map_err(Error::Principal)?;
        self.joiner_sig = Some(sig);
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.joiner_sig.is_some()
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new(SIGNED_MAGIC, VERSION);
        w.field(0x01, &self.record.bytes)?.field(0x02, &self.inviter_sig.to_blob().map_err(Error::Principal)?)?;
        if let Some(sig) = &self.joiner_sig {
            w.field(0x03, &sig.to_blob().map_err(Error::Principal)?)?;
        }
        Ok(w.finish())
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let f = tlv::parse(bytes, SIGNED_MAGIC, VERSION, &[0x01, 0x02, 0x03])?;
        let record = Record::parse(f.require(0x01)?)?;
        let inviter_sig = Signature::from_blob(f.require(0x02)?).map_err(Error::Principal)?;
        let mut signed = Self::new(record, inviter_sig)?;
        if let Some(sig) = f.get(0x03) {
            signed.add_joiner_sig(Signature::from_blob(sig).map_err(Error::Principal)?)?;
        }
        Ok(signed)
    }
}

// ---------------------------------------------------------------- invite

/// What the invite code carries: the proposed terms, who invites, where to
/// answer, and the shared secret that authenticates the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub terms: Terms,
    pub inviter: PublicKey,
    pub rendezvous: AgentPublic,
    pub secret: [u8; 16],
    pub expires: u64,
}

impl Invite {
    pub fn to_code(&self) -> Result<String, Error> {
        let mut w = Writer::new(INVITE_MAGIC, VERSION);
        w.field(0x01, &self.terms.id)?
            .field(0x02, self.terms.label.as_bytes())?
            .u64(0x03, self.terms.not_before)?
            .u64(0x04, self.terms.not_after)?
            .field(0x05, self.terms.relays.join("\n").as_bytes())?;
        self.terms.policy.write(&mut w, 0x06, 0x07, 0x08)?;
        w.field(0x09, &self.inviter.to_blob().map_err(Error::Principal)?)?
            .field(0x0a, self.rendezvous.as_bytes())?
            .field(0x0b, &self.secret)?
            .u64(0x0c, self.expires)?;
        Ok(format!("{INVITE_PREFIX}{}", base64::encode(&w.finish())))
    }

    pub fn parse(code: &str) -> Result<Self, Error> {
        let body = code.trim().strip_prefix(INVITE_PREFIX).ok_or(Error::BadPrefix)?;
        let data = base64::decode(body).map_err(|_| Error::Encoding)?;
        let known = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
        let f = tlv::parse(&data, INVITE_MAGIC, VERSION, &known)?;
        let terms = Terms {
            id: f.fixed(0x01)?,
            label: utf8(f.require(0x02)?, 0x02)?,
            not_before: f.u64(0x03)?,
            not_after: f.u64(0x04)?,
            relays: utf8(f.require(0x05)?, 0x05)?.split('\n').map(str::to_owned).collect(),
            policy: Policy::read(&f, 0x06, 0x07, 0x08)?,
        };
        terms.validate()?;
        Ok(Self {
            terms,
            inviter: PublicKey::from_blob(f.require(0x09)?).map_err(Error::Principal)?,
            rendezvous: AgentPublic::from_bytes(&f.fixed(0x0a)?)?,
            secret: f.fixed(0x0b)?,
            expires: f.u64(0x0c)?,
        })
    }
}

// ---------------------------------------------------------------- pairing messages

type HmacSha256 = hmac::Hmac<Sha256>;

fn hmac(secret: &[u8; 16], data: &[u8]) -> Result<HmacSha256, Error> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret).map_err(|_| Error::BadSecret)?;
    mac.update(data);
    Ok(mac)
}

/// The joiner's answer to an invite.
#[derive(Debug, Clone)]
pub struct JoinRequest {
    pub engagement: [u8; 16],
    pub joiner: Party,
}

impl JoinRequest {
    pub fn encode(&self, secret: &[u8; 16]) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new(JOIN_MAGIC, VERSION);
        w.field(0x01, &self.engagement)?
            .field(0x02, &self.joiner.principal.to_blob().map_err(Error::Principal)?)?
            .field(0x03, &put_list(&self.joiner.agents.iter().map(|b| b.bytes.clone()).collect::<Vec<_>>()))?;
        let tag = hmac(secret, w.bytes())?.finalize().into_bytes();
        w.field(SIGNATURE, &tag)?;
        Ok(w.finish())
    }

    /// Checks the HMAC (constant time) before looking at anything else.
    pub fn decode(bytes: &[u8], secret: &[u8; 16]) -> Result<Self, Error> {
        let f = tlv::parse(bytes, JOIN_MAGIC, VERSION, &[0x01, 0x02, 0x03, SIGNATURE])?;
        hmac(secret, &bytes[..f.signed_len()])?.verify_slice(f.require(SIGNATURE)?).map_err(|_| Error::BadSecret)?;
        let engagement: [u8; 16] = f.fixed(0x01)?;
        let joiner = Party {
            principal: PublicKey::from_blob(f.require(0x02)?).map_err(Error::Principal)?,
            agents: get_list(f.require(0x03)?, 0x03)?.into_iter().map(|b| Binding::parse(b, &engagement)).collect::<Result<_, _>>()?,
        };
        Ok(Self { engagement, joiner })
    }
}

/// Inviter to joiner: the record, signed by the inviter.
pub fn encode_offer(signed: &Signed) -> Result<Vec<u8>, Error> {
    let mut w = Writer::new(OFFER_MAGIC, VERSION);
    w.field(0x01, &signed.to_bytes()?)?;
    Ok(w.finish())
}

pub fn decode_offer(bytes: &[u8]) -> Result<Signed, Error> {
    let f = tlv::parse(bytes, OFFER_MAGIC, VERSION, &[0x01])?;
    Signed::parse(f.require(0x01)?)
}

/// Joiner to inviter: the joiner's signature over the record.
pub fn encode_accept(engagement: &[u8; 16], sig: &Signature) -> Result<Vec<u8>, Error> {
    let mut w = Writer::new(ACCEPT_MAGIC, VERSION);
    w.field(0x01, engagement)?.field(0x02, &sig.to_blob().map_err(Error::Principal)?)?;
    Ok(w.finish())
}

pub fn decode_accept(bytes: &[u8]) -> Result<([u8; 16], Signature), Error> {
    let f = tlv::parse(bytes, ACCEPT_MAGIC, VERSION, &[0x01, 0x02])?;
    Ok((f.fixed(0x01)?, Signature::from_blob(f.require(0x02)?).map_err(Error::Principal)?))
}

/// Checks an offer against the invite the joiner accepted: same terms, same
/// inviter, and the joiner party exactly as the joiner sent it.
pub fn check_offer(signed: &Signed, invite: &Invite, joiner: &Party) -> Result<(), Error> {
    let r = &signed.record;
    if r.terms != invite.terms {
        return Err(Error::Mismatch("terms changed"));
    }
    if r.inviter.principal != invite.inviter {
        return Err(Error::Mismatch("signed by someone other than the inviter"));
    }
    let ours: Vec<&[u8]> = joiner.agents.iter().map(|b| b.bytes.as_slice()).collect();
    let theirs: Vec<&[u8]> = r.joiner.agents.iter().map(|b| b.bytes.as_slice()).collect();
    if r.joiner.principal != joiner.principal || ours != theirs {
        return Err(Error::Mismatch("our own agents were altered"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terms() -> Terms {
        Terms {
            id: [7; 16],
            label: "Billing API integration".into(),
            not_before: 1_000,
            not_after: 2_000,
            relays: vec!["wss://relay.example".into(), "wss://relay2.example".into()],
            policy: Policy::default(),
        }
    }

    #[test]
    fn invite_round_trip() {
        let rendezvous = AgentSecret::generate().unwrap().public();
        let inviter = PublicKey::from_openssh(include_str!("../tests/vectors/openssh-sshsig/ed25519.pub")).unwrap().0;
        let invite = Invite { terms: terms(), inviter, rendezvous, secret: [9; 16], expires: 1_500 };
        let code = invite.to_code().unwrap();
        assert!(code.starts_with("tincan-invite:"));
        assert_eq!(Invite::parse(&code).unwrap(), invite);
        assert!(matches!(Invite::parse(&code.replace("tincan-invite:", "x:")), Err(Error::BadPrefix)));
    }

    #[test]
    fn terms_validation() {
        let mut t = terms();
        t.relays = vec!["http://nope".into()];
        assert!(t.validate().is_err());
        let mut t = terms();
        t.not_after = t.not_before;
        assert!(t.validate().is_err());
        let mut t = terms();
        t.label = "a\nb".into();
        assert!(t.validate().is_err());
        let mut t = terms();
        t.policy.max_body = 1 << 20;
        assert!(t.validate().is_err());
    }

    #[test]
    fn safety_number_is_symmetric_and_formatted() {
        let a = PublicKey::from_openssh(include_str!("../tests/vectors/openssh-sshsig/ed25519.pub")).unwrap().0;
        let b = PublicKey::from_openssh(include_str!("../tests/vectors/openssh-sshsig/ed25519_sk.pub")).unwrap().0;
        let n = safety_number(&[1; 16], &a, &b).unwrap();
        assert_eq!(n, safety_number(&[1; 16], &b, &a).unwrap());
        assert_ne!(n, safety_number(&[2; 16], &a, &b).unwrap());
        assert_eq!(n.len(), 12 * 5 + 11);
        assert!(n.split(' ').all(|g| g.len() == 5 && g.bytes().all(|c| c.is_ascii_digit())));
    }

    #[test]
    fn list_encoding() {
        let items = vec![b"ab".to_vec(), Vec::new(), b"xyz".to_vec()];
        let enc = put_list(&items);
        let dec = get_list(&enc, 1).unwrap();
        assert_eq!(dec, vec![&b"ab"[..], &b""[..], &b"xyz"[..]]);
        assert!(get_list(&enc[..enc.len() - 1], 1).is_err());
    }
}
