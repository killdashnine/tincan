//! Agent keys: secp256k1 with BIP-340 Schnorr signatures, the key type Nostr
//! uses, so an agent's keys work directly on Nostr relays.
//!
//! Every tincan signature by an agent key is over
//! `SHA-256(domain || 0x00 || message)`, with a distinct `domain` per object
//! type. The NUL terminator keeps one domain from being a prefix of another.

use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The OS random number generator failed.
    Random,
    InvalidSecret,
    InvalidPublicKey,
    BadSignature,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Random => f.write_str("operating system random number generator failed"),
            Error::InvalidSecret => f.write_str("invalid agent secret key"),
            Error::InvalidPublicKey => f.write_str("invalid agent public key"),
            Error::BadSignature => f.write_str("agent signature does not verify"),
        }
    }
}

impl std::error::Error for Error {}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| Error::Random)?;
    Ok(out)
}

fn domain_digest(domain: &str, message: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update([0u8]);
    h.update(message);
    h.finalize().into()
}

/// An agent's secret key. Never leaves the agent's host.
#[derive(Clone)]
pub struct AgentSecret(SigningKey);

impl AgentSecret {
    pub fn generate() -> Result<Self, Error> {
        // A random 32-byte string is a valid secret with overwhelming
        // probability; retry the rare zero or >= n case.
        loop {
            let mut bytes = random::<32>()?;
            let key = Self::from_bytes(&bytes);
            bytes.fill(0);
            if let Ok(key) = key {
                return Ok(key);
            }
        }
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Error> {
        SigningKey::from_bytes(bytes.into()).map(Self).map_err(|_| Error::InvalidSecret)
    }

    /// The 32 secret bytes, for writing to the key file.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes().into()
    }

    pub fn public(&self) -> AgentPublic {
        AgentPublic(self.0.verifying_key().to_bytes().into())
    }

    /// Signs `message` under `domain`, with fresh auxiliary randomness as
    /// BIP-340 recommends.
    pub fn sign(&self, domain: &str, message: &[u8]) -> Result<[u8; 64], Error> {
        let aux = random::<32>()?;
        self.sign_raw(&domain_digest(domain, message), &aux)
    }

    /// Signs a Nostr event id (NIP-01): plain BIP-340 over the 32-byte id.
    /// The id is already a hash over a fixed structure, so no domain is added.
    pub fn sign_event_id(&self, id: &[u8; 32]) -> Result<[u8; 64], Error> {
        let aux = random::<32>()?;
        self.sign_raw(id, &aux)
    }

    /// Plain BIP-340 signing, exposed for the known-answer tests.
    fn sign_raw(&self, message: &[u8], aux: &[u8; 32]) -> Result<[u8; 64], Error> {
        self.0.sign_raw(message, aux).map(|s| s.to_bytes()).map_err(|_| Error::InvalidSecret)
    }
}

/// An agent's public key: the 32-byte x-only form of BIP-340 and Nostr.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AgentPublic([u8; 32]);

impl AgentPublic {
    /// Accepts only x coordinates of points on the curve.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Error> {
        VerifyingKey::from_bytes(bytes.into()).map_err(|_| Error::InvalidPublicKey)?;
        Ok(Self(*bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        crate::hex::encode(&self.0)
    }

    pub fn from_hex(text: &str) -> Result<Self, Error> {
        let bytes: [u8; 32] = crate::hex::decode_array(text).ok_or(Error::InvalidPublicKey)?;
        Self::from_bytes(&bytes)
    }

    pub fn verify(&self, domain: &str, message: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
        self.verify_raw(&domain_digest(domain, message), signature)
    }

    pub fn verify_event_id(&self, id: &[u8; 32], signature: &[u8; 64]) -> Result<(), Error> {
        self.verify_raw(id, signature)
    }

    fn verify_raw(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
        let key = VerifyingKey::from_bytes((&self.0).into()).map_err(|_| Error::InvalidPublicKey)?;
        let signature = Signature::try_from(&signature[..]).map_err(|_| Error::BadSignature)?;
        key.verify_raw(message, &signature).map_err(|_| Error::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Every row of the official BIP-340 vectors: signing rows must reproduce
    /// the signature exactly, and every row must verify or fail as listed.
    #[test]
    fn bip340_vectors() {
        let csv = include_str!("../tests/vectors/bip340/test-vectors.csv");
        let mut rows = 0;
        for line in csv.lines().skip(1) {
            let cols: Vec<&str> = line.split(',').collect();
            let (index, secret, public, aux, message, signature, expected) =
                (cols[0], cols[1], cols[2], cols[3], cols[4], cols[5], cols[6]);
            let message = hex(message);
            let signature: [u8; 64] = hex(signature).try_into().unwrap();
            if !secret.is_empty() {
                let key = AgentSecret::from_bytes(&hex(secret).try_into().unwrap()).unwrap();
                assert_eq!(key.public().as_bytes().as_slice(), hex(public).as_slice(), "row {index}");
                let aux: [u8; 32] = hex(aux).try_into().unwrap();
                assert_eq!(key.sign_raw(&message, &aux).unwrap(), signature, "row {index}");
            }
            let public: [u8; 32] = hex(public).try_into().unwrap();
            let verified = AgentPublic::from_bytes(&public).and_then(|k| k.verify_raw(&message, &signature)).is_ok();
            assert_eq!(verified, expected == "TRUE", "row {index}: {}", cols.get(7).unwrap_or(&""));
            rows += 1;
        }
        assert_eq!(rows, 19);
    }

    #[test]
    fn domain_separation() {
        let key = AgentSecret::generate().unwrap();
        let sig = key.sign("tincan/test/v1", b"hello").unwrap();
        let public = key.public();
        public.verify("tincan/test/v1", b"hello", &sig).unwrap();
        assert_eq!(public.verify("tincan/other/v1", b"hello", &sig), Err(Error::BadSignature));
        assert_eq!(public.verify("tincan/test/v1", b"hellO", &sig), Err(Error::BadSignature));
        // "ab" || NUL || "c" differs from "a" || NUL || "bc".
        let sig = key.sign("ab", b"c").unwrap();
        assert_eq!(public.verify("a", b"bc", &sig), Err(Error::BadSignature));
    }

    #[test]
    fn secret_round_trips() {
        let key = AgentSecret::generate().unwrap();
        assert_eq!(AgentSecret::from_bytes(&key.to_bytes()).unwrap().public(), key.public());
        assert_eq!(AgentSecret::from_bytes(&[0u8; 32]).err(), Some(Error::InvalidSecret));
    }
}
