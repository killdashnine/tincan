//! SSH public keys accepted as tincan principals.
//!
//! Only Ed25519, plain (`ssh-ed25519`) or on a FIDO security key
//! (`sk-ssh-ed25519@openssh.com`). RSA and ECDSA are refused on purpose: one
//! signature scheme keeps verification small and the transcript format simple.

use super::Error;
use super::wire::{Reader, put_string};
use crate::base64;
use sha2::{Digest, Sha256};

pub const ED25519: &str = "ssh-ed25519";
pub const SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PublicKey {
    Ed25519([u8; 32]),
    /// Ed25519 on a security key. `application` is the FIDO application
    /// string, normally `ssh:`, and is covered by every signature.
    SkEd25519 {
        key: [u8; 32],
        application: String,
    },
}

impl PublicKey {
    pub fn algorithm(&self) -> &'static str {
        match self {
            PublicKey::Ed25519(_) => ED25519,
            PublicKey::SkEd25519 { .. } => SK_ED25519,
        }
    }

    pub fn ed25519_bytes(&self) -> &[u8; 32] {
        match self {
            PublicKey::Ed25519(key) | PublicKey::SkEd25519 { key, .. } => key,
        }
    }

    /// Decodes the SSH wire form of a public key (RFC 8709, OpenSSH PROTOCOL.u2f).
    pub fn from_blob(blob: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(blob);
        let algorithm = r.utf8()?;
        let key = match algorithm {
            ED25519 => PublicKey::Ed25519(r.fixed()?),
            SK_ED25519 => {
                let key = r.fixed()?;
                let application = r.utf8()?.to_owned();
                PublicKey::SkEd25519 { key, application }
            }
            other => return Err(Error::UnsupportedAlgorithm(other.to_owned())),
        };
        r.finish()?;
        key.verifying_key()?;
        Ok(key)
    }

    pub fn to_blob(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(51);
        put_string(&mut out, self.algorithm().as_bytes())?;
        put_string(&mut out, self.ed25519_bytes())?;
        if let PublicKey::SkEd25519 { application, .. } = self {
            put_string(&mut out, application.as_bytes())?;
        }
        Ok(out)
    }

    /// Parses one `authorized_keys`-style line: `algorithm base64 [comment]`.
    /// Returns the key and the comment (empty if none).
    pub fn from_openssh(line: &str) -> Result<(Self, String), Error> {
        let mut parts = line.trim().splitn(3, ' ');
        let algorithm = parts.next().unwrap_or("");
        let encoded = parts.next().ok_or(Error::Truncated)?;
        let comment = parts.next().unwrap_or("").trim().to_owned();
        let key = Self::from_blob(&base64::decode(encoded)?)?;
        if key.algorithm() != algorithm {
            return Err(Error::AlgorithmMismatch);
        }
        Ok((key, comment))
    }

    /// The `algorithm base64` text form, without comment.
    pub fn to_openssh(&self) -> Result<String, Error> {
        Ok(format!("{} {}", self.algorithm(), base64::encode(&self.to_blob()?)))
    }

    /// `SHA256:<unpadded base64>`, exactly as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> Result<String, Error> {
        let digest = Sha256::digest(self.to_blob()?);
        Ok(format!("SHA256:{}", base64::encode_unpadded(&digest)))
    }

    pub(crate) fn verifying_key(&self) -> Result<ed25519_dalek::VerifyingKey, Error> {
        ed25519_dalek::VerifyingKey::from_bytes(self.ed25519_bytes()).map_err(|_| Error::InvalidKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/openssh-sshsig/");

    fn vector(name: &str) -> String {
        std::fs::read_to_string(format!("{VECTORS}{name}")).unwrap()
    }

    // Fingerprints printed by `ssh-keygen -lf` (OpenSSH 10.2p1) for the vector keys.
    #[test]
    fn fingerprints_match_ssh_keygen() {
        let (key, comment) = PublicKey::from_openssh(&vector("ed25519.pub")).unwrap();
        assert_eq!(comment, "ED25519 test key");
        assert_eq!(key.fingerprint().unwrap(), "SHA256:ZxTZQ/K7JZpz0mHqWqdmYCUcq3MAtnu9TYA66TCBkxM");
        let (key, _) = PublicKey::from_openssh(&vector("ed25519_sk.pub")).unwrap();
        assert_eq!(key.fingerprint().unwrap(), "SHA256:pbI9wlyrFSsUbp+GTiIAOqNMvoajbF2tHsPMECyrMYU");
        assert!(matches!(&key, PublicKey::SkEd25519 { application, .. } if application == "ssh:"));
    }

    #[test]
    fn text_form_round_trips_byte_exact() {
        for name in ["ed25519.pub", "ed25519_sk.pub"] {
            let line = vector(name);
            let (key, comment) = PublicKey::from_openssh(&line).unwrap();
            assert_eq!(format!("{} {comment}\n", key.to_openssh().unwrap()), line);
        }
    }

    #[test]
    fn refuses_other_algorithms() {
        let mut blob = Vec::new();
        put_string(&mut blob, b"ssh-rsa").unwrap();
        put_string(&mut blob, &[1, 0, 1]).unwrap();
        assert_eq!(PublicKey::from_blob(&blob), Err(Error::UnsupportedAlgorithm("ssh-rsa".into())));
    }

    #[test]
    fn refuses_mismatched_text_algorithm() {
        let line = vector("ed25519.pub").replacen("ssh-ed25519", SK_ED25519, 1);
        assert_eq!(PublicKey::from_openssh(&line), Err(Error::AlgorithmMismatch));
    }

    #[test]
    fn refuses_bad_lengths_and_trailing_bytes() {
        let (key, _) = PublicKey::from_openssh(&vector("ed25519.pub")).unwrap();
        let mut blob = key.to_blob().unwrap();
        blob.push(0);
        assert_eq!(PublicKey::from_blob(&blob), Err(Error::TrailingBytes));
        let mut short = Vec::new();
        put_string(&mut short, ED25519.as_bytes()).unwrap();
        put_string(&mut short, &[0u8; 31]).unwrap();
        assert_eq!(PublicKey::from_blob(&short), Err(Error::InvalidLength));
    }

    #[test]
    fn refuses_invalid_point() {
        // y = 2 is not on the curve: no x satisfies the Ed25519 equation.
        let mut y = [0u8; 32];
        y[0] = 2;
        let mut blob = Vec::new();
        put_string(&mut blob, ED25519.as_bytes()).unwrap();
        put_string(&mut blob, &y).unwrap();
        assert_eq!(PublicKey::from_blob(&blob), Err(Error::InvalidKey));
    }
}
