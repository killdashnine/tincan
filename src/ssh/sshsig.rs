//! OpenSSH SSHSIG signatures (`PROTOCOL.sshsig` in OpenSSH).
//!
//! Signed data:
//! ```text
//! byte[6] "SSHSIG"  string namespace  string reserved  string hash_algorithm  string H(message)
//! ```
//! Signature blob:
//! ```text
//! byte[6] "SSHSIG"  uint32 1  string publickey  string namespace  string reserved
//! string hash_algorithm  string signature
//! ```
//! The namespace is the domain separation: tincan uses one per object type,
//! e.g. `tincan-agent@v1`, so a signature over one kind of object can never be
//! replayed as another.

use super::Error;
use super::key::{ED25519, PublicKey, SK_ED25519};
use super::wire::{Reader, put_string, put_u32};
use crate::base64;
use sha2::{Digest, Sha256, Sha512};

pub const MAGIC: &[u8; 6] = b"SSHSIG";
const VERSION: u32 = 1;
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
/// `ssh-keygen` wraps armored signatures at 70 columns.
const ARMOR_WIDTH: usize = 70;
/// FIDO user-presence flag (OpenSSH `SSH_SK_USER_PRESENCE_REQD`).
const SK_USER_PRESENCE: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha256,
    Sha512,
}

impl HashAlgorithm {
    pub fn name(self) -> &'static str {
        match self {
            HashAlgorithm::Sha256 => "sha256",
            HashAlgorithm::Sha512 => "sha512",
        }
    }

    fn parse(name: &str) -> Result<Self, Error> {
        match name {
            "sha256" => Ok(HashAlgorithm::Sha256),
            "sha512" => Ok(HashAlgorithm::Sha512),
            other => Err(Error::UnsupportedHash(other.to_owned())),
        }
    }

    fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            HashAlgorithm::Sha256 => Sha256::digest(message).to_vec(),
            HashAlgorithm::Sha512 => Sha512::digest(message).to_vec(),
        }
    }
}

/// The inner SSH signature, in the form its key type defines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawSignature {
    Ed25519([u8; 64]),
    /// Security key signature: the Ed25519 signature covers
    /// `SHA256(application) || flags || counter || SHA256(data)`.
    SkEd25519 {
        signature: [u8; 64],
        flags: u8,
        counter: u32,
    },
}

impl RawSignature {
    /// Decodes an SSH signature blob (`string algorithm, string sig, ...`) as
    /// returned by `ssh-agent`.
    pub fn from_blob(blob: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(blob);
        let algorithm = r.utf8()?;
        let raw = match algorithm {
            ED25519 => RawSignature::Ed25519(r.fixed()?),
            SK_ED25519 => {
                let signature = r.fixed()?;
                let flags = r.u8()?;
                let counter = r.u32()?;
                RawSignature::SkEd25519 { signature, flags, counter }
            }
            other => return Err(Error::UnsupportedAlgorithm(other.to_owned())),
        };
        r.finish()?;
        Ok(raw)
    }

    pub fn to_blob(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(87);
        match self {
            RawSignature::Ed25519(signature) => {
                put_string(&mut out, ED25519.as_bytes())?;
                put_string(&mut out, signature)?;
            }
            RawSignature::SkEd25519 { signature, flags, counter } => {
                put_string(&mut out, SK_ED25519.as_bytes())?;
                put_string(&mut out, signature)?;
                out.push(*flags);
                put_u32(&mut out, *counter);
            }
        }
        Ok(out)
    }

    fn algorithm(&self) -> &'static str {
        match self {
            RawSignature::Ed25519(_) => ED25519,
            RawSignature::SkEd25519 { .. } => SK_ED25519,
        }
    }

    /// Verifies this signature by `key` over `data`. Uses strict Ed25519
    /// verification: honest signers never produce signatures it rejects.
    pub fn verify(&self, key: &PublicKey, data: &[u8]) -> Result<(), Error> {
        let verifying_key = key.verifying_key()?;
        match (self, key) {
            (RawSignature::Ed25519(signature), PublicKey::Ed25519(_)) => {
                let signature = ed25519_dalek::Signature::from_bytes(signature);
                verifying_key.verify_strict(data, &signature).map_err(|_| Error::BadSignature)
            }
            (RawSignature::SkEd25519 { signature, flags, counter }, PublicKey::SkEd25519 { application, .. }) => {
                let mut signed = Vec::with_capacity(32 + 1 + 4 + 32);
                signed.extend_from_slice(&Sha256::digest(application.as_bytes()));
                signed.push(*flags);
                signed.extend_from_slice(&counter.to_be_bytes());
                signed.extend_from_slice(&Sha256::digest(data));
                let signature = ed25519_dalek::Signature::from_bytes(signature);
                verifying_key.verify_strict(&signed, &signature).map_err(|_| Error::BadSignature)?;
                // Checked after the signature so a forged flag byte reports as forgery.
                if flags & SK_USER_PRESENCE == 0 {
                    return Err(Error::UserPresenceMissing);
                }
                Ok(())
            }
            _ => Err(Error::AlgorithmMismatch),
        }
    }
}

/// Builds the exact bytes the key signs for an SSHSIG over `message`.
pub fn signed_data(namespace: &str, hash: HashAlgorithm, message: &[u8]) -> Result<Vec<u8>, Error> {
    signed_data_with_reserved(namespace, &[], hash, message)
}

fn signed_data_with_reserved(namespace: &str, reserved: &[u8], hash: HashAlgorithm, message: &[u8]) -> Result<Vec<u8>, Error> {
    if namespace.is_empty() {
        return Err(Error::EmptyNamespace);
    }
    let mut out = Vec::with_capacity(6 + 4 + namespace.len() + 4 + reserved.len() + 4 + 6 + 4 + 64);
    out.extend_from_slice(MAGIC);
    put_string(&mut out, namespace.as_bytes())?;
    put_string(&mut out, reserved)?;
    put_string(&mut out, hash.name().as_bytes())?;
    put_string(&mut out, &hash.digest(message))?;
    Ok(out)
}

/// A decoded SSHSIG signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub public_key: PublicKey,
    pub namespace: String,
    /// Reserved for future use. The spec says verifiers ignore its content, but
    /// it is part of the signed data, so it is kept as received.
    pub reserved: Vec<u8>,
    pub hash: HashAlgorithm,
    pub signature: RawSignature,
}

impl Signature {
    /// Assembles a signature from what `ssh-agent` returned, and verifies it
    /// before handing it out, so a misbehaving agent cannot make tincan emit an
    /// invalid signature.
    pub fn from_agent(
        public_key: PublicKey,
        namespace: &str,
        hash: HashAlgorithm,
        message: &[u8],
        agent_signature: &[u8],
    ) -> Result<Self, Error> {
        let signature = Signature {
            public_key: public_key.clone(),
            namespace: namespace.to_owned(),
            reserved: Vec::new(),
            hash,
            signature: RawSignature::from_blob(agent_signature)?,
        };
        signature.verify(&public_key, namespace, message)?;
        Ok(signature)
    }

    pub fn from_blob(blob: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(blob);
        if r.bytes(MAGIC.len())? != MAGIC {
            return Err(Error::BadMagic);
        }
        let version = r.u32()?;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let public_key = PublicKey::from_blob(r.string()?)?;
        let namespace = r.utf8()?.to_owned();
        if namespace.is_empty() {
            return Err(Error::EmptyNamespace);
        }
        let reserved = r.string()?.to_vec();
        let hash = HashAlgorithm::parse(r.utf8()?)?;
        let signature = RawSignature::from_blob(r.string()?)?;
        r.finish()?;
        if signature.algorithm() != public_key.algorithm() {
            return Err(Error::AlgorithmMismatch);
        }
        Ok(Signature { public_key, namespace, reserved, hash, signature })
    }

    pub fn to_blob(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(MAGIC);
        put_u32(&mut out, VERSION);
        put_string(&mut out, &self.public_key.to_blob()?)?;
        put_string(&mut out, self.namespace.as_bytes())?;
        put_string(&mut out, &self.reserved)?;
        put_string(&mut out, self.hash.name().as_bytes())?;
        put_string(&mut out, &self.signature.to_blob()?)?;
        Ok(out)
    }

    /// Parses the armored text form written by `ssh-keygen -Y sign`.
    pub fn from_armored(text: &str) -> Result<Self, Error> {
        let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
        if lines.next() != Some(BEGIN) {
            return Err(Error::BadArmor);
        }
        let mut body = String::new();
        let mut ended = false;
        for line in lines.by_ref() {
            if line == END {
                ended = true;
                break;
            }
            body.push_str(line);
        }
        if !ended || lines.any(|l| !l.is_empty()) {
            return Err(Error::BadArmor);
        }
        Self::from_blob(&base64::decode(&body)?)
    }

    /// The armored text form, byte-identical to what `ssh-keygen -Y sign` writes.
    pub fn to_armored(&self) -> Result<String, Error> {
        let body = base64::encode(&self.to_blob()?);
        let mut out = String::with_capacity(body.len() + body.len() / ARMOR_WIDTH + BEGIN.len() + END.len() + 4);
        out.push_str(BEGIN);
        out.push('\n');
        for line in body.as_bytes().chunks(ARMOR_WIDTH) {
            // Base64 output is ASCII, so any byte split is a char boundary.
            out.push_str(std::str::from_utf8(line).map_err(|_| Error::InvalidUtf8)?);
            out.push('\n');
        }
        out.push_str(END);
        out.push('\n');
        Ok(out)
    }

    /// Verifies that `expected_key` signed `message` under `namespace`.
    /// Deciding whether `expected_key` is trusted is the caller's job.
    pub fn verify(&self, expected_key: &PublicKey, namespace: &str, message: &[u8]) -> Result<(), Error> {
        if &self.public_key != expected_key {
            return Err(Error::KeyMismatch);
        }
        if self.namespace != namespace {
            return Err(Error::NamespaceMismatch);
        }
        let data = signed_data_with_reserved(&self.namespace, &self.reserved, self.hash, message)?;
        self.signature.verify(&self.public_key, &data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/openssh-sshsig/");

    fn vector(name: &str) -> String {
        std::fs::read_to_string(format!("{VECTORS}{name}")).unwrap()
    }

    fn key(name: &str) -> PublicKey {
        PublicKey::from_openssh(&vector(name)).unwrap().0
    }

    fn message() -> Vec<u8> {
        vector("signed-data").into_bytes()
    }

    fn namespace() -> String {
        vector("namespace")
    }

    #[test]
    fn openssh_ed25519_vector_verifies() {
        let sig = Signature::from_armored(&vector("ed25519.sig")).unwrap();
        assert_eq!(sig.namespace, "unittest");
        assert_eq!(sig.hash, HashAlgorithm::Sha512);
        sig.verify(&key("ed25519.pub"), &namespace(), &message()).unwrap();
    }

    #[test]
    fn openssh_ed25519_sk_vector_verifies() {
        let sig = Signature::from_armored(&vector("ed25519_sk.sig")).unwrap();
        assert!(matches!(sig.signature, RawSignature::SkEd25519 { flags, .. } if flags & SK_USER_PRESENCE != 0));
        sig.verify(&key("ed25519_sk.pub"), &namespace(), &message()).unwrap();
    }

    #[test]
    fn armor_round_trips_byte_exact() {
        for name in ["ed25519.sig", "ed25519_sk.sig"] {
            let text = vector(name);
            assert_eq!(Signature::from_armored(&text).unwrap().to_armored().unwrap(), text, "{name}");
        }
    }

    #[test]
    fn rejects_tampering() {
        let sig = Signature::from_armored(&vector("ed25519.sig")).unwrap();
        let key = key("ed25519.pub");
        let mut tampered = message();
        tampered[0] ^= 1;
        assert_eq!(sig.verify(&key, &namespace(), &tampered), Err(Error::BadSignature));
        assert_eq!(sig.verify(&key, "tincan-agent@v1", &message()), Err(Error::NamespaceMismatch));
        let other = self::key("ed25519_sk.pub");
        assert_eq!(sig.verify(&other, &namespace(), &message()), Err(Error::KeyMismatch));

        let mut flipped = sig.clone();
        if let RawSignature::Ed25519(s) = &mut flipped.signature {
            s[10] ^= 1;
        }
        assert_eq!(flipped.verify(&key, &namespace(), &message()), Err(Error::BadSignature));

        let mut reserved = sig.clone();
        reserved.reserved = b"x".to_vec();
        assert_eq!(reserved.verify(&key, &namespace(), &message()), Err(Error::BadSignature));

        let mut hash = sig;
        hash.hash = HashAlgorithm::Sha256;
        assert_eq!(hash.verify(&key, &namespace(), &message()), Err(Error::BadSignature));
    }

    #[test]
    fn rejects_malformed_blobs() {
        let blob = Signature::from_armored(&vector("ed25519.sig")).unwrap().to_blob().unwrap();

        let mut magic = blob.clone();
        magic[0] = b'X';
        assert_eq!(Signature::from_blob(&magic), Err(Error::BadMagic));

        let mut version = blob.clone();
        version[9] = 2;
        assert_eq!(Signature::from_blob(&version), Err(Error::UnsupportedVersion(2)));

        let mut trailing = blob.clone();
        trailing.push(0);
        assert_eq!(Signature::from_blob(&trailing), Err(Error::TrailingBytes));

        assert_eq!(Signature::from_blob(&blob[..blob.len() - 1]), Err(Error::Truncated));
    }

    #[test]
    fn rejects_unsupported_hash() {
        let mut sig = Signature::from_armored(&vector("ed25519.sig")).unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(MAGIC);
        put_u32(&mut blob, VERSION);
        put_string(&mut blob, &sig.public_key.to_blob().unwrap()).unwrap();
        put_string(&mut blob, sig.namespace.as_bytes()).unwrap();
        put_string(&mut blob, &[]).unwrap();
        put_string(&mut blob, b"sha1").unwrap();
        put_string(&mut blob, &sig.signature.to_blob().unwrap()).unwrap();
        assert_eq!(Signature::from_blob(&blob), Err(Error::UnsupportedHash("sha1".into())));
        sig.namespace.clear();
        assert_eq!(Signature::from_blob(&sig.to_blob().unwrap()), Err(Error::EmptyNamespace));
    }

    #[test]
    fn rejects_signature_type_not_matching_key() {
        let mut sig = Signature::from_armored(&vector("ed25519.sig")).unwrap();
        sig.signature = RawSignature::SkEd25519 { signature: [0; 64], flags: 1, counter: 0 };
        assert_eq!(Signature::from_blob(&sig.to_blob().unwrap()), Err(Error::AlgorithmMismatch));
    }

    #[test]
    fn rejects_armor_variants() {
        let text = vector("ed25519.sig");
        assert_eq!(Signature::from_armored(&text.replace("BEGIN SSH SIGNATURE", "BEGIN PGP SIGNATURE")), Err(Error::BadArmor));
        assert_eq!(Signature::from_armored(&text.replace("-----END SSH SIGNATURE-----\n", "")), Err(Error::BadArmor));
        assert_eq!(Signature::from_armored(&format!("{text}junk\n")), Err(Error::BadArmor));
    }

    // Logic test for the user-presence rule. The independent known answer for
    // the security-key format is the OpenSSH vector above; this one has to
    // build its own signature because flags are covered by it.
    #[test]
    fn sk_signature_without_user_presence_is_refused() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let application = "ssh:".to_owned();
        let key = PublicKey::SkEd25519 { key: signing.verifying_key().to_bytes(), application: application.clone() };
        let data = signed_data("tincan-test@v1", HashAlgorithm::Sha512, b"hello").unwrap();
        let sign = |flags: u8| {
            let mut m = Vec::new();
            m.extend_from_slice(&Sha256::digest(application.as_bytes()));
            m.push(flags);
            m.extend_from_slice(&5u32.to_be_bytes());
            m.extend_from_slice(&Sha256::digest(&data));
            RawSignature::SkEd25519 { signature: signing.sign(&m).to_bytes(), flags, counter: 5 }
        };
        assert_eq!(sign(SK_USER_PRESENCE).verify(&key, &data), Ok(()));
        assert_eq!(sign(0).verify(&key, &data), Err(Error::UserPresenceMissing));
    }
}
