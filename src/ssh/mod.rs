//! The SSH side of tincan identity: a person's SSH Ed25519 key is their
//! principal key. tincan never touches the private key; it asks `ssh-agent` to
//! sign, using the OpenSSH SSHSIG format, so any signature tincan makes can be
//! checked with `ssh-keygen -Y verify`.

pub mod agent;
pub mod key;
pub mod sshsig;
pub mod wire;

pub use key::PublicKey;
pub use sshsig::{HashAlgorithm, Signature};

/// Errors from decoding or verifying SSH keys and signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Truncated,
    TrailingBytes,
    InvalidLength,
    InvalidUtf8,
    InvalidBase64,
    /// A key or signature algorithm tincan does not accept as a principal.
    UnsupportedAlgorithm(String),
    /// The text form names a different algorithm than the key blob inside it.
    AlgorithmMismatch,
    /// The 32 bytes are not a valid Ed25519 point.
    InvalidKey,
    BadArmor,
    BadMagic,
    UnsupportedVersion(u32),
    UnsupportedHash(String),
    EmptyNamespace,
    NamespaceMismatch,
    KeyMismatch,
    /// A security key signature without the user-presence flag.
    UserPresenceMissing,
    BadSignature,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Truncated => f.write_str("truncated SSH data"),
            Error::TrailingBytes => f.write_str("unexpected trailing bytes in SSH data"),
            Error::InvalidLength => f.write_str("SSH field has the wrong length"),
            Error::InvalidUtf8 => f.write_str("SSH string is not valid UTF-8"),
            Error::InvalidBase64 => f.write_str("invalid base64 in SSH data"),
            Error::UnsupportedAlgorithm(a) => {
                write!(f, "unsupported key or signature algorithm {a:?} (tincan accepts ssh-ed25519 and sk-ssh-ed25519@openssh.com)")
            }
            Error::AlgorithmMismatch => f.write_str("algorithm name does not match the key"),
            Error::InvalidKey => f.write_str("invalid Ed25519 public key"),
            Error::BadArmor => f.write_str("not an armored SSH signature"),
            Error::BadMagic => f.write_str("not an SSHSIG signature"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported SSHSIG version {v}"),
            Error::UnsupportedHash(h) => write!(f, "unsupported SSHSIG hash algorithm {h:?}"),
            Error::EmptyNamespace => f.write_str("SSHSIG namespace must not be empty"),
            Error::NamespaceMismatch => f.write_str("signature was made for a different namespace"),
            Error::KeyMismatch => f.write_str("signature was made by a different key"),
            Error::UserPresenceMissing => f.write_str("security key signature without user presence"),
            Error::BadSignature => f.write_str("signature does not verify"),
        }
    }
}

impl std::error::Error for Error {}

impl From<crate::base64::InvalidBase64> for Error {
    fn from(_: crate::base64::InvalidBase64) -> Self {
        Error::InvalidBase64
    }
}
