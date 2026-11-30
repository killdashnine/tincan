//! Minimal `ssh-agent` client (draft-miller-ssh-agent): list identities and sign.
//!
//! tincan only ever asks the agent to sign; private principal keys never enter
//! this process. That is what makes hardware keys and agent forwarding to a
//! remote host work without extra code.

use super::sshsig::{self, HashAlgorithm, Signature};
use super::wire::{Reader, put_string, put_u32};
use super::{Error as SshError, PublicKey};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
/// Same cap as OpenSSH's `AGENT_MAX_LEN`.
const MAX_MESSAGE: usize = 256 * 1024;
/// Long enough to find and touch a security key.
const TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug)]
pub enum AgentError {
    /// `SSH_AUTH_SOCK` is not set.
    NoAgent,
    Io(std::io::Error),
    /// The agent answered `SSH_AGENT_FAILURE`: key not loaded, confirmation
    /// declined, or security key not touched in time.
    Refused,
    UnexpectedReply(u8),
    TooLarge(usize),
    Ssh(SshError),
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentError::NoAgent => f.write_str("no ssh-agent: SSH_AUTH_SOCK is not set"),
            AgentError::Io(e) => write!(f, "ssh-agent: {e}"),
            AgentError::Refused => {
                f.write_str("ssh-agent refused the request (key not loaded, confirmation declined, or security key not touched)")
            }
            AgentError::UnexpectedReply(t) => write!(f, "ssh-agent sent unexpected message type {t}"),
            AgentError::TooLarge(n) => write!(f, "ssh-agent message of {n} bytes exceeds the limit"),
            AgentError::Ssh(e) => write!(f, "ssh-agent: {e}"),
        }
    }
}

impl std::error::Error for AgentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AgentError::Io(e) => Some(e),
            AgentError::Ssh(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for AgentError {
    fn from(e: std::io::Error) -> Self {
        AgentError::Io(e)
    }
}

impl From<SshError> for AgentError {
    fn from(e: SshError) -> Self {
        AgentError::Ssh(e)
    }
}

/// One key the agent holds.
#[derive(Debug, Clone)]
pub struct Identity {
    /// The key, or why tincan cannot use it as a principal (e.g. RSA).
    pub key: Result<PublicKey, SshError>,
    pub comment: String,
}

pub struct Agent {
    stream: UnixStream,
}

impl Agent {
    /// Connects to the agent named by `SSH_AUTH_SOCK`.
    pub fn from_env() -> Result<Self, AgentError> {
        let path = std::env::var_os("SSH_AUTH_SOCK").ok_or(AgentError::NoAgent)?;
        Self::connect(Path::new(&path))
    }

    pub fn connect(path: &Path) -> Result<Self, AgentError> {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        Ok(Self { stream })
    }

    fn request(&mut self, message: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut framed = Vec::with_capacity(4 + message.len());
        put_string(&mut framed, message)?;
        self.stream.write_all(&framed)?;
        let mut len = [0u8; 4];
        self.stream.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_MESSAGE {
            return Err(AgentError::TooLarge(len));
        }
        let mut reply = vec![0u8; len];
        self.stream.read_exact(&mut reply)?;
        Ok(reply)
    }

    pub fn identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        let reply = self.request(&[SSH_AGENTC_REQUEST_IDENTITIES])?;
        let mut r = Reader::new(&reply);
        match r.u8()? {
            SSH_AGENT_IDENTITIES_ANSWER => {}
            SSH_AGENT_FAILURE => return Err(AgentError::Refused),
            other => return Err(AgentError::UnexpectedReply(other)),
        }
        let count = r.u32()? as usize;
        // Each identity takes at least 8 bytes, which bounds the allocation.
        let mut identities = Vec::with_capacity(count.min(reply.len() / 8));
        for _ in 0..count {
            let key = PublicKey::from_blob(r.string()?);
            let comment = String::from_utf8_lossy(r.string()?).into_owned();
            identities.push(Identity { key, comment });
        }
        r.finish()?;
        Ok(identities)
    }

    /// Asks the agent to sign `data` with `key` and returns the raw SSH
    /// signature blob.
    pub fn sign_raw(&mut self, key: &PublicKey, data: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut message = vec![SSH_AGENTC_SIGN_REQUEST];
        put_string(&mut message, &key.to_blob()?)?;
        put_string(&mut message, data)?;
        put_u32(&mut message, 0);
        let reply = self.request(&message)?;
        let mut r = Reader::new(&reply);
        match r.u8()? {
            SSH_AGENT_SIGN_RESPONSE => {}
            SSH_AGENT_FAILURE => return Err(AgentError::Refused),
            other => return Err(AgentError::UnexpectedReply(other)),
        }
        let signature = r.string()?.to_vec();
        r.finish()?;
        Ok(signature)
    }

    /// Makes an SSHSIG signature over `message`, verified before it is returned.
    pub fn sshsig(&mut self, key: &PublicKey, namespace: &str, message: &[u8]) -> Result<Signature, AgentError> {
        let hash = HashAlgorithm::Sha512;
        let data = sshsig::signed_data(namespace, hash, message)?;
        let raw = self.sign_raw(key, &data)?;
        Ok(Signature::from_agent(key.clone(), namespace, hash, message, &raw)?)
    }
}
