//! Local state under `$XDG_DATA_HOME/tincan` (default `~/.local/share/tincan`).
//!
//! ```text
//! principal.pub            the person's SSH public key, OpenSSH text form
//! agents/<name>/secret     the agent's 32-byte secret key, mode 0600
//! agents/<name>/cert       its certificate, once installed
//! ```
//! Directories are 0700. tincan refuses to use a secret that others can read,
//! rather than fixing the mode behind the user's back.

use crate::agent_key::AgentSecret;
use crate::cert::{self, AgentCert};
use crate::engagement::Signed;
use crate::ssh::PublicKey;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum Error {
    NoHome,
    Io(PathBuf, io::Error),
    Permissions(PathBuf, u32),
    Corrupt(PathBuf, String),
    AgentExists(String),
    NoSuchAgent(String),
    PrincipalMismatch { stored: String, offered: String },
    NoSuchEngagement(String),
    Ambiguous(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoHome => f.write_str("neither XDG_DATA_HOME nor HOME is set"),
            Error::Io(p, e) => write!(f, "{}: {e}", p.display()),
            Error::Permissions(p, mode) => {
                write!(f, "{} has mode {mode:o}; it must not be accessible to group or others (chmod go= it)", p.display())
            }
            Error::Corrupt(p, why) => write!(f, "{}: {why}", p.display()),
            Error::AgentExists(n) => write!(f, "agent {n:?} already exists on this host"),
            Error::NoSuchAgent(n) => write!(f, "no agent {n:?} on this host"),
            Error::NoSuchEngagement(q) => write!(f, "no engagement matches {q:?} (see tincan engagements)"),
            Error::Ambiguous(q) => write!(f, "{q:?} matches several engagements; use more of the id"),
            Error::PrincipalMismatch { stored, offered } => {
                write!(f, "this host belongs to principal {stored}, not {offered}")
            }
        }
    }
}

impl std::error::Error for Error {}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
    move |e| Error::Io(path.to_owned(), e)
}

pub struct Store {
    root: PathBuf,
}

/// An agent on this host.
pub struct LocalAgent {
    pub name: String,
    pub secret: AgentSecret,
    pub cert: Option<AgentCert>,
    /// The certificate as stored, for passing on to peers.
    pub cert_text: Option<String>,
}

/// An engagement stored on this host: the signed record, which local agent
/// takes part, and that agent's transport key for it.
pub struct LocalEngagement {
    pub signed: Signed,
    pub agent: String,
    pub transport: AgentSecret,
    pub dir: PathBuf,
}

impl Store {
    pub fn open_default() -> Result<Self, Error> {
        let base = match std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => PathBuf::from(std::env::var_os("HOME").ok_or(Error::NoHome)?).join(".local/share"),
        };
        Self::open(base.join("tincan"))
    }

    pub fn open(root: PathBuf) -> Result<Self, Error> {
        let store = Self { root };
        store.private_dir(&store.root)?;
        Ok(store)
    }

    fn private_dir(&self, path: &Path) -> Result<(), Error> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(io_err(path))?;
        check_private(path)
    }

    fn agent_dir(&self, name: &str) -> PathBuf {
        self.root.join("agents").join(name)
    }

    pub fn principal(&self) -> Result<Option<PublicKey>, Error> {
        let path = self.root.join("principal.pub");
        match fs::read_to_string(&path) {
            Ok(text) => PublicKey::from_openssh(&text).map(|(k, _)| Some(k)).map_err(|e| Error::Corrupt(path, e.to_string())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Io(path, e)),
        }
    }

    /// Records the principal. Idempotent for the same key; refuses to switch.
    pub fn set_principal(&self, key: &PublicKey) -> Result<(), Error> {
        if let Some(stored) = self.principal()? {
            if &stored == key {
                return Ok(());
            }
            return Err(Error::PrincipalMismatch { stored: fingerprint(&stored), offered: fingerprint(key) });
        }
        let line = key.to_openssh().map_err(|e| Error::Corrupt(self.root.join("principal.pub"), e.to_string()))?;
        write_new(&self.root.join("principal.pub"), format!("{line}\n").as_bytes(), 0o644)
    }

    /// Creates a new agent with a fresh key.
    pub fn create_agent(&self, name: &str) -> Result<AgentSecret, Error> {
        let dir = self.agent_dir(name);
        if dir.exists() {
            return Err(Error::AgentExists(name.to_owned()));
        }
        self.private_dir(&self.root.join("agents"))?;
        self.private_dir(&dir)?;
        let secret = AgentSecret::generate().map_err(|e| Error::Corrupt(dir.clone(), e.to_string()))?;
        let mut bytes = secret.to_bytes();
        let written = write_new(&dir.join("secret"), &bytes, 0o600);
        bytes.fill(0);
        written?;
        Ok(secret)
    }

    pub fn agent(&self, name: &str) -> Result<LocalAgent, Error> {
        let dir = self.agent_dir(name);
        if !dir.is_dir() {
            return Err(Error::NoSuchAgent(name.to_owned()));
        }
        check_private(&dir)?;
        let path = dir.join("secret");
        check_private(&path)?;
        let mut bytes = [0u8; 32];
        let mut file = File::open(&path).map_err(io_err(&path))?;
        file.read_exact(&mut bytes).map_err(io_err(&path))?;
        let mut rest = [0u8; 1];
        if file.read(&mut rest).map_err(io_err(&path))? != 0 {
            bytes.fill(0);
            return Err(Error::Corrupt(path, "secret key file is longer than 32 bytes".into()));
        }
        let secret = AgentSecret::from_bytes(&bytes);
        bytes.fill(0);
        let secret = secret.map_err(|e| Error::Corrupt(path, e.to_string()))?;
        let cert_path = dir.join("cert");
        let (cert, cert_text) = match fs::read_to_string(&cert_path) {
            Ok(text) => {
                (Some(AgentCert::parse(&text).map_err(|e| Error::Corrupt(cert_path, e.to_string()))?), Some(text.trim().to_owned()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (None, None),
            Err(e) => return Err(Error::Io(cert_path, e)),
        };
        Ok(LocalAgent { name: name.to_owned(), secret, cert, cert_text })
    }

    pub fn agent_names(&self) -> Result<Vec<String>, Error> {
        let dir = self.root.join("agents");
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::Io(dir, e)),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(io_err(&dir))?;
            if let Some(name) = entry.file_name().to_str().filter(|n| cert::validate_name(n).is_ok()) {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Stores `text` as the certificate of the local agent whose key it
    /// certifies. Also records the principal on hosts that have none yet.
    pub fn install_cert(&self, text: &str, cert: &AgentCert) -> Result<(), Error> {
        let local = self.agent(&cert.name)?;
        if local.secret.public() != cert.agent_key {
            return Err(Error::Corrupt(self.agent_dir(&cert.name), "certificate is for a different key than this agent's".into()));
        }
        self.set_principal(&cert.principal)?;
        write_replace(&self.agent_dir(&cert.name).join("cert"), format!("{}\n", text.trim()).as_bytes(), 0o644)
    }
}

impl Store {
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn engagement_dir(&self, id: &[u8; 16]) -> PathBuf {
        self.root.join("engagements").join(crate::hex::encode(id))
    }

    /// Stores a complete engagement and our transport key for it.
    pub fn save_engagement(&self, signed: &Signed, agent: &str, transport: &AgentSecret) -> Result<(), Error> {
        let dir = self.engagement_dir(&signed.record.id());
        self.private_dir(&self.root.join("engagements"))?;
        self.private_dir(&dir)?;
        let bytes = signed.to_bytes().map_err(|e| Error::Corrupt(dir.clone(), e.to_string()))?;
        write_replace(&dir.join("engagement"), &bytes, 0o600)?;
        write_replace(&dir.join("agent"), agent.as_bytes(), 0o600)?;
        let mut secret = transport.to_bytes();
        let written = write_replace(&dir.join("transport"), &secret, 0o600);
        secret.fill(0);
        written
    }

    pub fn engagement_ids(&self) -> Result<Vec<[u8; 16]>, Error> {
        let dir = self.root.join("engagements");
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::Io(dir, e)),
        };
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(io_err(&dir))?;
            if let Some(id) = entry.file_name().to_str().and_then(crate::hex::decode_array::<16>) {
                ids.push(id);
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub fn engagement(&self, id: &[u8; 16]) -> Result<LocalEngagement, Error> {
        let dir = self.engagement_dir(id);
        check_private(&dir)?;
        let path = dir.join("engagement");
        let bytes = fs::read(&path).map_err(io_err(&path))?;
        let signed = Signed::parse(&bytes).map_err(|e| Error::Corrupt(path.clone(), e.to_string()))?;
        if !signed.is_complete() {
            return Err(Error::Corrupt(path, "engagement lacks the second signature".into()));
        }
        let agent_path = dir.join("agent");
        let agent = fs::read_to_string(&agent_path).map_err(io_err(&agent_path))?;
        let key_path = dir.join("transport");
        check_private(&key_path)?;
        let raw = fs::read(&key_path).map_err(io_err(&key_path))?;
        let mut bytes: [u8; 32] =
            raw.as_slice().try_into().map_err(|_| Error::Corrupt(key_path.clone(), "transport key is not 32 bytes".into()))?;
        let transport = AgentSecret::from_bytes(&bytes);
        bytes.fill(0);
        let transport = transport.map_err(|e| Error::Corrupt(key_path, e.to_string()))?;
        Ok(LocalEngagement { signed, agent: agent.trim().to_owned(), transport, dir })
    }

    /// Finds an engagement by id, id prefix (hex) or exact label.
    pub fn find_engagement(&self, query: &str) -> Result<LocalEngagement, Error> {
        let mut matches = Vec::new();
        for id in self.engagement_ids()? {
            let hex = crate::hex::encode(&id);
            if hex.starts_with(query) {
                matches.push(id);
                continue;
            }
            if self.engagement(&id).is_ok_and(|e| e.signed.record.terms.label == query) {
                matches.push(id);
            }
        }
        match matches.as_slice() {
            [id] => self.engagement(id),
            [] => Err(Error::NoSuchEngagement(query.to_owned())),
            _ => Err(Error::Ambiguous(query.to_owned())),
        }
    }
}

pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint().unwrap_or_else(|e| format!("<{e}>"))
}

fn check_private(path: &Path) -> Result<(), Error> {
    let mode = fs::metadata(path).map_err(io_err(path))?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::Permissions(path.to_owned(), mode));
    }
    Ok(())
}

/// Writes a file that must not exist yet, with `mode` from creation on.
fn write_new(path: &Path, data: &[u8], mode: u32) -> Result<(), Error> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(path).map_err(io_err(path))?;
    file.write_all(data).map_err(io_err(path))?;
    file.sync_all().map_err(io_err(path))
}

/// Replaces a private (0600) file atomically.
pub fn write_private(path: &Path, data: &[u8]) -> Result<(), Error> {
    write_replace(path, data, 0o600)
}

/// Replaces a file atomically via a temporary file in the same directory.
fn write_replace(path: &Path, data: &[u8], mode: u32) -> Result<(), Error> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    write_new(&tmp, data, mode)?;
    fs::rename(&tmp, path).map_err(io_err(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_store() -> (Store, PathBuf) {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("tincan-store-{}-{nanos}", std::process::id()));
        (Store::open(root.join("tincan")).unwrap(), root)
    }

    #[test]
    fn agent_secret_round_trips_with_private_modes() {
        let (store, root) = temp_store();
        let secret = store.create_agent("laptop").unwrap();
        let loaded = store.agent("laptop").unwrap();
        assert_eq!(loaded.secret.public(), secret.public());
        assert!(loaded.cert.is_none());
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&root.join("tincan/agents/laptop/secret")), 0o600);
        assert_eq!(mode(&root.join("tincan/agents/laptop")), 0o700);
        assert_eq!(store.agent_names().unwrap(), vec!["laptop".to_owned()]);
        assert!(matches!(store.create_agent("laptop"), Err(Error::AgentExists(_))));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refuses_readable_secret() {
        let (store, root) = temp_store();
        store.create_agent("laptop").unwrap();
        let path = root.join("tincan/agents/laptop/secret");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(store.agent("laptop"), Err(Error::Permissions(_, 0o644))));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn principal_is_sticky() {
        let (store, root) = temp_store();
        assert_eq!(store.principal().unwrap(), None);
        let a = PublicKey::from_openssh(include_str!("../tests/vectors/openssh-sshsig/ed25519.pub")).unwrap().0;
        let b = PublicKey::from_openssh(include_str!("../tests/vectors/openssh-sshsig/ed25519_sk.pub")).unwrap().0;
        store.set_principal(&a).unwrap();
        store.set_principal(&a).unwrap();
        assert_eq!(store.principal().unwrap(), Some(a));
        assert!(matches!(store.set_principal(&b), Err(Error::PrincipalMismatch { .. })));
        fs::remove_dir_all(root).unwrap();
    }
}
