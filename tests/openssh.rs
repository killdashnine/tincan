//! Cross-checks against real OpenSSH tools, which share none of our code:
//! a throwaway `ssh-agent`, keys from `ssh-keygen`, and `ssh-keygen -Y` as the
//! independent signer and verifier.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tincan::ssh::agent::{Agent, AgentError};
use tincan::ssh::{Error, PublicKey, Signature};

const NAMESPACE: &str = "tincan-test@v1";
const MESSAGE: &[u8] = b"engagement: billing api integration\n";

struct Fixture {
    dir: PathBuf,
    socket: PathBuf,
    agent: Child,
}

impl Fixture {
    fn new() -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("tincan-openssh-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("agent.sock");
        let agent =
            Command::new("ssh-agent").arg("-D").arg("-a").arg(&socket).stdout(Stdio::null()).spawn().expect("ssh-agent must be installed");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "ssh-agent did not create its socket");
            std::thread::sleep(Duration::from_millis(10));
        }
        Self { dir, socket, agent }
    }

    fn keygen(&self, name: &str, kind: &str) -> PathBuf {
        let path = self.dir.join(name);
        run(Command::new("ssh-keygen").args(["-q", "-t", kind, "-N", "", "-C", name, "-f"]).arg(&path));
        path
    }

    fn add(&self, key: &Path) {
        run(Command::new("ssh-add").arg("-q").arg(key).env("SSH_AUTH_SOCK", &self.socket));
    }

    fn agent(&self) -> Agent {
        Agent::connect(&self.socket).unwrap()
    }

    fn public_key(&self, key: &Path) -> PublicKey {
        let text = std::fs::read_to_string(key.with_extension("pub")).unwrap();
        PublicKey::from_openssh(&text).unwrap().0
    }

    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, data).unwrap();
        path
    }

    /// `ssh-keygen -Y verify` with an allowed-signers file holding only `key`.
    fn openssh_verify(&self, key: &PublicKey, namespace: &str, signature: &str, message: &[u8]) -> bool {
        let signers = self.write("allowed_signers", format!("alice {}\n", key.to_openssh().unwrap()).as_bytes());
        let sig = self.write("message.sig", signature.as_bytes());
        let message = self.write("message", message);
        Command::new("ssh-keygen")
            .args(["-Y", "verify", "-I", "alice", "-n", namespace, "-f"])
            .arg(&signers)
            .arg("-s")
            .arg(&sig)
            .stdin(std::fs::File::open(&message).unwrap())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.agent.kill();
        let _ = self.agent.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn run(command: &mut Command) -> String {
    let output = command.stderr(Stdio::inherit()).output().unwrap();
    assert!(output.status.success(), "{command:?} failed");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn lists_agent_keys_with_ssh_keygen_fingerprints() {
    let f = Fixture::new();
    let ed = f.keygen("id_ed25519", "ed25519");
    let rsa = f.keygen("id_rsa", "rsa");
    f.add(&ed);
    f.add(&rsa);

    let identities = f.agent().identities().unwrap();
    assert_eq!(identities.len(), 2);

    let usable: Vec<_> = identities.iter().filter_map(|i| i.key.as_ref().ok().map(|k| (k, i.comment.as_str()))).collect();
    assert_eq!(usable.len(), 1);
    let (key, comment) = usable[0];
    assert_eq!(comment, "id_ed25519");
    let expected = run(Command::new("ssh-keygen").args(["-l", "-E", "sha256", "-f"]).arg(ed.with_extension("pub")));
    assert_eq!(expected.split_whitespace().nth(1), Some(key.fingerprint().unwrap().as_str()));

    let refused = identities.iter().find(|i| i.comment == "id_rsa").unwrap();
    assert!(matches!(&refused.key, Err(Error::UnsupportedAlgorithm(a)) if a == "ssh-rsa"));
}

#[test]
fn agent_signature_is_byte_identical_to_ssh_keygen_sign() {
    let f = Fixture::new();
    let key_path = f.keygen("id_ed25519", "ed25519");
    f.add(&key_path);
    let key = f.public_key(&key_path);

    let ours = f.agent().sshsig(&key, NAMESPACE, MESSAGE).unwrap().to_armored().unwrap();

    // Ed25519 is deterministic, so OpenSSH signing the same message with the
    // same key must produce exactly our bytes.
    let message = f.write("to-sign", MESSAGE);
    run(Command::new("ssh-keygen").args(["-q", "-Y", "sign", "-n", NAMESPACE, "-f"]).arg(&key_path).arg(&message));
    let theirs = std::fs::read_to_string(message.with_extension("sig")).unwrap();
    assert_eq!(ours, theirs);
}

#[test]
fn ssh_keygen_verifies_our_signature() {
    let f = Fixture::new();
    let key_path = f.keygen("id_ed25519", "ed25519");
    f.add(&key_path);
    let key = f.public_key(&key_path);
    let sig = f.agent().sshsig(&key, NAMESPACE, MESSAGE).unwrap().to_armored().unwrap();

    assert!(f.openssh_verify(&key, NAMESPACE, &sig, MESSAGE));
    assert!(!f.openssh_verify(&key, "tincan-other@v1", &sig, MESSAGE));
    assert!(!f.openssh_verify(&key, NAMESPACE, &sig, b"something else\n"));
}

#[test]
fn we_verify_ssh_keygen_signature() {
    let f = Fixture::new();
    let key_path = f.keygen("id_ed25519", "ed25519");
    let key = f.public_key(&key_path);
    let message = f.write("to-sign", MESSAGE);
    run(Command::new("ssh-keygen").args(["-q", "-Y", "sign", "-n", NAMESPACE, "-f"]).arg(&key_path).arg(&message));
    let sig = Signature::from_armored(&std::fs::read_to_string(message.with_extension("sig")).unwrap()).unwrap();

    sig.verify(&key, NAMESPACE, MESSAGE).unwrap();
    assert_eq!(sig.verify(&key, "tincan-other@v1", MESSAGE), Err(Error::NamespaceMismatch));
}

#[test]
fn agent_refuses_key_it_does_not_hold() {
    let f = Fixture::new();
    let loaded = f.keygen("loaded", "ed25519");
    let absent = f.keygen("absent", "ed25519");
    f.add(&loaded);
    let err = f.agent().sshsig(&f.public_key(&absent), NAMESPACE, MESSAGE).unwrap_err();
    assert!(matches!(err, AgentError::Refused), "{err}");
}
