//! Test fixture: a throwaway ssh-agent and ssh-keygen keys in a temp dir.
#![allow(dead_code)]

pub mod hosts;
pub mod relay;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tincan::ssh::PublicKey;
use tincan::ssh::agent::Agent;

pub struct Fixture {
    pub dir: PathBuf,
    pub socket: PathBuf,
    agent: Child,
}

impl Fixture {
    pub fn new() -> Self {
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

    pub fn keygen(&self, name: &str, kind: &str) -> PathBuf {
        let path = self.dir.join(name);
        run(Command::new("ssh-keygen").args(["-q", "-t", kind, "-N", "", "-C", name, "-f"]).arg(&path));
        path
    }

    pub fn add(&self, key: &Path) {
        run(Command::new("ssh-add").arg("-q").arg(key).env("SSH_AUTH_SOCK", &self.socket));
    }

    pub fn agent(&self) -> Agent {
        Agent::connect(&self.socket).unwrap()
    }

    pub fn public_key(&self, key: &Path) -> PublicKey {
        let text = std::fs::read_to_string(key.with_extension("pub")).unwrap();
        PublicKey::from_openssh(&text).unwrap().0
    }

    pub fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, data).unwrap();
        path
    }

    /// `ssh-keygen -Y verify` with an allowed-signers file holding only `key`.
    pub fn openssh_verify(&self, key: &PublicKey, namespace: &str, signature: &str, message: &[u8]) -> bool {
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

pub fn run(command: &mut Command) -> String {
    let output = command.stderr(Stdio::inherit()).output().unwrap();
    assert!(output.status.success(), "{command:?} failed");
    String::from_utf8(output.stdout).unwrap()
}
