//! Test hosts: separate data and runtime dirs, a shared test ssh-agent.
#![allow(dead_code)]

use super::Fixture;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use tincan::store::Store;

pub struct Host {
    pub data: PathBuf,
    pub socket: PathBuf,
    pub runtime: PathBuf,
}

impl Host {
    pub fn new(f: &Fixture, name: &str) -> Self {
        let runtime = f.dir.join(format!("{name}-run"));
        std::fs::create_dir_all(&runtime).unwrap();
        Self { data: f.dir.join(name), socket: f.socket.clone(), runtime }
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tincan"));
        c.args(args).env("XDG_DATA_HOME", &self.data).env("XDG_RUNTIME_DIR", &self.runtime).env("SSH_AUTH_SOCK", &self.socket);
        c
    }

    pub fn ok(&self, args: &[&str]) -> String {
        let out = self.cmd(args).output().unwrap();
        assert!(out.status.success(), "tincan {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    pub fn store(&self) -> Store {
        Store::open(self.data.join("tincan")).unwrap()
    }
}

/// Two people, each with an identity in the shared test ssh-agent and an
/// initialised host.
pub fn two_parties(f: &Fixture) -> (Host, Host) {
    let mut fps = Vec::new();
    for name in ["id_alice", "id_bob"] {
        let key = f.keygen(name, "ed25519");
        f.add(&key);
        fps.push(f.public_key(&key).fingerprint().unwrap());
    }
    let alice = Host::new(f, "alice");
    let bob = Host::new(f, "bob");
    alice.ok(&["init", "--key", &fps[0], "--name", "alice-laptop"]);
    bob.ok(&["init", "--key", &fps[1], "--name", "bob-laptop"]);
    (alice, bob)
}

/// Runs invite on `alice` and accept on `bob`; returns when both finished.
pub fn pair(alice: &Host, bob: &Host, relay: &str, extra: &[&str]) {
    let mut args = vec!["invite", "--label", "Billing API integration", "--relays", relay, "--yes", "--wait-minutes", "1"];
    args.extend_from_slice(extra);
    let mut inviter = alice.cmd(&args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut code = String::new();
    BufReader::new(inviter.stdout.take().unwrap()).read_line(&mut code).unwrap();
    assert!(code.starts_with("tincan-invite:"), "{code}");
    let out = bob.cmd(&["accept", code.trim(), "--yes", "--wait-minutes", "1"]).output().unwrap();
    assert!(out.status.success(), "accept: {}", String::from_utf8_lossy(&out.stderr));
    let out = inviter.wait_with_output().unwrap();
    assert!(out.status.success(), "invite: {}", String::from_utf8_lossy(&out.stderr));
}

impl Drop for Host {
    fn drop(&mut self) {
        // Daemons run in their own process group; stop them explicitly.
        let _ = self.cmd(&["daemon", "stop"]).output();
    }
}
