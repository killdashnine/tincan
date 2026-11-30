//! End-to-end runs of the `tincan` binary: a laptop that holds the identity key
//! in ssh-agent, and a devbox that only ever sees certificates.

mod common;

use common::Fixture;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use tincan::base64;
use tincan::cert::{AgentCert, CERT_NAMESPACE};

struct Host {
    data: PathBuf,
    socket: PathBuf,
}

impl Host {
    fn new(f: &Fixture, name: &str) -> Self {
        Self { data: f.dir.join(name), socket: f.socket.clone() }
    }

    fn tincan(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_tincan"))
            .args(args)
            .env("XDG_DATA_HOME", &self.data)
            .env("SSH_AUTH_SOCK", &self.socket)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.tincan(args);
        assert!(out.status.success(), "tincan {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    fn fails(&self, args: &[&str]) -> String {
        let out = self.tincan(args);
        assert!(!out.status.success(), "tincan {args:?} should fail");
        String::from_utf8(out.stderr).unwrap()
    }

    fn path(&self, rest: &str) -> PathBuf {
        self.data.join("tincan").join(rest)
    }
}

fn identity(f: &Fixture) -> (PathBuf, String) {
    let key = f.keygen("id_tincan", "ed25519");
    f.add(&key);
    let fp = f.public_key(&key).fingerprint().unwrap();
    (key, fp)
}

#[test]
fn init_certifies_this_hosts_agent() {
    let f = Fixture::new();
    let (_, fp) = identity(&f);
    let laptop = Host::new(&f, "laptop");

    let out = laptop.ok(&["init", "--name", "laptop", "--days", "30"]);
    assert!(out.contains(&format!("identity  {fp}")), "{out}");
    assert!(laptop.ok(&["agent", "list"]).starts_with("laptop  "));
    assert!(laptop.ok(&["agent", "list"]).contains("valid until"));

    // Running it again changes nothing.
    assert!(laptop.ok(&["init", "--name", "laptop"]).starts_with("already set up"));

    let cert = std::fs::read_to_string(laptop.path("agents/laptop/cert")).unwrap();
    let verified = laptop.ok(&["verify", cert.trim()]);
    assert!(verified.contains(&format!("identity   {fp}")) && verified.contains("signature  ok"), "{verified}");
}

#[test]
fn remote_agent_enrolment() {
    let f = Fixture::new();
    let (_, fp) = identity(&f);
    let laptop = Host::new(&f, "laptop");
    let devbox = Host::new(&f, "devbox");
    laptop.ok(&["init", "--name", "laptop"]);

    let request = devbox.ok(&["agent", "new", "--name", "build-codex"]);
    assert!(devbox.ok(&["agent", "list"]).contains("not certified"));
    let cert = laptop.ok(&["agent", "certify", request.trim(), "--days", "7"]);
    let installed = devbox.ok(&["agent", "install", cert.trim()]);
    assert!(installed.contains(&fp), "{installed}");
    assert!(devbox.ok(&["agent", "list"]).contains("valid until"));

    // The devbox learned the principal from the certificate.
    let principal = std::fs::read_to_string(devbox.path("principal.pub")).unwrap();
    assert!(principal.starts_with("ssh-ed25519 "));

    // A certificate for an agent this host does not have is refused.
    let other = Host::new(&f, "other");
    assert!(other.fails(&["agent", "install", cert.trim()]).contains("no agent"));
}

/// The principal signature on a certificate is plain SSHSIG: OpenSSH checks it
/// without any tincan code.
#[test]
fn ssh_keygen_verifies_certificate_signature() {
    let f = Fixture::new();
    let (key, _) = identity(&f);
    let laptop = Host::new(&f, "laptop");
    laptop.ok(&["init", "--name", "laptop"]);
    let text = std::fs::read_to_string(laptop.path("agents/laptop/cert")).unwrap();
    let cert = AgentCert::parse(&text).unwrap();
    let principal = f.public_key(&key);
    let armored = cert.signature.to_armored().unwrap();

    assert!(f.openssh_verify(&principal, CERT_NAMESPACE, &armored, &cert.signed));
    assert!(!f.openssh_verify(&principal, "tincan-engagement@v1", &armored, &cert.signed));
}

#[test]
fn tampered_certificate_is_rejected() {
    let f = Fixture::new();
    identity(&f);
    let laptop = Host::new(&f, "laptop");
    laptop.ok(&["init", "--name", "laptop"]);
    let text = std::fs::read_to_string(laptop.path("agents/laptop/cert")).unwrap();
    let (prefix, body) = text.trim().split_once(':').unwrap();
    let data = base64::decode(body).unwrap();

    // Flip one bit in every byte position of the signed part in turn.
    let cert = AgentCert::parse(&text).unwrap();
    for i in 4..cert.signed.len() {
        let mut bad = data.clone();
        bad[i] ^= 0x01;
        let bad = format!("{prefix}:{}", base64::encode(&bad));
        assert!(AgentCert::parse(&bad).is_err(), "byte {i} not covered");
    }
    let mut bad = data;
    bad[10] ^= 0x01;
    let bad = format!("{prefix}:{}", base64::encode(&bad));
    assert!(!laptop.fails(&["verify", &bad]).is_empty());
}

#[test]
fn certify_needs_identity_in_agent() {
    let f = Fixture::new();
    let (key, _) = identity(&f);
    let laptop = Host::new(&f, "laptop");
    let devbox = Host::new(&f, "devbox");
    laptop.ok(&["init", "--name", "laptop"]);
    let request = devbox.ok(&["agent", "new", "--name", "ci"]);

    common::run(Command::new("ssh-add").arg("-q").arg("-d").arg(key.with_extension("pub")).env("SSH_AUTH_SOCK", &f.socket));
    assert!(laptop.fails(&["agent", "certify", request.trim()]).contains("not loaded in ssh-agent"));
}

#[test]
fn refuses_world_readable_secret() {
    let f = Fixture::new();
    identity(&f);
    let laptop = Host::new(&f, "laptop");
    laptop.ok(&["init", "--name", "laptop"]);
    let secret = laptop.path("agents/laptop/secret");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(laptop.fails(&["agent", "list"]).contains("chmod go="));
}

#[test]
fn several_keys_need_explicit_choice() {
    let f = Fixture::new();
    identity(&f);
    let second = f.keygen("id_second", "ed25519");
    f.add(&second);
    let laptop = Host::new(&f, "laptop");
    let err = laptop.fails(&["init", "--name", "laptop"]);
    assert!(err.contains("choose one with --key"), "{err}");
    let fp = f.public_key(&second).fingerprint().unwrap();
    assert!(laptop.ok(&["init", "--name", "laptop", "--key", &fp]).contains(&fp));
    assert!(laptop.ok(&["agent", "list"]).contains("valid until"));
}
