//! Cross-checks against real OpenSSH tools, which share none of our code:
//! a throwaway `ssh-agent`, keys from `ssh-keygen`, and `ssh-keygen -Y` as the
//! independent signer and verifier.

mod common;

use common::{Fixture, run};
use std::process::Command;
use tincan::ssh::agent::AgentError;
use tincan::ssh::{Error, Signature};

const NAMESPACE: &str = "tincan-test@v1";
const MESSAGE: &[u8] = b"engagement: billing api integration\n";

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
