//! Transcript export and offline verification (docs/design.md 7.3).
//!
//! A bundle holds the doubly signed engagement and every envelope one side
//! stored. Everything in it is signed, so verification needs no trust in
//! whoever exported it: the principals' signatures (SSHSIG) and the agents'
//! certificates and transport bindings come from the record, and every
//! envelope is checked against those keys and against its sender's chain.

use crate::base64;
use crate::engagement::{self, Side, Signed};
use crate::envelope::{Envelope, Kind};
use crate::hex;
use crate::tlv::{self, Writer};
use std::collections::{BTreeMap, HashMap, HashSet};

const MAGIC: &[u8; 3] = b"TCB";
const VERSION: u8 = 1;
const PREFIX: &str = "tincan-transcript:";
const WIDTH: usize = 76;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Encodes a bundle as armored text.
pub fn export(signed: &Signed, envelopes: &[Envelope], exported_at: u64) -> Result<String, BoxError> {
    let mut w = Writer::new(MAGIC, VERSION);
    w.field(0x01, &signed.to_bytes()?)?
        .field(0x02, &engagement::put_list(&envelopes.iter().map(|e| e.bytes.clone()).collect::<Vec<_>>()))?
        .u64(0x03, exported_at)?;
    let body = base64::encode(&w.finish());
    let mut out = String::from(PREFIX);
    out.push('\n');
    for chunk in body.as_bytes().chunks(WIDTH) {
        out.push_str(std::str::from_utf8(chunk)?);
        out.push('\n');
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct VerifiedMessage {
    pub side: Side,
    pub agent: String,
    pub sequence: u64,
    pub hash: String,
    pub thread: String,
    pub created_at_ms: u64,
    pub kind: Kind,
    pub text: String,
    /// The other party signed a receipt for it.
    pub receipted: bool,
}

#[derive(Debug)]
pub struct Report {
    pub signed: Signed,
    pub exported_at: u64,
    pub messages: Vec<VerifiedMessage>,
    /// Problems that do not invalidate what was verified, such as gaps.
    pub issues: Vec<String>,
    /// Envelopes that failed verification and were left out.
    pub rejected: usize,
}

impl Report {
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty() && self.rejected == 0
    }
}

/// Verifies a bundle. Fails outright if the engagement record or its
/// signatures do not verify; individual bad envelopes are counted and left
/// out, chain gaps are reported as issues.
pub fn verify(text: &str) -> Result<Report, BoxError> {
    let body: String = text.trim().strip_prefix(PREFIX).ok_or("not a tincan transcript")?.chars().filter(|c| !c.is_whitespace()).collect();
    let data = base64::decode(&body).map_err(|_| "transcript is not valid base64")?;
    let f = tlv::parse(&data, MAGIC, VERSION, &[0x01, 0x02, 0x03])?;
    let signed = Signed::parse(f.require(0x01)?)?;
    if !signed.is_complete() {
        return Err("the engagement in this transcript was never signed by both parties".into());
    }
    let record = &signed.record;
    let mut issues = Vec::new();
    let mut rejected = 0;
    let mut chained: HashMap<String, BTreeMap<u64, Envelope>> = HashMap::new();
    let mut receipts: Vec<(Side, [u8; 32])> = Vec::new();
    let mut seen = HashSet::new();
    for bytes in engagement::get_list(f.require(0x02)?, 0x02)? {
        let Ok(env) = Envelope::parse(bytes) else {
            rejected += 1;
            continue;
        };
        let Some((side, _)) = record.agent_by_transport(&env.sender) else {
            rejected += 1;
            continue;
        };
        if env.draft.engagement != record.id() || env.draft.engagement_version != record.version {
            rejected += 1;
            continue;
        }
        if !seen.insert(env.hash()) {
            continue;
        }
        if env.draft.kind == Kind::Receipt {
            if let Ok(h) = env.draft.body.as_slice().try_into() {
                receipts.push((side, h));
            }
            continue;
        }
        let slot = chained.entry(env.sender.to_hex()).or_default();
        if slot.insert(env.draft.sequence, env).is_some() {
            issues.push("two different envelopes claim the same sequence number".into());
        }
    }
    let mut messages = Vec::new();
    for (sender_hex, chain) in &chained {
        let mut previous = [0u8; 32];
        let mut expected = 1;
        for (seq, env) in chain {
            if *seq != expected {
                issues.push(format!("sender {}: messages {expected} to {} are missing", &sender_hex[..12], seq - 1));
            } else if env.draft.previous != previous {
                issues.push(format!("sender {}: message {seq} does not follow message {}", &sender_hex[..12], seq - 1));
            }
            previous = env.hash();
            expected = seq + 1;
            let Some((side, binding)) = record.agent_by_transport(&env.sender) else { continue };
            let hash = env.hash();
            messages.push(VerifiedMessage {
                side,
                agent: binding.cert.name.clone(),
                sequence: *seq,
                hash: hex::encode(&hash),
                thread: env.draft.thread.map(|t| hex::encode(&t)).unwrap_or_default(),
                created_at_ms: env.draft.created_at_ms,
                kind: env.draft.kind,
                text: String::from_utf8_lossy(&env.draft.body).into_owned(),
                receipted: receipts.iter().any(|(s, h)| *s != side && *h == hash),
            });
        }
    }
    messages.sort_by_key(|m| (m.created_at_ms, m.hash.clone()));
    Ok(Report { signed, exported_at: f.u64(0x03)?, messages, issues, rejected })
}

/// Files for checking the principals' signatures with OpenSSH alone:
/// `(file name, contents)`. See [`openssh_commands`].
pub fn openssh_files(signed: &Signed) -> Result<Vec<(String, Vec<u8>)>, BoxError> {
    let r = &signed.record;
    let joiner_sig = signed.joiner_sig.as_ref().ok_or("engagement lacks the joiner's signature")?;
    let signers = format!("inviter {}\njoiner {}\n", r.inviter.principal.to_openssh()?, r.joiner.principal.to_openssh()?);
    Ok(vec![
        ("engagement.bin".into(), r.bytes.clone()),
        ("inviter.sig".into(), signed.inviter_sig.to_armored()?.into_bytes()),
        ("joiner.sig".into(), joiner_sig.to_armored()?.into_bytes()),
        ("allowed_signers".into(), signers.into_bytes()),
    ])
}

pub fn openssh_commands() -> String {
    format!(
        "ssh-keygen -Y verify -f allowed_signers -I inviter -n {ns} -s inviter.sig < engagement.bin\n\
         ssh-keygen -Y verify -f allowed_signers -I joiner -n {ns} -s joiner.sig < engagement.bin\n",
        ns = engagement::NAMESPACE
    )
}
