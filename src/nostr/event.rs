//! NIP-01 events: id computation, signing and verification.

use super::Error;
use crate::agent_key::{AgentPublic, AgentSecret};
use crate::hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A Nostr event. Without `sig` it is a *rumor* (NIP-59): an unsigned event
/// that still carries its id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

/// Appends `s` as a JSON string with exactly the escapes NIP-01 lists; every
/// other character is copied verbatim.
fn push_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The NIP-01 serialization `[0,pubkey,created_at,kind,tags,content]`.
pub fn serialize_for_id(pubkey: &str, created_at: u64, kind: u32, tags: &[Vec<String>], content: &str) -> String {
    let mut out = String::with_capacity(128 + content.len());
    out.push_str("[0,");
    push_string(&mut out, pubkey);
    out.push_str(&format!(",{created_at},{kind},["));
    for (i, tag) in tags.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('[');
        for (j, value) in tag.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            push_string(&mut out, value);
        }
        out.push(']');
    }
    out.push_str("],");
    push_string(&mut out, content);
    out.push(']');
    out
}

pub fn compute_id(pubkey: &str, created_at: u64, kind: u32, tags: &[Vec<String>], content: &str) -> [u8; 32] {
    Sha256::digest(serialize_for_id(pubkey, created_at, kind, tags, content).as_bytes()).into()
}

impl Event {
    /// A rumor: id set, no signature.
    pub fn unsigned(author: &AgentPublic, created_at: u64, kind: u32, tags: Vec<Vec<String>>, content: String) -> Self {
        let pubkey = author.to_hex();
        let id = hex::encode(&compute_id(&pubkey, created_at, kind, &tags, &content));
        Event { id, pubkey, created_at, kind, tags, content, sig: None }
    }

    pub fn signed(author: &AgentSecret, created_at: u64, kind: u32, tags: Vec<Vec<String>>, content: String) -> Result<Self, Error> {
        let mut event = Self::unsigned(&author.public(), created_at, kind, tags, content);
        let id: [u8; 32] = hex::decode_array(&event.id).ok_or(Error::BadId)?;
        event.sig = Some(hex::encode(&author.sign_event_id(&id)?));
        Ok(event)
    }

    pub fn author(&self) -> Result<AgentPublic, Error> {
        AgentPublic::from_hex(&self.pubkey).map_err(|_| Error::BadKey)
    }

    /// Checks that `id` matches the content.
    pub fn verify_id(&self) -> Result<[u8; 32], Error> {
        let id = compute_id(&self.pubkey, self.created_at, self.kind, &self.tags, &self.content);
        if hex::encode(&id) != self.id {
            return Err(Error::BadId);
        }
        Ok(id)
    }

    /// Checks id and signature.
    pub fn verify(&self) -> Result<(), Error> {
        let id = self.verify_id()?;
        let sig: [u8; 64] = self.sig.as_deref().and_then(hex::decode_array).ok_or(Error::BadSignature)?;
        self.author()?.verify_event_id(&id, &sig).map_err(|_| Error::BadSignature)
    }

    /// The first value of the first tag named `name`.
    pub fn tag(&self, name: &str) -> Option<&str> {
        self.tags.iter().find(|t| t.first().is_some_and(|n| n == name)).and_then(|t| t.get(1)).map(String::as_str)
    }

    pub fn to_json(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(|e| Error::Json(e.to_string()))
    }

    pub fn from_json(text: &str) -> Result<Self, Error> {
        serde_json::from_str(text).map_err(|e| Error::Json(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_exactly_the_nip01_set() {
        let s = serialize_for_id("ab", 1, 2, &[vec!["p".into(), "x\"y".into()]], "a\nb\"c\\d\re\tf\u{08}g\u{0c}h\u{01}é/");
        assert_eq!(s, "[0,\"ab\",1,2,[[\"p\",\"x\\\"y\"]],\"a\\nb\\\"c\\\\d\\re\\tf\\bg\\fh\u{01}é/\"]");
    }

    #[test]
    fn signed_event_verifies_and_detects_tampering() {
        let key = AgentSecret::generate().unwrap();
        let event = Event::signed(&key, 1_700_000_000, 1, vec![vec!["t".into(), "x".into()]], "hello".into()).unwrap();
        event.verify().unwrap();
        assert_eq!(event.tag("t"), Some("x"));
        let mut changed = event.clone();
        changed.content.push('!');
        assert_eq!(changed.verify(), Err(Error::BadId));
        let mut resigned = changed.clone();
        resigned.id = hex::encode(&resigned.verify_id().unwrap_or([0; 32]));
        let id = compute_id(&resigned.pubkey, resigned.created_at, resigned.kind, &resigned.tags, &resigned.content);
        resigned.id = hex::encode(&id);
        assert_eq!(resigned.verify(), Err(Error::BadSignature));
        let round = Event::from_json(&event.to_json().unwrap()).unwrap();
        assert_eq!(round, event);
    }
}
