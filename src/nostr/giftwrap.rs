//! NIP-59 gift wrap: rumor (unsigned) inside a seal (kind 13, signed by the
//! sender) inside a wrap (kind 1059, signed by a one-time key, `p`-tagged to
//! the recipient). Relays learn the recipient key and nothing else.

use super::Error;
use super::event::Event;
use crate::agent_key::{AgentPublic, AgentSecret};
use crate::nip44;

pub const SEAL: u32 = 13;
pub const GIFT_WRAP: u32 = 1059;
/// Seal and wrap timestamps are randomised up to this far into the past.
pub const MAX_BACKDATE: u64 = 2 * 24 * 60 * 60;

fn conversation_key(secret: &AgentSecret, public: &AgentPublic) -> Result<[u8; 32], Error> {
    let mut bytes = secret.to_bytes();
    let key = nip44::conversation_key(&bytes, public.as_bytes());
    bytes.fill(0);
    Ok(key?)
}

fn backdated(now: u64) -> Result<u64, Error> {
    let mut r = [0u8; 8];
    getrandom::fill(&mut r).map_err(|_| Error::Crypto(nip44::Error::Random))?;
    Ok(now.saturating_sub(u64::from_le_bytes(r) % MAX_BACKDATE))
}

/// Seals `rumor` from `sender` and wraps it for `recipient`.
pub fn wrap(sender: &AgentSecret, recipient: &AgentPublic, rumor: &Event, now: u64) -> Result<Event, Error> {
    if rumor.sig.is_some() || rumor.pubkey != sender.public().to_hex() {
        return Err(Error::NotARumor);
    }
    rumor.verify_id()?;
    let sealed = nip44::encrypt(&conversation_key(sender, recipient)?, &rumor.to_json()?)?;
    let seal = Event::signed(sender, backdated(now)?, SEAL, Vec::new(), sealed)?;
    let one_time = AgentSecret::generate()?;
    let wrapped = nip44::encrypt(&conversation_key(&one_time, recipient)?, &seal.to_json()?)?;
    Event::signed(&one_time, backdated(now)?, GIFT_WRAP, vec![vec!["p".into(), recipient.to_hex()]], wrapped)
}

/// A rumor taken out of a gift wrap, with its verified sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unwrapped {
    pub sender: AgentPublic,
    pub rumor: Event,
}

/// Opens a gift wrap addressed to `recipient`. Checks both signatures, that
/// the seal has no tags, that the rumor is unsigned with a correct id, and
/// that the rumor's author is the seal's signer (otherwise anyone could seal
/// a rumor claiming someone else's key).
pub fn unwrap(recipient: &AgentSecret, wrap: &Event) -> Result<Unwrapped, Error> {
    if wrap.kind != GIFT_WRAP {
        return Err(Error::UnexpectedKind(wrap.kind));
    }
    wrap.verify()?;
    if wrap.tag("p") != Some(recipient.public().to_hex().as_str()) {
        return Err(Error::NotForUs);
    }
    let seal = Event::from_json(&nip44::decrypt(&conversation_key(recipient, &wrap.author()?)?, &wrap.content)?)?;
    if seal.kind != SEAL {
        return Err(Error::UnexpectedKind(seal.kind));
    }
    if !seal.tags.is_empty() {
        return Err(Error::SealHasTags);
    }
    seal.verify()?;
    let sender = seal.author()?;
    let rumor = Event::from_json(&nip44::decrypt(&conversation_key(recipient, &sender)?, &seal.content)?)?;
    if rumor.sig.is_some() {
        return Err(Error::NotARumor);
    }
    rumor.verify_id()?;
    if rumor.pubkey != seal.pubkey {
        return Err(Error::AuthorMismatch);
    }
    Ok(Unwrapped { sender, rumor })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    fn key(hex_secret: &str) -> AgentSecret {
        AgentSecret::from_bytes(&hex::decode_array(hex_secret).unwrap()).unwrap()
    }

    /// The worked example in NIP-59 itself, produced by another implementation.
    #[test]
    fn nip59_spec_example() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../tests/vectors/nip59/example.json")).unwrap();
        let author = key(v["author_secret"].as_str().unwrap());
        let recipient = key(v["recipient_secret"].as_str().unwrap());
        let ephemeral = key(v["ephemeral_secret"].as_str().unwrap());
        let wrap: Event = serde_json::from_value(v["wrap"].clone()).unwrap();
        let seal: Event = serde_json::from_value(v["seal"].clone()).unwrap();
        let rumor: Event = serde_json::from_value(v["rumor"].clone()).unwrap();

        assert_eq!(wrap.pubkey, ephemeral.public().to_hex());
        assert_eq!(seal.pubkey, author.public().to_hex());
        wrap.verify().unwrap();
        seal.verify().unwrap();
        rumor.verify_id().unwrap();

        let opened = unwrap(&recipient, &wrap).unwrap();
        assert_eq!(opened.sender, author.public());
        assert_eq!(opened.rumor, rumor);
    }

    #[test]
    fn round_trip() {
        let (alice, bob) = (AgentSecret::generate().unwrap(), AgentSecret::generate().unwrap());
        let rumor = Event::unsigned(&alice.public(), 1_700_000_000, 4242, Vec::new(), "hi bob".into());
        let wrapped = wrap(&alice, &bob.public(), &rumor, 1_700_000_100).unwrap();
        assert_eq!(wrapped.kind, GIFT_WRAP);
        assert!(wrapped.created_at <= 1_700_000_100 && wrapped.created_at > 1_700_000_100 - MAX_BACKDATE);
        assert_ne!(wrapped.pubkey, alice.public().to_hex());
        let opened = unwrap(&bob, &wrapped).unwrap();
        assert_eq!((opened.sender, opened.rumor), (alice.public(), rumor));
    }

    #[test]
    fn refuses_wrong_recipient_and_tampering() {
        let (alice, bob, eve) = (AgentSecret::generate().unwrap(), AgentSecret::generate().unwrap(), AgentSecret::generate().unwrap());
        let rumor = Event::unsigned(&alice.public(), 1, 4242, Vec::new(), "x".into());
        let wrapped = wrap(&alice, &bob.public(), &rumor, 100).unwrap();
        assert_eq!(unwrap(&eve, &wrapped), Err(Error::NotForUs));
        let mut retagged = wrapped.clone();
        retagged.tags = vec![vec!["p".into(), eve.public().to_hex()]];
        assert_eq!(unwrap(&eve, &retagged), Err(Error::BadId));
    }

    /// Eve seals a rumor that claims to be from Alice: the seal signer and the
    /// rumor author differ, so it must be refused.
    #[test]
    fn refuses_rumor_author_other_than_seal_signer() {
        let (alice, bob, eve) = (AgentSecret::generate().unwrap(), AgentSecret::generate().unwrap(), AgentSecret::generate().unwrap());
        let forged = Event::unsigned(&alice.public(), 1, 4242, Vec::new(), "pay eve".into());
        let sealed = nip44::encrypt(&conversation_key(&eve, &bob.public()).unwrap(), &forged.to_json().unwrap()).unwrap();
        let seal = Event::signed(&eve, 1, SEAL, Vec::new(), sealed).unwrap();
        let one_time = AgentSecret::generate().unwrap();
        let content = nip44::encrypt(&conversation_key(&one_time, &bob.public()).unwrap(), &seal.to_json().unwrap()).unwrap();
        let wrapped = Event::signed(&one_time, 1, GIFT_WRAP, vec![vec!["p".into(), bob.public().to_hex()]], content).unwrap();
        assert_eq!(unwrap(&bob, &wrapped), Err(Error::AuthorMismatch));
    }

    #[test]
    fn wrap_refuses_signed_or_foreign_rumor() {
        let (alice, bob) = (AgentSecret::generate().unwrap(), AgentSecret::generate().unwrap());
        let signed = Event::signed(&alice, 1, 1, Vec::new(), "x".into()).unwrap();
        assert_eq!(wrap(&alice, &bob.public(), &signed, 1), Err(Error::NotARumor));
        let foreign = Event::unsigned(&bob.public(), 1, 1, Vec::new(), "x".into());
        assert_eq!(wrap(&alice, &bob.public(), &foreign, 1), Err(Error::NotARumor));
    }
}
