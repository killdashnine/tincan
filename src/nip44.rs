//! NIP-44 version 2 authenticated encryption.

use chacha20::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::base64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidSecret,
    InvalidPublicKey,
    InvalidPlaintextLength,
    InvalidPayload,
    UnknownVersion,
    InvalidMac,
    InvalidPadding,
    Random,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidSecret => "invalid secret key",
            Self::InvalidPublicKey => "invalid public key",
            Self::InvalidPlaintextLength => "invalid plaintext length",
            Self::InvalidPayload => "invalid payload",
            Self::UnknownVersion => "unknown encryption version",
            Self::InvalidMac => "invalid message authentication code",
            Self::InvalidPadding => "invalid padding",
            Self::Random => "random nonce generation failed",
        })
    }
}

impl std::error::Error for Error {}

/// Derives a conversation key from a secret scalar and an x-only public key.
pub fn conversation_key(secret: &[u8; 32], public_x: &[u8; 32]) -> Result<[u8; 32], Error> {
    let secret = k256::SecretKey::from_bytes(secret.into()).map_err(|_| Error::InvalidSecret)?;
    let mut compressed = [0u8; 33];
    compressed[0] = 2;
    compressed[1..].copy_from_slice(public_x);
    let public = k256::PublicKey::from_sec1_bytes(&compressed).map_err(|_| Error::InvalidPublicKey)?;
    let shared = k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    let (prk, _) = Hkdf::<Sha256>::extract(Some(b"nip44-v2"), shared.raw_secret_bytes());
    Ok(prk.into())
}

/// ChaCha20 key, ChaCha20 nonce, HMAC key.
pub(crate) type MessageKeys = ([u8; 32], [u8; 12], [u8; 32]);

pub(crate) fn message_keys(conversation_key: &[u8; 32], nonce: &[u8; 32]) -> Result<MessageKeys, Error> {
    // Neither call can fail for a 32-byte PRK and a 76-byte output; map the
    // impossible errors instead of panicking.
    let hkdf = Hkdf::<Sha256>::from_prk(conversation_key).map_err(|_| Error::InvalidPayload)?;
    let mut expanded = [0u8; 76];
    hkdf.expand(nonce, &mut expanded).map_err(|_| Error::InvalidPayload)?;
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    let mut mac_key = [0u8; 32];
    key.copy_from_slice(&expanded[..32]);
    iv.copy_from_slice(&expanded[32..44]);
    mac_key.copy_from_slice(&expanded[44..]);
    expanded.fill(0);
    Ok((key, iv, mac_key))
}

/// Computes the padding bucket for a positive length, rejecting arithmetic overflow.
/// Encryption separately limits plaintext to 65,535 bytes.
pub fn calc_padded_len(unpadded_len: usize) -> Result<usize, Error> {
    if unpadded_len == 0 {
        return Err(Error::InvalidPlaintextLength);
    }
    if unpadded_len <= 32 {
        return Ok(32);
    }
    let next_power = unpadded_len.checked_next_power_of_two().ok_or(Error::InvalidPlaintextLength)?;
    let chunk = if next_power <= 256 { 32 } else { next_power / 8 };
    Ok(chunk * ((unpadded_len - 1) / chunk + 1))
}

/// Encrypts using a supplied nonce. Never reuse a nonce with the same conversation key.
pub fn encrypt_with_nonce(conversation_key: &[u8; 32], plaintext: &str, nonce: &[u8; 32]) -> Result<String, Error> {
    if !(1..=65535).contains(&plaintext.len()) {
        return Err(Error::InvalidPlaintextLength);
    }
    let mut ciphertext = vec![0u8; 2 + calc_padded_len(plaintext.len())?];
    ciphertext[..2].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());
    ciphertext[2..2 + plaintext.len()].copy_from_slice(plaintext.as_bytes());
    let (key, iv, mac_key) = message_keys(conversation_key, nonce)?;
    chacha20::ChaCha20::new(&key.into(), &iv.into()).apply_keystream(&mut ciphertext);
    let mut mac = Hmac::<Sha256>::new_from_slice(&mac_key).map_err(|_| Error::InvalidMac)?;
    mac.update(nonce);
    mac.update(&ciphertext);
    let mut payload = Vec::with_capacity(65 + ciphertext.len());
    payload.push(2);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&ciphertext);
    payload.extend_from_slice(&mac.finalize().into_bytes());
    Ok(base64::encode(&payload))
}

/// Encrypts using a fresh random 32-byte nonce.
pub fn encrypt(conversation_key: &[u8; 32], plaintext: &str) -> Result<String, Error> {
    if !(1..=65535).contains(&plaintext.len()) {
        return Err(Error::InvalidPlaintextLength);
    }
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    encrypt_with_nonce(conversation_key, plaintext, &nonce)
}

/// Authenticates a payload before decrypting and validating its padding and UTF-8.
pub fn decrypt(conversation_key: &[u8; 32], payload: &str) -> Result<String, Error> {
    if payload.starts_with('#') {
        return Err(Error::UnknownVersion);
    }
    if !(132..=87472).contains(&payload.len()) {
        return Err(Error::InvalidPayload);
    }
    let decoded = base64::decode(payload).map_err(|_| Error::InvalidPayload)?;
    if !(99..=65603).contains(&decoded.len()) {
        return Err(Error::InvalidPayload);
    }
    if decoded[0] != 2 {
        return Err(Error::UnknownVersion);
    }
    let nonce = decoded[1..33].try_into().map_err(|_| Error::InvalidPayload)?;
    let (key, iv, mac_key) = message_keys(conversation_key, nonce)?;
    let mac_start = decoded.len() - 32;
    let mut mac = Hmac::<Sha256>::new_from_slice(&mac_key).map_err(|_| Error::InvalidMac)?;
    mac.update(&decoded[1..mac_start]);
    mac.verify_slice(&decoded[mac_start..]).map_err(|_| Error::InvalidMac)?;
    let mut padded = decoded[33..mac_start].to_vec();
    chacha20::ChaCha20::new(&key.into(), &iv.into()).apply_keystream(&mut padded);
    let len = usize::from(u16::from_be_bytes([padded[0], padded[1]]));
    let padded_len = calc_padded_len(len).map_err(|_| Error::InvalidPadding)?;
    if padded.len() != 2 + padded_len || padded[2 + len..].iter().any(|&byte| byte != 0) {
        return Err(Error::InvalidPadding);
    }
    String::from_utf8(padded[2..2 + len].to_vec()).map_err(|_| Error::InvalidPayload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::sec1::ToSec1Point;
    use serde_json::Value;
    use sha2::Digest;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/nip44/nip44.vectors.json")).unwrap()
    }

    fn hex<const N: usize>(value: &Value) -> [u8; N] {
        let text = value.as_str().unwrap();
        assert_eq!(text.len(), N * 2);
        std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    }

    fn public_x(secret: &[u8; 32]) -> [u8; 32] {
        let public = k256::SecretKey::from_bytes(secret.into()).unwrap().public_key().to_sec1_point(true);
        public.as_bytes()[1..].try_into().unwrap()
    }

    #[test]
    fn valid_conversation_keys() {
        let vectors = vectors();
        let mut count = 0;
        for v in vectors["v2"]["valid"]["get_conversation_key"].as_array().unwrap() {
            assert_eq!(conversation_key(&hex(&v["sec1"]), &hex(&v["pub2"])), Ok(hex(&v["conversation_key"])));
            count += 1;
        }
        assert_eq!(count, 35);
    }

    #[test]
    fn valid_message_keys() {
        let vectors = vectors();
        let group = &vectors["v2"]["valid"]["get_message_keys"];
        let key = hex(&group["conversation_key"]);
        let mut count = 0;
        for v in group["keys"].as_array().unwrap() {
            assert_eq!(
                message_keys(&key, &hex(&v["nonce"])).unwrap(),
                (hex(&v["chacha_key"]), hex(&v["chacha_nonce"]), hex(&v["hmac_key"]))
            );
            count += 1;
        }
        assert_eq!(count, 32);
    }

    #[test]
    fn valid_padded_lengths() {
        let vectors = vectors();
        let mut count = 0;
        for v in vectors["v2"]["valid"]["calc_padded_len"].as_array().unwrap() {
            assert_eq!(calc_padded_len(v[0].as_u64().unwrap() as usize), Ok(v[1].as_u64().unwrap() as usize));
            count += 1;
        }
        assert_eq!(count, 24);
    }

    #[test]
    fn valid_encrypt_decrypt() {
        let vectors = vectors();
        let mut count = 0;
        for v in vectors["v2"]["valid"]["encrypt_decrypt"].as_array().unwrap() {
            let key = hex(&v["conversation_key"]);
            let sec1 = hex(&v["sec1"]);
            let sec2 = hex(&v["sec2"]);
            assert_eq!(conversation_key(&sec1, &public_x(&sec2)), Ok(key));
            assert_eq!(conversation_key(&sec2, &public_x(&sec1)), Ok(key));
            let plaintext = v["plaintext"].as_str().unwrap();
            let payload = v["payload"].as_str().unwrap();
            assert_eq!(encrypt_with_nonce(&key, plaintext, &hex(&v["nonce"])).unwrap(), payload);
            assert_eq!(decrypt(&key, payload).unwrap(), plaintext);
            count += 1;
        }
        assert_eq!(count, 10);
    }

    #[test]
    fn valid_long_messages() {
        let vectors = vectors();
        let mut count = 0;
        for v in vectors["v2"]["valid"]["encrypt_decrypt_long_msg"].as_array().unwrap() {
            let key = hex(&v["conversation_key"]);
            let plaintext = v["pattern"].as_str().unwrap().repeat(v["repeat"].as_u64().unwrap() as usize);
            assert_eq!(Sha256::digest(plaintext.as_bytes()).as_slice(), hex::<32>(&v["plaintext_sha256"]));
            let payload = encrypt_with_nonce(&key, &plaintext, &hex(&v["nonce"])).unwrap();
            assert_eq!(Sha256::digest(payload.as_bytes()).as_slice(), hex::<32>(&v["payload_sha256"]));
            assert_eq!(decrypt(&key, &payload).unwrap(), plaintext);
            count += 1;
        }
        assert_eq!(count, 3);
    }

    #[test]
    fn invalid_encrypt_lengths() {
        let vectors = vectors();
        let mut count = 0;
        for v in vectors["v2"]["invalid"]["encrypt_msg_lengths"].as_array().unwrap() {
            let plaintext = "a".repeat(v.as_u64().unwrap() as usize);
            assert_eq!(encrypt_with_nonce(&[0; 32], &plaintext, &[0; 32]), Err(Error::InvalidPlaintextLength));
            assert_eq!(encrypt(&[0; 32], &plaintext), Err(Error::InvalidPlaintextLength));
            count += 1;
        }
        assert_eq!(count, 4);
    }

    #[test]
    fn invalid_conversation_keys() {
        let vectors = vectors();
        let mut count = 0;
        for v in vectors["v2"]["invalid"]["get_conversation_key"].as_array().unwrap() {
            assert!(conversation_key(&hex(&v["sec1"]), &hex(&v["pub2"])).is_err(), "{}", v["note"]);
            count += 1;
        }
        assert_eq!(count, 8);
    }

    #[test]
    fn invalid_decrypt() {
        let vectors = vectors();
        let mut count = 0;
        for v in vectors["v2"]["invalid"]["decrypt"].as_array().unwrap() {
            let note = v["note"].as_str().unwrap();
            let expected = if note.starts_with("unknown encryption version") {
                Error::UnknownVersion
            } else if note == "invalid MAC" {
                Error::InvalidMac
            } else if note == "invalid padding" {
                Error::InvalidPadding
            } else {
                Error::InvalidPayload
            };
            assert_eq!(decrypt(&hex(&v["conversation_key"]), v["payload"].as_str().unwrap()), Err(expected), "{note}");
            count += 1;
        }
        assert_eq!(count, 12);
    }

    // Create authenticated malformed plaintexts to exercise checks after MAC verification.
    fn authenticated_payload(padded: &[u8]) -> String {
        let (key, iv, mac_key) = message_keys(&[0; 32], &[0; 32]).unwrap();
        let mut ciphertext = padded.to_vec();
        chacha20::ChaCha20::new(&key.into(), &iv.into()).apply_keystream(&mut ciphertext);
        let mut payload = vec![0; 33];
        payload[0] = 2;
        payload.extend_from_slice(&ciphertext);
        let mut mac = Hmac::<Sha256>::new_from_slice(&mac_key).unwrap();
        mac.update(&payload[1..]);
        payload.extend_from_slice(&mac.finalize().into_bytes());
        base64::encode(&payload)
    }

    #[test]
    fn authenticated_padding_utf8_and_mac_order() {
        let mut padded = vec![0; 34];
        padded[1] = 1;
        padded[2] = b'a';
        padded[33] = 1;
        let payload = authenticated_payload(&padded);
        assert_eq!(decrypt(&[0; 32], &payload), Err(Error::InvalidPadding));
        let mut corrupted = base64::decode(&payload).unwrap();
        *corrupted.last_mut().unwrap() ^= 1;
        assert_eq!(decrypt(&[0; 32], &base64::encode(&corrupted)), Err(Error::InvalidMac));
        padded[33] = 0;
        padded[2] = 0xff;
        assert_eq!(decrypt(&[0; 32], &authenticated_payload(&padded)), Err(Error::InvalidPayload));
        padded[0] = 0xff;
        padded[1] = 0xff;
        assert_eq!(decrypt(&[0; 32], &authenticated_payload(&padded)), Err(Error::InvalidPadding));
        assert_eq!(calc_padded_len(0), Err(Error::InvalidPlaintextLength));
        assert_eq!(calc_padded_len(usize::MAX), Err(Error::InvalidPlaintextLength));
    }

    #[test]
    fn random_nonce_round_trip_and_byte_limits() {
        let plaintext = "a\0🍕";
        let payload = encrypt(&[7; 32], plaintext).unwrap();
        assert_eq!(decrypt(&[7; 32], &payload).unwrap(), plaintext);
        assert_eq!(encrypt_with_nonce(&[0; 32], &"🦄".repeat(16384), &[0; 32]), Err(Error::InvalidPlaintextLength));
    }
}
