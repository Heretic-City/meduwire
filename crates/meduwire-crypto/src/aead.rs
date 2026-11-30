use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use rand::rngs::OsRng;
use std::fmt;

// ---------------------------------------------------------------------------
// CryptoError
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum CryptoError {
    EncryptionFailed,
    DecryptionFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncryptionFailed => write!(f, "AEAD encryption failed"),
            Self::DecryptionFailed => write!(f, "AEAD decryption failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

// ---------------------------------------------------------------------------
// AAD builder
// ---------------------------------------------------------------------------

/// Build the additional authenticated data (AAD) for a message frame.
///
/// Layout (big‑endian):
/// ```text
/// version             : 1
/// msg_type            : 1
/// sender_routing_id   : 32
/// recipient_routing_id: 32
/// counter             : 8
/// ```
pub fn build_aad(
    version: u8,
    msg_type: u8,
    sender_routing_id: &[u8; 32],
    recipient_routing_id: &[u8; 32],
    counter: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + 1 + 32 + 32 + 8);
    aad.push(version);
    aad.push(msg_type);
    aad.extend_from_slice(sender_routing_id);
    aad.extend_from_slice(recipient_routing_id);
    aad.extend_from_slice(&counter.to_be_bytes());
    aad
}

// ---------------------------------------------------------------------------
// seal / open
// ---------------------------------------------------------------------------

/// Encrypt `plaintext` with XChaCha20‑Poly1305 using a random 24‑byte nonce.
///
/// Returns `(ciphertext_with_tag, nonce)`.
pub fn seal(
    message_key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; 24]), CryptoError> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(message_key).map_err(|_| CryptoError::EncryptionFailed)?;

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok((ciphertext, nonce_bytes))
}

/// Decrypt `ciphertext` with XChaCha20‑Poly1305.
pub fn open(
    message_key: &[u8; 32],
    ciphertext: &[u8],
    nonce: &[u8; 24],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(message_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let xnonce = XNonce::from_slice(nonce);

    cipher
        .decrypt(
            xnonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; 32] {
        [0x42; 32]
    }

    fn test_aad() -> Vec<u8> {
        build_aad(1, 0x01, &[0xAA; 32], &[0xBB; 32], 7)
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = test_key();
        let aad = test_aad();
        let plaintext = b"hello hereticcity";

        let (ct, nonce) = seal(&key, plaintext, &aad).expect("seal");
        let pt = open(&key, &ct, &nonce, &aad).expect("open");
        assert_eq!(pt, plaintext);
    }

    #[test]
    fn wrong_key_fails() {
        let key = test_key();
        let aad = test_aad();
        let (ct, nonce) = seal(&key, b"secret", &aad).expect("seal");

        let bad_key = [0xFF; 32];
        assert!(open(&bad_key, &ct, &nonce, &aad).is_err());
    }

    #[test]
    fn tampered_aad_fails() {
        let key = test_key();
        let aad = test_aad();
        let (ct, nonce) = seal(&key, b"secret", &aad).expect("seal");

        let bad_aad = build_aad(1, 0x02, &[0xAA; 32], &[0xBB; 32], 7);
        assert!(open(&key, &ct, &nonce, &bad_aad).is_err());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = test_key();
        let aad = test_aad();
        let (mut ct, nonce) = seal(&key, b"secret", &aad).expect("seal");
        ct[0] ^= 0xFF;
        assert!(open(&key, &ct, &nonce, &aad).is_err());
    }

    #[test]
    fn build_aad_length() {
        let aad = test_aad();
        assert_eq!(aad.len(), 1 + 1 + 32 + 32 + 8); // 74
    }

    #[test]
    fn unique_nonces() {
        let key = test_key();
        let aad = test_aad();
        let (_, n1) = seal(&key, b"a", &aad).unwrap();
        let (_, n2) = seal(&key, b"a", &aad).unwrap();
        // Extremely unlikely (2^-192) to collide; this is a sanity check
        assert_ne!(n1, n2);
    }
}
