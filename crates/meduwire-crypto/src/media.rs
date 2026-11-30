//! Client-side encrypted media & file sharing primitives (`XChaCha20-Poly1305` + SHA-256).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::aead::{open, seal, CryptoError};

pub const MEDIA_AAD: &[u8] = b"meduwire-media-v1";
pub const MEDIA_ENVELOPE_PREFIX: &str = "meduwire-media-v1:";

#[derive(Debug, Clone)]
pub struct EncryptedMediaBlob {
    pub ciphertext: Vec<u8>,
    pub file_key: [u8; 32],
    pub nonce: [u8; 24],
    pub sha256_hex: String,
    pub plaintext_len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaEnvelope {
    pub filename: String,
    pub mime_type: String,
    pub byte_len: u64,
    pub url: String,
    pub sha256: String,
    pub file_key_hex: String,
    pub nonce_hex: String,
}

impl MediaEnvelope {
    pub fn to_wire_text(&self) -> Result<String, serde_json::Error> {
        Ok(format!(
            "{}{}",
            MEDIA_ENVELOPE_PREFIX,
            serde_json::to_string(self)?
        ))
    }

    pub fn from_wire_text(s: &str) -> Option<Self> {
        let json = s.trim().strip_prefix(MEDIA_ENVELOPE_PREFIX)?;
        serde_json::from_str(json).ok()
    }
}

/// Encrypt raw file bytes locally with a fresh random 256-bit key.
pub fn encrypt_media(plaintext: &[u8]) -> Result<EncryptedMediaBlob, CryptoError> {
    let mut file_key = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut file_key);
    let (ciphertext, nonce) = seal(&file_key, plaintext, MEDIA_AAD)?;
    let digest = Sha256::digest(&ciphertext);
    Ok(EncryptedMediaBlob {
        ciphertext,
        file_key,
        nonce,
        sha256_hex: hex::encode(digest),
        plaintext_len: plaintext.len() as u64,
    })
}

/// Verify SHA-256 integrity and decrypt an opaque R2 media blob.
pub fn decrypt_media(
    ciphertext: &[u8],
    file_key: &[u8; 32],
    nonce: &[u8; 24],
    expected_sha256_hex: &str,
) -> Result<Vec<u8>, CryptoError> {
    let actual = hex::encode(Sha256::digest(ciphertext));
    if actual != expected_sha256_hex.trim().to_lowercase() {
        return Err(CryptoError::DecryptionFailed);
    }
    open(file_key, ciphertext, nonce, MEDIA_AAD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_encrypt_decrypt_and_tamper_check() {
        let data = b"PNG\x89binary-image-payload-for-r2-test";
        let blob = encrypt_media(data).unwrap();
        let plain = decrypt_media(&blob.ciphertext, &blob.file_key, &blob.nonce, &blob.sha256_hex)
            .unwrap();
        assert_eq!(plain, data);

        // Wrong SHA-256 fails before decrypting
        assert!(decrypt_media(&blob.ciphertext, &blob.file_key, &blob.nonce, "0000").is_err());

        // Wire envelope roundtrip
        let env = MediaEnvelope {
            filename: "screenshot.png".into(),
            mime_type: "image/png".into(),
            byte_len: blob.plaintext_len,
            url: "https://r2.meduwire.com/opaque/abc".into(),
            sha256: blob.sha256_hex,
            file_key_hex: hex::encode(blob.file_key),
            nonce_hex: hex::encode(blob.nonce),
        };
        let wire = env.to_wire_text().unwrap();
        let parsed = MediaEnvelope::from_wire_text(&wire).unwrap();
        assert_eq!(parsed.filename, "screenshot.png");
    }
}
