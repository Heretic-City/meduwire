//! Encrypted R2 media upload/download helpers for CLI and GUI.

use std::path::{Path, PathBuf};

use meduwire_crypto::{decrypt_media, encrypt_media, MediaEnvelope};

pub const DEFAULT_MEDIA_GATEWAY_URL: &str = "https://meduwire-media.meduwire.workers.dev";

#[derive(serde::Deserialize)]
struct GatewayUploadResponse {
    get_url: String,
}

fn guess_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ogg") | Some("opus") => "audio/ogg",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("mp4") => "video/mp4",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
}

/// Encrypt a local file client-side (`XChaCha20-Poly1305`) and PUT the opaque blob
/// to a presigned Cloudflare R2 URL, returning the E2EE `MediaEnvelope`.
pub async fn upload_encrypted_media(
    file_path: &Path,
    presigned_put_url: &str,
    download_url: &str,
) -> Result<MediaEnvelope, String> {
    let raw = std::fs::read(file_path)
        .map_err(|e| format!("Failed to read file: {e}"))?;
    let blob = encrypt_media(&raw).map_err(|e| format!("Encrypt failed: {e}"))?;
    let filename = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment.bin")
        .to_string();
    let mime_type = guess_mime(file_path).to_string();

    let parsed_put = reqwest::Url::parse(presigned_put_url.trim())
        .map_err(|e| format!("Invalid R2 PUT URL '{}': {e}", presigned_put_url.trim()))?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .put(parsed_put)
        .header("Content-Type", "application/octet-stream")
        .body(blob.ciphertext)
        .send()
        .await
        .map_err(|e| format!("R2 upload failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("R2 upload rejected with HTTP {}", resp.status()));
    }

    Ok(MediaEnvelope {
        filename,
        mime_type,
        byte_len: blob.plaintext_len,
        url: download_url.to_string(),
        sha256: blob.sha256_hex,
        file_key_hex: hex::encode(blob.file_key),
        nonce_hex: hex::encode(blob.nonce),
    })
}

/// Encrypt a local file client-side (`XChaCha20-Poly1305`) and POST the opaque blob
/// to the MeduWire Cloudflare R2 Worker gateway (`POST /v1/upload`).
pub async fn upload_encrypted_media_via_gateway(
    file_path: &Path,
    gateway_url: &str,
    upload_token: Option<&str>,
) -> Result<MediaEnvelope, String> {
    let raw = std::fs::read(file_path).map_err(|e| format!("Failed to read file: {e}"))?;
    let blob = encrypt_media(&raw).map_err(|e| format!("Encrypt failed: {e}"))?;
    let filename = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment.bin")
        .to_string();
    let mime_type = guess_mime(file_path).to_string();

    let endpoint = format!("{}/v1/upload", gateway_url.trim().trim_end_matches('/'));
    let parsed_endpoint = reqwest::Url::parse(&endpoint)
        .map_err(|e| format!("Invalid R2 gateway URL '{endpoint}': {e}"))?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client
        .post(parsed_endpoint)
        .header("Content-Type", "application/octet-stream")
        .body(blob.ciphertext);
    if let Some(tok) = upload_token.map(str::trim).filter(|t| !t.is_empty()) {
        req = req.header("X-MeduWire-Upload-Token", tok);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("R2 gateway upload failed: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("R2 gateway returned HTTP {status}: {body}"));
    }
    let parsed: GatewayUploadResponse = resp
        .json()
        .await
        .map_err(|e| format!("Invalid R2 gateway response: {e}"))?;

    Ok(MediaEnvelope {
        filename,
        mime_type,
        byte_len: blob.plaintext_len,
        url: parsed.get_url,
        sha256: blob.sha256_hex,
        file_key_hex: hex::encode(blob.file_key),
        nonce_hex: hex::encode(blob.nonce),
    })
}

/// Download an opaque R2 media blob, verify SHA-256, decrypt, and save safely to `dest_dir`.
pub async fn download_and_decrypt_media(
    envelope: &MediaEnvelope,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let key_bytes = hex::decode(envelope.file_key_hex.trim())
        .map_err(|e| format!("Invalid file key hex: {e}"))?;
    let file_key: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| "file_key must be 32 bytes".to_string())?;
    let nonce_bytes = hex::decode(envelope.nonce_hex.trim())
        .map_err(|e| format!("Invalid nonce hex: {e}"))?;
    let nonce: [u8; 24] = nonce_bytes
        .try_into()
        .map_err(|_| "nonce must be 24 bytes".to_string())?;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(&envelope.url)
        .send()
        .await
        .map_err(|e| format!("R2 download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("R2 download returned HTTP {}", resp.status()));
    }
    let ciphertext = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed reading R2 body: {e}"))?;

    let plaintext = decrypt_media(&ciphertext, &file_key, &nonce, &envelope.sha256)
        .map_err(|e| format!("Media integrity/decryption failed: {e}"))?;

    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("Failed to create destination dir: {e}"))?;
    let safe_name = Path::new(&envelope.filename)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment.bin");
    let out_path = dest_dir.join(safe_name);
    std::fs::write(&out_path, &plaintext)
        .map_err(|e| format!("Failed to write decrypted file: {e}"))?;
    Ok(out_path)
}
