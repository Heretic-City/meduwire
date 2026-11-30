use serde::{Deserialize, Serialize};

pub const DEFAULT_MANIFEST_URL: &str = "https://meduwire.com/releases/manifest.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseArtifact {
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub published_at: u64,
    pub windows_x64: Option<ReleaseArtifact>,
    pub linux_x64: Option<ReleaseArtifact>,
    pub macos_arm64: Option<ReleaseArtifact>,
    pub macos_x64: Option<ReleaseArtifact>,
    /// Ed25519 signature hex over `canonical_payload()`
    pub signature_hex: String,
}

impl ReleaseManifest {
    pub fn canonical_payload(&self) -> Vec<u8> {
        format!(
            "meduwire-release-v1|{}|{}|{}|{}|{}|{}",
            self.version,
            self.published_at,
            self.windows_x64.as_ref().map(|a| a.sha256.as_str()).unwrap_or(""),
            self.linux_x64.as_ref().map(|a| a.sha256.as_str()).unwrap_or(""),
            self.macos_arm64.as_ref().map(|a| a.sha256.as_str()).unwrap_or(""),
            self.macos_x64.as_ref().map(|a| a.sha256.as_str()).unwrap_or(""),
        )
        .into_bytes()
    }

    pub fn sign(&mut self, release_sk_seed: &[u8; 32]) -> Result<(), String> {
        let kp = meduwire_crypto::DeviceKeyPair::from_secret_bytes(*release_sk_seed, [0u8; 32])?;
        let sig = kp.sign(&self.canonical_payload());
        self.signature_hex = hex::encode(sig);
        Ok(())
    }

    pub fn verify_signature(&self, release_pk: &[u8; 32]) -> bool {
        let Ok(sig_bytes) = hex::decode(self.signature_hex.trim()) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        meduwire_crypto::DeviceKeyPair::verify_signature(
            release_pk,
            &self.canonical_payload(),
            &sig_arr,
        )
    }
}

#[derive(Debug, Clone)]
pub enum UpdateCheckResult {
    UpToDate(String),
    UpdateAvailable {
        current: String,
        latest: String,
        download_url: String,
        verified: bool,
    },
}

fn parse_semver(v: &str) -> (u64, u64, u64) {
    let clean = v.trim().trim_start_matches('v');
    let mut parts = clean.split('.');
    let maj = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let min = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let pat = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (maj, min, pat)
}

pub async fn check_for_updates(
    current_version: &str,
    manifest_url: &str,
    release_pk: Option<&[u8; 32]>,
) -> Result<UpdateCheckResult, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(6))
        .build()
        .map_err(|e| e.to_string())?;

    let manifest: ReleaseManifest = client
        .get(manifest_url)
        .send()
        .await
        .map_err(|e| format!("Failed to reach update server: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Invalid manifest JSON: {e}"))?;

    let verified = match release_pk {
        Some(pk) => {
            if !manifest.verify_signature(pk) {
                return Err("Release manifest signature verification FAILED".into());
            }
            true
        }
        None => false,
    };

    if parse_semver(&manifest.version) > parse_semver(current_version) {
        let download_url = if cfg!(target_os = "windows") {
            manifest.windows_x64.as_ref().map(|a| a.url.clone())
        } else if cfg!(target_os = "macos") {
            if cfg!(target_arch = "aarch64") {
                manifest.macos_arm64.as_ref().map(|a| a.url.clone())
            } else {
                manifest.macos_x64.as_ref().map(|a| a.url.clone())
            }
        } else {
            manifest.linux_x64.as_ref().map(|a| a.url.clone())
        }
        .unwrap_or_else(|| "https://github.com/Heretic-City/meduwire/releases/latest".to_string());

        Ok(UpdateCheckResult::UpdateAvailable {
            current: current_version.to_string(),
            latest: manifest.version,
            download_url,
            verified,
        })
    } else {
        Ok(UpdateCheckResult::UpToDate(current_version.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meduwire_crypto::DeviceKeyPair;

    #[test]
    fn release_manifest_signature_roundtrip() {
        let keys = DeviceKeyPair::generate();
        let mut m = ReleaseManifest {
            version: "0.2.0".to_string(),
            published_at: 1_796_000_000,
            windows_x64: Some(ReleaseArtifact {
                url: "https://meduwire.com/releases/meduwire-windows-x64.zip".to_string(),
                sha256: "deadbeef".to_string(),
            }),
            linux_x64: None,
            macos_arm64: None,
            macos_x64: None,
            signature_hex: String::new(),
        };
        let sig = keys.sign(&m.canonical_payload());
        m.signature_hex = hex::encode(sig);

        assert!(m.verify_signature(&keys.sign_pk));

        let mut tampered = m.clone();
        tampered.version = "9.9.9".to_string();
        assert!(!tampered.verify_signature(&keys.sign_pk));
    }
}
