use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey, Signature};

use crate::cert::{AuthError, DeviceCert, AUTH_TYPE_LOCAL, AUTH_TYPE_STARKNET};
use crate::keys::derive_local_address;

// ---------------------------------------------------------------------------
// IdentityVerifier trait
// ---------------------------------------------------------------------------

#[async_trait]
pub trait IdentityVerifier: Send + Sync {
    /// Verify that `cert` is currently valid and bears a legitimate wallet
    /// signature.  `now_unix` is the current unix epoch in seconds.
    async fn verify_device_cert(
        &self,
        cert: &DeviceCert,
        now_unix: u64,
    ) -> Result<(), AuthError>;
}

// ---------------------------------------------------------------------------
// LocalMockVerifier — for tests and local development
// ---------------------------------------------------------------------------

/// A mock verifier that uses an Ed25519 root key to sign/verify certs instead
/// of calling Starknet.  The "wallet signature" is an Ed25519 signature over
/// [`DeviceCert::signing_payload`] stored in `wallet_signature[0..2]` (two
/// 32‑byte felt words = 64 bytes).
pub struct LocalMockVerifier {
    root_key: SigningKey,
}

impl LocalMockVerifier {
    /// Create a verifier from a 32‑byte root secret.
    pub fn new(root_secret: [u8; 32]) -> Self {
        Self {
            root_key: SigningKey::from_bytes(&root_secret),
        }
    }

    /// Return the root verifying (public) key bytes.
    pub fn root_pk(&self) -> [u8; 32] {
        self.root_key.verifying_key().to_bytes()
    }

    /// Sign `cert` with the mock root key and store the signature in
    /// `wallet_signature` as two 32‑byte felt words.
    pub fn mock_sign_cert(&self, cert: &mut DeviceCert) {
        let payload = cert.signing_payload();
        let sig: Signature = self.root_key.sign(&payload);
        let sig_bytes = sig.to_bytes();
        let mut felt0 = [0u8; 32];
        let mut felt1 = [0u8; 32];
        felt0.copy_from_slice(&sig_bytes[..32]);
        felt1.copy_from_slice(&sig_bytes[32..64]);
        cert.wallet_signature = vec![felt0, felt1];
    }
}

#[async_trait]
impl IdentityVerifier for LocalMockVerifier {
    async fn verify_device_cert(
        &self,
        cert: &DeviceCert,
        now_unix: u64,
    ) -> Result<(), AuthError> {
        // 1. Expiry check
        if cert.is_expired(now_unix) {
            return Err(AuthError::Expired);
        }

        // 2. Reconstruct Ed25519 signature from wallet_signature[0..2]
        if cert.wallet_signature.len() < 2 {
            return Err(AuthError::InvalidSignature);
        }
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&cert.wallet_signature[0]);
        sig_bytes[32..64].copy_from_slice(&cert.wallet_signature[1]);
        let signature = Signature::from_bytes(&sig_bytes);

        // 3. Verify against root public key
        let verifying_key = self.root_key.verifying_key();
        let payload = cert.signing_payload();
        verifying_key
            .verify(&payload, &signature)
            .map_err(|_| AuthError::InvalidSignature)?;

        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::RwLock;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant};
#[cfg(not(target_arch = "wasm32"))]
use serde_json::json;
use sha3::{Digest, Keccak256};
use starknet_crypto::{poseidon_hash_many, Felt};

fn starknet_keccak(data: &[u8]) -> Felt {
    let mut hash: [u8; 32] = Keccak256::digest(data).into();
    hash[0] &= 0x03; // mask to 250 bits
    Felt::from_bytes_be(&hash)
}

fn snip12_domain_hash(chain_id: Felt) -> Felt {
    let domain_type_hash = Felt::from_hex_unchecked(
        "0x1ff2f602e42168014d405a94f75e8a93d640751d71d16311266e140d8b0a210",
    );
    poseidon_hash_many(&[
        domain_type_hash,
        Felt::from_bytes_be_slice(b"MeduWire"),
        Felt::from_bytes_be_slice(b"1"),
        chain_id,
        Felt::ONE, // revision = 1
    ])
}

fn device_cert_struct_hash(cert: &DeviceCert) -> Felt {
    let type_hash = starknet_keccak(
        b"\"DeviceCert\"(\"account\":\"ContractAddress\",\"sign_pk_low\":\"u128\",\"sign_pk_high\":\"u128\",\"kex_pk_low\":\"u128\",\"kex_pk_high\":\"u128\",\"nonce\":\"u128\",\"issued_at\":\"timestamp\",\"expires_at\":\"timestamp\")",
    );

    let account = Felt::from_bytes_be(&cert.starknet_address);
    let (sign_low, sign_high) = split_u256_be(&cert.device_sign_pk);
    let (kex_low, kex_high) = split_u256_be(&cert.device_kex_pk);

    poseidon_hash_many(&[
        type_hash,
        account,
        Felt::from(sign_low),
        Felt::from(sign_high),
        Felt::from(kex_low),
        Felt::from(kex_high),
        Felt::from(cert.nonce as u128),
        Felt::from(cert.issued_at),
        Felt::from(cert.expires_at),
    ])
}

pub fn compute_snip12_message_hash(cert: &DeviceCert) -> Felt {
    let chain_id = Felt::from_bytes_be(&cert.chain_id);
    let account = Felt::from_bytes_be(&cert.starknet_address);
    poseidon_hash_many(&[
        Felt::from_bytes_be_slice(b"StarkNet Message"),
        snip12_domain_hash(chain_id),
        account,
        device_cert_struct_hash(cert),
    ])
}

fn split_u256_be(bytes: &[u8; 32]) -> (u128, u128) {
    let high = u128::from_be_bytes(bytes[0..16].try_into().unwrap());
    let low = u128::from_be_bytes(bytes[16..32].try_into().unwrap());
    (low, high)
}

/// Build the SNIP-12 Rev 1 `TypedData` JSON matching [`compute_snip12_message_hash`]
/// so Starknet wallets (such as ThornKey) can sign a `DeviceCert` (`0x02`).
pub fn build_snip12_typed_data_json(cert: &DeviceCert) -> serde_json::Value {
    let account = format!("{:#x}", Felt::from_bytes_be(&cert.starknet_address));
    let (sign_low, sign_high) = split_u256_be(&cert.device_sign_pk);
    let (kex_low, kex_high) = split_u256_be(&cert.device_kex_pk);
    let chain_id = if cert.chain_id == crate::SN_MAIN {
        serde_json::Value::String("SN_MAIN".to_string())
    } else {
        serde_json::Value::String(format!("{:#x}", Felt::from_bytes_be(&cert.chain_id)))
    };

    serde_json::json!({
        "types": {
            "StarknetDomain": [
                { "name": "name", "type": "shortstring" },
                { "name": "version", "type": "shortstring" },
                { "name": "chainId", "type": "shortstring" },
                { "name": "revision", "type": "shortstring" }
            ],
            "DeviceCert": [
                { "name": "account", "type": "ContractAddress" },
                { "name": "sign_pk_low", "type": "u128" },
                { "name": "sign_pk_high", "type": "u128" },
                { "name": "kex_pk_low", "type": "u128" },
                { "name": "kex_pk_high", "type": "u128" },
                { "name": "nonce", "type": "u128" },
                { "name": "issued_at", "type": "timestamp" },
                { "name": "expires_at", "type": "timestamp" }
            ]
        },
        "primaryType": "DeviceCert",
        "domain": {
            "name": "MeduWire",
            "version": "1",
            "chainId": chain_id,
            "revision": "1"
        },
        "message": {
            "account": account,
            "sign_pk_low": sign_low.to_string(),
            "sign_pk_high": sign_high.to_string(),
            "kex_pk_low": kex_low.to_string(),
            "kex_pk_high": kex_high.to_string(),
            "nonce": cert.nonce.to_string(),
            "issued_at": cert.issued_at.to_string(),
            "expires_at": cert.expires_at.to_string()
        }
    })
}

/// Parse a hex or decimal Starknet felt string into a 32-byte big-endian word.
pub fn parse_starknet_felt_be(s: &str) -> Result<[u8; 32], String> {
    let trimmed = s.trim();
    let felt = if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        Felt::from_hex(trimmed).map_err(|e| format!("invalid felt hex '{trimmed}': {e}"))?
    } else {
        Felt::from_dec_str(trimmed).map_err(|e| format!("invalid felt dec '{trimmed}': {e}"))?
    };
    Ok(felt.to_bytes_be())
}

#[cfg(not(target_arch = "wasm32"))]
pub struct StarknetRpcVerifier {
    rpc_url: String,
    http: reqwest::Client,
    cache: RwLock<HashMap<[u8; 32], Instant>>,
    cache_ttl: Duration,
}

#[cfg(not(target_arch = "wasm32"))]
impl StarknetRpcVerifier {
    pub fn new(rpc_url: impl Into<String>, cache_ttl: Duration) -> Self {
        Self {
            rpc_url: rpc_url.into(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .expect("reqwest client"),
            cache: RwLock::new(HashMap::new()),
            cache_ttl,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[async_trait]
impl IdentityVerifier for StarknetRpcVerifier {
    async fn verify_device_cert(&self, cert: &DeviceCert, now_unix: u64) -> Result<(), AuthError> {
        if cert.is_expired(now_unix) {
            return Err(AuthError::Expired);
        }
        if cert.wallet_signature.is_empty() {
            return Err(AuthError::InvalidSignature);
        }

        let rid = cert.routing_id();
        if let Ok(guard) = self.cache.read() {
            if let Some(&verified_at) = guard.get(&rid) {
                if verified_at.elapsed() < self.cache_ttl {
                    return Ok(());
                }
            }
        }

        let msg_hash = compute_snip12_message_hash(cert);
        let selector = "0x028420862938116cb3bbdbedee07451ccc54d4e947f0d29e95027a3357f0c92b";
        let contract_addr = format!("0x{}", hex::encode(cert.starknet_address));

        let mut calldata = Vec::with_capacity(2 + cert.wallet_signature.len());
        calldata.push(format!("{:#x}", msg_hash));
        calldata.push(format!("{:#x}", cert.wallet_signature.len()));
        for sig_felt in &cert.wallet_signature {
            calldata.push(format!("0x{}", hex::encode(sig_felt)));
        }

        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "starknet_call",
            "params": {
                "request": {
                    "contract_address": contract_addr,
                    "entry_point_selector": selector,
                    "calldata": calldata
                },
                "block_id": "latest"
            }
        });

        let resp: serde_json::Value = self
            .http
            .post(&self.rpc_url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| AuthError::VerificationFailed(e.to_string()))?
            .json()
            .await
            .map_err(|e| AuthError::VerificationFailed(e.to_string()))?;

        let is_valid = resp["result"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            .map(|hex_str| {
                Felt::from_hex(hex_str)
                    .map(|f| f == Felt::from_bytes_be_slice(b"VALID"))
                    .unwrap_or(false)
            })
            .unwrap_or(false);

        if !is_valid {
            return Err(AuthError::InvalidSignature);
        }

        if let Ok(mut guard) = self.cache.write() {
            guard.insert(rid, Instant::now());
        }
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl StarknetRpcVerifier {
    /// Compute Starknet `sn_keccak` entry-point selector from function name.
    pub fn sn_selector(name: &str) -> Felt {
        use sha3::{Digest, Keccak256};
        let mut digest: [u8; 32] = Keccak256::digest(name.as_bytes()).into();
        digest[0] &= 0x03;
        Felt::from_bytes_be(&digest)
    }

    /// Execute a read-only `starknet_call` against `contract` at `latest` block.
    pub async fn starknet_call(
        &self,
        contract: &[u8; 32],
        selector: Felt,
        calldata: Vec<String>,
    ) -> Result<Vec<Felt>, AuthError> {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "starknet_call",
            "params": {
                "request": {
                    "contract_address": format!("0x{}", hex::encode(contract)),
                    "entry_point_selector": format!("{:#x}", selector),
                    "calldata": calldata,
                },
                "block_id": "latest"
            }
        });
        let resp: serde_json::Value = self
            .http
            .post(&self.rpc_url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| AuthError::VerificationFailed(e.to_string()))?
            .json()
            .await
            .map_err(|e| AuthError::VerificationFailed(e.to_string()))?;

        if let Some(err) = resp.get("error") {
            return Err(AuthError::VerificationFailed(err.to_string()));
        }

        let arr = resp["result"]
            .as_array()
            .ok_or_else(|| AuthError::VerificationFailed("missing result array".into()))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let hex_str = item
                .as_str()
                .ok_or_else(|| AuthError::VerificationFailed("non-string felt".into()))?;
            let felt = Felt::from_hex(hex_str)
                .map_err(|e| AuthError::VerificationFailed(e.to_string()))?;
            out.push(felt);
        }
        Ok(out)
    }

    /// Query ERC-20 / ERC-721 `balance_of(owner)` (falling back to Cairo-0 `balanceOf`).
    /// Returns `(low, high)` of Starknet `u256`.
    pub async fn erc20_balance_of(
        &self,
        contract: &[u8; 32],
        owner: &[u8; 32],
    ) -> Result<(u128, u128), AuthError> {
        let owner_hex = format!("0x{}", hex::encode(owner));
        let res = match self
            .starknet_call(contract, Self::sn_selector("balance_of"), vec![owner_hex.clone()])
            .await
        {
            Ok(v) => v,
            Err(_) => {
                self.starknet_call(contract, Self::sn_selector("balanceOf"), vec![owner_hex])
                    .await?
            }
        };
        let low_bytes = res
            .first()
            .ok_or_else(|| AuthError::VerificationFailed("empty balanceOf result".into()))?
            .to_bytes_be();
        let low = u128::from_be_bytes(low_bytes[16..32].try_into().unwrap());
        let high = res
            .get(1)
            .map(|f| u128::from_be_bytes(f.to_bytes_be()[16..32].try_into().unwrap()))
            .unwrap_or(0);
        Ok((low, high))
    }

    /// Query ERC-721 `owner_of(token_id)` (falling back to Cairo-0 `ownerOf`).
    pub async fn erc721_owner_of(
        &self,
        contract: &[u8; 32],
        token_id_low: u128,
        token_id_high: u128,
    ) -> Result<[u8; 32], AuthError> {
        let calldata = vec![
            format!("{:#x}", token_id_low),
            format!("{:#x}", token_id_high),
        ];
        let res = match self
            .starknet_call(contract, Self::sn_selector("owner_of"), calldata.clone())
            .await
        {
            Ok(v) => v,
            Err(_) => {
                self.starknet_call(contract, Self::sn_selector("ownerOf"), calldata)
                    .await?
            }
        };
        let owner = res
            .first()
            .ok_or_else(|| AuthError::VerificationFailed("empty ownerOf result".into()))?;
        Ok(owner.to_bytes_be())
    }

    /// Evaluate a Phase 3 `GateRule` for a user's Starknet address and auth type.
    pub async fn check_room_gate(
        &self,
        rule: &crate::rooms::GateRule,
        user_starknet_addr: &[u8; 32],
        auth_type: u8,
    ) -> Result<bool, AuthError> {
        use crate::rooms::GateRule;
        match rule {
            GateRule::Open => Ok(true),
            GateRule::AdminOnly => Ok(false),
            GateRule::Erc20MinBalance {
                contract,
                min_balance_low,
                min_balance_high,
            } => {
                if auth_type != AUTH_TYPE_STARKNET {
                    return Ok(false);
                }
                let (low, high) = self.erc20_balance_of(contract, user_starknet_addr).await?;
                Ok((high, low) >= (*min_balance_high, *min_balance_low))
            }
            GateRule::Erc721Holder { contract, min_count } => {
                if auth_type != AUTH_TYPE_STARKNET {
                    return Ok(false);
                }
                let (low, high) = self.erc20_balance_of(contract, user_starknet_addr).await?;
                Ok(high > 0 || low >= (*min_count as u128))
            }
            GateRule::Erc721TokenOwner {
                contract,
                token_id_low,
                token_id_high,
            } => {
                if auth_type != AUTH_TYPE_STARKNET {
                    return Ok(false);
                }
                let owner = self
                    .erc721_owner_of(contract, *token_id_low, *token_id_high)
                    .await?;
                Ok(&owner == user_starknet_addr)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// LocalRootVerifier (auth_type = 0x01) + CompositeVerifier
// ---------------------------------------------------------------------------

/// Sign a `DeviceCert` with a local Ed25519 root key (`auth_type = 0x01`).
/// Sets `cert.auth_type = AUTH_TYPE_LOCAL`, `cert.starknet_address = BLAKE2b-256(b"meduwire-local-v1" || root_pk)`,
/// and stores `[root_pk, sig[0..32], sig[32..64]]` in `cert.wallet_signature`.
pub fn sign_local_cert(root_secret: &[u8; 32], cert: &mut DeviceCert) {
    let signing_key = SigningKey::from_bytes(root_secret);
    let root_pk = signing_key.verifying_key().to_bytes();
    cert.auth_type = AUTH_TYPE_LOCAL;
    cert.starknet_address = derive_local_address(&root_pk);
    let payload = cert.signing_payload();
    let sig: Signature = signing_key.sign(&payload);
    let sig_bytes = sig.to_bytes();
    let mut s0 = [0u8; 32];
    let mut s1 = [0u8; 32];
    s0.copy_from_slice(&sig_bytes[..32]);
    s1.copy_from_slice(&sig_bytes[32..64]);
    cert.wallet_signature = vec![root_pk, s0, s1];
}

/// Verifies `auth_type = 0x01` (Zero-Wallet Quick Start) certificates locally via Ed25519.
#[derive(Default)]
pub struct LocalRootVerifier;

impl LocalRootVerifier {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl IdentityVerifier for LocalRootVerifier {
    async fn verify_device_cert(&self, cert: &DeviceCert, now_unix: u64) -> Result<(), AuthError> {
        if cert.is_expired(now_unix) {
            return Err(AuthError::Expired);
        }
        if cert.auth_type != AUTH_TYPE_LOCAL {
            return Err(AuthError::VerificationFailed("expected AUTH_TYPE_LOCAL".into()));
        }
        if cert.wallet_signature.len() < 3 {
            return Err(AuthError::InvalidSignature);
        }

        let root_pk = cert.wallet_signature[0];
        if derive_local_address(&root_pk) != cert.starknet_address {
            return Err(AuthError::InvalidSignature);
        }

        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&cert.wallet_signature[1]);
        sig_bytes[32..64].copy_from_slice(&cert.wallet_signature[2]);
        let signature = Signature::from_bytes(&sig_bytes);

        let verifying_key =
            VerifyingKey::from_bytes(&root_pk).map_err(|_| AuthError::InvalidSignature)?;
        let payload = cert.signing_payload();
        verifying_key
            .verify(&payload, &signature)
            .map_err(|_| AuthError::InvalidSignature)?;

        Ok(())
    }
}

/// Routes `auth_type = 0x01` to [`LocalRootVerifier`] and `auth_type = 0x02` to a
/// Starknet verifier ([`StarknetRpcVerifier`] in production, or [`LocalMockVerifier`] in mock mode).
pub struct CompositeVerifier {
    local: LocalRootVerifier,
    starknet: std::sync::Arc<dyn IdentityVerifier>,
}

impl CompositeVerifier {
    pub fn new(starknet_verifier: std::sync::Arc<dyn IdentityVerifier>) -> Self {
        Self {
            local: LocalRootVerifier::new(),
            starknet: starknet_verifier,
        }
    }
}

#[async_trait]
impl IdentityVerifier for CompositeVerifier {
    async fn verify_device_cert(&self, cert: &DeviceCert, now_unix: u64) -> Result<(), AuthError> {
        match cert.auth_type {
            AUTH_TYPE_LOCAL => self.local.verify_device_cert(cert, now_unix).await,
            AUTH_TYPE_STARKNET => self.starknet.verify_device_cert(cert, now_unix).await,
            other => Err(AuthError::VerificationFailed(format!(
                "unsupported auth_type: 0x{:02x}",
                other
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Relay Attestation (Phase 2)
// ---------------------------------------------------------------------------

/// Domain-separated signed attestation proving a relay node is an official or
/// licensed MeduWire relay.
#[derive(Debug, Clone)]
pub struct RelayAttestation {
    pub domain: String,
    pub expires_at: u64,
    pub signature: [u8; 64],
}

impl RelayAttestation {
    pub fn payload(domain: &str, expires_at: u64) -> Vec<u8> {
        let mut buf = Vec::with_capacity(24 + domain.len() + 8);
        buf.extend_from_slice(b"meduwire-relay-attest-v1");
        buf.extend_from_slice(domain.as_bytes());
        buf.extend_from_slice(&expires_at.to_be_bytes());
        buf
    }

    pub fn verify(&self, authority_pk: &[u8; 32], now_unix: u64) -> bool {
        if now_unix >= self.expires_at {
            return false;
        }
        let Ok(vk) = VerifyingKey::from_bytes(authority_pk) else {
            return false;
        };
        let sig = Signature::from_bytes(&self.signature);
        vk.verify(&Self::payload(&self.domain, self.expires_at), &sig)
            .is_ok()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_cert(issued_at: u64, expires_at: u64) -> DeviceCert {
        DeviceCert {
            version: 1,
            auth_type: AUTH_TYPE_STARKNET,
            chain_id: crate::SN_MAIN,
            starknet_address: [0x02; 32],
            device_sign_pk: [0x03; 32],
            device_kex_pk: [0x04; 32],
            device_pq_kex_pk: Vec::new(),
            nonce: 1,
            issued_at,
            expires_at,
            wallet_signature: vec![],
        }
    }

    #[tokio::test]
    async fn mock_sign_and_verify() {
        let verifier = LocalMockVerifier::new([0xAA; 32]);
        let mut cert = make_cert(1_000, 2_000);
        verifier.mock_sign_cert(&mut cert);

        let result = verifier.verify_device_cert(&cert, 1_500).await;
        assert!(result.is_ok(), "valid cert should verify");
    }

    #[tokio::test]
    async fn mock_rejects_expired() {
        let verifier = LocalMockVerifier::new([0xAA; 32]);
        let mut cert = make_cert(1_000, 2_000);
        verifier.mock_sign_cert(&mut cert);

        let result = verifier.verify_device_cert(&cert, 2_000).await;
        assert!(matches!(result, Err(AuthError::Expired)));
    }

    #[tokio::test]
    async fn mock_rejects_tampered() {
        let verifier = LocalMockVerifier::new([0xAA; 32]);
        let mut cert = make_cert(1_000, 2_000);
        verifier.mock_sign_cert(&mut cert);
        // Tamper with a field after signing
        cert.nonce = 999;

        let result = verifier.verify_device_cert(&cert, 1_500).await;
        assert!(matches!(result, Err(AuthError::InvalidSignature)));
    }

    #[tokio::test]
    async fn mock_rejects_wrong_root_key() {
        let signer = LocalMockVerifier::new([0xAA; 32]);
        let verifier = LocalMockVerifier::new([0xBB; 32]); // different root
        let mut cert = make_cert(1_000, 2_000);
        signer.mock_sign_cert(&mut cert);

        let result = verifier.verify_device_cert(&cert, 1_500).await;
        assert!(matches!(result, Err(AuthError::InvalidSignature)));
    }

    #[tokio::test]
    async fn starknet_stub_returns_unimplemented() {
        let v = StarknetRpcVerifier::new("http://localhost", Duration::from_secs(60));
        let cert = make_cert(1_000, 2_000);
        let result = v.verify_device_cert(&cert, 1_500).await;
        assert!(matches!(result, Err(AuthError::InvalidSignature | AuthError::VerificationFailed(_))));
    }

    #[test]
    fn test_snip12_hash_deterministic() {
        let cert = make_cert(1_000, 2_000);
        let hash1 = compute_snip12_message_hash(&cert);
        let hash2 = compute_snip12_message_hash(&cert);
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, Felt::ZERO);

        let td = build_snip12_typed_data_json(&cert);
        assert_eq!(td["primaryType"], "DeviceCert");
        assert_eq!(td["domain"]["name"], "MeduWire");
        assert_eq!(td["domain"]["revision"], "1");
        assert_eq!(td["message"]["nonce"], cert.nonce.to_string());
    }

    #[tokio::test]
    async fn local_auth_0x01_and_composite_verifier() {
        let root_secret = [0x55; 32];
        let mut cert = make_cert(1_000, 2_000);
        cert.version = 2;
        cert.device_pq_kex_pk = vec![0x77; 1184];
        sign_local_cert(&root_secret, &mut cert);

        let mock_sn = std::sync::Arc::new(LocalMockVerifier::new([0xAA; 32]));
        let composite = CompositeVerifier::new(mock_sn.clone());

        // 0x01 routes to LocalRootVerifier and succeeds
        assert!(composite.verify_device_cert(&cert, 1_500).await.is_ok());

        // Roundtrip bytes preserves auth_type = 0x01
        let decoded = DeviceCert::from_bytes(&cert.to_bytes()).unwrap();
        assert_eq!(decoded.auth_type, AUTH_TYPE_LOCAL);
        assert!(composite.verify_device_cert(&decoded, 1_500).await.is_ok());

        // Tampered address fails
        let mut bad_addr = decoded.clone();
        bad_addr.starknet_address[0] ^= 0xFF;
        assert!(matches!(
            composite.verify_device_cert(&bad_addr, 1_500).await,
            Err(AuthError::InvalidSignature)
        ));

        // 0x02 routes to Starknet verifier (LocalMockVerifier in test)
        let mut sn_cert = make_cert(1_000, 2_000);
        sn_cert.version = 2;
        sn_cert.auth_type = AUTH_TYPE_STARKNET;
        mock_sn.mock_sign_cert(&mut sn_cert);
        assert!(composite.verify_device_cert(&sn_cert, 1_500).await.is_ok());
    }

    #[test]
    fn relay_attestation_verify_and_expiry() {
        let authority_sk = SigningKey::from_bytes(&[0x77; 32]);
        let authority_pk = authority_sk.verifying_key().to_bytes();
        let domain = "relay.meduwire.com";
        let expires_at = 2_000_000_000u64;
        let payload = RelayAttestation::payload(domain, expires_at);
        let sig: Signature = authority_sk.sign(&payload);

        let att = RelayAttestation {
            domain: domain.to_string(),
            expires_at,
            signature: sig.to_bytes(),
        };
        assert!(att.verify(&authority_pk, 1_900_000_000));
        assert!(!att.verify(&authority_pk, 2_000_000_000)); // expired

        let mut tampered = att.clone();
        tampered.domain = "evil.example.com".to_string();
        assert!(!tampered.verify(&authority_pk, 1_900_000_000));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn gatekeeper_rules_and_selector_check() {
        use crate::rooms::GateRule;
        let verifier = StarknetRpcVerifier::new(
            crate::DEFAULT_STARKNET_RPC_URL,
            std::time::Duration::from_secs(60),
        );
        // Well-known Starknet selector for `balanceOf`
        let bal_of = format!("{:#x}", StarknetRpcVerifier::sn_selector("balanceOf"));
        assert_eq!(bal_of, "0x2e4263afad30923c891518314c3c95dbe830a16874e8abc5777a9a20b54c76e");

        assert!(verifier.check_room_gate(&GateRule::Open, &[0u8; 32], AUTH_TYPE_LOCAL).await.unwrap());
        assert!(!verifier.check_room_gate(&GateRule::AdminOnly, &[0u8; 32], AUTH_TYPE_STARKNET).await.unwrap());
        // Local 0x01 identity cannot satisfy on-chain ERC-20/721 gates
        assert!(!verifier.check_room_gate(
            &GateRule::Erc20MinBalance {
                contract: [0x11; 32],
                min_balance_low: 1,
                min_balance_high: 0,
            },
            &[0u8; 32],
            AUTH_TYPE_LOCAL,
        ).await.unwrap());
    }
}
