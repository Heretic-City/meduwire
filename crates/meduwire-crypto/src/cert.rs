use crate::keys::derive_routing_id;
use std::fmt;

// ---------------------------------------------------------------------------
// AuthError
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum AuthError {
    Expired,
    InvalidNonce,
    InvalidSignature,
    VerificationFailed(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expired => write!(f, "certificate has expired"),
            Self::InvalidNonce => write!(f, "invalid nonce"),
            Self::InvalidSignature => write!(f, "invalid signature"),
            Self::VerificationFailed(msg) => write!(f, "verification failed: {msg}"),
        }
    }
}

impl std::error::Error for AuthError {}

// ---------------------------------------------------------------------------
// DeviceCert
// ---------------------------------------------------------------------------

/// Local Root Key identity (zero-wallet quick start).
pub const AUTH_TYPE_LOCAL: u8 = 0x01;
/// Starknet Mainnet Account (ISRC-6 / SNIP-12).
pub const AUTH_TYPE_STARKNET: u8 = 0x02;

/// A device certificate that binds a local root key (`auth_type = 0x01`) or
/// Starknet wallet identity (`auth_type = 0x02`) to ephemeral device keys.
#[derive(Debug, Clone)]
pub struct DeviceCert {
    pub version: u8,
    pub auth_type: u8,
    pub chain_id: [u8; 32],
    pub starknet_address: [u8; 32],
    pub device_sign_pk: [u8; 32],
    pub device_kex_pk: [u8; 32],
    pub device_pq_kex_pk: Vec<u8>,
    pub nonce: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub wallet_signature: Vec<[u8; 32]>,
}

impl DeviceCert {
    // ---- serialisation helpers (big‑endian binary) -----------------------

    /// Compact big‑endian binary serialisation of **all** fields including
    /// `wallet_signature`.
    ///
    /// Layout:
    /// ```text
    /// version          : 1
    /// chain_id         : 32
    /// starknet_address : 32
    /// device_sign_pk   : 32
    /// device_kex_pk    : 32
    /// nonce            : 8
    /// issued_at        : 8
    /// expires_at       : 8
    /// sig_len          : 4   (number of 32‑byte felt words)
    /// signature felts  : sig_len × 32
    /// ```
    pub fn to_bytes(&self) -> Vec<u8> {
        let sig_len = self.wallet_signature.len();
        let extra = if self.version >= 2 { 1 + 4 + self.device_pq_kex_pk.len() } else { 0 };
        let total = 1 + 32 + 32 + 32 + 32 + 8 + 8 + 8 + 4 + sig_len * 32 + extra;
        let mut buf = Vec::with_capacity(total);

        buf.push(self.version);
        if self.version >= 2 {
            buf.push(self.auth_type);
        }
        buf.extend_from_slice(&self.chain_id);
        buf.extend_from_slice(&self.starknet_address);
        buf.extend_from_slice(&self.device_sign_pk);
        buf.extend_from_slice(&self.device_kex_pk);
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        buf.extend_from_slice(&self.expires_at.to_be_bytes());
        buf.extend_from_slice(&(sig_len as u32).to_be_bytes());
        for felt in &self.wallet_signature {
            buf.extend_from_slice(felt);
        }
        if self.version >= 2 {
            buf.extend_from_slice(&(self.device_pq_kex_pk.len() as u32).to_be_bytes());
            buf.extend_from_slice(&self.device_pq_kex_pk);
        }
        buf
    }

    /// Deserialise from the compact binary format produced by [`to_bytes`].
    pub fn from_bytes(data: &[u8]) -> Result<Self, AuthError> {
        const FIXED: usize = 1 + 32 + 32 + 32 + 32 + 8 + 8 + 8 + 4; // 157
        if data.len() < FIXED {
            return Err(AuthError::VerificationFailed(
                "cert data too short".into(),
            ));
        }

        let mut pos = 0;

        let version = data[pos];
        pos += 1;

        let auth_type = if version >= 2 {
            if data.len() <= pos {
                return Err(AuthError::VerificationFailed("cert data truncated before auth_type".into()));
            }
            let at = data[pos];
            pos += 1;
            at
        } else {
            AUTH_TYPE_STARKNET
        };

        let chain_id: [u8; 32] = data[pos..pos + 32]
            .try_into()
            .map_err(|_| AuthError::VerificationFailed("bad chain_id".into()))?;
        pos += 32;

        let starknet_address: [u8; 32] = data[pos..pos + 32]
            .try_into()
            .map_err(|_| AuthError::VerificationFailed("bad starknet_address".into()))?;
        pos += 32;

        let device_sign_pk: [u8; 32] = data[pos..pos + 32]
            .try_into()
            .map_err(|_| AuthError::VerificationFailed("bad device_sign_pk".into()))?;
        pos += 32;

        let device_kex_pk: [u8; 32] = data[pos..pos + 32]
            .try_into()
            .map_err(|_| AuthError::VerificationFailed("bad device_kex_pk".into()))?;
        pos += 32;

        let nonce = u64::from_be_bytes(
            data[pos..pos + 8]
                .try_into()
                .map_err(|_| AuthError::VerificationFailed("bad nonce".into()))?,
        );
        pos += 8;

        let issued_at = u64::from_be_bytes(
            data[pos..pos + 8]
                .try_into()
                .map_err(|_| AuthError::VerificationFailed("bad issued_at".into()))?,
        );
        pos += 8;

        let expires_at = u64::from_be_bytes(
            data[pos..pos + 8]
                .try_into()
                .map_err(|_| AuthError::VerificationFailed("bad expires_at".into()))?,
        );
        pos += 8;

        let sig_len = u32::from_be_bytes(
            data[pos..pos + 4]
                .try_into()
                .map_err(|_| AuthError::VerificationFailed("bad sig_len".into()))?,
        ) as usize;
        pos += 4;

        if data.len() < pos + sig_len * 32 {
            return Err(AuthError::VerificationFailed(
                "cert data truncated in signature".into(),
            ));
        }

        let mut wallet_signature = Vec::with_capacity(sig_len);
        for _ in 0..sig_len {
            let felt: [u8; 32] = data[pos..pos + 32]
                .try_into()
                .map_err(|_| AuthError::VerificationFailed("bad sig felt".into()))?;
            wallet_signature.push(felt);
            pos += 32;
        }

        let device_pq_kex_pk = if version == 1 {
            Vec::new()
        } else if version == 2 {
            if data.len() < pos + 4 {
                return Err(AuthError::VerificationFailed(
                    "cert data truncated before pq_pk_len".into(),
                ));
            }
            let pq_len = u32::from_be_bytes(
                data[pos..pos + 4]
                    .try_into()
                    .map_err(|_| AuthError::VerificationFailed("bad pq_len".into()))?,
            ) as usize;
            pos += 4;
            if data.len() < pos + pq_len {
                return Err(AuthError::VerificationFailed(
                    "cert data truncated in pq_pk".into(),
                ));
            }
            let pk = data[pos..pos + pq_len].to_vec();
            pk
        } else {
            return Err(AuthError::VerificationFailed(format!(
                "unsupported cert version: {version}"
            )));
        };

        Ok(Self {
            version,
            auth_type,
            chain_id,
            starknet_address,
            device_sign_pk,
            device_kex_pk,
            device_pq_kex_pk,
            nonce,
            issued_at,
            expires_at,
            wallet_signature,
        })
    }

    /// The signing payload covers every field **except** `wallet_signature`.
    /// Used as the message for SNIP‑12, local root Ed25519, or mock signing.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(2 + 32 + 32 + 32 + 32 + 8 + 8 + 8 + self.device_pq_kex_pk.len());
        buf.push(self.version);
        if self.version >= 2 {
            buf.push(self.auth_type);
        }
        buf.extend_from_slice(&self.chain_id);
        buf.extend_from_slice(&self.starknet_address);
        buf.extend_from_slice(&self.device_sign_pk);
        buf.extend_from_slice(&self.device_kex_pk);
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        buf.extend_from_slice(&self.expires_at.to_be_bytes());
        if self.version >= 2 {
            buf.extend_from_slice(&self.device_pq_kex_pk);
        }
        buf
    }

    /// Derive the routing ID for this certificate's device signing key.
    pub fn routing_id(&self) -> [u8; 32] {
        derive_routing_id(&self.device_sign_pk)
    }

    /// Returns `true` when the certificate has expired at unix timestamp `now`.
    pub fn is_expired(&self, now_unix: u64) -> bool {
        now_unix >= self.expires_at
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cert() -> DeviceCert {
        DeviceCert {
            version: 1,
            auth_type: AUTH_TYPE_STARKNET,
            chain_id: [0xAA; 32],
            starknet_address: [0xBB; 32],
            device_sign_pk: [0xCC; 32],
            device_kex_pk: [0xDD; 32],
            device_pq_kex_pk: Vec::new(),
            nonce: 42,
            issued_at: 1_700_000_000,
            expires_at: 1_700_100_000,
            wallet_signature: vec![[0x11; 32], [0x22; 32]],
        }
    }

    #[test]
    fn roundtrip_serialisation() {
        let cert = sample_cert();
        let bytes = cert.to_bytes();
        let cert2 = DeviceCert::from_bytes(&bytes).expect("from_bytes should succeed");
        assert_eq!(cert2.version, cert.version);
        assert_eq!(cert2.chain_id, cert.chain_id);
        assert_eq!(cert2.starknet_address, cert.starknet_address);
        assert_eq!(cert2.device_sign_pk, cert.device_sign_pk);
        assert_eq!(cert2.device_kex_pk, cert.device_kex_pk);
        assert_eq!(cert2.nonce, cert.nonce);
        assert_eq!(cert2.issued_at, cert.issued_at);
        assert_eq!(cert2.expires_at, cert.expires_at);
        assert_eq!(cert2.wallet_signature.len(), cert.wallet_signature.len());
        assert_eq!(cert2.wallet_signature, cert.wallet_signature);
    }

    #[test]
    fn signing_payload_excludes_signature() {
        let cert = sample_cert();
        let payload = cert.signing_payload();
        // 1 + 32*4 + 8*3 = 153 bytes, no signature data
        assert_eq!(payload.len(), 1 + 32 + 32 + 32 + 32 + 8 + 8 + 8);
    }

    #[test]
    fn is_expired_logic() {
        let cert = sample_cert();
        assert!(!cert.is_expired(cert.expires_at - 1));
        assert!(cert.is_expired(cert.expires_at));
        assert!(cert.is_expired(cert.expires_at + 1));
    }

    #[test]
    fn routing_id_delegates_correctly() {
        let cert = sample_cert();
        let expected = derive_routing_id(&cert.device_sign_pk);
        assert_eq!(cert.routing_id(), expected);
    }

    #[test]
    fn from_bytes_rejects_truncated() {
        assert!(DeviceCert::from_bytes(&[0u8; 10]).is_err());
    }

    #[test]
    fn empty_signature_roundtrip() {
        let mut cert = sample_cert();
        cert.wallet_signature = vec![];
        let bytes = cert.to_bytes();
        let cert2 = DeviceCert::from_bytes(&bytes).unwrap();
        assert!(cert2.wallet_signature.is_empty());
    }

    #[test]
    fn v2_hybrid_cert_roundtrip() {
        let mut cert = sample_cert();
        cert.version = 2;
        cert.device_pq_kex_pk = vec![0x77; 1184];
        let bytes = cert.to_bytes();
        let cert2 = DeviceCert::from_bytes(&bytes).expect("v2 from_bytes should succeed");
        assert_eq!(cert2.version, 2);
        assert_eq!(cert2.device_pq_kex_pk, cert.device_pq_kex_pk);
    }
}
