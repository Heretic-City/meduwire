use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey, Signature};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Domain separator for routing_id derivation
pub const ROUTE_ID_DOMAIN: &[u8] = b"meduwire-route-v1";
/// Domain separator for local root key address derivation
pub const LOCAL_ROOT_DOMAIN: &[u8] = b"meduwire-local-v1";

/// Derive a 32-byte routing_id from an Ed25519 device signing public key.
/// routing_id = BLAKE2b-256(b"meduwire-route-v1" || device_sign_pk)
pub fn derive_routing_id(device_sign_pk: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Blake2b512::new();
    hasher.update(ROUTE_ID_DOMAIN);
    hasher.update(device_sign_pk);
    let digest = hasher.finalize();
    let mut routing_id = [0u8; 32];
    routing_id.copy_from_slice(&digest[0..32]);
    routing_id
}

/// Derive a 32-byte local identity address from an Ed25519 root public key.
/// address = BLAKE2b-256(b"meduwire-local-v1" || root_pk)
pub fn derive_local_address(root_pk: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Blake2b512::new();
    hasher.update(LOCAL_ROOT_DOMAIN);
    hasher.update(root_pk);
    let digest = hasher.finalize();
    let mut addr = [0u8; 32];
    addr.copy_from_slice(&digest[0..32]);
    addr
}

/// Tier 2 Local Device Keypair (Ed25519 signing + X25519 key exchange + optional ML-KEM-768)
pub struct DeviceKeyPair {
    /// Private Ed25519 signing key wrapped in Zeroizing
    pub sign_sk: Zeroizing<[u8; 32]>,
    /// Public Ed25519 signing key
    pub sign_pk: [u8; 32],
    /// Private X25519 Diffie-Hellman secret key wrapped in Zeroizing
    pub kex_sk: Zeroizing<[u8; 32]>,
    /// Public X25519 Diffie-Hellman key
    pub kex_pk: [u8; 32],
    /// Public ML-KEM-768 encapsulation key (1184 bytes when hybrid enabled)
    pub pq_ek: Vec<u8>,
    /// Private ML-KEM-768 decapsulation key wrapped in Zeroizing (2400 bytes when hybrid enabled)
    pub pq_dk: Zeroizing<Vec<u8>>,
}

impl DeviceKeyPair {
    /// Generate a fresh device keypair securely from OS RNG
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let sign_sk = Zeroizing::new(signing_key.to_bytes());
        let sign_pk = signing_key.verifying_key().to_bytes();

        let static_secret = StaticSecret::random_from_rng(&mut OsRng);
        let kex_sk = Zeroizing::new(static_secret.to_bytes());
        let kex_pk = X25519PublicKey::from(&static_secret).to_bytes();

        Self {
            sign_sk,
            sign_pk,
            kex_sk,
            kex_pk,
            pq_ek: Vec::new(),
            pq_dk: Zeroizing::new(Vec::new()),
        }
    }

    /// Generate a fresh hybrid device keypair (Ed25519 + X25519 + ML-KEM-768)
    pub fn generate_hybrid() -> Self {
        use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
        let mut rng = OsRng;
        let (dk, ek) = MlKem768::generate(&mut rng);
        let mut base = Self::generate();
        base.pq_ek = ek.as_bytes().as_slice().to_vec();
        base.pq_dk = Zeroizing::new(dk.as_bytes().as_slice().to_vec());
        base
    }

    /// Reconstruct from raw secret bytes (e.g. from secure local storage)
    pub fn from_secret_bytes(sign_sk_bytes: [u8; 32], kex_sk_bytes: [u8; 32]) -> Result<Self, String> {
        let signing_key = SigningKey::from_bytes(&sign_sk_bytes);
        let sign_pk = signing_key.verifying_key().to_bytes();

        let static_secret = StaticSecret::from(kex_sk_bytes);
        let kex_pk = X25519PublicKey::from(&static_secret).to_bytes();

        Ok(Self {
            sign_sk: Zeroizing::new(sign_sk_bytes),
            sign_pk,
            kex_sk: Zeroizing::new(kex_sk_bytes),
            kex_pk,
            pq_ek: Vec::new(),
            pq_dk: Zeroizing::new(Vec::new()),
        })
    }

    /// Compute the user's routing ID: BLAKE2b-256(b"hc-route-v1" || device_sign_pk)
    pub fn routing_id(&self) -> [u8; 32] {
        derive_routing_id(&self.sign_pk)
    }

    /// Sign an arbitrary message (e.g. relay auth challenge or control frame) with Ed25519
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signing_key = SigningKey::from_bytes(&self.sign_sk);
        let sig: Signature = signing_key.sign(message);
        sig.to_bytes()
    }

    /// Verify an Ed25519 signature
    pub fn verify_signature(sign_pk: &[u8; 32], message: &[u8], signature_bytes: &[u8; 64]) -> bool {
        let Ok(verifying_key) = VerifyingKey::from_bytes(sign_pk) else {
            return false;
        };
        let signature = Signature::from_bytes(signature_bytes);
        verifying_key.verify(message, &signature).is_ok()
    }
}
