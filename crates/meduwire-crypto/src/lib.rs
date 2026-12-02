//! meduwire-crypto — Cryptographic primitives for MeduWire by Heretic City

pub mod keys;
pub mod cert;
pub mod verifier;
pub mod ratchet;
pub mod aead;
pub mod session;
pub mod rooms;
pub mod media;

/// Starknet Mainnet chain ID ("SN_MAIN" right-aligned in a 32-byte felt representation)
pub const SN_MAIN: [u8; 32] = {
    let mut b = [0u8; 32];
    b[25] = 0x53; // 'S'
    b[26] = 0x4e; // 'N'
    b[27] = 0x5f; // '_'
    b[28] = 0x4d; // 'M'
    b[29] = 0x41; // 'A'
    b[30] = 0x49; // 'I'
    b[31] = 0x4e; // 'N'
    b
};

/// Default public Starknet Mainnet JSON-RPC endpoint
pub const DEFAULT_STARKNET_RPC_URL: &str = "https://starknet-mainnet.public.blastapi.io/rpc/v0_7";

pub use keys::{DeviceKeyPair, derive_routing_id, derive_local_address};
pub use cert::{DeviceCert, AuthError, AUTH_TYPE_LOCAL, AUTH_TYPE_STARKNET};
#[cfg(not(target_arch = "wasm32"))]
pub use verifier::StarknetRpcVerifier;
pub use verifier::{
    build_snip12_typed_data_json, compute_snip12_message_hash, parse_starknet_felt_be,
    sign_local_cert, CompositeVerifier, IdentityVerifier, LocalMockVerifier, LocalRootVerifier,
};
pub use ratchet::ChainRatchet;
pub use aead::{seal, open, build_aad, CryptoError};
pub use session::SessionSetup;
pub use rooms::{
    derive_room_id, GateRule, RoomChatPayload, RoomDirectoryEntry, RoomMetadata, RoomRole,
    RoomTier, SenderKeyDistribution, SenderKeyState,
};
pub use media::{
    decrypt_media, encrypt_media, EncryptedMediaBlob, MediaEnvelope, MEDIA_ENVELOPE_PREFIX,
};
