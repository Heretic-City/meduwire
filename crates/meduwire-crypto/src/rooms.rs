//! Phase 3 Room Protocol & Sender Keys (scalable multi-user E2EE).

use blake2::{Blake2b512, Digest};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::aead::{open, seal, CryptoError};
use crate::ratchet::ChainRatchet;

/// Domain separator for deterministic room ID derivation.
pub const ROOM_ID_DOMAIN: &[u8] = b"meduwire-room-id-v1";
/// Domain separator for room AEAD associated data.
pub const ROOM_AAD_DOMAIN: &[u8] = b"meduwire-room-v1";
/// Maximum number of skipped ratchet steps tolerated per room frame.
pub const MAX_SKIP_STEPS: u64 = 64;

/// Derive a 32-byte `room_id` from creator address and room slug.
pub fn derive_room_id(creator_addr: &[u8; 32], slug: &str) -> [u8; 32] {
    let mut hasher = Blake2b512::new();
    hasher.update(ROOM_ID_DOMAIN);
    hasher.update(creator_addr);
    hasher.update(slug.trim().as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&digest[0..32]);
    id
}

/// Room permission tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomTier {
    Free,
    Paid,
    NftGated,
    Admin,
}

impl RoomTier {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Free => "Free",
            Self::Paid => "Paid",
            Self::NftGated => "NFT Gated",
            Self::Admin => "Admin Only",
        }
    }
}

/// Member role within a room.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomRole {
    Admin,
    Moderator,
    Member,
}

/// On-chain or policy gate rule for entering a room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GateRule {
    /// Anyone with a valid MeduWire DeviceCert may join.
    Open,
    /// Requires at least `min_balance` (Starknet u256: low + high*2^128) of an ERC-20 token.
    Erc20MinBalance {
        contract: [u8; 32],
        min_balance_low: u128,
        min_balance_high: u128,
    },
    /// Requires holding at least `min_count` NFTs of an ERC-721 collection.
    Erc721Holder {
        contract: [u8; 32],
        min_count: u64,
    },
    /// Requires owning a specific ERC-721 `token_id`.
    Erc721TokenOwner {
        contract: [u8; 32],
        token_id_low: u128,
        token_id_high: u128,
    },
    /// Invite/admin-whitelist only.
    AdminOnly,
}

/// Public room descriptor exchanged during room creation / discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomMetadata {
    pub room_id: [u8; 32],
    pub name: String,
    pub creator_addr: [u8; 32],
    pub tier: RoomTier,
    pub gate_rule: GateRule,
    /// When `true`, the relay persists this channel even when 0 members are online
    /// and lists it in the public hosted directory (`MSG_ROOM_LIST`).
    #[serde(default)]
    pub hosted: bool,
    /// Optional website origin (e.g. `"https://hereticcity.com"`) when embedded on a site.
    #[serde(default)]
    pub embed_origin: Option<String>,
}

/// Directory listing entry returned by `MSG_ROOM_LIST`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomDirectoryEntry {
    pub room_id: [u8; 32],
    pub name: String,
    pub tier: RoomTier,
    pub member_count: usize,
    pub hosted: bool,
    #[serde(default)]
    pub embed_origin: Option<String>,
}

/// Encrypted inner room message payload carrying sender alias and client source
/// (`"desktop"`, `"cli"`, `"unity"`, or `"embed"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomChatPayload {
    pub mw_room_v1: u8,
    pub alias: String,
    pub source: String,
    pub text: String,
}

impl RoomChatPayload {
    pub fn encode(alias: &str, source: &str, text: &str) -> String {
        let p = Self {
            mw_room_v1: 1,
            alias: alias.trim().to_string(),
            source: source.trim().to_string(),
            text: text.to_string(),
        };
        serde_json::to_string(&p).unwrap_or_else(|_| text.to_string())
    }

    /// Returns `(alias, source, body_text)` if `raw` is a `RoomChatPayload`,
    /// or `(None, None, raw)` for legacy plain-text room messages.
    pub fn decode(raw: &str) -> (Option<String>, Option<String>, String) {
        if let Ok(p) = serde_json::from_str::<Self>(raw) {
            if p.mw_room_v1 == 1 {
                let alias = if p.alias.is_empty() { None } else { Some(p.alias) };
                let source = if p.source.is_empty() { None } else { Some(p.source) };
                return (alias, source, p.text);
            }
        }
        (None, None, raw.to_string())
    }

    /// Format a display label like `"[App] Terrence"` or `"[Web] Guest"`.
    pub fn format_sender_label(alias: Option<&str>, source: Option<&str>, fallback: &str) -> String {
        let name = alias.filter(|s| !s.is_empty()).unwrap_or(fallback);
        match source {
            Some("desktop") => format!("[App · Desktop] {name}"),
            Some("cli") => format!("[App · CLI] {name}"),
            Some("unity") => format!("[App · Unity] {name}"),
            Some("embed") => format!("[Web] {name}"),
            _ => name.to_string(),
        }
    }
}

/// Pairwise-encrypted distribution payload carrying a member's Sender Key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderKeyDistribution {
    pub room_id: [u8; 32],
    pub sender_routing_id: [u8; 32],
    pub key_id: u32,
    pub chain_key: [u8; 32],
    pub counter: u64,
}

/// Symmetric Sender Key ratchet state for one `(room_id, sender_routing_id, key_id)`.
pub struct SenderKeyState {
    pub room_id: [u8; 32],
    pub sender_routing_id: [u8; 32],
    pub key_id: u32,
    ratchet: ChainRatchet,
}

impl SenderKeyState {
    /// Generate a fresh random Sender Key for publishing messages into `room_id`.
    pub fn generate(room_id: [u8; 32], sender_routing_id: [u8; 32], key_id: u32) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *seed);
        Self {
            room_id,
            sender_routing_id,
            key_id,
            ratchet: ChainRatchet::new(*seed),
        }
    }

    /// Reconstruct from persisted or distributed state.
    pub fn from_state(
        room_id: [u8; 32],
        sender_routing_id: [u8; 32],
        key_id: u32,
        chain_key: [u8; 32],
        counter: u64,
    ) -> Self {
        Self {
            room_id,
            sender_routing_id,
            key_id,
            ratchet: ChainRatchet::from_state(chain_key, counter),
        }
    }

    pub fn chain_key(&self) -> &[u8; 32] {
        self.ratchet.chain_key()
    }

    pub fn counter(&self) -> u64 {
        self.ratchet.counter()
    }

    /// Export distribution payload to send pairwise to room members.
    pub fn to_distribution(&self) -> SenderKeyDistribution {
        SenderKeyDistribution {
            room_id: self.room_id,
            sender_routing_id: self.sender_routing_id,
            key_id: self.key_id,
            chain_key: *self.ratchet.chain_key(),
            counter: self.ratchet.counter(),
        }
    }

    /// Build domain-separated AAD for a room frame.
    pub fn build_room_aad(
        room_id: &[u8; 32],
        sender_routing_id: &[u8; 32],
        key_id: u32,
        counter: u64,
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(ROOM_AAD_DOMAIN.len() + 32 + 32 + 4 + 8);
        aad.extend_from_slice(ROOM_AAD_DOMAIN);
        aad.extend_from_slice(room_id);
        aad.extend_from_slice(sender_routing_id);
        aad.extend_from_slice(&key_id.to_be_bytes());
        aad.extend_from_slice(&counter.to_be_bytes());
        aad
    }

    /// Encrypt one room message once (O(1) regardless of room size).
    /// Returns `(counter, nonce, key_id_prefixed_ciphertext)`.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<(u64, [u8; 24], Vec<u8>), CryptoError> {
        let (msg_key, counter) = self.ratchet.advance();
        let aad = Self::build_room_aad(&self.room_id, &self.sender_routing_id, self.key_id, counter);
        let (ct, nonce) = seal(&msg_key, plaintext, &aad)?;
        let mut out = Vec::with_capacity(4 + ct.len());
        out.extend_from_slice(&self.key_id.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok((counter, nonce, out))
    }

    /// Decrypt a room message at `frame_counter`, advancing the ratchet up to `MAX_SKIP_STEPS`.
    pub fn decrypt(
        &mut self,
        frame_counter: u64,
        nonce: &[u8; 24],
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if payload.len() < 4 {
            return Err(CryptoError::DecryptionFailed);
        }
        let key_id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
        if key_id != self.key_id {
            return Err(CryptoError::DecryptionFailed);
        }
        let current = self.ratchet.counter();
        if frame_counter < current || frame_counter - current > MAX_SKIP_STEPS {
            return Err(CryptoError::DecryptionFailed);
        }
        let mut msg_key = Zeroizing::new([0u8; 32]);
        for _ in current..=frame_counter {
            let (k, _) = self.ratchet.advance();
            *msg_key = *k;
        }
        let aad = Self::build_room_aad(
            &self.room_id,
            &self.sender_routing_id,
            self.key_id,
            frame_counter,
        );
        open(&msg_key, &payload[4..], nonce, &aad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_key_encrypt_decrypt_and_skip_roundtrip() {
        let room_id = derive_room_id(&[0x11; 32], "founders-lounge");
        let sender_rid = [0x22; 32];
        let mut alice = SenderKeyState::generate(room_id, sender_rid, 1);
        let dist = alice.to_distribution();

        let mut bob = SenderKeyState::from_state(
            dist.room_id,
            dist.sender_routing_id,
            dist.key_id,
            dist.chain_key,
            dist.counter,
        );

        let (c0, n0, ct0) = alice.encrypt(b"hello room").unwrap();
        let (_c1, _n1, _ct1) = alice.encrypt(b"dropped packet").unwrap();
        let (c2, n2, ct2) = alice.encrypt(b"third message").unwrap();

        assert_eq!(bob.decrypt(c0, &n0, &ct0).unwrap(), b"hello room");
        // Skip c1 and decrypt c2 directly
        assert_eq!(bob.decrypt(c2, &n2, &ct2).unwrap(), b"third message");
        // Replaying c0 must fail
        assert!(bob.decrypt(c0, &n0, &ct0).is_err());
    }
}
