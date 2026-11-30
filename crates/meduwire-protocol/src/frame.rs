//! Compact big-endian binary wire framing for the HereticCity Suite messenger.
//!
//! Wire format:
//! ```text
//! +---------+----------+-------------------+----------------------+---------+------------+----------------+
//! | version | msg_type | sender_routing_id | recipient_routing_id | counter | nonce      | ciphertext     |
//! | (1 B)   | (1 B)    | (32 B)            | (32 B)               | (8 B)   | (24 B)     | (variable)     |
//! +---------+----------+-------------------+----------------------+---------+------------+----------------+
//! ```
//! Total header = 98 bytes before variable-length ciphertext.

use std::fmt;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Frame type: authentication challenge (relay → client).
pub const MSG_AUTH_CHALLENGE: u8 = 0x01;
/// Frame type: authentication response (client → relay).
pub const MSG_AUTH_RESPONSE: u8 = 0x02;
/// Frame type: certificate exchange (CERT_PUBLISH / CERT_FETCH).
pub const MSG_CERT_EXCHANGE: u8 = 0x03;
/// Frame type: direct encrypted message.
pub const MSG_DIRECT_MSG: u8 = 0x04;
/// Frame type: delivery acknowledgement.
pub const MSG_DELIVERY_ACK: u8 = 0x05;
/// Frame type: revoke all nonces below a threshold.
pub const MSG_REVOKE_BELOW: u8 = 0x06;
/// Frame type: join or register a gated room (`recipient_routing_id` = `room_id`).
pub const MSG_ROOM_JOIN: u8 = 0x07;
/// Frame type: leave a room (`recipient_routing_id` = `room_id`).
pub const MSG_ROOM_LEAVE: u8 = 0x08;
/// Frame type: encrypted room broadcast via Sender Keys (`recipient_routing_id` = `room_id`).
pub const MSG_ROOM_MSG: u8 = 0x09;
/// Frame type: pairwise-encrypted Sender Key distribution (`recipient_routing_id` = peer routing_id).
pub const MSG_ROOM_KEY_DIST: u8 = 0x0A;
/// Frame type: room admin/gatekeeper control frame (`recipient_routing_id` = `room_id`).
pub const MSG_ROOM_ADMIN: u8 = 0x0B;
/// Frame type: query or return public/hosted room directory (`Vec<RoomDirectoryEntry>`).
pub const MSG_ROOM_LIST: u8 = 0x0C;
/// Frame type: recipient-initiated notice that sender is blocked.
pub const MSG_BLOCKED_NOTICE: u8 = 0x0D;

/// Current wire-format version.
pub const FRAME_VERSION: u8 = 0x01;

/// Fixed header size in bytes (before variable-length ciphertext).
pub const HEADER_SIZE: usize = 98;

/// Domain-separated payload for signing a `MSG_DELIVERY_ACK`.
/// `b"meduwire-ack-v1" || recipient_routing_id || counter.to_be_bytes()` (55 bytes)
pub fn delivery_ack_payload(recipient_routing_id: &[u8; 32], counter: u64) -> [u8; 55] {
    let mut buf = [0u8; 55];
    buf[0..15].copy_from_slice(b"meduwire-ack-v1");
    buf[15..47].copy_from_slice(recipient_routing_id);
    buf[47..55].copy_from_slice(&counter.to_be_bytes());
    buf
}

/// Domain-separated payload for signing a `MSG_REVOKE_BELOW`.
/// `b"meduwire-revoke-v1" || starknet_address || min_nonce.to_be_bytes()` (58 bytes)
pub fn revoke_below_payload(starknet_address: &[u8; 32], min_nonce: u64) -> [u8; 58] {
    let mut buf = [0u8; 58];
    buf[0..18].copy_from_slice(b"meduwire-revoke-v1");
    buf[18..50].copy_from_slice(starknet_address);
    buf[50..58].copy_from_slice(&min_nonce.to_be_bytes());
    buf
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors produced by the frame codec.
#[derive(Debug, Clone)]
pub enum FrameError {
    /// The buffer is shorter than [`HEADER_SIZE`].
    TooShort,
    /// The version byte is not [`FRAME_VERSION`].
    InvalidVersion(u8),
    /// The message-type byte is not a recognised constant.
    InvalidMsgType(u8),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::TooShort => write!(f, "frame too short (< {} bytes)", HEADER_SIZE),
            FrameError::InvalidVersion(v) => {
                write!(f, "invalid frame version: 0x{:02x} (expected 0x{:02x})", v, FRAME_VERSION)
            }
            FrameError::InvalidMsgType(t) => {
                write!(f, "invalid message type: 0x{:02x}", t)
            }
        }
    }
}

impl std::error::Error for FrameError {}

// ---------------------------------------------------------------------------
// Frame
// ---------------------------------------------------------------------------

/// A parsed wire frame.
#[derive(Debug, Clone)]
pub struct Frame {
    pub version: u8,
    pub msg_type: u8,
    pub sender_routing_id: [u8; 32],
    pub recipient_routing_id: [u8; 32],
    pub counter: u64,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Check whether `t` is a valid message-type constant.
fn is_valid_msg_type(t: u8) -> bool {
    matches!(
        t,
        MSG_AUTH_CHALLENGE
            | MSG_AUTH_RESPONSE
            | MSG_CERT_EXCHANGE
            | MSG_DIRECT_MSG
            | MSG_DELIVERY_ACK
            | MSG_REVOKE_BELOW
            | MSG_ROOM_JOIN
            | MSG_ROOM_LEAVE
            | MSG_ROOM_MSG
            | MSG_ROOM_KEY_DIST
            | MSG_ROOM_ADMIN
            | MSG_ROOM_LIST
            | MSG_BLOCKED_NOTICE
    )
}

impl Frame {
    // -- Serialization ------------------------------------------------------

    /// Serialize the frame to bytes (big-endian header + ciphertext).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER_SIZE + self.ciphertext.len());
        buf.push(self.version);
        buf.push(self.msg_type);
        buf.extend_from_slice(&self.sender_routing_id);
        buf.extend_from_slice(&self.recipient_routing_id);
        buf.extend_from_slice(&self.counter.to_be_bytes());
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(&self.ciphertext);
        buf
    }

    /// Deserialize a frame from bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, FrameError> {
        if data.len() < HEADER_SIZE {
            return Err(FrameError::TooShort);
        }

        let version = data[0];
        if version != FRAME_VERSION {
            return Err(FrameError::InvalidVersion(version));
        }

        let msg_type = data[1];
        if !is_valid_msg_type(msg_type) {
            return Err(FrameError::InvalidMsgType(msg_type));
        }

        let mut sender_routing_id = [0u8; 32];
        sender_routing_id.copy_from_slice(&data[2..34]);

        let mut recipient_routing_id = [0u8; 32];
        recipient_routing_id.copy_from_slice(&data[34..66]);

        let counter = u64::from_be_bytes(data[66..74].try_into().unwrap());

        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&data[74..98]);

        let ciphertext = data[98..].to_vec();

        Ok(Frame {
            version,
            msg_type,
            sender_routing_id,
            recipient_routing_id,
            counter,
            nonce,
            ciphertext,
        })
    }

    // -- Convenience constructors -------------------------------------------

    /// Build a `MSG_DIRECT_MSG` frame.
    pub fn new_direct_msg(
        sender_routing_id: [u8; 32],
        recipient_routing_id: [u8; 32],
        counter: u64,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
    ) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_DIRECT_MSG,
            sender_routing_id,
            recipient_routing_id,
            counter,
            nonce,
            ciphertext,
        }
    }

    /// Build a `MSG_AUTH_CHALLENGE` frame.
    ///
    /// The relay generates 32 random bytes and places them in the ciphertext
    /// field. Routing IDs, counter, and nonce are zeroed.
    pub fn new_auth_challenge(challenge: [u8; 32]) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_AUTH_CHALLENGE,
            sender_routing_id: [0u8; 32],
            recipient_routing_id: [0u8; 32],
            counter: 0,
            nonce: [0u8; 24],
            ciphertext: challenge.to_vec(),
        }
    }

    /// Build a `MSG_AUTH_RESPONSE` frame.
    ///
    /// `cert_and_sig` = serialised `DeviceCert` ∥ 64-byte Ed25519 signature.
    pub fn new_auth_response(
        sender_routing_id: [u8; 32],
        cert_and_sig: Vec<u8>,
    ) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_AUTH_RESPONSE,
            sender_routing_id,
            recipient_routing_id: [0u8; 32],
            counter: 0,
            nonce: [0u8; 24],
            ciphertext: cert_and_sig,
        }
    }

    /// Build a `MSG_DELIVERY_ACK` frame.
    ///
    /// The acked counter goes in the `counter` field; the 64-byte signature
    /// goes in ciphertext.
    pub fn new_delivery_ack(
        sender_routing_id: [u8; 32],
        recipient_routing_id: [u8; 32],
        acked_counter: u64,
        signature: [u8; 64],
    ) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_DELIVERY_ACK,
            sender_routing_id,
            recipient_routing_id,
            counter: acked_counter,
            nonce: [0u8; 24],
            ciphertext: signature.to_vec(),
        }
    }

    /// Build a `MSG_REVOKE_BELOW` frame.
    ///
    /// `min_nonce` is stored in the `counter` field; the 64-byte signature
    /// goes in ciphertext.  `recipient_routing_id` is zeroed (broadcast).
    pub fn new_revoke_below(
        sender_routing_id: [u8; 32],
        min_nonce: u64,
        signature: [u8; 64],
    ) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_REVOKE_BELOW,
            sender_routing_id,
            recipient_routing_id: [0u8; 32],
            counter: min_nonce,
            nonce: [0u8; 24],
            ciphertext: signature.to_vec(),
        }
    }

    /// Build a `MSG_CERT_EXCHANGE` frame.
    pub fn new_cert_exchange(
        sender_routing_id: [u8; 32],
        cert_data: Vec<u8>,
    ) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_CERT_EXCHANGE,
            sender_routing_id,
            recipient_routing_id: [0u8; 32],
            counter: 0,
            nonce: [0u8; 24],
            ciphertext: cert_data,
        }
    }

    /// Build a `MSG_ROOM_JOIN` frame (`recipient_routing_id` = `room_id`).
    pub fn new_room_join(
        sender_routing_id: [u8; 32],
        room_id: [u8; 32],
        payload: Vec<u8>,
    ) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_ROOM_JOIN,
            sender_routing_id,
            recipient_routing_id: room_id,
            counter: 0,
            nonce: [0u8; 24],
            ciphertext: payload,
        }
    }

    /// Build a `MSG_ROOM_LEAVE` frame (`recipient_routing_id` = `room_id`).
    pub fn new_room_leave(sender_routing_id: [u8; 32], room_id: [u8; 32]) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_ROOM_LEAVE,
            sender_routing_id,
            recipient_routing_id: room_id,
            counter: 0,
            nonce: [0u8; 24],
            ciphertext: Vec::new(),
        }
    }

    /// Build a `MSG_ROOM_MSG` frame (`recipient_routing_id` = `room_id`).
    pub fn new_room_msg(
        sender_routing_id: [u8; 32],
        room_id: [u8; 32],
        counter: u64,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
    ) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_ROOM_MSG,
            sender_routing_id,
            recipient_routing_id: room_id,
            counter,
            nonce,
            ciphertext,
        }
    }

    /// Build a `MSG_ROOM_KEY_DIST` frame (pairwise-encrypted Sender Key distribution).
    pub fn new_room_key_dist(
        sender_routing_id: [u8; 32],
        recipient_routing_id: [u8; 32],
        counter: u64,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
    ) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_ROOM_KEY_DIST,
            sender_routing_id,
            recipient_routing_id,
            counter,
            nonce,
            ciphertext,
        }
    }

    /// Build a `MSG_ROOM_ADMIN` frame (`recipient_routing_id` = `room_id`).
    pub fn new_room_admin(
        sender_routing_id: [u8; 32],
        room_id: [u8; 32],
        payload: Vec<u8>,
    ) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_ROOM_ADMIN,
            sender_routing_id,
            recipient_routing_id: room_id,
            counter: 0,
            nonce: [0u8; 24],
            ciphertext: payload,
        }
    }

    /// Build a `MSG_ROOM_LIST` frame (request when empty, directory JSON on response).
    pub fn new_room_list(
        sender_routing_id: [u8; 32],
        recipient_routing_id: [u8; 32],
        payload: Vec<u8>,
    ) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_ROOM_LIST,
            sender_routing_id,
            recipient_routing_id,
            counter: 0,
            nonce: [0u8; 24],
            ciphertext: payload,
        }
    }

    /// Build a `MSG_BLOCKED_NOTICE` frame (`recipient_routing_id` = blocked sender).
    pub fn new_blocked_notice(sender_routing_id: [u8; 32], recipient_routing_id: [u8; 32]) -> Self {
        Frame {
            version: FRAME_VERSION,
            msg_type: MSG_BLOCKED_NOTICE,
            sender_routing_id,
            recipient_routing_id,
            counter: 0,
            nonce: [0u8; 24],
            ciphertext: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    /// Helper: fill a fixed-size array with random bytes.
    fn rand_bytes<const N: usize>() -> [u8; N] {
        let mut buf = [0u8; N];
        rand::thread_rng().fill(&mut buf[..]);
        buf
    }

    // 1. DIRECT_MSG round-trip
    #[test]
    fn direct_msg_round_trip() {
        let sender = rand_bytes::<32>();
        let recipient = rand_bytes::<32>();
        let nonce = rand_bytes::<24>();
        let counter = 0xDEAD_BEEF_CAFE_BABEu64;
        let ciphertext = b"hello encrypted world".to_vec();

        let frame = Frame::new_direct_msg(sender, recipient, counter, nonce, ciphertext.clone());
        let bytes = frame.to_bytes();
        let parsed = Frame::from_bytes(&bytes).expect("round-trip should succeed");

        assert_eq!(parsed.version, FRAME_VERSION);
        assert_eq!(parsed.msg_type, MSG_DIRECT_MSG);
        assert_eq!(parsed.sender_routing_id, sender);
        assert_eq!(parsed.recipient_routing_id, recipient);
        assert_eq!(parsed.counter, counter);
        assert_eq!(parsed.nonce, nonce);
        assert_eq!(parsed.ciphertext, ciphertext);
    }

    // 2. Too-short rejection
    #[test]
    fn too_short_rejection() {
        let short = vec![0u8; HEADER_SIZE - 1];
        match Frame::from_bytes(&short) {
            Err(FrameError::TooShort) => {} // expected
            other => panic!("expected TooShort, got {:?}", other),
        }
    }

    // 3. Invalid version
    #[test]
    fn invalid_version() {
        let mut bytes = vec![0u8; HEADER_SIZE];
        bytes[0] = 0xFF; // bad version
        bytes[1] = MSG_DIRECT_MSG;
        match Frame::from_bytes(&bytes) {
            Err(FrameError::InvalidVersion(0xFF)) => {} // expected
            other => panic!("expected InvalidVersion(0xFF), got {:?}", other),
        }
    }

    // 4. AUTH_CHALLENGE round-trip
    #[test]
    fn auth_challenge_round_trip() {
        let challenge = rand_bytes::<32>();
        let frame = Frame::new_auth_challenge(challenge);
        let bytes = frame.to_bytes();
        let parsed = Frame::from_bytes(&bytes).expect("round-trip should succeed");

        assert_eq!(parsed.version, FRAME_VERSION);
        assert_eq!(parsed.msg_type, MSG_AUTH_CHALLENGE);
        assert_eq!(parsed.sender_routing_id, [0u8; 32]);
        assert_eq!(parsed.recipient_routing_id, [0u8; 32]);
        assert_eq!(parsed.counter, 0);
        assert_eq!(parsed.nonce, [0u8; 24]);
        assert_eq!(parsed.ciphertext, challenge.to_vec());
    }

    // 5. AUTH_RESPONSE round-trip
    #[test]
    fn auth_response_round_trip() {
        let sender = rand_bytes::<32>();
        // Simulate a serialised DeviceCert (100 bytes) + 64-byte Ed25519 sig
        let mut cert_and_sig = vec![0xABu8; 100];
        cert_and_sig.extend_from_slice(&rand_bytes::<64>());

        let frame = Frame::new_auth_response(sender, cert_and_sig.clone());
        let bytes = frame.to_bytes();
        let parsed = Frame::from_bytes(&bytes).expect("round-trip should succeed");

        assert_eq!(parsed.msg_type, MSG_AUTH_RESPONSE);
        assert_eq!(parsed.sender_routing_id, sender);
        assert_eq!(parsed.recipient_routing_id, [0u8; 32]);
        assert_eq!(parsed.ciphertext, cert_and_sig);
    }

    // 6. DELIVERY_ACK round-trip
    #[test]
    fn delivery_ack_round_trip() {
        let sender = rand_bytes::<32>();
        let recipient = rand_bytes::<32>();
        let acked_counter = 42u64;
        let signature = rand_bytes::<64>();

        let frame = Frame::new_delivery_ack(sender, recipient, acked_counter, signature);
        let bytes = frame.to_bytes();
        let parsed = Frame::from_bytes(&bytes).expect("round-trip should succeed");

        assert_eq!(parsed.msg_type, MSG_DELIVERY_ACK);
        assert_eq!(parsed.sender_routing_id, sender);
        assert_eq!(parsed.recipient_routing_id, recipient);
        assert_eq!(parsed.counter, acked_counter);
        assert_eq!(parsed.ciphertext, signature.to_vec());
    }

    // 7. REVOKE_BELOW round-trip
    #[test]
    fn revoke_below_round_trip() {
        let sender = rand_bytes::<32>();
        let min_nonce = 1000u64;
        let signature = rand_bytes::<64>();

        let frame = Frame::new_revoke_below(sender, min_nonce, signature);
        let bytes = frame.to_bytes();
        let parsed = Frame::from_bytes(&bytes).expect("round-trip should succeed");

        assert_eq!(parsed.msg_type, MSG_REVOKE_BELOW);
        assert_eq!(parsed.sender_routing_id, sender);
        assert_eq!(parsed.recipient_routing_id, [0u8; 32]);
        assert_eq!(parsed.counter, min_nonce);
        assert_eq!(parsed.ciphertext, signature.to_vec());
    }

    // 8. Empty ciphertext
    #[test]
    fn empty_ciphertext_round_trip() {
        let sender = rand_bytes::<32>();
        let recipient = rand_bytes::<32>();
        let nonce = rand_bytes::<24>();

        let frame = Frame::new_direct_msg(sender, recipient, 0, nonce, Vec::new());
        let bytes = frame.to_bytes();
        assert_eq!(bytes.len(), HEADER_SIZE); // exactly header, no payload

        let parsed = Frame::from_bytes(&bytes).expect("round-trip should succeed");
        assert_eq!(parsed.msg_type, MSG_DIRECT_MSG);
        assert!(parsed.ciphertext.is_empty());
    }

    // 9. Large ciphertext (64 KB)
    #[test]
    fn large_ciphertext_round_trip() {
        let sender = rand_bytes::<32>();
        let recipient = rand_bytes::<32>();
        let nonce = rand_bytes::<24>();
        let counter = 99u64;

        let mut rng = rand::thread_rng();
        let ciphertext: Vec<u8> = (0..65_536).map(|_| rng.gen()).collect();

        let frame = Frame::new_direct_msg(sender, recipient, counter, nonce, ciphertext.clone());
        let bytes = frame.to_bytes();
        assert_eq!(bytes.len(), HEADER_SIZE + 65_536);

        let parsed = Frame::from_bytes(&bytes).expect("round-trip should succeed");
        assert_eq!(parsed.ciphertext, ciphertext);
    }
}
