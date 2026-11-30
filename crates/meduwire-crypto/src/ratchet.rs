use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// ChainRatchet
// ---------------------------------------------------------------------------

/// A single‑direction symmetric chain ratchet.
///
/// Each call to [`advance`] derives a unique *message key* and ratchets the
/// chain key forward so that it cannot be used to re‑derive past keys.
pub struct ChainRatchet {
    chain_key: Zeroizing<[u8; 32]>,
    counter: u64,
}

impl ChainRatchet {
    /// Create a new chain ratchet seeded with `root_chain_key`.
    pub fn new(root_chain_key: [u8; 32]) -> Self {
        Self {
            chain_key: Zeroizing::new(root_chain_key),
            counter: 0,
        }
    }

    /// Reconstruct a chain ratchet from existing state
    pub fn from_state(chain_key: [u8; 32], counter: u64) -> Self {
        Self {
            chain_key: Zeroizing::new(chain_key),
            counter,
        }
    }

    /// Return the current chain key bytes
    pub fn chain_key(&self) -> &[u8; 32] {
        &self.chain_key
    }

    /// Return the current counter value.
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Derive the next message key and advance the chain.
    ///
    /// ```text
    /// message_key = HMAC‑SHA256(chain_key, 0x01)
    /// new_chain   = HMAC‑SHA256(chain_key, 0x02)
    /// ```
    ///
    /// Returns `(message_key, counter_before_advance)`.
    pub fn advance(&mut self) -> (Zeroizing<[u8; 32]>, u64) {
        // Derive message key
        let mut mac_msg =
            HmacSha256::new_from_slice(&*self.chain_key).expect("HMAC key length is valid");
        mac_msg.update(&[0x01]);
        let msg_key_raw = mac_msg.finalize().into_bytes();
        let mut message_key = [0u8; 32];
        message_key.copy_from_slice(&msg_key_raw);

        // Derive next chain key
        let mut mac_ck =
            HmacSha256::new_from_slice(&*self.chain_key).expect("HMAC key length is valid");
        mac_ck.update(&[0x02]);
        let new_ck_raw = mac_ck.finalize().into_bytes();
        let mut new_ck = [0u8; 32];
        new_ck.copy_from_slice(&new_ck_raw);

        // Zeroize old chain key and replace
        let counter_before = self.counter;
        self.chain_key = Zeroizing::new(new_ck);
        self.counter += 1;

        (Zeroizing::new(message_key), counter_before)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advance_increments_counter() {
        let mut r = ChainRatchet::new([0x42; 32]);
        let (_, c0) = r.advance();
        assert_eq!(c0, 0);
        let (_, c1) = r.advance();
        assert_eq!(c1, 1);
        assert_eq!(r.counter(), 2);
    }

    #[test]
    fn message_keys_are_unique() {
        let mut r = ChainRatchet::new([0x42; 32]);
        let (k0, _) = r.advance();
        let (k1, _) = r.advance();
        assert_ne!(*k0, *k1);
    }

    #[test]
    fn deterministic_given_same_seed() {
        let mut r1 = ChainRatchet::new([0xAB; 32]);
        let mut r2 = ChainRatchet::new([0xAB; 32]);
        for _ in 0..5 {
            let (k1, c1) = r1.advance();
            let (k2, c2) = r2.advance();
            assert_eq!(*k1, *k2);
            assert_eq!(c1, c2);
        }
    }

    #[test]
    fn different_seeds_produce_different_keys() {
        let mut r1 = ChainRatchet::new([0x01; 32]);
        let mut r2 = ChainRatchet::new([0x02; 32]);
        let (k1, _) = r1.advance();
        let (k2, _) = r2.advance();
        assert_ne!(*k1, *k2);
    }
}
