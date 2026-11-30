use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::ratchet::ChainRatchet;

// ---------------------------------------------------------------------------
// SessionSetup
// ---------------------------------------------------------------------------

/// One side of a session handshake.
///
/// The *initiator* calls [`initiate`] with the peer's static X25519 public key,
/// then sends its ephemeral public key to the peer.  The *acceptor* calls
/// [`accept`] with the received ephemeral public key plus its own static X25519
/// secret.  Both sides then call [`into_ratchets`] to split the shared root
/// chain key into a send and receive chain ratchet.
pub struct SessionSetup {
    /// Ephemeral secret kept only until `into_ratchets` consumes it.
    _eph_sk: Zeroizing<[u8; 32]>,
    /// Root chain key derived from the shared secret.
    root_chain_key: Zeroizing<[u8; 32]>,
    /// Whether this side is the initiator (determines send/recv key derivation order).
    is_initiator: bool,
}

impl SessionSetup {
    // ---- constants -------------------------------------------------------

    const SESSION_INFO: &'static [u8] = b"meduwire-session-v1";
    const SEND_INFO: &'static [u8] = b"meduwire-chain-send";
    const RECV_INFO: &'static [u8] = b"meduwire-chain-recv";

    // ---- initiator -------------------------------------------------------

    /// Start a session toward `peer_kex_pk`.
    ///
    /// Returns `(setup, eph_pk_bytes)`.  Send `eph_pk_bytes` to the peer so
    /// they can call [`accept`].
    pub fn initiate(
        our_routing_id: &[u8; 32],
        peer_routing_id: &[u8; 32],
        peer_kex_pk: &[u8; 32],
    ) -> (Self, [u8; 32]) {
        // Generate ephemeral X25519 keypair
        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_pk = X25519PublicKey::from(&eph_secret).to_bytes();

        // DH
        let peer_pk = X25519PublicKey::from(*peer_kex_pk);
        let shared_secret = eph_secret.diffie_hellman(&peer_pk);

        // Build IKM: our_routing_id || peer_routing_id || eph_pk
        let mut ikm = Vec::with_capacity(32 + 32 + 32);
        ikm.extend_from_slice(our_routing_id);
        ikm.extend_from_slice(peer_routing_id);
        ikm.extend_from_slice(&eph_pk);

        // HKDF
        let hk = Hkdf::<Sha256>::new(Some(shared_secret.as_bytes()), &ikm);
        let mut root_ck = [0u8; 32];
        hk.expand(Self::SESSION_INFO, &mut root_ck)
            .expect("32 bytes is a valid HKDF output length");

        let setup = Self {
            _eph_sk: Zeroizing::new(eph_secret.to_bytes()),
            root_chain_key: Zeroizing::new(root_ck),
            is_initiator: true,
        };
        (setup, eph_pk)
    }

    // ---- acceptor --------------------------------------------------------

    /// Accept a session using our static X25519 secret and the peer's
    /// ephemeral public key.
    pub fn accept(
        our_kex_sk: &[u8; 32],
        our_routing_id: &[u8; 32],
        peer_routing_id: &[u8; 32],
        peer_eph_pk: &[u8; 32],
    ) -> Self {
        let our_secret = StaticSecret::from(*our_kex_sk);
        let peer_pk = X25519PublicKey::from(*peer_eph_pk);
        let shared_secret = our_secret.diffie_hellman(&peer_pk);

        // IKM must match what initiator used: initiator_routing || acceptor_routing || eph_pk
        let mut ikm = Vec::with_capacity(32 + 32 + 32);
        ikm.extend_from_slice(peer_routing_id);   // initiator's routing id
        ikm.extend_from_slice(our_routing_id);     // acceptor's routing id
        ikm.extend_from_slice(peer_eph_pk);

        let hk = Hkdf::<Sha256>::new(Some(shared_secret.as_bytes()), &ikm);
        let mut root_ck = [0u8; 32];
        hk.expand(Self::SESSION_INFO, &mut root_ck)
            .expect("32 bytes is a valid HKDF output length");

        Self {
            _eph_sk: Zeroizing::new(our_secret.to_bytes()),
            root_chain_key: Zeroizing::new(root_ck),
            is_initiator: false,
        }
    }

    /// Hybrid X25519 + ML-KEM-768 session initiation.
    /// Returns `(setup, eph_pk, pq_ciphertext)`.
    pub fn initiate_hybrid(
        our_routing_id: &[u8; 32],
        peer_routing_id: &[u8; 32],
        peer_kex_pk: &[u8; 32],
        peer_pq_ek: &[u8],
    ) -> Result<(Self, [u8; 32], Vec<u8>), String> {
        use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, kem::Encapsulate};
        use sha2::Digest;

        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_pk = X25519PublicKey::from(&eph_secret).to_bytes();
        let peer_pk = X25519PublicKey::from(*peer_kex_pk);
        let ss_x25519 = eph_secret.diffie_hellman(&peer_pk);

        let ek_arr: &[u8; 1184] = peer_pq_ek
            .try_into()
            .map_err(|_| "invalid ML-KEM-768 encapsulation key length".to_string())?;
        let ek_enc = Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(*ek_arr)
            .map_err(|_| "invalid ML-KEM-768 encapsulation key".to_string())?;
        let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_enc);
        let mut rng = OsRng;
        let (pq_ct, ss_mlkem) = ek
            .encapsulate(&mut rng)
            .map_err(|e| format!("ML-KEM-768 encapsulate error: {:?}", e))?;
        let pq_ct_bytes = pq_ct.as_slice().to_vec();

        let pq_ct_hash = Sha256::digest(&pq_ct_bytes);
        let mut ikm = Zeroizing::new(Vec::with_capacity(64));
        ikm.extend_from_slice(ss_x25519.as_bytes());
        ikm.extend_from_slice(ss_mlkem.as_slice());

        let mut info = Vec::with_capacity(18 + 32 + 32 + 32 + 32);
        info.extend_from_slice(b"meduwire-hybrid-v1");
        info.extend_from_slice(our_routing_id);
        info.extend_from_slice(peer_routing_id);
        info.extend_from_slice(&eph_pk);
        info.extend_from_slice(&pq_ct_hash);

        let hk = Hkdf::<Sha256>::new(None, &ikm);
        let mut root_ck = [0u8; 32];
        hk.expand(&info, &mut root_ck)
            .expect("32 bytes is a valid HKDF output length");

        let setup = Self {
            _eph_sk: Zeroizing::new(eph_secret.to_bytes()),
            root_chain_key: Zeroizing::new(root_ck),
            is_initiator: true,
        };
        Ok((setup, eph_pk, pq_ct_bytes))
    }

    /// Hybrid X25519 + ML-KEM-768 session acceptance.
    pub fn accept_hybrid(
        our_kex_sk: &[u8; 32],
        our_pq_dk: &[u8],
        our_routing_id: &[u8; 32],
        peer_routing_id: &[u8; 32],
        peer_eph_pk: &[u8; 32],
        pq_ciphertext: &[u8],
    ) -> Result<Self, String> {
        use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768, kem::Decapsulate};
        use sha2::Digest;

        let our_secret = StaticSecret::from(*our_kex_sk);
        let peer_pk = X25519PublicKey::from(*peer_eph_pk);
        let ss_x25519 = our_secret.diffie_hellman(&peer_pk);

        let dk_arr: &[u8; 2400] = our_pq_dk
            .try_into()
            .map_err(|_| "invalid ML-KEM-768 decapsulation key length".to_string())?;
        let dk_enc = Encoded::<<MlKem768 as KemCore>::DecapsulationKey>::try_from(*dk_arr)
            .map_err(|_| "invalid ML-KEM-768 decapsulation key".to_string())?;
        let dk = <MlKem768 as KemCore>::DecapsulationKey::from_bytes(&dk_enc);

        let ct_arr: &[u8; 1088] = pq_ciphertext
            .try_into()
            .map_err(|_| "invalid ML-KEM-768 ciphertext length".to_string())?;
        let ct = Ciphertext::<MlKem768>::try_from(*ct_arr)
            .map_err(|_| "invalid ML-KEM-768 ciphertext".to_string())?;
        let ss_mlkem = dk
            .decapsulate(&ct)
            .map_err(|e| format!("ML-KEM-768 decapsulate error: {:?}", e))?;

        let pq_ct_hash = Sha256::digest(pq_ciphertext);
        let mut ikm = Zeroizing::new(Vec::with_capacity(64));
        ikm.extend_from_slice(ss_x25519.as_bytes());
        ikm.extend_from_slice(ss_mlkem.as_slice());

        let mut info = Vec::with_capacity(18 + 32 + 32 + 32 + 32);
        info.extend_from_slice(b"meduwire-hybrid-v1");
        info.extend_from_slice(peer_routing_id);
        info.extend_from_slice(our_routing_id);
        info.extend_from_slice(peer_eph_pk);
        info.extend_from_slice(&pq_ct_hash);

        let hk = Hkdf::<Sha256>::new(None, &ikm);
        let mut root_ck = [0u8; 32];
        hk.expand(&info, &mut root_ck)
            .expect("32 bytes is a valid HKDF output length");

        Ok(Self {
            _eph_sk: Zeroizing::new(our_secret.to_bytes()),
            root_chain_key: Zeroizing::new(root_ck),
            is_initiator: false,
        })
    }

    // ---- split into ratchets ---------------------------------------------

    /// Consume the setup and produce `(send_ratchet, recv_ratchet)`.
    ///
    /// The initiator's send chain is the acceptor's receive chain, and vice
    /// versa.  We ensure this by deriving two keys with different info strings
    /// and swapping them for the acceptor side.
    pub fn into_ratchets(self) -> (ChainRatchet, ChainRatchet) {
        let hk = Hkdf::<Sha256>::new(None, &*self.root_chain_key);

        let mut key_a = [0u8; 32];
        let mut key_b = [0u8; 32];
        hk.expand(Self::SEND_INFO, &mut key_a)
            .expect("valid length");
        hk.expand(Self::RECV_INFO, &mut key_b)
            .expect("valid length");

        if self.is_initiator {
            (ChainRatchet::new(key_a), ChainRatchet::new(key_b))
        } else {
            // Mirror: acceptor's send = initiator's recv
            (ChainRatchet::new(key_b), ChainRatchet::new(key_a))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::DeviceKeyPair;

    #[test]
    fn handshake_produces_matching_ratchets() {
        let alice = DeviceKeyPair::generate();
        let bob = DeviceKeyPair::generate();

        let alice_rid = alice.routing_id();
        let bob_rid = bob.routing_id();

        // Alice initiates toward Bob
        let (alice_setup, eph_pk) =
            SessionSetup::initiate(&alice_rid, &bob_rid, &bob.kex_pk);

        // Bob accepts with his static key
        let bob_setup =
            SessionSetup::accept(&bob.kex_sk, &bob_rid, &alice_rid, &eph_pk);

        let (mut alice_send, mut alice_recv) = alice_setup.into_ratchets();
        let (mut bob_send, mut bob_recv) = bob_setup.into_ratchets();

        // Alice's send key == Bob's recv key
        let (ak, ac) = alice_send.advance();
        let (bk, bc) = bob_recv.advance();
        assert_eq!(*ak, *bk);
        assert_eq!(ac, bc);

        // Bob's send key == Alice's recv key
        let (bk2, bc2) = bob_send.advance();
        let (ak2, ac2) = alice_recv.advance();
        assert_eq!(*bk2, *ak2);
        assert_eq!(bc2, ac2);
    }

    #[test]
    fn different_peers_produce_different_keys() {
        let alice = DeviceKeyPair::generate();
        let bob = DeviceKeyPair::generate();
        let charlie = DeviceKeyPair::generate();

        let arid = alice.routing_id();
        let brid = bob.routing_id();
        let crid = charlie.routing_id();

        let (s1, _) = SessionSetup::initiate(&arid, &brid, &bob.kex_pk);
        let (s2, _) = SessionSetup::initiate(&arid, &crid, &charlie.kex_pk);

        let (mut r1, _) = s1.into_ratchets();
        let (mut r2, _) = s2.into_ratchets();

        let (k1, _) = r1.advance();
        let (k2, _) = r2.advance();
        assert_ne!(*k1, *k2);
    }

    #[test]
    fn ratchets_advance_independently() {
        let alice = DeviceKeyPair::generate();
        let bob = DeviceKeyPair::generate();

        let (setup, eph_pk) =
            SessionSetup::initiate(&alice.routing_id(), &bob.routing_id(), &bob.kex_pk);
        let accept =
            SessionSetup::accept(&bob.kex_sk, &bob.routing_id(), &alice.routing_id(), &eph_pk);

        let (mut a_send, _) = setup.into_ratchets();
        let (_, mut b_recv) = accept.into_ratchets();

        // Advance several times and verify they stay in sync
        for expected_counter in 0..10u64 {
            let (ak, ac) = a_send.advance();
            let (bk, bc) = b_recv.advance();
            assert_eq!(ac, expected_counter);
            assert_eq!(bc, expected_counter);
            assert_eq!(*ak, *bk);
        }
    }

    #[test]
    fn hybrid_handshake_matching_ratchets() {
        let alice = DeviceKeyPair::generate_hybrid();
        let bob = DeviceKeyPair::generate_hybrid();
        let arid = alice.routing_id();
        let brid = bob.routing_id();

        assert_eq!(bob.pq_ek.len(), 1184);
        assert_eq!(bob.pq_dk.len(), 2400);

        let (alice_setup, eph_pk, pq_ct) =
            SessionSetup::initiate_hybrid(&arid, &brid, &bob.kex_pk, &bob.pq_ek).unwrap();
        assert_eq!(pq_ct.len(), 1088);

        let bob_setup = SessionSetup::accept_hybrid(
            &bob.kex_sk,
            &bob.pq_dk,
            &brid,
            &arid,
            &eph_pk,
            &pq_ct,
        )
        .unwrap();

        let (mut alice_send, mut alice_recv) = alice_setup.into_ratchets();
        let (mut bob_send, mut bob_recv) = bob_setup.into_ratchets();

        let (ak, ac) = alice_send.advance();
        let (bk, bc) = bob_recv.advance();
        assert_eq!(*ak, *bk);
        assert_eq!(ac, bc);

        let (bk2, bc2) = bob_send.advance();
        let (ak2, ac2) = alice_recv.advance();
        assert_eq!(*bk2, *ak2);
        assert_eq!(bc2, ac2);
    }
}
