use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use futures_util::{SinkExt, StreamExt};

use meduwire_crypto::{
    build_aad, compute_snip12_message_hash, derive_local_address, derive_room_id, open, seal,
    sign_local_cert, ChainRatchet, DeviceCert, DeviceKeyPair, GateRule, LocalMockVerifier,
    RoomChatPayload, RoomDirectoryEntry, RoomMetadata, RoomRole, RoomTier, SenderKeyDistribution,
    SenderKeyState, SessionSetup, AUTH_TYPE_LOCAL, AUTH_TYPE_STARKNET, SN_MAIN,
};
use meduwire_protocol::{
    Frame, FRAME_VERSION, MSG_AUTH_CHALLENGE, MSG_BLOCKED_NOTICE, MSG_DELIVERY_ACK,
    MSG_DIRECT_MSG, MSG_REVOKE_BELOW, MSG_ROOM_JOIN, MSG_ROOM_KEY_DIST, MSG_ROOM_LIST,
    MSG_ROOM_MSG,
};
use meduwire_storage::{ContactRow, RoomRow, Storage};

const PQ_HANDSHAKE_MAGIC: &[u8; 4] = b"MWPQ";

#[derive(Debug, Clone)]
pub enum ClientEvent {
    Connected,
    Disconnected(String),
    MessageReceived {
        sender: [u8; 32],
        plaintext: String,
        counter: u64,
        timestamp: u64,
    },
    DeliveryAckReceived {
        peer: [u8; 32],
        counter: u64,
    },
    RevocationReceived {
        sender: [u8; 32],
        min_nonce: u64,
    },
    PeerCertImported(ContactRow),
    RoomJoined {
        room_id: [u8; 32],
        members: Vec<[u8; 32]>,
    },
    RoomMessageReceived {
        room_id: [u8; 32],
        sender: [u8; 32],
        sender_alias: Option<String>,
        sender_source: Option<String>,
        plaintext: String,
        counter: u64,
        timestamp: u64,
    },
    HostedRoomsListed(Vec<RoomDirectoryEntry>),
    DeliveryBlocked {
        peer: [u8; 32],
    },
}

pub struct MessengerClient {
    pub storage: Arc<Storage>,
    pub keys: DeviceKeyPair,
    pub cert: DeviceCert,
    pub starknet_address: [u8; 32],
    pub chain_id: [u8; 32],
    pub relay_url: String,
    pub name: String,
    pub alias_map: HashMap<String, [u8; 32]>,
    mock_root_secret: [u8; 32],
    ws_sender: Option<mpsc::UnboundedSender<Vec<u8>>>,
    pub event_rx: Option<mpsc::UnboundedReceiver<ClientEvent>>,
    event_tx: mpsc::UnboundedSender<ClientEvent>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    pub accept_unknown: Arc<std::sync::atomic::AtomicBool>,
}

fn parse_hex_32(hex_str: &str) -> Result<[u8; 32], Box<dyn std::error::Error + Send + Sync>> {
    let clean = hex_str.trim().trim_start_matches("0x").trim_start_matches("0X");
    let padded = if clean.len() < 64 {
        format!("{:0>64}", clean)
    } else {
        clean.to_string()
    };
    let bytes = hex::decode(&padded)?;
    if bytes.len() != 32 {
        return Err("expected 32-byte hex value".into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn derive_local_root_secret(sign_sk: &[u8; 32]) -> [u8; 32] {
    // Deterministic local root secret bound to the device's persisted signing key
    let mut out = [0u8; 32];
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(b"meduwire-local-root-seed-v1\0\0\0\0\0");
    combined[32..].copy_from_slice(sign_sk);
    let addr = derive_local_address(&combined[32..].try_into().unwrap());
    for (i, b) in addr.iter().enumerate() {
        out[i] = b ^ sign_sk[i];
    }
    out
}

impl MessengerClient {
    /// Initialize with `LocalMockVerifier` (used in tests and `--mock-auth` mode).
    pub fn init(
        storage: Storage,
        relay_url: &str,
        name: &str,
        mock_root_secret: [u8; 32],
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let storage = Arc::new(storage);
        let verifier = LocalMockVerifier::new(mock_root_secret);
        let mock_sn_addr = verifier.root_pk();
        let chain_id = SN_MAIN;

        let (keys, sn_addr, cid) = match storage.load_device_keys()? {
            Some((k, sn, c)) => (k, sn, c),
            None => {
                let k = DeviceKeyPair::generate_hybrid();
                storage.save_device_keys(&k, &mock_sn_addr, &chain_id)?;
                (k, mock_sn_addr, chain_id)
            }
        };

        let cert = match storage.load_local_cert()? {
            Some(c) => c,
            None => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                let mut c = DeviceCert {
                    version: 2,
                    auth_type: AUTH_TYPE_STARKNET,
                    chain_id: cid,
                    starknet_address: sn_addr,
                    device_sign_pk: keys.sign_pk,
                    device_kex_pk: keys.kex_pk,
                    device_pq_kex_pk: keys.pq_ek.clone(),
                    nonce: 1,
                    issued_at: now,
                    expires_at: now + 86400 * 30,
                    wallet_signature: Vec::new(),
                };
                verifier.mock_sign_cert(&mut c);
                storage.save_local_cert(&c)?;
                c
            }
        };

        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let accept_unknown = Arc::new(std::sync::atomic::AtomicBool::new(storage.get_accept_unknown()));
        Ok(Self {
            storage,
            keys,
            cert,
            starknet_address: sn_addr,
            chain_id: cid,
            relay_url: relay_url.to_string(),
            name: name.to_string(),
            alias_map: HashMap::new(),
            mock_root_secret,
            ws_sender: None,
            event_rx: Some(event_rx),
            event_tx,
            shutdown_tx: None,
            accept_unknown,
        })
    }

    /// Initialize Zero-Wallet Quick Start identity (`auth_type = 0x01`).
    pub fn init_local(
        storage: Storage,
        relay_url: &str,
        display_name: &str,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let storage = Arc::new(storage);
        let chain_id = SN_MAIN;

        let (keys, sn_addr, cid) = match storage.load_device_keys()? {
            Some((k, sn, c)) => (k, sn, c),
            None => {
                let k = DeviceKeyPair::generate_hybrid();
                let root_secret = derive_local_root_secret(&k.sign_sk);
                let mut tmp_cert = DeviceCert {
                    version: 2,
                    auth_type: AUTH_TYPE_LOCAL,
                    chain_id,
                    starknet_address: [0u8; 32],
                    device_sign_pk: k.sign_pk,
                    device_kex_pk: k.kex_pk,
                    device_pq_kex_pk: k.pq_ek.clone(),
                    nonce: 1,
                    issued_at: 0,
                    expires_at: 0,
                    wallet_signature: Vec::new(),
                };
                sign_local_cert(&root_secret, &mut tmp_cert);
                storage.save_device_keys(&k, &tmp_cert.starknet_address, &chain_id)?;
                (k, tmp_cert.starknet_address, chain_id)
            }
        };

        let root_secret = derive_local_root_secret(&keys.sign_sk);

        let cert = match storage.load_local_cert()? {
            Some(c) => c,
            None => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                let mut c = DeviceCert {
                    version: 2,
                    auth_type: AUTH_TYPE_LOCAL,
                    chain_id: cid,
                    starknet_address: sn_addr,
                    device_sign_pk: keys.sign_pk,
                    device_kex_pk: keys.kex_pk,
                    device_pq_kex_pk: keys.pq_ek.clone(),
                    nonce: 1,
                    issued_at: now,
                    expires_at: now + 86400 * 30,
                    wallet_signature: Vec::new(),
                };
                sign_local_cert(&root_secret, &mut c);
                storage.save_local_cert(&c)?;
                c
            }
        };

        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let accept_unknown = Arc::new(std::sync::atomic::AtomicBool::new(storage.get_accept_unknown()));
        Ok(Self {
            storage,
            keys,
            cert,
            starknet_address: sn_addr,
            chain_id: cid,
            relay_url: relay_url.to_string(),
            name: display_name.to_string(),
            alias_map: HashMap::new(),
            mock_root_secret: root_secret,
            ws_sender: None,
            event_rx: Some(event_rx),
            event_tx,
            shutdown_tx: None,
            accept_unknown,
        })
    }

    /// Initialize Starknet Mainnet Account identity (`auth_type = 0x02`).
    pub fn init_starknet(
        storage: Storage,
        relay_url: &str,
        display_name: &str,
        address_hex: &str,
        cert_sig_hex: Option<&str>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let storage = Arc::new(storage);
        let chain_id = SN_MAIN;
        let sn_addr = parse_hex_32(address_hex)?;

        let (keys, cid) = match storage.load_device_keys()? {
            Some((k, _, c)) => {
                storage.save_device_keys(&k, &sn_addr, &c)?;
                (k, c)
            }
            None => {
                let k = DeviceKeyPair::generate_hybrid();
                storage.save_device_keys(&k, &sn_addr, &chain_id)?;
                (k, chain_id)
            }
        };

        let mut wallet_signature = Vec::new();
        if let Some(sig_str) = cert_sig_hex {
            for part in sig_str.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                wallet_signature.push(parse_hex_32(part)?);
            }
        }

        let cert = match storage.load_local_cert()? {
            Some(mut c) if wallet_signature.is_empty() => {
                c.auth_type = AUTH_TYPE_STARKNET;
                c.starknet_address = sn_addr;
                c
            }
            _ => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                let c = DeviceCert {
                    version: 2,
                    auth_type: AUTH_TYPE_STARKNET,
                    chain_id: cid,
                    starknet_address: sn_addr,
                    device_sign_pk: keys.sign_pk,
                    device_kex_pk: keys.kex_pk,
                    device_pq_kex_pk: keys.pq_ek.clone(),
                    nonce: 1,
                    issued_at: now,
                    expires_at: now + 86400 * 30,
                    wallet_signature,
                };
                storage.save_local_cert(&c)?;
                c
            }
        };

        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let accept_unknown = Arc::new(std::sync::atomic::AtomicBool::new(storage.get_accept_unknown()));
        Ok(Self {
            storage,
            keys,
            cert,
            starknet_address: sn_addr,
            chain_id: cid,
            relay_url: relay_url.to_string(),
            name: display_name.to_string(),
            alias_map: HashMap::new(),
            mock_root_secret: [0u8; 32],
            ws_sender: None,
            event_rx: Some(event_rx),
            event_tx,
            shutdown_tx: None,
            accept_unknown,
        })
    }

    pub fn export_snip12_challenge(&self) -> String {
        let hash = compute_snip12_message_hash(&self.cert);
        format!("{:#x}", hash)
    }

    pub fn save_local_cert(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.storage.save_local_cert(&self.cert)?;
        Ok(())
    }

    pub fn routing_id(&self) -> [u8; 32] {
        self.cert.routing_id()
    }

    pub async fn connect(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (ws_stream, _) = connect_async(&self.relay_url).await?;
        let (mut ws_sink, mut ws_stream) = ws_stream.split();

        // 1. Receive AUTH_CHALLENGE
        let msg = ws_stream
            .next()
            .await
            .ok_or("relay closed connection before challenge")??;
        let data = match msg {
            Message::Binary(b) => b,
            _ => return Err("expected binary challenge".into()),
        };
        let frame = Frame::from_bytes(&data)?;
        if frame.msg_type != MSG_AUTH_CHALLENGE {
            return Err("expected AUTH_CHALLENGE".into());
        }
        let challenge: [u8; 32] = frame.ciphertext.try_into().map_err(|_| "invalid challenge len")?;

        // 2. Sign challenge and respond
        let sig = self.keys.sign(&challenge);
        let mut cert_and_sig = self.cert.to_bytes();
        cert_and_sig.extend_from_slice(&sig);

        let resp_frame = Frame::new_auth_response(self.routing_id(), cert_and_sig);
        ws_sink.send(Message::Binary(resp_frame.to_bytes())).await?;

        // 3. Setup outgoing message channel
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        self.ws_sender = Some(tx.clone());
        let _ = self.event_tx.send(ClientEvent::Connected);

        tokio::spawn(async move {
            while let Some(raw) = rx.recv().await {
                if ws_sink.send(Message::Binary(raw)).await.is_err() {
                    break;
                }
            }
        });

        // 4. Setup incoming message reader
        let (shut_tx, mut shut_rx) = tokio::sync::oneshot::channel::<()>();
        self.shutdown_tx = Some(shut_tx);

        let storage = Arc::clone(&self.storage);
        let our_routing_id = self.routing_id();
        let our_kex_sk = *self.keys.kex_sk;
        let our_sign_sk = *self.keys.sign_sk;
        let our_pq_dk = self.keys.pq_dk.clone();
        let event_tx = self.event_tx.clone();
        let outgoing_tx = tx.clone();
        let accept_unknown = Arc::clone(&self.accept_unknown);

        tokio::spawn(async move {
            let mut disconnect_reason = "connection closed".to_string();
            loop {
                tokio::select! {
                    msg_res = ws_stream.next() => {
                        let msg = match msg_res {
                            Some(Ok(m)) => m,
                            Some(Err(e)) => {
                                disconnect_reason = e.to_string();
                                break;
                            }
                            None => break,
                        };

                        let data = match msg {
                            Message::Binary(b) => b,
                            Message::Close(_) => {
                                disconnect_reason = "closed by relay".to_string();
                                break;
                            }
                            _ => continue,
                        };

                        let frame = match Frame::from_bytes(&data) {
                            Ok(f) => f,
                            Err(_) => continue,
                        };

                        match frame.msg_type {
                            MSG_DIRECT_MSG => {
                                let peer_id = frame.sender_routing_id;
                                if storage.is_blocked(&peer_id).unwrap_or(false) {
                                    let notice = Frame::new_blocked_notice(our_routing_id, peer_id);
                                    let _ = outgoing_tx.send(notice.to_bytes());
                                    continue;
                                }
                                if !accept_unknown.load(std::sync::atomic::Ordering::Relaxed)
                                    && storage.get_contact_by_routing_id(&peer_id).ok().flatten().is_none()
                                {
                                    continue;
                                }

                                let (peer_eph_pk, pq_ct_opt, aead_ciphertext) =
                                    if frame.ciphertext.starts_with(PQ_HANDSHAKE_MAGIC)
                                        && frame.ciphertext.len() >= 4 + 32 + 1088
                                    {
                                        let mut eph = [0u8; 32];
                                        eph.copy_from_slice(&frame.ciphertext[4..36]);
                                        let pq_ct = &frame.ciphertext[36..36 + 1088];
                                        let ct = &frame.ciphertext[36 + 1088..];
                                        (eph, Some(pq_ct), ct)
                                    } else if frame.ciphertext.len() >= 32 {
                                        let mut eph = [0u8; 32];
                                        eph.copy_from_slice(&frame.ciphertext[..32]);
                                        let ct = &frame.ciphertext[32..];
                                        (eph, None, ct)
                                    } else {
                                        continue;
                                    };

                                let existing_state = storage.load_ratchet_state(&peer_id).ok().flatten();

                                let (send_ratchet, mut recv_ratchet, eph_pk) = match existing_state {
                                    Some(state) if state.eph_pk == peer_eph_pk => {
                                        let s = ChainRatchet::from_state(state.send_chain_key, state.send_counter);
                                        let r = ChainRatchet::from_state(state.recv_chain_key, state.recv_counter);
                                        (s, r, state.eph_pk)
                                    }
                                    _ => {
                                        let setup = if let Some(pq_ct) = pq_ct_opt {
                                            match SessionSetup::accept_hybrid(
                                                &our_kex_sk,
                                                &our_pq_dk,
                                                &our_routing_id,
                                                &peer_id,
                                                &peer_eph_pk,
                                                pq_ct,
                                            ) {
                                                Ok(s) => s,
                                                Err(_) => continue,
                                            }
                                        } else {
                                            SessionSetup::accept(
                                                &our_kex_sk,
                                                &our_routing_id,
                                                &peer_id,
                                                &peer_eph_pk,
                                            )
                                        };
                                        let (s, r) = setup.into_ratchets();
                                        (s, r, peer_eph_pk)
                                    }
                                };

                                let (msg_key, _) = recv_ratchet.advance();
                                let aad = build_aad(
                                    frame.version,
                                    frame.msg_type,
                                    &frame.sender_routing_id,
                                    &frame.recipient_routing_id,
                                    frame.counter,
                                );

                                if let Ok(plaintext_bytes) = open(&msg_key, aead_ciphertext, &frame.nonce, &aad) {
                                    let plaintext = String::from_utf8_lossy(&plaintext_bytes).to_string();
                                    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

                                    let _ = storage.save_ratchet_state(
                                        &peer_id,
                                        send_ratchet.chain_key(),
                                        send_ratchet.counter(),
                                        recv_ratchet.chain_key(),
                                        recv_ratchet.counter(),
                                        &eph_pk,
                                    );

                                    let _ = storage.save_message(
                                        &peer_id,
                                        "received",
                                        &plaintext,
                                        now,
                                        frame.counter,
                                    );

                                    // Send DELIVERY_ACK back to sender
                                    let dummy_keys = DeviceKeyPair::from_secret_bytes(our_sign_sk, our_kex_sk).unwrap();
                                    let ack_payload = meduwire_protocol::delivery_ack_payload(&peer_id, frame.counter);
                                    let ack_sig = dummy_keys.sign(&ack_payload);
                                    let ack_frame = Frame::new_delivery_ack(
                                        our_routing_id,
                                        peer_id,
                                        frame.counter,
                                        ack_sig,
                                    );
                                    let _ = outgoing_tx.send(ack_frame.to_bytes());

                                    let _ = event_tx.send(ClientEvent::MessageReceived {
                                        sender: peer_id,
                                        plaintext,
                                        counter: frame.counter,
                                        timestamp: now,
                                    });
                                }
                            }
                            MSG_DELIVERY_ACK => {
                                let _ = event_tx.send(ClientEvent::DeliveryAckReceived {
                                    peer: frame.sender_routing_id,
                                    counter: frame.counter,
                                });
                            }
                            MSG_REVOKE_BELOW => {
                                let min_nonce = frame.counter;
                                let sender = frame.sender_routing_id;
                                if let Ok(Some(cert)) = storage.load_peer_cert(&sender) {
                                    if cert.nonce < min_nonce {
                                        let _ = storage.delete_peer_cert(&sender);
                                    }
                                }
                                let _ = event_tx.send(ClientEvent::RevocationReceived {
                                    sender,
                                    min_nonce,
                                });
                            }
                            MSG_ROOM_JOIN => {
                                let my_rid = our_routing_id;
                                if !frame.ciphertext.is_empty() {
                                    let room_id = frame.sender_routing_id;
                                    if let Ok(members) = serde_json::from_slice::<Vec<[u8; 32]>>(&frame.ciphertext) {
                                        if let Ok(Some((key_id, chain_key, counter))) = storage.load_sender_key(&room_id, &my_rid) {
                                            let dist = SenderKeyDistribution {
                                                room_id,
                                                sender_routing_id: my_rid,
                                                key_id,
                                                chain_key,
                                                counter,
                                            };
                                            if let Ok(dist_bytes) = serde_json::to_vec(&dist) {
                                                for m in &members {
                                                    if *m != my_rid {
                                                        let f = Frame::new_room_key_dist(my_rid, *m, 0, [0u8; 24], dist_bytes.clone());
                                                        let _ = outgoing_tx.send(f.to_bytes());
                                                    }
                                                }
                                            }
                                        }
                                        let _ = event_tx.send(ClientEvent::RoomJoined { room_id, members });
                                    }
                                } else {
                                    let room_id = frame.recipient_routing_id;
                                    let peer = frame.sender_routing_id;
                                    if peer != my_rid {
                                        if let Ok(Some((key_id, chain_key, counter))) = storage.load_sender_key(&room_id, &my_rid) {
                                            let dist = SenderKeyDistribution {
                                                room_id,
                                                sender_routing_id: my_rid,
                                                key_id,
                                                chain_key,
                                                counter,
                                            };
                                            if let Ok(dist_bytes) = serde_json::to_vec(&dist) {
                                                let f = Frame::new_room_key_dist(my_rid, peer, 0, [0u8; 24], dist_bytes);
                                                let _ = outgoing_tx.send(f.to_bytes());
                                            }
                                        }
                                        let _ = event_tx.send(ClientEvent::RoomJoined {
                                            room_id,
                                            members: vec![peer],
                                        });
                                    }
                                }
                            }
                            MSG_ROOM_KEY_DIST => {
                                if let Ok(dist) = serde_json::from_slice::<SenderKeyDistribution>(&frame.ciphertext) {
                                    let _ = storage.save_sender_key(
                                        &dist.room_id,
                                        &dist.sender_routing_id,
                                        dist.key_id,
                                        &dist.chain_key,
                                        dist.counter,
                                    );
                                }
                            }
                            MSG_ROOM_MSG => {
                                let room_id = frame.recipient_routing_id;
                                let sender = frame.sender_routing_id;
                                if let Ok(Some((key_id, ck, counter))) = storage.load_sender_key(&room_id, &sender) {
                                    let mut sk = SenderKeyState::from_state(room_id, sender, key_id, ck, counter);
                                    if let Ok(pt) = sk.decrypt(frame.counter, &frame.nonce, &frame.ciphertext) {
                                        let _ = storage.save_sender_key(
                                            &room_id,
                                            &sender,
                                            sk.key_id,
                                            sk.chain_key(),
                                            sk.counter(),
                                        );
                                        let raw = String::from_utf8_lossy(&pt).to_string();
                                        let (sender_alias, sender_source, plaintext) =
                                            RoomChatPayload::decode(&raw);
                                        let now = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .unwrap()
                                            .as_secs();
                                        let _ = storage.save_room_message(
                                            &room_id,
                                            &sender,
                                            "received",
                                            &raw,
                                            now,
                                            frame.counter,
                                        );
                                        let _ = event_tx.send(ClientEvent::RoomMessageReceived {
                                            room_id,
                                            sender,
                                            sender_alias,
                                            sender_source,
                                            plaintext,
                                            counter: frame.counter,
                                            timestamp: now,
                                        });
                                    }
                                }
                            }
                            MSG_ROOM_LIST => {
                                if let Ok(entries) = serde_json::from_slice::<Vec<RoomDirectoryEntry>>(&frame.ciphertext) {
                                    let _ = event_tx.send(ClientEvent::HostedRoomsListed(entries));
                                }
                            }
                            MSG_BLOCKED_NOTICE => {
                                let _ = event_tx.send(ClientEvent::DeliveryBlocked {
                                    peer: frame.sender_routing_id,
                                });
                            }
                            _ => {}
                        }
                    }
                    _ = &mut shut_rx => {
                        disconnect_reason = "disconnected".to_string();
                        break;
                    }
                }
            }
            let _ = event_tx.send(ClientEvent::Disconnected(disconnect_reason));
        });

        Ok(())
    }

    pub async fn send_msg(
        &mut self,
        recipient_routing_id: &[u8; 32],
        text: &str,
    ) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        let peer_cert = self.storage.load_peer_cert(recipient_routing_id)?
            .ok_or("Peer DeviceCert not found. Import peer cert first.")?;

        let existing_state = self.storage.load_ratchet_state(recipient_routing_id)?;

        let (mut send_ratchet, recv_ratchet, eph_pk, pq_ct_opt) = match existing_state {
            Some(state) => {
                let s = ChainRatchet::from_state(state.send_chain_key, state.send_counter);
                let r = ChainRatchet::from_state(state.recv_chain_key, state.recv_counter);
                (s, r, state.eph_pk, None)
            }
            None => {
                if peer_cert.version >= 2 && peer_cert.device_pq_kex_pk.len() == 1184 {
                    let (setup, eph_pk, pq_ct) = SessionSetup::initiate_hybrid(
                        &self.routing_id(),
                        recipient_routing_id,
                        &peer_cert.device_kex_pk,
                        &peer_cert.device_pq_kex_pk,
                    )
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                    let (s, r) = setup.into_ratchets();
                    (s, r, eph_pk, Some(pq_ct))
                } else {
                    let (setup, eph_pk) = SessionSetup::initiate(
                        &self.routing_id(),
                        recipient_routing_id,
                        &peer_cert.device_kex_pk,
                    );
                    let (s, r) = setup.into_ratchets();
                    (s, r, eph_pk, None)
                }
            }
        };

        let (msg_key, counter) = send_ratchet.advance();
        let aad = build_aad(
            FRAME_VERSION,
            MSG_DIRECT_MSG,
            &self.routing_id(),
            recipient_routing_id,
            counter,
        );

        let (aead_ciphertext, nonce) = seal(&msg_key, text.as_bytes(), &aad)?;

        let mut payload = if let Some(pq_ct) = pq_ct_opt {
            let mut p = Vec::with_capacity(4 + 32 + pq_ct.len() + aead_ciphertext.len());
            p.extend_from_slice(PQ_HANDSHAKE_MAGIC);
            p.extend_from_slice(&eph_pk);
            p.extend_from_slice(&pq_ct);
            p
        } else {
            eph_pk.to_vec()
        };
        payload.extend_from_slice(&aead_ciphertext);

        let frame = Frame::new_direct_msg(
            self.routing_id(),
            *recipient_routing_id,
            counter,
            nonce,
            payload,
        );

        let tx = self.ws_sender.as_ref().ok_or("Client not connected to relay")?;
        tx.send(frame.to_bytes()).map_err(|_| "Failed to send frame to relay")?;

        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

        self.storage.save_ratchet_state(
            recipient_routing_id,
            send_ratchet.chain_key(),
            send_ratchet.counter(),
            recv_ratchet.chain_key(),
            recv_ratchet.counter(),
            &eph_pk,
        )?;

        self.storage.save_message(
            recipient_routing_id,
            "sent",
            text,
            now,
            counter,
        )?;

        Ok(counter)
    }

    pub async fn revoke(&mut self) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        self.cert.nonce += 1;
        if self.cert.auth_type == AUTH_TYPE_LOCAL {
            sign_local_cert(&self.mock_root_secret, &mut self.cert);
        } else {
            let verifier = LocalMockVerifier::new(self.mock_root_secret);
            verifier.mock_sign_cert(&mut self.cert);
        }
        self.storage.save_local_cert(&self.cert)?;

        let payload = meduwire_protocol::revoke_below_payload(&self.cert.starknet_address, self.cert.nonce);
        let sig = self.keys.sign(&payload);
        let frame = Frame::new_revoke_below(self.routing_id(), self.cert.nonce, sig);

        if let Some(tx) = &self.ws_sender {
            let _ = tx.send(frame.to_bytes());
        }

        Ok(self.cert.nonce)
    }

    pub fn export_cert_hex(&self) -> String {
        hex::encode(self.cert.to_bytes())
    }

    pub fn export_cert_base64(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(self.cert.to_bytes())
    }

    pub fn export_invite_uri(&self) -> String {
        format!("meduwire://add/{}", self.export_cert_base64())
    }

    pub fn import_peer_cert(&mut self, blob_str: &str) -> Result<DeviceCert, Box<dyn std::error::Error + Send + Sync>> {
        let trimmed = blob_str
            .trim()
            .strip_prefix("meduwire://add/")
            .or_else(|| blob_str.trim().strip_prefix("hc://add/"))
            .unwrap_or(blob_str.trim());

        let bytes = if let Ok(h) = hex::decode(trimmed) {
            h
        } else {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.decode(trimmed)?
        };

        let cert = DeviceCert::from_bytes(&bytes)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        if cert.is_expired(now) {
            return Err("Imported certificate is expired".into());
        }

        self.storage.save_peer_cert(&cert)?;
        Ok(cert)
    }

    pub fn add_contact_from_invite(
        &mut self,
        invite_or_cert: &str,
        alias: &str,
    ) -> Result<ContactRow, Box<dyn std::error::Error + Send + Sync>> {
        let cert = self.import_peer_cert(invite_or_cert)?;
        let rid = cert.routing_id();
        let addr_hex = format!("0x{}", hex::encode(cert.starknet_address));
        let display_name = if alias.trim().is_empty() {
            format!("Peer {}", &hex::encode(rid)[..8])
        } else {
            alias.trim().to_string()
        };
        self.storage.save_contact(&addr_hex, &rid, &display_name)?;
        self.alias_map.insert(display_name.clone(), rid);
        let row = self
            .storage
            .get_contact_by_routing_id(&rid)?
            .ok_or("failed to load saved contact")?;
        let _ = self.event_tx.send(ClientEvent::PeerCertImported(row.clone()));
        Ok(row)
    }

    pub async fn create_or_join_room(
        &mut self,
        name: &str,
        tier: RoomTier,
        gate_rule: GateRule,
        existing_room_id: Option<[u8; 32]>,
        hosted: bool,
        embed_origin: Option<String>,
    ) -> Result<[u8; 32], Box<dyn std::error::Error + Send + Sync>> {
        let room_id = existing_room_id.unwrap_or_else(|| {
            if let Some(ref origin) = embed_origin {
                derive_room_id(
                    &[0u8; 32],
                    &format!("embed:{}::{}", origin.trim().to_lowercase(), name.trim()),
                )
            } else {
                derive_room_id(&self.starknet_address, name)
            }
        });
        let my_rid = self.routing_id();
        if self.storage.load_sender_key(&room_id, &my_rid)?.is_none() {
            let sk = SenderKeyState::generate(room_id, my_rid, 1);
            self.storage
                .save_sender_key(&room_id, &my_rid, sk.key_id, sk.chain_key(), sk.counter())?;
        }

        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let role = if existing_room_id.is_none() {
            RoomRole::Admin
        } else {
            RoomRole::Member
        };
        let metadata = RoomMetadata {
            room_id,
            name: name.trim().to_string(),
            creator_addr: self.starknet_address,
            tier,
            gate_rule: gate_rule.clone(),
            hosted,
            embed_origin,
        };
        self.storage.save_room(&RoomRow {
            room_id,
            name: metadata.name.clone(),
            tier: tier.label().to_string(),
            gate_rule_json: serde_json::to_string(&gate_rule)?,
            my_role: format!("{:?}", role),
            joined_at: now,
        })?;

        if let Some(ws) = &self.ws_sender {
            if existing_room_id.is_none() {
                let admin_json = serde_json::json!({
                    "action": "create_or_update",
                    "metadata": metadata,
                });
                let admin_frame =
                    Frame::new_room_admin(my_rid, room_id, serde_json::to_vec(&admin_json)?);
                ws.send(admin_frame.to_bytes())?;
            }
            let join_frame =
                Frame::new_room_join(my_rid, room_id, serde_json::to_vec(&metadata)?);
            ws.send(join_frame.to_bytes())?;
        }
        Ok(room_id)
    }

    pub async fn send_room_msg(
        &mut self,
        room_id: &[u8; 32],
        text: &str,
    ) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        self.send_room_msg_with_source(room_id, text, "cli").await
    }

    pub async fn send_room_msg_with_source(
        &mut self,
        room_id: &[u8; 32],
        text: &str,
        source: &str,
    ) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        let my_rid = self.routing_id();
        let mut sk = match self.storage.load_sender_key(room_id, &my_rid)? {
            Some((key_id, ck, counter)) => {
                SenderKeyState::from_state(*room_id, my_rid, key_id, ck, counter)
            }
            None => SenderKeyState::generate(*room_id, my_rid, 1),
        };
        let encoded = RoomChatPayload::encode(&self.name, source, text);
        let (counter, nonce, payload) = sk
            .encrypt(encoded.as_bytes())
            .map_err(|e| format!("room encrypt failed: {e}"))?;
        self.storage
            .save_sender_key(room_id, &my_rid, sk.key_id, sk.chain_key(), sk.counter())?;

        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        self.storage
            .save_room_message(room_id, &my_rid, "sent", &encoded, now, counter)?;

        let frame = Frame::new_room_msg(my_rid, *room_id, counter, nonce, payload);
        if let Some(ws) = &self.ws_sender {
            ws.send(frame.to_bytes())?;
        } else {
            return Err("Not connected to relay".into());
        }
        Ok(counter)
    }

    pub async fn leave_room(
        &mut self,
        room_id: &[u8; 32],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let my_rid = self.routing_id();
        if let Some(ws) = &self.ws_sender {
            let f = Frame::new_room_leave(my_rid, *room_id);
            let _ = ws.send(f.to_bytes());
        }
        self.storage.delete_room(room_id)?;
        Ok(())
    }

    pub async fn list_hosted_rooms(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let frame = Frame::new_room_list(self.routing_id(), [0u8; 32], Vec::new());
        if let Some(ws) = &self.ws_sender {
            ws.send(frame.to_bytes())?;
            Ok(())
        } else {
            Err("Not connected to relay".into())
        }
    }

    pub fn set_accept_unknown(&self, allow: bool) {
        self.accept_unknown
            .store(allow, std::sync::atomic::Ordering::Relaxed);
        let _ = self.storage.set_accept_unknown(allow);
    }

    pub fn disconnect(&mut self) {
        if let Some(shut) = self.shutdown_tx.take() {
            let _ = shut.send(());
        }
        self.ws_sender = None;
    }
}
