//! meduwire-wasm — Browser & Unity WebGL WASM client for MeduWire by Heretic City.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use meduwire_crypto::{
    build_snip12_typed_data_json, derive_local_address, derive_room_id, parse_starknet_felt_be,
    sign_local_cert, DeviceCert, DeviceKeyPair, GateRule, RoomChatPayload, RoomDirectoryEntry,
    RoomMetadata, RoomTier, SenderKeyDistribution, SenderKeyState, AUTH_TYPE_STARKNET, SN_MAIN,
};
use meduwire_protocol::{
    Frame, MSG_AUTH_CHALLENGE, MSG_AUTH_RESPONSE, MSG_ROOM_JOIN, MSG_ROOM_KEY_DIST,
    MSG_ROOM_LIST, MSG_ROOM_MSG,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WasmEvent {
    Connected,
    Disconnected { reason: String },
    RoomJoined { room_id_hex: String, member_count: usize },
    RoomMessage {
        room_id_hex: String,
        sender_hex: String,
        sender_alias: Option<String>,
        sender_source: Option<String>,
        plaintext: String,
        counter: u64,
    },
    HostedRooms { entries: Vec<RoomDirectoryEntry> },
    Error { message: String },
}

/// Pure-Rust protocol & crypto state machine shared between host unit tests and WASM.
pub struct WasmClientCore {
    pub keys: DeviceKeyPair,
    pub cert: DeviceCert,
    pub starknet_address: [u8; 32],
    pub sender_keys: HashMap<([u8; 32], [u8; 32]), SenderKeyState>,
    pub events: VecDeque<WasmEvent>,
}

impl WasmClientCore {
    pub fn new(now_secs: u64) -> Self {
        let keys = DeviceKeyPair::generate_hybrid();
        let root_kp = DeviceKeyPair::generate();
        let starknet_address = derive_local_address(&root_kp.sign_pk);
        let mut cert = DeviceCert {
            version: 2,
            auth_type: meduwire_crypto::AUTH_TYPE_LOCAL,
            starknet_address,
            device_sign_pk: keys.sign_pk,
            device_kex_pk: keys.kex_pk,
            device_pq_kex_pk: keys.pq_ek.clone(),
            chain_id: SN_MAIN,
            issued_at: now_secs,
            expires_at: now_secs + 30 * 86_400,
            nonce: 1,
            wallet_signature: Vec::new(),
        };
        sign_local_cert(&root_kp.sign_sk, &mut cert);
        Self {
            keys,
            cert,
            starknet_address,
            sender_keys: HashMap::new(),
            events: VecDeque::new(),
        }
    }

    pub fn routing_id(&self) -> [u8; 32] {
        self.cert.routing_id()
    }

    pub fn routing_id_hex(&self) -> String {
        self.routing_id().iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn prepare_starknet_auth_json(
        &mut self,
        starknet_address_hex: &str,
        now_secs: u64,
    ) -> Result<String, String> {
        let addr = parse_starknet_felt_be(starknet_address_hex)?;
        self.starknet_address = addr;
        self.cert.auth_type = AUTH_TYPE_STARKNET;
        self.cert.starknet_address = addr;
        self.cert.issued_at = now_secs;
        self.cert.expires_at = now_secs + 30 * 86_400;
        self.cert.wallet_signature.clear();
        Ok(build_snip12_typed_data_json(&self.cert).to_string())
    }

    pub fn complete_starknet_auth(&mut self, sig_json: &str) -> Result<(), String> {
        let val: serde_json::Value =
            serde_json::from_str(sig_json).map_err(|e| format!("invalid signature JSON: {e}"))?;
        let mut felts = Vec::new();
        if let Some(arr) = val.as_array() {
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| "signature array elements must be strings".to_string())?;
                felts.push(parse_starknet_felt_be(s)?);
            }
        } else if let (Some(r), Some(s)) = (
            val.get("r").and_then(|v| v.as_str()),
            val.get("s").and_then(|v| v.as_str()),
        ) {
            felts.push(parse_starknet_felt_be(r)?);
            felts.push(parse_starknet_felt_be(s)?);
        } else {
            return Err("signature JSON must be string[] or { r, s }".to_string());
        }
        if felts.is_empty() {
            return Err("empty Starknet signature".to_string());
        }
        self.cert.wallet_signature = felts;
        Ok(())
    }

    pub fn build_create_or_join_frames(
        &mut self,
        name: &str,
        tier: RoomTier,
        hosted: bool,
        embed_origin: Option<String>,
        existing_room_id: Option<[u8; 32]>,
    ) -> ([u8; 32], Vec<Vec<u8>>) {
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
        self.sender_keys
            .entry((room_id, my_rid))
            .or_insert_with(|| SenderKeyState::generate(room_id, my_rid, 1));

        let metadata = RoomMetadata {
            room_id,
            name: name.trim().to_string(),
            creator_addr: self.starknet_address,
            tier,
            gate_rule: if tier == RoomTier::Admin {
                GateRule::AdminOnly
            } else {
                GateRule::Open
            },
            hosted,
            embed_origin,
        };

        let mut out = Vec::new();
        if existing_room_id.is_none() {
            let admin_json = serde_json::json!({
                "action": "create_or_update",
                "metadata": metadata,
            });
            if let Ok(bytes) = serde_json::to_vec(&admin_json) {
                out.push(Frame::new_room_admin(my_rid, room_id, bytes).to_bytes());
            }
        }
        if let Ok(meta_bytes) = serde_json::to_vec(&metadata) {
            out.push(Frame::new_room_join(my_rid, room_id, meta_bytes).to_bytes());
        }
        (room_id, out)
    }

    pub fn build_room_msg_frame(&mut self, room_id: [u8; 32], text: &str) -> Result<Vec<u8>, String> {
        let my_rid = self.routing_id();
        let sk = self
            .sender_keys
            .entry((room_id, my_rid))
            .or_insert_with(|| SenderKeyState::generate(room_id, my_rid, 1));
        let (counter, nonce, payload) = sk
            .encrypt(text.as_bytes())
            .map_err(|e| format!("room encrypt failed: {e}"))?;
        Ok(Frame::new_room_msg(my_rid, room_id, counter, nonce, payload).to_bytes())
    }

    /// Process one incoming binary frame; returns any outbound response frames to send.
    pub fn handle_incoming_frame(&mut self, raw: &[u8]) -> Vec<Vec<u8>> {
        let Ok(frame) = Frame::from_bytes(raw) else {
            return Vec::new();
        };
        let mut outbound = Vec::new();
        let my_rid = self.routing_id();

        match frame.msg_type {
            MSG_AUTH_CHALLENGE => {
                let sig = self.keys.sign(&frame.ciphertext);
                let mut payload = self.cert.to_bytes();
                payload.extend_from_slice(&sig);
                let resp = Frame {
                    version: meduwire_protocol::FRAME_VERSION,
                    msg_type: MSG_AUTH_RESPONSE,
                    sender_routing_id: my_rid,
                    recipient_routing_id: [0u8; 32],
                    counter: 0,
                    nonce: [0u8; 24],
                    ciphertext: payload,
                };
                outbound.push(resp.to_bytes());
                self.events.push_back(WasmEvent::Connected);
            }
            MSG_ROOM_JOIN => {
                if !frame.ciphertext.is_empty() {
                    let room_id = frame.sender_routing_id;
                    if let Ok(members) = serde_json::from_slice::<Vec<[u8; 32]>>(&frame.ciphertext) {
                        if let Some(sk) = self.sender_keys.get(&(room_id, my_rid)) {
                            if let Ok(dist_bytes) = serde_json::to_vec(&sk.to_distribution()) {
                                for m in &members {
                                    if *m != my_rid {
                                        outbound.push(
                                            Frame::new_room_key_dist(
                                                my_rid,
                                                *m,
                                                0,
                                                [0u8; 24],
                                                dist_bytes.clone(),
                                            )
                                            .to_bytes(),
                                        );
                                    }
                                }
                            }
                        }
                        self.events.push_back(WasmEvent::RoomJoined {
                            room_id_hex: hex::encode(room_id),
                            member_count: members.len(),
                        });
                    }
                } else {
                    let room_id = frame.recipient_routing_id;
                    let peer = frame.sender_routing_id;
                    if peer != my_rid {
                        if let Some(sk) = self.sender_keys.get(&(room_id, my_rid)) {
                            if let Ok(dist_bytes) = serde_json::to_vec(&sk.to_distribution()) {
                                outbound.push(
                                    Frame::new_room_key_dist(
                                        my_rid,
                                        peer,
                                        0,
                                        [0u8; 24],
                                        dist_bytes,
                                    )
                                    .to_bytes(),
                                );
                            }
                        }
                    }
                }
            }
            MSG_ROOM_KEY_DIST => {
                if let Ok(dist) =
                    serde_json::from_slice::<SenderKeyDistribution>(&frame.ciphertext)
                {
                    let sk = SenderKeyState::from_state(
                        dist.room_id,
                        dist.sender_routing_id,
                        dist.key_id,
                        dist.chain_key,
                        dist.counter,
                    );
                    self.sender_keys
                        .insert((dist.room_id, dist.sender_routing_id), sk);
                }
            }
            MSG_ROOM_MSG => {
                let room_id = frame.recipient_routing_id;
                let sender = frame.sender_routing_id;
                if let Some(sk) = self.sender_keys.get_mut(&(room_id, sender)) {
                    if let Ok(pt) = sk.decrypt(frame.counter, &frame.nonce, &frame.ciphertext) {
                        let raw = String::from_utf8_lossy(&pt).to_string();
                        let (sender_alias, sender_source, plaintext) = RoomChatPayload::decode(&raw);
                        self.events.push_back(WasmEvent::RoomMessage {
                            room_id_hex: hex::encode(room_id),
                            sender_hex: hex::encode(sender),
                            sender_alias,
                            sender_source,
                            plaintext,
                            counter: frame.counter,
                        });
                    }
                }
            }
            MSG_ROOM_LIST => {
                if let Ok(entries) =
                    serde_json::from_slice::<Vec<RoomDirectoryEntry>>(&frame.ciphertext)
                {
                    self.events.push_back(WasmEvent::HostedRooms { entries });
                }
            }
            _ => {}
        }

        outbound
    }
}

#[wasm_bindgen]
pub struct WasmMeduWireClient {
    core: Rc<RefCell<WasmClientCore>>,
    #[cfg(target_arch = "wasm32")]
    ws: Option<web_sys::WebSocket>,
}

#[wasm_bindgen]
impl WasmMeduWireClient {
    #[wasm_bindgen(constructor)]
    pub fn new(now_secs: f64) -> Self {
        Self {
            core: Rc::new(RefCell::new(WasmClientCore::new(now_secs as u64))),
            #[cfg(target_arch = "wasm32")]
            ws: None,
        }
    }

    pub fn routing_id_hex(&self) -> String {
        self.core.borrow().routing_id_hex()
    }

    pub fn prepare_starknet_auth_json(
        &self,
        starknet_address_hex: &str,
        now_secs: f64,
    ) -> Result<String, JsValue> {
        self.core
            .borrow_mut()
            .prepare_starknet_auth_json(starknet_address_hex, now_secs as u64)
            .map_err(|e| JsValue::from_str(&e))
    }

    pub fn complete_starknet_auth(&self, sig_json: &str) -> Result<(), JsValue> {
        self.core
            .borrow_mut()
            .complete_starknet_auth(sig_json)
            .map_err(|e| JsValue::from_str(&e))
    }

    pub fn poll_event_json(&self) -> String {
        self.core
            .borrow_mut()
            .events
            .pop_front()
            .and_then(|e| serde_json::to_string(&e).ok())
            .unwrap_or_default()
    }

    pub fn list_hosted_rooms_frame(&self) -> Vec<u8> {
        let rid = self.core.borrow().routing_id();
        Frame::new_room_list(rid, [0u8; 32], Vec::new()).to_bytes()
    }

    /// Build frames to create or join an embedded/hosted room. Returns `room_id_hex`.
    /// On `wasm32`, also transmits the frames immediately over `self.ws` if connected.
    pub fn join_room(
        &self,
        name: &str,
        tier_str: &str,
        hosted: bool,
        embed_origin: Option<String>,
        existing_room_id_hex: Option<String>,
    ) -> String {
        let tier = match tier_str {
            "paid" => RoomTier::Paid,
            "nft_gated" | "nft" => RoomTier::NftGated,
            "admin" => RoomTier::Admin,
            _ => RoomTier::Free,
        };
        let existing_id = existing_room_id_hex.and_then(|h| {
            let bytes = hex::decode(h.trim()).ok()?;
            <[u8; 32]>::try_from(bytes).ok()
        });
        let (room_id, frames) = self.core.borrow_mut().build_create_or_join_frames(
            name,
            tier,
            hosted,
            embed_origin,
            existing_id,
        );
        #[cfg(target_arch = "wasm32")]
        if let Some(ws) = &self.ws {
            for f in frames {
                let _ = ws.send_with_u8_array(&f);
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = frames;
        hex::encode(room_id)
    }

    pub fn send_room_text(&self, room_id_hex: &str, text: &str) -> Result<(), JsValue> {
        self.send_room_text_with_meta(room_id_hex, "Guest", "embed", text)
    }

    pub fn send_room_text_with_meta(
        &self,
        room_id_hex: &str,
        alias: &str,
        source: &str,
        text: &str,
    ) -> Result<(), JsValue> {
        let bytes = hex::decode(room_id_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid room_id hex: {e}")))?;
        let room_id: [u8; 32] = bytes
            .try_into()
            .map_err(|_| JsValue::from_str("room_id must be 32 bytes"))?;
        let encoded = RoomChatPayload::encode(alias, source, text);
        let frame = self
            .core
            .borrow_mut()
            .build_room_msg_frame(room_id, &encoded)
            .map_err(|e| JsValue::from_str(&e))?;
        #[cfg(target_arch = "wasm32")]
        if let Some(ws) = &self.ws {
            ws.send_with_u8_array(&frame)?;
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = frame;
        Ok(())
    }

    #[cfg(target_arch = "wasm32")]
    pub fn connect(&mut self, relay_url: &str) -> Result<(), JsValue> {
        use wasm_bindgen::JsCast;
        let ws = web_sys::WebSocket::new(relay_url)?;
        ws.set_binary_type(web_sys::BinaryType::Arraybuffer);

        let core_msg = Rc::clone(&self.core);
        let ws_msg = ws.clone();
        let onmessage = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |e: web_sys::MessageEvent| {
            if let Ok(abuf) = e.data().dyn_into::<js_sys::ArrayBuffer>() {
                let bytes = js_sys::Uint8Array::new(&abuf).to_vec();
                let outbound = core_msg.borrow_mut().handle_incoming_frame(&bytes);
                for frame in outbound {
                    let _ = ws_msg.send_with_u8_array(&frame);
                }
            }
        });
        ws.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
        onmessage.forget();

        let core_err = Rc::clone(&self.core);
        let onerror = Closure::<dyn FnMut(web_sys::ErrorEvent)>::new(move |e: web_sys::ErrorEvent| {
            core_err.borrow_mut().events.push_back(WasmEvent::Error {
                message: e.message(),
            });
        });
        ws.set_onerror(Some(onerror.as_ref().unchecked_ref()));
        onerror.forget();

        self.ws = Some(ws);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_core_room_and_auth_roundtrip() {
        let mut alice = WasmClientCore::new(1_796_000_000);
        let mut bob = WasmClientCore::new(1_796_000_000);

        let (room_id, _) = alice.build_create_or_join_frames(
            "webgl-guild",
            RoomTier::Free,
            false,
            Some("https://hereticcity.com".into()),
            None,
        );

        // Simulate relay roster delivery + SenderKeyDistribution
        let roster = serde_json::to_vec(&vec![alice.routing_id(), bob.routing_id()]).unwrap();
        let roster_frame = Frame::new_room_join(room_id, alice.routing_id(), roster).to_bytes();
        let dist_frames = alice.handle_incoming_frame(&roster_frame);
        assert_eq!(dist_frames.len(), 1);
        bob.handle_incoming_frame(&dist_frames[0]);

        let msg_frame = alice.build_room_msg_frame(room_id, "Hello from WebGL!").unwrap();
        bob.handle_incoming_frame(&msg_frame);

        let ev = bob.events.pop_front().unwrap();
        match ev {
            WasmEvent::RoomMessage { plaintext, .. } => assert_eq!(plaintext, "Hello from WebGL!"),
            other => panic!("expected RoomMessage, got {other:?}"),
        }

        let td_json = alice
            .prepare_starknet_auth_json("0x0123456789abcdef", 1_796_000_000)
            .unwrap();
        let td: serde_json::Value = serde_json::from_str(&td_json).unwrap();
        assert_eq!(td["primaryType"], "DeviceCert");
        alice
            .complete_starknet_auth(r#"["0x1111","0x2222"]"#)
            .unwrap();
        assert_eq!(alice.cert.auth_type, AUTH_TYPE_STARKNET);
        assert_eq!(alice.cert.wallet_signature.len(), 2);
    }
}
