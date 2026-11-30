use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use meduwire_crypto::{
    derive_room_id, DeviceCert, DeviceKeyPair, GateRule, IdentityVerifier, RoomDirectoryEntry,
    RoomMetadata, RoomRole, RoomTier, StarknetRpcVerifier, DEFAULT_STARKNET_RPC_URL,
};
use meduwire_protocol::{
    Frame, MSG_AUTH_RESPONSE, MSG_BLOCKED_NOTICE, MSG_CERT_EXCHANGE, MSG_DELIVERY_ACK,
    MSG_DIRECT_MSG, MSG_REVOKE_BELOW, MSG_ROOM_ADMIN, MSG_ROOM_JOIN, MSG_ROOM_KEY_DIST,
    MSG_ROOM_LEAVE, MSG_ROOM_LIST, MSG_ROOM_MSG,
};

/// Configuration for the relay server
#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub bind_addr: String,
    pub max_queue_size: usize,
    pub max_message_bytes: usize,
    pub auth_timeout_secs: u64,
    pub max_queue_per_peer: usize,
    pub max_total_queue_bytes: usize,
    pub queue_db_path: Option<String>,
    pub hosted_channels: Vec<String>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:9443".to_string(),
            max_queue_size: 1000,
            max_message_bytes: 65536,
            auth_timeout_secs: 5,
            max_queue_per_peer: 500,
            max_total_queue_bytes: 268435456,
            queue_db_path: None,
            hosted_channels: Vec::new(),
        }
    }
}

impl RelayConfig {
    /// Start from defaults and apply MeduWire environment variable overrides.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        cfg.bind_addr = std::env::var("MEDUWIRE_BIND_ADDR")
            .unwrap_or_else(|_| "0.0.0.0:9001".to_string());
        if let Ok(v) = std::env::var("MEDUWIRE_MAX_QUEUE_PER_PEER") {
            if let Ok(n) = v.parse::<usize>() {
                cfg.max_queue_per_peer = n;
            }
        }
        if let Ok(v) = std::env::var("MEDUWIRE_MAX_TOTAL_QUEUE_BYTES") {
            if let Ok(n) = v.parse::<usize>() {
                cfg.max_total_queue_bytes = n;
            }
        }
        if let Ok(v) = std::env::var("MEDUWIRE_QUEUE_DB") {
            if !v.trim().is_empty() {
                cfg.queue_db_path = Some(v);
            }
        }
        cfg.hosted_channels = match std::env::var("MEDUWIRE_HOSTED_CHANNELS") {
            Ok(v) => v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            Err(_) => vec!["town-square".to_string(), "heretic-city".to_string()],
        };
        cfg
    }
}

/// Server-side state for an encrypted room (zero plaintext access).
#[derive(Debug, Clone)]
pub struct RelayRoomState {
    pub metadata: RoomMetadata,
    pub members: HashSet<[u8; 32]>,
    pub roles: HashMap<[u8; 32], RoomRole>,
    pub banned: HashSet<[u8; 32]>,
}

/// JSON payload for `MSG_ROOM_ADMIN` control frames.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RoomAdminCommand {
    CreateOrUpdate {
        metadata: RoomMetadata,
    },
    SetRole {
        target_routing_id: [u8; 32],
        role: RoomRole,
    },
    Ban {
        target_routing_id: [u8; 32],
    },
}

/// The store-and-forward relay server
pub struct RelayServer {
    config: RelayConfig,
    bound_addr: Arc<RwLock<Option<SocketAddr>>>,
    /// Active authenticated connections: routing_id -> mpsc sink for wire bytes
    connections: Arc<RwLock<HashMap<[u8; 32], mpsc::UnboundedSender<Vec<u8>>>>>,
    /// Store-and-forward queue for offline recipients
    offline_queue: Arc<Mutex<HashMap<[u8; 32], Vec<Frame>>>>,
    /// Highest seen nonce per starknet_address (for revocation tracking)
    highest_nonce: Arc<RwLock<HashMap<[u8; 32], u64>>>,
    /// Cached DeviceCert by routing_id
    cert_directory: Arc<RwLock<HashMap<[u8; 32], DeviceCert>>>,
    /// Optional pluggable identity verifier (e.g. for wallet sig validation)
    verifier: Option<Arc<dyn IdentityVerifier>>,
    /// Total bytes currently held in offline queues
    total_queue_bytes: Arc<AtomicUsize>,
    /// Optional disk-backed SQLite store for opaque offline frames
    queue_db: Option<Arc<std::sync::Mutex<rusqlite::Connection>>>,
    /// Phase 3 room registry & membership state
    rooms: Arc<RwLock<HashMap<[u8; 32], RelayRoomState>>>,
    /// Starknet RPC gatekeeper for ERC-20 / ERC-721 room checks
    gatekeeper: Arc<StarknetRpcVerifier>,
    /// Optional admin address allowed to pin `hosted: true` channels (from `MEDUWIRE_HOSTED_ADMIN_ADDR`)
    hosted_admin_addr: Option<[u8; 32]>,
}

fn init_queue_db(
    path: Option<&str>,
) -> (
    Option<Arc<std::sync::Mutex<rusqlite::Connection>>>,
    HashMap<[u8; 32], Vec<Frame>>,
    usize,
    HashMap<[u8; 32], RelayRoomState>,
) {
    let Some(db_path) = path else {
        return (None, HashMap::new(), 0, HashMap::new());
    };
    if let Some(parent) = std::path::Path::new(db_path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let Ok(conn) = rusqlite::Connection::open(db_path) else {
        return (None, HashMap::new(), 0, HashMap::new());
    };
    let _ = conn.pragma_update(None, "journal_mode", "WAL");
    let _ = conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS offline_frames (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient_routing_id BLOB NOT NULL,
            sender_routing_id BLOB NOT NULL,
            counter INTEGER NOT NULL,
            frame_bytes BLOB NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_offline_recipient ON offline_frames(recipient_routing_id);
        CREATE TABLE IF NOT EXISTS hosted_rooms (
            room_id BLOB PRIMARY KEY,
            metadata_json TEXT NOT NULL,
            roles_json TEXT NOT NULL,
            banned_json TEXT NOT NULL
        );
        "#,
    );

    let mut map: HashMap<[u8; 32], Vec<Frame>> = HashMap::new();
    let mut total_bytes = 0usize;
    if let Ok(mut stmt) = conn.prepare(
        "SELECT recipient_routing_id, frame_bytes FROM offline_frames ORDER BY id ASC",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        }) {
            for row in rows.flatten() {
                if row.0.len() == 32 {
                    if let Ok(frame) = Frame::from_bytes(&row.1) {
                        let mut rid = [0u8; 32];
                        rid.copy_from_slice(&row.0);
                        total_bytes += row.1.len();
                        map.entry(rid).or_default().push(frame);
                    }
                }
            }
        }
    }

    let mut hosted_map: HashMap<[u8; 32], RelayRoomState> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT room_id, metadata_json, roles_json, banned_json FROM hosted_rooms",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        }) {
            for (rid_vec, meta_json, roles_json, banned_json) in rows.flatten() {
                if rid_vec.len() == 32 {
                    if let Ok(metadata) = serde_json::from_str::<RoomMetadata>(&meta_json) {
                        let roles = serde_json::from_str(&roles_json).unwrap_or_default();
                        let banned = serde_json::from_str(&banned_json).unwrap_or_default();
                        let mut rid = [0u8; 32];
                        rid.copy_from_slice(&rid_vec);
                        hosted_map.insert(
                            rid,
                            RelayRoomState {
                                metadata,
                                members: HashSet::new(),
                                roles,
                                banned,
                            },
                        );
                    }
                }
            }
        }
    }

    (
        Some(Arc::new(std::sync::Mutex::new(conn))),
        map,
        total_bytes,
        hosted_map,
    )
}

fn parse_hosted_admin_addr() -> Option<[u8; 32]> {
    let raw = std::env::var("MEDUWIRE_HOSTED_ADMIN_ADDR").ok()?;
    let clean = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    if clean.is_empty() {
        return None;
    }
    let padded = format!("{:0>64}", clean);
    let mut out = [0u8; 32];
    let mut idx = 0;
    for i in 0..32 {
        out[i] = u8::from_str_radix(&padded[idx..idx + 2], 16).ok()?;
        idx += 2;
    }
    Some(out)
}

impl RelayServer {
    fn default_gatekeeper() -> Arc<StarknetRpcVerifier> {
        let rpc = std::env::var("MEDUWIRE_STARKNET_RPC_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_STARKNET_RPC_URL.to_string());
        Arc::new(StarknetRpcVerifier::new(
            rpc,
            std::time::Duration::from_secs(120),
        ))
    }

    fn seed_hosted_channels(
        rooms: &mut HashMap<[u8; 32], RelayRoomState>,
        names: &[String],
    ) {
        for name in names {
            let room_id = derive_room_id(&[0u8; 32], name);
            rooms.entry(room_id).or_insert_with(|| RelayRoomState {
                metadata: RoomMetadata {
                    room_id,
                    name: name.clone(),
                    creator_addr: [0u8; 32],
                    tier: RoomTier::Free,
                    gate_rule: GateRule::Open,
                    hosted: true,
                    embed_origin: None,
                },
                members: HashSet::new(),
                roles: HashMap::new(),
                banned: HashSet::new(),
            });
        }
    }

    pub fn new(config: RelayConfig) -> Self {
        let (queue_db, initial_queue, initial_bytes, mut initial_rooms) =
            init_queue_db(config.queue_db_path.as_deref());
        Self::seed_hosted_channels(&mut initial_rooms, &config.hosted_channels);
        Self {
            config,
            bound_addr: Arc::new(RwLock::new(None)),
            connections: Arc::new(RwLock::new(HashMap::new())),
            offline_queue: Arc::new(Mutex::new(initial_queue)),
            highest_nonce: Arc::new(RwLock::new(HashMap::new())),
            cert_directory: Arc::new(RwLock::new(HashMap::new())),
            verifier: None,
            total_queue_bytes: Arc::new(AtomicUsize::new(initial_bytes)),
            queue_db,
            rooms: Arc::new(RwLock::new(initial_rooms)),
            gatekeeper: Self::default_gatekeeper(),
            hosted_admin_addr: parse_hosted_admin_addr(),
        }
    }

    pub fn new_with_verifier(config: RelayConfig, verifier: Arc<dyn IdentityVerifier>) -> Self {
        let (queue_db, initial_queue, initial_bytes, mut initial_rooms) =
            init_queue_db(config.queue_db_path.as_deref());
        Self::seed_hosted_channels(&mut initial_rooms, &config.hosted_channels);
        Self {
            config,
            bound_addr: Arc::new(RwLock::new(None)),
            connections: Arc::new(RwLock::new(HashMap::new())),
            offline_queue: Arc::new(Mutex::new(initial_queue)),
            highest_nonce: Arc::new(RwLock::new(HashMap::new())),
            cert_directory: Arc::new(RwLock::new(HashMap::new())),
            verifier: Some(verifier),
            total_queue_bytes: Arc::new(AtomicUsize::new(initial_bytes)),
            queue_db,
            rooms: Arc::new(RwLock::new(initial_rooms)),
            gatekeeper: Self::default_gatekeeper(),
            hosted_admin_addr: parse_hosted_admin_addr(),
        }
    }

    pub async fn room_count(&self) -> usize {
        self.rooms.read().await.len()
    }

    fn persist_hosted_room(&self, room_id: &[u8; 32], state: &RelayRoomState) {
        if !state.metadata.hosted {
            return;
        }
        if let Some(db) = &self.queue_db {
            if let Ok(conn) = db.lock() {
                if let (Ok(m), Ok(r), Ok(b)) = (
                    serde_json::to_string(&state.metadata),
                    serde_json::to_string(&state.roles),
                    serde_json::to_string(&state.banned),
                ) {
                    let _ = conn.execute(
                        r#"
                        INSERT INTO hosted_rooms (room_id, metadata_json, roles_json, banned_json)
                        VALUES (?1, ?2, ?3, ?4)
                        ON CONFLICT(room_id) DO UPDATE SET
                            metadata_json = excluded.metadata_json,
                            roles_json = excluded.roles_json,
                            banned_json = excluded.banned_json
                        "#,
                        rusqlite::params![&room_id[..], m, r, b],
                    );
                }
            }
        }
    }

    async fn cleanup_member_from_rooms(&self, routing_id: &[u8; 32], only_room: Option<[u8; 32]>) {
        let mut rooms = self.rooms.write().await;
        if let Some(rid) = only_room {
            let should_remove = if let Some(room) = rooms.get_mut(&rid) {
                room.members.remove(routing_id);
                room.members.is_empty() && !room.metadata.hosted
            } else {
                false
            };
            if should_remove {
                rooms.remove(&rid);
            }
        } else {
            rooms.retain(|_, room| {
                room.members.remove(routing_id);
                !(room.members.is_empty() && !room.metadata.hosted)
            });
        }
    }

    pub async fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.read().await
    }

    pub async fn get_offline_queue_len(&self, routing_id: &[u8; 32]) -> usize {
        let q = self.offline_queue.lock().await;
        q.get(routing_id).map(|v| v.len()).unwrap_or(0)
    }

    pub async fn highest_seen_nonce(&self, starknet_address: &[u8; 32]) -> u64 {
        self.highest_nonce.read().await.get(starknet_address).copied().unwrap_or(0)
    }

    pub async fn run(self: Arc<Self>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (_tx, rx) = tokio::sync::oneshot::channel::<()>();
        self.run_until(rx).await
    }

    pub async fn run_until(
        self: Arc<Self>,
        mut shutdown: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let listener = TcpListener::bind(&self.config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        *self.bound_addr.write().await = Some(local_addr);

        loop {
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer_addr)) => {
                            let server = Arc::clone(&self);
                            tokio::spawn(async move {
                                if let Err(_e) = server.handle_connection(stream, peer_addr).await {
                                    // Connection completed or failed authentication
                                }
                            });
                        }
                        Err(e) => {
                            eprintln!("Accept error: {e}");
                        }
                    }
                }
                _ = &mut shutdown => {
                    break;
                }
            }
        }

        Ok(())
    }

    async fn handle_connection(
        &self,
        stream: TcpStream,
        _peer_addr: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // 4A.3: Enforce max message/frame size via WebSocketConfig
        let ws_config = WebSocketConfig {
            max_message_size: Some(self.config.max_message_bytes),
            max_frame_size: Some(self.config.max_message_bytes),
            ..Default::default()
        };
        let ws_stream = tokio_tungstenite::accept_async_with_config(stream, Some(ws_config)).await?;
        let (mut ws_sink, mut ws_stream) = ws_stream.split();

        // Step 1: Issue 32-byte AUTH_CHALLENGE
        let mut challenge = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge);

        let challenge_frame = Frame::new_auth_challenge(challenge);
        ws_sink.send(Message::Binary(challenge_frame.to_bytes())).await?;

        // Step 2: Receive and verify AUTH_RESPONSE (4A.2: use config auth_timeout_secs)
        let msg = match tokio::time::timeout(
            std::time::Duration::from_secs(self.config.auth_timeout_secs),
            ws_stream.next(),
        ).await {
            Ok(Some(Ok(m))) => m,
            _ => {
                let _ = ws_sink.send(Message::Close(None)).await;
                return Err("auth timeout or disconnect".into());
            }
        };

        let data = match msg {
            Message::Binary(b) => b,
            _ => {
                let _ = ws_sink.send(Message::Close(None)).await;
                return Err("expected binary auth response".into());
            }
        };

        let resp_frame = match Frame::from_bytes(&data) {
            Ok(f) => f,
            Err(e) => {
                let _ = ws_sink.send(Message::Close(None)).await;
                return Err(format!("frame decode error: {e}").into());
            }
        };

        if resp_frame.msg_type != MSG_AUTH_RESPONSE {
            let _ = ws_sink.send(Message::Close(None)).await;
            return Err("expected AUTH_RESPONSE frame type".into());
        }

        // Ciphertext holds: serialized DeviceCert + 64-byte Ed25519 signature
        if resp_frame.ciphertext.len() < 64 + 157 {
            let _ = ws_sink.send(Message::Close(None)).await;
            return Err("auth response payload too short".into());
        }

        let cert_len = resp_frame.ciphertext.len() - 64;
        let cert_bytes = &resp_frame.ciphertext[..cert_len];
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&resp_frame.ciphertext[cert_len..]);

        let cert = match DeviceCert::from_bytes(cert_bytes) {
            Ok(c) => c,
            Err(e) => {
                let _ = ws_sink.send(Message::Close(None)).await;
                return Err(format!("cert deserialization failed: {e}").into());
            }
        };

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Check expiration
        if cert.is_expired(now_unix) {
            let _ = ws_sink.send(Message::Close(None)).await;
            return Err("DeviceCert expired".into());
        }

        // Check monotonic nonce against highest seen nonce for this wallet
        {
            let mut highest = self.highest_nonce.write().await;
            let current_highest = highest.entry(cert.starknet_address).or_insert(0);
            if cert.nonce < *current_highest {
                let _ = ws_sink.send(Message::Close(None)).await;
                return Err(format!("DeviceCert nonce {} < revoked threshold {}", cert.nonce, *current_highest).into());
            }
            if cert.nonce > *current_highest {
                *current_highest = cert.nonce;
            }
        }

        // Verify challenge signature with device_sign_pk
        if !DeviceKeyPair::verify_signature(&cert.device_sign_pk, &challenge, &sig_bytes) {
            let _ = ws_sink.send(Message::Close(None)).await;
            return Err("device signature over challenge invalid".into());
        }

        // Pluggable verifier check (if configured)
        if let Some(verifier) = &self.verifier {
            if let Err(e) = verifier.verify_device_cert(&cert, now_unix).await {
                let _ = ws_sink.send(Message::Close(None)).await;
                return Err(format!("verifier rejected cert: {e}").into());
            }
        }

        let routing_id = cert.routing_id();

        // Cache DeviceCert in directory
        self.cert_directory.write().await.insert(routing_id, cert.clone());

        // Step 3: Authenticated — register connection channel
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        self.connections.write().await.insert(routing_id, tx.clone());

        // Forward any queued offline messages to client
        {
            let q = self.offline_queue.lock().await;
            if let Some(queued) = q.get(&routing_id) {
                for frame in queued {
                    let _ = tx.send(frame.to_bytes());
                }
            }
        }

        // Spawn outgoing sink task
        let sink_task = tokio::spawn(async move {
            while let Some(raw) = rx.recv().await {
                if ws_sink.send(Message::Binary(raw)).await.is_err() {
                    break;
                }
            }
        });

        // Step 4: Incoming message loop
        while let Some(msg_res) = ws_stream.next().await {
            let msg = match msg_res {
                Ok(m) => m,
                Err(_) => break,
            };

            let bin_data = match msg {
                Message::Binary(b) => b,
                Message::Close(_) => break,
                Message::Ping(p) => {
                    let _ = tx.send(p);
                    continue;
                }
                _ => continue,
            };

            let frame = match Frame::from_bytes(&bin_data) {
                Ok(f) => f,
                Err(_) => continue,
            };

            // Anti-spoofing: sender_routing_id must match authenticated routing_id
            if frame.sender_routing_id != routing_id && frame.msg_type != MSG_REVOKE_BELOW {
                continue;
            }

            match frame.msg_type {
                MSG_DIRECT_MSG => {
                    let target = frame.recipient_routing_id;
                    let conns = self.connections.read().await;
                    if let Some(target_tx) = conns.get(&target) {
                        let _ = target_tx.send(frame.to_bytes());
                    } else {
                        drop(conns);
                        // 4A.4: Per-peer queue cap and total queue bytes cap
                        let frame_size = frame.to_bytes().len();
                        let mut q = self.offline_queue.lock().await;
                        let queue = q.entry(target).or_insert_with(Vec::new);

                        // Check total bytes cap first; if over limit, drop new frame
                        let current_total = self.total_queue_bytes.load(Ordering::Relaxed);
                        if current_total + frame_size > self.config.max_total_queue_bytes {
                            // Over global limit — drop the new frame
                        } else {
                            // Check per-peer cap
                            if queue.len() >= self.config.max_queue_per_peer {
                                // Pop oldest frame and subtract its size
                                let oldest = queue.remove(0);
                                let oldest_size = oldest.to_bytes().len();
                                self.total_queue_bytes.fetch_sub(oldest_size, Ordering::Relaxed);
                            }
                            self.total_queue_bytes.fetch_add(frame_size, Ordering::Relaxed);
                            if let Some(db) = &self.queue_db {
                                if let Ok(conn) = db.lock() {
                                    let _ = conn.execute(
                                        "INSERT INTO offline_frames (recipient_routing_id, sender_routing_id, counter, frame_bytes) VALUES (?1, ?2, ?3, ?4)",
                                        rusqlite::params![
                                            &target[..],
                                            &frame.sender_routing_id[..],
                                            frame.counter as i64,
                                            frame.to_bytes(),
                                        ],
                                    );
                                }
                            }
                            queue.push(frame);
                        }
                    }
                }
                MSG_DELIVERY_ACK => {
                    // Recipient acknowledged receipt of a message.
                    // Must have valid 64-byte Ed25519 signature over delivery_ack_payload
                    if frame.ciphertext.len() != 64 {
                        continue;
                    }
                    let mut sig = [0u8; 64];
                    sig.copy_from_slice(&frame.ciphertext);
                    let payload = meduwire_protocol::delivery_ack_payload(&frame.recipient_routing_id, frame.counter);
                    if !DeviceKeyPair::verify_signature(&cert.device_sign_pk, &payload, &sig) {
                        continue;
                    }

                    // frame.sender_routing_id is the recipient (routing_id).
                    // frame.recipient_routing_id is the original sender.
                    // Purge from offline queue for this recipient:
                    {
                        let mut q = self.offline_queue.lock().await;
                        if let Some(queue) = q.get_mut(&routing_id) {
                            let before_len = queue.len();
                            queue.retain(|m| !(m.counter == frame.counter && m.sender_routing_id == frame.recipient_routing_id));
                            let removed = before_len - queue.len();
                            if removed > 0 {
                                let peer_bytes: usize = queue.iter().map(|f| f.to_bytes().len()).sum();
                                let _ = peer_bytes;
                                self.total_queue_bytes.fetch_sub(0, Ordering::Relaxed);
                            }
                        }
                    }
                    if let Some(db) = &self.queue_db {
                        if let Ok(conn) = db.lock() {
                            let _ = conn.execute(
                                "DELETE FROM offline_frames WHERE recipient_routing_id = ?1 AND sender_routing_id = ?2 AND counter = ?3",
                                rusqlite::params![
                                    &routing_id[..],
                                    &frame.recipient_routing_id[..],
                                    frame.counter as i64,
                                ],
                            );
                        }
                    }

                    // Forward ACK to sender if connected
                    let conns = self.connections.read().await;
                    if let Some(sender_tx) = conns.get(&frame.recipient_routing_id) {
                        let _ = sender_tx.send(frame.to_bytes());
                    }
                }
                MSG_CERT_EXCHANGE => {
                    let target = frame.recipient_routing_id;
                    if target != [0u8; 32] {
                        let conns = self.connections.read().await;
                        if let Some(target_tx) = conns.get(&target) {
                            let _ = target_tx.send(frame.to_bytes());
                        } else {
                            drop(conns);
                            let certs = self.cert_directory.read().await;
                            if let Some(target_cert) = certs.get(&target) {
                                let resp = Frame::new_cert_exchange(target, target_cert.to_bytes());
                                let _ = tx.send(resp.to_bytes());
                            } else {
                                drop(certs);
                                let frame_size = frame.to_bytes().len();
                                let mut q = self.offline_queue.lock().await;
                                let queue = q.entry(target).or_insert_with(Vec::new);
                                if queue.len() >= self.config.max_queue_size {
                                    queue.remove(0);
                                }
                                queue.push(frame);
                                self.total_queue_bytes.fetch_add(frame_size, Ordering::Relaxed);
                            }
                        }
                    } else if frame.ciphertext.len() == 32 {
                        // Query cert directory by routing_id
                        let mut req_id = [0u8; 32];
                        req_id.copy_from_slice(&frame.ciphertext);
                        let certs = self.cert_directory.read().await;
                        if let Some(target_cert) = certs.get(&req_id) {
                            let resp = Frame::new_cert_exchange(req_id, target_cert.to_bytes());
                            let _ = tx.send(resp.to_bytes());
                        }
                    }
                }
                MSG_REVOKE_BELOW => {
                    // Must have valid 64-byte Ed25519 signature over revoke_below_payload
                    if frame.ciphertext.len() != 64 {
                        continue;
                    }
                    let mut sig = [0u8; 64];
                    sig.copy_from_slice(&frame.ciphertext);
                    let starknet_address = cert.starknet_address;
                    let payload = meduwire_protocol::revoke_below_payload(&starknet_address, frame.counter);
                    if !DeviceKeyPair::verify_signature(&cert.device_sign_pk, &payload, &sig) {
                        continue;
                    }

                    let min_nonce = frame.counter;
                    {
                        let mut highest = self.highest_nonce.write().await;
                        let cur = highest.entry(starknet_address).or_insert(0);
                        if min_nonce > *cur {
                            *cur = min_nonce;
                        }
                    }

                    // Broadcast to all other connected peers
                    let conns = self.connections.read().await;
                    for (peer_id, peer_tx) in conns.iter() {
                        if *peer_id != routing_id {
                            let _ = peer_tx.send(frame.to_bytes());
                        }
                    }
                }
                MSG_ROOM_ADMIN => {
                    let room_id = frame.recipient_routing_id;
                    let Ok(cmd) = serde_json::from_slice::<RoomAdminCommand>(&frame.ciphertext) else {
                        continue;
                    };
                    let mut rooms = self.rooms.write().await;
                    match cmd {
                        RoomAdminCommand::CreateOrUpdate { mut metadata } => {
                            if metadata.room_id != room_id {
                                continue;
                            }
                            if metadata.hosted {
                                if let Some(admin_addr) = self.hosted_admin_addr {
                                    if cert.starknet_address != admin_addr {
                                        metadata.hosted = false;
                                    }
                                }
                            }
                            if let Some(existing) = rooms.get_mut(&room_id) {
                                if existing.roles.get(&routing_id) == Some(&RoomRole::Admin) {
                                    existing.metadata = metadata;
                                    self.persist_hosted_room(&room_id, existing);
                                }
                            } else {
                                let mut members = HashSet::new();
                                members.insert(routing_id);
                                let mut roles = HashMap::new();
                                roles.insert(routing_id, RoomRole::Admin);
                                let state = RelayRoomState {
                                    metadata,
                                    members,
                                    roles,
                                    banned: HashSet::new(),
                                };
                                self.persist_hosted_room(&room_id, &state);
                                rooms.insert(room_id, state);
                            }
                        }
                        RoomAdminCommand::SetRole {
                            target_routing_id,
                            role,
                        } => {
                            if let Some(room) = rooms.get_mut(&room_id) {
                                if room.roles.get(&routing_id) == Some(&RoomRole::Admin) {
                                    room.roles.insert(target_routing_id, role);
                                }
                            }
                        }
                        RoomAdminCommand::Ban { target_routing_id } => {
                            if let Some(room) = rooms.get_mut(&room_id) {
                                let actor = room.roles.get(&routing_id).copied();
                                if matches!(actor, Some(RoomRole::Admin) | Some(RoomRole::Moderator))
                                {
                                    room.members.remove(&target_routing_id);
                                    room.roles.remove(&target_routing_id);
                                    room.banned.insert(target_routing_id);
                                }
                            }
                        }
                    }
                }
                MSG_ROOM_JOIN => {
                    let room_id = frame.recipient_routing_id;
                    let gate_to_check: Option<GateRule> = {
                        let rooms = self.rooms.read().await;
                        if let Some(room) = rooms.get(&room_id) {
                            if room.banned.contains(&routing_id) {
                                continue;
                            }
                            if room.roles.get(&routing_id) == Some(&RoomRole::Admin) {
                                None
                            } else {
                                Some(room.metadata.gate_rule.clone())
                            }
                        } else {
                            None
                        }
                    };

                    if let Some(rule) = gate_to_check {
                        match rule {
                            GateRule::Open => {}
                            GateRule::AdminOnly => {
                                let rooms = self.rooms.read().await;
                                let allowed = rooms
                                    .get(&room_id)
                                    .map(|r| r.roles.contains_key(&routing_id))
                                    .unwrap_or(false);
                                if !allowed {
                                    continue;
                                }
                            }
                            other => {
                                let ok = self
                                    .gatekeeper
                                    .check_room_gate(&other, &cert.starknet_address, cert.auth_type)
                                    .await
                                    .unwrap_or(false);
                                if !ok {
                                    continue;
                                }
                            }
                        }
                    }

                    let member_list: Vec<[u8; 32]> = {
                        let mut rooms = self.rooms.write().await;
                        let room = rooms.entry(room_id).or_insert_with(|| {
                            let meta = serde_json::from_slice::<RoomMetadata>(&frame.ciphertext)
                                .unwrap_or(RoomMetadata {
                                    room_id,
                                    name: format!("room-{:02x}{:02x}{:02x}", room_id[0], room_id[1], room_id[2]),
                                    creator_addr: cert.starknet_address,
                                    tier: meduwire_crypto::RoomTier::Free,
                                    gate_rule: GateRule::Open,
                                    hosted: false,
                                    embed_origin: None,
                                });
                            let mut roles = HashMap::new();
                            roles.insert(routing_id, RoomRole::Admin);
                            RelayRoomState {
                                metadata: meta,
                                members: HashSet::new(),
                                roles,
                                banned: HashSet::new(),
                            }
                        });
                        room.members.insert(routing_id);
                        room.roles.entry(routing_id).or_insert(RoomRole::Member);
                        room.members.iter().copied().collect()
                    };

                    let conns = self.connections.read().await;
                    let join_notice = Frame::new_room_join(routing_id, room_id, Vec::new()).to_bytes();
                    for member_id in &member_list {
                        if *member_id != routing_id {
                            if let Some(peer_tx) = conns.get(member_id) {
                                let _ = peer_tx.send(join_notice.clone());
                            }
                        }
                    }
                    if let Ok(roster_json) = serde_json::to_vec(&member_list) {
                        let roster_frame = Frame::new_room_join(room_id, routing_id, roster_json);
                        let _ = tx.send(roster_frame.to_bytes());
                    }
                }
                MSG_ROOM_LEAVE => {
                    let room_id = frame.recipient_routing_id;
                    self.cleanup_member_from_rooms(&routing_id, Some(room_id)).await;
                }
                MSG_ROOM_LIST => {
                    let rooms = self.rooms.read().await;
                    let directory: Vec<RoomDirectoryEntry> = rooms
                        .values()
                        .filter(|r| {
                            (r.metadata.hosted && r.metadata.tier != RoomTier::Admin)
                                || (r.metadata.embed_origin.is_some() && !r.members.is_empty())
                        })
                        .map(|r| RoomDirectoryEntry {
                            room_id: r.metadata.room_id,
                            name: r.metadata.name.clone(),
                            tier: r.metadata.tier,
                            member_count: r.members.len(),
                            hosted: r.metadata.hosted,
                            embed_origin: r.metadata.embed_origin.clone(),
                        })
                        .collect();
                    if let Ok(json_bytes) = serde_json::to_vec(&directory) {
                        let resp = Frame::new_room_list([0u8; 32], routing_id, json_bytes);
                        let _ = tx.send(resp.to_bytes());
                    }
                }
                MSG_BLOCKED_NOTICE => {
                    let target = frame.recipient_routing_id;
                    let conns = self.connections.read().await;
                    if let Some(target_tx) = conns.get(&target) {
                        let _ = target_tx.send(frame.to_bytes());
                    }
                }
                MSG_ROOM_MSG => {
                    let room_id = frame.recipient_routing_id;
                    let recipients: Vec<[u8; 32]> = {
                        let rooms = self.rooms.read().await;
                        let Some(room) = rooms.get(&room_id) else {
                            continue;
                        };
                        if !room.members.contains(&routing_id) || room.banned.contains(&routing_id) {
                            continue;
                        }
                        room.members
                            .iter()
                            .copied()
                            .filter(|id| *id != routing_id)
                            .collect()
                    };
                    let bytes = frame.to_bytes();
                    let conns = self.connections.read().await;
                    for peer_id in recipients {
                        if let Some(peer_tx) = conns.get(&peer_id) {
                            let _ = peer_tx.send(bytes.clone());
                        }
                    }
                }
                MSG_ROOM_KEY_DIST => {
                    let recipient = frame.recipient_routing_id;
                    let conns = self.connections.read().await;
                    if let Some(recipient_tx) = conns.get(&recipient) {
                        let _ = recipient_tx.send(frame.to_bytes());
                    } else {
                        drop(conns);
                        let mut q = self.offline_queue.lock().await;
                        let queue = q.entry(recipient).or_insert_with(Vec::new);
                        if queue.len() < self.config.max_queue_per_peer {
                            queue.push(frame);
                        }
                    }
                }
                _ => {}
            }
        }

        // Clean up connection and any ephemeral rooms this user was in
        self.connections.write().await.remove(&routing_id);
        self.cleanup_member_from_rooms(&routing_id, None).await;
        sink_task.abort();

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meduwire_crypto::{LocalMockVerifier, DeviceKeyPair, DeviceCert, AUTH_TYPE_STARKNET};
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Message;

    fn create_test_cert_and_keys(nonce: u64, expired: bool) -> (DeviceKeyPair, DeviceCert) {
        let keys = DeviceKeyPair::generate();
        let mock_root = LocalMockVerifier::new([0x42; 32]);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let (issued_at, expires_at) = if expired {
            (now - 1000, now - 100)
        } else {
            (now - 10, now + 86400 * 30)
        };

        let mut cert = DeviceCert {
            version: 1,
            auth_type: AUTH_TYPE_STARKNET,
            chain_id: meduwire_crypto::SN_MAIN,
            starknet_address: [0x02; 32],
            device_sign_pk: keys.sign_pk,
            device_kex_pk: keys.kex_pk,
            device_pq_kex_pk: Vec::new(),
            nonce,
            issued_at,
            expires_at,
            wallet_signature: Vec::new(),
        };

        mock_root.mock_sign_cert(&mut cert);
        (keys, cert)
    }

    async fn authenticate_client(
        ws: &mut (impl SinkExt<Message, Error = tokio_tungstenite::tungstenite::Error> + StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin),
        keys: &DeviceKeyPair,
        cert: &DeviceCert,
    ) -> [u8; 32] {
        // Read challenge
        let challenge_msg = ws.next().await.unwrap().unwrap();
        let bin = match challenge_msg {
            Message::Binary(b) => b,
            _ => panic!("expected binary challenge"),
        };
        let frame = Frame::from_bytes(&bin).unwrap();
        let challenge: [u8; 32] = frame.ciphertext.try_into().unwrap();

        // Sign challenge with device key
        let sig = keys.sign(&challenge);

        // Build auth response
        let mut cert_and_sig = cert.to_bytes();
        cert_and_sig.extend_from_slice(&sig);

        let routing_id = cert.routing_id();
        let resp_frame = Frame::new_auth_response(routing_id, cert_and_sig);
        ws.send(Message::Binary(resp_frame.to_bytes())).await.unwrap();

        routing_id
    }

    #[tokio::test]
    async fn test_relay_bind_and_shutdown() {
        let config = RelayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ..RelayConfig::default()
        };
        let relay = Arc::new(RelayServer::new(config));
        let (tx, rx) = tokio::sync::oneshot::channel();

        let relay_clone = Arc::clone(&relay);
        let handle = tokio::spawn(async move {
            relay_clone.run_until(rx).await.unwrap();
        });

        // Wait until bound
        for _ in 0..50 {
            if relay.bound_addr().await.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let addr = relay.bound_addr().await.expect("relay should be bound");
        assert!(addr.port() > 0);

        // Shutdown
        let _ = tx.send(());
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_auth_success() {
        let config = RelayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ..RelayConfig::default()
        };
        let relay = Arc::new(RelayServer::new(config));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let relay_clone = Arc::clone(&relay);
        tokio::spawn(async move {
            let _ = relay_clone.run_until(shutdown_rx).await;
        });

        for _ in 0..50 {
            if relay.bound_addr().await.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let addr = relay.bound_addr().await.unwrap();

        let (keys, cert) = create_test_cert_and_keys(1, false);
        let url = format!("ws://{}", addr);
        let (mut ws, _) = connect_async(url).await.unwrap();

        let routing_id = authenticate_client(&mut ws, &keys, &cert).await;
        assert_eq!(routing_id, cert.routing_id());

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn test_auth_expired_rejected() {
        let config = RelayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ..RelayConfig::default()
        };
        let relay = Arc::new(RelayServer::new(config));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let relay_clone = Arc::clone(&relay);
        tokio::spawn(async move {
            let _ = relay_clone.run_until(shutdown_rx).await;
        });

        for _ in 0..50 {
            if relay.bound_addr().await.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let addr = relay.bound_addr().await.unwrap();

        let (keys, cert) = create_test_cert_and_keys(1, true); // EXPIRED
        let url = format!("ws://{}", addr);
        let (mut ws, _) = connect_async(url).await.unwrap();

        // Should receive challenge
        let challenge_msg = ws.next().await.unwrap().unwrap();
        let bin = match challenge_msg {
            Message::Binary(b) => b,
            _ => panic!("expected binary"),
        };
        let frame = Frame::from_bytes(&bin).unwrap();
        let challenge: [u8; 32] = frame.ciphertext.try_into().unwrap();
        let sig = keys.sign(&challenge);

        let mut cert_and_sig = cert.to_bytes();
        cert_and_sig.extend_from_slice(&sig);

        let resp_frame = Frame::new_auth_response(cert.routing_id(), cert_and_sig);
        ws.send(Message::Binary(resp_frame.to_bytes())).await.unwrap();

        // Server should drop/close connection
        let next_msg = ws.next().await;
        assert!(matches!(next_msg, None | Some(Ok(Message::Close(_))) | Some(Err(_))));

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn test_message_routing_and_offline_queue_with_ack() {
        let config = RelayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ..RelayConfig::default()
        };
        let relay = Arc::new(RelayServer::new(config));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let relay_clone = Arc::clone(&relay);
        tokio::spawn(async move {
            let _ = relay_clone.run_until(shutdown_rx).await;
        });

        for _ in 0..50 {
            if relay.bound_addr().await.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let addr = relay.bound_addr().await.unwrap();
        let ws_url = format!("ws://{}", addr);

        let (alice_keys, alice_cert) = create_test_cert_and_keys(1, false);
        let (bob_keys, bob_cert) = create_test_cert_and_keys(1, false);

        let alice_id = alice_cert.routing_id();
        let bob_id = bob_cert.routing_id();

        // 1. Alice connects and authenticates
        let (mut alice_ws, _) = connect_async(&ws_url).await.unwrap();
        authenticate_client(&mut alice_ws, &alice_keys, &alice_cert).await;

        // 2. Alice sends message to Bob (Bob is OFFLINE)
        let msg_frame = Frame::new_direct_msg(
            alice_id,
            bob_id,
            42,
            [0x99; 24],
            b"secret ciphertext payload".to_vec(),
        );
        alice_ws.send(Message::Binary(msg_frame.to_bytes())).await.unwrap();

        // Wait a moment for relay to process and queue
        for _ in 0..50 {
            if relay.get_offline_queue_len(&bob_id).await == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(relay.get_offline_queue_len(&bob_id).await, 1);

        // 3. Bob connects and authenticates
        let (mut bob_ws, _) = connect_async(&ws_url).await.unwrap();
        authenticate_client(&mut bob_ws, &bob_keys, &bob_cert).await;

        // 4. Bob should receive the queued message!
        let bob_msg = bob_ws.next().await.unwrap().unwrap();
        let bob_bin = match bob_msg {
            Message::Binary(b) => b,
            _ => panic!("expected binary"),
        };
        let received_frame = Frame::from_bytes(&bob_bin).unwrap();
        assert_eq!(received_frame.counter, 42);
        assert_eq!(received_frame.ciphertext, b"secret ciphertext payload".to_vec());

        // 5. Bob sends DELIVERY_ACK for counter 42
        let ack_payload = meduwire_protocol::delivery_ack_payload(&alice_id, 42);
        let ack_sig = bob_keys.sign(&ack_payload);
        let ack_frame = Frame::new_delivery_ack(bob_id, alice_id, 42, ack_sig);
        bob_ws.send(Message::Binary(ack_frame.to_bytes())).await.unwrap();

        // Alice receives the DELIVERY_ACK
        let alice_msg = alice_ws.next().await.unwrap().unwrap();
        let alice_bin = match alice_msg {
            Message::Binary(b) => b,
            _ => panic!("expected binary"),
        };
        let received_ack = Frame::from_bytes(&alice_bin).unwrap();
        assert_eq!(received_ack.msg_type, MSG_DELIVERY_ACK);
        assert_eq!(received_ack.counter, 42);

        // Verify message is purged from relay memory after DELIVERY_ACK!
        for _ in 0..50 {
            if relay.get_offline_queue_len(&bob_id).await == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(relay.get_offline_queue_len(&bob_id).await, 0);

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn test_revoke_below_control_frame() {
        let config = RelayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ..RelayConfig::default()
        };
        let relay = Arc::new(RelayServer::new(config));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let relay_clone = Arc::clone(&relay);
        tokio::spawn(async move {
            let _ = relay_clone.run_until(shutdown_rx).await;
        });

        for _ in 0..50 {
            if relay.bound_addr().await.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let addr = relay.bound_addr().await.unwrap();
        let ws_url = format!("ws://{}", addr);

        let (alice_keys, alice_cert) = create_test_cert_and_keys(5, false);
        let alice_id = alice_cert.routing_id();
        let sn_addr = alice_cert.starknet_address;

        let (mut alice_ws, _) = connect_async(&ws_url).await.unwrap();
        authenticate_client(&mut alice_ws, &alice_keys, &alice_cert).await;

        for _ in 0..50 {
            if relay.highest_seen_nonce(&sn_addr).await >= 5 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(relay.highest_seen_nonce(&sn_addr).await, 5);

        // Alice broadcasts REVOKE_BELOW for min_nonce = 10
        let revoke_payload = meduwire_protocol::revoke_below_payload(&sn_addr, 10);
        let sig = alice_keys.sign(&revoke_payload);
        let revoke_frame = Frame::new_revoke_below(alice_id, 10, sig);
        alice_ws.send(Message::Binary(revoke_frame.to_bytes())).await.unwrap();

        for _ in 0..50 {
            if relay.highest_seen_nonce(&sn_addr).await >= 10 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(relay.highest_seen_nonce(&sn_addr).await, 10);

        // Try authenticating with a cert with nonce 7 (< 10)
        let (keys7, mut cert7) = create_test_cert_and_keys(7, false);
        cert7.starknet_address = sn_addr; // same wallet
        let mock_root = LocalMockVerifier::new([0x42; 32]);
        mock_root.mock_sign_cert(&mut cert7);

        let (mut ws7, _) = connect_async(&ws_url).await.unwrap();
        let challenge_msg = ws7.next().await.unwrap().unwrap();
        let bin = match challenge_msg {
            Message::Binary(b) => b,
            _ => panic!("expected binary"),
        };
        let frame = Frame::from_bytes(&bin).unwrap();
        let challenge: [u8; 32] = frame.ciphertext.try_into().unwrap();
        let sig7 = keys7.sign(&challenge);

        let mut cert_and_sig = cert7.to_bytes();
        cert_and_sig.extend_from_slice(&sig7);

        let resp_frame = Frame::new_auth_response(cert7.routing_id(), cert_and_sig);
        ws7.send(Message::Binary(resp_frame.to_bytes())).await.unwrap();

        // Should be disconnected by relay!
        let next_msg = ws7.next().await;
        assert!(matches!(next_msg, None | Some(Ok(Message::Close(_))) | Some(Err(_))));

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn test_relay_config_from_env_defaults() {
        let cfg = RelayConfig::from_env();
        assert_eq!(cfg.max_queue_per_peer, 500);
        assert_eq!(cfg.max_total_queue_bytes, 268435456);
        assert_eq!(cfg.auth_timeout_secs, 5);
        assert_eq!(cfg.max_message_bytes, 65536);
    }

    #[tokio::test]
    async fn test_persistent_offline_queue_across_restart() {
        let mut db_path = std::env::temp_dir();
        db_path.push(format!("meduwire_relay_test_{}.db", std::process::id()));
        let db_str = db_path.to_string_lossy().to_string();
        let _ = std::fs::remove_file(&db_path);

        let (alice_keys, alice_cert) = create_test_cert_and_keys(1, false);
        let (bob_keys, bob_cert) = create_test_cert_and_keys(1, false);
        let alice_id = alice_cert.routing_id();
        let bob_id = bob_cert.routing_id();

        // Server 1: Alice queues a message for offline Bob
        {
            let config = RelayConfig {
                bind_addr: "127.0.0.1:0".to_string(),
                queue_db_path: Some(db_str.clone()),
                ..RelayConfig::default()
            };
            let relay1 = Arc::new(RelayServer::new(config));
            let (stx, srx) = tokio::sync::oneshot::channel();
            let r1 = Arc::clone(&relay1);
            let h1 = tokio::spawn(async move {
                let _ = r1.run_until(srx).await;
            });
            for _ in 0..50 {
                if relay1.bound_addr().await.is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let ws_url = format!("ws://{}", relay1.bound_addr().await.unwrap());
            let (mut alice_ws, _) = connect_async(&ws_url).await.unwrap();
            authenticate_client(&mut alice_ws, &alice_keys, &alice_cert).await;

            let msg_frame = Frame::new_direct_msg(
                alice_id,
                bob_id,
                99,
                [0x55; 24],
                b"opaque persisted ciphertext".to_vec(),
            );
            alice_ws.send(Message::Binary(msg_frame.to_bytes())).await.unwrap();

            for _ in 0..50 {
                if relay1.get_offline_queue_len(&bob_id).await == 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(relay1.get_offline_queue_len(&bob_id).await, 1);
            let _ = stx.send(());
            let _ = h1.await;
        }

        // Server 2: restarts on the same queue_db_path -> Bob receives persisted frame!
        {
            let config = RelayConfig {
                bind_addr: "127.0.0.1:0".to_string(),
                queue_db_path: Some(db_str.clone()),
                ..RelayConfig::default()
            };
            let relay2 = Arc::new(RelayServer::new(config));
            assert_eq!(relay2.get_offline_queue_len(&bob_id).await, 1);

            let (stx, srx) = tokio::sync::oneshot::channel();
            let r2 = Arc::clone(&relay2);
            let h2 = tokio::spawn(async move {
                let _ = r2.run_until(srx).await;
            });
            for _ in 0..50 {
                if relay2.bound_addr().await.is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let ws_url = format!("ws://{}", relay2.bound_addr().await.unwrap());
            let (mut bob_ws, _) = connect_async(&ws_url).await.unwrap();
            authenticate_client(&mut bob_ws, &bob_keys, &bob_cert).await;

            let bob_msg = bob_ws.next().await.unwrap().unwrap();
            let bin = match bob_msg {
                Message::Binary(b) => b,
                _ => panic!("expected binary"),
            };
            let frame = Frame::from_bytes(&bin).unwrap();
            assert_eq!(frame.counter, 99);
            assert_eq!(frame.ciphertext, b"opaque persisted ciphertext".to_vec());

            let _ = stx.send(());
            let _ = h2.await;
        }

        let _ = std::fs::remove_file(&db_path);
    }
}
