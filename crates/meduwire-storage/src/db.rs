use std::path::Path;
use std::sync::Mutex;
use rusqlite::{params, Connection, OptionalExtension};
use meduwire_crypto::{DeviceCert, DeviceKeyPair};
use rand::RngCore;

#[derive(Debug)]
pub enum StorageError {
    Sqlite(rusqlite::Error),
    CertParse(String),
    KeyReconstruction(String),
    NotFound,
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "sqlite error: {e}"),
            Self::CertParse(e) => write!(f, "cert parse error: {e}"),
            Self::KeyReconstruction(e) => write!(f, "key reconstruction error: {e}"),
            Self::NotFound => write!(f, "not found"),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(e) => Some(e),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

#[derive(Debug, Clone)]
pub struct RatchetStateRow {
    pub peer_routing_id: [u8; 32],
    pub send_chain_key: [u8; 32],
    pub send_counter: u64,
    pub recv_chain_key: [u8; 32],
    pub recv_counter: u64,
    pub eph_pk: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct MessageRow {
    pub id: i64,
    pub peer_routing_id: [u8; 32],
    pub direction: String,
    pub plaintext: String,
    pub timestamp: u64,
    pub counter: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ContactRow {
    pub starknet_address: String,
    pub routing_id: [u8; 32],
    pub display_name: String,
    pub blocked: bool,
    pub added_at: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RoomRow {
    pub room_id: [u8; 32],
    pub name: String,
    pub tier: String,
    pub gate_rule_json: String,
    pub my_role: String,
    pub joined_at: u64,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct BackupUiSettings {
    pub display_name: Option<String>,
    pub relay_url: Option<String>,
    pub accept_unknown: Option<bool>,
    pub font_scale: Option<f32>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct BackupPayloadV2 {
    identity_bytes: Vec<u8>,
    contacts: Vec<(ContactRow, Option<Vec<u8>>)>,
    rooms: Vec<RoomRow>,
    settings: BackupUiSettings,
}

#[derive(Debug, Clone)]
pub struct RoomMessageRow {
    pub id: i64,
    pub room_id: [u8; 32],
    pub sender_routing_id: [u8; 32],
    pub direction: String,
    pub plaintext: String,
    pub timestamp: u64,
    pub counter: u64,
}

/// Retrieve (or generate+store) a 32-byte hex encryption key from the OS keyring.
/// Returns `None` for in-memory/test usage or if the feature is unavailable.
fn get_or_create_db_key() -> Option<String> {
    // Try OS keyring first
    if let Ok(entry) = keyring::Entry::new("meduwire", "db_key") {
        if let Ok(hex_key) = entry.get_password() {
            return Some(hex_key);
        }
    }
    // Fallback: environment variable
    if let Ok(hex_key) = std::env::var("MEDUWIRE_DB_KEY") {
        return Some(hex_key);
    }
    // Generate a fresh key and try to persist it
    let mut key_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key_bytes);
    let hex_key = hex::encode(key_bytes);
    if let Ok(entry) = keyring::Entry::new("meduwire", "db_key") {
        let _ = entry.set_password(&hex_key); // ignore failure
    }
    Some(hex_key)
}

pub struct Storage {
    conn: Mutex<Connection>,
}

impl Storage {
    /// Open or create the database at the given path, initialize tables, enable WAL mode
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, StorageError> {
        Self::open_with_passphrase(path, None)
    }

    /// Open or create the database with an optional explicit passphrase/key.
    pub fn open_with_passphrase<P: AsRef<Path>>(
        path: P,
        passphrase: Option<&str>,
    ) -> Result<Self, StorageError> {
        let conn = Connection::open(&path)?;
        if let Some(pass) = passphrase {
            let escaped = pass.replace('\'', "''");
            conn.execute_batch(&format!("PRAGMA key = '{}';", escaped)).ok();
        } else if let Some(hex_key) = get_or_create_db_key() {
            conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex_key))
                .ok(); // best-effort; non-SQLCipher builds ignore this
        }
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init_tables()?;
        Ok(storage)
    }

    /// Open an in-memory database (for testing)
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init_tables()?;
        Ok(storage)
    }

    fn init_tables(&self) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();

        // Enable WAL mode (in-memory ignores WAL mode, but file-based will apply it)
        let _ = conn.pragma_update(None, "journal_mode", "WAL");

        conn.execute_batch(
            r#"
            -- Local device identity
            CREATE TABLE IF NOT EXISTS device_keys (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                sign_sk BLOB NOT NULL,
                sign_pk BLOB NOT NULL,
                kex_sk BLOB NOT NULL,
                kex_pk BLOB NOT NULL,
                pq_ek BLOB NOT NULL DEFAULT X'',
                pq_dk BLOB NOT NULL DEFAULT X'',
                starknet_address BLOB NOT NULL,
                chain_id BLOB NOT NULL
            );

            -- Active local DeviceCert
            CREATE TABLE IF NOT EXISTS local_cert (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                cert_data BLOB NOT NULL,
                nonce INTEGER NOT NULL
            );

            -- Verified peer DeviceCert cache
            CREATE TABLE IF NOT EXISTS peer_certs (
                routing_id BLOB PRIMARY KEY,
                cert_data BLOB NOT NULL,
                nonce INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );

            -- Per-peer ratchet state
            CREATE TABLE IF NOT EXISTS ratchet_state (
                peer_routing_id BLOB PRIMARY KEY,
                send_chain_key BLOB NOT NULL,
                send_counter INTEGER NOT NULL DEFAULT 0,
                recv_chain_key BLOB NOT NULL,
                recv_counter INTEGER NOT NULL DEFAULT 0,
                eph_pk BLOB NOT NULL
            );

            -- Local decrypted message history
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                peer_routing_id BLOB NOT NULL,
                direction TEXT NOT NULL CHECK (direction IN ('sent', 'received')),
                plaintext TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                counter INTEGER NOT NULL
            );

            -- Contact book
            CREATE TABLE IF NOT EXISTS contacts (
                starknet_address TEXT PRIMARY KEY,
                routing_id BLOB NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                blocked INTEGER NOT NULL DEFAULT 0,
                added_at INTEGER NOT NULL
            );

            -- Phase 3 Gated Rooms
            CREATE TABLE IF NOT EXISTS rooms (
                room_id BLOB PRIMARY KEY,
                name TEXT NOT NULL,
                tier TEXT NOT NULL,
                gate_rule_json TEXT NOT NULL,
                my_role TEXT NOT NULL,
                joined_at INTEGER NOT NULL
            );

            -- Phase 3 Sender Keys per (room_id, sender_routing_id)
            CREATE TABLE IF NOT EXISTS room_sender_keys (
                room_id BLOB NOT NULL,
                sender_routing_id BLOB NOT NULL,
                key_id INTEGER NOT NULL,
                chain_key BLOB NOT NULL,
                counter INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (room_id, sender_routing_id)
            );

            -- Phase 3 Decrypted Room Messages
            CREATE TABLE IF NOT EXISTS room_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                room_id BLOB NOT NULL,
                sender_routing_id BLOB NOT NULL,
                direction TEXT NOT NULL CHECK (direction IN ('sent', 'received')),
                plaintext TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                counter INTEGER NOT NULL
            );

            -- App Preferences
            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            "#,
        )?;

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Device Keys
    // -----------------------------------------------------------------------

    pub fn save_device_keys(
        &self,
        keys: &DeviceKeyPair,
        starknet_address: &[u8; 32],
        chain_id: &[u8; 32],
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute("ALTER TABLE device_keys ADD COLUMN pq_ek BLOB NOT NULL DEFAULT X''", []);
        let _ = conn.execute("ALTER TABLE device_keys ADD COLUMN pq_dk BLOB NOT NULL DEFAULT X''", []);
        conn.execute(
            r#"
            INSERT INTO device_keys (id, sign_sk, sign_pk, kex_sk, kex_pk, pq_ek, pq_dk, starknet_address, chain_id)
            VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(id) DO UPDATE SET
                sign_sk = excluded.sign_sk,
                sign_pk = excluded.sign_pk,
                kex_sk = excluded.kex_sk,
                kex_pk = excluded.kex_pk,
                pq_ek = excluded.pq_ek,
                pq_dk = excluded.pq_dk,
                starknet_address = excluded.starknet_address,
                chain_id = excluded.chain_id
            "#,
            params![
                &keys.sign_sk[..],
                &keys.sign_pk[..],
                &keys.kex_sk[..],
                &keys.kex_pk[..],
                &keys.pq_ek[..],
                &keys.pq_dk[..],
                &starknet_address[..],
                &chain_id[..],
            ],
        )?;
        Ok(())
    }

    pub fn load_device_keys(&self) -> Result<Option<(DeviceKeyPair, [u8; 32], [u8; 32])>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute("ALTER TABLE device_keys ADD COLUMN pq_ek BLOB NOT NULL DEFAULT X''", []);
        let _ = conn.execute("ALTER TABLE device_keys ADD COLUMN pq_dk BLOB NOT NULL DEFAULT X''", []);
        let mut stmt = conn.prepare(
            "SELECT sign_sk, kex_sk, pq_ek, pq_dk, starknet_address, chain_id FROM device_keys WHERE id = 1"
        )?;

        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            let sign_sk_blob: Vec<u8> = row.get(0)?;
            let kex_sk_blob: Vec<u8> = row.get(1)?;
            let pq_ek_blob: Vec<u8> = row.get(2)?;
            let pq_dk_blob: Vec<u8> = row.get(3)?;
            let starknet_address_blob: Vec<u8> = row.get(4)?;
            let chain_id_blob: Vec<u8> = row.get(5)?;

            if sign_sk_blob.len() != 32 || kex_sk_blob.len() != 32 ||
               starknet_address_blob.len() != 32 || chain_id_blob.len() != 32 {
                return Err(StorageError::KeyReconstruction("stored key bytes invalid length".into()));
            }

            let mut sign_sk = [0u8; 32];
            let mut kex_sk = [0u8; 32];
            let mut starknet_address = [0u8; 32];
            let mut chain_id = [0u8; 32];

            sign_sk.copy_from_slice(&sign_sk_blob);
            kex_sk.copy_from_slice(&kex_sk_blob);
            starknet_address.copy_from_slice(&starknet_address_blob);
            chain_id.copy_from_slice(&chain_id_blob);

            let mut keys = DeviceKeyPair::from_secret_bytes(sign_sk, kex_sk)
                .map_err(StorageError::KeyReconstruction)?;
            keys.pq_ek = pq_ek_blob;
            keys.pq_dk = zeroize::Zeroizing::new(pq_dk_blob);

            Ok(Some((keys, starknet_address, chain_id)))
        } else {
            Ok(None)
        }
    }

    // -----------------------------------------------------------------------
    // Local Cert
    // -----------------------------------------------------------------------

    pub fn save_local_cert(&self, cert: &DeviceCert) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        let cert_data = cert.to_bytes();
        conn.execute(
            r#"
            INSERT INTO local_cert (id, cert_data, nonce)
            VALUES (1, ?1, ?2)
            ON CONFLICT(id) DO UPDATE SET
                cert_data = excluded.cert_data,
                nonce = excluded.nonce
            "#,
            params![&cert_data[..], cert.nonce as i64],
        )?;
        Ok(())
    }

    pub fn load_local_cert(&self) -> Result<Option<DeviceCert>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT cert_data FROM local_cert WHERE id = 1")?;
        let cert_data: Option<Vec<u8>> = stmt.query_row([], |row| row.get(0)).optional()?;

        match cert_data {
            Some(data) => {
                let cert = DeviceCert::from_bytes(&data)
                    .map_err(|e| StorageError::CertParse(e.to_string()))?;
                Ok(Some(cert))
            }
            None => Ok(None),
        }
    }

    // -----------------------------------------------------------------------
    // Peer Certs
    // -----------------------------------------------------------------------

    pub fn save_peer_cert(&self, cert: &DeviceCert) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        let routing_id = cert.routing_id();
        let cert_data = cert.to_bytes();

        conn.execute(
            r#"
            INSERT INTO peer_certs (routing_id, cert_data, nonce, expires_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(routing_id) DO UPDATE SET
                cert_data = excluded.cert_data,
                nonce = excluded.nonce,
                expires_at = excluded.expires_at
            WHERE excluded.nonce >= peer_certs.nonce
            "#,
            params![
                &routing_id[..],
                &cert_data[..],
                cert.nonce as i64,
                cert.expires_at as i64,
            ],
        )?;
        Ok(())
    }

    pub fn load_peer_cert(&self, routing_id: &[u8; 32]) -> Result<Option<DeviceCert>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT cert_data FROM peer_certs WHERE routing_id = ?1")?;
        let cert_data: Option<Vec<u8>> = stmt.query_row(params![&routing_id[..]], |row| row.get(0)).optional()?;

        match cert_data {
            Some(data) => {
                let cert = DeviceCert::from_bytes(&data)
                    .map_err(|e| StorageError::CertParse(e.to_string()))?;
                Ok(Some(cert))
            }
            None => Ok(None),
        }
    }

    pub fn delete_peer_cert(&self, routing_id: &[u8; 32]) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM peer_certs WHERE routing_id = ?1",
            params![&routing_id[..]],
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Ratchet State
    // -----------------------------------------------------------------------

    pub fn save_ratchet_state(
        &self,
        peer_routing_id: &[u8; 32],
        send_chain_key: &[u8; 32],
        send_counter: u64,
        recv_chain_key: &[u8; 32],
        recv_counter: u64,
        eph_pk: &[u8; 32],
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO ratchet_state (
                peer_routing_id,
                send_chain_key,
                send_counter,
                recv_chain_key,
                recv_counter,
                eph_pk
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(peer_routing_id) DO UPDATE SET
                send_chain_key = excluded.send_chain_key,
                send_counter = excluded.send_counter,
                recv_chain_key = excluded.recv_chain_key,
                recv_counter = excluded.recv_counter,
                eph_pk = excluded.eph_pk
            "#,
            params![
                &peer_routing_id[..],
                &send_chain_key[..],
                send_counter as i64,
                &recv_chain_key[..],
                recv_counter as i64,
                &eph_pk[..],
            ],
        )?;
        Ok(())
    }

    pub fn load_ratchet_state(
        &self,
        peer_routing_id: &[u8; 32],
    ) -> Result<Option<RatchetStateRow>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            r#"
            SELECT send_chain_key, send_counter, recv_chain_key, recv_counter, eph_pk
            FROM ratchet_state
            WHERE peer_routing_id = ?1
            "#,
        )?;

        let row: Option<(Vec<u8>, i64, Vec<u8>, i64, Vec<u8>)> = stmt
            .query_row(params![&peer_routing_id[..]], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?;

        match row {
            Some((sck, sc, rck, rc, epk)) => {
                if sck.len() != 32 || rck.len() != 32 || epk.len() != 32 {
                    return Err(StorageError::CertParse("invalid length in ratchet state".into()));
                }
                let mut send_chain_key = [0u8; 32];
                let mut recv_chain_key = [0u8; 32];
                let mut eph_pk_arr = [0u8; 32];

                send_chain_key.copy_from_slice(&sck);
                recv_chain_key.copy_from_slice(&rck);
                eph_pk_arr.copy_from_slice(&epk);

                Ok(Some(RatchetStateRow {
                    peer_routing_id: *peer_routing_id,
                    send_chain_key,
                    send_counter: sc as u64,
                    recv_chain_key,
                    recv_counter: rc as u64,
                    eph_pk: eph_pk_arr,
                }))
            }
            None => Ok(None),
        }
    }

    // -----------------------------------------------------------------------
    // Messages
    // -----------------------------------------------------------------------

    pub fn save_message(
        &self,
        peer_routing_id: &[u8; 32],
        direction: &str,
        plaintext: &str,
        timestamp: u64,
        counter: u64,
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO messages (peer_routing_id, direction, plaintext, timestamp, counter)
            VALUES (?1, ?2, ?3, ?4, ?5)
            "#,
            params![
                &peer_routing_id[..],
                direction,
                plaintext,
                timestamp as i64,
                counter as i64,
            ],
        )?;
        Ok(())
    }

    pub fn load_messages(
        &self,
        peer_routing_id: &[u8; 32],
        limit: usize,
    ) -> Result<Vec<MessageRow>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, direction, plaintext, timestamp, counter
            FROM messages
            WHERE peer_routing_id = ?1
            ORDER BY timestamp ASC, id ASC
            LIMIT ?2
            "#,
        )?;

        let rows = stmt.query_map(params![&peer_routing_id[..], limit as i64], |row| {
            Ok(MessageRow {
                id: row.get(0)?,
                peer_routing_id: *peer_routing_id,
                direction: row.get(1)?,
                plaintext: row.get(2)?,
                timestamp: row.get::<_, i64>(3)? as u64,
                counter: row.get::<_, i64>(4)? as u64,
            })
        })?;

        let mut result = Vec::new();
        for r in rows {
            result.push(r?);
        }
        Ok(result)
    }

    // -----------------------------------------------------------------------
    // Contacts
    // -----------------------------------------------------------------------

    pub fn save_contact(
        &self,
        starknet_address: &str,
        routing_id: &[u8; 32],
        display_name: &str,
    ) -> Result<(), StorageError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO contacts (starknet_address, routing_id, display_name, blocked, added_at)
            VALUES (?1, ?2, ?3, 0, ?4)
            ON CONFLICT(starknet_address) DO UPDATE SET
                routing_id = excluded.routing_id,
                display_name = excluded.display_name,
                blocked = 0,
                added_at = excluded.added_at
            "#,
            params![starknet_address, &routing_id[..], display_name, now as i64],
        )?;
        Ok(())
    }

    pub fn list_contacts(&self) -> Result<Vec<ContactRow>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT starknet_address, routing_id, display_name, blocked, added_at FROM contacts ORDER BY display_name",
        )?;
        let rows = stmt.query_map([], |row| {
            let routing_id_blob: Vec<u8> = row.get(1)?;
            let blocked: i64 = row.get(3)?;
            let added_at: i64 = row.get(4)?;
            Ok((row.get::<_, String>(0)?, routing_id_blob, row.get::<_, String>(2)?, blocked, added_at))
        })?;

        let mut result = Vec::new();
        for r in rows {
            let (starknet_address, rid_blob, display_name, blocked, added_at) = r?;
            if rid_blob.len() != 32 {
                continue;
            }
            let mut routing_id = [0u8; 32];
            routing_id.copy_from_slice(&rid_blob);
            result.push(ContactRow {
                starknet_address,
                routing_id,
                display_name,
                blocked: blocked != 0,
                added_at: added_at as u64,
            });
        }
        Ok(result)
    }

    pub fn get_contact_by_routing_id(
        &self,
        routing_id: &[u8; 32],
    ) -> Result<Option<ContactRow>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT starknet_address, routing_id, display_name, blocked, added_at FROM contacts WHERE routing_id = ?1",
        )?;
        let row: Option<(String, Vec<u8>, String, i64, i64)> = stmt
            .query_row(params![&routing_id[..]], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?;

        match row {
            Some((starknet_address, rid_blob, display_name, blocked, added_at)) => {
                if rid_blob.len() != 32 {
                    return Ok(None);
                }
                let mut rid = [0u8; 32];
                rid.copy_from_slice(&rid_blob);
                Ok(Some(ContactRow {
                    starknet_address,
                    routing_id: rid,
                    display_name,
                    blocked: blocked != 0,
                    added_at: added_at as u64,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn block_contact(&self, routing_id: &[u8; 32]) -> Result<(), StorageError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE contacts SET blocked = 1 WHERE routing_id = ?1",
            params![&routing_id[..]],
        )?;
        if updated == 0 {
            let fallback_addr = format!("blocked-{}", hex::encode(routing_id));
            let display = format!("Blocked {}", &hex::encode(routing_id)[..8]);
            conn.execute(
                "INSERT OR REPLACE INTO contacts (starknet_address, routing_id, display_name, blocked, added_at) VALUES (?1, ?2, ?3, 1, ?4)",
                params![fallback_addr, &routing_id[..], display, now as i64],
            )?;
        }
        conn.execute(
            "DELETE FROM peer_certs WHERE routing_id = ?1",
            params![&routing_id[..]],
        )?;
        conn.execute(
            "DELETE FROM ratchet_state WHERE peer_routing_id = ?1",
            params![&routing_id[..]],
        )?;
        Ok(())
    }

    pub fn save_contact_from_peer_cert(
        &self,
        routing_id: &[u8; 32],
        display_name: &str,
    ) -> Result<ContactRow, StorageError> {
        let addr = if let Some(cert) = self.load_peer_cert(routing_id)? {
            format!("0x{}", hex::encode(cert.starknet_address))
        } else {
            format!("0x{}", hex::encode(routing_id))
        };
        let clean_name = if display_name.trim().is_empty() {
            format!("Peer {}", &hex::encode(routing_id)[..8])
        } else {
            display_name.trim().to_string()
        };
        self.save_contact(&addr, routing_id, &clean_name)?;
        self.get_contact_by_routing_id(routing_id)?
            .ok_or_else(|| StorageError::KeyReconstruction("failed to load saved contact".into()))
    }

    pub fn get_accept_unknown(&self) -> bool {
        let conn = self.conn.lock().unwrap();
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM app_settings WHERE key = 'accept_unknown'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        val.map(|v| v != "0" && v != "false").unwrap_or(true)
    }

    pub fn set_accept_unknown(&self, allow: bool) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO app_settings (key, value) VALUES ('accept_unknown', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![if allow { "1" } else { "0" }],
        )?;
        Ok(())
    }

    pub fn get_remember_me(&self) -> bool {
        let conn = self.conn.lock().unwrap();
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM app_settings WHERE key = 'remember_me'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        val.map(|v| v == "1" || v == "true").unwrap_or(false)
    }

    pub fn set_remember_me(&self, remember: bool) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO app_settings (key, value) VALUES ('remember_me', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![if remember { "1" } else { "0" }],
        )?;
        Ok(())
    }

    pub fn get_display_name(&self) -> Option<String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT value FROM app_settings WHERE key = 'display_name'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None)
        .filter(|s: &String| !s.trim().is_empty())
    }

    pub fn set_display_name(&self, name: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO app_settings (key, value) VALUES ('display_name', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![name.trim()],
        )?;
        Ok(())
    }

    pub fn is_blocked(&self, routing_id: &[u8; 32]) -> Result<bool, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT blocked FROM contacts WHERE routing_id = ?1",
        )?;
        let blocked: Option<i64> = stmt
            .query_row(params![&routing_id[..]], |r| r.get(0))
            .optional()?;
        Ok(blocked.map(|b| b != 0).unwrap_or(false))
    }

    pub fn unblock_contact(&self, routing_id: &[u8; 32]) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE contacts SET blocked = 0 WHERE routing_id = ?1",
            params![&routing_id[..]],
        )?;
        Ok(())
    }

    pub fn list_blocked_contacts(&self) -> Result<Vec<ContactRow>, StorageError> {
        Ok(self
            .list_contacts()?
            .into_iter()
            .filter(|c| c.blocked)
            .collect())
    }

    pub fn delete_contact(&self, routing_id: &[u8; 32]) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM contacts WHERE routing_id = ?1", params![&routing_id[..]])?;
        conn.execute("DELETE FROM peer_certs WHERE routing_id = ?1", params![&routing_id[..]])?;
        conn.execute("DELETE FROM ratchet_state WHERE peer_routing_id = ?1", params![&routing_id[..]])?;
        conn.execute("DELETE FROM messages WHERE peer_routing_id = ?1", params![&routing_id[..]])?;
        Ok(())
    }

    pub fn delete_message(&self, msg_id: i64) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM messages WHERE id = ?1", params![msg_id])?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Phase 3 Gated Rooms & Sender Keys
    // -----------------------------------------------------------------------

    pub fn save_room(&self, room: &RoomRow) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO rooms (room_id, name, tier, gate_rule_json, my_role, joined_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(room_id) DO UPDATE SET
                name = excluded.name,
                tier = excluded.tier,
                gate_rule_json = excluded.gate_rule_json,
                my_role = excluded.my_role
            "#,
            params![
                &room.room_id[..],
                &room.name,
                &room.tier,
                &room.gate_rule_json,
                &room.my_role,
                room.joined_at as i64,
            ],
        )?;
        Ok(())
    }

    pub fn list_rooms(&self) -> Result<Vec<RoomRow>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT room_id, name, tier, gate_rule_json, my_role, joined_at FROM rooms ORDER BY joined_at ASC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                let id_vec: Vec<u8> = row.get(0)?;
                let mut room_id = [0u8; 32];
                if id_vec.len() == 32 {
                    room_id.copy_from_slice(&id_vec);
                }
                Ok(RoomRow {
                    room_id,
                    name: row.get(1)?,
                    tier: row.get(2)?,
                    gate_rule_json: row.get(3)?,
                    my_role: row.get(4)?,
                    joined_at: row.get::<_, i64>(5)? as u64,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_room(&self, room_id: &[u8; 32]) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM rooms WHERE room_id = ?1", params![&room_id[..]])?;
        conn.execute("DELETE FROM room_sender_keys WHERE room_id = ?1", params![&room_id[..]])?;
        conn.execute("DELETE FROM room_messages WHERE room_id = ?1", params![&room_id[..]])?;
        Ok(())
    }

    pub fn save_sender_key(
        &self,
        room_id: &[u8; 32],
        sender_routing_id: &[u8; 32],
        key_id: u32,
        chain_key: &[u8; 32],
        counter: u64,
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO room_sender_keys (room_id, sender_routing_id, key_id, chain_key, counter)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(room_id, sender_routing_id) DO UPDATE SET
                key_id = excluded.key_id,
                chain_key = excluded.chain_key,
                counter = excluded.counter
            "#,
            params![
                &room_id[..],
                &sender_routing_id[..],
                key_id as i64,
                &chain_key[..],
                counter as i64,
            ],
        )?;
        Ok(())
    }

    pub fn load_sender_key(
        &self,
        room_id: &[u8; 32],
        sender_routing_id: &[u8; 32],
    ) -> Result<Option<(u32, [u8; 32], u64)>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT key_id, chain_key, counter FROM room_sender_keys WHERE room_id = ?1 AND sender_routing_id = ?2",
        )?;
        stmt.query_row(params![&room_id[..], &sender_routing_id[..]], |row| {
            let key_id = row.get::<_, i64>(0)? as u32;
            let ck_vec: Vec<u8> = row.get(1)?;
            let counter = row.get::<_, i64>(2)? as u64;
            let mut ck = [0u8; 32];
            if ck_vec.len() == 32 {
                ck.copy_from_slice(&ck_vec);
            }
            Ok((key_id, ck, counter))
        })
        .optional()
        .map_err(Into::into)
    }

    pub fn save_room_message(
        &self,
        room_id: &[u8; 32],
        sender_routing_id: &[u8; 32],
        direction: &str,
        plaintext: &str,
        timestamp: u64,
        counter: u64,
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO room_messages (room_id, sender_routing_id, direction, plaintext, timestamp, counter) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &room_id[..],
                &sender_routing_id[..],
                direction,
                plaintext,
                timestamp as i64,
                counter as i64,
            ],
        )?;
        Ok(())
    }

    pub fn list_room_messages(
        &self,
        room_id: &[u8; 32],
        limit: usize,
    ) -> Result<Vec<RoomMessageRow>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, room_id, sender_routing_id, direction, plaintext, timestamp, counter FROM room_messages WHERE room_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let mut rows = stmt
            .query_map(params![&room_id[..], limit as i64], |row| {
                let r_vec: Vec<u8> = row.get(1)?;
                let s_vec: Vec<u8> = row.get(2)?;
                let mut r_id = [0u8; 32];
                let mut s_id = [0u8; 32];
                if r_vec.len() == 32 {
                    r_id.copy_from_slice(&r_vec);
                }
                if s_vec.len() == 32 {
                    s_id.copy_from_slice(&s_vec);
                }
                Ok(RoomMessageRow {
                    id: row.get(0)?,
                    room_id: r_id,
                    sender_routing_id: s_id,
                    direction: row.get(3)?,
                    plaintext: row.get(4)?,
                    timestamp: row.get::<_, i64>(5)? as u64,
                    counter: row.get::<_, i64>(6)? as u64,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.reverse();
        Ok(rows)
    }

    /// Clear all local account keys, certs, contacts, ratchets, and messages.
    pub fn reset_all(&self) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            r#"
            DELETE FROM device_keys;
            DELETE FROM local_cert;
            DELETE FROM peer_certs;
            DELETE FROM ratchet_state;
            DELETE FROM contacts;
            DELETE FROM messages;
            DELETE FROM rooms;
            DELETE FROM room_sender_keys;
            DELETE FROM room_messages;
            DELETE FROM app_settings;
            "#,
        )?;
        Ok(())
    }

    fn pack_identity_bytes(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, StorageError> {
        let (keys, sn_addr, chain_id) = self
            .load_device_keys()?
            .ok_or(StorageError::NotFound)?;
        let cert = self.load_local_cert()?.ok_or(StorageError::NotFound)?;
        let cert_bytes = cert.to_bytes();

        let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(
            128 + 12 + keys.pq_ek.len() + keys.pq_dk.len() + cert_bytes.len(),
        ));
        plain.extend_from_slice(&keys.sign_sk[..]);
        plain.extend_from_slice(&keys.kex_sk[..]);
        plain.extend_from_slice(&sn_addr);
        plain.extend_from_slice(&chain_id);
        plain.extend_from_slice(&(keys.pq_ek.len() as u32).to_be_bytes());
        plain.extend_from_slice(&keys.pq_ek);
        plain.extend_from_slice(&(keys.pq_dk.len() as u32).to_be_bytes());
        plain.extend_from_slice(&keys.pq_dk);
        plain.extend_from_slice(&(cert_bytes.len() as u32).to_be_bytes());
        plain.extend_from_slice(&cert_bytes);
        Ok(plain)
    }

    fn unpack_and_save_identity_bytes(&self, plain: &[u8]) -> Result<(), StorageError> {
        if plain.len() < 128 + 12 {
            return Err(StorageError::KeyReconstruction("decrypted backup truncated".into()));
        }

        let mut pos = 0;
        let mut sign_sk = [0u8; 32];
        sign_sk.copy_from_slice(&plain[pos..pos + 32]);
        pos += 32;
        let mut kex_sk = [0u8; 32];
        kex_sk.copy_from_slice(&plain[pos..pos + 32]);
        pos += 32;
        let mut sn_addr = [0u8; 32];
        sn_addr.copy_from_slice(&plain[pos..pos + 32]);
        pos += 32;
        let mut chain_id = [0u8; 32];
        chain_id.copy_from_slice(&plain[pos..pos + 32]);
        pos += 32;

        let read_vec = |buf: &[u8], p: &mut usize| -> Result<Vec<u8>, StorageError> {
            if buf.len() < *p + 4 {
                return Err(StorageError::KeyReconstruction("truncated len".into()));
            }
            let len = u32::from_be_bytes(buf[*p..*p + 4].try_into().unwrap()) as usize;
            *p += 4;
            if buf.len() < *p + len {
                return Err(StorageError::KeyReconstruction("truncated payload".into()));
            }
            let out = buf[*p..*p + len].to_vec();
            *p += len;
            Ok(out)
        };

        let pq_ek = read_vec(plain, &mut pos)?;
        let pq_dk = read_vec(plain, &mut pos)?;
        let cert_bytes = read_vec(plain, &mut pos)?;

        let mut keys = DeviceKeyPair::from_secret_bytes(sign_sk, kex_sk)
            .map_err(StorageError::KeyReconstruction)?;
        keys.pq_ek = pq_ek;
        keys.pq_dk = zeroize::Zeroizing::new(pq_dk);

        let cert = DeviceCert::from_bytes(&cert_bytes)
            .map_err(|e| StorageError::CertParse(e.to_string()))?;

        self.save_device_keys(&keys, &sn_addr, &chain_id)?;
        self.save_local_cert(&cert)?;
        Ok(())
    }

    fn derive_backup_key(
        domain: &[u8],
        salt: &[u8; 16],
        passphrase: &str,
    ) -> zeroize::Zeroizing<[u8; 32]> {
        use sha2::{Digest, Sha256};
        let mut key_hash = Sha256::new();
        key_hash.update(domain);
        key_hash.update(salt);
        key_hash.update(passphrase.as_bytes());
        let mut enc_key: [u8; 32] = key_hash.finalize().into();
        for _ in 0..10_000 {
            let mut h = Sha256::new();
            h.update(&enc_key);
            h.update(salt);
            enc_key = h.finalize().into();
        }
        zeroize::Zeroizing::new(enc_key)
    }

    fn seal_backup_with_prefix(
        prefix: &str,
        aad: &[u8],
        plain: &[u8],
        passphrase: &str,
    ) -> Result<String, StorageError> {
        use base64::Engine;
        if passphrase.is_empty() {
            return Err(StorageError::KeyReconstruction("passphrase cannot be empty".into()));
        }
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let enc_key_z = Self::derive_backup_key(aad, &salt, passphrase);
        let (ciphertext, nonce) = meduwire_crypto::seal(&enc_key_z, plain, aad)
            .map_err(|e| StorageError::KeyReconstruction(e.to_string()))?;
        let mut blob = Vec::with_capacity(16 + 24 + ciphertext.len());
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);
        Ok(format!(
            "{prefix}{}",
            base64::engine::general_purpose::STANDARD.encode(blob)
        ))
    }

    fn open_backup_with_prefix(
        prefix: &str,
        aad: &[u8],
        backup_str: &str,
        passphrase: &str,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, StorageError> {
        use base64::Engine;
        let b64 = backup_str
            .trim()
            .strip_prefix(prefix)
            .ok_or_else(|| StorageError::KeyReconstruction("invalid backup prefix".into()))?;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| StorageError::KeyReconstruction(e.to_string()))?;
        if blob.len() < 16 + 24 + 16 {
            return Err(StorageError::KeyReconstruction("backup blob too short".into()));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&blob[..16]);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&blob[16..40]);
        let enc_key_z = Self::derive_backup_key(aad, &salt, passphrase);
        let plain = meduwire_crypto::open(&enc_key_z, &blob[40..], &nonce, aad)
            .map_err(|_| StorageError::KeyReconstruction("wrong passphrase or corrupted backup".into()))?;
        Ok(zeroize::Zeroizing::new(plain))
    }

    /// Export the local device keys + active certificate as a passphrase-encrypted
    /// `meduwire-backup-v1:<base64>` string for safe account recovery.
    pub fn export_identity_backup(&self, passphrase: &str) -> Result<String, StorageError> {
        let plain = self.pack_identity_bytes()?;
        Self::seal_backup_with_prefix("meduwire-backup-v1:", b"meduwire-backup-v1", &plain, passphrase)
    }

    /// Export full account state (keys, cert, contacts, blocked contacts, rooms, and settings)
    /// as a passphrase-encrypted `meduwire-backup-v2:<base64>` string.
    pub fn export_full_backup(
        &self,
        passphrase: &str,
        ui_settings: &BackupUiSettings,
    ) -> Result<String, StorageError> {
        let identity_bytes = self.pack_identity_bytes()?.to_vec();
        let mut all_contacts = self.list_contacts()?;
        all_contacts.extend(self.list_blocked_contacts()?);
        let mut contacts = Vec::with_capacity(all_contacts.len());
        for c in all_contacts {
            let cert_bytes = self.load_peer_cert(&c.routing_id)?.map(|cert| cert.to_bytes());
            contacts.push((c, cert_bytes));
        }
        let rooms = self.list_rooms()?;
        let mut settings = ui_settings.clone();
        if settings.display_name.is_none() {
            settings.display_name = self.get_display_name();
        }
        if settings.accept_unknown.is_none() {
            settings.accept_unknown = Some(self.get_accept_unknown());
        }
        let payload = BackupPayloadV2 {
            identity_bytes,
            contacts,
            rooms,
            settings,
        };
        let plain = serde_json::to_vec(&payload)
            .map_err(|e| StorageError::KeyReconstruction(e.to_string()))?;
        Self::seal_backup_with_prefix("meduwire-backup-v2:", b"meduwire-backup-v2", &plain, passphrase)
    }

    /// Restore local device keys + active certificate (plus contacts, rooms, and settings for v2)
    /// from an encrypted `meduwire-backup-v1:...` or `meduwire-backup-v2:...` string.
    pub fn import_identity_backup_with_settings(
        &self,
        backup_str: &str,
        passphrase: &str,
    ) -> Result<BackupUiSettings, StorageError> {
        let trimmed = backup_str.trim();
        if trimmed.starts_with("meduwire-backup-v2:") {
            let plain = Self::open_backup_with_prefix(
                "meduwire-backup-v2:",
                b"meduwire-backup-v2",
                trimmed,
                passphrase,
            )?;
            let payload: BackupPayloadV2 = serde_json::from_slice(&plain)
                .map_err(|e| StorageError::KeyReconstruction(format!("invalid v2 payload: {e}")))?;
            self.unpack_and_save_identity_bytes(&payload.identity_bytes)?;
            for (c, cert_bytes) in &payload.contacts {
                self.save_contact(&c.starknet_address, &c.routing_id, &c.display_name)?;
                if c.blocked {
                    let _ = self.block_contact(&c.routing_id);
                }
                if let Some(cb) = cert_bytes {
                    if let Ok(cert) = DeviceCert::from_bytes(cb) {
                        let _ = self.save_peer_cert(&cert);
                    }
                }
            }
            for r in &payload.rooms {
                self.save_room(r)?;
            }
            if let Some(ref name) = payload.settings.display_name {
                if !name.trim().is_empty() {
                    let _ = self.set_display_name(name);
                }
            }
            if let Some(allow) = payload.settings.accept_unknown {
                let _ = self.set_accept_unknown(allow);
            }
            Ok(payload.settings)
        } else {
            let plain = Self::open_backup_with_prefix(
                "meduwire-backup-v1:",
                b"meduwire-backup-v1",
                trimmed,
                passphrase,
            )?;
            self.unpack_and_save_identity_bytes(&plain)?;
            Ok(BackupUiSettings::default())
        }
    }

    /// Restore local device keys + active certificate from an encrypted backup string.
    pub fn import_identity_backup(&self, backup_str: &str, passphrase: &str) -> Result<(), StorageError> {
        self.import_identity_backup_with_settings(backup_str, passphrase)
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_cert(nonce: u64) -> DeviceCert {
        DeviceCert {
            version: 1,
            auth_type: meduwire_crypto::AUTH_TYPE_STARKNET,
            chain_id: [0x11; 32],
            starknet_address: [0x22; 32],
            device_sign_pk: [0x33; 32],
            device_kex_pk: [0x44; 32],
            device_pq_kex_pk: Vec::new(),
            nonce,
            issued_at: 1700000000,
            expires_at: 1700000000 + 86400 * 30,
            wallet_signature: vec![[0xaa; 32], [0xbb; 32]],
        }
    }

    #[test]
    fn test_open_in_memory() {
        let storage = Storage::open_in_memory().unwrap();
        assert!(storage.load_device_keys().unwrap().is_none());
    }

    #[test]
    fn test_device_keys_roundtrip() {
        let storage = Storage::open_in_memory().unwrap();
        let keys = DeviceKeyPair::generate();
        let sn_addr = [0x55; 32];
        let chain_id = [0x77; 32];

        storage.save_device_keys(&keys, &sn_addr, &chain_id).unwrap();

        let loaded = storage.load_device_keys().unwrap().expect("should load keys");
        assert_eq!(loaded.0.sign_pk, keys.sign_pk);
        assert_eq!(loaded.0.kex_pk, keys.kex_pk);
        assert_eq!(*loaded.0.sign_sk, *keys.sign_sk);
        assert_eq!(*loaded.0.kex_sk, *keys.kex_sk);
        assert_eq!(loaded.1, sn_addr);
        assert_eq!(loaded.2, chain_id);
    }

    #[test]
    fn test_local_cert_roundtrip() {
        let storage = Storage::open_in_memory().unwrap();
        let cert = dummy_cert(1);

        storage.save_local_cert(&cert).unwrap();
        let loaded = storage.load_local_cert().unwrap().expect("should load cert");
        assert_eq!(loaded.nonce, 1);
        assert_eq!(loaded.starknet_address, cert.starknet_address);
        assert_eq!(loaded.wallet_signature.len(), 2);
    }

    #[test]
    fn test_peer_cert_roundtrip_and_upsert() {
        let storage = Storage::open_in_memory().unwrap();
        let mut cert = dummy_cert(1);
        let routing_id = cert.routing_id();

        storage.save_peer_cert(&cert).unwrap();
        let loaded = storage.load_peer_cert(&routing_id).unwrap().unwrap();
        assert_eq!(loaded.nonce, 1);

        // Update with higher nonce
        cert.nonce = 2;
        storage.save_peer_cert(&cert).unwrap();
        let loaded2 = storage.load_peer_cert(&routing_id).unwrap().unwrap();
        assert_eq!(loaded2.nonce, 2);

        // Update with lower nonce should NOT overwrite (because WHERE excluded.nonce >= peer_certs.nonce)
        cert.nonce = 1;
        storage.save_peer_cert(&cert).unwrap();
        let loaded3 = storage.load_peer_cert(&routing_id).unwrap().unwrap();
        assert_eq!(loaded3.nonce, 2);

        // Delete peer cert
        storage.delete_peer_cert(&routing_id).unwrap();
        assert!(storage.load_peer_cert(&routing_id).unwrap().is_none());
    }

    #[test]
    fn test_ratchet_state_roundtrip() {
        let storage = Storage::open_in_memory().unwrap();
        let peer_id = [0x99; 32];
        let send_ck = [0x01; 32];
        let recv_ck = [0x02; 32];
        let eph_pk = [0x03; 32];

        storage.save_ratchet_state(&peer_id, &send_ck, 5, &recv_ck, 3, &eph_pk).unwrap();

        let state = storage.load_ratchet_state(&peer_id).unwrap().expect("should find state");
        assert_eq!(state.send_chain_key, send_ck);
        assert_eq!(state.send_counter, 5);
        assert_eq!(state.recv_chain_key, recv_ck);
        assert_eq!(state.recv_counter, 3);
        assert_eq!(state.eph_pk, eph_pk);

        // Update state
        storage.save_ratchet_state(&peer_id, &send_ck, 6, &recv_ck, 4, &eph_pk).unwrap();
        let state2 = storage.load_ratchet_state(&peer_id).unwrap().unwrap();
        assert_eq!(state2.send_counter, 6);
        assert_eq!(state2.recv_counter, 4);
    }

    #[test]
    fn test_messages_history() {
        let storage = Storage::open_in_memory().unwrap();
        let peer_id = [0x42; 32];

        storage.save_message(&peer_id, "sent", "Hello Bob", 1000, 0).unwrap();
        storage.save_message(&peer_id, "received", "Hi Alice", 1001, 0).unwrap();
        storage.save_message(&peer_id, "sent", "How are you?", 1002, 1).unwrap();

        let msgs = storage.load_messages(&peer_id, 10).unwrap();
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0].plaintext, "Hello Bob");
        assert_eq!(msgs[0].direction, "sent");
        assert_eq!(msgs[1].plaintext, "Hi Alice");
        assert_eq!(msgs[2].plaintext, "How are you?");

        let limited = storage.load_messages(&peer_id, 2).unwrap();
        assert_eq!(limited.len(), 2);
    }

    #[test]
    fn test_empty_returns_none() {
        let storage = Storage::open_in_memory().unwrap();
        let peer_id = [0x12; 32];
        assert!(storage.load_device_keys().unwrap().is_none());
        assert!(storage.load_local_cert().unwrap().is_none());
        assert!(storage.load_peer_cert(&peer_id).unwrap().is_none());
        assert!(storage.load_ratchet_state(&peer_id).unwrap().is_none());
        assert!(storage.load_messages(&peer_id, 10).unwrap().is_empty());
    }

    #[test]
    fn test_save_and_list_contacts() {
        let storage = Storage::open_in_memory().unwrap();
        let rid1 = [0x01; 32];
        let rid2 = [0x02; 32];

        storage.save_contact("0xALICE", &rid1, "Alice").unwrap();
        storage.save_contact("0xBOB", &rid2, "Bob").unwrap();

        let contacts = storage.list_contacts().unwrap();
        assert_eq!(contacts.len(), 2);
        // ORDER BY display_name: Alice before Bob
        assert_eq!(contacts[0].display_name, "Alice");
        assert_eq!(contacts[1].display_name, "Bob");
        assert_eq!(contacts[0].routing_id, rid1);
        assert!(!contacts[0].blocked);
    }

    #[test]
    fn test_get_contact_by_routing_id() {
        let storage = Storage::open_in_memory().unwrap();
        let rid = [0xAB; 32];
        storage.save_contact("0xCARLOS", &rid, "Carlos").unwrap();

        let found = storage.get_contact_by_routing_id(&rid).unwrap();
        assert!(found.is_some());
        let c = found.unwrap();
        assert_eq!(c.starknet_address, "0xCARLOS");
        assert_eq!(c.display_name, "Carlos");

        let missing = storage.get_contact_by_routing_id(&[0xFF; 32]).unwrap();
        assert!(missing.is_none());
    }

    #[test]
    fn test_block_contact() {
        let storage = Storage::open_in_memory().unwrap();
        let rid = [0x55; 32];
        storage.save_contact("0xDAVE", &rid, "Dave").unwrap();

        // Add peer cert and ratchet state to verify they are cleaned up
        let cert = dummy_cert(1);
        // We'll store rid as the peer's routing_id by saving a dummy cert with that routing_id
        // (we can't set routing_id directly, but we can test block cleans up ratchet)
        storage.save_ratchet_state(&rid, &[0x01; 32], 0, &[0x02; 32], 0, &[0x03; 32]).unwrap();
        assert!(storage.load_ratchet_state(&rid).unwrap().is_some());

        assert!(!storage.is_blocked(&rid).unwrap());
        storage.block_contact(&rid).unwrap();
        assert!(storage.is_blocked(&rid).unwrap());

        // Ratchet state should be gone
        assert!(storage.load_ratchet_state(&rid).unwrap().is_none());

        let _ = cert; // suppress unused warning
    }

    #[test]
    fn test_is_blocked_unknown_returns_false() {
        let storage = Storage::open_in_memory().unwrap();
        // Unknown routing_id -> not blocked
        assert!(!storage.is_blocked(&[0xEE; 32]).unwrap());
    }

    #[test]
    fn test_save_contact_upsert() {
        let storage = Storage::open_in_memory().unwrap();
        let rid = [0xCC; 32];
        storage.save_contact("0xEVE", &rid, "Eve").unwrap();
        storage.save_contact("0xEVE", &rid, "Eve Updated").unwrap();

        let contacts = storage.list_contacts().unwrap();
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].display_name, "Eve Updated");
    }

    #[test]
    fn test_delete_contact_and_message() {
        let storage = Storage::open_in_memory().unwrap();
        let rid = [0x44; 32];
        storage.save_contact("0x04", &rid, "TempUser").unwrap();
        storage.save_message(&rid, "sent", "burn me", 1000, 0).unwrap();
        let msgs = storage.load_messages(&rid, 10).unwrap();
        assert_eq!(msgs.len(), 1);

        storage.delete_message(msgs[0].id).unwrap();
        assert!(storage.load_messages(&rid, 10).unwrap().is_empty());

        storage.delete_contact(&rid).unwrap();
        assert!(storage.get_contact_by_routing_id(&rid).unwrap().is_none());
    }

    #[test]
    fn test_identity_backup_roundtrip_and_wrong_passphrase() {
        let s1 = Storage::open_in_memory().unwrap();
        let keys = DeviceKeyPair::generate_hybrid();
        let sn = [0xAB; 32];
        let cid = meduwire_crypto::SN_MAIN;
        s1.save_device_keys(&keys, &sn, &cid).unwrap();
        let cert = dummy_cert(3);
        s1.save_local_cert(&cert).unwrap();

        let backup = s1.export_identity_backup("super-secret-pass").unwrap();
        assert!(backup.starts_with("meduwire-backup-v1:"));

        let s2 = Storage::open_in_memory().unwrap();
        assert!(s2.import_identity_backup(&backup, "wrong-pass").is_err());

        s2.import_identity_backup(&backup, "super-secret-pass").unwrap();
        let (restored_keys, restored_sn, _) = s2.load_device_keys().unwrap().unwrap();
        assert_eq!(restored_keys.sign_pk, keys.sign_pk);
        assert_eq!(restored_keys.pq_ek, keys.pq_ek);
        assert_eq!(restored_sn, sn);
        assert_eq!(s2.load_local_cert().unwrap().unwrap().nonce, 3);

        // Full v2 backup roundtrip (contacts, rooms, settings)
        s1.save_contact("0x01", &[0x22; 32], "Alice")
        .unwrap();
        s1.save_room(&RoomRow {
            room_id: [0x33; 32],
            name: "heretic".into(),
            tier: "free".into(),
            gate_rule_json: "{}".into(),
            my_role: "member".into(),
            joined_at: 100,
        })
        .unwrap();
        let v2 = s1
            .export_full_backup(
                "pass-v2",
                &BackupUiSettings {
                    display_name: Some("Heretic".into()),
                    relay_url: Some("wss://relay.meduwire.com".into()),
                    accept_unknown: Some(false),
                    font_scale: Some(1.2),
                },
            )
            .unwrap();
        assert!(v2.starts_with("meduwire-backup-v2:"));
        let s3 = Storage::open_in_memory().unwrap();
        let restored_ui = s3.import_identity_backup_with_settings(&v2, "pass-v2").unwrap();
        assert_eq!(restored_ui.display_name.as_deref(), Some("Heretic"));
        assert_eq!(restored_ui.font_scale, Some(1.2));
        assert_eq!(s3.list_contacts().unwrap().len(), 1);
        assert_eq!(s3.list_rooms().unwrap().len(), 1);
    }
}
