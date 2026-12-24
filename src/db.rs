#![allow(dead_code)]

use crate::bus::Bus2Message;
use directories::ProjectDirs;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const DB_FILENAME: &str = "oort.sqlite";
const MSG_ID_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Honest 3-stage P2P delivery status stored in Bus 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    Saved = 0,
    Waiting = 1,
    Delivered = 2,
}

impl DeliveryStatus {
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    pub fn from_i64(value: i64) -> Result<Self, DbError> {
        match value {
            0 => Ok(Self::Saved),
            1 => Ok(Self::Waiting),
            2 => Ok(Self::Delivered),
            _ => Err(DbError::CorruptRecord("invalid delivery status")),
        }
    }
}

/// Contact metadata stored locally (no central directory or server identifiers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRecord {
    pub id: String,
    pub nickname: String,
    pub destination: String,
    pub verified: bool,
    pub route_override: Option<String>,
    pub created_at: i64,
}

/// Pre-encrypted message record handed to Bus 2.
/// Bus 2 never receives plaintext payloads or cryptographic keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    pub msg_id: [u8; MSG_ID_LEN],
    pub conversation_id: String,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub timestamp: i64,
    pub status: DeliveryStatus,
}

/// Queued ciphertext packet awaiting peer delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxRecord {
    pub msg_id: [u8; MSG_ID_LEN],
    pub conversation_id: String,
    pub destination: String,
    pub nonce: [u8; NONCE_LEN],
    pub packet_blob: Vec<u8>,
    pub status: DeliveryStatus,
    pub attempts: u32,
    pub queued_at: i64,
    pub updated_at: i64,
}

/// Errors returned by Bus 2 storage operations.
#[derive(Debug)]
pub enum DbError {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    NoDataDir,
    CorruptRecord(&'static str),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "storage I/O error: {err}"),
            Self::Sqlite(err) => write!(f, "SQLite error: {err}"),
            Self::NoDataDir => write!(f, "unable to resolve OS user data directory"),
            Self::CorruptRecord(detail) => write!(f, "corrupt storage record: {detail}"),
        }
    }
}

impl std::error::Error for DbError {}

impl From<io::Error> for DbError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<rusqlite::Error> for DbError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

/// Bus 2 — Isolated Local Storage compartment.
/// Persists only opaque ciphertext blobs, nonces, and BLAKE3 message IDs.
pub struct LocalStore {
    conn: Connection,
}

impl LocalStore {
    /// Returns the OS-standard local data path for `oort.sqlite`.
    pub fn default_db_path() -> Option<PathBuf> {
        ProjectDirs::from("org", "oort", "oort").map(|dirs| dirs.data_local_dir().join(DB_FILENAME))
    }

    /// Opens or creates the local SQLite database at the OS-standard user path.
    pub fn open_default() -> Result<Self, DbError> {
        let path = Self::default_db_path().ok_or(DbError::NoDataDir)?;
        Self::open_at(&path)
    }

    /// Opens or creates a file-backed SQLite database at `path` with WAL mode
    /// and restrictive `0600` file permissions on Unix/macOS.
    pub fn open_at(path: &Path) -> Result<Self, DbError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            set_restrictive_dir_permissions(parent)?;
        }

        let conn = Connection::open(path)?;
        let store = Self::initialize(conn)?;
        set_restrictive_file_permissions(path)?;
        set_wal_sidecar_permissions(path);
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite store for unit tests.
    pub fn open_in_memory() -> Result<Self, DbError> {
        let conn = Connection::open_in_memory()?;
        Self::initialize(conn)
    }

    fn initialize(conn: Connection) -> Result<Self, DbError> {
        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA secure_delete = ON;

            CREATE TABLE IF NOT EXISTS contacts (
                id TEXT PRIMARY KEY NOT NULL,
                nickname TEXT NOT NULL,
                destination TEXT NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0,
                route_override TEXT,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS messages (
                msg_id BLOB PRIMARY KEY NOT NULL,
                conversation_id TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                timestamp INTEGER NOT NULL,
                delivery_status INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_messages_conv_time
                ON messages (conversation_id, timestamp, msg_id);

            CREATE TABLE IF NOT EXISTS outbox (
                msg_id BLOB NOT NULL,
                conversation_id TEXT NOT NULL,
                destination TEXT NOT NULL,
                nonce BLOB NOT NULL,
                packet_blob BLOB NOT NULL,
                delivery_status INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                queued_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (msg_id, destination)
            );

            CREATE INDEX IF NOT EXISTS idx_outbox_status_queued
                ON outbox (delivery_status, queued_at);
            ",
        )?;

        Ok(Self { conn })
    }

    /// Inserts or updates a contact record.
    pub fn upsert_contact(&self, contact: &ContactRecord) -> Result<(), DbError> {
        self.conn.execute(
            "
            INSERT INTO contacts (id, nickname, destination, verified, route_override, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(id) DO UPDATE SET
                nickname = excluded.nickname,
                destination = excluded.destination,
                verified = excluded.verified,
                route_override = excluded.route_override
            ",
            params![
                contact.id,
                contact.nickname,
                contact.destination,
                i64::from(contact.verified),
                contact.route_override,
                contact.created_at,
            ],
        )?;
        Ok(())
    }

    /// Fetches a single contact by ID.
    pub fn get_contact(&self, id: &str) -> Result<Option<ContactRecord>, DbError> {
        self.conn
            .query_row(
                "
                SELECT id, nickname, destination, verified, route_override, created_at
                FROM contacts
                WHERE id = ?1
                ",
                params![id],
                |row| {
                    Ok(ContactRecord {
                        id: row.get(0)?,
                        nickname: row.get(1)?,
                        destination: row.get(2)?,
                        verified: row.get::<_, i64>(3)? != 0,
                        route_override: row.get(4)?,
                        created_at: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(DbError::from)
    }

    /// Lists all contacts ordered alphabetically by local nickname.
    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>, DbError> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, nickname, destination, verified, route_override, created_at
            FROM contacts
            ORDER BY nickname COLLATE NOCASE ASC, id ASC
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ContactRecord {
                id: row.get(0)?,
                nickname: row.get(1)?,
                destination: row.get(2)?,
                verified: row.get::<_, i64>(3)? != 0,
                route_override: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;

        let mut contacts = Vec::new();
        for row in rows {
            contacts.push(row?);
        }
        Ok(contacts)
    }

    /// Stores a pre-encrypted message record (idempotent by BLAKE3 `msg_id`).
    pub fn insert_message(&self, msg: &MessageRecord) -> Result<(), DbError> {
        self.conn.execute(
            "
            INSERT OR IGNORE INTO messages (
                msg_id, conversation_id, nonce, ciphertext, timestamp, delivery_status
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ",
            params![
                msg.msg_id.as_slice(),
                msg.conversation_id,
                msg.nonce.as_slice(),
                msg.ciphertext.as_slice(),
                msg.timestamp,
                msg.status.as_i64(),
            ],
        )?;
        Ok(())
    }

    /// Queries pre-encrypted messages for a conversation ordered by timestamp ascending.
    pub fn list_messages(
        &self,
        conversation_id: &str,
        limit: usize,
    ) -> Result<Vec<MessageRecord>, DbError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "
            SELECT msg_id, conversation_id, nonce, ciphertext, timestamp, delivery_status
            FROM messages
            WHERE conversation_id = ?1
            ORDER BY timestamp ASC, msg_id ASC
            LIMIT ?2
            ",
        )?;

        let rows = stmt.query_map(params![conversation_id, limit_i64], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;

        let mut messages = Vec::new();
        for row in rows {
            let (raw_id, conv_id, raw_nonce, ciphertext, timestamp, raw_status) = row?;
            messages.push(MessageRecord {
                msg_id: to_fixed_array::<MSG_ID_LEN>(&raw_id, "message msg_id length")?,
                conversation_id: conv_id,
                nonce: to_fixed_array::<NONCE_LEN>(&raw_nonce, "message nonce length")?,
                ciphertext,
                timestamp,
                status: DeliveryStatus::from_i64(raw_status)?,
            });
        }
        Ok(messages)
    }

    /// Lists all BLAKE3 message digests for a conversation (for Bus 4 gossip reconciliation).
    pub fn list_message_digests(&self, conversation_id: &str) -> Result<Vec<[u8; 32]>, DbError> {
        let mut stmt = self.conn.prepare(
            "
            SELECT msg_id
            FROM messages
            WHERE conversation_id = ?1
            ORDER BY timestamp ASC, msg_id ASC
            ",
        )?;

        let rows = stmt.query_map(params![conversation_id], |row| row.get::<_, Vec<u8>>(0))?;
        let mut digests = Vec::new();
        for row in rows {
            let raw_id = row?;
            digests.push(to_fixed_array::<MSG_ID_LEN>(
                &raw_id,
                "digest msg_id length",
            )?);
        }
        Ok(digests)
    }

    /// Updates a message's 3-stage delivery status (`Saved`, `Waiting`, `Delivered`).
    pub fn update_message_status(
        &self,
        msg_id: &[u8; MSG_ID_LEN],
        status: DeliveryStatus,
    ) -> Result<bool, DbError> {
        let changed = self.conn.execute(
            "UPDATE messages SET delivery_status = ?1 WHERE msg_id = ?2",
            params![status.as_i64(), msg_id.as_slice()],
        )?;
        Ok(changed > 0)
    }

    /// Enqueues a pre-encrypted ciphertext packet in the local outbox.
    pub fn enqueue_outbox(&self, entry: &OutboxRecord) -> Result<(), DbError> {
        self.conn.execute(
            "
            INSERT OR REPLACE INTO outbox (
                msg_id, conversation_id, destination, nonce, packet_blob,
                delivery_status, attempts, queued_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ",
            params![
                entry.msg_id.as_slice(),
                entry.conversation_id,
                entry.destination,
                entry.nonce.as_slice(),
                entry.packet_blob.as_slice(),
                entry.status.as_i64(),
                i64::from(entry.attempts),
                entry.queued_at,
                entry.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Lists all outbox packets not yet marked `Delivered`, oldest first.
    pub fn list_pending_outbox(&self) -> Result<Vec<OutboxRecord>, DbError> {
        let mut stmt = self.conn.prepare(
            "
            SELECT msg_id, conversation_id, destination, nonce, packet_blob,
                   delivery_status, attempts, queued_at, updated_at
            FROM outbox
            WHERE delivery_status != ?1
            ORDER BY queued_at ASC, msg_id ASC, destination ASC
            ",
        )?;

        let rows = stmt.query_map(params![DeliveryStatus::Delivered.as_i64()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
            ))
        })?;

        let mut entries = Vec::new();
        for row in rows {
            let (
                raw_id,
                conversation_id,
                destination,
                raw_nonce,
                packet_blob,
                raw_status,
                raw_attempts,
                queued_at,
                updated_at,
            ) = row?;
            let attempts = u32::try_from(raw_attempts)
                .map_err(|_| DbError::CorruptRecord("outbox attempts out of range"))?;
            entries.push(OutboxRecord {
                msg_id: to_fixed_array::<MSG_ID_LEN>(&raw_id, "outbox msg_id length")?,
                conversation_id,
                destination,
                nonce: to_fixed_array::<NONCE_LEN>(&raw_nonce, "outbox nonce length")?,
                packet_blob,
                status: DeliveryStatus::from_i64(raw_status)?,
                attempts,
                queued_at,
                updated_at,
            });
        }
        Ok(entries)
    }

    /// Atomically updates an outbox entry's per-peer delivery status for `(msg_id, destination)`
    /// and promotes the parent `messages` row to `Delivered` only once every peer row for `msg_id`
    /// has reached `Delivered`.
    pub fn update_outbox_status(
        &mut self,
        msg_id: &[u8; MSG_ID_LEN],
        destination: &str,
        status: DeliveryStatus,
        increment_attempts: bool,
        updated_at: i64,
    ) -> Result<bool, DbError> {
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "
            UPDATE outbox
            SET delivery_status = ?1,
                attempts = attempts + ?2,
                updated_at = ?3
            WHERE msg_id = ?4 AND destination = ?5
            ",
            params![
                status.as_i64(),
                i64::from(increment_attempts),
                updated_at,
                msg_id.as_slice(),
                destination,
            ],
        )?;

        let (total_rows, undelivered_rows, started_rows): (i64, i64, i64) = tx.query_row(
            "
            SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN delivery_status != ?1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN delivery_status != ?2 THEN 1 ELSE 0 END), 0)
            FROM outbox
            WHERE msg_id = ?3
            ",
            params![
                DeliveryStatus::Delivered.as_i64(),
                DeliveryStatus::Saved.as_i64(),
                msg_id.as_slice(),
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;

        let aggregate_status = if total_rows == 0 {
            status
        } else if undelivered_rows == 0 {
            DeliveryStatus::Delivered
        } else if started_rows > 0 {
            DeliveryStatus::Waiting
        } else {
            DeliveryStatus::Saved
        };

        tx.execute(
            "UPDATE messages SET delivery_status = ?1 WHERE msg_id = ?2",
            params![aggregate_status.as_i64(), msg_id.as_slice()],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Checkpoints the WAL journal cleanly before shutdown.
    pub fn flush_wal(&self) -> Result<(), DbError> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Processes an inbound typed Bus 2 message.
    pub fn handle_bus_message(&mut self, msg: Bus2Message) -> Result<(), DbError> {
        match msg {
            Bus2Message::StatusRequest => Ok(()),
            Bus2Message::UpsertContact(contact) => self.upsert_contact(&contact),
            Bus2Message::StoreMessage(record) => self.insert_message(&record),
            Bus2Message::EnqueueOutbox(entry) => self.enqueue_outbox(&entry),
            Bus2Message::UpdateDeliveryStatus {
                msg_id,
                destination,
                status,
                increment_attempts,
                updated_at,
            } => {
                let _ = self.update_outbox_status(
                    &msg_id,
                    &destination,
                    status,
                    increment_attempts,
                    updated_at,
                )?;
                Ok(())
            }
            Bus2Message::FlushAndClose => self.flush_wal(),
        }
    }
}

fn to_fixed_array<const N: usize>(bytes: &[u8], detail: &'static str) -> Result<[u8; N], DbError> {
    bytes.try_into().map_err(|_| DbError::CorruptRecord(detail))
}

#[cfg(unix)]
fn set_restrictive_dir_permissions(dir: &Path) -> Result<(), DbError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_restrictive_dir_permissions(_dir: &Path) -> Result<(), DbError> {
    Ok(())
}

#[cfg(unix)]
fn set_restrictive_file_permissions(path: &Path) -> Result<(), DbError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_restrictive_file_permissions(_path: &Path) -> Result<(), DbError> {
    Ok(())
}

#[cfg(unix)]
fn set_wal_sidecar_permissions(db_path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let base = db_path.as_os_str();
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = base.to_os_string();
        sidecar.push(suffix);
        let sidecar_path = PathBuf::from(sidecar);
        if sidecar_path.exists() {
            let _ = fs::set_permissions(&sidecar_path, fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(not(unix))]
fn set_wal_sidecar_permissions(_db_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(tag: &[u8]) -> [u8; 32] {
        *blake3::hash(tag).as_bytes()
    }

    #[test]
    fn contacts_upsert_and_query() {
        let store = LocalStore::open_in_memory().expect("open in-memory db");
        let mut contact = ContactRecord {
            id: "peer1".to_owned(),
            nickname: "Ada".to_owned(),
            destination: "exampledestination.b32.i2p".to_owned(),
            verified: false,
            route_override: None,
            created_at: 1_700_000_000,
        };
        store.upsert_contact(&contact).expect("insert contact");

        contact.verified = true;
        contact.route_override = Some("tor".to_owned());
        store.upsert_contact(&contact).expect("update contact");

        let loaded = store
            .get_contact("peer1")
            .expect("query contact")
            .expect("contact exists");
        assert!(loaded.verified);
        assert_eq!(loaded.route_override.as_deref(), Some("tor"));
        assert_eq!(store.list_contacts().expect("list contacts").len(), 1);
    }

    #[test]
    fn messages_insert_query_and_blake3_digests() {
        let store = LocalStore::open_in_memory().expect("open in-memory db");
        let id1 = sample_digest(b"cipher-1");
        let id2 = sample_digest(b"cipher-2");

        let m1 = MessageRecord {
            msg_id: id1,
            conversation_id: "conv-a".to_owned(),
            nonce: [1u8; 12],
            ciphertext: vec![0xAA, 0xBB, 0xCC],
            timestamp: 100,
            status: DeliveryStatus::Saved,
        };
        let m2 = MessageRecord {
            msg_id: id2,
            conversation_id: "conv-a".to_owned(),
            nonce: [2u8; 12],
            ciphertext: vec![0xDD, 0xEE],
            timestamp: 200,
            status: DeliveryStatus::Waiting,
        };

        store.insert_message(&m2).expect("insert m2");
        store.insert_message(&m1).expect("insert m1");
        // Duplicate BLAKE3 ID should be ignored idempotently.
        store.insert_message(&m1).expect("idempotent insert");

        let queried = store.list_messages("conv-a", 10).expect("list messages");
        assert_eq!(queried, vec![m1, m2]);

        let digests = store
            .list_message_digests("conv-a")
            .expect("list blake3 digests");
        assert_eq!(digests, vec![id1, id2]);
    }

    #[test]
    fn outbox_enqueue_and_delivery_status_transitions() {
        let mut store = LocalStore::open_in_memory().expect("open in-memory db");
        let id = sample_digest(b"outbox-packet-1");

        let msg = MessageRecord {
            msg_id: id,
            conversation_id: "conv-b".to_owned(),
            nonce: [7u8; 12],
            ciphertext: vec![0x10, 0x20, 0x30],
            timestamp: 500,
            status: DeliveryStatus::Saved,
        };
        let outbox_peer_a = OutboxRecord {
            msg_id: id,
            conversation_id: "conv-b".to_owned(),
            destination: "peera.b32.i2p".to_owned(),
            nonce: [7u8; 12],
            packet_blob: vec![0x10, 0x20, 0x30],
            status: DeliveryStatus::Saved,
            attempts: 0,
            queued_at: 500,
            updated_at: 500,
        };
        let outbox_peer_b = OutboxRecord {
            destination: "peerb.b32.i2p".to_owned(),
            ..outbox_peer_a.clone()
        };

        store
            .handle_bus_message(Bus2Message::StoreMessage(msg))
            .expect("store message via bus");
        store
            .handle_bus_message(Bus2Message::EnqueueOutbox(outbox_peer_a))
            .expect("enqueue outbox peer a via bus");
        store
            .handle_bus_message(Bus2Message::EnqueueOutbox(outbox_peer_b))
            .expect("enqueue outbox peer b via bus");

        let pending = store.list_pending_outbox().expect("pending outbox");
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].status, DeliveryStatus::Saved);
        assert_eq!(pending[1].status, DeliveryStatus::Saved);

        store
            .handle_bus_message(Bus2Message::UpdateDeliveryStatus {
                msg_id: id,
                destination: "peera.b32.i2p".to_owned(),
                status: DeliveryStatus::Waiting,
                increment_attempts: true,
                updated_at: 510,
            })
            .expect("mark waiting");
        let pending = store.list_pending_outbox().expect("pending waiting");
        assert_eq!(pending[0].status, DeliveryStatus::Waiting);
        assert_eq!(pending[0].attempts, 1);

        // First peer ACKs -> message stays Waiting until second peer also ACKs.
        store
            .handle_bus_message(Bus2Message::UpdateDeliveryStatus {
                msg_id: id,
                destination: "peera.b32.i2p".to_owned(),
                status: DeliveryStatus::Delivered,
                increment_attempts: false,
                updated_at: 515,
            })
            .expect("mark peer a delivered");
        assert_eq!(store.list_pending_outbox().expect("one pending").len(), 1);
        let msgs = store
            .list_messages("conv-b", 10)
            .expect("list conv-b partial");
        assert_eq!(msgs[0].status, DeliveryStatus::Waiting);

        // Second peer ACKs -> all peers delivered, parent message becomes Delivered.
        store
            .handle_bus_message(Bus2Message::UpdateDeliveryStatus {
                msg_id: id,
                destination: "peerb.b32.i2p".to_owned(),
                status: DeliveryStatus::Delivered,
                increment_attempts: false,
                updated_at: 520,
            })
            .expect("mark peer b delivered");
        assert!(
            store
                .list_pending_outbox()
                .expect("pending empty")
                .is_empty()
        );

        let msgs = store.list_messages("conv-b", 10).expect("list conv-b");
        assert_eq!(msgs[0].status, DeliveryStatus::Delivered);
    }

    #[test]
    fn file_backed_store_enables_wal_and_restrictive_permissions() {
        let unique = format!("oortdbtest{}", std::process::id());
        let dir = std::env::temp_dir().join(unique);
        let db_path = dir.join("oort.sqlite");

        let store = LocalStore::open_at(&db_path).expect("open file-backed db");
        let mode: String = store
            .conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .expect("query journal mode");
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&db_path)
                .expect("db metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        store.flush_wal().expect("flush wal");
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }
}
