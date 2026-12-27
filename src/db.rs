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

const CONTACT_PAYLOAD_MAGIC: [u8; 4] = *b"OCNT";
const CONTACT_PAYLOAD_VERSION: u8 = 1;

/// Plaintext contact fields held strictly in Bus 1 / Bus 5 RAM before encryption.
/// Serialized deterministically into `ContactRecord.ciphertext` (never stored readable in SQLite).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactPayload {
    pub nickname: String,
    pub destination: String,
    pub route_override: Option<String>,
}

impl ContactPayload {
    /// Encodes `ContactPayload` into a canonical versioned binary blob ready for Bus 1 AEAD sealing.
    pub fn encode(&self) -> Result<Vec<u8>, DbError> {
        let nick = self.nickname.as_bytes();
        let dest = self.destination.as_bytes();
        if dest.is_empty() {
            return Err(DbError::CorruptRecord("contact destination is empty"));
        }
        let nick_len =
            u16::try_from(nick.len()).map_err(|_| DbError::CorruptRecord("nickname too long"))?;
        let dest_len = u16::try_from(dest.len())
            .map_err(|_| DbError::CorruptRecord("destination too long"))?;
        let route_bytes = self.route_override.as_deref().map(str::as_bytes);
        let route_len = match route_bytes {
            Some(r) => {
                u16::try_from(r.len()).map_err(|_| DbError::CorruptRecord("route too long"))?
            }
            None => 0,
        };

        let cap = 4 + 1 + 2 + nick.len() + 2 + dest.len() + 1 + 2 + route_len as usize;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&CONTACT_PAYLOAD_MAGIC);
        out.push(CONTACT_PAYLOAD_VERSION);
        out.extend_from_slice(&nick_len.to_be_bytes());
        out.extend_from_slice(nick);
        out.extend_from_slice(&dest_len.to_be_bytes());
        out.extend_from_slice(dest);
        match route_bytes {
            Some(r) => {
                out.push(1);
                out.extend_from_slice(&route_len.to_be_bytes());
                out.extend_from_slice(r);
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u16.to_be_bytes());
            }
        }
        Ok(out)
    }

    /// Decodes a canonical `ContactPayload` blob decrypted by Bus 1.
    pub fn decode(bytes: &[u8]) -> Result<Self, DbError> {
        if bytes.len() < 4 + 1 + 2 + 2 + 1 + 2
            || bytes[0..4] != CONTACT_PAYLOAD_MAGIC
            || bytes[4] != CONTACT_PAYLOAD_VERSION
        {
            return Err(DbError::CorruptRecord("invalid contact payload header"));
        }

        let mut cursor = 5usize;
        let nick_len = read_u16_be(bytes, &mut cursor)? as usize;
        let nickname = read_utf8(bytes, &mut cursor, nick_len, "contact nickname")?;

        let dest_len = read_u16_be(bytes, &mut cursor)? as usize;
        if dest_len == 0 {
            return Err(DbError::CorruptRecord("contact destination is empty"));
        }
        let destination = read_utf8(bytes, &mut cursor, dest_len, "contact destination")?;

        if cursor >= bytes.len() {
            return Err(DbError::CorruptRecord("truncated contact route flag"));
        }
        let has_route = bytes[cursor];
        cursor += 1;
        let route_len = read_u16_be(bytes, &mut cursor)? as usize;
        let route_override = match has_route {
            0 if route_len == 0 => None,
            1 => Some(read_utf8(bytes, &mut cursor, route_len, "contact route")?),
            _ => return Err(DbError::CorruptRecord("invalid contact route flag")),
        };

        if cursor != bytes.len() {
            return Err(DbError::CorruptRecord("trailing bytes in contact payload"));
        }

        Ok(Self {
            nickname,
            destination,
            route_override,
        })
    }
}

/// Encrypted contact record stored locally in Bus 2 (`oort.sqlite`).
/// Nicknames, `.b32.i2p`/`.onion` addresses, and route overrides are stored strictly
/// inside `ciphertext` (encrypted by Bus 1 with AAD binding `id`, `verified`, `created_at`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRecord {
    pub id: String,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub verified: bool,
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
            PRAGMA busy_timeout = 5000;
            PRAGMA synchronous = NORMAL;
            PRAGMA secure_delete = ON;

            CREATE TABLE IF NOT EXISTS contacts (
                id TEXT PRIMARY KEY NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0,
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

        // Scrub and replace any pre-release plaintext `contacts` table containing a `nickname` column.
        let mut col_stmt = conn.prepare("PRAGMA table_info(contacts);")?;
        let col_names = col_stmt.query_map([], |row| row.get::<_, String>(1))?;
        let mut has_legacy_plaintext = false;
        for col in col_names {
            if col? == "nickname" {
                has_legacy_plaintext = true;
                break;
            }
        }
        drop(col_stmt);
        if has_legacy_plaintext {
            conn.execute_batch(
                "
                DROP TABLE contacts;
                CREATE TABLE contacts (
                    id TEXT PRIMARY KEY NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                );
                VACUUM;
                ",
            )?;
        }

        Ok(Self { conn })
    }

    /// Inserts or updates an encrypted contact record (rejects empty ciphertext blobs).
    pub fn upsert_contact(&self, contact: &ContactRecord) -> Result<(), DbError> {
        if contact.ciphertext.is_empty() {
            return Err(DbError::CorruptRecord("empty contact ciphertext"));
        }
        self.conn.execute(
            "
            INSERT INTO contacts (id, nonce, ciphertext, verified, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(id) DO UPDATE SET
                nonce = excluded.nonce,
                ciphertext = excluded.ciphertext,
                verified = excluded.verified
            ",
            params![
                contact.id,
                contact.nonce.as_slice(),
                contact.ciphertext.as_slice(),
                i64::from(contact.verified),
                contact.created_at,
            ],
        )?;
        Ok(())
    }

    /// Fetches a single encrypted contact record by ID.
    pub fn get_contact(&self, id: &str) -> Result<Option<ContactRecord>, DbError> {
        let row = self
            .conn
            .query_row(
                "
                SELECT id, nonce, ciphertext, verified, created_at
                FROM contacts
                WHERE id = ?1
                ",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?;

        match row {
            Some((id, raw_nonce, ciphertext, verified_raw, created_at)) => {
                if ciphertext.is_empty() {
                    return Err(DbError::CorruptRecord("empty contact ciphertext"));
                }
                Ok(Some(ContactRecord {
                    id,
                    nonce: to_fixed_array::<NONCE_LEN>(&raw_nonce, "contact nonce length")?,
                    ciphertext,
                    verified: verified_raw != 0,
                    created_at,
                }))
            }
            None => Ok(None),
        }
    }

    /// Lists all encrypted contact records ordered deterministically by `(created_at, id)`
    /// without revealing plaintext nicknames to SQLite.
    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>, DbError> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, nonce, ciphertext, verified, created_at
            FROM contacts
            ORDER BY created_at ASC, id ASC
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?;

        let mut contacts = Vec::new();
        for row in rows {
            let (id, raw_nonce, ciphertext, verified_raw, created_at) = row?;
            if ciphertext.is_empty() {
                return Err(DbError::CorruptRecord("empty contact ciphertext"));
            }
            contacts.push(ContactRecord {
                id,
                nonce: to_fixed_array::<NONCE_LEN>(&raw_nonce, "contact nonce length")?,
                ciphertext,
                verified: verified_raw != 0,
                created_at,
            });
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

fn read_u16_be(bytes: &[u8], cursor: &mut usize) -> Result<u16, DbError> {
    let end = cursor
        .checked_add(2)
        .ok_or(DbError::CorruptRecord("contact payload overflow"))?;
    if end > bytes.len() {
        return Err(DbError::CorruptRecord("truncated contact payload length"));
    }
    let val = u16::from_be_bytes([bytes[*cursor], bytes[*cursor + 1]]);
    *cursor = end;
    Ok(val)
}

fn read_utf8(
    bytes: &[u8],
    cursor: &mut usize,
    len: usize,
    label: &'static str,
) -> Result<String, DbError> {
    let end = cursor
        .checked_add(len)
        .ok_or(DbError::CorruptRecord("contact payload overflow"))?;
    if end > bytes.len() {
        return Err(DbError::CorruptRecord("truncated contact payload field"));
    }
    let text = std::str::from_utf8(&bytes[*cursor..end])
        .map_err(|_| DbError::CorruptRecord(label))?
        .to_owned();
    *cursor = end;
    Ok(text)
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
    fn contacts_payload_round_trip_and_encrypted_disk_storage() {
        use crate::vault::{SealedBox, TarpitPolicy, VaultEnclave, VaultError};

        let payload = ContactPayload {
            nickname: "Ada Lovelace".to_owned(),
            destination: "exampledestination.b32.i2p".to_owned(),
            route_override: Some("tor".to_owned()),
        };
        let encoded = payload.encode().expect("encode contact payload");
        let decoded = ContactPayload::decode(&encoded).expect("decode contact payload");
        assert_eq!(decoded, payload);

        // Trailing garbage must be rejected.
        let mut bad = encoded.clone();
        bad.push(0x00);
        assert!(ContactPayload::decode(&bad).is_err());

        // Encrypt via Bus 1 (VaultEnclave) using lightweight test Argon2id parameters.
        let fast_policy = TarpitPolicy {
            base_memory_kib: 1_024,
            max_memory_kib: 4_096,
            base_iterations: 1,
            max_extra_iterations: 2,
            parallelism: 1,
        };
        let mut enclave = VaultEnclave::new(fast_policy);
        enclave
            .create(b"db-contact-pass", None, false)
            .expect("create vault");

        let unique = format!("oortdbcontacttest{}", std::process::id());
        let dir = std::env::temp_dir().join(unique);
        let db_path = dir.join("oort.sqlite");
        let store = LocalStore::open_at(&db_path).expect("open file-backed db");

        // Reject empty ciphertext blobs.
        assert!(matches!(
            store.upsert_contact(&ContactRecord {
                id: "empty".to_owned(),
                nonce: [0u8; 12],
                ciphertext: Vec::new(),
                verified: false,
                created_at: 1_700_000_000,
            }),
            Err(DbError::CorruptRecord(_))
        ));

        let sealed = enclave
            .encrypt_contact("peer1", false, 1_700_000_000, &encoded)
            .expect("encrypt contact");
        let mut record = ContactRecord {
            id: "peer1".to_owned(),
            nonce: sealed.nonce,
            ciphertext: sealed.ciphertext,
            verified: false,
            created_at: 1_700_000_000,
        };
        store.upsert_contact(&record).expect("insert contact");

        // Re-encrypt when flipping verified=true because verified is bound into AAD.
        let sealed_verified = enclave
            .encrypt_contact("peer1", true, 1_700_000_000, &encoded)
            .expect("re-encrypt verified contact");
        record.verified = true;
        record.nonce = sealed_verified.nonce;
        record.ciphertext = sealed_verified.ciphertext;
        store.upsert_contact(&record).expect("update contact");
        store.flush_wal().expect("flush wal");

        // Raw SQLite file bytes on disk MUST contain zero plaintext nickname or destination.
        let raw_db = fs::read(&db_path).expect("read raw sqlite file");
        assert!(
            !raw_db
                .windows(b"Ada Lovelace".len())
                .any(|w| w == b"Ada Lovelace")
        );
        assert!(!raw_db.windows(b".b32.i2p".len()).any(|w| w == b".b32.i2p"));

        let loaded = store
            .get_contact("peer1")
            .expect("query contact")
            .expect("contact exists");
        assert!(loaded.verified);
        assert_eq!(store.list_contacts().expect("list contacts").len(), 1);

        let opened = enclave
            .decrypt_contact(
                &loaded.id,
                loaded.verified,
                loaded.created_at,
                &SealedBox {
                    nonce: loaded.nonce,
                    ciphertext: loaded.ciphertext.clone(),
                },
            )
            .expect("decrypt contact");
        assert_eq!(ContactPayload::decode(&opened).expect("decode"), payload);

        // Tampering with verified bit breaks AEAD authentication.
        assert_eq!(
            enclave.decrypt_contact(
                &loaded.id,
                !loaded.verified,
                loaded.created_at,
                &SealedBox {
                    nonce: loaded.nonce,
                    ciphertext: loaded.ciphertext,
                },
            ),
            Err(VaultError::CryptoFailed)
        );

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_plaintext_contacts_table_is_scrubbed_and_migrated() {
        let unique = format!("oortdbmigratetest{}", std::process::id());
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).expect("create dir");
        let db_path = dir.join("oort.sqlite");

        {
            let conn = Connection::open(&db_path).expect("open legacy db");
            conn.execute_batch(
                "
                CREATE TABLE contacts (
                    id TEXT PRIMARY KEY NOT NULL,
                    nickname TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0,
                    route_override TEXT,
                    created_at INTEGER NOT NULL
                );
                INSERT INTO contacts (id, nickname, destination, verified, route_override, created_at)
                VALUES ('old1', 'LegacySecretName', 'oldpeer.b32.i2p', 0, NULL, 100);
                ",
            )
            .expect("seed legacy plaintext contact");
        }

        let store = LocalStore::open_at(&db_path).expect("migrate legacy db");
        assert!(
            store
                .list_contacts()
                .expect("empty encrypted contacts")
                .is_empty()
        );
        store.flush_wal().expect("flush wal");
        drop(store);

        let raw_db = fs::read(&db_path).expect("read migrated db");
        assert!(
            !raw_db
                .windows(b"LegacySecretName".len())
                .any(|w| w == b"LegacySecretName")
        );
        assert!(
            !raw_db
                .windows(b"oldpeer.b32.i2p".len())
                .any(|w| w == b"oldpeer.b32.i2p")
        );
        let _ = fs::remove_dir_all(&dir);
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
