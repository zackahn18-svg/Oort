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
const CONTACT_PAYLOAD_VERSION_V1: u8 = 1;
const CONTACT_PAYLOAD_VERSION: u8 = 2;
const OUTBOX_DEST_MAGIC: [u8; 4] = *b"ODST";
const OUTBOX_DEST_VERSION: u8 = 1;
const OUTBOX_FALLBACK_TAG_CONTEXT: &str = "oort.db.outboxtag.v1";

/// Computes a deterministic 32-byte BLAKE3 tag for indexing outbox rows when no
/// Vault storage key is in scope (e.g., Bus 2 channel dispatch).
pub fn fallback_outbox_tag(destination: &str) -> [u8; MSG_ID_LEN] {
    blake3::derive_key(OUTBOX_FALLBACK_TAG_CONTEXT, destination.trim().as_bytes())
}

/// Plaintext contact fields held strictly in Bus 1 / Bus 5 RAM before encryption.
/// Serialized deterministically into `ContactRecord.ciphertext` (never stored readable in SQLite).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactPayload {
    pub nickname: String,
    pub destination: String,
    pub route_override: Option<String>,
    pub signing_public: [u8; 32],
    pub x25519_public: [u8; 32],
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

        let cap = 4 + 1 + 2 + nick.len() + 2 + dest.len() + 1 + 2 + route_len as usize + 64;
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
        out.extend_from_slice(&self.signing_public);
        out.extend_from_slice(&self.x25519_public);
        Ok(out)
    }

    /// Decodes a canonical `ContactPayload` blob decrypted by Bus 1 (supports v1 and v2).
    pub fn decode(bytes: &[u8]) -> Result<Self, DbError> {
        if bytes.len() < 4 + 1 + 2 + 2 + 1 + 2 || bytes[0..4] != CONTACT_PAYLOAD_MAGIC {
            return Err(DbError::CorruptRecord("invalid contact payload header"));
        }
        let version = bytes[4];
        if version != CONTACT_PAYLOAD_VERSION_V1 && version != CONTACT_PAYLOAD_VERSION {
            return Err(DbError::CorruptRecord(
                "unsupported contact payload version",
            ));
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

        let (signing_public, x25519_public) = if version == CONTACT_PAYLOAD_VERSION {
            let end = cursor
                .checked_add(64)
                .ok_or(DbError::CorruptRecord("contact payload overflow"))?;
            if end > bytes.len() {
                return Err(DbError::CorruptRecord("truncated contact identity keys"));
            }
            let sig_pk = to_fixed_array::<32>(&bytes[cursor..cursor + 32], "contact signing key")?;
            let x_pk =
                to_fixed_array::<32>(&bytes[cursor + 32..cursor + 64], "contact x25519 key")?;
            cursor = end;
            (sig_pk, x_pk)
        } else {
            ([0u8; 32], [0u8; 32])
        };

        if cursor != bytes.len() {
            return Err(DbError::CorruptRecord("trailing bytes in contact payload"));
        }

        Ok(Self {
            nickname,
            destination,
            route_override,
            signing_public,
            x25519_public,
        })
    }
}

/// Plaintext outbox destination fields serialized before Bus 1 AEAD sealing so peer
/// overlay addresses are never stored readable inside `oort.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxDestinationPayload {
    pub destination: String,
    pub route_override: Option<String>,
}

impl OutboxDestinationPayload {
    pub fn encode(&self) -> Result<Vec<u8>, DbError> {
        let dest = self.destination.as_bytes();
        if dest.is_empty() {
            return Err(DbError::CorruptRecord("outbox destination is empty"));
        }
        let dest_len = u16::try_from(dest.len())
            .map_err(|_| DbError::CorruptRecord("outbox destination too long"))?;
        let route_bytes = self.route_override.as_deref().map(str::as_bytes);
        let route_len = match route_bytes {
            Some(r) => u16::try_from(r.len())
                .map_err(|_| DbError::CorruptRecord("outbox route too long"))?,
            None => 0,
        };

        let mut out = Vec::with_capacity(4 + 1 + 2 + dest.len() + 1 + 2 + route_len as usize);
        out.extend_from_slice(&OUTBOX_DEST_MAGIC);
        out.push(OUTBOX_DEST_VERSION);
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

    pub fn decode(bytes: &[u8]) -> Result<Self, DbError> {
        if bytes.len() < 4 + 1 + 2 + 1 + 2
            || bytes[0..4] != OUTBOX_DEST_MAGIC
            || bytes[4] != OUTBOX_DEST_VERSION
        {
            return Err(DbError::CorruptRecord("invalid outbox destination header"));
        }
        let mut cursor = 5usize;
        let dest_len = read_u16_be(bytes, &mut cursor)? as usize;
        if dest_len == 0 {
            return Err(DbError::CorruptRecord("outbox destination is empty"));
        }
        let destination = read_utf8(bytes, &mut cursor, dest_len, "outbox destination")?;

        if cursor >= bytes.len() {
            return Err(DbError::CorruptRecord("truncated outbox route flag"));
        }
        let has_route = bytes[cursor];
        cursor += 1;
        let route_len = read_u16_be(bytes, &mut cursor)? as usize;
        let route_override = match has_route {
            0 if route_len == 0 => None,
            1 => Some(read_utf8(bytes, &mut cursor, route_len, "outbox route")?),
            _ => return Err(DbError::CorruptRecord("invalid outbox route flag")),
        };

        if cursor != bytes.len() {
            return Err(DbError::CorruptRecord(
                "trailing bytes in outbox destination payload",
            ));
        }

        Ok(Self {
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

/// Queued ciphertext packet awaiting peer delivery with encrypted destination metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxRecord {
    pub msg_id: [u8; MSG_ID_LEN],
    pub conversation_id: String,
    pub destination_tag: [u8; MSG_ID_LEN],
    pub dest_nonce: [u8; NONCE_LEN],
    pub dest_ciphertext: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
    pub packet_blob: Vec<u8>,
    pub status: DeliveryStatus,
    pub attempts: u32,
    pub queued_at: i64,
    pub updated_at: i64,
}

/// Encrypted Double Ratchet state persisted per peer so lock/restart never reuses keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetRecord {
    pub peer_id: String,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub updated_at: i64,
}

/// Encrypted dedicated SAMv3 transport destination stored once for stable `.b32.i2p` identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportDestinationRecord {
    pub local_destination: String,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub created_at: i64,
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
    /// Returns the OS-standard local data path for `vault/oort.sqlite`.
    pub fn default_db_path() -> Option<PathBuf> {
        ProjectDirs::from("org", "oort", "oort")
            .map(|dirs| dirs.data_local_dir().join("vault").join(DB_FILENAME))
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

            CREATE TABLE IF NOT EXISTS invitations (
                slot INTEGER PRIMARY KEY CHECK(slot=1),
                sealed BLOB NOT NULL
            );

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
                destination_tag BLOB NOT NULL,
                dest_nonce BLOB NOT NULL,
                dest_ciphertext BLOB NOT NULL,
                nonce BLOB NOT NULL,
                packet_blob BLOB NOT NULL,
                delivery_status INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                queued_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (msg_id, destination_tag)
            );

            CREATE INDEX IF NOT EXISTS idx_outbox_status_queued
                ON outbox (delivery_status, queued_at);

            CREATE TABLE IF NOT EXISTS ratchets (
                peer_id TEXT PRIMARY KEY NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS transportdest (
                slot INTEGER PRIMARY KEY CHECK (slot = 1),
                local_destination TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                created_at INTEGER NOT NULL
            );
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

        // Scrub and replace any pre-release plaintext `outbox` table containing a `destination` column.
        let mut outbox_col_stmt = conn.prepare("PRAGMA table_info(outbox);")?;
        let outbox_col_names = outbox_col_stmt.query_map([], |row| row.get::<_, String>(1))?;
        let mut has_legacy_outbox = false;
        for col in outbox_col_names {
            if col? == "destination" {
                has_legacy_outbox = true;
                break;
            }
        }
        drop(outbox_col_stmt);
        if has_legacy_outbox {
            conn.execute_batch(
                "
                DROP TABLE outbox;
                CREATE TABLE outbox (
                    msg_id BLOB NOT NULL,
                    conversation_id TEXT NOT NULL,
                    destination_tag BLOB NOT NULL,
                    dest_nonce BLOB NOT NULL,
                    dest_ciphertext BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    packet_blob BLOB NOT NULL,
                    delivery_status INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    queued_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (msg_id, destination_tag)
                );
                CREATE INDEX IF NOT EXISTS idx_outbox_status_queued
                    ON outbox (delivery_status, queued_at);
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

    /// Lists a bounded page of BLAKE3 message digests ordered by `msg_id ASC`
    /// along with the total message count for that conversation.
    pub fn list_message_digests_page(
        &self,
        conversation_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<[u8; 32]>, usize), DbError> {
        let total_i64: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM messages WHERE conversation_id = ?1",
            params![conversation_id],
            |row| row.get(0),
        )?;
        let total = usize::try_from(total_i64).unwrap_or(0);
        let limit_i64 = i64::try_from(limit).unwrap_or(0);
        let offset_i64 = i64::try_from(offset).unwrap_or(0);

        let mut stmt = self.conn.prepare(
            "
            SELECT msg_id
            FROM messages
            WHERE conversation_id = ?1
            ORDER BY msg_id ASC
            LIMIT ?2 OFFSET ?3
            ",
        )?;
        let rows = stmt.query_map(params![conversation_id, limit_i64, offset_i64], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        let mut digests = Vec::new();
        for row in rows {
            let raw_id = row?;
            digests.push(to_fixed_array::<MSG_ID_LEN>(
                &raw_id,
                "digest msg_id length",
            )?);
        }
        Ok((digests, total))
    }

    /// Replaces a message's stored ciphertext/nonce in place (used to re-seal inbound
    /// ratchet messages under the local `storage_key` so history stays readable).
    pub fn replace_message_ciphertext(
        &self,
        msg_id: &[u8; MSG_ID_LEN],
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
    ) -> Result<bool, DbError> {
        let changed = self.conn.execute(
            "UPDATE messages SET nonce = ?1, ciphertext = ?2 WHERE msg_id = ?3",
            params![nonce.as_slice(), ciphertext, msg_id.as_slice()],
        )?;
        Ok(changed > 0)
    }

    /// Inserts or updates an encrypted per-peer Double Ratchet state blob.
    pub fn upsert_ratchet(&self, rec: &RatchetRecord) -> Result<(), DbError> {
        if rec.peer_id.is_empty() || rec.ciphertext.is_empty() {
            return Err(DbError::CorruptRecord("empty ratchet record"));
        }
        self.conn.execute(
            "
            INSERT INTO ratchets (peer_id, nonce, ciphertext, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(peer_id) DO UPDATE SET
                nonce = excluded.nonce,
                ciphertext = excluded.ciphertext,
                updated_at = excluded.updated_at
            ",
            params![
                rec.peer_id,
                rec.nonce.as_slice(),
                rec.ciphertext.as_slice(),
                rec.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Lists all persisted encrypted per-peer Double Ratchet states.
    pub fn list_ratchets(&self) -> Result<Vec<RatchetRecord>, DbError> {
        let mut stmt = self.conn.prepare(
            "
            SELECT peer_id, nonce, ciphertext, updated_at
            FROM ratchets
            ORDER BY peer_id ASC
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (peer_id, raw_nonce, ciphertext, updated_at) = row?;
            if ciphertext.is_empty() {
                return Err(DbError::CorruptRecord("empty ratchet ciphertext"));
            }
            out.push(RatchetRecord {
                peer_id,
                nonce: to_fixed_array::<NONCE_LEN>(&raw_nonce, "ratchet nonce length")?,
                ciphertext,
                updated_at,
            });
        }
        Ok(out)
    }

    /// Stores the encrypted SAMv3 transport destination once in slot 1 (`INSERT OR IGNORE`).
    /// Returns `true` if inserted, or `false` if a transport destination already exists.
    pub fn insert_transport_destination_if_absent(
        &self,
        rec: &TransportDestinationRecord,
    ) -> Result<bool, DbError> {
        let changed = self.conn.execute(
            "
            INSERT OR IGNORE INTO transportdest
                (slot, local_destination, nonce, ciphertext, created_at)
            VALUES (1, ?1, ?2, ?3, ?4)
            ",
            params![
                rec.local_destination,
                rec.nonce.as_slice(),
                rec.ciphertext,
                rec.created_at,
            ],
        )?;
        Ok(changed == 1)
    }

    pub fn invitation_state(&self) -> Result<Option<Vec<u8>>, DbError> {
        Ok(self.conn.query_row("SELECT sealed FROM invitations WHERE slot=1", [], |r| r.get(0)).optional()?)
    }

    pub fn save_invitation_state(&self, sealed: &[u8]) -> Result<(), DbError> {
        self.conn.execute("INSERT OR REPLACE INTO invitations(slot,sealed) VALUES(1,?1)", [sealed])?;
        Ok(())
    }

    /// Returns the encrypted SAMv3 transport destination stored in slot 1, if present.
    pub fn get_transport_destination(&self) -> Result<Option<TransportDestinationRecord>, DbError> {
        let row: Option<(String, Vec<u8>, Vec<u8>, i64)> = self
            .conn
            .query_row(
                "
                SELECT local_destination, nonce, ciphertext, created_at
                FROM transportdest
                WHERE slot = 1
                ",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        match row {
            Some((local_destination, raw_nonce, ciphertext, created_at)) => {
                if ciphertext.is_empty() {
                    return Err(DbError::CorruptRecord(
                        "empty transport destination ciphertext",
                    ));
                }
                Ok(Some(TransportDestinationRecord {
                    local_destination,
                    nonce: to_fixed_array::<NONCE_LEN>(&raw_nonce, "transportdest nonce length")?,
                    ciphertext,
                    created_at,
                }))
            }
            None => Ok(None),
        }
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

    /// Enqueues a pre-encrypted ciphertext packet in the local outbox (rejecting empty destination ciphertext).
    pub fn enqueue_outbox(&self, entry: &OutboxRecord) -> Result<(), DbError> {
        if entry.dest_ciphertext.is_empty() {
            return Err(DbError::CorruptRecord(
                "empty outbox destination ciphertext",
            ));
        }
        self.conn.execute(
            "
            INSERT OR REPLACE INTO outbox (
                msg_id, conversation_id, destination_tag, dest_nonce, dest_ciphertext,
                nonce, packet_blob, delivery_status, attempts, queued_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ",
            params![
                entry.msg_id.as_slice(),
                entry.conversation_id,
                entry.destination_tag.as_slice(),
                entry.dest_nonce.as_slice(),
                entry.dest_ciphertext.as_slice(),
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
            SELECT msg_id, conversation_id, destination_tag, dest_nonce, dest_ciphertext,
                   nonce, packet_blob, delivery_status, attempts, queued_at, updated_at
            FROM outbox
            WHERE delivery_status != ?1
            ORDER BY queued_at ASC, msg_id ASC, destination_tag ASC
            ",
        )?;

        let rows = stmt.query_map(params![DeliveryStatus::Delivered.as_i64()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, Vec<u8>>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
            ))
        })?;

        let mut entries = Vec::new();
        for row in rows {
            let (
                raw_id,
                conversation_id,
                raw_dest_tag,
                raw_dest_nonce,
                dest_ciphertext,
                raw_nonce,
                packet_blob,
                raw_status,
                raw_attempts,
                queued_at,
                updated_at,
            ) = row?;
            if dest_ciphertext.is_empty() {
                return Err(DbError::CorruptRecord(
                    "empty outbox destination ciphertext",
                ));
            }
            let attempts = u32::try_from(raw_attempts)
                .map_err(|_| DbError::CorruptRecord("outbox attempts out of range"))?;
            entries.push(OutboxRecord {
                msg_id: to_fixed_array::<MSG_ID_LEN>(&raw_id, "outbox msg_id length")?,
                conversation_id,
                destination_tag: to_fixed_array::<MSG_ID_LEN>(
                    &raw_dest_tag,
                    "outbox destination tag length",
                )?,
                dest_nonce: to_fixed_array::<NONCE_LEN>(
                    &raw_dest_nonce,
                    "outbox destination nonce length",
                )?,
                dest_ciphertext,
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

    /// Atomically updates an outbox entry's per-peer delivery status for `(msg_id, destination_tag)`
    /// and promotes the parent `messages` row to `Delivered` only once every peer row for `msg_id`
    /// has reached `Delivered`.
    pub fn update_outbox_status(
        &mut self,
        msg_id: &[u8; MSG_ID_LEN],
        destination_tag: &[u8; MSG_ID_LEN],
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
            WHERE msg_id = ?4 AND destination_tag = ?5
            ",
            params![
                status.as_i64(),
                i64::from(increment_attempts),
                updated_at,
                msg_id.as_slice(),
                destination_tag.as_slice(),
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
                let tag = fallback_outbox_tag(&destination);
                let _ = self.update_outbox_status(
                    &msg_id,
                    &tag,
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
            signing_public: [0x11u8; 32],
            x25519_public: [0x22u8; 32],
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
    fn legacy_plaintext_contacts_and_outbox_tables_are_scrubbed_and_migrated() {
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
                CREATE TABLE outbox (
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
                INSERT INTO outbox (msg_id, conversation_id, destination, nonce, packet_blob, delivery_status, attempts, queued_at, updated_at)
                VALUES (X'01', 'c1', 'legacyoutbox.b32.i2p', X'02', X'03', 0, 0, 100, 100);
                ",
            )
            .expect("seed legacy plaintext rows");
        }

        let store = LocalStore::open_at(&db_path).expect("migrate legacy db");
        assert!(
            store
                .list_contacts()
                .expect("empty encrypted contacts")
                .is_empty()
        );
        assert!(
            store
                .list_pending_outbox()
                .expect("empty encrypted outbox")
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
        assert!(
            !raw_db
                .windows(b"legacyoutbox.b32.i2p".len())
                .any(|w| w == b"legacyoutbox.b32.i2p")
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
    fn digests_paginate_past_512_and_ratchets_round_trip() {
        let store = LocalStore::open_in_memory().expect("open in-memory db");
        for i in 0..550u32 {
            let msg = MessageRecord {
                msg_id: sample_digest(&i.to_be_bytes()),
                conversation_id: "big-chat".to_owned(),
                nonce: [i as u8; 12],
                ciphertext: vec![0x42],
                timestamp: 1_000 + i64::from(i),
                status: DeliveryStatus::Saved,
            };
            store.insert_message(&msg).expect("insert");
        }

        let (page1, total1) = store
            .list_message_digests_page("big-chat", 0, 512)
            .expect("page1");
        let (page2, total2) = store
            .list_message_digests_page("big-chat", 512, 512)
            .expect("page2");
        assert_eq!(total1, 550);
        assert_eq!(total2, 550);
        assert_eq!(page1.len(), 512);
        assert_eq!(page2.len(), 38);
        assert!(page1.last().unwrap() < page2.first().unwrap());

        let rec = RatchetRecord {
            peer_id: "peer-1".to_owned(),
            nonce: [3u8; 12],
            ciphertext: vec![9, 8, 7, 6],
            updated_at: 2_000,
        };
        store.upsert_ratchet(&rec).expect("upsert ratchet");
        assert_eq!(store.list_ratchets().expect("list ratchets"), vec![rec]);
    }

    #[test]
    fn outbox_enqueue_and_delivery_status_transitions() {
        use crate::vault::{TarpitPolicy, VaultEnclave};

        let unique = format!("oortdboutboxtest{}", std::process::id());
        let dir = std::env::temp_dir().join(unique);
        let db_path = dir.join("oort.sqlite");
        let mut store = LocalStore::open_at(&db_path).expect("open file-backed db");
        let id = sample_digest(b"outbox-packet-1");

        let fast_policy = TarpitPolicy {
            base_memory_kib: 1_024,
            max_memory_kib: 4_096,
            base_iterations: 1,
            max_extra_iterations: 2,
            parallelism: 1,
        };
        let mut enclave = VaultEnclave::new(fast_policy);
        enclave.create(b"outbox-pw", None, false).expect("create");

        let msg = MessageRecord {
            msg_id: id,
            conversation_id: "conv-b".to_owned(),
            nonce: [7u8; 12],
            ciphertext: vec![0x10, 0x20, 0x30],
            timestamp: 500,
            status: DeliveryStatus::Saved,
        };
        let dest_a_raw = OutboxDestinationPayload {
            destination: "peera.b32.i2p".to_owned(),
            route_override: None,
        }
        .encode()
        .expect("encode dest a");
        let tag_a = fallback_outbox_tag("peera.b32.i2p");
        let sealed_a = enclave
            .encrypt_outbox_destination(&id, "conv-b", &tag_a, &dest_a_raw)
            .expect("seal dest a");
        let outbox_peer_a = OutboxRecord {
            msg_id: id,
            conversation_id: "conv-b".to_owned(),
            destination_tag: tag_a,
            dest_nonce: sealed_a.nonce,
            dest_ciphertext: sealed_a.ciphertext,
            nonce: [7u8; 12],
            packet_blob: vec![0x10, 0x20, 0x30],
            status: DeliveryStatus::Saved,
            attempts: 0,
            queued_at: 500,
            updated_at: 500,
        };

        let dest_b_raw = OutboxDestinationPayload {
            destination: "peerb.b32.i2p".to_owned(),
            route_override: None,
        }
        .encode()
        .expect("encode dest b");
        let tag_b = fallback_outbox_tag("peerb.b32.i2p");
        let sealed_b = enclave
            .encrypt_outbox_destination(&id, "conv-b", &tag_b, &dest_b_raw)
            .expect("seal dest b");
        let outbox_peer_b = OutboxRecord {
            destination_tag: tag_b,
            dest_nonce: sealed_b.nonce,
            dest_ciphertext: sealed_b.ciphertext,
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
        store.flush_wal().expect("flush wal");

        // Verify peer addresses never appear in plaintext inside oort.sqlite.
        let raw_db = fs::read(&db_path).expect("read sqlite bytes");
        assert!(
            !raw_db
                .windows(b"peera.b32.i2p".len())
                .any(|w| w == b"peera.b32.i2p")
        );
        assert!(
            !raw_db
                .windows(b"peerb.b32.i2p".len())
                .any(|w| w == b"peerb.b32.i2p")
        );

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
        let waiting_row = pending
            .iter()
            .find(|r| r.destination_tag == tag_a)
            .expect("row a");
        assert_eq!(waiting_row.status, DeliveryStatus::Waiting);
        assert_eq!(waiting_row.attempts, 1);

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
        drop(store);
        let _ = fs::remove_dir_all(&dir);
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

    #[test]
    fn transport_destination_is_write_once_and_round_trips() {
        let store = LocalStore::open_in_memory().expect("in-memory db");
        assert_eq!(store.get_transport_destination().expect("empty"), None);

        let first = TransportDestinationRecord {
            local_destination: "first.b32.i2p".to_owned(),
            nonce: [0x11; NONCE_LEN],
            ciphertext: vec![0xAA, 0xBB, 0xCC],
            created_at: 1_700_000_001,
        };
        assert!(
            store
                .insert_transport_destination_if_absent(&first)
                .expect("first insert")
        );

        let second = TransportDestinationRecord {
            local_destination: "second.b32.i2p".to_owned(),
            nonce: [0x22; NONCE_LEN],
            ciphertext: vec![0xDD, 0xEE],
            created_at: 1_700_000_002,
        };
        assert!(
            !store
                .insert_transport_destination_if_absent(&second)
                .expect("second insert ignored")
        );

        assert_eq!(
            store.get_transport_destination().expect("get").as_ref(),
            Some(&first)
        );
    }
}
