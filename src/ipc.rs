#![allow(dead_code)]

#[path = "links.rs"]
pub mod links;

use crate::bus::{Bus2Message, Bus3Message, Bus4Message, Bus5Message};
use crate::config::{Config, TransportConfig};
use crate::db::{
    ContactPayload, ContactRecord, DeliveryStatus, LocalStore, MessageRecord,
    OutboxDestinationPayload, OutboxRecord, RatchetRecord, TransportDestinationRecord,
    fallback_outbox_tag,
};
use crate::fastops::securezero;
use crate::guard::{GuardSupervisor, TamperDecision};
use crate::qubes::{self, QubesRpcPipe};
use crate::sync::{
    FriendInvite, PeerEndpoint, PendingOutboxEntry, SignedMemberAddition, SyncEngine,
    SyncWirePacket, compute_message_id, invite_signing_transcript,
    member_addition_signing_transcript, member_key_binding_transcript, validate_conversation_id,
};
use crate::transport::{I2pSamDriver, SamSessionMaterial, TransportRouter, resolve_route};
use crate::vault::{
    PeerIdentity, SealedBox, SealedPeerMessage, TarpitPolicy, VaultEnclave, VaultHeader,
};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};

/// Hard upper bound on any framed message sent across OS pipes (64 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 65_536;
const IPC_MAGIC: [u8; 4] = *b"OIPC";
const VAULT_HEADER_FILENAME: &str = "vault.bin";
const MAX_PASS_BYTES: usize = 1_024;
const MAX_KEYFILE_BYTES: usize = 16_384;
const MAX_SAM_KEY_BYTES: usize = 4_096;
const MAX_RECIPIENTS_IPC: usize = 256;
const MAX_DIGESTS_IPC: usize = 512;

/// Process role in Oort's 4-process isolation layout (`SPEC.md` Section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessRole {
    Launcher,
    Vault,
    Network,
    Screen,
}

/// Parsed command-line arguments describing which isolated role to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleArgs {
    pub role: ProcessRole,
    pub role_explicit: bool,
    pub extra_in_handle: Option<usize>,
    pub extra_out_handle: Option<usize>,
    pub qubes: bool,
    pub qubes_caller: Option<VaultCaller>,
    pub vault_vm: Option<String>,
    pub print_qubes_policy: bool,
    pub verify_release: Option<(String, String, String)>,
}

/// Parses `--role vault|network|screen`, Windows `--ipc-in`/`--ipc-out`,
/// Qubes split-VM flags (`--qubes`, `--qubes-caller`, `--vault-vm`, `--qubes-policy`),
/// and offline release verification (`--verify-release <file> <sigfile> <pubkey>`).
/// With no `--role` flag, defaults to `ProcessRole::Launcher`.
pub fn parse_role_args<I, S>(args: I) -> Result<RoleArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter().skip(1);
    let mut role = ProcessRole::Launcher;
    let mut role_explicit = false;
    let mut extra_in_handle = None;
    let mut extra_out_handle = None;
    let mut qubes = false;
    let mut qubes_caller = None;
    let mut vault_vm = None;
    let mut print_qubes_policy = false;
    let mut verify_release = None;

    while let Some(arg) = iter.next() {
        match arg.as_ref() {
            "--role" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value after --role".to_owned())?;
                role = match value.as_ref() {
                    "vault" => ProcessRole::Vault,
                    "network" => ProcessRole::Network,
                    "screen" => ProcessRole::Screen,
                    other => return Err(format!("unknown process role: {other}")),
                };
                role_explicit = true;
            }
            "--ipc-in" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value after --ipc-in".to_owned())?;
                let parsed = value
                    .as_ref()
                    .parse::<usize>()
                    .map_err(|_| "invalid --ipc-in handle".to_owned())?;
                extra_in_handle = Some(parsed);
            }
            "--ipc-out" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value after --ipc-out".to_owned())?;
                let parsed = value
                    .as_ref()
                    .parse::<usize>()
                    .map_err(|_| "invalid --ipc-out handle".to_owned())?;
                extra_out_handle = Some(parsed);
            }
            "--qubes" => {
                qubes = true;
            }
            "--qubes-caller" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value after --qubes-caller".to_owned())?;
                let caller = match value.as_ref() {
                    "screen" => VaultCaller::Screen,
                    "network" => VaultCaller::Network,
                    other => return Err(format!("unknown --qubes-caller value: {other}")),
                };
                qubes = true;
                qubes_caller = Some(caller);
            }
            "--vault-vm" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value after --vault-vm".to_owned())?;
                vault_vm = Some(value.as_ref().to_owned());
            }
            "--qubes-policy" => {
                print_qubes_policy = true;
            }
            "--verify-release" => {
                let file = iter
                    .next()
                    .ok_or_else(|| "missing file argument after --verify-release".to_owned())?;
                let sig = iter.next().ok_or_else(|| {
                    "missing signature file argument after --verify-release".to_owned()
                })?;
                let pubkey = iter.next().ok_or_else(|| {
                    "missing public key argument after --verify-release".to_owned()
                })?;
                verify_release = Some((
                    file.as_ref().to_owned(),
                    sig.as_ref().to_owned(),
                    pubkey.as_ref().to_owned(),
                ));
            }
            _ => {}
        }
    }

    Ok(RoleArgs {
        role,
        role_explicit,
        extra_in_handle,
        extra_out_handle,
        qubes,
        qubes_caller,
        vault_vm,
        print_qubes_policy,
        verify_release,
    })
}

/// Identifies which sibling process sent a `VaultRequest` to `Vault`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultCaller {
    Screen,
    Network,
}

/// Writes a single length-prefixed `OIPC` frame, rejecting oversized payloads before writing.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC payload size out of bounds",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "IPC payload too large"))?;
    writer.write_all(&IPC_MAGIC)?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Reads a single length-prefixed `OIPC` frame.
/// Returns `Ok(None)` on clean EOF at a frame boundary and rejects oversized lengths
/// before allocating any buffer.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 8];
    let mut got = 0usize;
    while got < header.len() {
        let n = reader.read(&mut header[got..])?;
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated IPC frame header",
            ));
        }
        got += n;
    }

    if header[0..4] != IPC_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid IPC frame magic",
        ));
    }
    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame length out of bounds",
        ));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

const MAX_CONTACTS_IPC: usize = 128;
const MAX_MESSAGES_IPC: usize = 100;
const MAX_OUTBOX_IPC: usize = 16;

/// Decrypted contact metadata passed strictly between `Vault` and `Screen` over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptedContact {
    pub id: String,
    pub nickname: String,
    pub destination: String,
    pub signing_public: [u8; 32],
    pub x25519_public: [u8; 32],
    pub route_override: Option<String>,
    pub verified: bool,
    pub created_at: i64,
}

/// Decrypted history message passed strictly between `Vault` and `Screen` over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptedMessage {
    pub msg_id: [u8; 32],
    pub outgoing: bool,
    pub body: String,
    pub timestamp: i64,
    pub status: DeliveryStatus,
}

/// Strict allowlist of requests accepted by the isolated `Vault` process (Bus 1 + Bus 2).
/// `Vault` never returns raw secret keys and never signs arbitrary caller-supplied bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultRequest {
    Links(links::Action),
    Status,
    /// Empty username selects the original, unnumbered vault for login only.
    SelectProfile { username: String, signup: bool },
    CreateVault {
        passphrase: Vec<u8>,
        keyfile: Option<Vec<u8>>,
        enable_totp: bool,
    },
    UnlockVault {
        passphrase: Vec<u8>,
        keyfile: Option<Vec<u8>>,
        totp_code: Option<u32>,
        unix_secs: u64,
    },
    LockVault,
    SignInvite {
        destination: String,
        nickname_hint: Option<String>,
        route_override: Option<String>,
    },
    SignMemberAddition {
        conversation_id: String,
        new_member: PeerEndpoint,
        member_binding_sig: [u8; 64],
        added_at: i64,
    },
    RatchetEncrypt {
        peer_id: String,
        peer: PeerIdentity,
        conversation_id: String,
        timestamp: i64,
        plaintext: Vec<u8>,
    },
    RatchetDecrypt {
        peer_id: String,
        peer: PeerIdentity,
        conversation_id: String,
        timestamp: i64,
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },
    SealGroupMessage {
        conversation_id: String,
        timestamp: i64,
        recipient_x25519_publics: Vec<[u8; 32]>,
        plaintext: Vec<u8>,
    },
    OpenGroupMessage {
        conversation_id: String,
        timestamp: i64,
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
        allowed_senders: Vec<PeerIdentity>,
    },
    StoreInboundCiphertext {
        msg_id: [u8; 32],
        conversation_id: String,
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
        timestamp: i64,
    },
    ListMessageDigests {
        conversation_id: String,
        offset: u32,
        limit: u32,
    },
    UpdateDeliveryStatus {
        msg_id: [u8; 32],
        destination: String,
        status: DeliveryStatus,
        increment_attempts: bool,
        updated_at: i64,
    },
    Shutdown,
    SignKeyBinding {
        destination: String,
    },
    SaveContact(DecryptedContact),
    ListContacts,
    SendDirectMessage {
        peer_id: String,
        peer: PeerIdentity,
        destination: String,
        route_override: Option<String>,
        conversation_id: String,
        timestamp: i64,
        plaintext: Vec<u8>,
    },
    ListMessages {
        conversation_id: String,
        peer_id: Option<String>,
        peer: Option<PeerIdentity>,
        limit: u32,
    },
    ListPendingOutbox,
    GetAuthorizedPeers,
    GetTransportDestination,
    StoreTransportDestination {
        local_destination: String,
        sam_private_key: Vec<u8>,
    },
}

impl VaultRequest {
    fn is_allowed_for_network(&self) -> bool {
        matches!(
            self,
            Self::Status
                | Self::Links(links::Action::Session(_) | links::Action::Receive(..) | links::Action::Next | links::Action::Delivered(..))
                | Self::StoreInboundCiphertext { .. }
                | Self::ListMessageDigests { .. }
                | Self::UpdateDeliveryStatus { .. }
                | Self::ListPendingOutbox
                | Self::GetAuthorizedPeers
                | Self::GetTransportDestination
                | Self::StoreTransportDestination { .. }
                | Self::Shutdown
        )
    }

    fn is_network_only(&self) -> bool {
        matches!(
            self,
            Self::GetTransportDestination | Self::StoreTransportDestination { .. }
                | Self::Links(links::Action::Session(_) | links::Action::Receive(..) | links::Action::Next | links::Action::Delivered(..))
        )
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut w = BinWriter::new();
        match self {
            Self::Links(action) => { w.u8(25); action.encode(&mut w)?; }
            Self::Status => w.u8(1),
            Self::SelectProfile { username, signup } => {
                w.u8(24);
                w.str(username, 128)?;
                w.bool(*signup);
            }
            Self::CreateVault {
                passphrase,
                keyfile,
                enable_totp,
            } => {
                w.u8(2);
                w.bytes(passphrase, MAX_PASS_BYTES)?;
                w.opt_bytes(keyfile.as_deref(), MAX_KEYFILE_BYTES)?;
                w.bool(*enable_totp);
            }
            Self::UnlockVault {
                passphrase,
                keyfile,
                totp_code,
                unix_secs,
            } => {
                w.u8(3);
                w.bytes(passphrase, MAX_PASS_BYTES)?;
                w.opt_bytes(keyfile.as_deref(), MAX_KEYFILE_BYTES)?;
                w.opt_u32(*totp_code);
                w.u64(*unix_secs);
            }
            Self::LockVault => w.u8(4),
            Self::SignInvite {
                destination,
                nickname_hint,
                route_override,
            } => {
                w.u8(5);
                w.str(destination, 1_024)?;
                w.opt_str(nickname_hint.as_deref(), 256)?;
                w.opt_str(route_override.as_deref(), 256)?;
            }
            Self::SignMemberAddition {
                conversation_id,
                new_member,
                member_binding_sig,
                added_at,
            } => {
                w.u8(6);
                w.str(conversation_id, 128)?;
                w.peer_endpoint(new_member)?;
                w.fixed(member_binding_sig);
                w.i64(*added_at);
            }
            Self::RatchetEncrypt {
                peer_id,
                peer,
                conversation_id,
                timestamp,
                plaintext,
            } => {
                w.u8(7);
                w.str(peer_id, 256)?;
                w.peer_identity(peer);
                w.str(conversation_id, 128)?;
                w.i64(*timestamp);
                w.bytes(plaintext, MAX_IPC_FRAME_BYTES)?;
            }
            Self::RatchetDecrypt {
                peer_id,
                peer,
                conversation_id,
                timestamp,
                nonce,
                ciphertext,
            } => {
                w.u8(8);
                w.str(peer_id, 256)?;
                w.peer_identity(peer);
                w.str(conversation_id, 128)?;
                w.i64(*timestamp);
                w.fixed(nonce);
                w.bytes(ciphertext, MAX_IPC_FRAME_BYTES)?;
            }
            Self::SealGroupMessage {
                conversation_id,
                timestamp,
                recipient_x25519_publics,
                plaintext,
            } => {
                w.u8(9);
                w.str(conversation_id, 128)?;
                w.i64(*timestamp);
                w.keys32(recipient_x25519_publics, MAX_RECIPIENTS_IPC)?;
                w.bytes(plaintext, MAX_IPC_FRAME_BYTES)?;
            }
            Self::OpenGroupMessage {
                conversation_id,
                timestamp,
                nonce,
                ciphertext,
                allowed_senders,
            } => {
                w.u8(10);
                w.str(conversation_id, 128)?;
                w.i64(*timestamp);
                w.fixed(nonce);
                w.bytes(ciphertext, MAX_IPC_FRAME_BYTES)?;
                if allowed_senders.len() > MAX_RECIPIENTS_IPC {
                    return Err(invalid_data("too many allowed senders"));
                }
                w.u32(allowed_senders.len() as u32);
                for sender in allowed_senders {
                    w.peer_identity(sender);
                }
            }
            Self::StoreInboundCiphertext {
                msg_id,
                conversation_id,
                nonce,
                ciphertext,
                timestamp,
            } => {
                w.u8(11);
                w.fixed(msg_id);
                w.str(conversation_id, 128)?;
                w.fixed(nonce);
                w.bytes(ciphertext, MAX_IPC_FRAME_BYTES)?;
                w.i64(*timestamp);
            }
            Self::ListMessageDigests {
                conversation_id,
                offset,
                limit,
            } => {
                w.u8(12);
                w.str(conversation_id, 128)?;
                w.u32(*offset);
                w.u32(*limit);
            }
            Self::UpdateDeliveryStatus {
                msg_id,
                destination,
                status,
                increment_attempts,
                updated_at,
            } => {
                w.u8(13);
                w.fixed(msg_id);
                w.str(destination, 1_024)?;
                w.u8(status.as_i64() as u8);
                w.bool(*increment_attempts);
                w.i64(*updated_at);
            }
            Self::Shutdown => w.u8(14),
            Self::SignKeyBinding { destination } => {
                w.u8(15);
                w.str(destination, 1_024)?;
            }
            Self::SaveContact(c) => {
                w.u8(16);
                w.str(&c.id, 256)?;
                w.str(&c.nickname, 256)?;
                w.str(&c.destination, 1_024)?;
                w.fixed(&c.signing_public);
                w.fixed(&c.x25519_public);
                w.opt_str(c.route_override.as_deref(), 256)?;
                w.bool(c.verified);
                w.i64(c.created_at);
            }
            Self::ListContacts => w.u8(17),
            Self::SendDirectMessage {
                peer_id,
                peer,
                destination,
                route_override,
                conversation_id,
                timestamp,
                plaintext,
            } => {
                w.u8(18);
                w.str(peer_id, 256)?;
                w.peer_identity(peer);
                w.str(destination, 1_024)?;
                w.opt_str(route_override.as_deref(), 256)?;
                w.str(conversation_id, 128)?;
                w.i64(*timestamp);
                w.bytes(plaintext, 16_000)?;
            }
            Self::ListMessages {
                conversation_id,
                peer_id,
                peer,
                limit,
            } => {
                w.u8(19);
                w.str(conversation_id, 128)?;
                w.opt_str(peer_id.as_deref(), 256)?;
                match peer {
                    Some(p) => {
                        w.u8(1);
                        w.peer_identity(p);
                    }
                    None => w.u8(0),
                }
                w.u32(*limit);
            }
            Self::ListPendingOutbox => w.u8(20),
            Self::GetAuthorizedPeers => w.u8(21),
            Self::GetTransportDestination => w.u8(22),
            Self::StoreTransportDestination {
                local_destination,
                sam_private_key,
            } => {
                w.u8(23);
                w.str(local_destination, 1_024)?;
                w.bytes(sam_private_key, MAX_SAM_KEY_BYTES)?;
            }
        }
        Ok(w.finish())
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut r = BinReader::new(bytes);
        let tag = r.u8()?;
        let req = match tag {
            25 => Self::Links(links::Action::decode(&mut r)?),
            1 => Self::Status,
            24 => Self::SelectProfile {
                username: r.str(128)?,
                signup: r.bool()?,
            },
            2 => Self::CreateVault {
                passphrase: r.bytes(MAX_PASS_BYTES)?,
                keyfile: r.opt_bytes(MAX_KEYFILE_BYTES)?,
                enable_totp: r.bool()?,
            },
            3 => Self::UnlockVault {
                passphrase: r.bytes(MAX_PASS_BYTES)?,
                keyfile: r.opt_bytes(MAX_KEYFILE_BYTES)?,
                totp_code: r.opt_u32()?,
                unix_secs: r.u64()?,
            },
            4 => Self::LockVault,
            5 => Self::SignInvite {
                destination: r.str(1_024)?,
                nickname_hint: r.opt_str(256)?,
                route_override: r.opt_str(256)?,
            },
            6 => Self::SignMemberAddition {
                conversation_id: r.str(128)?,
                new_member: r.peer_endpoint()?,
                member_binding_sig: r.fixed::<64>()?,
                added_at: r.i64()?,
            },
            7 => Self::RatchetEncrypt {
                peer_id: r.str(256)?,
                peer: r.peer_identity()?,
                conversation_id: r.str(128)?,
                timestamp: r.i64()?,
                plaintext: r.bytes(MAX_IPC_FRAME_BYTES)?,
            },
            8 => Self::RatchetDecrypt {
                peer_id: r.str(256)?,
                peer: r.peer_identity()?,
                conversation_id: r.str(128)?,
                timestamp: r.i64()?,
                nonce: r.fixed::<12>()?,
                ciphertext: r.bytes(MAX_IPC_FRAME_BYTES)?,
            },
            9 => Self::SealGroupMessage {
                conversation_id: r.str(128)?,
                timestamp: r.i64()?,
                recipient_x25519_publics: r.keys32(MAX_RECIPIENTS_IPC)?,
                plaintext: r.bytes(MAX_IPC_FRAME_BYTES)?,
            },
            10 => {
                let conversation_id = r.str(128)?;
                let timestamp = r.i64()?;
                let nonce = r.fixed::<12>()?;
                let ciphertext = r.bytes(MAX_IPC_FRAME_BYTES)?;
                let count = r.u32()? as usize;
                if count > MAX_RECIPIENTS_IPC {
                    return Err(invalid_data("too many allowed senders"));
                }
                let mut allowed_senders = Vec::with_capacity(count);
                for _ in 0..count {
                    allowed_senders.push(r.peer_identity()?);
                }
                Self::OpenGroupMessage {
                    conversation_id,
                    timestamp,
                    nonce,
                    ciphertext,
                    allowed_senders,
                }
            }
            11 => Self::StoreInboundCiphertext {
                msg_id: r.fixed::<32>()?,
                conversation_id: r.str(128)?,
                nonce: r.fixed::<12>()?,
                ciphertext: r.bytes(MAX_IPC_FRAME_BYTES)?,
                timestamp: r.i64()?,
            },
            12 => Self::ListMessageDigests {
                conversation_id: r.str(128)?,
                offset: r.u32()?,
                limit: r.u32()?,
            },
            13 => {
                let msg_id = r.fixed::<32>()?;
                let destination = r.str(1_024)?;
                let status = DeliveryStatus::from_i64(i64::from(r.u8()?))
                    .map_err(|_| invalid_data("invalid delivery status"))?;
                let increment_attempts = r.bool()?;
                let updated_at = r.i64()?;
                Self::UpdateDeliveryStatus {
                    msg_id,
                    destination,
                    status,
                    increment_attempts,
                    updated_at,
                }
            }
            14 => Self::Shutdown,
            15 => Self::SignKeyBinding {
                destination: r.str(1_024)?,
            },
            16 => Self::SaveContact(DecryptedContact {
                id: r.str(256)?,
                nickname: r.str(256)?,
                destination: r.str(1_024)?,
                signing_public: r.fixed::<32>()?,
                x25519_public: r.fixed::<32>()?,
                route_override: r.opt_str(256)?,
                verified: r.bool()?,
                created_at: r.i64()?,
            }),
            17 => Self::ListContacts,
            18 => Self::SendDirectMessage {
                peer_id: r.str(256)?,
                peer: r.peer_identity()?,
                destination: r.str(1_024)?,
                route_override: r.opt_str(256)?,
                conversation_id: r.str(128)?,
                timestamp: r.i64()?,
                plaintext: r.bytes(16_000)?,
            },
            19 => {
                let conversation_id = r.str(128)?;
                let peer_id = r.opt_str(256)?;
                let peer = if r.bool()? {
                    Some(r.peer_identity()?)
                } else {
                    None
                };
                let limit = r.u32()?;
                Self::ListMessages {
                    conversation_id,
                    peer_id,
                    peer,
                    limit,
                }
            }
            20 => Self::ListPendingOutbox,
            21 => Self::GetAuthorizedPeers,
            22 => Self::GetTransportDestination,
            23 => Self::StoreTransportDestination {
                local_destination: r.str(1_024)?,
                sam_private_key: r.bytes(MAX_SAM_KEY_BYTES)?,
            },
            _ => return Err(invalid_data("unknown vault request tag")),
        };
        r.expect_eof()?;
        Ok(req)
    }
}

/// Responses emitted by the isolated `Vault` process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultResponse {
    LinkPacket { destination: String, packet: Vec<u8> },
    LinkStatus {
        connected: bool,
        requests: Vec<String>,
        waiting: Vec<[u8; 32]>,
        requests_full: bool,
    },
    Ok,
    Status {
        has_vault: bool,
        unlocked: bool,
        signing_public: Option<[u8; 32]>,
        x25519_public: Option<[u8; 32]>,
        local_destination: Option<String>,
        failed_attempts: u32,
    },
    VaultIdentity {
        signing_public: [u8; 32],
        x25519_public: [u8; 32],
        totp_enabled: bool,
        totp_setup_secret: Option<[u8; 32]>,
    },
    SignedInviteUri(String),
    SignedMemberAdd(SignedMemberAddition),
    SealedWire {
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },
    Plaintext(Vec<u8>),
    Digests {
        digests: Vec<[u8; 32]>,
        total: u32,
        has_more: bool,
    },
    Error(String),
    KeyBindingSig([u8; 64]),
    Contacts(Vec<DecryptedContact>),
    MessageSaved {
        msg_id: [u8; 32],
        status: DeliveryStatus,
    },
    Messages(Vec<DecryptedMessage>),
    PendingOutbox(Vec<PendingOutboxEntry>),
    AuthorizedPeers(Vec<PeerEndpoint>),
    TransportDestination {
        local_destination: Option<String>,
        sam_private_key: Option<Vec<u8>>,
    },
}

impl VaultResponse {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut w = BinWriter::new();
        match self {
            Self::LinkPacket { destination, packet } => {
                w.u8(17);
                w.str(destination, 1024)?;
                w.bytes(packet, 8192)?;
            }
            Self::LinkStatus { connected, requests, waiting, requests_full } => {
                w.u8(18);
                w.bool(*connected);
                if requests.len() > 12 { return Err(invalid_data("too many requests")); }
                w.u8(requests.len() as u8);
                for uri in requests { w.str(uri,4096)?; }
                w.keys32(waiting, 32)?;
                w.bool(*requests_full);
            }
            Self::Ok => w.u8(1),
            Self::Status {
                has_vault,
                unlocked,
                signing_public,
                x25519_public,
                local_destination,
                failed_attempts,
            } => {
                w.u8(2);
                w.bool(*has_vault);
                w.bool(*unlocked);
                w.opt_fixed32(signing_public.as_ref());
                w.opt_fixed32(x25519_public.as_ref());
                w.opt_str(local_destination.as_deref(), 1_024)?;
                w.u32(*failed_attempts);
            }
            Self::VaultIdentity {
                signing_public,
                x25519_public,
                totp_enabled,
                totp_setup_secret,
            } => {
                w.u8(3);
                w.fixed(signing_public);
                w.fixed(x25519_public);
                w.bool(*totp_enabled);
                w.opt_fixed32(totp_setup_secret.as_ref());
            }
            Self::SignedInviteUri(uri) => {
                w.u8(4);
                w.str(uri, 4_096)?;
            }
            Self::SignedMemberAdd(cert) => {
                w.u8(5);
                w.str(&cert.conversation_id, 128)?;
                w.peer_endpoint(&cert.new_member)?;
                w.fixed(&cert.member_sig_hi);
                w.fixed(&cert.member_sig_lo);
                w.fixed(&cert.added_by_signing);
                w.i64(cert.added_at);
                w.fixed(&cert.signature_hi);
                w.fixed(&cert.signature_lo);
            }
            Self::SealedWire { nonce, ciphertext } => {
                w.u8(6);
                w.fixed(nonce);
                w.bytes(ciphertext, MAX_IPC_FRAME_BYTES)?;
            }
            Self::Plaintext(bytes) => {
                w.u8(7);
                w.bytes(bytes, MAX_IPC_FRAME_BYTES)?;
            }
            Self::Digests {
                digests,
                total,
                has_more,
            } => {
                w.u8(8);
                w.keys32(digests, MAX_DIGESTS_IPC)?;
                w.u32(*total);
                w.bool(*has_more);
            }
            Self::Error(msg) => {
                w.u8(9);
                w.str(msg, 1_024)?;
            }
            Self::KeyBindingSig(sig) => {
                w.u8(10);
                w.fixed(sig);
            }
            Self::Contacts(list) => {
                if list.len() > MAX_CONTACTS_IPC {
                    return Err(invalid_data("too many contacts in IPC response"));
                }
                w.u8(11);
                w.u32(list.len() as u32);
                for c in list {
                    w.str(&c.id, 256)?;
                    w.str(&c.nickname, 256)?;
                    w.str(&c.destination, 1_024)?;
                    w.fixed(&c.signing_public);
                    w.fixed(&c.x25519_public);
                    w.opt_str(c.route_override.as_deref(), 256)?;
                    w.bool(c.verified);
                    w.i64(c.created_at);
                }
            }
            Self::MessageSaved { msg_id, status } => {
                w.u8(12);
                w.fixed(msg_id);
                w.u8(status.as_i64() as u8);
            }
            Self::Messages(list) => {
                if list.len() > MAX_MESSAGES_IPC {
                    return Err(invalid_data("too many messages in IPC response"));
                }
                w.u8(13);
                w.u32(list.len() as u32);
                for m in list {
                    w.fixed(&m.msg_id);
                    w.bool(m.outgoing);
                    w.str(&m.body, 16_000)?;
                    w.i64(m.timestamp);
                    w.u8(m.status.as_i64() as u8);
                }
            }
            Self::PendingOutbox(list) => {
                if list.len() > MAX_OUTBOX_IPC {
                    return Err(invalid_data("too many outbox entries in IPC response"));
                }
                w.u8(14);
                w.u32(list.len() as u32);
                for e in list {
                    w.fixed(&e.msg_id);
                    w.str(&e.conversation_id, 128)?;
                    w.str(&e.destination, 1_024)?;
                    w.opt_str(e.route_override.as_deref(), 256)?;
                    w.bytes(&e.packet_blob, 20_000)?;
                    w.u8(e.status.as_i64() as u8);
                    w.u32(e.attempts);
                    w.i64(e.updated_at);
                }
            }
            Self::AuthorizedPeers(peers) => {
                if peers.len() > MAX_CONTACTS_IPC {
                    return Err(invalid_data("too many authorized peers in IPC response"));
                }
                w.u8(15);
                w.u32(peers.len() as u32);
                for p in peers {
                    w.peer_endpoint(p)?;
                }
            }
            Self::TransportDestination {
                local_destination,
                sam_private_key,
            } => {
                w.u8(16);
                w.opt_str(local_destination.as_deref(), 1_024)?;
                w.opt_bytes(sam_private_key.as_deref(), MAX_SAM_KEY_BYTES)?;
            }
        }
        Ok(w.finish())
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut r = BinReader::new(bytes);
        let tag = r.u8()?;
        let resp = match tag {
            17 => Self::LinkPacket { destination: r.str(1024)?, packet: r.bytes(8192)? },
            18 => {
                let connected = r.bool()?;
                let count = r.u8()?;
                if count > 12 { return Err(invalid_data("too many requests")); }
                let mut requests = Vec::new();
                for _ in 0..count { requests.push(r.str(4096)?); }
                let waiting = r.keys32(32)?;
                let requests_full = r.bool()?;
                Self::LinkStatus { connected, requests, waiting, requests_full }
            },
            1 => Self::Ok,
            2 => Self::Status {
                has_vault: r.bool()?,
                unlocked: r.bool()?,
                signing_public: r.opt_fixed32()?,
                x25519_public: r.opt_fixed32()?,
                local_destination: r.opt_str(1_024)?,
                failed_attempts: r.u32()?,
            },
            3 => Self::VaultIdentity {
                signing_public: r.fixed::<32>()?,
                x25519_public: r.fixed::<32>()?,
                totp_enabled: r.bool()?,
                totp_setup_secret: r.opt_fixed32()?,
            },
            4 => Self::SignedInviteUri(r.str(4_096)?),
            5 => Self::SignedMemberAdd(SignedMemberAddition {
                conversation_id: r.str(128)?,
                new_member: r.peer_endpoint()?,
                member_sig_hi: r.fixed::<32>()?,
                member_sig_lo: r.fixed::<32>()?,
                added_by_signing: r.fixed::<32>()?,
                added_at: r.i64()?,
                signature_hi: r.fixed::<32>()?,
                signature_lo: r.fixed::<32>()?,
            }),
            6 => Self::SealedWire {
                nonce: r.fixed::<12>()?,
                ciphertext: r.bytes(MAX_IPC_FRAME_BYTES)?,
            },
            7 => Self::Plaintext(r.bytes(MAX_IPC_FRAME_BYTES)?),
            8 => Self::Digests {
                digests: r.keys32(MAX_DIGESTS_IPC)?,
                total: r.u32()?,
                has_more: r.bool()?,
            },
            9 => Self::Error(r.str(1_024)?),
            10 => Self::KeyBindingSig(r.fixed::<64>()?),
            11 => {
                let count = r.u32()? as usize;
                if count > MAX_CONTACTS_IPC {
                    return Err(invalid_data("too many contacts in IPC response"));
                }
                let mut list = Vec::with_capacity(count);
                for _ in 0..count {
                    list.push(DecryptedContact {
                        id: r.str(256)?,
                        nickname: r.str(256)?,
                        destination: r.str(1_024)?,
                        signing_public: r.fixed::<32>()?,
                        x25519_public: r.fixed::<32>()?,
                        route_override: r.opt_str(256)?,
                        verified: r.bool()?,
                        created_at: r.i64()?,
                    });
                }
                Self::Contacts(list)
            }
            12 => Self::MessageSaved {
                msg_id: r.fixed::<32>()?,
                status: DeliveryStatus::from_i64(i64::from(r.u8()?))
                    .map_err(|_| invalid_data("invalid delivery status"))?,
            },
            13 => {
                let count = r.u32()? as usize;
                if count > MAX_MESSAGES_IPC {
                    return Err(invalid_data("too many messages in IPC response"));
                }
                let mut list = Vec::with_capacity(count);
                for _ in 0..count {
                    list.push(DecryptedMessage {
                        msg_id: r.fixed::<32>()?,
                        outgoing: r.bool()?,
                        body: r.str(16_000)?,
                        timestamp: r.i64()?,
                        status: DeliveryStatus::from_i64(i64::from(r.u8()?))
                            .map_err(|_| invalid_data("invalid delivery status"))?,
                    });
                }
                Self::Messages(list)
            }
            14 => {
                let count = r.u32()? as usize;
                if count > MAX_OUTBOX_IPC {
                    return Err(invalid_data("too many outbox entries in IPC response"));
                }
                let mut list = Vec::with_capacity(count);
                for _ in 0..count {
                    list.push(PendingOutboxEntry {
                        msg_id: r.fixed::<32>()?,
                        conversation_id: r.str(128)?,
                        destination: r.str(1_024)?,
                        route_override: r.opt_str(256)?,
                        packet_blob: r.bytes(20_000)?,
                        status: DeliveryStatus::from_i64(i64::from(r.u8()?))
                            .map_err(|_| invalid_data("invalid delivery status"))?,
                        attempts: r.u32()?,
                        updated_at: r.i64()?,
                    });
                }
                Self::PendingOutbox(list)
            }
            15 => {
                let count = r.u32()? as usize;
                if count > MAX_CONTACTS_IPC {
                    return Err(invalid_data("too many authorized peers in IPC response"));
                }
                let mut list = Vec::with_capacity(count);
                for _ in 0..count {
                    list.push(r.peer_endpoint()?);
                }
                Self::AuthorizedPeers(list)
            }
            16 => Self::TransportDestination {
                local_destination: r.opt_str(1_024)?,
                sam_private_key: r.opt_bytes(MAX_SAM_KEY_BYTES)?,
            },
            _ => return Err(invalid_data("unknown vault response tag")),
        };
        r.expect_eof()?;
        Ok(resp)
    }
}

/// Control messages carried strictly on the small `Launcher <-> Screen` pipe.
/// `Launcher` never relays messages between `Screen`, `Network`, and `Vault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMessage {
    OpenInvite(String),
    ShowTamperPrompt { reason: String, keys_wiped: bool },
    OwnerDecision(TamperDecision),
    IntegrityAlert { detail: String },
    ScreenClosing,
    Shutdown,
}

impl ControlMessage {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut w = BinWriter::new();
        match self {
            Self::ShowTamperPrompt { reason, keys_wiped } => {
                w.u8(1);
                w.str(reason, 2_048)?;
                w.bool(*keys_wiped);
            }
            Self::OwnerDecision(decision) => {
                w.u8(2);
                w.u8(match decision {
                    TamperDecision::KeepEncryptedFilesLocked => 0,
                    TamperDecision::ConfirmEmergencyWipe => 1,
                });
            }
            Self::IntegrityAlert { detail } => {
                w.u8(3);
                w.str(detail, 2_048)?;
            }
            Self::OpenInvite(uri) => { w.u8(6); w.str(uri, 4096)?; }
            Self::ScreenClosing => w.u8(4),
            Self::Shutdown => w.u8(5),
        }
        Ok(w.finish())
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut r = BinReader::new(bytes);
        let tag = r.u8()?;
        let msg = match tag {
            1 => Self::ShowTamperPrompt {
                reason: r.str(2_048)?,
                keys_wiped: r.bool()?,
            },
            2 => Self::OwnerDecision(match r.u8()? {
                0 => TamperDecision::KeepEncryptedFilesLocked,
                1 => TamperDecision::ConfirmEmergencyWipe,
                _ => return Err(invalid_data("invalid tamper decision")),
            }),
            3 => Self::IntegrityAlert {
                detail: r.str(2_048)?,
            },
            6 => Self::OpenInvite(r.str(4096)?),
            4 => Self::ScreenClosing,
            5 => Self::Shutdown,
            _ => return Err(invalid_data("unknown control message tag")),
        };
        r.expect_eof()?;
        Ok(msg)
    }
}

/// Isolated Bus 1 + Bus 2 service executed inside the `Vault` child process.
/// Enforces caller-scoped allowlists and never exposes secret keys or arbitrary signing.
pub struct VaultService {
    root: Option<PathBuf>,
    last_live_session: Option<Instant>,
    session_started: bool,
    enclave: VaultEnclave,
    store: Option<LocalStore>,
    header_path: Option<PathBuf>,
    header: Option<VaultHeader>,
}

impl VaultService {
    pub fn new(
        tarpit: TarpitPolicy,
        store: Option<LocalStore>,
        header_path: Option<PathBuf>,
    ) -> Self {
        let header = header_path.as_deref().and_then(load_vault_header);
        Self {
            root: header_path.as_ref().and_then(|p| p.parent()).map(Path::to_owned),
            last_live_session: None,
            session_started: false,
            enclave: VaultEnclave::new(tarpit),
            store,
            header_path,
            header,
        }
    }

    // Resolve names only inside Vault. Never accept paths from Screen. Once keys have
    // been used, the network process belongs to this identity until the app exits.
    fn select_profile(&mut self, username: &str, signup: bool) -> Result<(), String> {
        if self.session_started || self.enclave.is_unlocked() {
            return Err("Reopen Oort to use a different account.".into());
        }
        let root = self.root.as_ref().ok_or("Oort can't find your local storage folder.")?;
        let name = username.trim();
        if name.chars().count() > 32 || name.chars().any(char::is_control) {
            return Err("Choose a username of up to 32 characters.".into());
        }
        let dir = if name.is_empty() {
            if signup {
                return Err("Choose a username first.".into());
            }
            root.clone()
        } else {
            let key = blake3::hash(name.to_lowercase().as_bytes()).to_hex();
            root.join(format!("profile-{key}"))
        };
        if dir.is_symlink() {
            return Err("Oort needs a local profile folder.".into());
        }
        let path = dir.join(VAULT_HEADER_FILENAME);
        let database = dir.join("oort.sqlite");
        if path.is_symlink() || database.is_symlink() {
            return Err("Oort can't open linked profile files.".into());
        }
        if signup && path.exists() {
            return Err("That username is already on this device. Log in or choose another.".into());
        }
        if !signup && !path.exists() {
            return Err(if name.is_empty() {
                "No original account found. Enter your username or choose Sign up."
            } else {
                "No account with that username on this device. Check the name or choose Sign up."
            }.into());
        }
        let header = if signup {
            None
        } else {
            Some(load_vault_header(&path).ok_or("Oort couldn't read this account. Your files are unchanged.")?)
        };
        let store = LocalStore::open_at(&database)
            .map_err(|e| format!("Couldn't open local chat storage: {e}"))?;
        self.store = Some(store);
        self.header_path = Some(path);
        self.header = header;
        Ok(())
    }

    fn persist_ratchet(&self, peer_id: &str) -> Result<(), String> {
        let Some(store) = self.store.as_ref() else {
            return Ok(());
        };
        let sealed = self
            .enclave
            .export_peer_ratchet(peer_id)
            .map_err(|err| err.to_string())?;
        store
            .upsert_ratchet(&RatchetRecord {
                peer_id: peer_id.to_owned(),
                nonce: sealed.nonce,
                ciphertext: sealed.ciphertext,
                updated_at: unix_now_secs() as i64,
            })
            .map_err(|err| err.to_string())
    }

    fn load_decrypted_contacts(&self) -> Result<Vec<DecryptedContact>, String> {
        let Some(store) = self.store.as_ref() else {
            return Err("local store unavailable".to_owned());
        };
        let rows = store.list_contacts().map_err(|err| err.to_string())?;
        let mut out = Vec::with_capacity(rows.len().min(MAX_CONTACTS_IPC));
        for row in rows.into_iter().take(MAX_CONTACTS_IPC) {
            let plain = self
                .enclave
                .decrypt_contact(
                    &row.id,
                    row.verified,
                    row.created_at,
                    &SealedBox {
                        nonce: row.nonce,
                        ciphertext: row.ciphertext,
                    },
                )
                .map_err(|err| err.to_string())?;
            let payload = ContactPayload::decode(&plain).map_err(|err| err.to_string())?;
            out.push(DecryptedContact {
                id: row.id,
                nickname: payload.nickname,
                destination: payload.destination,
                signing_public: payload.signing_public,
                x25519_public: payload.x25519_public,
                route_override: payload.route_override,
                verified: row.verified,
                created_at: row.created_at,
            });
        }
        Ok(out)
    }

    /// Processes a single allowlisted `VaultRequest`.
    /// Returns `(response, keep_running)`.
    pub fn handle_request(
        &mut self,
        caller: VaultCaller,
        req: VaultRequest,
    ) -> (VaultResponse, bool) {
        if caller == VaultCaller::Network && !req.is_allowed_for_network() {
            return (
                VaultResponse::Error("request forbidden for network role".to_owned()),
                true,
            );
        }
        if caller != VaultCaller::Network && req.is_network_only() {
            return (
                VaultResponse::Error("request forbidden for screen role".to_owned()),
                true,
            );
        }

        match req {
            VaultRequest::Links(action) => (self.link_action(action).unwrap_or_else(VaultResponse::Error), true),
            VaultRequest::SelectProfile { username, signup } => {
                let response = match self.select_profile(&username, signup) {
                    Ok(()) => VaultResponse::Ok,
                    Err(message) => VaultResponse::Error(message),
                };
                (response, true)
            }
            VaultRequest::Status => {
                let has_vault =
                    self.header.is_some() || self.header_path.as_ref().is_some_and(|p| p.exists());
                let has_vault = has_vault || (caller == VaultCaller::Screen &&
                    self.root.as_ref().is_some_and(|root| {
                        fs::read_dir(root).is_ok_and(|entries| entries.flatten().any(|entry| {
                            entry.file_name().to_string_lossy().starts_with("profile-")
                                && entry.path().join(VAULT_HEADER_FILENAME).is_file()
                        }))
                    }));
                let unlocked = self.enclave.is_unlocked();
                let signing_public = self.enclave.signing_public_key().ok();
                let x25519_public = self.enclave.x25519_public_key().ok();
                let local_destination = self
                    .store
                    .as_ref()
                    .and_then(|s| s.get_transport_destination().ok().flatten())
                    .map(|r| r.local_destination);
                (
                    VaultResponse::Status {
                        has_vault,
                        unlocked,
                        signing_public,
                        x25519_public,
                        local_destination,
                        failed_attempts: self.enclave.failed_attempts(),
                    },
                    true,
                )
            }
            VaultRequest::CreateVault {
                mut passphrase,
                mut keyfile,
                enable_totp,
            } => {
                let already_exists =
                    self.header.is_some() || self.header_path.as_ref().is_some_and(|p| p.exists());
                if already_exists {
                    securezero(&mut passphrase);
                    if let Some(ref mut kf) = keyfile {
                        securezero(kf);
                    }
                    return (
                        VaultResponse::Error(
                            "vault already exists; refusing to overwrite identity".to_owned(),
                        ),
                        true,
                    );
                }

                let res = self
                    .enclave
                    .create(&passphrase, keyfile.as_deref(), enable_totp);
                securezero(&mut passphrase);
                if let Some(ref mut kf) = keyfile {
                    securezero(kf);
                }
                match res {
                    Ok((header, totp_secret)) => {
                        if let Some(ref path) = self.header_path
                            && let Err(err) = save_vault_header_exclusive(path, &header)
                        {
                            self.enclave.zeroize_all();
                            return (
                                VaultResponse::Error(format!("failed to save vault header: {err}")),
                                true,
                            );
                        }
                        self.session_started = true;
                        self.header = Some(header);
                        let totp_setup_secret = totp_secret.as_ref().map(|s| *s.as_array());
                        drop(totp_secret);
                        let resp = match (
                            self.enclave.signing_public_key(),
                            self.enclave.x25519_public_key(),
                        ) {
                            (Ok(signing_public), Ok(x25519_public)) => {
                                VaultResponse::VaultIdentity {
                                    signing_public,
                                    x25519_public,
                                    totp_enabled: enable_totp,
                                    totp_setup_secret,
                                }
                            }
                            (Err(err), _) | (_, Err(err)) => VaultResponse::Error(err.to_string()),
                        };
                        (resp, true)
                    }
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::UnlockVault {
                mut passphrase,
                mut keyfile,
                totp_code,
                unix_secs,
            } => {
                let header = match self.header.as_ref() {
                    Some(h) => h.clone(),
                    None => {
                        securezero(&mut passphrase);
                        if let Some(ref mut kf) = keyfile {
                            securezero(kf);
                        }
                        return (
                            VaultResponse::Error("vault header not found".to_owned()),
                            true,
                        );
                    }
                };
                let res = self.enclave.unlock(
                    &header,
                    &passphrase,
                    keyfile.as_deref(),
                    totp_code,
                    unix_secs,
                );
                securezero(&mut passphrase);
                if let Some(ref mut kf) = keyfile {
                    securezero(kf);
                }
                match res {
                    Ok(()) => {
                        self.session_started = true;
                        if let Some(store) = self.store.as_ref()
                            && let Ok(ratchets) = store.list_ratchets()
                        {
                            for rec in ratchets {
                                let _ = self.enclave.import_peer_ratchet(
                                    &rec.peer_id,
                                    &SealedBox {
                                        nonce: rec.nonce,
                                        ciphertext: rec.ciphertext,
                                    },
                                );
                            }
                        }
                        match (
                            self.enclave.signing_public_key(),
                            self.enclave.x25519_public_key(),
                        ) {
                            (Ok(signing_public), Ok(x25519_public)) => (
                                VaultResponse::VaultIdentity {
                                    signing_public,
                                    x25519_public,
                                    totp_enabled: header.require_totp,
                                    totp_setup_secret: None,
                                },
                                true,
                            ),
                            (Err(err), _) | (_, Err(err)) => {
                                (VaultResponse::Error(err.to_string()), true)
                            }
                        }
                    }
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::LockVault => {
                self.enclave.lock();
                (VaultResponse::Ok, true)
            }
            VaultRequest::SignInvite {
                destination,
                nickname_hint,
                route_override,
            } => {
                if let Err(err) = resolve_route(&destination, route_override.as_deref(), true) {
                    return (VaultResponse::Error(err.to_string()), true);
                }
                let (signing_public, x25519_public) = match (
                    self.enclave.signing_public_key(),
                    self.enclave.x25519_public_key(),
                ) {
                    (Ok(s), Ok(x)) => (s, x),
                    (Err(err), _) | (_, Err(err)) => {
                        return (VaultResponse::Error(err.to_string()), true);
                    }
                };
                let transcript = invite_signing_transcript(
                    &destination,
                    &signing_public,
                    &x25519_public,
                    nickname_hint.as_deref(),
                    route_override.as_deref(),
                );
                let sig = match self.enclave.sign(&transcript) {
                    Ok(sig) => sig,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };
                let resp = match FriendInvite::new_signed(
                    destination,
                    signing_public,
                    x25519_public,
                    nickname_hint,
                    route_override,
                    sig,
                )
                .and_then(|inv| inv.to_uri())
                {
                    Ok(uri) => VaultResponse::SignedInviteUri(uri),
                    Err(err) => VaultResponse::Error(err.to_string()),
                };
                (resp, true)
            }
            VaultRequest::SignKeyBinding { destination } => {
                if let Err(err) = resolve_route(&destination, None, true) {
                    return (VaultResponse::Error(err.to_string()), true);
                }
                let (signing_public, x25519_public) = match (
                    self.enclave.signing_public_key(),
                    self.enclave.x25519_public_key(),
                ) {
                    (Ok(s), Ok(x)) => (s, x),
                    (Err(err), _) | (_, Err(err)) => {
                        return (VaultResponse::Error(err.to_string()), true);
                    }
                };
                let transcript =
                    member_key_binding_transcript(&destination, &signing_public, &x25519_public);
                match self.enclave.sign(&transcript) {
                    Ok(sig) => (VaultResponse::KeyBindingSig(sig), true),
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::SignMemberAddition {
                conversation_id,
                new_member,
                member_binding_sig,
                added_at,
            } => {
                if let Err(err) = validate_conversation_id(&conversation_id) {
                    return (VaultResponse::Error(err.to_string()), true);
                }
                if let Err(err) = resolve_route(
                    &new_member.destination,
                    new_member.route_override.as_deref(),
                    true,
                ) {
                    return (VaultResponse::Error(err.to_string()), true);
                }
                let bind_tx = member_key_binding_transcript(
                    &new_member.destination,
                    &new_member.signing_public,
                    &new_member.x25519_public,
                );
                if !VaultEnclave::verify(&new_member.signing_public, &bind_tx, &member_binding_sig)
                {
                    return (
                        VaultResponse::Error(
                            "new member key-binding signature verification failed".to_owned(),
                        ),
                        true,
                    );
                }
                let added_by_signing = match self.enclave.signing_public_key() {
                    Ok(pk) => pk,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };
                let transcript = member_addition_signing_transcript(
                    &conversation_id,
                    &new_member,
                    &member_binding_sig,
                    &added_by_signing,
                    added_at,
                );
                match self.enclave.sign(&transcript) {
                    Ok(sig) => (
                        VaultResponse::SignedMemberAdd(SignedMemberAddition::from_signature(
                            conversation_id,
                            new_member,
                            member_binding_sig,
                            added_by_signing,
                            added_at,
                            sig,
                        )),
                        true,
                    ),
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::RatchetEncrypt {
                peer_id,
                peer,
                conversation_id,
                timestamp,
                mut plaintext,
            } => {
                let res = self.enclave.ratchet_encrypt(
                    &peer_id,
                    &peer,
                    &conversation_id,
                    timestamp,
                    &plaintext,
                );
                securezero(&mut plaintext);
                match res {
                    Ok(sealed) => {
                        if let Err(err) = self.persist_ratchet(&peer_id) {
                            return (VaultResponse::Error(err), true);
                        }
                        (
                            VaultResponse::SealedWire {
                                nonce: sealed.nonce,
                                ciphertext: sealed.ciphertext,
                            },
                            true,
                        )
                    }
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::RatchetDecrypt {
                peer_id,
                peer,
                conversation_id,
                timestamp,
                nonce,
                ciphertext,
            } => {
                let sealed = SealedPeerMessage { nonce, ciphertext };
                match self.enclave.ratchet_decrypt(
                    &peer_id,
                    &peer,
                    &conversation_id,
                    timestamp,
                    &sealed,
                ) {
                    Ok(plaintext) => {
                        if let Err(err) = self.persist_ratchet(&peer_id) {
                            return (VaultResponse::Error(err), true);
                        }
                        (VaultResponse::Plaintext(plaintext), true)
                    }
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::SealGroupMessage {
                conversation_id,
                timestamp,
                recipient_x25519_publics,
                mut plaintext,
            } => {
                let res = self.enclave.seal_for_peers(
                    &conversation_id,
                    timestamp,
                    &recipient_x25519_publics,
                    &plaintext,
                );
                securezero(&mut plaintext);
                match res {
                    Ok(sealed) => (
                        VaultResponse::SealedWire {
                            nonce: sealed.nonce,
                            ciphertext: sealed.ciphertext,
                        },
                        true,
                    ),
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::OpenGroupMessage {
                conversation_id,
                timestamp,
                nonce,
                ciphertext,
                allowed_senders,
            } => {
                let sealed = SealedPeerMessage { nonce, ciphertext };
                match self.enclave.open_from_peer(
                    &conversation_id,
                    timestamp,
                    &sealed,
                    &allowed_senders,
                ) {
                    Ok(opened) => (VaultResponse::Plaintext(opened.plaintext), true),
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::StoreInboundCiphertext {
                msg_id,
                conversation_id,
                nonce,
                ciphertext,
                timestamp,
            } => {
                let Some(store) = self.store.as_ref() else {
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                let rec = MessageRecord {
                    msg_id,
                    conversation_id,
                    nonce,
                    ciphertext,
                    timestamp,
                    status: DeliveryStatus::Delivered,
                };
                match store.insert_message(&rec) {
                    Ok(()) => (VaultResponse::Ok, true),
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::ListMessageDigests {
                conversation_id,
                offset,
                limit,
            } => {
                let Some(store) = self.store.as_ref() else {
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                let clamped = (limit as usize).clamp(1, MAX_DIGESTS_IPC);
                let off = offset as usize;
                match store.list_message_digests_page(&conversation_id, off, clamped) {
                    Ok((digests, total)) => {
                        let has_more = off.saturating_add(digests.len()) < total;
                        (
                            VaultResponse::Digests {
                                digests,
                                total: u32::try_from(total).unwrap_or(u32::MAX),
                                has_more,
                            },
                            true,
                        )
                    }
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::UpdateDeliveryStatus {
                msg_id,
                destination,
                status,
                increment_attempts,
                updated_at,
            } => {
                let dest_tag = self
                    .enclave
                    .outbox_destination_tag(&destination)
                    .unwrap_or_else(|_| fallback_outbox_tag(&destination));
                let Some(store) = self.store.as_mut() else {
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                match store.update_outbox_status(
                    &msg_id,
                    &dest_tag,
                    status,
                    increment_attempts,
                    updated_at,
                ) {
                    Ok(_) => (VaultResponse::Ok, true),
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::SaveContact(contact) => {
                let Some(store) = self.store.as_ref() else {
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                if let Err(err) = resolve_route(
                    &contact.destination,
                    contact.route_override.as_deref(),
                    true,
                ) {
                    return (VaultResponse::Error(err.to_string()), true);
                }
                let encoded = match (ContactPayload {
                    nickname: contact.nickname,
                    destination: contact.destination,
                    route_override: contact.route_override,
                    signing_public: contact.signing_public,
                    x25519_public: contact.x25519_public,
                })
                .encode()
                {
                    Ok(bytes) => bytes,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };
                let sealed = match self.enclave.encrypt_contact(
                    &contact.id,
                    contact.verified,
                    contact.created_at,
                    &encoded,
                ) {
                    Ok(s) => s,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };
                match store.upsert_contact(&ContactRecord {
                    id: contact.id,
                    nonce: sealed.nonce,
                    ciphertext: sealed.ciphertext,
                    verified: contact.verified,
                    created_at: contact.created_at,
                }) {
                    Ok(()) => (VaultResponse::Ok, true),
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::ListContacts => match self.load_decrypted_contacts() {
                Ok(list) => (VaultResponse::Contacts(list), true),
                Err(err) => (VaultResponse::Error(err), true),
            },
            VaultRequest::SendDirectMessage {
                peer_id,
                peer,
                destination,
                route_override,
                conversation_id,
                timestamp,
                mut plaintext,
            } => {
                let Some(store) = self.store.as_ref() else {
                    securezero(&mut plaintext);
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                if let Err(err) = resolve_route(&destination, route_override.as_deref(), true) {
                    securezero(&mut plaintext);
                    return (VaultResponse::Error(err.to_string()), true);
                }
                if let Err(err) = validate_conversation_id(&conversation_id) {
                    securezero(&mut plaintext);
                    return (VaultResponse::Error(err.to_string()), true);
                }

                let sealed_wire = match self.enclave.ratchet_encrypt(
                    &peer_id,
                    &peer,
                    &conversation_id,
                    timestamp,
                    &plaintext,
                ) {
                    Ok(s) => s,
                    Err(err) => {
                        securezero(&mut plaintext);
                        return (VaultResponse::Error(err.to_string()), true);
                    }
                };
                if let Err(err) = self.persist_ratchet(&peer_id) {
                    securezero(&mut plaintext);
                    return (VaultResponse::Error(err), true);
                }

                let msg_id = compute_message_id(
                    &conversation_id,
                    timestamp,
                    &sealed_wire.nonce,
                    &sealed_wire.ciphertext,
                );
                let wire_bytes = match (SyncWirePacket::EncryptedMessage {
                    conversation_id: conversation_id.clone(),
                    timestamp,
                    nonce: sealed_wire.nonce,
                    ciphertext: sealed_wire.ciphertext,
                })
                .encode()
                {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        securezero(&mut plaintext);
                        return (VaultResponse::Error(err.to_string()), true);
                    }
                };

                let stored_sealed = self.enclave.encrypt_stored_message(
                    &msg_id,
                    &conversation_id,
                    timestamp,
                    true,
                    &plaintext,
                );
                securezero(&mut plaintext);
                let stored_sealed = match stored_sealed {
                    Ok(s) => s,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };

                if let Err(err) = store.insert_message(&MessageRecord {
                    msg_id,
                    conversation_id: conversation_id.clone(),
                    nonce: stored_sealed.nonce,
                    ciphertext: stored_sealed.ciphertext,
                    timestamp,
                    status: DeliveryStatus::Saved,
                }) {
                    return (VaultResponse::Error(err.to_string()), true);
                }

                let dest_tag = match self.enclave.outbox_destination_tag(&destination) {
                    Ok(t) => t,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };
                let dest_plain = match (OutboxDestinationPayload {
                    destination,
                    route_override,
                })
                .encode()
                {
                    Ok(b) => b,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };
                let dest_sealed = match self.enclave.encrypt_outbox_destination(
                    &msg_id,
                    &conversation_id,
                    &dest_tag,
                    &dest_plain,
                ) {
                    Ok(s) => s,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };

                if let Err(err) = store.enqueue_outbox(&OutboxRecord {
                    msg_id,
                    conversation_id,
                    destination_tag: dest_tag,
                    dest_nonce: dest_sealed.nonce,
                    dest_ciphertext: dest_sealed.ciphertext,
                    nonce: sealed_wire.nonce,
                    packet_blob: wire_bytes,
                    status: DeliveryStatus::Saved,
                    attempts: 0,
                    queued_at: timestamp,
                    updated_at: timestamp,
                }) {
                    return (VaultResponse::Error(err.to_string()), true);
                }

                (
                    VaultResponse::MessageSaved {
                        msg_id,
                        status: DeliveryStatus::Saved,
                    },
                    true,
                )
            }
            VaultRequest::ListMessages {
                conversation_id,
                peer_id,
                peer,
                limit,
            } => {
                let Some(store) = self.store.as_ref() else {
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                let clamped = (limit as usize).clamp(1, MAX_MESSAGES_IPC);
                let rows = match store.list_messages(&conversation_id, clamped) {
                    Ok(r) => r,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };
                let mut out = Vec::with_capacity(rows.len());
                let mut approx_bytes = 64usize;
                for row in rows {
                    let stored_box = SealedBox {
                        nonce: row.nonce,
                        ciphertext: row.ciphertext.clone(),
                    };
                    let decoded = if let Ok((outgoing, plain)) =
                        self.enclave.decrypt_stored_message(
                            &row.msg_id,
                            &row.conversation_id,
                            row.timestamp,
                            &stored_box,
                        ) {
                        Some((outgoing, plain))
                    } else if let (Some(pid), Some(peer_id_keys)) =
                        (peer_id.as_deref(), peer.as_ref())
                    {
                        let wire = SealedPeerMessage {
                            nonce: row.nonce,
                            ciphertext: row.ciphertext,
                        };
                        match self.enclave.ratchet_decrypt(
                            pid,
                            peer_id_keys,
                            &row.conversation_id,
                            row.timestamp,
                            &wire,
                        ) {
                            Ok(plain) => {
                                let _ = self.persist_ratchet(pid);
                                // Re-seal immediately under `storage_key` so history survives wiped wire keys.
                                if let Ok(resealed) = self.enclave.encrypt_stored_message(
                                    &row.msg_id,
                                    &row.conversation_id,
                                    row.timestamp,
                                    false,
                                    &plain,
                                ) {
                                    let _ = store.replace_message_ciphertext(
                                        &row.msg_id,
                                        &resealed.nonce,
                                        &resealed.ciphertext,
                                    );
                                }
                                Some((false, plain))
                            }
                            Err(_) => None,
                        }
                    } else {
                        None
                    };

                    if let Some((outgoing, plain)) = decoded {
                        let body = String::from_utf8_lossy(&plain).into_owned();
                        let entry_size = 32 + 1 + 4 + body.len() + 8 + 1;
                        if approx_bytes.saturating_add(entry_size) > MAX_IPC_FRAME_BYTES - 1_024 {
                            break;
                        }
                        approx_bytes = approx_bytes.saturating_add(entry_size);
                        out.push(DecryptedMessage {
                            msg_id: row.msg_id,
                            outgoing,
                            body,
                            timestamp: row.timestamp,
                            status: row.status,
                        });
                    }
                }
                (VaultResponse::Messages(out), true)
            }
            VaultRequest::ListPendingOutbox => {
                let Some(store) = self.store.as_ref() else {
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                if !self.enclave.is_unlocked() {
                    return (VaultResponse::PendingOutbox(Vec::new()), true);
                }
                let rows = match store.list_pending_outbox() {
                    Ok(r) => r,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };
                let mut out = Vec::new();
                let mut approx_bytes = 64usize;
                for row in rows {
                    if out.len() >= MAX_OUTBOX_IPC {
                        break;
                    }
                    let Ok(plain_dest) = self.enclave.decrypt_outbox_destination(
                        &row.msg_id,
                        &row.conversation_id,
                        &row.destination_tag,
                        &SealedBox {
                            nonce: row.dest_nonce,
                            ciphertext: row.dest_ciphertext,
                        },
                    ) else {
                        continue;
                    };
                    let Ok(dest) = OutboxDestinationPayload::decode(&plain_dest) else {
                        continue;
                    };
                    let entry_size = 128 + dest.destination.len() + row.packet_blob.len();
                    if approx_bytes.saturating_add(entry_size) > MAX_IPC_FRAME_BYTES - 1_024 {
                        break;
                    }
                    approx_bytes = approx_bytes.saturating_add(entry_size);
                    out.push(PendingOutboxEntry {
                        msg_id: row.msg_id,
                        conversation_id: row.conversation_id,
                        destination: dest.destination,
                        route_override: dest.route_override,
                        packet_blob: row.packet_blob,
                        status: row.status,
                        attempts: row.attempts,
                        updated_at: row.updated_at,
                    });
                }
                (VaultResponse::PendingOutbox(out), true)
            }
            VaultRequest::GetAuthorizedPeers => {
                if !self.enclave.is_unlocked() {
                    return (VaultResponse::AuthorizedPeers(Vec::new()), true);
                }
                match self.load_decrypted_contacts() {
                    Ok(list) => {
                        let peers = list
                            .into_iter()
                            .map(|c| PeerEndpoint {
                                destination: c.destination,
                                signing_public: c.signing_public,
                                x25519_public: c.x25519_public,
                                route_override: c.route_override,
                            })
                            .collect();
                        (VaultResponse::AuthorizedPeers(peers), true)
                    }
                    Err(err) => (VaultResponse::Error(err), true),
                }
            }
            VaultRequest::GetTransportDestination => {
                if !self.enclave.is_unlocked() {
                    return (
                        VaultResponse::TransportDestination {
                            local_destination: None,
                            sam_private_key: None,
                        },
                        true,
                    );
                }
                let Some(store) = self.store.as_ref() else {
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                match store.get_transport_destination() {
                    Ok(Some(rec)) => match self.enclave.decrypt_transport_destination(
                        &rec.local_destination,
                        &SealedBox {
                            nonce: rec.nonce,
                            ciphertext: rec.ciphertext,
                        },
                    ) {
                        Ok(plain) => (
                            VaultResponse::TransportDestination {
                                local_destination: Some(rec.local_destination),
                                sam_private_key: Some(plain),
                            },
                            true,
                        ),
                        Err(err) => (VaultResponse::Error(err.to_string()), true),
                    },
                    Ok(None) => (
                        VaultResponse::TransportDestination {
                            local_destination: None,
                            sam_private_key: None,
                        },
                        true,
                    ),
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::StoreTransportDestination {
                local_destination,
                mut sam_private_key,
            } => {
                if !self.enclave.is_unlocked() {
                    securezero(&mut sam_private_key);
                    return (VaultResponse::Error("vault is locked".to_owned()), true);
                }
                let Some(store) = self.store.as_ref() else {
                    securezero(&mut sam_private_key);
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                if !local_destination.ends_with(".b32.i2p")
                    || resolve_route(&local_destination, None, true).is_err()
                {
                    securezero(&mut sam_private_key);
                    return (
                        VaultResponse::Error("invalid .b32.i2p transport destination".to_owned()),
                        true,
                    );
                }
                let valid_key = !sam_private_key.is_empty()
                    && sam_private_key.len() <= MAX_SAM_KEY_BYTES
                    && sam_private_key.iter().all(|&b| {
                        b.is_ascii_alphanumeric()
                            || b == b'-'
                            || b == b'~'
                            || b == b'+'
                            || b == b'/'
                            || b == b'='
                    });
                if !valid_key {
                    securezero(&mut sam_private_key);
                    return (
                        VaultResponse::Error("invalid SAM destination key material".to_owned()),
                        true,
                    );
                }
                let sealed = self
                    .enclave
                    .encrypt_transport_destination(&local_destination, &sam_private_key);
                securezero(&mut sam_private_key);
                let sealed = match sealed {
                    Ok(s) => s,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };
                match store.insert_transport_destination_if_absent(&TransportDestinationRecord {
                    local_destination,
                    nonce: sealed.nonce,
                    ciphertext: sealed.ciphertext,
                    created_at: unix_now_secs() as i64,
                }) {
                    Ok(true) => (VaultResponse::Ok, true),
                    Ok(false) => (
                        VaultResponse::Error("transport destination already exists".to_owned()),
                        true,
                    ),
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::Shutdown => {
                self.enclave.zeroize_all();
                if let Some(ref store) = self.store {
                    let _ = store.flush_wal();
                }
                (VaultResponse::Ok, false)
            }
        }
    }

    pub fn shutdown(&mut self) {
        self.enclave.zeroize_all();
        if let Some(ref store) = self.store {
            let _ = store.flush_wal();
        }
    }
}

/// Serves `VaultRequest` frames from a single caller pipe until EOF or `Shutdown`.
pub fn serve_vault_pipe<R: Read, W: Write>(
    service: &Arc<Mutex<VaultService>>,
    caller: VaultCaller,
    reader: &mut R,
    writer: &mut W,
) -> io::Result<()> {
    while let Some(mut raw) = read_frame(reader)? {
        let decoded = VaultRequest::decode(&raw);
        securezero(&mut raw);
        let (resp, keep_running) = match decoded {
            Ok(req) => {
                let mut svc = service.lock().unwrap_or_else(|e| e.into_inner());
                svc.handle_request(caller, req)
            }
            Err(err) => (VaultResponse::Error(err.to_string()), true),
        };
        let mut encoded = match resp.encode() {
            Ok(bytes) if bytes.len() <= MAX_IPC_FRAME_BYTES => bytes,
            Ok(_) => {
                VaultResponse::Error("IPC response exceeded frame limit".to_owned()).encode()?
            }
            Err(err) => VaultResponse::Error(err.to_string()).encode()?,
        };
        let write_res = write_frame(writer, &encoded);
        securezero(&mut encoded);
        write_res?;
        if !keep_running {
            break;
        }
    }
    Ok(())
}

/// Returns the OS-standard vault subdirectory where `oort.sqlite` and `vault.bin` reside.
/// Kept separate from `config.toml` so `Screen` can save settings while blocked from vault files.
pub fn default_vault_dir() -> Option<PathBuf> {
    ProjectDirs::from("org", "oort", "oort").map(|d| d.data_local_dir().join("vault"))
}

/// Derives a deterministic, symmetric direct-message `conversation_id` from two peers'
/// signing public keys so both `Screen` and `Network` always agree on the same thread ID.
pub fn dm_conversation_id(a: &[u8; 32], b: &[u8; 32]) -> String {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut hasher = blake3::Hasher::new_derive_key("oort.dm.convid.v1");
    hasher.update(first);
    hasher.update(second);
    let mut digest = [0u8; 16];
    hasher.finalize_xof().fill(&mut digest);
    let mut out = String::with_capacity(3 + 32);
    out.push_str("dm:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn load_vault_header(path: &Path) -> Option<VaultHeader> {
    let text = fs::read_to_string(path).ok()?;
    toml::from_str(&text).ok()
}

fn save_vault_header_exclusive(path: &Path, header: &VaultHeader) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let text = toml::to_string(header)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Escapes backslashes and double quotes for macOS Seatbelt `(subpath "...")` literals.
#[cfg(any(target_os = "macos", test))]
fn escape_sbpl_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

/// Builds the macOS Seatbelt (SBPL) sandbox profile restricting each isolated process role.
#[cfg(any(target_os = "macos", test))]
pub fn build_macos_seatbelt_profile(role: ProcessRole, vault_dir: Option<&Path>) -> Option<String> {
    match role {
        ProcessRole::Launcher => None,
        ProcessRole::Vault => Some(
            "(version 1)(allow default)(deny network-outbound)(deny network-inbound)(deny network-bind)"
                .to_owned(),
        ),
        ProcessRole::Network => {
            let mut profile = String::from("(version 1)(allow default)");
            if let Some(dir) = vault_dir {
                let escaped = escape_sbpl_path(dir);
                profile.push_str(&format!(
                    "(deny file-read-data (subpath \"{escaped}\"))(deny file-write* (subpath \"{escaped}\"))"
                ));
            }
            profile.push_str(
                "(deny network-outbound (remote ip \"*:*\"))(allow network-outbound (remote ip \"localhost:*\"))",
            );
            Some(profile)
        }
        ProcessRole::Screen => {
            let mut profile = String::from(
                "(version 1)(allow default)(deny network-outbound)(deny network-inbound)(deny network-bind)",
            );
            if let Some(dir) = vault_dir {
                let escaped = escape_sbpl_path(dir);
                profile.push_str(&format!(
                    "(deny file-read-data (subpath \"{escaped}\"))(deny file-write* (subpath \"{escaped}\"))"
                ));
            }
            Some(profile)
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Builds a 9-instruction classic BPF seccomp filter that denies `socket(AF_INET, ...)`
/// and `socket(AF_INET6, ...)` with `EPERM`, preventing `Vault` and `Screen` from opening
/// TCP/UDP sockets even if compromised.
#[cfg(any(target_os = "linux", test))]
fn build_linux_no_inet_bpf_for(expected_arch: u32, sys_socket: u32) -> [SockFilter; 9] {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 10;

    [
        // [0] Load seccomp_data.arch (offset 4)
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        },
        // [1] If arch != expected_arch, jump to [7] ALLOW
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 5,
            k: expected_arch,
        },
        // [2] Load seccomp_data.nr (offset 0)
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // [3] If nr != SYS_socket, jump to [7] ALLOW
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 3,
            k: sys_socket,
        },
        // [4] Load seccomp_data.args[0] / socket domain (offset 16)
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 16,
        },
        // [5] If domain == AF_INET, jump to [8] ERRNO(EPERM)
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 2,
            jf: 0,
            k: AF_INET,
        },
        // [6] If domain == AF_INET6, jump to [8] ERRNO(EPERM)
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: AF_INET6,
        },
        // [7] ALLOW
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        // [8] ERRNO(EPERM)
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        },
    ]
}

/// Resolves the deepest existing ancestor of `path` with `fs::canonicalize` and
/// re-attaches any not-yet-created trailing components so sandboxing handles both
/// existing and freshly initialized vault directories identically.
#[cfg(any(target_os = "linux", test))]
fn resolve_sandbox_path(path: &Path) -> PathBuf {
    let mut existing = path.to_path_buf();
    let mut missing = Vec::new();
    while !existing.exists() {
        match (existing.file_name(), existing.parent()) {
            (Some(name), Some(parent)) if !parent.as_os_str().is_empty() => {
                missing.push(name.to_os_string());
                existing = parent.to_path_buf();
            }
            _ => break,
        }
    }
    let mut base = fs::canonicalize(&existing).unwrap_or(existing);
    for comp in missing.into_iter().rev() {
        base.push(comp);
    }
    base
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[cfg(target_os = "linux")]
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Applies Linux Landlock LSM (ABI v1+) to allow filesystem access outside `vault_dir`
/// while denying all access to `vault_dir` and everything inside it.
/// Gracefully reports and returns `Ok(())` only if the kernel lacks Landlock (`ENOSYS`/`EOPNOTSUPP`);
/// all other errors fail closed.
#[cfg(target_os = "linux")]
fn apply_linux_landlock_block_vault(vault_dir: &Path) -> io::Result<()> {
    use std::ffi::{CString, c_char, c_int, c_long, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const O_PATH: c_int = 0x20_0000;
    const O_CLOEXEC: c_int = 0x08_0000;
    const ENOSYS: i32 = 38;
    const EOPNOTSUPP: i32 = 95;

    const FS_FILE_ACCESS: u64 = (1 << 0) | (1 << 1) | (1 << 2);
    const FS_DIR_ACCESS: u64 = 0x1FFF;

    unsafe extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    // SAFETY: Querying Landlock ABI version ignores the attr pointer when size is 0.
    let abi = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            core::ptr::null::<c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(ENOSYS | EOPNOTSUPP)) {
            eprintln!("oort sandbox notice: Linux kernel does not support Landlock ({err})");
            return Ok(());
        }
        return Err(err);
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: FS_DIR_ACCESS,
    };
    // SAFETY: `attr` is initialized and remains alive for the duration of the syscall.
    let ruleset_fd = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            (&attr as *const LandlockRulesetAttr) as *const c_void,
            core::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    } as c_int;
    if ruleset_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let target = resolve_sandbox_path(vault_dir);
    let components: Vec<std::ffi::OsString> = target
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();

    let mut current = PathBuf::from("/");
    for comp in components {
        if let Ok(entries) = fs::read_dir(&current) {
            for entry in entries.flatten() {
                if entry.file_name() == comp {
                    continue;
                }
                let sib_path = entry.path();
                let Ok(meta) = fs::metadata(&sib_path) else {
                    continue;
                };
                if let Ok(canon_sib) = fs::canonicalize(&sib_path)
                    && (canon_sib == target || canon_sib.starts_with(&target))
                {
                    continue;
                }
                let Ok(c_path) = CString::new(sib_path.as_os_str().as_bytes()) else {
                    continue;
                };
                // SAFETY: `c_path` is NUL-terminated; O_PATH opens a path descriptor without reading data.
                let fd = unsafe { open(c_path.as_ptr(), O_PATH | O_CLOEXEC) };
                if fd < 0 {
                    continue;
                }
                let allowed_access = if meta.is_dir() {
                    FS_DIR_ACCESS
                } else {
                    FS_FILE_ACCESS
                };
                let rule = LandlockPathBeneathAttr {
                    allowed_access,
                    parent_fd: fd,
                };
                // SAFETY: `rule` is packed to kernel UAPI layout and `fd` is open during this call.
                let _ = unsafe {
                    syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset_fd,
                        LANDLOCK_RULE_PATH_BENEATH,
                        (&rule as *const LandlockPathBeneathAttr) as *const c_void,
                        0u32,
                    )
                };
                // SAFETY: `fd` is owned exclusively by this scope.
                unsafe {
                    let _ = close(fd);
                }
            }
        }
        current.push(&comp);
    }

    // SAFETY: Caller has already enabled PR_SET_NO_NEW_PRIVS on this thread.
    let rc = unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    let restrict_err = if rc < 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: `ruleset_fd` is owned exclusively by this scope.
    unsafe {
        let _ = close(ruleset_fd);
    }
    match restrict_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Applies OS-level sandboxing for the current isolated process role.
pub fn apply_role_sandbox(role: ProcessRole, vault_dir: Option<&Path>) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{CString, c_char, c_int};

        unsafe extern "C" {
            fn sandbox_init(
                profile: *const c_char,
                flags: u64,
                errorbuf: *mut *mut c_char,
            ) -> c_int;
            fn sandbox_free_error(errorbuf: *mut c_char);
            fn ptrace(request: c_int, pid: c_int, addr: *mut c_char, data: c_int) -> c_int;
        }

        if role == ProcessRole::Vault && !cfg!(test) {
            const PT_DENY_ATTACH: c_int = 31;
            // SAFETY: PT_DENY_ATTACH ignores pid/addr/data on macOS and applies only to self.
            unsafe {
                let _ = ptrace(PT_DENY_ATTACH, 0, core::ptr::null_mut(), 0);
            }
        }

        if let Some(profile) = build_macos_seatbelt_profile(role, vault_dir) {
            let c_profile = CString::new(profile)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad sandbox profile"))?;
            let mut errbuf: *mut c_char = core::ptr::null_mut();
            // SAFETY: `c_profile` is NUL-terminated and `errbuf` is freed if non-null.
            let rc = unsafe { sandbox_init(c_profile.as_ptr(), 0, &mut errbuf) };
            if rc != 0 {
                let msg = if !errbuf.is_null() {
                    let s = unsafe { std::ffi::CStr::from_ptr(errbuf) }
                        .to_string_lossy()
                        .into_owned();
                    unsafe { sandbox_free_error(errbuf) };
                    s
                } else {
                    "sandbox_init failed".to_owned()
                };
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
            }
        }
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        use std::ffi::{c_int, c_ulong};
        const PR_SET_DUMPABLE: c_int = 4;
        const PR_SET_NO_NEW_PRIVS: c_int = 38;
        const PR_SET_SECCOMP: c_int = 22;
        const SECCOMP_MODE_FILTER: c_ulong = 2;

        unsafe extern "C" {
            fn prctl(option: c_int, ...) -> c_int;
        }

        if matches!(role, ProcessRole::Vault | ProcessRole::Network) {
            // SAFETY: PR_SET_DUMPABLE = 0 disables ptrace and /proc/pid/mem access from peers.
            unsafe {
                let _ = prctl(
                    PR_SET_DUMPABLE,
                    0 as c_ulong,
                    0 as c_ulong,
                    0 as c_ulong,
                    0 as c_ulong,
                );
            }
        }

        if matches!(
            role,
            ProcessRole::Vault | ProcessRole::Network | ProcessRole::Screen
        ) {
            // SAFETY: Required before both seccomp and Landlock self-restriction.
            let rc = unsafe {
                prctl(
                    PR_SET_NO_NEW_PRIVS,
                    1 as c_ulong,
                    0 as c_ulong,
                    0 as c_ulong,
                    0 as c_ulong,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }

        if matches!(role, ProcessRole::Network | ProcessRole::Screen)
            && let Some(dir) = vault_dir
        {
            apply_linux_landlock_block_vault(dir)?;
        }

        if matches!(role, ProcessRole::Vault | ProcessRole::Screen) {
            #[cfg(target_arch = "x86_64")]
            let bpf = Some(build_linux_no_inet_bpf_for(0xc000_003e, 41));
            #[cfg(target_arch = "aarch64")]
            let bpf = Some(build_linux_no_inet_bpf_for(0xc000_00b7, 198));
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            let bpf: Option<[SockFilter; 9]> = None;

            if let Some(filter) = bpf {
                let prog = SockFprog {
                    len: filter.len() as u16,
                    filter: filter.as_ptr(),
                };
                // SAFETY: `prog` points to stack-local `filter` valid for the prctl call.
                let rc = unsafe {
                    prctl(
                        PR_SET_SECCOMP,
                        SECCOMP_MODE_FILTER,
                        (&prog as *const SockFprog) as c_ulong,
                        0 as c_ulong,
                        0 as c_ulong,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        let _ = vault_dir;
        if matches!(
            role,
            ProcessRole::Vault | ProcessRole::Network | ProcessRole::Screen
        ) {
            const PROCESS_EXTENSION_POINT_DISABLE_POLICY: i32 = 6;
            const PROCESS_IMAGE_LOAD_POLICY: i32 = 10;
            const ERROR_NOT_SUPPORTED: i32 = 50;

            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn SetProcessMitigationPolicy(
                    mitigation_policy: i32,
                    buffer: *const core::ffi::c_void,
                    length: usize,
                ) -> i32;
            }

            let ext_policy: u32 = 1; // DisableExtensionPoints
            // SAFETY: Points to a valid 4-byte PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY.
            let ok_ext = unsafe {
                SetProcessMitigationPolicy(
                    PROCESS_EXTENSION_POINT_DISABLE_POLICY,
                    (&ext_policy as *const u32) as *const core::ffi::c_void,
                    core::mem::size_of::<u32>(),
                )
            };
            if ok_ext == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_NOT_SUPPORTED) {
                    return Err(err);
                }
            }

            let img_policy: u32 = 0x3; // NoRemoteImages | NoLowMandatoryLabelImages
            // SAFETY: Points to a valid 4-byte PROCESS_MITIGATION_IMAGE_LOAD_POLICY.
            let ok_img = unsafe {
                SetProcessMitigationPolicy(
                    PROCESS_IMAGE_LOAD_POLICY,
                    (&img_policy as *const u32) as *const core::ffi::c_void,
                    core::mem::size_of::<u32>(),
                )
            };
            if ok_img == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_NOT_SUPPORTED) {
                    return Err(err);
                }
            }
        }
        return Ok(());
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (role, vault_dir);
        Ok(())
    }
}

#[cfg(target_os = "windows")]
struct WindowsJobGuard(*mut core::ffi::c_void);

#[cfg(target_os = "windows")]
unsafe impl Send for WindowsJobGuard {}

#[cfg(target_os = "windows")]
impl WindowsJobGuard {
    fn create_kill_on_close() -> Option<Self> {
        #[repr(C)]
        struct JobObjectBasicLimitInformation {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }

        #[repr(C)]
        struct IoCounters {
            read_operation_count: u64,
            write_operation_count: u64,
            other_operation_count: u64,
            read_transfer_count: u64,
            write_transfer_count: u64,
            other_transfer_count: u64,
        }

        #[repr(C)]
        struct JobObjectExtendedLimitInformation {
            basic_limit_information: JobObjectBasicLimitInformation,
            io_info: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateJobObjectW(
                job_attributes: *mut core::ffi::c_void,
                name: *const u16,
            ) -> *mut core::ffi::c_void;
            fn SetInformationJobObject(
                job: *mut core::ffi::c_void,
                info_class: i32,
                info: *const core::ffi::c_void,
                info_len: u32,
            ) -> i32;
            fn CloseHandle(object: *mut core::ffi::c_void) -> i32;
        }

        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

        // SAFETY: Creates an anonymous job object owned exclusively by this guard.
        let handle = unsafe { CreateJobObjectW(core::ptr::null_mut(), core::ptr::null()) };
        if handle.is_null() {
            return None;
        }

        // SAFETY: All fields of JobObjectExtendedLimitInformation are integer/usize and zero-valid.
        let mut info: JobObjectExtendedLimitInformation = unsafe { core::mem::zeroed() };
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `handle` is valid and `info` matches Win32 layout and size.
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&info as *const JobObjectExtendedLimitInformation) as *const core::ffi::c_void,
                core::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if ok == 0 {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return None;
        }
        Some(Self(handle))
    }

    fn assign_child(&self, child: &Child) {
        use std::os::windows::io::AsRawHandle;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn AssignProcessToJobObject(
                job: *mut core::ffi::c_void,
                process: *mut core::ffi::c_void,
            ) -> i32;
        }

        // SAFETY: Both `self.0` and `child.as_raw_handle()` are live handles.
        unsafe {
            let _ = AssignProcessToJobObject(self.0, child.as_raw_handle());
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CloseHandle(object: *mut core::ffi::c_void) -> i32;
        }
        if !self.0.is_null() {
            // SAFETY: Handle is owned exclusively by this guard and closed once on drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Ensures child processes are killed and reaped whenever the `Launcher` exits.
struct ChildGuard {
    vault: Arc<Mutex<Option<Child>>>,
    network: Arc<Mutex<Option<Child>>>,
    screen: Option<Child>,
    #[cfg(target_os = "windows")]
    _job: Option<WindowsJobGuard>,
}

impl ChildGuard {
    fn kill_and_reap(slot: &Arc<Mutex<Option<Child>>>) -> bool {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            child.wait().is_ok()
        } else {
            true
        }
    }

    fn shutdown_all(&mut self) {
        let _ = Self::kill_and_reap(&self.vault);
        let _ = Self::kill_and_reap(&self.network);
        if let Some(mut screen) = self.screen.take() {
            let _ = screen.kill();
            let _ = screen.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

#[cfg(unix)]
fn spawn_with_extra_pipe(
    exe: &Path,
    role: &str,
    stdin_pipe: io::PipeReader,
    stdout_pipe: io::PipeWriter,
    extra_in: io::PipeReader,
    extra_out: io::PipeWriter,
) -> io::Result<Child> {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;

    let raw_in = extra_in.as_raw_fd();
    let raw_out = extra_out.as_raw_fd();

    const F_DUPFD: i32 = 0;
    unsafe extern "C" {
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn dup2(oldfd: i32, newfd: i32) -> i32;
        fn close(fd: i32) -> i32;
    }

    let mut cmd = Command::new(exe);
    cmd.args(["--role", role])
        .stdin(Stdio::from(stdin_pipe))
        .stdout(Stdio::from(stdout_pipe))
        .stderr(Stdio::inherit());

    // SAFETY: pre_exec uses only async-signal-safe fcntl/dup2/close syscalls on
    // file descriptors kept alive by the caller until after `spawn()` returns.
    unsafe {
        cmd.pre_exec(move || {
            let tmp_in = fcntl(raw_in, F_DUPFD, 10);
            if tmp_in < 0 {
                return Err(io::Error::last_os_error());
            }
            let tmp_out = fcntl(raw_out, F_DUPFD, 10);
            if tmp_out < 0 {
                close(tmp_in);
                return Err(io::Error::last_os_error());
            }
            if dup2(tmp_in, 3) < 0 {
                let err = io::Error::last_os_error();
                close(tmp_in);
                close(tmp_out);
                return Err(err);
            }
            if dup2(tmp_out, 4) < 0 {
                let err = io::Error::last_os_error();
                close(tmp_in);
                close(tmp_out);
                return Err(err);
            }
            close(tmp_in);
            close(tmp_out);
            Ok(())
        });
    }

    let child = cmd.spawn();
    drop(extra_in);
    drop(extra_out);
    child
}

#[cfg(windows)]
fn spawn_with_extra_pipe(
    exe: &Path,
    role: &str,
    stdin_pipe: io::PipeReader,
    stdout_pipe: io::PipeWriter,
    extra_in: io::PipeReader,
    extra_out: io::PipeWriter,
) -> io::Result<Child> {
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetHandleInformation(object: *mut core::ffi::c_void, mask: u32, flags: u32) -> i32;
    }

    let raw_in = extra_in.as_raw_handle();
    let raw_out = extra_out.as_raw_handle();
    const HANDLE_FLAG_INHERIT: u32 = 1;

    // SAFETY: Caller keeps `extra_in` and `extra_out` alive until `spawn()` finishes
    // and drops them immediately afterward so no subsequent child inherits them.
    unsafe {
        if SetHandleInformation(raw_in, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) == 0 {
            return Err(io::Error::last_os_error());
        }
        if SetHandleInformation(raw_out, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) == 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let child = Command::new(exe)
        .args([
            "--role",
            role,
            "--ipc-in",
            &(raw_in as usize).to_string(),
            "--ipc-out",
            &(raw_out as usize).to_string(),
        ])
        .stdin(Stdio::from(stdin_pipe))
        .stdout(Stdio::from(stdout_pipe))
        .stderr(Stdio::inherit())
        .spawn();

    drop(extra_in);
    drop(extra_out);
    child
}

#[cfg(unix)]
fn recover_extra_pipe(_args: &RoleArgs) -> io::Result<(File, File)> {
    use std::os::unix::io::FromRawFd;
    // SAFETY: Launcher explicitly duplicated the peer pipe ends to FDs 3 and 4.
    let reader = unsafe { File::from_raw_fd(3) };
    let writer = unsafe { File::from_raw_fd(4) };
    Ok((reader, writer))
}

#[cfg(windows)]
fn recover_extra_pipe(args: &RoleArgs) -> io::Result<(File, File)> {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    let in_val = args
        .extra_in_handle
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing --ipc-in"))?;
    let out_val = args
        .extra_out_handle
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing --ipc-out"))?;
    // SAFETY: Launcher marked these exact inherited pipe handles for this child role.
    let reader = unsafe { File::from_raw_handle(in_val as RawHandle) };
    let writer = unsafe { File::from_raw_handle(out_val as RawHandle) };
    Ok((reader, writer))
}

/// Bus 0 — `Launcher` process entrypoint.
/// Spawns `Network`, `Vault`, and `Screen` with direct OS pipes between them
/// (Launcher relays zero chat or vault messages), monitors self-process integrity,
/// and kills the `Vault` child process on any tamper alert.
pub fn run_launcher() -> io::Result<()> {
    let exe = env::current_exe()?;

    // Ensure the isolated `vault/` directory exists with restrictive permissions
    // before spawning `Network` and `Screen` so OS sandboxes lock it down immediately.
    if let Some(vault_dir) = default_vault_dir() {
        fs::create_dir_all(&vault_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700));
        }
    }

    let (s2v_r, s2v_w) = io::pipe()?;
    let (v2s_r, v2s_w) = io::pipe()?;
    let (n2v_r, n2v_w) = io::pipe()?;
    let (v2n_r, v2n_w) = io::pipe()?;
    let (l2s_r, mut l2s_w) = io::pipe()?;
    let (mut s2l_r, s2l_w) = io::pipe()?;

    #[cfg(target_os = "windows")]
    let job = WindowsJobGuard::create_kill_on_close();

    // Network process: stdin = v2n_r, stdout = n2v_w.
    let network_child = Command::new(&exe)
        .args(["--role", "network"])
        .stdin(Stdio::from(v2n_r))
        .stdout(Stdio::from(n2v_w))
        .stderr(Stdio::inherit())
        .spawn()?;
    #[cfg(target_os = "windows")]
    if let Some(ref j) = job {
        j.assign_child(&network_child);
    }

    // Vault process: stdin = s2v_r, stdout = v2s_w, extra pipe = (n2v_r, v2n_w).
    let vault_child = spawn_with_extra_pipe(&exe, "vault", s2v_r, v2s_w, n2v_r, v2n_w)?;
    #[cfg(target_os = "windows")]
    if let Some(ref j) = job {
        j.assign_child(&vault_child);
    }

    // Screen process: stdin = v2s_r, stdout = s2v_w, extra pipe = (l2s_r, s2l_w).
    let screen_child = spawn_with_extra_pipe(&exe, "screen", v2s_r, s2v_w, l2s_r, s2l_w)?;
    #[cfg(target_os = "windows")]
    if let Some(ref j) = job {
        j.assign_child(&screen_child);
    }

    let vault_slot = Arc::new(Mutex::new(Some(vault_child)));
    let network_slot = Arc::new(Mutex::new(Some(network_child)));
    let mut guard_children = ChildGuard {
        vault: Arc::clone(&vault_slot),
        network: Arc::clone(&network_slot),
        screen: Some(screen_child),
        #[cfg(target_os = "windows")]
        _job: job,
    };

    let (bus1_tx, _bus1_rx) = mpsc::channel(4);
    let (bus2_tx, _bus2_rx) = mpsc::channel(4);
    let (bus3_tx, _bus3_rx) = mpsc::channel(4);
    let (bus5_tx, mut bus5_rx) = mpsc::channel(8);

    let killer_vault = Arc::clone(&vault_slot);
    let killer_network = Arc::clone(&network_slot);
    let mut guard = GuardSupervisor::new(bus1_tx, bus2_tx, bus3_tx, bus5_tx)
        .with_vault_process_killer(move || {
            let vault_killed = ChildGuard::kill_and_reap(&killer_vault);
            let _ = ChildGuard::kill_and_reap(&killer_network);
            vault_killed
        });

    let _ = guard.run_audit_once();
    forward_bus5_prompts(&mut bus5_rx, &mut l2s_w);
    let mut last_audit = Instant::now();

    let (invite_tx, mut invite_rx) = mpsc::channel::<String>(4);
    // Shell associations provide one path. Only signed documents reach review.
    let mut args = env::args_os().skip(1);
    let first = args.next();
    let path = if first.as_deref() == Some(std::ffi::OsStr::new("--open-invite")) {
        args.next().map(PathBuf::from)
    } else { first.map(PathBuf::from) };
    if let Some(path) = path.filter(|p| crate::invitation::extension_ok(p)) {
        // An invalid file gets the existing invalid-invitation screen.
        let _ = invite_tx.try_send(crate::invitation::read(&path).unwrap_or_default());
    }
    if env::args_os().any(|arg| arg == "--desktop-files") {
        thread::Builder::new().name("oortlinks".into()).spawn(move || {
            let mut input = io::stdin().lock();
            while let Ok(Some(bytes)) = read_frame(&mut input) {
                let _ = invite_tx.try_send(crate::invitation::decode(&bytes).unwrap_or_default());
            }
        })?;
    }

    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlMessage>(16);
    thread::Builder::new()
        .name("oortctrl".to_owned())
        .spawn(move || {
            while let Ok(Some(raw)) = read_frame(&mut s2l_r) {
                if let Ok(msg) = ControlMessage::decode(&raw) {
                    if ctrl_tx.blocking_send(msg).is_err() {
                        break;
                    }
                }
            }
        })
        .ok();

    loop {
        while let Ok(msg) = ctrl_rx.try_recv() {
            match msg {
                ControlMessage::OwnerDecision(decision) => {
                    let _ = guard
                        .handle_bus_message_now(crate::bus::Bus0Message::OwnerDecision(decision));
                    forward_bus5_prompts(&mut bus5_rx, &mut l2s_w);
                }
                ControlMessage::IntegrityAlert { detail } => {
                    let _ = guard
                        .handle_bus_message_now(crate::bus::Bus0Message::IntegrityAlert { detail });
                    forward_bus5_prompts(&mut bus5_rx, &mut l2s_w);
                }
                ControlMessage::ScreenClosing | ControlMessage::Shutdown => {
                    guard_children.shutdown_all();
                    return Ok(());
                }
                ControlMessage::ShowTamperPrompt { .. } | ControlMessage::OpenInvite(_) => {}
            }
        }

        if !guard.is_lockout_active() && let Ok(uri) = invite_rx.try_recv() {
            let frame = ControlMessage::OpenInvite(uri).encode()?;
            write_frame(&mut l2s_w, &frame)?;
        }

        if !guard.is_lockout_active() && last_audit.elapsed() >= Duration::from_secs(2) {
            let _ = guard.run_audit_once();
            forward_bus5_prompts(&mut bus5_rx, &mut l2s_w);
            last_audit = Instant::now();
        }

        if let Some(ref mut screen) = guard_children.screen {
            if let Ok(Some(_)) = screen.try_wait() {
                guard_children.screen = None;
                break;
            }
        } else {
            break;
        }

        thread::sleep(Duration::from_millis(100));
    }

    guard_children.shutdown_all();
    Ok(())
}

fn forward_bus5_prompts(bus5_rx: &mut mpsc::Receiver<Bus5Message>, l2s_w: &mut io::PipeWriter) {
    while let Ok(msg) = bus5_rx.try_recv() {
        if let Bus5Message::ShowTamperPrompt { reason, keys_wiped } = msg {
            if let Ok(bytes) = (ControlMessage::ShowTamperPrompt { reason, keys_wiped }).encode() {
                let _ = write_frame(l2s_w, &bytes);
            }
        }
    }
}

/// Bus 1 + Bus 2 — Isolated `Vault` child process entrypoint.
pub fn run_vault_process(args: &RoleArgs) -> io::Result<()> {
    let vault_dir = default_vault_dir();
    apply_role_sandbox(ProcessRole::Vault, vault_dir.as_deref())?;

    let (mut net_r, mut net_w) = recover_extra_pipe(args)?;
    let store = LocalStore::open_default().ok();
    let header_path = vault_dir.map(|d| d.join(VAULT_HEADER_FILENAME));
    let service = Arc::new(Mutex::new(VaultService::new(
        TarpitPolicy::default(),
        store,
        header_path,
    )));

    let net_service = Arc::clone(&service);
    let net_thread = thread::Builder::new()
        .name("oortvaultnet".to_owned())
        .spawn(move || {
            let _ = serve_vault_pipe(&net_service, VaultCaller::Network, &mut net_r, &mut net_w);
        })?;

    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let _ = serve_vault_pipe(&service, VaultCaller::Screen, &mut stdin, &mut stdout);

    service.lock().unwrap_or_else(|e| e.into_inner()).shutdown();
    drop(net_thread);
    Ok(())
}

/// Bus 1 + Bus 2 — Isolated `Vault` RPC entrypoint for Qubes OS `qrexec`.
/// Serves exactly one caller role (`screen` or `network`) after verifying
/// `QREXEC_REMOTE_DOMAIN` against the configured VM name.
pub fn run_vault_qubes_process(args: &RoleArgs, config: &Config) -> io::Result<()> {
    let caller = args.qubes_caller.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing --qubes-caller screen|network for Qubes vault mode",
        )
    })?;
    let expected_vm = match caller {
        VaultCaller::Screen => config.qubes.screen_vm.as_str(),
        VaultCaller::Network => config.qubes.network_vm.as_str(),
    };
    let remote_domain = env::var("QREXEC_REMOTE_DOMAIN").ok();
    qubes::verify_remote_domain(expected_vm, remote_domain.as_deref())
        .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;

    let vault_dir = default_vault_dir();
    apply_role_sandbox(ProcessRole::Vault, vault_dir.as_deref())?;

    let store = LocalStore::open_default().ok();
    let header_path = vault_dir.map(|d| d.join(VAULT_HEADER_FILENAME));
    let service = Arc::new(Mutex::new(VaultService::new(
        TarpitPolicy::default(),
        store,
        header_path,
    )));

    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let _ = serve_vault_pipe(&service, caller, &mut stdin, &mut stdout);

    service.lock().unwrap_or_else(|e| e.into_inner()).shutdown();
    Ok(())
}

/// Bus 3 + Bus 4 — Isolated `Network` child process entrypoint.
/// Holds zero vault keys and cannot open `vault.bin` or `oort.sqlite`.
pub fn run_network_process() -> io::Result<()> {
    let transport_config = Config::config_path()
        .and_then(|p| Config::load_from_path(&p).ok())
        .unwrap_or_default()
        .transport;
    let vault_dir = default_vault_dir();
    apply_role_sandbox(ProcessRole::Network, vault_dir.as_deref())?;
    run_network_loop(io::stdin(), io::stdout(), transport_config)
}

/// Bus 3 + Bus 4 — Isolated `Network` entrypoint for Qubes OS `qrexec`.
/// Connects to the Vault qube over `qrexec-client-vm` before applying the sandbox.
pub fn run_network_qubes_process(args: &RoleArgs, config: &Config) -> io::Result<()> {
    let rpc = QubesRpcPipe::connect(
        &config.qubes,
        args.vault_vm.as_deref(),
        VaultCaller::Network,
    )
    .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
    let (reader, writer, _guard) = rpc.into_parts()?;

    let vault_dir = default_vault_dir();
    apply_role_sandbox(ProcessRole::Network, vault_dir.as_deref())?;
    run_network_loop(reader, writer, config.transport.clone())
}

type VaultCallItem = (VaultRequest, oneshot::Sender<io::Result<VaultResponse>>);

async fn vault_call(
    tx: &mpsc::Sender<VaultCallItem>,
    req: VaultRequest,
) -> io::Result<VaultResponse> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send((req, reply_tx))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "vault pipe worker stopped"))?;
    reply_rx
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "vault pipe worker dropped"))?
}

fn is_pipe_closed(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
    )
}

fn run_network_loop<R: Read + Send + 'static, W: Write + Send + 'static>(
    mut reader: R,
    mut writer: W,
    transport_config: TransportConfig,
) -> io::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        // Dedicated blocking pipe worker so synchronous OS pipe I/O never stalls Tokio.
        let (vault_tx, mut vault_rx) = mpsc::channel::<VaultCallItem>(32);
        thread::Builder::new()
            .name("oortnetvault".to_owned())
            .spawn(move || {
                while let Some((req, reply_tx)) = vault_rx.blocking_recv() {
                    let result = (|| -> io::Result<VaultResponse> {
                        let mut encoded = req.encode()?;
                        let write_res = write_frame(&mut writer, &encoded);
                        securezero(&mut encoded);
                        write_res?;
                        let mut raw = read_frame(&mut reader)?.ok_or_else(|| {
                            io::Error::new(io::ErrorKind::UnexpectedEof, "vault pipe closed")
                        })?;
                        let decoded = VaultResponse::decode(&raw);
                        securezero(&mut raw);
                        decoded
                    })();
                    let closed = result.as_ref().err().is_some_and(is_pipe_closed);
                    let _ = reply_tx.send(result);
                    if closed {
                        break;
                    }
                }
            })
            .ok();

        let (bus2_tx, mut bus2_rx) = mpsc::channel(64);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(64);
        let (bus4_tx, mut bus4_rx) = mpsc::channel(64);
        let mut sync = SyncEngine::new(bus2_tx, bus3_tx.clone());
        let session_id = format!("oortnet{}", std::process::id());

        let (accept_task, session_active) =
            match TransportRouter::new(transport_config.clone(), session_id.clone(), bus4_tx) {
                Ok(mut router) => {
                    let active = router.session_active_flag();
                    let accept = router.spawn_inbound_accept_loop();
                    tokio::spawn(async move {
                        let _ = router.run(bus3_rx).await;
                    });
                    (Some(accept), active)
                }
                Err(err) => {
                    eprintln!("oort network transport init error: {err}");
                    tokio::spawn(async move {
                        while bus3_rx.recv().await.is_some() {}
                    });
                    (None, Arc::new(AtomicBool::new(false)))
                }
            };

        let mut local_signing_pk: Option<[u8; 32]> = None;
        let mut link_acks = HashSet::new();
        let mut seen_outbox: HashSet<([u8; 32], String)> = HashSet::new();
        let mut last_session_attempt: Option<Instant> = None;
        let mut logged_sam_waiting = false;

        let mut poll_tick = tokio::time::interval(Duration::from_secs(2));
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut digest_tick = tokio::time::interval(Duration::from_secs(30));
        digest_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                Some(bus4_msg) = bus4_rx.recv() => {
                    if !links::handle_transport(&bus4_msg, &vault_tx, &bus3_tx, &mut link_acks).await {
                        let _ = sync.handle_bus_message(bus4_msg).await;
                    }
                }
                Some(bus2_msg) = bus2_rx.recv() => {
                    let req = match bus2_msg {
                        Bus2Message::StoreMessage(rec) => Some(VaultRequest::StoreInboundCiphertext {
                            msg_id: rec.msg_id,
                            conversation_id: rec.conversation_id,
                            nonce: rec.nonce,
                            ciphertext: rec.ciphertext,
                            timestamp: rec.timestamp,
                        }),
                        Bus2Message::UpdateDeliveryStatus {
                            msg_id,
                            destination,
                            status,
                            increment_attempts,
                            updated_at,
                        } => Some(VaultRequest::UpdateDeliveryStatus {
                            msg_id,
                            destination,
                            status,
                            increment_attempts,
                            updated_at,
                        }),
                        _ => None,
                    };
                    if let Some(req) = req
                        && let Err(err) = vault_call(&vault_tx, req).await
                        && is_pipe_closed(&err)
                    {
                        break;
                    }
                }
                _ = poll_tick.tick() => {
                    let unlocked = match vault_call(&vault_tx, VaultRequest::Status).await {
                        Ok(VaultResponse::Status {
                            unlocked,
                            signing_public,
                            ..
                        }) => {
                            if let Some(pk) = signing_public {
                                local_signing_pk = Some(pk);
                                sync.set_local_signing_public(pk);
                            } else {
                                local_signing_pk = None;
                            }
                            unlocked
                        }
                        Ok(_) => false,
                        Err(err) if is_pipe_closed(&err) => break,
                        Err(_) => false,
                    };

                    if !unlocked {
                        seen_outbox.clear();
                        continue;
                    }

                    let active = session_active.load(Ordering::SeqCst);
                    let _ = vault_call(&vault_tx, VaultRequest::Links(links::Action::Session(active))).await;
                    if !active
                        && last_session_attempt
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
                    {
                        last_session_attempt = Some(Instant::now());
                        match vault_call(&vault_tx, VaultRequest::GetTransportDestination).await {
                            Ok(VaultResponse::TransportDestination {
                                sam_private_key: Some(key_bytes),
                                ..
                            }) => match String::from_utf8(key_bytes) {
                                Ok(text) => {
                                    if let Ok(material) = SamSessionMaterial::from_sam_base64(text)
                                    {
                                        let _ = bus3_tx
                                            .send(Bus3Message::StartSession(material))
                                            .await;
                                        logged_sam_waiting = false;
                                    }
                                }
                                Err(err) => {
                                    let mut raw = err.into_bytes();
                                    securezero(&mut raw);
                                }
                            },
                            Ok(VaultResponse::TransportDestination {
                                sam_private_key: None,
                                ..
                            }) => match I2pSamDriver::new(&transport_config, session_id.clone()) {
                                Ok(driver) => match driver.generate_destination().await {
                                    Ok((material, local_b32)) => {
                                        if let Ok(raw_str) = material.as_str() {
                                            let raw_key = raw_str.as_bytes().to_vec();
                                            match vault_call(
                                                &vault_tx,
                                                VaultRequest::StoreTransportDestination {
                                                    local_destination: local_b32,
                                                    sam_private_key: raw_key,
                                                },
                                            )
                                            .await
                                            {
                                                Ok(VaultResponse::Ok) => {
                                                    let _ = bus3_tx
                                                        .send(Bus3Message::StartSession(material))
                                                        .await;
                                                    logged_sam_waiting = false;
                                                }
                                                Err(err) if is_pipe_closed(&err) => break,
                                                _ => {}
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        if !logged_sam_waiting {
                                            eprintln!(
                                                "oort network waiting for local i2pd SAM bridge: {err}"
                                            );
                                            logged_sam_waiting = true;
                                        }
                                    }
                                },
                                Err(err) => {
                                    if !logged_sam_waiting {
                                        eprintln!(
                                            "oort network waiting for local i2pd SAM bridge: {err}"
                                        );
                                        logged_sam_waiting = true;
                                    }
                                }
                            },
                            Err(err) if is_pipe_closed(&err) => break,
                            _ => {}
                        }
                    }

                    if session_active.load(Ordering::SeqCst) {
                        links::send_due(&vault_tx, &bus3_tx, &mut link_acks).await;
                    }
                    if let Some(local_pk) = local_signing_pk {
                        match vault_call(&vault_tx, VaultRequest::GetAuthorizedPeers).await {
                            Ok(VaultResponse::AuthorizedPeers(peers)) => {
                                for peer in peers {
                                    let conv_id = dm_conversation_id(&local_pk, &peer.signing_public);
                                    sync.set_conversation_peers(conv_id, vec![peer]);
                                }
                            }
                            Err(err) if is_pipe_closed(&err) => break,
                            _ => {}
                        }
                    }

                    match vault_call(&vault_tx, VaultRequest::ListPendingOutbox).await {
                        Ok(VaultResponse::PendingOutbox(entries)) => {
                            let new_entries: Vec<PendingOutboxEntry> = entries
                                .into_iter()
                                .filter(|e| seen_outbox.insert((e.msg_id, e.destination.clone())))
                                .collect();
                            if !new_entries.is_empty() {
                                sync.restore_pending_outbox(new_entries);
                            }
                            let _ = sync.poll_due_retries(unix_now_secs() as i64).await;
                        }
                        Err(err) if is_pipe_closed(&err) => break,
                        _ => {}
                    }
                }
                _ = digest_tick.tick() => {
                    let _ = sync.handle_bus_message(Bus4Message::RequestDigestSync).await;
                }
            }
        }

        if let Some(task) = accept_task {
            task.abort();
        }
    });

    Ok(())
}

enum ScreenVaultPipe {
    Local {
        reader: io::Stdin,
        writer: io::Stdout,
    },
    Qubes(Option<QubesRpcPipe>),
}

/// Pipe handles held inside the isolated `Screen` process (Bus 5).
/// Contains zero secret keys, zero network sockets, and zero direct vault file access.
pub struct ScreenBridge {
    vault_pipe: Mutex<ScreenVaultPipe>,
    launcher_tx: Option<Mutex<File>>,
    control_rx: mpsc::Receiver<Bus5Message>,
    invites: mpsc::Receiver<String>,
}

impl ScreenBridge {
    #[cfg(test)]
    pub(crate) fn disconnected_for_ui_test() -> Self {
        Self {
            vault_pipe: Mutex::new(ScreenVaultPipe::Qubes(None)),
            launcher_tx: None,
            control_rx: mpsc::channel(1).1,
            invites: mpsc::channel(1).1,
        }
    }

    /// Recovers the `Vault` (`stdin`/`stdout`) and `Launcher` (FD 3/4 or Windows handles) pipes,
    /// applies the `Screen` OS sandbox, and starts a non-blocking control reader thread.
    pub fn init(args: &RoleArgs) -> io::Result<Self> {
        let (launcher_rx_file, launcher_tx_file) = recover_extra_pipe(args)?;
        let vault_dir = default_vault_dir();
        apply_role_sandbox(ProcessRole::Screen, vault_dir.as_deref())?;

        let (ctrl_tx, ctrl_rx) = mpsc::channel(16);
        let (invite_tx, invites) = mpsc::channel(4);
        let mut reader = launcher_rx_file;
        thread::Builder::new()
            .name("oortscreenctrl".to_owned())
            .spawn(move || {
                while let Ok(Some(raw)) = read_frame(&mut reader) {
                    if let Ok(ControlMessage::OpenInvite(uri)) = ControlMessage::decode(&raw) {
                        let _ = invite_tx.try_send(uri);
                        continue;
                    }
                    if let Ok(ControlMessage::ShowTamperPrompt { reason, keys_wiped }) =
                        ControlMessage::decode(&raw)
                    {
                        if ctrl_tx
                            .blocking_send(Bus5Message::ShowTamperPrompt { reason, keys_wiped })
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            })?;

        Ok(Self {
            vault_pipe: Mutex::new(ScreenVaultPipe::Local {
                reader: io::stdin(),
                writer: io::stdout(),
            }),
            launcher_tx: Some(Mutex::new(launcher_tx_file)),
            control_rx: ctrl_rx,
            invites,
        })
    }

    /// Initializes `Screen` for Qubes OS split-VM mode by connecting to the Vault qube
    /// over `qrexec-client-vm` before applying the local `Screen` sandbox and running a
    /// startup integrity audit.
    pub fn init_qubes(args: &RoleArgs, config: &Config) -> io::Result<Self> {
        let rpc =
            QubesRpcPipe::connect(&config.qubes, args.vault_vm.as_deref(), VaultCaller::Screen)
                .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;

        let vault_dir = default_vault_dir();
        apply_role_sandbox(ProcessRole::Screen, vault_dir.as_deref())?;

        let (bus1_tx, _bus1_rx) = mpsc::channel(4);
        let (bus2_tx, _bus2_rx) = mpsc::channel(4);
        let (bus3_tx, _bus3_rx) = mpsc::channel(4);
        let (bus5_tx, bus5_rx) = mpsc::channel(8);
        let severed = Arc::new(AtomicBool::new(false));
        let severed_flag = Arc::clone(&severed);
        let mut guard = GuardSupervisor::new(bus1_tx, bus2_tx, bus3_tx, bus5_tx)
            .with_vault_process_killer(move || {
                severed_flag.store(true, Ordering::SeqCst);
                true
            });
        let _ = guard.run_audit_once();
        drop(guard);

        let pipe = if severed.load(Ordering::SeqCst) {
            drop(rpc);
            ScreenVaultPipe::Qubes(None)
        } else {
            ScreenVaultPipe::Qubes(Some(rpc))
        };

        Ok(Self {
            vault_pipe: Mutex::new(pipe),
            launcher_tx: None,
            control_rx: bus5_rx,
            invites: mpsc::channel(1).1,
        })
    }

    pub fn next_invite(&mut self) -> Option<String> {
        self.invites.try_recv().ok()
    }

    pub fn try_recv_control(&mut self) -> Option<Bus5Message> {
        self.control_rx.try_recv().ok()
    }

    pub fn send_owner_decision(&self, decision: TamperDecision) -> io::Result<()> {
        let Some(ref launcher_tx) = self.launcher_tx else {
            return Ok(());
        };
        let bytes = ControlMessage::OwnerDecision(decision).encode()?;
        let mut tx = launcher_tx.lock().unwrap_or_else(|e| e.into_inner());
        write_frame(&mut *tx, &bytes)
    }

    pub fn send_closing(&self) {
        if let Some(ref launcher_tx) = self.launcher_tx {
            if let Ok(bytes) = ControlMessage::ScreenClosing.encode() {
                let mut tx = launcher_tx.lock().unwrap_or_else(|e| e.into_inner());
                let _ = write_frame(&mut *tx, &bytes);
            }
        } else if let Ok(bytes) = VaultRequest::Shutdown.encode() {
            let mut guard = self.vault_pipe.lock().unwrap_or_else(|e| e.into_inner());
            if let ScreenVaultPipe::Qubes(Some(rpc)) = &mut *guard {
                if let Ok((_, writer)) = rpc.reader_writer_mut() {
                    let _ = write_frame(writer, &bytes);
                }
            }
        }
    }

    /// Sends a single allowlisted `VaultRequest` directly to the `Vault` process (or Vault qube).
    pub fn vault_request(&self, req: VaultRequest) -> io::Result<VaultResponse> {
        let encoded = req.encode()?;
        let mut guard = self.vault_pipe.lock().unwrap_or_else(|e| e.into_inner());
        let raw = match &mut *guard {
            ScreenVaultPipe::Local { reader, writer } => {
                write_frame(writer, &encoded)?;
                read_frame(reader)?
            }
            ScreenVaultPipe::Qubes(Some(rpc)) => {
                let (reader, writer) = rpc.reader_writer_mut()?;
                write_frame(writer, &encoded)?;
                read_frame(reader)?
            }
            ScreenVaultPipe::Qubes(None) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "qrexec vault pipe closed",
                ));
            }
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "vault process closed pipe"))?;
        VaultResponse::decode(&raw)
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn fixed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn opt_fixed32(&mut self, data: Option<&[u8; 32]>) {
        match data {
            Some(bytes) => {
                self.u8(1);
                self.fixed(bytes);
            }
            None => self.u8(0),
        }
    }

    fn opt_u32(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.u8(1);
                self.u32(val);
            }
            None => self.u8(0),
        }
    }

    fn bytes(&mut self, data: &[u8], max_len: usize) -> io::Result<()> {
        if data.len() > max_len {
            return Err(invalid_data("IPC field exceeds limit"));
        }
        self.u32(data.len() as u32);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn opt_bytes(&mut self, data: Option<&[u8]>, max_len: usize) -> io::Result<()> {
        match data {
            Some(slice) => {
                self.u8(1);
                self.bytes(slice, max_len)
            }
            None => {
                self.u8(0);
                Ok(())
            }
        }
    }

    fn str(&mut self, s: &str, max_len: usize) -> io::Result<()> {
        self.bytes(s.as_bytes(), max_len)
    }

    fn opt_str(&mut self, s: Option<&str>, max_len: usize) -> io::Result<()> {
        self.opt_bytes(s.map(str::as_bytes), max_len)
    }

    fn keys32(&mut self, keys: &[[u8; 32]], max_count: usize) -> io::Result<()> {
        if keys.len() > max_count {
            return Err(invalid_data("IPC key list exceeds limit"));
        }
        self.u32(keys.len() as u32);
        for key in keys {
            self.fixed(key);
        }
        Ok(())
    }

    fn peer_identity(&mut self, peer: &PeerIdentity) {
        self.fixed(&peer.signing_public);
        self.fixed(&peer.x25519_public);
    }

    fn peer_endpoint(&mut self, peer: &PeerEndpoint) -> io::Result<()> {
        self.str(&peer.destination, 1_024)?;
        self.fixed(&peer.signing_public);
        self.fixed(&peer.x25519_public);
        self.opt_str(peer.route_override.as_deref(), 256)
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| invalid_data("IPC offset overflow"))?;
        if end > self.buf.len() {
            return Err(invalid_data("truncated IPC payload"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid_data("invalid boolean byte")),
        }
    }

    fn u32(&mut self) -> io::Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> io::Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn i64(&mut self) -> io::Result<i64> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn fixed<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| invalid_data("invalid fixed array length"))
    }

    fn opt_fixed32(&mut self) -> io::Result<Option<[u8; 32]>> {
        if self.bool()? {
            Ok(Some(self.fixed::<32>()?))
        } else {
            Ok(None)
        }
    }

    fn opt_u32(&mut self) -> io::Result<Option<u32>> {
        if self.bool()? {
            Ok(Some(self.u32()?))
        } else {
            Ok(None)
        }
    }

    fn bytes(&mut self, max_len: usize) -> io::Result<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > max_len {
            return Err(invalid_data("IPC field exceeds limit"));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn opt_bytes(&mut self, max_len: usize) -> io::Result<Option<Vec<u8>>> {
        if self.bool()? {
            Ok(Some(self.bytes(max_len)?))
        } else {
            Ok(None)
        }
    }

    fn str(&mut self, max_len: usize) -> io::Result<String> {
        let raw = self.bytes(max_len)?;
        String::from_utf8(raw).map_err(|_| invalid_data("non-UTF8 IPC string"))
    }

    fn opt_str(&mut self, max_len: usize) -> io::Result<Option<String>> {
        if self.bool()? {
            Ok(Some(self.str(max_len)?))
        } else {
            Ok(None)
        }
    }

    fn keys32(&mut self, max_count: usize) -> io::Result<Vec<[u8; 32]>> {
        let count = self.u32()? as usize;
        if count > max_count {
            return Err(invalid_data("IPC key list exceeds limit"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.fixed::<32>()?);
        }
        Ok(out)
    }

    fn peer_identity(&mut self) -> io::Result<PeerIdentity> {
        Ok(PeerIdentity {
            signing_public: self.fixed::<32>()?,
            x25519_public: self.fixed::<32>()?,
        })
    }

    fn peer_endpoint(&mut self) -> io::Result<PeerEndpoint> {
        Ok(PeerEndpoint {
            destination: self.str(1_024)?,
            signing_public: self.fixed::<32>()?,
            x25519_public: self.fixed::<32>()?,
            route_override: self.opt_str(256)?,
        })
    }

    fn expect_eof(&self) -> io::Result<()> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(invalid_data("trailing bytes in IPC payload"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tarpit() -> TarpitPolicy {
        TarpitPolicy {
            base_memory_kib: 1_024,
            max_memory_kib: 4_096,
            base_iterations: 1,
            max_extra_iterations: 4,
            parallelism: 1,
        }
    }

    #[test]
    fn ipc_frame_roundtrip_and_oversize_rejection() {
        let (mut r, mut w) = io::pipe().expect("create pipe");
        let payload = b"hello isolated pipe";
        write_frame(&mut w, payload).expect("write frame");
        assert_eq!(
            read_frame(&mut r).expect("read frame").as_deref(),
            Some(&payload[..])
        );

        let too_big = vec![0xAAu8; MAX_IPC_FRAME_BYTES + 1];
        assert!(write_frame(&mut w, &too_big).is_err());

        // Bad magic must fail closed.
        w.write_all(b"NOPE\x00\x00\x00\x04test").expect("write bad");
        assert!(read_frame(&mut r).is_err());

        // Clean EOF returns Ok(None).
        drop(w);
        assert_eq!(read_frame(&mut r).expect("eof"), None);
    }

    #[test]
    fn vault_service_allowlist_forbids_network_from_signing_or_unlocking() {
        let store = LocalStore::open_in_memory().expect("in-memory db");
        let mut alice = VaultService::new(test_tarpit(), Some(store), None);
        let mut bob = VaultService::new(test_tarpit(), None, None);

        // Screen creates Alice and Bob vaults.
        let (alice_resp, cont) = alice.handle_request(
            VaultCaller::Screen,
            VaultRequest::CreateVault {
                passphrase: b"alice-pw".to_vec(),
                keyfile: None,
                enable_totp: false,
            },
        );
        assert!(cont);
        let (alice_sig, alice_x) = match alice_resp {
            VaultResponse::VaultIdentity {
                signing_public,
                x25519_public,
                ..
            } => (signing_public, x25519_public),
            other => panic!("unexpected response: {other:?}"),
        };

        let (bob_resp, _) = bob.handle_request(
            VaultCaller::Screen,
            VaultRequest::CreateVault {
                passphrase: b"bob-pw".to_vec(),
                keyfile: None,
                enable_totp: false,
            },
        );
        let (bob_sig, bob_x) = match bob_resp {
            VaultResponse::VaultIdentity {
                signing_public,
                x25519_public,
                ..
            } => (signing_public, x25519_public),
            other => panic!("unexpected response: {other:?}"),
        };

        // Screen can sign valid .b32.i2p invites, but clearnet fails closed.
        let (ok_inv, _) = alice.handle_request(
            VaultCaller::Screen,
            VaultRequest::SignInvite {
                destination: "alice.b32.i2p".to_owned(),
                nickname_hint: Some("Alice".to_owned()),
                route_override: None,
            },
        );
        assert!(
            matches!(ok_inv, VaultResponse::SignedInviteUri(u) if u.starts_with("oort://invite/v1/"))
        );

        let (bad_inv, _) = alice.handle_request(
            VaultCaller::Screen,
            VaultRequest::SignInvite {
                destination: "evil.example.com".to_owned(),
                nickname_hint: None,
                route_override: None,
            },
        );
        assert!(matches!(bad_inv, VaultResponse::Error(_)));

        // Screen can ratchet-encrypt and ratchet-decrypt between Alice and Bob.
        let bob_id = PeerIdentity {
            signing_public: bob_sig,
            x25519_public: bob_x,
        };
        let alice_id = PeerIdentity {
            signing_public: alice_sig,
            x25519_public: alice_x,
        };
        let (sealed, _) = alice.handle_request(
            VaultCaller::Screen,
            VaultRequest::RatchetEncrypt {
                peer_id: "bob".to_owned(),
                peer: bob_id,
                conversation_id: "dm-ab".to_owned(),
                timestamp: 1_700_000_000,
                plaintext: b"ratchet-ipc".to_vec(),
            },
        );
        let (nonce, ciphertext) = match sealed {
            VaultResponse::SealedWire { nonce, ciphertext } => (nonce, ciphertext),
            other => panic!("expected SealedWire, got {other:?}"),
        };
        let (opened, _) = bob.handle_request(
            VaultCaller::Screen,
            VaultRequest::RatchetDecrypt {
                peer_id: "alice".to_owned(),
                peer: alice_id,
                conversation_id: "dm-ab".to_owned(),
                timestamp: 1_700_000_000,
                nonce,
                ciphertext: ciphertext.clone(),
            },
        );
        assert_eq!(opened, VaultResponse::Plaintext(b"ratchet-ipc".to_vec()));

        // Network MAY store ciphertext & list digests, but MUST NOT unlock/sign/decrypt.
        let msg_id = [0x42; 32];
        let (stored, _) = alice.handle_request(
            VaultCaller::Network,
            VaultRequest::StoreInboundCiphertext {
                msg_id,
                conversation_id: "dm-ab".to_owned(),
                nonce,
                ciphertext: ciphertext.clone(),
                timestamp: 1_700_000_000,
            },
        );
        assert_eq!(stored, VaultResponse::Ok);

        let (digests, _) = alice.handle_request(
            VaultCaller::Network,
            VaultRequest::ListMessageDigests {
                conversation_id: "dm-ab".to_owned(),
                offset: 0,
                limit: 512,
            },
        );
        assert_eq!(
            digests,
            VaultResponse::Digests {
                digests: vec![msg_id],
                total: 1,
                has_more: false,
            }
        );

        for forbidden in [
            VaultRequest::UnlockVault {
                passphrase: b"pw".to_vec(),
                keyfile: None,
                totp_code: None,
                unix_secs: 0,
            },
            VaultRequest::SignInvite {
                destination: "alice.b32.i2p".to_owned(),
                nickname_hint: None,
                route_override: None,
            },
            VaultRequest::RatchetDecrypt {
                peer_id: "bob".to_owned(),
                peer: bob_id,
                conversation_id: "dm-ab".to_owned(),
                timestamp: 1_700_000_000,
                nonce,
                ciphertext,
            },
        ] {
            let (resp, _) = alice.handle_request(VaultCaller::Network, forbidden);
            assert!(matches!(resp, VaultResponse::Error(_)));
        }

        // Roundtrip encode/decode check on VaultRequest.
        let req = VaultRequest::SignMemberAddition {
            conversation_id: "grp1".to_owned(),
            new_member: PeerEndpoint {
                destination: "bob.b32.i2p".to_owned(),
                signing_public: bob_sig,
                x25519_public: bob_x,
                route_override: None,
            },
            member_binding_sig: [0x55; 64],
            added_at: 1_700_000_050,
        };
        assert_eq!(
            VaultRequest::decode(&req.encode().expect("enc")).expect("dec"),
            req
        );
    }

    #[test]
    fn named_profiles_create_reopen_and_preserve_original() {
        let dir = env::temp_dir().join(format!("oortprofiles{}{}", std::process::id(), unix_now_secs()));
        let path = dir.join(VAULT_HEADER_FILENAME);
        let open = || VaultService::new(test_tarpit(), None, Some(path.clone()));
        let select = |name: &str, signup| VaultRequest::SelectProfile {
            username: name.into(), signup,
        };
        let screen = |svc: &mut VaultService, request: VaultRequest| {
            let bytes = request.encode().unwrap();
            svc.handle_request(VaultCaller::Screen, VaultRequest::decode(&bytes).unwrap()).0
        };
        let create = || VaultRequest::CreateVault {
            passphrase: b"my test phrase".to_vec(), keyfile: None, enable_totp: false,
        };
        let login = |pw: &[u8]| VaultRequest::UnlockVault {
            passphrase: pw.to_vec(), keyfile: None, totp_code: None, unix_secs: unix_now_secs(),
        };
        let identity = |r| match r {
            VaultResponse::VaultIdentity { signing_public, .. } => signing_public,
            other => panic!("expected login success, got {other:?}"),
        };
        let original = identity(screen(&mut open(), create()));
        let saved = fs::read(&path).unwrap();
        let mut first = open();
        assert!(matches!(first.handle_request(VaultCaller::Network, select("Fern", true)).0,
            VaultResponse::Error(_)));
        assert_eq!(screen(&mut first, select("Fern", true)), VaultResponse::Ok);
        let fern = identity(screen(&mut first, create()));
        assert_ne!(fern, original);
        assert_eq!(screen(&mut first, VaultRequest::LockVault), VaultResponse::Ok);
        assert!(matches!(screen(&mut first, select("Other", true)), VaultResponse::Error(_)));
        assert_eq!(identity(screen(&mut first, login(b"my test phrase"))), fern);
        drop(first);
        let mut second = open();
        assert!(matches!(screen(&mut second, select(" fern ", true)), VaultResponse::Error(_)));
        assert!(matches!(screen(&mut second, select("missing", false)), VaultResponse::Error(_)));
        assert_eq!(screen(&mut second, select("FERN", false)), VaultResponse::Ok);
        assert!(matches!(screen(&mut second, login(b"wrong")), VaultResponse::Error(_)));
        assert_eq!(identity(screen(&mut second, login(b"my test phrase"))), fern);
        drop(second);
        let mut legacy = open();
        assert_eq!(screen(&mut legacy, select("", false)), VaultResponse::Ok);
        assert_eq!(identity(screen(&mut legacy, login(b"my test phrase"))), original);
        drop(legacy);
        assert_eq!(fs::read(&path).unwrap(), saved);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn create_vault_refuses_overwrite_and_returns_totp_secret_once() {
        let unique = format!("oorttestvault{}{}", std::process::id(), unix_now_secs());
        let dir = env::temp_dir().join(unique);
        let header_path = dir.join(VAULT_HEADER_FILENAME);
        let mut svc = VaultService::new(test_tarpit(), None, Some(header_path.clone()));

        let (create_resp, _) = svc.handle_request(
            VaultCaller::Screen,
            VaultRequest::CreateVault {
                passphrase: b"correct-horse".to_vec(),
                keyfile: None,
                enable_totp: true,
            },
        );
        let totp_secret = match create_resp {
            VaultResponse::VaultIdentity {
                totp_enabled: true,
                totp_setup_secret: Some(secret),
                ..
            } => secret,
            other => panic!("expected VaultIdentity with totp_setup_secret, got {other:?}"),
        };
        let original_bytes = fs::read(&header_path).expect("vault header written");

        // Second CreateVault must fail closed without overwriting vault.bin.
        let (overwrite_resp, _) = svc.handle_request(
            VaultCaller::Screen,
            VaultRequest::CreateVault {
                passphrase: b"other-pass".to_vec(),
                keyfile: None,
                enable_totp: false,
            },
        );
        assert!(matches!(overwrite_resp, VaultResponse::Error(_)));
        assert_eq!(fs::read(&header_path).expect("read after"), original_bytes);

        // Lock and unlock using the setup secret's matching TOTP code; secret is NOT returned again.
        let (lock_resp, _) = svc.handle_request(VaultCaller::Screen, VaultRequest::LockVault);
        assert_eq!(lock_resp, VaultResponse::Ok);

        let unix_secs = 1_700_000_000u64;
        let step = unix_secs / 30;
        let mac = blake3::keyed_hash(&totp_secret, &step.to_be_bytes());
        let b = mac.as_bytes();
        let off = (b[31] & 0x0F) as usize;
        let code = (u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) & 0x7FFF_FFFF)
            % 1_000_000;

        let (unlock_resp, _) = svc.handle_request(
            VaultCaller::Screen,
            VaultRequest::UnlockVault {
                passphrase: b"correct-horse".to_vec(),
                keyfile: None,
                totp_code: Some(code),
                unix_secs,
            },
        );
        assert!(matches!(
            unlock_resp,
            VaultResponse::VaultIdentity {
                totp_enabled: true,
                totp_setup_secret: None,
                ..
            }
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_message_digests_paginates_past_512_without_closing_pipe() {
        let store = LocalStore::open_in_memory().expect("in-memory db");
        for i in 0u32..600 {
            let mut msg_id = [0u8; 32];
            msg_id[..4].copy_from_slice(&i.to_be_bytes());
            store
                .insert_message(&MessageRecord {
                    msg_id,
                    conversation_id: "grp-big".to_owned(),
                    nonce: [0x11; 12],
                    ciphertext: vec![0xAA, 0xBB],
                    timestamp: 1_700_000_000 + i64::from(i),
                    status: DeliveryStatus::Delivered,
                })
                .expect("insert msg");
        }

        let service = Arc::new(Mutex::new(VaultService::new(
            test_tarpit(),
            Some(store),
            None,
        )));
        let (mut c2s_r, mut c2s_w) = io::pipe().expect("c2s pipe");
        let (mut s2c_r, mut s2c_w) = io::pipe().expect("s2c pipe");

        let server_svc = Arc::clone(&service);
        let server = thread::spawn(move || {
            serve_vault_pipe(&server_svc, VaultCaller::Network, &mut c2s_r, &mut s2c_w)
                .expect("serve pipe");
        });

        let send = |w: &mut io::PipeWriter, r: &mut io::PipeReader, req: VaultRequest| {
            let enc = req.encode().expect("encode req");
            write_frame(w, &enc).expect("write req");
            let raw = read_frame(r).expect("read resp").expect("non-eof");
            VaultResponse::decode(&raw).expect("decode resp")
        };

        let page1 = send(
            &mut c2s_w,
            &mut s2c_r,
            VaultRequest::ListMessageDigests {
                conversation_id: "grp-big".to_owned(),
                offset: 0,
                limit: 512,
            },
        );
        match page1 {
            VaultResponse::Digests {
                digests,
                total,
                has_more,
            } => {
                assert_eq!(digests.len(), 512);
                assert_eq!(total, 600);
                assert!(has_more);
            }
            other => panic!("unexpected page1: {other:?}"),
        }

        let page2 = send(
            &mut c2s_w,
            &mut s2c_r,
            VaultRequest::ListMessageDigests {
                conversation_id: "grp-big".to_owned(),
                offset: 512,
                limit: 512,
            },
        );
        match page2 {
            VaultResponse::Digests {
                digests,
                total,
                has_more,
            } => {
                assert_eq!(digests.len(), 88);
                assert_eq!(total, 600);
                assert!(!has_more);
            }
            other => panic!("unexpected page2: {other:?}"),
        }

        // Pipe must remain healthy for subsequent requests.
        let status = send(&mut c2s_w, &mut s2c_r, VaultRequest::Status);
        assert!(matches!(status, VaultResponse::Status { .. }));

        drop(c2s_w);
        server.join().expect("server thread join");
    }

    #[test]
    fn send_direct_message_persists_ratchet_readable_history_and_encrypted_outbox() {
        let alice_store = LocalStore::open_in_memory().expect("alice db");
        let bob_store = LocalStore::open_in_memory().expect("bob db");
        let mut alice = VaultService::new(test_tarpit(), Some(alice_store), None);
        let mut bob = VaultService::new(test_tarpit(), Some(bob_store), None);

        let (alice_sig, alice_x) = match alice
            .handle_request(
                VaultCaller::Screen,
                VaultRequest::CreateVault {
                    passphrase: b"alice-pw".to_vec(),
                    keyfile: None,
                    enable_totp: false,
                },
            )
            .0
        {
            VaultResponse::VaultIdentity {
                signing_public,
                x25519_public,
                ..
            } => (signing_public, x25519_public),
            other => panic!("unexpected alice create: {other:?}"),
        };

        let (bob_sig, bob_x) = match bob
            .handle_request(
                VaultCaller::Screen,
                VaultRequest::CreateVault {
                    passphrase: b"bob-pw".to_vec(),
                    keyfile: None,
                    enable_totp: false,
                },
            )
            .0
        {
            VaultResponse::VaultIdentity {
                signing_public,
                x25519_public,
                ..
            } => (signing_public, x25519_public),
            other => panic!("unexpected bob create: {other:?}"),
        };

        let conv_id = dm_conversation_id(&alice_sig, &bob_sig);
        let bob_peer = PeerIdentity {
            signing_public: bob_sig,
            x25519_public: bob_x,
        };
        let alice_peer = PeerIdentity {
            signing_public: alice_sig,
            x25519_public: alice_x,
        };

        let (r1, _) = alice.handle_request(
            VaultCaller::Screen,
            VaultRequest::SendDirectMessage {
                peer_id: "bob".to_owned(),
                peer: bob_peer,
                destination: "bob.b32.i2p".to_owned(),
                route_override: None,
                conversation_id: conv_id.clone(),
                timestamp: 1_700_000_001,
                plaintext: b"first secret".to_vec(),
            },
        );
        assert!(matches!(r1, VaultResponse::MessageSaved { .. }));

        // Lock and unlock Alice: persisted ratchet must advance cleanly without reusing keys.
        alice.handle_request(VaultCaller::Screen, VaultRequest::LockVault);
        let (u, _) = alice.handle_request(
            VaultCaller::Screen,
            VaultRequest::UnlockVault {
                passphrase: b"alice-pw".to_vec(),
                keyfile: None,
                totp_code: None,
                unix_secs: 1_700_000_002,
            },
        );
        assert!(matches!(u, VaultResponse::VaultIdentity { .. }));

        let (r2, _) = alice.handle_request(
            VaultCaller::Screen,
            VaultRequest::SendDirectMessage {
                peer_id: "bob".to_owned(),
                peer: bob_peer,
                destination: "bob.b32.i2p".to_owned(),
                route_override: None,
                conversation_id: conv_id.clone(),
                timestamp: 1_700_000_003,
                plaintext: b"second secret".to_vec(),
            },
        );
        assert!(matches!(r2, VaultResponse::MessageSaved { .. }));

        // Raw SQLite outbox rows must not leak plaintext .b32.i2p destinations.
        let raw_outbox = alice
            .store
            .as_ref()
            .expect("alice store")
            .list_pending_outbox()
            .expect("raw outbox");
        assert_eq!(raw_outbox.len(), 2);
        for row in &raw_outbox {
            assert!(
                !row.dest_ciphertext
                    .windows(b"bob.b32.i2p".len())
                    .any(|w| w == b"bob.b32.i2p")
            );
            assert_ne!(row.destination_tag, fallback_outbox_tag("bob.b32.i2p"));
        }

        // Network receives decrypted outbox destinations over the allowlisted request.
        let (outbox_resp, _) =
            alice.handle_request(VaultCaller::Network, VaultRequest::ListPendingOutbox);
        let entries = match outbox_resp {
            VaultResponse::PendingOutbox(e) => e,
            other => panic!("expected PendingOutbox, got {other:?}"),
        };
        assert_eq!(entries.len(), 2);
        let mut nonces = Vec::new();
        let expected_bodies = ["first secret", "second secret"];
        for (entry, expected) in entries.iter().zip(expected_bodies.iter()) {
            assert_eq!(entry.destination, "bob.b32.i2p");
            match SyncWirePacket::decode(&entry.packet_blob).expect("wire decode") {
                SyncWirePacket::EncryptedMessage {
                    conversation_id,
                    timestamp,
                    nonce,
                    ciphertext,
                } => {
                    nonces.push(nonce);
                    let (opened, _) = bob.handle_request(
                        VaultCaller::Screen,
                        VaultRequest::RatchetDecrypt {
                            peer_id: "alice".to_owned(),
                            peer: alice_peer,
                            conversation_id,
                            timestamp,
                            nonce,
                            ciphertext,
                        },
                    );
                    assert_eq!(
                        opened,
                        VaultResponse::Plaintext(expected.as_bytes().to_vec())
                    );
                }
                other => panic!("unexpected wire packet: {other:?}"),
            }
        }
        assert_ne!(nonces[0], nonces[1]);

        // Alice's local message history remains readable after lock/unlock.
        let (hist, _) = alice.handle_request(
            VaultCaller::Screen,
            VaultRequest::ListMessages {
                conversation_id: conv_id,
                peer_id: Some("bob".to_owned()),
                peer: Some(bob_peer),
                limit: 50,
            },
        );
        match hist {
            VaultResponse::Messages(msgs) => {
                assert_eq!(msgs.len(), 2);
                assert_eq!(msgs[0].body, "first secret");
                assert!(msgs[0].outgoing);
                assert_eq!(msgs[1].body, "second secret");
                assert!(msgs[1].outgoing);
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn transport_destination_ipc_is_network_only_write_once_and_exposed_in_status() {
        let store = LocalStore::open_in_memory().expect("in-memory db");
        let mut svc = VaultService::new(test_tarpit(), Some(store), None);

        let (create_resp, _) = svc.handle_request(
            VaultCaller::Screen,
            VaultRequest::CreateVault {
                passphrase: b"dest-ipc-pw".to_vec(),
                keyfile: None,
                enable_totp: false,
            },
        );
        assert!(matches!(create_resp, VaultResponse::VaultIdentity { .. }));

        let b32 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst.b32.i2p";
        let sam_key = b"MockPrivateSamKeyBase64~-==".to_vec();

        // Screen must NEVER fetch or store the SAM private key.
        let (denied_get, _) =
            svc.handle_request(VaultCaller::Screen, VaultRequest::GetTransportDestination);
        assert!(matches!(denied_get, VaultResponse::Error(_)));
        let (denied_store, _) = svc.handle_request(
            VaultCaller::Screen,
            VaultRequest::StoreTransportDestination {
                local_destination: b32.to_owned(),
                sam_private_key: sam_key.clone(),
            },
        );
        assert!(matches!(denied_store, VaultResponse::Error(_)));

        // Network initially sees None.
        let (empty, _) =
            svc.handle_request(VaultCaller::Network, VaultRequest::GetTransportDestination);
        assert_eq!(
            empty,
            VaultResponse::TransportDestination {
                local_destination: None,
                sam_private_key: None,
            }
        );

        // Network can store once; a second overwrite attempt must fail closed.
        let (stored, _) = svc.handle_request(
            VaultCaller::Network,
            VaultRequest::StoreTransportDestination {
                local_destination: b32.to_owned(),
                sam_private_key: sam_key.clone(),
            },
        );
        assert_eq!(stored, VaultResponse::Ok);

        let (overwrite, _) = svc.handle_request(
            VaultCaller::Network,
            VaultRequest::StoreTransportDestination {
                local_destination: "other.b32.i2p".to_owned(),
                sam_private_key: b"OtherKey~-==".to_vec(),
            },
        );
        assert!(matches!(overwrite, VaultResponse::Error(_)));

        // Raw SQLite ciphertext must not contain the plaintext SAM private key.
        let raw_rec = svc
            .store
            .as_ref()
            .expect("store")
            .get_transport_destination()
            .expect("get raw")
            .expect("record exists");
        assert_eq!(raw_rec.local_destination, b32);
        assert!(
            !raw_rec
                .ciphertext
                .windows(sam_key.len())
                .any(|w| w == sam_key.as_slice())
        );

        // Network retrieves the decrypted key while Screen only sees the public .b32.i2p via Status.
        let (fetched, _) =
            svc.handle_request(VaultCaller::Network, VaultRequest::GetTransportDestination);
        assert_eq!(
            fetched,
            VaultResponse::TransportDestination {
                local_destination: Some(b32.to_owned()),
                sam_private_key: Some(sam_key),
            }
        );

        let (status, _) = svc.handle_request(VaultCaller::Screen, VaultRequest::Status);
        assert!(matches!(
            status,
            VaultResponse::Status {
                unlocked: true,
                local_destination: Some(ref d),
                ..
            } if d == b32
        ));

        // Roundtrip encode/decode check on new IPC variants.
        let req = VaultRequest::StoreTransportDestination {
            local_destination: b32.to_owned(),
            sam_private_key: b"AbCd~-==".to_vec(),
        };
        assert_eq!(
            VaultRequest::decode(&req.encode().expect("enc req")).expect("dec req"),
            req
        );
        let resp = VaultResponse::TransportDestination {
            local_destination: Some(b32.to_owned()),
            sam_private_key: Some(b"AbCd~-==".to_vec()),
        };
        assert_eq!(
            VaultResponse::decode(&resp.encode().expect("enc resp")).expect("dec resp"),
            resp
        );
    }

    #[test]
    fn macos_seatbelt_profiles_enforce_role_boundaries() {
        assert!(build_macos_seatbelt_profile(ProcessRole::Launcher, None).is_none());

        let dir = Path::new("/tmp/oort \"vault\"\\data");
        let vault = build_macos_seatbelt_profile(ProcessRole::Vault, Some(dir)).unwrap();
        assert!(vault.contains("(deny network-outbound)"));
        assert!(vault.contains("(deny network-inbound)"));

        let net = build_macos_seatbelt_profile(ProcessRole::Network, Some(dir)).unwrap();
        assert!(net.contains("deny file-read-data"));
        assert!(net.contains("\\\"vault\\\"\\\\data"));
        assert!(net.contains("localhost:*"));
        assert!(!net.contains("127.0.0.1:*"));

        let screen = build_macos_seatbelt_profile(ProcessRole::Screen, Some(dir)).unwrap();
        assert!(screen.contains("(deny network-outbound)"));
        assert!(screen.contains("deny file-read-data"));
    }

    #[test]
    fn linux_bpf_filter_structure_is_valid() {
        let f = build_linux_no_inet_bpf_for(0xc000_003e, 41);
        assert_eq!(f.len(), 9);
        assert_eq!(1 + 1 + f[1].jf as usize, 7); // arch mismatch -> ALLOW
        assert_eq!(3 + 1 + f[3].jf as usize, 7); // non-socket -> ALLOW
        assert_eq!(5 + 1 + f[5].jt as usize, 8); // AF_INET -> ERRNO(EPERM)
        assert_eq!(6 + 1 + f[6].jt as usize, 8); // AF_INET6 -> ERRNO(EPERM)
        assert_eq!(f[7].k, 0x7fff_0000);
        assert_eq!(f[8].k, 0x0005_0001);
    }

    #[test]
    fn parse_role_args_supports_qubes_and_verify_flags() {
        let default = parse_role_args(["oort"]).expect("default args");
        assert_eq!(default.role, ProcessRole::Launcher);
        assert!(!default.role_explicit);
        assert!(!default.qubes);
        assert_eq!(default.qubes_caller, None);
        assert_eq!(default.vault_vm, None);
        assert!(!default.print_qubes_policy);
        assert_eq!(default.verify_release, None);

        let vault_screen = parse_role_args([
            "oort",
            "--role",
            "vault",
            "--qubes-caller",
            "screen",
            "--vault-vm",
            "vaultbox",
        ])
        .expect("vault screen args");
        assert_eq!(vault_screen.role, ProcessRole::Vault);
        assert!(vault_screen.role_explicit);
        assert!(vault_screen.qubes);
        assert_eq!(vault_screen.qubes_caller, Some(VaultCaller::Screen));
        assert_eq!(vault_screen.vault_vm.as_deref(), Some("vaultbox"));

        let vault_net = parse_role_args([
            "oort",
            "--role",
            "vault",
            "--qubes",
            "--qubes-caller",
            "network",
        ])
        .expect("vault network args");
        assert_eq!(vault_net.qubes_caller, Some(VaultCaller::Network));

        let policy = parse_role_args(["oort", "--qubes-policy"]).expect("policy flag");
        assert!(policy.print_qubes_policy);

        let verify = parse_role_args([
            "oort",
            "--verify-release",
            "checksums.b3",
            "checksums.b3.sig",
            "releasekey.pub",
        ])
        .expect("verify args");
        assert_eq!(
            verify.verify_release,
            Some((
                "checksums.b3".to_owned(),
                "checksums.b3.sig".to_owned(),
                "releasekey.pub".to_owned()
            ))
        );

        assert!(parse_role_args(["oort", "--qubes-caller", "dom0"]).is_err());
        assert!(parse_role_args(["oort", "--vault-vm"]).is_err());
        assert!(parse_role_args(["oort", "--verify-release", "a", "b"]).is_err());
    }
}
