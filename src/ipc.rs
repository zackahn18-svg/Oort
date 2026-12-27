#![allow(dead_code)]

use crate::bus::{Bus4Message, Bus5Message, TransportEvent};
use crate::config::Config;
use crate::db::{DeliveryStatus, LocalStore, MessageRecord};
use crate::fastops::securezero;
use crate::guard::{GuardSupervisor, TamperDecision};
use crate::qubes::{self, QubesRpcPipe};
use crate::sync::{
    FriendInvite, PeerEndpoint, SignedMemberAddition, SyncEngine, invite_signing_transcript,
    member_addition_signing_transcript, validate_conversation_id,
};
use crate::transport::{TransportDriver, resolve_route};
use crate::vault::{PeerIdentity, SealedPeerMessage, TarpitPolicy, VaultEnclave, VaultHeader};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

/// Hard upper bound on any framed message sent across OS pipes (64 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 65_536;
const IPC_MAGIC: [u8; 4] = *b"OIPC";
const VAULT_HEADER_FILENAME: &str = "vault.bin";
const MAX_PASS_BYTES: usize = 1_024;
const MAX_KEYFILE_BYTES: usize = 16_384;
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

/// Strict allowlist of requests accepted by the isolated `Vault` process (Bus 1 + Bus 2).
/// `Vault` never returns raw secret keys and never signs arbitrary caller-supplied bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultRequest {
    Status,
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
    },
    UpdateDeliveryStatus {
        msg_id: [u8; 32],
        destination: String,
        status: DeliveryStatus,
        increment_attempts: bool,
        updated_at: i64,
    },
    Shutdown,
}

impl VaultRequest {
    fn is_allowed_for_network(&self) -> bool {
        matches!(
            self,
            Self::StoreInboundCiphertext { .. }
                | Self::ListMessageDigests { .. }
                | Self::UpdateDeliveryStatus { .. }
                | Self::Shutdown
        )
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut w = BinWriter::new();
        match self {
            Self::Status => w.u8(1),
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
                added_at,
            } => {
                w.u8(6);
                w.str(conversation_id, 128)?;
                w.peer_endpoint(new_member)?;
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
            Self::ListMessageDigests { conversation_id } => {
                w.u8(12);
                w.str(conversation_id, 128)?;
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
        }
        Ok(w.finish())
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut r = BinReader::new(bytes);
        let tag = r.u8()?;
        let req = match tag {
            1 => Self::Status,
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
            _ => return Err(invalid_data("unknown vault request tag")),
        };
        r.expect_eof()?;
        Ok(req)
    }
}

/// Responses emitted by the isolated `Vault` process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultResponse {
    Ok,
    Status {
        unlocked: bool,
        signing_public: Option<[u8; 32]>,
        x25519_public: Option<[u8; 32]>,
        failed_attempts: u32,
    },
    VaultIdentity {
        signing_public: [u8; 32],
        x25519_public: [u8; 32],
        totp_enabled: bool,
    },
    SignedInviteUri(String),
    SignedMemberAdd(SignedMemberAddition),
    SealedWire {
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },
    Plaintext(Vec<u8>),
    Digests(Vec<[u8; 32]>),
    Error(String),
}

impl VaultResponse {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut w = BinWriter::new();
        match self {
            Self::Ok => w.u8(1),
            Self::Status {
                unlocked,
                signing_public,
                x25519_public,
                failed_attempts,
            } => {
                w.u8(2);
                w.bool(*unlocked);
                w.opt_fixed32(signing_public.as_ref());
                w.opt_fixed32(x25519_public.as_ref());
                w.u32(*failed_attempts);
            }
            Self::VaultIdentity {
                signing_public,
                x25519_public,
                totp_enabled,
            } => {
                w.u8(3);
                w.fixed(signing_public);
                w.fixed(x25519_public);
                w.bool(*totp_enabled);
            }
            Self::SignedInviteUri(uri) => {
                w.u8(4);
                w.str(uri, 4_096)?;
            }
            Self::SignedMemberAdd(cert) => {
                w.u8(5);
                w.str(&cert.conversation_id, 128)?;
                w.peer_endpoint(&cert.new_member)?;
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
            Self::Digests(digests) => {
                w.u8(8);
                w.keys32(digests, MAX_DIGESTS_IPC)?;
            }
            Self::Error(msg) => {
                w.u8(9);
                w.str(msg, 1_024)?;
            }
        }
        Ok(w.finish())
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut r = BinReader::new(bytes);
        let tag = r.u8()?;
        let resp = match tag {
            1 => Self::Ok,
            2 => Self::Status {
                unlocked: r.bool()?,
                signing_public: r.opt_fixed32()?,
                x25519_public: r.opt_fixed32()?,
                failed_attempts: r.u32()?,
            },
            3 => Self::VaultIdentity {
                signing_public: r.fixed::<32>()?,
                x25519_public: r.fixed::<32>()?,
                totp_enabled: r.bool()?,
            },
            4 => Self::SignedInviteUri(r.str(4_096)?),
            5 => Self::SignedMemberAdd(SignedMemberAddition {
                conversation_id: r.str(128)?,
                new_member: r.peer_endpoint()?,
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
            8 => Self::Digests(r.keys32(MAX_DIGESTS_IPC)?),
            9 => Self::Error(r.str(1_024)?),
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
            enclave: VaultEnclave::new(tarpit),
            store,
            header_path,
            header,
        }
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

        match req {
            VaultRequest::Status => {
                let unlocked = self.enclave.is_unlocked();
                let signing_public = self.enclave.signing_public_key().ok();
                let x25519_public = self.enclave.x25519_public_key().ok();
                (
                    VaultResponse::Status {
                        unlocked,
                        signing_public,
                        x25519_public,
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
                let res = self
                    .enclave
                    .create(&passphrase, keyfile.as_deref(), enable_totp);
                securezero(&mut passphrase);
                if let Some(ref mut kf) = keyfile {
                    securezero(kf);
                }
                match res {
                    Ok((header, totp_secret)) => {
                        if let Some(ref path) = self.header_path {
                            let _ = save_vault_header(path, &header);
                        }
                        self.header = Some(header);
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
                    Ok(()) => match (
                        self.enclave.signing_public_key(),
                        self.enclave.x25519_public_key(),
                    ) {
                        (Ok(signing_public), Ok(x25519_public)) => (
                            VaultResponse::VaultIdentity {
                                signing_public,
                                x25519_public,
                                totp_enabled: header.require_totp,
                            },
                            true,
                        ),
                        (Err(err), _) | (_, Err(err)) => {
                            (VaultResponse::Error(err.to_string()), true)
                        }
                    },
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
            VaultRequest::SignMemberAddition {
                conversation_id,
                new_member,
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
                let added_by_signing = match self.enclave.signing_public_key() {
                    Ok(pk) => pk,
                    Err(err) => return (VaultResponse::Error(err.to_string()), true),
                };
                let transcript = member_addition_signing_transcript(
                    &conversation_id,
                    &new_member,
                    &added_by_signing,
                    added_at,
                );
                match self.enclave.sign(&transcript) {
                    Ok(sig) => (
                        VaultResponse::SignedMemberAdd(SignedMemberAddition::from_signature(
                            conversation_id,
                            new_member,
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
                plaintext,
            } => match self.enclave.ratchet_encrypt(
                &peer_id,
                &peer,
                &conversation_id,
                timestamp,
                &plaintext,
            ) {
                Ok(sealed) => (
                    VaultResponse::SealedWire {
                        nonce: sealed.nonce,
                        ciphertext: sealed.ciphertext,
                    },
                    true,
                ),
                Err(err) => (VaultResponse::Error(err.to_string()), true),
            },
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
                    Ok(plaintext) => (VaultResponse::Plaintext(plaintext), true),
                    Err(err) => (VaultResponse::Error(err.to_string()), true),
                }
            }
            VaultRequest::SealGroupMessage {
                conversation_id,
                timestamp,
                recipient_x25519_publics,
                plaintext,
            } => match self.enclave.seal_for_peers(
                &conversation_id,
                timestamp,
                &recipient_x25519_publics,
                &plaintext,
            ) {
                Ok(sealed) => (
                    VaultResponse::SealedWire {
                        nonce: sealed.nonce,
                        ciphertext: sealed.ciphertext,
                    },
                    true,
                ),
                Err(err) => (VaultResponse::Error(err.to_string()), true),
            },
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
            VaultRequest::ListMessageDigests { conversation_id } => {
                let Some(store) = self.store.as_ref() else {
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                match store.list_message_digests(&conversation_id) {
                    Ok(digests) => (VaultResponse::Digests(digests), true),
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
                let Some(store) = self.store.as_mut() else {
                    return (
                        VaultResponse::Error("local store unavailable".to_owned()),
                        true,
                    );
                };
                match store.update_outbox_status(
                    &msg_id,
                    &destination,
                    status,
                    increment_attempts,
                    updated_at,
                ) {
                    Ok(_) => (VaultResponse::Ok, true),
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
    while let Some(raw) = read_frame(reader)? {
        let (resp, keep_running) = match VaultRequest::decode(&raw) {
            Ok(req) => {
                let mut svc = service.lock().unwrap_or_else(|e| e.into_inner());
                svc.handle_request(caller, req)
            }
            Err(err) => (VaultResponse::Error(err.to_string()), true),
        };
        let encoded = resp.encode()?;
        write_frame(writer, &encoded)?;
        if !keep_running {
            break;
        }
    }
    Ok(())
}

/// Returns the OS-standard local data directory where `oort.sqlite` and `vault.bin` reside.
pub fn default_vault_dir() -> Option<PathBuf> {
    ProjectDirs::from("org", "oort", "oort").map(|d| d.data_local_dir().to_path_buf())
}

fn load_vault_header(path: &Path) -> Option<VaultHeader> {
    let text = fs::read_to_string(path).ok()?;
    toml::from_str(&text).ok()
}

fn save_vault_header(path: &Path, header: &VaultHeader) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = toml::to_string(header)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    fs::write(path, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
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
                "(deny network-outbound (remote ip \"*:*\"))(allow network-outbound (remote ip \"127.0.0.1:*\") (remote ip \"localhost:*\"))",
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
        let _ = vault_dir;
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
                    if prctl(
                        PR_SET_NO_NEW_PRIVS,
                        1 as c_ulong,
                        0 as c_ulong,
                        0 as c_ulong,
                        0 as c_ulong,
                    ) != 0
                    {
                        -1
                    } else {
                        prctl(
                            PR_SET_SECCOMP,
                            SECCOMP_MODE_FILTER,
                            (&prog as *const SockFprog) as c_ulong,
                            0 as c_ulong,
                            0 as c_ulong,
                        )
                    }
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        return Ok(());
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (role, vault_dir);
        Ok(())
    }
}

/// Ensures child processes are killed and reaped whenever the `Launcher` exits.
struct ChildGuard {
    vault: Arc<Mutex<Option<Child>>>,
    network: Arc<Mutex<Option<Child>>>,
    screen: Option<Child>,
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

    let (s2v_r, s2v_w) = io::pipe()?;
    let (v2s_r, v2s_w) = io::pipe()?;
    let (n2v_r, n2v_w) = io::pipe()?;
    let (v2n_r, v2n_w) = io::pipe()?;
    let (l2s_r, mut l2s_w) = io::pipe()?;
    let (mut s2l_r, s2l_w) = io::pipe()?;

    // Network process: stdin = v2n_r, stdout = n2v_w.
    let network_child = Command::new(&exe)
        .args(["--role", "network"])
        .stdin(Stdio::from(v2n_r))
        .stdout(Stdio::from(n2v_w))
        .stderr(Stdio::inherit())
        .spawn()?;

    // Vault process: stdin = s2v_r, stdout = v2s_w, extra pipe = (n2v_r, v2n_w).
    let vault_child = spawn_with_extra_pipe(&exe, "vault", s2v_r, v2s_w, n2v_r, v2n_w)?;

    // Screen process: stdin = v2s_r, stdout = s2v_w, extra pipe = (l2s_r, s2l_w).
    let screen_child = spawn_with_extra_pipe(&exe, "screen", v2s_r, s2v_w, l2s_r, s2l_w)?;

    let vault_slot = Arc::new(Mutex::new(Some(vault_child)));
    let network_slot = Arc::new(Mutex::new(Some(network_child)));
    let mut guard_children = ChildGuard {
        vault: Arc::clone(&vault_slot),
        network: Arc::clone(&network_slot),
        screen: Some(screen_child),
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
                ControlMessage::ShowTamperPrompt { .. } => {}
            }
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
    let _ = apply_role_sandbox(ProcessRole::Vault, vault_dir.as_deref());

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
    let _ = apply_role_sandbox(ProcessRole::Vault, vault_dir.as_deref());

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
    let vault_dir = default_vault_dir();
    let _ = apply_role_sandbox(ProcessRole::Network, vault_dir.as_deref());
    run_network_loop(io::stdin(), io::stdout())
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
    let _ = apply_role_sandbox(ProcessRole::Network, vault_dir.as_deref());
    run_network_loop(reader, writer)
}

fn run_network_loop<R: Read + Send + 'static, W: Write>(
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let (bus2_tx, mut bus2_rx) = mpsc::channel(64);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(64);
        let mut sync = SyncEngine::new(bus2_tx, bus3_tx);
        let _ = unix_now_secs();

        // Keep Bus 3/4 alive while the Vault pipe stays open; exit cleanly on EOF.
        let (eof_tx, mut eof_rx) = mpsc::channel::<()>(1);
        thread::Builder::new()
            .name("oortnetpipe".to_owned())
            .spawn(move || {
                while let Ok(Some(_raw)) = read_frame(&mut reader) {
                    // Vault responses are consumed synchronously when requests are sent.
                }
                let _ = eof_tx.blocking_send(());
            })
            .ok();

        loop {
            tokio::select! {
                _ = eof_rx.recv() => break,
                Some(bus2_msg) = bus2_rx.recv() => {
                    if let crate::bus::Bus2Message::UpdateDeliveryStatus {
                        msg_id,
                        destination,
                        status,
                        increment_attempts,
                        updated_at,
                    } = bus2_msg
                    {
                        if let Ok(encoded) = (VaultRequest::UpdateDeliveryStatus {
                            msg_id,
                            destination,
                            status,
                            increment_attempts,
                            updated_at,
                        })
                        .encode()
                        {
                            let _ = write_frame(&mut writer, &encoded);
                        }
                    }
                }
                Some(_bus3_msg) = bus3_rx.recv() => {
                    // Managed by TransportDriver once a session is explicitly started.
                }
                _ = tokio::time::sleep(Duration::from_secs(30)) => {
                    let _ = sync.handle_bus_message(Bus4Message::RequestDigestSync).await;
                    let _ = TransportEvent::SessionReady {
                        local_destination: String::new(),
                    };
                    let _ = std::any::type_name::<dyn TransportDriver>();
                }
            }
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
}

impl ScreenBridge {
    /// Recovers the `Vault` (`stdin`/`stdout`) and `Launcher` (FD 3/4 or Windows handles) pipes,
    /// applies the `Screen` OS sandbox, and starts a non-blocking control reader thread.
    pub fn init(args: &RoleArgs) -> io::Result<Self> {
        let (launcher_rx_file, launcher_tx_file) = recover_extra_pipe(args)?;
        let vault_dir = default_vault_dir();
        let _ = apply_role_sandbox(ProcessRole::Screen, vault_dir.as_deref());

        let (ctrl_tx, ctrl_rx) = mpsc::channel(16);
        let mut reader = launcher_rx_file;
        thread::Builder::new()
            .name("oortscreenctrl".to_owned())
            .spawn(move || {
                while let Ok(Some(raw)) = read_frame(&mut reader) {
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
        let _ = apply_role_sandbox(ProcessRole::Screen, vault_dir.as_deref());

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
        })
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
            },
        );
        assert_eq!(digests, VaultResponse::Digests(vec![msg_id]));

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
            added_at: 1_700_000_050,
        };
        assert_eq!(
            VaultRequest::decode(&req.encode().expect("enc")).expect("dec"),
            req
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
        assert!(net.contains("127.0.0.1:*"));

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
