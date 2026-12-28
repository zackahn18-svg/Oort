#![allow(dead_code)]

use crate::bus::Bus1Message;
use crate::fastops::{SecretBytes, cteq, securezero};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::mpsc;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

const VAULT_VERSION: u8 = 1;
const VAULT_AAD: &[u8] = b"oort.vault.v1";
const KEYFILE_CONTEXT: &str = "oort.vault.keyfile.v1";
const TARPIT_CONTEXT: &str = "oort.vault.tarpit.v1";
const SCHNORR_SK_CONTEXT: &str = "oort.schnorr.ristretto255.sk.v1";
const SCHNORR_NONCE_KEY_CONTEXT: &str = "oort.schnorr.ristretto255.noncekey.v1";
const SCHNORR_NONCE_CONTEXT: &str = "oort.schnorr.ristretto255.nonce.v1";
const SCHNORR_CHALLENGE_CONTEXT: &str = "oort.schnorr.ristretto255.challenge.v1";
const PEER_WRAP_KDF_CONTEXT: &str = "oort.vault.peerwrap.v1";
const PEER_WRAP_NONCE_CONTEXT: &str = "oort.vault.peerwrap.nonce.v1";
const PEER_TAG_CONTEXT: &str = "oort.vault.peertag.v1";
const PEER_PAYLOAD_AAD_CONTEXT: &str = "oort.vault.peerpayload.aad.v1";
const PEER_SIG_CONTEXT: &[u8] = b"oort.vault.peersig.v1";
const CONTACT_AAD_CONTEXT: &[u8] = b"oort.vault.contact.v1";
const PEER_ENVELOPE_MAGIC: [u8; 4] = *b"OE2E";
const PEER_ENVELOPE_VERSION: u8 = 1;
const PEER_HEADER_FIXED_LEN: usize = 4 + 1 + 32 + 32 + 32 + 2; // 103 bytes
const PEER_TAG_LEN: usize = 16;
const PEER_WRAPPED_KEY_LEN: usize = 32 + 16; // 32B content key + 16B Poly1305 tag
const PEER_WRAP_ENTRY_LEN: usize = PEER_TAG_LEN + PEER_WRAPPED_KEY_LEN; // 64 bytes
const MAX_ENVELOPE_RECIPIENTS: usize = 256;
const MAX_CONVERSATION_ID_LEN: usize = 128;
const TOTP_STEP_SECS: u64 = 30;
const BASE_BUNDLE_LEN: usize = 96;
const TOTP_BUNDLE_LEN: usize = 128;

const RATCHET_INIT_LO2HI_CONTEXT: &str = "oort.ratchet.init.lo2hi.v1";
const RATCHET_INIT_HI2LO_CONTEXT: &str = "oort.ratchet.init.hi2lo.v1";
const RATCHET_CHAIN_STEP_CONTEXT: &str = "oort.ratchet.chain.step.v1";
const RATCHET_MSG_KEY_CONTEXT: &str = "oort.ratchet.msg.key.v1";
const RATCHET_MSG_NONCE_CONTEXT: &str = "oort.ratchet.msg.nonce.v1";
const RATCHET_DH_MIX_CONTEXT: &str = "oort.ratchet.dh.mix.v1";
const RATCHET_AAD_CONTEXT: &[u8] = b"oort.ratchet.aad.v1";
const RATCHET_MAGIC: [u8; 4] = *b"ORAT";
const RATCHET_VERSION: u8 = 1;
const RATCHET_HEADER_LEN: usize = 4 + 1 + 4 + 4 + 4 + 32 + 32; // 81 bytes
pub const MAX_RATCHET_SKIPPED_KEYS: usize = 64;
const MAX_LOCAL_DH_HISTORY: usize = 4;
const MAX_CONSUMED_RATCHET_KEYS: usize = 256;

const RATCHET_STATE_AAD_CONTEXT: &[u8] = b"oort.vault.ratchetstate.v1";
const STORED_MSG_AAD_CONTEXT: &[u8] = b"oort.vault.storedmsg.v1";
const OUTBOX_TAG_CONTEXT: &[u8] = b"oort.vault.outboxtag.v1";
const OUTBOX_DEST_AAD_CONTEXT: &[u8] = b"oort.vault.outboxdest.v1";
const TRANSPORT_DEST_AAD_CONTEXT: &[u8] = b"oort.vault.transportdest.v1";
const RATCHET_STATE_MAGIC: [u8; 4] = *b"ORST";
const RATCHET_STATE_VERSION: u8 = 1;

/// Progressive Argon2id memory-hardening tarpit policy.
/// Base cost stays lightweight for 8 GB laptops and scales on consecutive failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarpitPolicy {
    pub base_memory_kib: u32,
    pub max_memory_kib: u32,
    pub base_iterations: u32,
    pub max_extra_iterations: u32,
    pub parallelism: u32,
}

impl Default for TarpitPolicy {
    fn default() -> Self {
        Self {
            base_memory_kib: 65_536, // 64 MiB
            max_memory_kib: 262_144, // 256 MiB cap
            base_iterations: 3,
            max_extra_iterations: 12,
            parallelism: 1,
        }
    }
}

impl TarpitPolicy {
    /// Returns Argon2id parameters for `failed_attempts` consecutive failures.
    pub fn params_for_failures(&self, failed_attempts: u32) -> (u32, u32, u32) {
        let shift = (failed_attempts / 2).min(4);
        let scaled_memory = self
            .base_memory_kib
            .saturating_mul(1u32 << shift)
            .min(self.max_memory_kib);
        let scaled_iterations = self
            .base_iterations
            .saturating_add(failed_attempts.min(self.max_extra_iterations));
        (scaled_memory, scaled_iterations, self.parallelism)
    }

    #[cfg(test)]
    fn for_testing() -> Self {
        Self {
            base_memory_kib: 1_024,
            max_memory_kib: 4_096,
            base_iterations: 1,
            max_extra_iterations: 4,
            parallelism: 1,
        }
    }
}

/// Encrypted vault header safe to persist locally; contains zero plaintext keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultHeader {
    pub version: u8,
    pub salt: [u8; 32],
    pub nonce: [u8; 12],
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    pub require_keyfile: bool,
    pub require_totp: bool,
    pub ciphertext: Vec<u8>,
}

/// Authenticated ciphertext envelope produced by ChaCha20-Poly1305.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedBox {
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

/// Bound public identity pair `(Ristretto255 signing key, X25519 key-exchange key)` for a peer.
/// Verified together in `open_from_peer` to prevent key-misbinding attacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerIdentity {
    pub signing_public: [u8; 32],
    pub x25519_public: [u8; 32],
}

/// End-to-end encrypted peer or group message produced by Bus 1.
/// Carries an ephemeral X25519 key, blinded per-recipient wrapped content keys,
/// ChaCha20-Poly1305 ciphertext, and a Ristretto255-BLAKE3 Schnorr sender signature.
/// Drops directly into `sync::OutboundEnvelope` and `db::MessageRecord`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedPeerMessage {
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

/// Decrypted peer or group message along with its verified sender identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedPeerMessage {
    pub sender_signing_public: [u8; 32],
    pub sender_x25519_public: [u8; 32],
    pub plaintext: Vec<u8>,
}

/// Errors returned by Bus 1 enclave operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    Locked,
    Terminated,
    InvalidPassphrase,
    MissingKeyfile,
    InvalidTotp,
    UnsupportedVersion,
    CorruptEnvelope,
    InvalidPeerKey,
    InvalidRecipients,
    UnauthorizedSender,
    InvalidSignature,
    NotARecipient,
    RatchetNotInitialized,
    RatchetReplay,
    RatchetSkippedLimit,
    RatchetEpochInvalid,
    RandomnessFailed,
    KdfFailed,
    CryptoFailed,
    InvalidInput,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => write!(f, "vault is locked"),
            Self::Terminated => write!(f, "vault worker was terminated"),
            Self::InvalidPassphrase => write!(f, "invalid passphrase or keyfile"),
            Self::MissingKeyfile => write!(f, "keyfile is required to unlock this vault"),
            Self::InvalidTotp => write!(f, "invalid offline TOTP code"),
            Self::UnsupportedVersion => write!(f, "unsupported vault format version"),
            Self::CorruptEnvelope => write!(f, "corrupt vault key bundle"),
            Self::InvalidPeerKey => write!(f, "invalid peer X25519 public key"),
            Self::InvalidRecipients => write!(f, "invalid envelope recipient list"),
            Self::UnauthorizedSender => write!(f, "sender identity is not authorized"),
            Self::InvalidSignature => {
                write!(
                    f,
                    "message Ristretto255-BLAKE3 signature verification failed"
                )
            }
            Self::NotARecipient => write!(f, "local vault is not a recipient of this message"),
            Self::RatchetNotInitialized => write!(f, "peer ratchet session is not initialized"),
            Self::RatchetReplay => write!(f, "replayed or out-of-window ratchet message"),
            Self::RatchetSkippedLimit => write!(f, "ratchet skipped-key limit exceeded"),
            Self::RatchetEpochInvalid => write!(f, "invalid ratchet DH epoch"),
            Self::RandomnessFailed => write!(f, "OS cryptographic randomness unavailable"),
            Self::KdfFailed => write!(f, "Argon2id key derivation failed"),
            Self::CryptoFailed => write!(f, "authenticated encryption failed"),
            Self::InvalidInput => write!(f, "invalid vault input"),
        }
    }
}

impl std::error::Error for VaultError {}

struct UnlockedKeys {
    signing_seed: SecretBytes<32>,
    x25519_secret: SecretBytes<32>,
    storage_key: SecretBytes<32>,
    totp_secret: Option<SecretBytes<32>>,
}

struct PeerRatchetState {
    peer_signing_public: [u8; 32],
    peer_x25519_public: [u8; 32],
    send_chain: SecretBytes<32>,
    recv_chain: SecretBytes<32>,
    send_epoch: u32,
    recv_epoch: u32,
    send_n: u32,
    recv_n: u32,
    prev_send_n: u32,
    /// Recent local ephemeral X25519 `(public, secret)` pairs, most recent last.
    local_dh_keys: Vec<([u8; 32], SecretBytes<32>)>,
    peer_dh_pk: Option<[u8; 32]>,
    peer_dh_dirty: bool,
    last_target_dh_pk: [u8; 32],
    /// Skipped out-of-order message keys `(key, nonce)` keyed by `(dh_epoch, msg_num)`.
    skipped_keys: HashMap<(u32, u32), (SecretBytes<32>, [u8; 12])>,
    /// Bounded replay tracker for already-consumed `(dh_epoch, msg_num)` pairs.
    consumed_keys: HashSet<(u32, u32)>,
}

impl PeerRatchetState {
    fn zeroize_all(&mut self) {
        self.send_chain.zeroize();
        self.recv_chain.zeroize();
        for (pk, sk) in &mut self.local_dh_keys {
            securezero(pk);
            sk.zeroize();
        }
        self.local_dh_keys.clear();
        for (key, nonce) in self.skipped_keys.values_mut() {
            key.zeroize();
            securezero(nonce);
        }
        self.skipped_keys.clear();
        self.consumed_keys.clear();
        self.peer_dh_pk = None;
        self.peer_dh_dirty = false;
        securezero(&mut self.last_target_dh_pk);
    }

    fn record_consumed(&mut self, epoch: u32, msg_num: u32) {
        if self.consumed_keys.len() >= MAX_CONSUMED_RATCHET_KEYS {
            if let Some(&oldest) = self.consumed_keys.iter().min() {
                self.consumed_keys.remove(&oldest);
            }
        }
        self.consumed_keys.insert((epoch, msg_num));
    }

    fn push_local_dh(&mut self, pk: [u8; 32], sk: SecretBytes<32>) {
        self.local_dh_keys.push((pk, sk));
        while self.local_dh_keys.len() > MAX_LOCAL_DH_HISTORY {
            let (mut old_pk, mut old_sk) = self.local_dh_keys.remove(0);
            securezero(&mut old_pk);
            old_sk.zeroize();
        }
    }

    fn current_local_dh_pk(&self) -> Result<[u8; 32], VaultError> {
        self.local_dh_keys
            .last()
            .map(|(pk, _)| *pk)
            .ok_or(VaultError::RatchetNotInitialized)
    }

    fn find_local_dh_sk(&self, pk: &[u8; 32]) -> Option<StaticSecret> {
        for (cand_pk, cand_sk) in &self.local_dh_keys {
            if cteq(cand_pk, pk) {
                return Some(StaticSecret::from(*cand_sk.as_array()));
            }
        }
        None
    }

    fn verify_peer_identity(&self, peer: &PeerIdentity) -> Result<(), VaultError> {
        if cteq(&self.peer_signing_public, &peer.signing_public)
            && cteq(&self.peer_x25519_public, &peer.x25519_public)
        {
            Ok(())
        } else {
            Err(VaultError::UnauthorizedSender)
        }
    }
}

impl Drop for PeerRatchetState {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

/// Bus 1 — Offline Vault & Key Enclave.
/// Holds unlocked Ristretto255, X25519, and ChaCha20-Poly1305 keys strictly in RAM
/// and zeroizes them deterministically via `fastops::securezero` on lock or drop.
pub struct VaultEnclave {
    keys: Option<UnlockedKeys>,
    peer_ratchets: HashMap<String, PeerRatchetState>,
    failed_attempts: u32,
    tarpit: TarpitPolicy,
}

impl Default for VaultEnclave {
    fn default() -> Self {
        Self::new(TarpitPolicy::default())
    }
}

impl VaultEnclave {
    pub fn new(tarpit: TarpitPolicy) -> Self {
        Self {
            keys: None,
            peer_ratchets: HashMap::new(),
            failed_attempts: 0,
            tarpit,
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.keys.is_some()
    }

    pub fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    /// Immediately drops and deterministically wipes all unlocked keys and ratchet states from RAM.
    pub fn zeroize_all(&mut self) {
        self.keys = None;
        for state in self.peer_ratchets.values_mut() {
            state.zeroize_all();
        }
        self.peer_ratchets.clear();
    }

    /// Alias for locking the enclave and wiping RAM keys.
    pub fn lock(&mut self) {
        self.zeroize_all();
    }

    /// Handles an inbound Bus 1 control message.
    /// Returns `false` when `Bus1Message::Shutdown` terminates the enclave worker.
    pub fn handle_bus_message(&mut self, msg: Bus1Message) -> bool {
        match msg {
            Bus1Message::StatusRequest => true,
            Bus1Message::Lock | Bus1Message::ZeroizeKeys => {
                self.zeroize_all();
                true
            }
            Bus1Message::Shutdown => {
                self.zeroize_all();
                false
            }
        }
    }

    /// Creates a new local identity and vault key bundle, encrypts it under an
    /// Argon2id-derived key, and leaves the enclave unlocked in RAM.
    /// Returns the persistable `VaultHeader` and, if TOTP was enabled, a copy of
    /// the 32-byte offline TOTP secret so first-launch setup can display it once.
    pub fn create(
        &mut self,
        passphrase: &[u8],
        keyfile: Option<&[u8]>,
        enable_totp: bool,
    ) -> Result<(VaultHeader, Option<SecretBytes<32>>), VaultError> {
        let mut salt = [0u8; 32];
        let mut nonce = [0u8; 12];
        let mut ed_bytes = [0u8; 32];
        let mut x_bytes = [0u8; 32];
        let mut storage_bytes = [0u8; 32];

        fill_random(&mut salt)?;
        fill_random(&mut nonce)?;
        fill_random(&mut ed_bytes)?;
        fill_random(&mut x_bytes)?;
        fill_random(&mut storage_bytes)?;

        let (totp_secret, totp_copy) = if enable_totp {
            let mut raw_totp = [0u8; 32];
            fill_random(&mut raw_totp)?;
            let copy = SecretBytes::new(raw_totp);
            let stored = SecretBytes::new(raw_totp);
            securezero(&mut raw_totp);
            (Some(stored), Some(copy))
        } else {
            (None, None)
        };

        let mut bundle = Vec::with_capacity(if enable_totp {
            TOTP_BUNDLE_LEN
        } else {
            BASE_BUNDLE_LEN
        });
        bundle.extend_from_slice(&ed_bytes);
        bundle.extend_from_slice(&x_bytes);
        bundle.extend_from_slice(&storage_bytes);
        if let Some(ref secret) = totp_secret {
            bundle.extend_from_slice(secret.as_slice());
        }

        let kek = derive_kek(
            passphrase,
            keyfile,
            &salt,
            self.tarpit.base_memory_kib,
            self.tarpit.base_iterations,
            self.tarpit.parallelism,
        )?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(kek.as_slice()));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &bundle,
                    aad: VAULT_AAD,
                },
            )
            .map_err(|_| VaultError::CryptoFailed)?;
        securezero(&mut bundle);

        let unlocked = UnlockedKeys {
            signing_seed: SecretBytes::new(ed_bytes),
            x25519_secret: SecretBytes::new(x_bytes),
            storage_key: SecretBytes::new(storage_bytes),
            totp_secret,
        };
        securezero(&mut ed_bytes);
        securezero(&mut x_bytes);
        securezero(&mut storage_bytes);

        self.keys = Some(unlocked);
        self.failed_attempts = 0;

        let header = VaultHeader {
            version: VAULT_VERSION,
            salt,
            nonce,
            kdf_memory_kib: self.tarpit.base_memory_kib,
            kdf_iterations: self.tarpit.base_iterations,
            kdf_parallelism: self.tarpit.parallelism,
            require_keyfile: keyfile.is_some(),
            require_totp: enable_totp,
            ciphertext,
        };

        Ok((header, totp_copy))
    }

    /// Unlocks the enclave from `header` using passphrase and optional local MFA.
    /// Consecutive failures trigger progressively harder Argon2id tarpit work.
    pub fn unlock(
        &mut self,
        header: &VaultHeader,
        passphrase: &[u8],
        keyfile: Option<&[u8]>,
        totp_code: Option<u32>,
        unix_secs: u64,
    ) -> Result<(), VaultError> {
        if header.version != VAULT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        if header.require_keyfile && keyfile.is_none() {
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            return Err(VaultError::MissingKeyfile);
        }

        if self.failed_attempts > 0 {
            self.run_tarpit_pass(&header.salt)?;
        }

        let effective_keyfile = if header.require_keyfile {
            keyfile
        } else {
            None
        };
        let kek = derive_kek(
            passphrase,
            effective_keyfile,
            &header.salt,
            header.kdf_memory_kib,
            header.kdf_iterations,
            header.kdf_parallelism,
        )?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(kek.as_slice()));
        let mut plaintext = match cipher.decrypt(
            Nonce::from_slice(&header.nonce),
            Payload {
                msg: &header.ciphertext,
                aad: VAULT_AAD,
            },
        ) {
            Ok(bytes) => bytes,
            Err(_) => {
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                return Err(VaultError::InvalidPassphrase);
            }
        };

        let expected_len = if header.require_totp {
            TOTP_BUNDLE_LEN
        } else {
            BASE_BUNDLE_LEN
        };
        if plaintext.len() != expected_len {
            securezero(&mut plaintext);
            return Err(VaultError::CorruptEnvelope);
        }

        let mut ed_bytes = [0u8; 32];
        let mut x_bytes = [0u8; 32];
        let mut storage_bytes = [0u8; 32];
        ed_bytes.copy_from_slice(&plaintext[0..32]);
        x_bytes.copy_from_slice(&plaintext[32..64]);
        storage_bytes.copy_from_slice(&plaintext[64..96]);

        let totp_secret = if header.require_totp {
            let mut raw_totp = [0u8; 32];
            raw_totp.copy_from_slice(&plaintext[96..128]);
            let secret = SecretBytes::new(raw_totp);
            securezero(&mut raw_totp);

            let valid = totp_code
                .map(|code| verify_offline_totp(secret.as_array(), unix_secs, code))
                .unwrap_or(false);
            if !valid {
                securezero(&mut plaintext);
                securezero(&mut ed_bytes);
                securezero(&mut x_bytes);
                securezero(&mut storage_bytes);
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                return Err(VaultError::InvalidTotp);
            }
            Some(secret)
        } else {
            None
        };

        securezero(&mut plaintext);

        self.keys = Some(UnlockedKeys {
            signing_seed: SecretBytes::new(ed_bytes),
            x25519_secret: SecretBytes::new(x_bytes),
            storage_key: SecretBytes::new(storage_bytes),
            totp_secret,
        });
        securezero(&mut ed_bytes);
        securezero(&mut x_bytes);
        securezero(&mut storage_bytes);

        self.failed_attempts = 0;
        Ok(())
    }

    pub fn signing_public_key(&self) -> Result<[u8; 32], VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        derive_schnorr_public(keys.signing_seed.as_array())
    }

    pub fn x25519_public_key(&self) -> Result<[u8; 32], VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        let secret = StaticSecret::from(*keys.x25519_secret.as_array());
        Ok(X25519PublicKey::from(&secret).to_bytes())
    }

    /// Signs `message` using a Ristretto255 + BLAKE3 Schnorr signature (zero SHA-2).
    /// Restricted to `pub(crate)` so external compartments cannot request arbitrary-byte signatures.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<[u8; 64], VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        sign_ristretto_schnorr(keys.signing_seed.as_array(), message)
    }

    /// Verifies a Ristretto255 + BLAKE3 Schnorr signature in constant time against `public_key`.
    /// Rejects the identity point `[0u8; 32]`, invalid point encodings, zero `R`/`s`,
    /// and non-canonical scalars.
    pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        if cteq(public_key, &[0u8; 32]) {
            return false;
        }
        let Some(pk_point) = CompressedRistretto(*public_key).decompress() else {
            return false;
        };

        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&signature[0..32]);
        s_bytes.copy_from_slice(&signature[32..64]);
        if cteq(&r_bytes, &[0u8; 32]) || cteq(&s_bytes, &[0u8; 32]) {
            return false;
        }

        let Some(r_point) = CompressedRistretto(r_bytes).decompress() else {
            return false;
        };
        let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
            return false;
        };

        let c = compute_schnorr_challenge(&r_bytes, public_key, message);
        let lhs: RistrettoPoint = RISTRETTO_BASEPOINT_POINT * s;
        let rhs: RistrettoPoint = r_point + (pk_point * c);
        cteq(&lhs.compress().to_bytes(), &rhs.compress().to_bytes())
    }

    pub fn key_exchange(&self, peer_public: &[u8; 32]) -> Result<SecretBytes<32>, VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        let secret = StaticSecret::from(*keys.x25519_secret.as_array());
        let peer = X25519PublicKey::from(*peer_public);
        let shared = secret.diffie_hellman(&peer);
        let mut raw = shared.to_bytes();
        let out = SecretBytes::new(raw);
        securezero(&mut raw);
        Ok(out)
    }

    pub fn encrypt_local(&self, plaintext: &[u8], aad: &[u8]) -> Result<SealedBox, VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        let mut nonce = [0u8; 12];
        fill_random(&mut nonce)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(keys.storage_key.as_slice()));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| VaultError::CryptoFailed)?;
        Ok(SealedBox { nonce, ciphertext })
    }

    pub fn decrypt_local(&self, sealed: &SealedBox, aad: &[u8]) -> Result<Vec<u8>, VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(keys.storage_key.as_slice()));
        cipher
            .decrypt(
                Nonce::from_slice(&sealed.nonce),
                Payload {
                    msg: &sealed.ciphertext,
                    aad,
                },
            )
            .map_err(|_| VaultError::CryptoFailed)
    }

    /// Encrypts a serialized contact payload under the vault storage key, binding
    /// `(contact_id, verified, created_at)` into ChaCha20-Poly1305 AAD so attackers
    /// cannot swap rows across IDs or tamper with `verified` status on disk.
    pub fn encrypt_contact(
        &self,
        contact_id: &str,
        verified: bool,
        created_at: i64,
        plaintext_payload: &[u8],
    ) -> Result<SealedBox, VaultError> {
        let aad = contact_aad(contact_id, verified, created_at);
        self.encrypt_local(plaintext_payload, &aad)
    }

    /// Decrypts and authenticates a contact payload bound to `(contact_id, verified, created_at)`.
    pub fn decrypt_contact(
        &self,
        contact_id: &str,
        verified: bool,
        created_at: i64,
        sealed: &SealedBox,
    ) -> Result<Vec<u8>, VaultError> {
        let aad = contact_aad(contact_id, verified, created_at);
        self.decrypt_local(sealed, &aad)
    }

    /// End-to-end encrypts `plaintext` for one or more recipients (1:1 or group chat).
    ///
    /// - Generates a fresh ephemeral X25519 keypair and fresh 32-byte content key per message.
    /// - Automatically wraps the content key to our own static X25519 key as well so sent
    ///   history persisted in Bus 2 remains decryptable after restarts.
    /// - Uses blinded per-recipient tags so wire observers cannot read recipient public keys.
    /// - Combines ephemeral and static X25519 DH shared secrets via BLAKE3 KDF, rejecting
    ///   all-zero low-order outputs.
    /// - Signs the entire header, recipient wrap table, nonce, and ciphertext with Ristretto255-BLAKE3 Schnorr.
    pub fn seal_for_peers(
        &self,
        conversation_id: &str,
        timestamp: i64,
        recipient_x25519_publics: &[[u8; 32]],
        plaintext: &[u8],
    ) -> Result<SealedPeerMessage, VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        if conversation_id.is_empty() || conversation_id.len() > MAX_CONVERSATION_ID_LEN {
            return Err(VaultError::CorruptEnvelope);
        }
        if recipient_x25519_publics.is_empty()
            || recipient_x25519_publics.len() >= MAX_ENVELOPE_RECIPIENTS
        {
            return Err(VaultError::InvalidRecipients);
        }

        let sender_sig_pk = derive_schnorr_public(keys.signing_seed.as_array())?;
        let sender_x_sk = StaticSecret::from(*keys.x25519_secret.as_array());
        let sender_x_pk = X25519PublicKey::from(&sender_x_sk).to_bytes();

        // Build a sorted, deduplicated recipient list that always includes our own X25519 key.
        let mut recipients: Vec<[u8; 32]> = Vec::with_capacity(recipient_x25519_publics.len() + 1);
        for pk in recipient_x25519_publics {
            if cteq(pk, &[0u8; 32]) {
                return Err(VaultError::InvalidPeerKey);
            }
            recipients.push(*pk);
        }
        recipients.push(sender_x_pk);
        recipients.sort_unstable();
        recipients.dedup();
        if recipients.len() > MAX_ENVELOPE_RECIPIENTS {
            return Err(VaultError::InvalidRecipients);
        }

        let mut payload_nonce = [0u8; 12];
        fill_random(&mut payload_nonce)?;

        let mut eph_seed = [0u8; 32];
        fill_random(&mut eph_seed)?;
        let eph_sk = StaticSecret::from(eph_seed);
        securezero(&mut eph_seed);
        let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();

        let mut raw_content_key = [0u8; 32];
        fill_random(&mut raw_content_key)?;
        let content_key = SecretBytes::new(raw_content_key);
        securezero(&mut raw_content_key);

        let wrap_count =
            u16::try_from(recipients.len()).map_err(|_| VaultError::InvalidRecipients)?;
        let header_len = PEER_HEADER_FIXED_LEN + usize::from(wrap_count) * PEER_WRAP_ENTRY_LEN;
        let mut header = Vec::with_capacity(header_len);
        header.extend_from_slice(&PEER_ENVELOPE_MAGIC);
        header.push(PEER_ENVELOPE_VERSION);
        header.extend_from_slice(&sender_sig_pk);
        header.extend_from_slice(&sender_x_pk);
        header.extend_from_slice(&eph_pk);
        header.extend_from_slice(&wrap_count.to_be_bytes());

        // Sort wrapped entries by their blinded tag so table order leaks nothing about identities.
        let mut wrap_entries: Vec<([u8; PEER_TAG_LEN], [u8; PEER_WRAPPED_KEY_LEN])> =
            Vec::with_capacity(recipients.len());
        for rcpt_pk_bytes in &recipients {
            let rcpt_pk = X25519PublicKey::from(*rcpt_pk_bytes);
            let dh_eph = eph_sk.diffie_hellman(&rcpt_pk);
            let dh_stat = sender_x_sk.diffie_hellman(&rcpt_pk);
            let (wrap_key, wrap_nonce) = derive_peer_wrap_key_and_nonce(
                dh_eph.as_bytes(),
                dh_stat.as_bytes(),
                &eph_pk,
                &sender_x_pk,
                rcpt_pk_bytes,
                &payload_nonce,
            )?;
            let rcpt_tag = compute_recipient_tag(&eph_pk, &payload_nonce, rcpt_pk_bytes);
            let wrap_cipher = ChaCha20Poly1305::new(Key::from_slice(wrap_key.as_slice()));
            let wrapped = wrap_cipher
                .encrypt(
                    Nonce::from_slice(&wrap_nonce),
                    Payload {
                        msg: content_key.as_slice(),
                        aad: &rcpt_tag,
                    },
                )
                .map_err(|_| VaultError::CryptoFailed)?;
            let wrapped_arr: [u8; PEER_WRAPPED_KEY_LEN] =
                wrapped.try_into().map_err(|_| VaultError::CryptoFailed)?;
            wrap_entries.push((rcpt_tag, wrapped_arr));
        }
        wrap_entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        for (tag, wrapped) in wrap_entries {
            header.extend_from_slice(&tag);
            header.extend_from_slice(&wrapped);
        }

        let payload_aad =
            compute_peer_payload_aad(conversation_id, timestamp, &payload_nonce, &header);
        let body_cipher = ChaCha20Poly1305::new(Key::from_slice(content_key.as_slice()));
        let body_ciphertext = body_cipher
            .encrypt(
                Nonce::from_slice(&payload_nonce),
                Payload {
                    msg: plaintext,
                    aad: &payload_aad,
                },
            )
            .map_err(|_| VaultError::CryptoFailed)?;

        let sig_transcript = compute_peer_sig_transcript(
            conversation_id,
            timestamp,
            &payload_nonce,
            &header,
            &body_ciphertext,
        );
        let sig = sign_ristretto_schnorr(keys.signing_seed.as_array(), &sig_transcript)?;

        let body_ct_len =
            u32::try_from(body_ciphertext.len()).map_err(|_| VaultError::CorruptEnvelope)?;
        let mut envelope_bytes = Vec::with_capacity(header.len() + 4 + body_ciphertext.len() + 64);
        envelope_bytes.extend_from_slice(&header);
        envelope_bytes.extend_from_slice(&body_ct_len.to_be_bytes());
        envelope_bytes.extend_from_slice(&body_ciphertext);
        envelope_bytes.extend_from_slice(&sig);

        Ok(SealedPeerMessage {
            nonce: payload_nonce,
            ciphertext: envelope_bytes,
        })
    }

    /// Verifies and decrypts an end-to-end encrypted peer or group message.
    ///
    /// - Strictly checks that `(sender_signing_public, sender_x25519_public)` matches an entry
    ///   in `allowed_senders` or our own unlocked identity before verifying or decrypting.
    /// - Verifies the Ristretto255-BLAKE3 Schnorr sender signature over the entire envelope
    ///   before any X25519 DH or ChaCha20-Poly1305 decryption.
    pub fn open_from_peer(
        &self,
        conversation_id: &str,
        timestamp: i64,
        sealed: &SealedPeerMessage,
        allowed_senders: &[PeerIdentity],
    ) -> Result<OpenedPeerMessage, VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        if conversation_id.is_empty() || conversation_id.len() > MAX_CONVERSATION_ID_LEN {
            return Err(VaultError::CorruptEnvelope);
        }

        let bytes = sealed.ciphertext.as_slice();
        if bytes.len() < PEER_HEADER_FIXED_LEN + 4 + 16 + 64 {
            return Err(VaultError::CorruptEnvelope);
        }
        if bytes[0..4] != PEER_ENVELOPE_MAGIC || bytes[4] != PEER_ENVELOPE_VERSION {
            return Err(VaultError::CorruptEnvelope);
        }

        let sender_sig_pk: [u8; 32] = bytes[5..37]
            .try_into()
            .map_err(|_| VaultError::CorruptEnvelope)?;
        let sender_x_pk: [u8; 32] = bytes[37..69]
            .try_into()
            .map_err(|_| VaultError::CorruptEnvelope)?;
        let eph_pk: [u8; 32] = bytes[69..101]
            .try_into()
            .map_err(|_| VaultError::CorruptEnvelope)?;
        let wrap_count = u16::from_be_bytes([bytes[101], bytes[102]]) as usize;
        if wrap_count == 0 || wrap_count > MAX_ENVELOPE_RECIPIENTS {
            return Err(VaultError::CorruptEnvelope);
        }

        let header_len = PEER_HEADER_FIXED_LEN + wrap_count * PEER_WRAP_ENTRY_LEN;
        if bytes.len() < header_len + 4 + 16 + 64 {
            return Err(VaultError::CorruptEnvelope);
        }
        let header = &bytes[..header_len];
        let body_ct_len = u32::from_be_bytes([
            bytes[header_len],
            bytes[header_len + 1],
            bytes[header_len + 2],
            bytes[header_len + 3],
        ]) as usize;
        let body_start = header_len + 4;
        let expected_total = body_start
            .checked_add(body_ct_len)
            .and_then(|n| n.checked_add(64))
            .ok_or(VaultError::CorruptEnvelope)?;
        if body_ct_len < 16 || bytes.len() != expected_total {
            return Err(VaultError::CorruptEnvelope);
        }
        let body_ciphertext = &bytes[body_start..body_start + body_ct_len];
        let sig_bytes: [u8; 64] = bytes[body_start + body_ct_len..]
            .try_into()
            .map_err(|_| VaultError::CorruptEnvelope)?;

        // Bind Ristretto255 signing and X25519 sender keys together to prevent key-misbinding attacks.
        let local_sig_pk = derive_schnorr_public(keys.signing_seed.as_array())?;
        let local_x_sk = StaticSecret::from(*keys.x25519_secret.as_array());
        let local_x_pk = X25519PublicKey::from(&local_x_sk).to_bytes();

        let is_self = cteq(&sender_sig_pk, &local_sig_pk) & cteq(&sender_x_pk, &local_x_pk);
        let mut sender_authorized = is_self;
        for candidate in allowed_senders {
            let match_sig = cteq(&sender_sig_pk, &candidate.signing_public);
            let match_x = cteq(&sender_x_pk, &candidate.x25519_public);
            sender_authorized |= match_sig & match_x;
        }
        if !sender_authorized {
            return Err(VaultError::UnauthorizedSender);
        }

        // Verify the Ristretto255-BLAKE3 signature over header + body before any X25519 DH or AEAD unwrap.
        let sig_transcript = compute_peer_sig_transcript(
            conversation_id,
            timestamp,
            &sealed.nonce,
            header,
            body_ciphertext,
        );
        if !Self::verify(&sender_sig_pk, &sig_transcript, &sig_bytes) {
            return Err(VaultError::InvalidSignature);
        }

        let expected_tag = compute_recipient_tag(&eph_pk, &sealed.nonce, &local_x_pk);
        let mut matched_wrapped: Option<&[u8]> = None;
        for idx in 0..wrap_count {
            let entry_start = PEER_HEADER_FIXED_LEN + idx * PEER_WRAP_ENTRY_LEN;
            let entry_tag = &header[entry_start..entry_start + PEER_TAG_LEN];
            if cteq(entry_tag, &expected_tag) {
                matched_wrapped =
                    Some(&header[entry_start + PEER_TAG_LEN..entry_start + PEER_WRAP_ENTRY_LEN]);
            }
        }
        let wrapped_ck = matched_wrapped.ok_or(VaultError::NotARecipient)?;

        let dh_eph = local_x_sk.diffie_hellman(&X25519PublicKey::from(eph_pk));
        let dh_stat = local_x_sk.diffie_hellman(&X25519PublicKey::from(sender_x_pk));
        let (wrap_key, wrap_nonce) = derive_peer_wrap_key_and_nonce(
            dh_eph.as_bytes(),
            dh_stat.as_bytes(),
            &eph_pk,
            &sender_x_pk,
            &local_x_pk,
            &sealed.nonce,
        )?;

        let wrap_cipher = ChaCha20Poly1305::new(Key::from_slice(wrap_key.as_slice()));
        let mut raw_ck = wrap_cipher
            .decrypt(
                Nonce::from_slice(&wrap_nonce),
                Payload {
                    msg: wrapped_ck,
                    aad: &expected_tag,
                },
            )
            .map_err(|_| VaultError::CryptoFailed)?;
        if raw_ck.len() != 32 {
            securezero(&mut raw_ck);
            return Err(VaultError::CorruptEnvelope);
        }
        let mut ck_arr = [0u8; 32];
        ck_arr.copy_from_slice(&raw_ck);
        securezero(&mut raw_ck);
        let content_key = SecretBytes::new(ck_arr);
        securezero(&mut ck_arr);

        let payload_aad =
            compute_peer_payload_aad(conversation_id, timestamp, &sealed.nonce, header);
        let body_cipher = ChaCha20Poly1305::new(Key::from_slice(content_key.as_slice()));
        let plaintext = body_cipher
            .decrypt(
                Nonce::from_slice(&sealed.nonce),
                Payload {
                    msg: body_ciphertext,
                    aad: &payload_aad,
                },
            )
            .map_err(|_| VaultError::CryptoFailed)?;

        Ok(OpenedPeerMessage {
            sender_signing_public: sender_sig_pk,
            sender_x25519_public: sender_x_pk,
            plaintext,
        })
    }

    /// Initializes a glare-free decoupled directional X25519 + BLAKE3 Double Ratchet
    /// session for `peer_id` using the static X25519 key agreement as the initial root seed.
    /// Each direction starts with an independent chain key and advances with ephemeral DH
    /// ratcheting on every round trip.
    pub fn init_peer_ratchet(
        &mut self,
        peer_id: &str,
        peer: &PeerIdentity,
    ) -> Result<(), VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        if peer_id.is_empty()
            || cteq(&peer.signing_public, &[0u8; 32])
            || cteq(&peer.x25519_public, &[0u8; 32])
        {
            return Err(VaultError::InvalidPeerKey);
        }

        let local_x_sk = StaticSecret::from(*keys.x25519_secret.as_array());
        let local_x_pk = X25519PublicKey::from(&local_x_sk).to_bytes();
        if cteq(&local_x_pk, &peer.x25519_public) {
            return Err(VaultError::InvalidPeerKey);
        }

        let initial_dh = local_x_sk.diffie_hellman(&X25519PublicKey::from(peer.x25519_public));
        if cteq(initial_dh.as_bytes(), &[0u8; 32]) {
            return Err(VaultError::InvalidPeerKey);
        }

        let is_lo = local_x_pk < peer.x25519_public;
        let (lo_pk, hi_pk) = if is_lo {
            (&local_x_pk, &peer.x25519_public)
        } else {
            (&peer.x25519_public, &local_x_pk)
        };

        let mut kdf_in = [0u8; 96];
        kdf_in[0..32].copy_from_slice(initial_dh.as_bytes());
        kdf_in[32..64].copy_from_slice(lo_pk);
        kdf_in[64..96].copy_from_slice(hi_pk);

        let mut raw_lo2hi = blake3::derive_key(RATCHET_INIT_LO2HI_CONTEXT, &kdf_in);
        let mut raw_hi2lo = blake3::derive_key(RATCHET_INIT_HI2LO_CONTEXT, &kdf_in);
        securezero(&mut kdf_in);

        let (send_chain, recv_chain) = if is_lo {
            (SecretBytes::new(raw_lo2hi), SecretBytes::new(raw_hi2lo))
        } else {
            (SecretBytes::new(raw_hi2lo), SecretBytes::new(raw_lo2hi))
        };
        securezero(&mut raw_lo2hi);
        securezero(&mut raw_hi2lo);

        let mut eph_seed = [0u8; 32];
        fill_random(&mut eph_seed)?;
        let eph_sk = StaticSecret::from(eph_seed);
        let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();
        let eph_secret = SecretBytes::new(eph_seed);
        securezero(&mut eph_seed);

        let mut state = PeerRatchetState {
            peer_signing_public: peer.signing_public,
            peer_x25519_public: peer.x25519_public,
            send_chain,
            recv_chain,
            send_epoch: 0,
            recv_epoch: 0,
            send_n: 0,
            recv_n: 0,
            prev_send_n: 0,
            local_dh_keys: Vec::with_capacity(MAX_LOCAL_DH_HISTORY),
            peer_dh_pk: None,
            peer_dh_dirty: false,
            last_target_dh_pk: [0u8; 32],
            skipped_keys: HashMap::new(),
            consumed_keys: HashSet::new(),
        };
        state.push_local_dh(eph_pk, eph_secret);

        if let Some(mut old) = self.peer_ratchets.insert(peer_id.to_owned(), state) {
            old.zeroize_all();
        }
        Ok(())
    }

    fn ensure_peer_ratchet(
        &mut self,
        peer_id: &str,
        peer: &PeerIdentity,
    ) -> Result<&mut PeerRatchetState, VaultError> {
        if !self.peer_ratchets.contains_key(peer_id) {
            self.init_peer_ratchet(peer_id, peer)?;
        }
        let state = self
            .peer_ratchets
            .get_mut(peer_id)
            .ok_or(VaultError::RatchetNotInitialized)?;
        state.verify_peer_identity(peer)?;
        Ok(state)
    }

    /// Encrypts a 1:1 message using the peer's forward-secret X25519 + BLAKE3 Double Ratchet.
    /// Advances the sending chain key after every message and wipes previous message keys
    /// immediately so future compromise cannot decrypt past messages.
    pub fn ratchet_encrypt(
        &mut self,
        peer_id: &str,
        peer: &PeerIdentity,
        conversation_id: &str,
        timestamp: i64,
        plaintext: &[u8],
    ) -> Result<SealedPeerMessage, VaultError> {
        if self.keys.is_none() {
            return Err(VaultError::Locked);
        }
        if conversation_id.is_empty() || conversation_id.len() > MAX_CONVERSATION_ID_LEN {
            return Err(VaultError::CorruptEnvelope);
        }

        let state = self.ensure_peer_ratchet(peer_id, peer)?;

        if state.peer_dh_dirty
            && let Some(target_pk) = state.peer_dh_pk
        {
            let next_epoch = state
                .send_epoch
                .checked_add(1)
                .ok_or(VaultError::RatchetEpochInvalid)?;

            let mut eph_seed = [0u8; 32];
            fill_random(&mut eph_seed)?;
            let new_dh_sk = StaticSecret::from(eph_seed);
            let new_dh_secret = SecretBytes::new(eph_seed);
            securezero(&mut eph_seed);
            let new_dh_pk = X25519PublicKey::from(&new_dh_sk).to_bytes();
            let dh_shared = new_dh_sk.diffie_hellman(&X25519PublicKey::from(target_pk));
            let new_send_chain = ratchet_dh_mix(
                &state.send_chain,
                dh_shared.as_bytes(),
                &new_dh_pk,
                &target_pk,
            )?;

            state.prev_send_n = state.send_n;
            state.send_epoch = next_epoch;
            state.send_n = 0;
            state.send_chain = new_send_chain;
            state.last_target_dh_pk = target_pk;
            state.peer_dh_dirty = false;
            state.push_local_dh(new_dh_pk, new_dh_secret);
        }

        let sender_dh_pk = state.current_local_dh_pk()?;
        let (next_chain, msg_key, nonce) = ratchet_chain_step(&state.send_chain, state.send_n);
        let header = encode_ratchet_header(
            state.send_epoch,
            state.send_n,
            state.prev_send_n,
            &sender_dh_pk,
            &state.last_target_dh_pk,
        );
        let aad = ratchet_aad(conversation_id, timestamp, &header);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(msg_key.as_slice()));
        let body_ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::CryptoFailed)?;

        let next_n = state
            .send_n
            .checked_add(1)
            .ok_or(VaultError::RatchetSkippedLimit)?;
        state.send_chain = next_chain;
        state.send_n = next_n;

        let mut ciphertext = Vec::with_capacity(RATCHET_HEADER_LEN + body_ct.len());
        ciphertext.extend_from_slice(&header);
        ciphertext.extend_from_slice(&body_ct);

        Ok(SealedPeerMessage { nonce, ciphertext })
    }

    /// Decrypts a 1:1 message using the peer's forward-secret X25519 + BLAKE3 Double Ratchet.
    /// Supports bounded out-of-order delivery via `skipped_keys`, rejects replays, and guarantees
    /// zero ratchet state mutation if decryption or authentication fails.
    pub fn ratchet_decrypt(
        &mut self,
        peer_id: &str,
        peer: &PeerIdentity,
        conversation_id: &str,
        timestamp: i64,
        sealed: &SealedPeerMessage,
    ) -> Result<Vec<u8>, VaultError> {
        if self.keys.is_none() {
            return Err(VaultError::Locked);
        }
        if conversation_id.is_empty() || conversation_id.len() > MAX_CONVERSATION_ID_LEN {
            return Err(VaultError::CorruptEnvelope);
        }
        if sealed.ciphertext.len() < RATCHET_HEADER_LEN + 16 {
            return Err(VaultError::CorruptEnvelope);
        }

        let header = &sealed.ciphertext[..RATCHET_HEADER_LEN];
        let body_ct = &sealed.ciphertext[RATCHET_HEADER_LEN..];
        let (dh_epoch, msg_num, prev_chain_len, sender_dh_pk, target_dh_pk) =
            decode_ratchet_header(header)?;
        let aad = ratchet_aad(conversation_id, timestamp, header);

        let state = self.ensure_peer_ratchet(peer_id, peer)?;

        if state.consumed_keys.contains(&(dh_epoch, msg_num)) {
            return Err(VaultError::RatchetReplay);
        }

        // Case A: Out-of-order message whose key was previously staged in skipped_keys.
        if let Some((skipped_key, skipped_nonce)) = state.skipped_keys.get(&(dh_epoch, msg_num)) {
            if !cteq(skipped_nonce, &sealed.nonce) {
                return Err(VaultError::CryptoFailed);
            }
            let cipher = ChaCha20Poly1305::new(Key::from_slice(skipped_key.as_slice()));
            let plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&sealed.nonce),
                    Payload {
                        msg: body_ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::CryptoFailed)?;
            if let Some((mut used_key, mut used_nonce)) =
                state.skipped_keys.remove(&(dh_epoch, msg_num))
            {
                used_key.zeroize();
                securezero(&mut used_nonce);
            }
            state.record_consumed(dh_epoch, msg_num);
            return Ok(plaintext);
        }

        // Case B: Same receiving DH epoch.
        if dh_epoch == state.recv_epoch {
            if msg_num < state.recv_n {
                return Err(VaultError::RatchetReplay);
            }
            let skip_count = (msg_num - state.recv_n) as usize;
            if skip_count > MAX_RATCHET_SKIPPED_KEYS {
                return Err(VaultError::RatchetSkippedLimit);
            }

            let mut cur_chain = SecretBytes::new(*state.recv_chain.as_array());
            let mut staged_skipped: Vec<((u32, u32), (SecretBytes<32>, [u8; 12]))> =
                Vec::with_capacity(skip_count);
            for idx in state.recv_n..msg_num {
                let (next_chain, mk, nonce) = ratchet_chain_step(&cur_chain, idx);
                cur_chain = next_chain;
                staged_skipped.push(((dh_epoch, idx), (mk, nonce)));
            }

            let (next_chain, target_key, target_nonce) = ratchet_chain_step(&cur_chain, msg_num);
            if !cteq(&target_nonce, &sealed.nonce) {
                return Err(VaultError::CryptoFailed);
            }
            let cipher = ChaCha20Poly1305::new(Key::from_slice(target_key.as_slice()));
            let plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&sealed.nonce),
                    Payload {
                        msg: body_ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::CryptoFailed)?;

            state.recv_chain = next_chain;
            state.recv_n = msg_num.saturating_add(1);
            for ((ep, n), (mk, nonce)) in staged_skipped {
                insert_skipped_key(&mut state.skipped_keys, ep, n, mk, nonce);
            }
            state.record_consumed(dh_epoch, msg_num);
            if !cteq(&sender_dh_pk, &[0u8; 32])
                && state
                    .peer_dh_pk
                    .map(|p| !cteq(&p, &sender_dh_pk))
                    .unwrap_or(true)
            {
                state.peer_dh_pk = Some(sender_dh_pk);
                state.peer_dh_dirty = true;
            }
            return Ok(plaintext);
        }

        // Case C: Next DH epoch (post-compromise X25519 DH ratchet step).
        if dh_epoch == state.recv_epoch.saturating_add(1) && dh_epoch != state.recv_epoch {
            if cteq(&sender_dh_pk, &[0u8; 32]) {
                return Err(VaultError::InvalidPeerKey);
            }
            let local_dh_sk = state
                .find_local_dh_sk(&target_dh_pk)
                .ok_or(VaultError::RatchetEpochInvalid)?;
            let old_skip = prev_chain_len.saturating_sub(state.recv_n) as usize;
            let new_skip = msg_num as usize;
            if old_skip.saturating_add(new_skip) > MAX_RATCHET_SKIPPED_KEYS {
                return Err(VaultError::RatchetSkippedLimit);
            }

            let mut cur_old_chain = SecretBytes::new(*state.recv_chain.as_array());
            let mut staged_skipped: Vec<((u32, u32), (SecretBytes<32>, [u8; 12]))> =
                Vec::with_capacity(old_skip.saturating_add(new_skip));
            for idx in state.recv_n..prev_chain_len {
                let (next_chain, mk, nonce) = ratchet_chain_step(&cur_old_chain, idx);
                cur_old_chain = next_chain;
                staged_skipped.push(((state.recv_epoch, idx), (mk, nonce)));
            }

            let dh_shared = local_dh_sk.diffie_hellman(&X25519PublicKey::from(sender_dh_pk));
            let mut cur_new_chain = ratchet_dh_mix(
                &cur_old_chain,
                dh_shared.as_bytes(),
                &sender_dh_pk,
                &target_dh_pk,
            )?;
            for idx in 0..msg_num {
                let (next_chain, mk, nonce) = ratchet_chain_step(&cur_new_chain, idx);
                cur_new_chain = next_chain;
                staged_skipped.push(((dh_epoch, idx), (mk, nonce)));
            }

            let (next_chain, target_key, target_nonce) =
                ratchet_chain_step(&cur_new_chain, msg_num);
            if !cteq(&target_nonce, &sealed.nonce) {
                return Err(VaultError::CryptoFailed);
            }
            let cipher = ChaCha20Poly1305::new(Key::from_slice(target_key.as_slice()));
            let plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&sealed.nonce),
                    Payload {
                        msg: body_ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::CryptoFailed)?;

            state.recv_chain = next_chain;
            state.recv_epoch = dh_epoch;
            state.recv_n = msg_num.saturating_add(1);
            for ((ep, n), (mk, nonce)) in staged_skipped {
                insert_skipped_key(&mut state.skipped_keys, ep, n, mk, nonce);
            }
            state.record_consumed(dh_epoch, msg_num);
            state.peer_dh_pk = Some(sender_dh_pk);
            state.peer_dh_dirty = true;
            return Ok(plaintext);
        }

        if dh_epoch < state.recv_epoch {
            Err(VaultError::RatchetReplay)
        } else {
            Err(VaultError::RatchetEpochInvalid)
        }
    }

    /// Computes a deterministic 32-byte BLAKE3 identity digest for verification UI.
    pub fn fingerprint(public_key: &[u8; 32]) -> [u8; 32] {
        *blake3::hash(public_key).as_bytes()
    }

    /// Serializes and AEAD-seals a peer's Double Ratchet state under `storage_key`
    /// so locking or restarting Oort never resets chains or reuses message keys.
    pub fn export_peer_ratchet(&self, peer_id: &str) -> Result<SealedBox, VaultError> {
        let state = self
            .peer_ratchets
            .get(peer_id)
            .ok_or(VaultError::RatchetNotInitialized)?;
        let mut plain = encode_peer_ratchet_state(state)?;
        let aad = ratchet_state_aad(peer_id);
        let sealed = self.encrypt_local(&plain, &aad);
        securezero(&mut plain);
        sealed
    }

    /// Decrypts and restores a persisted Double Ratchet state for `peer_id`.
    pub fn import_peer_ratchet(
        &mut self,
        peer_id: &str,
        sealed: &SealedBox,
    ) -> Result<(), VaultError> {
        let aad = ratchet_state_aad(peer_id);
        let mut plain = self.decrypt_local(sealed, &aad)?;
        let parsed = decode_peer_ratchet_state(&plain);
        securezero(&mut plain);
        let state = parsed?;
        if let Some(mut old) = self.peer_ratchets.insert(peer_id.to_owned(), state) {
            old.zeroize_all();
        }
        Ok(())
    }

    /// Encrypts a message plaintext (with sender direction flag) under `storage_key`
    /// so local 1:1 history stays readable forever after wire ratchet keys are wiped.
    pub fn encrypt_stored_message(
        &self,
        msg_id: &[u8; 32],
        conversation_id: &str,
        timestamp: i64,
        outgoing: bool,
        plaintext: &[u8],
    ) -> Result<SealedBox, VaultError> {
        let mut plain = Vec::with_capacity(1 + plaintext.len());
        plain.push(u8::from(outgoing));
        plain.extend_from_slice(plaintext);
        let aad = stored_msg_aad(msg_id, conversation_id, timestamp);
        let sealed = self.encrypt_local(&plain, &aad);
        securezero(&mut plain);
        sealed
    }

    /// Decrypts a locally stored history message and returns `(outgoing, plaintext)`.
    pub fn decrypt_stored_message(
        &self,
        msg_id: &[u8; 32],
        conversation_id: &str,
        timestamp: i64,
        sealed: &SealedBox,
    ) -> Result<(bool, Vec<u8>), VaultError> {
        let aad = stored_msg_aad(msg_id, conversation_id, timestamp);
        let mut plain = self.decrypt_local(sealed, &aad)?;
        if plain.is_empty() || plain[0] > 1 {
            securezero(&mut plain);
            return Err(VaultError::CorruptEnvelope);
        }
        let outgoing = plain[0] == 1;
        let body = plain[1..].to_vec();
        securezero(&mut plain);
        Ok((outgoing, body))
    }

    /// Computes a keyed BLAKE3 lookup tag for an outbox destination so peer addresses
    /// are never stored readable or correlatable without the vault's `storage_key`.
    pub fn outbox_destination_tag(&self, destination: &str) -> Result<[u8; 32], VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        let mut hasher = blake3::Hasher::new_keyed(keys.storage_key.as_array());
        hasher.update(OUTBOX_TAG_CONTEXT);
        hasher.update(destination.trim().as_bytes());
        Ok(*hasher.finalize().as_bytes())
    }

    /// Encrypts an encoded `OutboxDestinationPayload` under `storage_key`.
    pub fn encrypt_outbox_destination(
        &self,
        msg_id: &[u8; 32],
        conversation_id: &str,
        destination_tag: &[u8; 32],
        payload: &[u8],
    ) -> Result<SealedBox, VaultError> {
        let aad = outbox_dest_aad(msg_id, conversation_id, destination_tag);
        self.encrypt_local(payload, &aad)
    }

    /// Decrypts an encoded `OutboxDestinationPayload` sealed under `storage_key`.
    pub fn decrypt_outbox_destination(
        &self,
        msg_id: &[u8; 32],
        conversation_id: &str,
        destination_tag: &[u8; 32],
        sealed: &SealedBox,
    ) -> Result<Vec<u8>, VaultError> {
        let aad = outbox_dest_aad(msg_id, conversation_id, destination_tag);
        self.decrypt_local(sealed, &aad)
    }

    /// Encrypts the dedicated SAMv3 transport destination private key under `storage_key`,
    /// bound to its canonical `.b32.i2p` address via BLAKE3 AAD.
    pub fn encrypt_transport_destination(
        &self,
        local_destination: &str,
        sam_private_key: &[u8],
    ) -> Result<SealedBox, VaultError> {
        if local_destination.trim().is_empty() || sam_private_key.is_empty() {
            return Err(VaultError::InvalidInput);
        }
        let aad = transport_dest_aad(local_destination);
        self.encrypt_local(sam_private_key, &aad)
    }

    /// Decrypts the dedicated SAMv3 transport destination private key sealed under `storage_key`.
    pub fn decrypt_transport_destination(
        &self,
        local_destination: &str,
        sealed: &SealedBox,
    ) -> Result<Vec<u8>, VaultError> {
        let aad = transport_dest_aad(local_destination);
        self.decrypt_local(sealed, &aad)
    }

    fn run_tarpit_pass(&self, salt: &[u8; 32]) -> Result<(), VaultError> {
        let (mem_kib, iters, lanes) = self.tarpit.params_for_failures(self.failed_attempts);
        let params =
            Params::new(mem_kib, iters, lanes, Some(32)).map_err(|_| VaultError::KdfFailed)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut input = [0u8; 36];
        input[0..32].copy_from_slice(salt);
        input[32..36].copy_from_slice(&self.failed_attempts.to_le_bytes());
        let tag = blake3::derive_key(TARPIT_CONTEXT, &input);
        let mut scratch = SecretBytes::<32>::zeroed();
        argon
            .hash_password_into(&tag, salt, scratch.as_mut_slice())
            .map_err(|_| VaultError::KdfFailed)?;
        Ok(())
    }
}

/// Computes a 6-digit offline TOTP code using BLAKE3 keyed MAC (zero SHA-1/SHA-2).
pub fn compute_offline_totp(secret: &[u8; 32], unix_secs: u64) -> u32 {
    let step = unix_secs / TOTP_STEP_SECS;
    compute_totp_for_step(secret, step)
}

/// Verifies an offline BLAKE3-TOTP code within a +/- 1 step window in constant time.
pub fn verify_offline_totp(secret: &[u8; 32], unix_secs: u64, candidate: u32) -> bool {
    let step = unix_secs / TOTP_STEP_SECS;
    let candidate_bytes = candidate.to_be_bytes();
    let prev = compute_totp_for_step(secret, step.saturating_sub(1)).to_be_bytes();
    let curr = compute_totp_for_step(secret, step).to_be_bytes();
    let next = compute_totp_for_step(secret, step.saturating_add(1)).to_be_bytes();

    cteq(&candidate_bytes, &prev) | cteq(&candidate_bytes, &curr) | cteq(&candidate_bytes, &next)
}

fn compute_totp_for_step(secret: &[u8; 32], step: u64) -> u32 {
    let mac = blake3::keyed_hash(secret, &step.to_be_bytes());
    let bytes = mac.as_bytes();
    let offset = (bytes[31] & 0x0F) as usize;
    let raw = u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]) & 0x7FFF_FFFF;
    raw % 1_000_000
}

fn derive_kek(
    passphrase: &[u8],
    keyfile: Option<&[u8]>,
    salt: &[u8; 32],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<SecretBytes<32>, VaultError> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|_| VaultError::KdfFailed)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = SecretBytes::<32>::zeroed();

    if let Some(file_bytes) = keyfile {
        let mut combined = Vec::with_capacity(passphrase.len() + 32);
        combined.extend_from_slice(passphrase);
        combined.extend_from_slice(blake3::hash(file_bytes).as_bytes());
        let mut mixed = blake3::derive_key(KEYFILE_CONTEXT, &combined);
        securezero(&mut combined);
        let res = argon.hash_password_into(&mixed, salt, kek.as_mut_slice());
        securezero(&mut mixed);
        res.map_err(|_| VaultError::KdfFailed)?;
    } else {
        argon
            .hash_password_into(passphrase, salt, kek.as_mut_slice())
            .map_err(|_| VaultError::KdfFailed)?;
    }

    Ok(kek)
}

fn contact_aad(contact_id: &str, verified: bool, created_at: i64) -> Vec<u8> {
    let id_bytes = contact_id.as_bytes();
    let mut aad = Vec::with_capacity(CONTACT_AAD_CONTEXT.len() + 4 + id_bytes.len() + 1 + 8);
    aad.extend_from_slice(CONTACT_AAD_CONTEXT);
    aad.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(id_bytes);
    aad.push(u8::from(verified));
    aad.extend_from_slice(&created_at.to_be_bytes());
    aad
}

fn ratchet_state_aad(peer_id: &str) -> Vec<u8> {
    let id_bytes = peer_id.as_bytes();
    let mut aad = Vec::with_capacity(RATCHET_STATE_AAD_CONTEXT.len() + 4 + id_bytes.len());
    aad.extend_from_slice(RATCHET_STATE_AAD_CONTEXT);
    aad.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(id_bytes);
    aad
}

fn stored_msg_aad(msg_id: &[u8; 32], conversation_id: &str, timestamp: i64) -> Vec<u8> {
    let conv_bytes = conversation_id.as_bytes();
    let mut aad = Vec::with_capacity(STORED_MSG_AAD_CONTEXT.len() + 32 + 4 + conv_bytes.len() + 8);
    aad.extend_from_slice(STORED_MSG_AAD_CONTEXT);
    aad.extend_from_slice(msg_id);
    aad.extend_from_slice(&(conv_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(conv_bytes);
    aad.extend_from_slice(&timestamp.to_be_bytes());
    aad
}

fn outbox_dest_aad(
    msg_id: &[u8; 32],
    conversation_id: &str,
    destination_tag: &[u8; 32],
) -> Vec<u8> {
    let conv_bytes = conversation_id.as_bytes();
    let mut aad =
        Vec::with_capacity(OUTBOX_DEST_AAD_CONTEXT.len() + 32 + 4 + conv_bytes.len() + 32);
    aad.extend_from_slice(OUTBOX_DEST_AAD_CONTEXT);
    aad.extend_from_slice(msg_id);
    aad.extend_from_slice(&(conv_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(conv_bytes);
    aad.extend_from_slice(destination_tag);
    aad
}

fn transport_dest_aad(local_destination: &str) -> [u8; 32] {
    let dest_bytes = local_destination.as_bytes();
    let mut hasher = blake3::Hasher::new();
    hasher.update(TRANSPORT_DEST_AAD_CONTEXT);
    hasher.update(&(dest_bytes.len() as u32).to_be_bytes());
    hasher.update(dest_bytes);
    *hasher.finalize().as_bytes()
}

fn encode_peer_ratchet_state(state: &PeerRatchetState) -> Result<Vec<u8>, VaultError> {
    if state.local_dh_keys.len() > MAX_LOCAL_DH_HISTORY
        || state.skipped_keys.len() > MAX_RATCHET_SKIPPED_KEYS
        || state.consumed_keys.len() > MAX_CONSUMED_RATCHET_KEYS
    {
        return Err(VaultError::CorruptEnvelope);
    }

    let mut out =
        Vec::with_capacity(256 + state.skipped_keys.len() * 52 + state.consumed_keys.len() * 8);
    out.extend_from_slice(&RATCHET_STATE_MAGIC);
    out.push(RATCHET_STATE_VERSION);
    out.extend_from_slice(&state.peer_signing_public);
    out.extend_from_slice(&state.peer_x25519_public);
    out.extend_from_slice(state.send_chain.as_slice());
    out.extend_from_slice(state.recv_chain.as_slice());
    out.extend_from_slice(&state.send_epoch.to_be_bytes());
    out.extend_from_slice(&state.recv_epoch.to_be_bytes());
    out.extend_from_slice(&state.send_n.to_be_bytes());
    out.extend_from_slice(&state.recv_n.to_be_bytes());
    out.extend_from_slice(&state.prev_send_n.to_be_bytes());

    out.extend_from_slice(&(state.local_dh_keys.len() as u32).to_be_bytes());
    for (pk, sk) in &state.local_dh_keys {
        out.extend_from_slice(pk);
        out.extend_from_slice(sk.as_slice());
    }

    match state.peer_dh_pk {
        Some(pk) => {
            out.push(1);
            out.extend_from_slice(&pk);
        }
        None => out.push(0),
    }
    out.push(u8::from(state.peer_dh_dirty));
    out.extend_from_slice(&state.last_target_dh_pk);

    out.extend_from_slice(&(state.skipped_keys.len() as u32).to_be_bytes());
    for ((epoch, msg_num), (key, nonce)) in &state.skipped_keys {
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&msg_num.to_be_bytes());
        out.extend_from_slice(key.as_slice());
        out.extend_from_slice(nonce);
    }

    out.extend_from_slice(&(state.consumed_keys.len() as u32).to_be_bytes());
    for (epoch, msg_num) in &state.consumed_keys {
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&msg_num.to_be_bytes());
    }

    Ok(out)
}

fn decode_peer_ratchet_state(bytes: &[u8]) -> Result<PeerRatchetState, VaultError> {
    let mut pos = 0usize;
    fn take<'a>(buf: &'a [u8], cur: &mut usize, n: usize) -> Result<&'a [u8], VaultError> {
        let end = cur.checked_add(n).ok_or(VaultError::CorruptEnvelope)?;
        if end > buf.len() {
            return Err(VaultError::CorruptEnvelope);
        }
        let s = &buf[*cur..end];
        *cur = end;
        Ok(s)
    }
    fn read_u32(buf: &[u8], cur: &mut usize) -> Result<u32, VaultError> {
        let b = take(buf, cur, 4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn read_arr32(buf: &[u8], cur: &mut usize) -> Result<[u8; 32], VaultError> {
        take(buf, cur, 32)?
            .try_into()
            .map_err(|_| VaultError::CorruptEnvelope)
    }
    fn read_arr12(buf: &[u8], cur: &mut usize) -> Result<[u8; 12], VaultError> {
        take(buf, cur, 12)?
            .try_into()
            .map_err(|_| VaultError::CorruptEnvelope)
    }

    if take(bytes, &mut pos, 4)? != RATCHET_STATE_MAGIC {
        return Err(VaultError::CorruptEnvelope);
    }
    if take(bytes, &mut pos, 1)?[0] != RATCHET_STATE_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }

    let peer_signing_public = read_arr32(bytes, &mut pos)?;
    let peer_x25519_public = read_arr32(bytes, &mut pos)?;
    let mut send_raw = read_arr32(bytes, &mut pos)?;
    let mut recv_raw = read_arr32(bytes, &mut pos)?;
    let send_chain = SecretBytes::new(send_raw);
    let recv_chain = SecretBytes::new(recv_raw);
    securezero(&mut send_raw);
    securezero(&mut recv_raw);

    let send_epoch = read_u32(bytes, &mut pos)?;
    let recv_epoch = read_u32(bytes, &mut pos)?;
    let send_n = read_u32(bytes, &mut pos)?;
    let recv_n = read_u32(bytes, &mut pos)?;
    let prev_send_n = read_u32(bytes, &mut pos)?;

    let local_dh_count = read_u32(bytes, &mut pos)? as usize;
    if local_dh_count > MAX_LOCAL_DH_HISTORY {
        return Err(VaultError::CorruptEnvelope);
    }
    let mut local_dh_keys = Vec::with_capacity(local_dh_count);
    for _ in 0..local_dh_count {
        let pk = read_arr32(bytes, &mut pos)?;
        let mut sk_raw = read_arr32(bytes, &mut pos)?;
        let sk = SecretBytes::new(sk_raw);
        securezero(&mut sk_raw);
        local_dh_keys.push((pk, sk));
    }

    let has_peer_dh = take(bytes, &mut pos, 1)?[0];
    let peer_dh_pk = match has_peer_dh {
        0 => None,
        1 => Some(read_arr32(bytes, &mut pos)?),
        _ => return Err(VaultError::CorruptEnvelope),
    };
    let dirty_byte = take(bytes, &mut pos, 1)?[0];
    if dirty_byte > 1 {
        return Err(VaultError::CorruptEnvelope);
    }
    let peer_dh_dirty = dirty_byte == 1;
    let last_target_dh_pk = read_arr32(bytes, &mut pos)?;

    let skipped_count = read_u32(bytes, &mut pos)? as usize;
    if skipped_count > MAX_RATCHET_SKIPPED_KEYS {
        return Err(VaultError::CorruptEnvelope);
    }
    let mut skipped_keys = HashMap::with_capacity(skipped_count);
    for _ in 0..skipped_count {
        let epoch = read_u32(bytes, &mut pos)?;
        let msg_num = read_u32(bytes, &mut pos)?;
        let mut key_raw = read_arr32(bytes, &mut pos)?;
        let key = SecretBytes::new(key_raw);
        securezero(&mut key_raw);
        let nonce = read_arr12(bytes, &mut pos)?;
        skipped_keys.insert((epoch, msg_num), (key, nonce));
    }

    let consumed_count = read_u32(bytes, &mut pos)? as usize;
    if consumed_count > MAX_CONSUMED_RATCHET_KEYS {
        return Err(VaultError::CorruptEnvelope);
    }
    let mut consumed_keys = HashSet::with_capacity(consumed_count);
    for _ in 0..consumed_count {
        let epoch = read_u32(bytes, &mut pos)?;
        let msg_num = read_u32(bytes, &mut pos)?;
        consumed_keys.insert((epoch, msg_num));
    }

    if pos != bytes.len() {
        return Err(VaultError::CorruptEnvelope);
    }

    Ok(PeerRatchetState {
        peer_signing_public,
        peer_x25519_public,
        send_chain,
        recv_chain,
        send_epoch,
        recv_epoch,
        send_n,
        recv_n,
        prev_send_n,
        local_dh_keys,
        peer_dh_pk,
        peer_dh_dirty,
        last_target_dh_pk,
        skipped_keys,
        consumed_keys,
    })
}

fn derive_peer_wrap_key_and_nonce(
    dh_eph: &[u8; 32],
    dh_stat: &[u8; 32],
    eph_pk: &[u8; 32],
    sender_x_pk: &[u8; 32],
    recipient_x_pk: &[u8; 32],
    payload_nonce: &[u8; 12],
) -> Result<(SecretBytes<32>, [u8; 12]), VaultError> {
    // Reject all-zero low-order X25519 outputs before deriving any wrap key.
    if cteq(dh_eph, &[0u8; 32]) || cteq(dh_stat, &[0u8; 32]) {
        return Err(VaultError::InvalidPeerKey);
    }
    let mut kdf_in = [0u8; 32 + 32 + 32 + 32 + 32 + 12];
    kdf_in[0..32].copy_from_slice(dh_eph);
    kdf_in[32..64].copy_from_slice(dh_stat);
    kdf_in[64..96].copy_from_slice(eph_pk);
    kdf_in[96..128].copy_from_slice(sender_x_pk);
    kdf_in[128..160].copy_from_slice(recipient_x_pk);
    kdf_in[160..172].copy_from_slice(payload_nonce);

    let mut raw_key = blake3::derive_key(PEER_WRAP_KDF_CONTEXT, &kdf_in);
    let mut raw_nonce = blake3::derive_key(PEER_WRAP_NONCE_CONTEXT, &kdf_in);
    securezero(&mut kdf_in);

    let wrap_key = SecretBytes::new(raw_key);
    securezero(&mut raw_key);
    let mut wrap_nonce = [0u8; 12];
    wrap_nonce.copy_from_slice(&raw_nonce[0..12]);
    securezero(&mut raw_nonce);

    Ok((wrap_key, wrap_nonce))
}

fn compute_recipient_tag(
    eph_pk: &[u8; 32],
    payload_nonce: &[u8; 12],
    recipient_x_pk: &[u8; 32],
) -> [u8; PEER_TAG_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key(PEER_TAG_CONTEXT);
    hasher.update(eph_pk);
    hasher.update(payload_nonce);
    hasher.update(recipient_x_pk);
    let digest = hasher.finalize();
    let mut tag = [0u8; PEER_TAG_LEN];
    tag.copy_from_slice(&digest.as_bytes()[0..PEER_TAG_LEN]);
    tag
}

fn compute_peer_payload_aad(
    conversation_id: &str,
    timestamp: i64,
    payload_nonce: &[u8; 12],
    header: &[u8],
) -> [u8; 32] {
    let conv_bytes = conversation_id.as_bytes();
    let mut hasher = blake3::Hasher::new_derive_key(PEER_PAYLOAD_AAD_CONTEXT);
    hasher.update(&(conv_bytes.len() as u32).to_be_bytes());
    hasher.update(conv_bytes);
    hasher.update(&timestamp.to_be_bytes());
    hasher.update(payload_nonce);
    hasher.update(&(header.len() as u32).to_be_bytes());
    hasher.update(header);
    *hasher.finalize().as_bytes()
}

fn compute_peer_sig_transcript(
    conversation_id: &str,
    timestamp: i64,
    payload_nonce: &[u8; 12],
    header: &[u8],
    body_ciphertext: &[u8],
) -> Vec<u8> {
    let conv_bytes = conversation_id.as_bytes();
    let mut out = Vec::with_capacity(
        PEER_SIG_CONTEXT.len()
            + 4
            + conv_bytes.len()
            + 8
            + 12
            + 4
            + header.len()
            + 4
            + body_ciphertext.len(),
    );
    out.extend_from_slice(PEER_SIG_CONTEXT);
    out.extend_from_slice(&(conv_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(conv_bytes);
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(payload_nonce);
    out.extend_from_slice(&(header.len() as u32).to_be_bytes());
    out.extend_from_slice(header);
    out.extend_from_slice(&(body_ciphertext.len() as u32).to_be_bytes());
    out.extend_from_slice(body_ciphertext);
    out
}

fn derive_schnorr_scalar(seed: &[u8; 32]) -> Result<Scalar, VaultError> {
    let mut hasher = blake3::Hasher::new_derive_key(SCHNORR_SK_CONTEXT);
    hasher.update(seed);
    let mut wide = [0u8; 64];
    hasher.finalize_xof().fill(&mut wide);
    let sk = Scalar::from_bytes_mod_order_wide(&wide);
    securezero(&mut wide);
    if cteq(&sk.to_bytes(), &[0u8; 32]) {
        return Err(VaultError::CryptoFailed);
    }
    Ok(sk)
}

fn derive_schnorr_public(seed: &[u8; 32]) -> Result<[u8; 32], VaultError> {
    let sk = derive_schnorr_scalar(seed)?;
    let pk = (RISTRETTO_BASEPOINT_POINT * sk).compress().to_bytes();
    if cteq(&pk, &[0u8; 32]) {
        return Err(VaultError::CryptoFailed);
    }
    Ok(pk)
}

fn compute_schnorr_challenge(r_bytes: &[u8; 32], pk_bytes: &[u8; 32], message: &[u8]) -> Scalar {
    let mut hasher = blake3::Hasher::new_derive_key(SCHNORR_CHALLENGE_CONTEXT);
    hasher.update(r_bytes);
    hasher.update(pk_bytes);
    hasher.update(&(message.len() as u64).to_be_bytes());
    hasher.update(message);
    let mut wide = [0u8; 64];
    hasher.finalize_xof().fill(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn sign_ristretto_schnorr(seed: &[u8; 32], message: &[u8]) -> Result<[u8; 64], VaultError> {
    let sk = derive_schnorr_scalar(seed)?;
    let pk_bytes = (RISTRETTO_BASEPOINT_POINT * sk).compress().to_bytes();
    if cteq(&pk_bytes, &[0u8; 32]) {
        return Err(VaultError::CryptoFailed);
    }

    let nonce_prefix = SecretBytes::new(blake3::derive_key(SCHNORR_NONCE_KEY_CONTEXT, seed));
    let mut aux_rand = [0u8; 32];
    fill_random(&mut aux_rand)?;

    let mut nonce_hasher = blake3::Hasher::new_derive_key(SCHNORR_NONCE_CONTEXT);
    nonce_hasher.update(nonce_prefix.as_slice());
    nonce_hasher.update(&aux_rand);
    nonce_hasher.update(&pk_bytes);
    nonce_hasher.update(&(message.len() as u64).to_be_bytes());
    nonce_hasher.update(message);
    let mut r_wide = [0u8; 64];
    nonce_hasher.finalize_xof().fill(&mut r_wide);
    securezero(&mut aux_rand);

    let r = Scalar::from_bytes_mod_order_wide(&r_wide);
    securezero(&mut r_wide);
    if cteq(&r.to_bytes(), &[0u8; 32]) {
        return Err(VaultError::CryptoFailed);
    }

    let r_bytes = (RISTRETTO_BASEPOINT_POINT * r).compress().to_bytes();
    let c = compute_schnorr_challenge(&r_bytes, &pk_bytes, message);
    let s = r + (c * sk);
    let s_bytes = s.to_bytes();
    if cteq(&r_bytes, &[0u8; 32]) || cteq(&s_bytes, &[0u8; 32]) {
        return Err(VaultError::CryptoFailed);
    }

    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);
    Ok(sig)
}

#[cfg(test)]
pub(crate) fn test_schnorr_public_key(seed: &[u8; 32]) -> [u8; 32] {
    derive_schnorr_public(seed).expect("valid test schnorr public key")
}

#[cfg(test)]
pub(crate) fn test_schnorr_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    sign_ristretto_schnorr(seed, message).expect("valid test schnorr signature")
}

fn ratchet_chain_step(
    chain: &SecretBytes<32>,
    counter: u32,
) -> (SecretBytes<32>, SecretBytes<32>, [u8; 12]) {
    let mut input = [0u8; 36];
    input[0..32].copy_from_slice(chain.as_slice());
    input[32..36].copy_from_slice(&counter.to_be_bytes());

    let mut raw_next = blake3::derive_key(RATCHET_CHAIN_STEP_CONTEXT, &input);
    let mut raw_msg = blake3::derive_key(RATCHET_MSG_KEY_CONTEXT, &input);
    let mut raw_nonce = blake3::derive_key(RATCHET_MSG_NONCE_CONTEXT, &input);
    securezero(&mut input);

    let next_chain = SecretBytes::new(raw_next);
    let msg_key = SecretBytes::new(raw_msg);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&raw_nonce[0..12]);

    securezero(&mut raw_next);
    securezero(&mut raw_msg);
    securezero(&mut raw_nonce);

    (next_chain, msg_key, nonce)
}

fn ratchet_dh_mix(
    chain: &SecretBytes<32>,
    dh_shared: &[u8; 32],
    sender_dh_pk: &[u8; 32],
    target_dh_pk: &[u8; 32],
) -> Result<SecretBytes<32>, VaultError> {
    if cteq(dh_shared, &[0u8; 32]) {
        return Err(VaultError::InvalidPeerKey);
    }
    let mut input = [0u8; 128];
    input[0..32].copy_from_slice(chain.as_slice());
    input[32..64].copy_from_slice(dh_shared);
    input[64..96].copy_from_slice(sender_dh_pk);
    input[96..128].copy_from_slice(target_dh_pk);

    let mut raw_mixed = blake3::derive_key(RATCHET_DH_MIX_CONTEXT, &input);
    securezero(&mut input);

    let mixed = SecretBytes::new(raw_mixed);
    securezero(&mut raw_mixed);
    Ok(mixed)
}

fn ratchet_aad(conversation_id: &str, timestamp: i64, header: &[u8]) -> [u8; 32] {
    let conv = conversation_id.as_bytes();
    let mut hasher = blake3::Hasher::new_derive_key("oort.ratchet.aad.hash.v1");
    hasher.update(RATCHET_AAD_CONTEXT);
    hasher.update(&(conv.len() as u32).to_be_bytes());
    hasher.update(conv);
    hasher.update(&timestamp.to_be_bytes());
    hasher.update(header);
    *hasher.finalize().as_bytes()
}

fn encode_ratchet_header(
    dh_epoch: u32,
    msg_num: u32,
    prev_chain_len: u32,
    sender_dh_pk: &[u8; 32],
    target_dh_pk: &[u8; 32],
) -> [u8; RATCHET_HEADER_LEN] {
    let mut header = [0u8; RATCHET_HEADER_LEN];
    header[0..4].copy_from_slice(&RATCHET_MAGIC);
    header[4] = RATCHET_VERSION;
    header[5..9].copy_from_slice(&dh_epoch.to_be_bytes());
    header[9..13].copy_from_slice(&msg_num.to_be_bytes());
    header[13..17].copy_from_slice(&prev_chain_len.to_be_bytes());
    header[17..49].copy_from_slice(sender_dh_pk);
    header[49..81].copy_from_slice(target_dh_pk);
    header
}

fn decode_ratchet_header(header: &[u8]) -> Result<(u32, u32, u32, [u8; 32], [u8; 32]), VaultError> {
    if header.len() != RATCHET_HEADER_LEN
        || header[0..4] != RATCHET_MAGIC
        || header[4] != RATCHET_VERSION
    {
        return Err(VaultError::CorruptEnvelope);
    }
    let dh_epoch = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
    let msg_num = u32::from_be_bytes([header[9], header[10], header[11], header[12]]);
    let prev_chain_len = u32::from_be_bytes([header[13], header[14], header[15], header[16]]);
    let sender_dh_pk: [u8; 32] = header[17..49]
        .try_into()
        .map_err(|_| VaultError::CorruptEnvelope)?;
    let target_dh_pk: [u8; 32] = header[49..81]
        .try_into()
        .map_err(|_| VaultError::CorruptEnvelope)?;
    Ok((
        dh_epoch,
        msg_num,
        prev_chain_len,
        sender_dh_pk,
        target_dh_pk,
    ))
}

fn insert_skipped_key(
    map: &mut HashMap<(u32, u32), (SecretBytes<32>, [u8; 12])>,
    epoch: u32,
    msg_num: u32,
    key: SecretBytes<32>,
    nonce: [u8; 12],
) {
    while map.len() >= MAX_RATCHET_SKIPPED_KEYS {
        if let Some(&oldest) = map.keys().min() {
            if let Some((mut old_key, mut old_nonce)) = map.remove(&oldest) {
                old_key.zeroize();
                securezero(&mut old_nonce);
            }
        } else {
            break;
        }
    }
    if let Some((mut prev_key, mut prev_nonce)) = map.insert((epoch, msg_num), (key, nonce)) {
        prev_key.zeroize();
        securezero(&mut prev_nonce);
    }
}

fn fill_random(dest: &mut [u8]) -> Result<(), VaultError> {
    getrandom::fill(dest).map_err(|_| VaultError::RandomnessFailed)
}

/// Immediate out-of-band kill switch handed to Bus 0 (`guard.rs`).
/// Drops and deterministically wipes `VaultEnclave` in RAM even if the Bus 1
/// channel is full or congested.
#[derive(Clone)]
pub struct VaultKillSwitch {
    enclave: Arc<Mutex<Option<VaultEnclave>>>,
    terminated: Arc<AtomicBool>,
}

impl VaultKillSwitch {
    /// Immediately zeroizes and removes the `VaultEnclave` from RAM, marking the
    /// vault worker terminated so no further cryptographic operations can run.
    pub fn terminate(&self) -> bool {
        let mut slot = self.enclave.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut enclave) = slot.take() {
            enclave.zeroize_all();
        }
        self.terminated.store(true, Ordering::SeqCst);
        true
    }

    pub fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::SeqCst)
    }
}

/// Handle to the live Bus 1 vault worker thread started at application launch.
pub struct VaultHandle {
    enclave: Arc<Mutex<Option<VaultEnclave>>>,
    terminated: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl VaultHandle {
    pub fn is_alive(&self) -> bool {
        !self.terminated.load(Ordering::SeqCst)
    }

    /// Executes a synchronous enclave operation while the vault worker is alive.
    /// Returns `Err(VaultError::Terminated)` once Bus 0 has terminated the vault.
    pub fn with_enclave<T>(
        &self,
        f: impl FnOnce(&mut VaultEnclave) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        if self.terminated.load(Ordering::SeqCst) {
            return Err(VaultError::Terminated);
        }
        let mut slot = self.enclave.lock().unwrap_or_else(|e| e.into_inner());
        let enclave = slot.as_mut().ok_or(VaultError::Terminated)?;
        f(enclave)
    }

    /// Waits for the vault worker thread to finish exiting after `Bus1Message::Shutdown`.
    pub fn join(&mut self) {
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Spawns a dedicated Bus 1 vault listener thread that actively drains `bus1_rx`
/// from application startup and immediately wipes keys and exits on `Bus1Message::Shutdown`
/// or when `bus1_rx` closes.
pub struct VaultWorker;

impl VaultWorker {
    pub fn spawn(
        mut bus1_rx: mpsc::Receiver<Bus1Message>,
        tarpit: TarpitPolicy,
    ) -> (VaultHandle, VaultKillSwitch) {
        let enclave = Arc::new(Mutex::new(Some(VaultEnclave::new(tarpit))));
        let terminated = Arc::new(AtomicBool::new(false));

        let thread_enclave = Arc::clone(&enclave);
        let thread_terminated = Arc::clone(&terminated);

        let join_handle = std::thread::Builder::new()
            .name("oortvault".to_owned())
            .spawn(move || {
                while let Some(msg) = bus1_rx.blocking_recv() {
                    let keep_running = {
                        let mut slot = thread_enclave.lock().unwrap_or_else(|e| e.into_inner());
                        match slot.as_mut() {
                            Some(vault) => {
                                let cont = vault.handle_bus_message(msg);
                                if !cont {
                                    if let Some(mut v) = slot.take() {
                                        v.zeroize_all();
                                    }
                                }
                                cont
                            }
                            None => false,
                        }
                    };
                    if !keep_running {
                        break;
                    }
                }
                let mut slot = thread_enclave.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(mut vault) = slot.take() {
                    vault.zeroize_all();
                }
                thread_terminated.store(true, Ordering::SeqCst);
            })
            .expect("spawn Bus 1 vault worker thread");

        let handle = VaultHandle {
            enclave: Arc::clone(&enclave),
            terminated: Arc::clone(&terminated),
            join_handle: Some(join_handle),
        };
        let kill_switch = VaultKillSwitch {
            enclave,
            terminated,
        };
        (handle, kill_switch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_lock_unlock_and_tarpit_progression() {
        let policy = TarpitPolicy::for_testing();
        assert_eq!(policy.params_for_failures(0), (1_024, 1, 1));
        assert_eq!(policy.params_for_failures(2), (2_048, 3, 1));
        assert_eq!(policy.params_for_failures(4), (4_096, 5, 1));

        let mut vault = VaultEnclave::new(policy);
        let (header, totp) = vault
            .create(b"correct horse battery", None, false)
            .expect("create vault");
        assert!(totp.is_none());
        assert!(vault.is_unlocked());

        let pubkey_before = vault.signing_public_key().expect("public key");
        assert!(vault.handle_bus_message(Bus1Message::ZeroizeKeys));
        assert!(!vault.is_unlocked());
        assert_eq!(vault.signing_public_key(), Err(VaultError::Locked));

        let err = vault.unlock(&header, b"wrong password", None, None, 1_700_000_000);
        assert_eq!(err, Err(VaultError::InvalidPassphrase));
        assert_eq!(vault.failed_attempts(), 1);

        vault
            .unlock(&header, b"correct horse battery", None, None, 1_700_000_000)
            .expect("unlock with valid passphrase");
        assert_eq!(vault.failed_attempts(), 0);
        assert_eq!(
            vault.signing_public_key().expect("public key"),
            pubkey_before
        );
        assert!(!vault.handle_bus_message(Bus1Message::Shutdown));
        assert!(!vault.is_unlocked());
    }

    #[test]
    fn mfa_keyfile_and_offline_totp_enforced() {
        let mut vault = VaultEnclave::new(TarpitPolicy::for_testing());
        let keyfile = b"local-device-keyfile-entropy";
        let now = 1_700_000_120u64;

        let (header, totp_secret) = vault
            .create(b"vault-passphrase", Some(keyfile), true)
            .expect("create mfa vault");
        let totp_secret = totp_secret.expect("totp secret returned");
        vault.lock();

        assert_eq!(
            vault.unlock(&header, b"vault-passphrase", None, None, now),
            Err(VaultError::MissingKeyfile)
        );

        let valid_code = compute_offline_totp(totp_secret.as_array(), now);
        let bad_code = (valid_code + 1) % 1_000_000;
        assert_eq!(
            vault.unlock(
                &header,
                b"vault-passphrase",
                Some(keyfile),
                Some(bad_code),
                now
            ),
            Err(VaultError::InvalidTotp)
        );

        vault
            .unlock(
                &header,
                b"vault-passphrase",
                Some(keyfile),
                Some(valid_code),
                now + TOTP_STEP_SECS,
            )
            .expect("unlock within +/- 1 step tolerance");
        assert!(vault.is_unlocked());
    }

    #[test]
    fn sign_key_exchange_and_local_aead_round_trip() {
        let mut alice = VaultEnclave::new(TarpitPolicy::for_testing());
        let mut bob = VaultEnclave::new(TarpitPolicy::for_testing());
        alice.create(b"alice-pass", None, false).expect("alice");
        bob.create(b"bob-pass", None, false).expect("bob");

        let msg = b"privacy is natural";
        let sig = alice.sign(msg).expect("sign");
        let alice_sig = alice.signing_public_key().expect("signing pub");
        let bob_sig = bob.signing_public_key().expect("bob signing pub");
        assert!(VaultEnclave::verify(&alice_sig, msg, &sig));
        assert!(!VaultEnclave::verify(&alice_sig, b"tampered", &sig));
        assert!(!VaultEnclave::verify(&bob_sig, msg, &sig));

        // Reject tampered R, tampered s, identity public key, and non-canonical scalar.
        let mut bad_r = sig;
        bad_r[0] ^= 0x01;
        assert!(!VaultEnclave::verify(&alice_sig, msg, &bad_r));
        let mut bad_s = sig;
        bad_s[32] ^= 0x01;
        assert!(!VaultEnclave::verify(&alice_sig, msg, &bad_s));
        assert!(!VaultEnclave::verify(&[0u8; 32], msg, &sig));
        let mut non_canonical = sig;
        non_canonical[32..64].copy_from_slice(&[0xFFu8; 32]);
        assert!(!VaultEnclave::verify(&alice_sig, msg, &non_canonical));

        let alice_x = alice.x25519_public_key().expect("alice x");
        let bob_x = bob.x25519_public_key().expect("bob x");
        let s1 = alice.key_exchange(&bob_x).expect("dh1");
        let s2 = bob.key_exchange(&alice_x).expect("dh2");
        assert!(s1.cteq(&s2));

        let sealed = alice.encrypt_local(msg, b"db.row.1").expect("encrypt");
        let opened = alice.decrypt_local(&sealed, b"db.row.1").expect("decrypt");
        assert_eq!(opened, msg);
        assert_eq!(
            alice.decrypt_local(&sealed, b"db.row.2"),
            Err(VaultError::CryptoFailed)
        );

        // Contact AAD binds id, verified flag, and created_at.
        let c_sealed = alice
            .encrypt_contact("peer1", false, 1_700_000_000, b"Ada Lovelace")
            .expect("encrypt contact");
        assert_eq!(
            alice
                .decrypt_contact("peer1", false, 1_700_000_000, &c_sealed)
                .expect("decrypt contact"),
            b"Ada Lovelace"
        );
        assert_eq!(
            alice.decrypt_contact("peer1", true, 1_700_000_000, &c_sealed),
            Err(VaultError::CryptoFailed)
        );
        assert_eq!(
            alice.decrypt_contact("peer2", false, 1_700_000_000, &c_sealed),
            Err(VaultError::CryptoFailed)
        );
    }

    #[test]
    fn peer_and_group_e2ee_round_trip_auth_and_tamper_resistance() {
        let mut alice = VaultEnclave::new(TarpitPolicy::for_testing());
        let mut bob = VaultEnclave::new(TarpitPolicy::for_testing());
        let mut soren = VaultEnclave::new(TarpitPolicy::for_testing());
        let mut mallory = VaultEnclave::new(TarpitPolicy::for_testing());
        alice.create(b"alice", None, false).unwrap();
        bob.create(b"bob", None, false).unwrap();
        soren.create(b"soren", None, false).unwrap();
        mallory.create(b"mallory", None, false).unwrap();

        let alice_id = PeerIdentity {
            signing_public: alice.signing_public_key().unwrap(),
            x25519_public: alice.x25519_public_key().unwrap(),
        };
        let bob_x = bob.x25519_public_key().unwrap();
        let soren_x = soren.x25519_public_key().unwrap();
        let mallory_id = PeerIdentity {
            signing_public: mallory.signing_public_key().unwrap(),
            x25519_public: mallory.x25519_public_key().unwrap(),
        };

        let secret_text = b"Quiet tunnel up. Nothing personal leaves your computer.";
        let ts = 1_700_000_500i64;
        let sealed1 = alice
            .seal_for_peers("grp1", ts, &[bob_x, soren_x], secret_text)
            .expect("seal group msg");
        let sealed2 = alice
            .seal_for_peers("grp1", ts, &[bob_x, soren_x], secret_text)
            .expect("seal second msg");

        // Fresh ephemeral X25519 key + random nonce/content key per message.
        assert_ne!(sealed1.nonce, sealed2.nonce);
        assert_ne!(sealed1.ciphertext, sealed2.ciphertext);
        // Recipient static X25519 keys must not appear verbatim in the blinded wrap table.
        assert!(!sealed1.ciphertext.windows(32).any(|w| w == bob_x));
        assert!(!sealed1.ciphertext.windows(32).any(|w| w == soren_x));

        // Bob, Soren, and Alice (self-history decrypt) all recover exact plaintext.
        for reader in [&bob, &soren, &alice] {
            let opened = reader
                .open_from_peer("grp1", ts, &sealed1, &[alice_id])
                .expect("authorized reader decrypts");
            assert_eq!(opened.plaintext, secret_text);
            assert_eq!(opened.sender_signing_public, alice_id.signing_public);
            assert_eq!(opened.sender_x25519_public, alice_id.x25519_public);
        }

        // Outsider Mallory cannot decrypt even if she knows Alice's public keys.
        assert_eq!(
            mallory.open_from_peer("grp1", ts, &sealed1, &[alice_id]),
            Err(VaultError::NotARecipient)
        );

        // Unauthorized sender / identity-misbinding rejected before DH/AEAD.
        let mismatched_id = PeerIdentity {
            signing_public: alice_id.signing_public,
            x25519_public: mallory_id.x25519_public,
        };
        assert_eq!(
            bob.open_from_peer("grp1", ts, &sealed1, &[mismatched_id]),
            Err(VaultError::UnauthorizedSender)
        );

        // Tampering with conversation_id, timestamp, or body ciphertext fails signature check.
        assert_eq!(
            bob.open_from_peer("grp2", ts, &sealed1, &[alice_id]),
            Err(VaultError::InvalidSignature)
        );
        assert_eq!(
            bob.open_from_peer("grp1", ts + 1, &sealed1, &[alice_id]),
            Err(VaultError::InvalidSignature)
        );
        let mut tampered = sealed1.clone();
        let body_idx = tampered.ciphertext.len() - 70;
        tampered.ciphertext[body_idx] ^= 0x01;
        assert_eq!(
            bob.open_from_peer("grp1", ts, &tampered, &[alice_id]),
            Err(VaultError::InvalidSignature)
        );

        // Low-order all-zero recipient key is rejected.
        assert_eq!(
            alice.seal_for_peers("grp1", ts, &[[0u8; 32]], secret_text),
            Err(VaultError::InvalidPeerKey)
        );
    }

    #[test]
    fn vault_worker_shuts_down_and_zeroizes_on_bus1_shutdown_and_kill_switch() {
        let (tx, rx) = mpsc::channel(4);
        let (mut handle, kill) = VaultWorker::spawn(rx, TarpitPolicy::for_testing());
        assert!(handle.is_alive());
        assert!(!kill.is_terminated());

        handle
            .with_enclave(|v| {
                let _ = v.create(b"worker-pass", None, false)?;
                Ok(())
            })
            .expect("create inside worker");

        tx.try_send(Bus1Message::Shutdown).expect("send shutdown");
        handle.join();
        assert!(!handle.is_alive());
        assert!(kill.is_terminated());
        assert_eq!(
            handle.with_enclave(|v| Ok(v.is_unlocked())),
            Err(VaultError::Terminated)
        );

        // Kill switch also immediately wipes & terminates even without sending on the channel.
        let (tx2, rx2) = mpsc::channel(4);
        let (mut handle2, kill2) = VaultWorker::spawn(rx2, TarpitPolicy::for_testing());
        handle2
            .with_enclave(|v| {
                let _ = v.create(b"worker-pass-2", None, false)?;
                Ok(())
            })
            .expect("create inside worker 2");
        assert!(kill2.terminate());
        assert!(kill2.is_terminated());
        assert!(!handle2.is_alive());
        assert_eq!(
            handle2.with_enclave(|v| Ok(v.is_unlocked())),
            Err(VaultError::Terminated)
        );
        drop(tx2);
        handle2.join();
    }

    fn make_test_pair() -> (VaultEnclave, PeerIdentity, VaultEnclave, PeerIdentity) {
        let mut alice = VaultEnclave::new(TarpitPolicy::for_testing());
        let mut bob = VaultEnclave::new(TarpitPolicy::for_testing());
        let _ = alice.create(b"alice-pass", None, false).expect("alice");
        let _ = bob.create(b"bob-pass", None, false).expect("bob");
        let alice_id = PeerIdentity {
            signing_public: alice.signing_public_key().expect("a sig"),
            x25519_public: alice.x25519_public_key().expect("a x"),
        };
        let bob_id = PeerIdentity {
            signing_public: bob.signing_public_key().expect("b sig"),
            x25519_public: bob.x25519_public_key().expect("b x"),
        };
        (alice, alice_id, bob, bob_id)
    }

    #[test]
    fn ratchet_roundtrip_simultaneous_and_dh_healing() {
        let (mut alice, alice_id, mut bob, bob_id) = make_test_pair();
        let ts = 1_700_000_100;

        // Simultaneous initial messages before either sees the other (glare-free).
        let a1 = alice
            .ratchet_encrypt("bob", &bob_id, "dm-ab", ts, b"hello from alice")
            .expect("a1");
        let b1 = bob
            .ratchet_encrypt("alice", &alice_id, "dm-ab", ts + 1, b"hello from bob")
            .expect("b1");

        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", ts, &a1)
                .expect("bob reads a1"),
            b"hello from alice"
        );
        assert_eq!(
            alice
                .ratchet_decrypt("bob", &bob_id, "dm-ab", ts + 1, &b1)
                .expect("alice reads b1"),
            b"hello from bob"
        );

        // Next round trip triggers X25519 DH epoch advance on both sides.
        let a2 = alice
            .ratchet_encrypt("bob", &bob_id, "dm-ab", ts + 2, b"dh turn 2 from alice")
            .expect("a2");
        let b2 = bob
            .ratchet_encrypt("alice", &alice_id, "dm-ab", ts + 3, b"dh turn 2 from bob")
            .expect("b2");

        let (a2_epoch, _, _, _, _) =
            decode_ratchet_header(&a2.ciphertext[..RATCHET_HEADER_LEN]).expect("a2 header");
        let (b2_epoch, _, _, _, _) =
            decode_ratchet_header(&b2.ciphertext[..RATCHET_HEADER_LEN]).expect("b2 header");
        assert_eq!(a2_epoch, 1);
        assert_eq!(b2_epoch, 1);

        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", ts + 2, &a2)
                .expect("bob reads a2"),
            b"dh turn 2 from alice"
        );
        assert_eq!(
            alice
                .ratchet_decrypt("bob", &bob_id, "dm-ab", ts + 3, &b2)
                .expect("alice reads b2"),
            b"dh turn 2 from bob"
        );
    }

    #[test]
    fn ratchet_out_of_order_and_replay_rejection() {
        let (mut alice, alice_id, mut bob, bob_id) = make_test_pair();
        let ts = 1_700_000_200;

        let m0 = alice
            .ratchet_encrypt("bob", &bob_id, "dm-ab", ts, b"zero")
            .expect("m0");
        let m1 = alice
            .ratchet_encrypt("bob", &bob_id, "dm-ab", ts + 1, b"one")
            .expect("m1");
        let m2 = alice
            .ratchet_encrypt("bob", &bob_id, "dm-ab", ts + 2, b"two")
            .expect("m2");

        // Deliver out of order: m2 -> m0 -> m1.
        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", ts + 2, &m2)
                .expect("m2"),
            b"two"
        );
        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", ts, &m0)
                .expect("m0"),
            b"zero"
        );
        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", ts + 1, &m1)
                .expect("m1"),
            b"one"
        );

        // Replaying any consumed message must fail closed.
        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", ts, &m0),
            Err(VaultError::RatchetReplay)
        );
        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", ts + 2, &m2),
            Err(VaultError::RatchetReplay)
        );
    }

    #[test]
    fn ratchet_forward_secrecy_and_tamper_isolation() {
        let (mut alice, alice_id, mut bob, bob_id) = make_test_pair();
        let ts = 1_700_000_300;

        let m0 = alice
            .ratchet_encrypt("bob", &bob_id, "dm-ab", ts, b"secret-0")
            .expect("m0");
        let m1 = alice
            .ratchet_encrypt("bob", &bob_id, "dm-ab", ts + 1, b"secret-1")
            .expect("m1");

        // Capture the future chain key after m0 and m1 are already sent.
        let future_chain = SecretBytes::new(*alice.peer_ratchets["bob"].send_chain.as_array());
        let (_, future_key, future_nonce) = ratchet_chain_step(&future_chain, 0);
        let (_, wrong_key, wrong_nonce) = ratchet_chain_step(&future_chain, 2);

        // Tampered m1 must NOT advance Bob's state.
        let mut bad_m1 = m1.clone();
        let last = bad_m1.ciphertext.len() - 1;
        bad_m1.ciphertext[last] ^= 0xAA;
        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", ts + 1, &bad_m1),
            Err(VaultError::CryptoFailed)
        );
        assert_eq!(bob.peer_ratchets["alice"].recv_n, 0);

        // Authentic m0 and m1 still decrypt normally after the rejected tamper.
        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", ts, &m0)
                .expect("m0"),
            b"secret-0"
        );
        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", ts + 1, &m1)
                .expect("m1"),
            b"secret-1"
        );

        // Keys derived from the future chain state cannot decrypt past m0.
        let header0 = &m0.ciphertext[..RATCHET_HEADER_LEN];
        let body0 = &m0.ciphertext[RATCHET_HEADER_LEN..];
        let aad0 = ratchet_aad("dm-ab", ts, header0);
        for (k, n) in [(future_key, future_nonce), (wrong_key, wrong_nonce)] {
            let cipher = ChaCha20Poly1305::new(Key::from_slice(k.as_slice()));
            assert!(
                cipher
                    .decrypt(
                        Nonce::from_slice(&n),
                        Payload {
                            msg: body0,
                            aad: &aad0,
                        },
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn ratchet_zeroizes_all_state_on_lock_and_drop() {
        let (mut alice, _alice_id, _bob, bob_id) = make_test_pair();
        let _ = alice
            .ratchet_encrypt("bob", &bob_id, "dm-ab", 1_700_000_400, b"ephemeral")
            .expect("encrypt");
        assert!(alice.peer_ratchets.contains_key("bob"));

        alice.lock();
        assert!(alice.peer_ratchets.is_empty());
        assert_eq!(
            alice.ratchet_encrypt("bob", &bob_id, "dm-ab", 1_700_000_401, b"after lock"),
            Err(VaultError::Locked)
        );
    }

    #[test]
    fn ratchet_state_persists_across_lock_and_unlock_without_key_reuse() {
        let policy = TarpitPolicy::for_testing();
        let mut alice = VaultEnclave::new(policy);
        let (alice_header, _) = alice
            .create(b"alice-pw", None, false)
            .expect("alice create");
        let alice_id = PeerIdentity {
            signing_public: alice.signing_public_key().expect("alice sig"),
            x25519_public: alice.x25519_public_key().expect("alice x"),
        };

        let mut bob = VaultEnclave::new(policy);
        let _ = bob.create(b"bob-pw", None, false).expect("bob create");
        let bob_id = PeerIdentity {
            signing_public: bob.signing_public_key().expect("bob sig"),
            x25519_public: bob.x25519_public_key().expect("bob x"),
        };

        let m0 = alice
            .ratchet_encrypt("bob", &bob_id, "dm-ab", 1_700_000_500, b"first-msg")
            .expect("m0");
        let exported = alice.export_peer_ratchet("bob").expect("export ratchet");

        // Lock and unlock Alice, then restore the encrypted ratchet state.
        alice.lock();
        assert!(alice.peer_ratchets.is_empty());
        alice
            .unlock(&alice_header, b"alice-pw", None, None, 1_700_000_501)
            .expect("alice unlock");
        alice
            .import_peer_ratchet("bob", &exported)
            .expect("import ratchet");

        let m1 = alice
            .ratchet_encrypt("bob", &bob_id, "dm-ab", 1_700_000_502, b"second-msg")
            .expect("m1");
        assert_ne!(m0.nonce, m1.nonce);
        assert_ne!(m0.ciphertext, m1.ciphertext);

        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", 1_700_000_500, &m0)
                .expect("bob m0"),
            b"first-msg"
        );
        assert_eq!(
            bob.ratchet_decrypt("alice", &alice_id, "dm-ab", 1_700_000_502, &m1)
                .expect("bob m1"),
            b"second-msg"
        );
    }

    #[test]
    fn stored_message_and_outbox_destination_round_trip() {
        let policy = TarpitPolicy::for_testing();
        let mut vault = VaultEnclave::new(policy);
        let _ = vault.create(b"pw", None, false).expect("create");

        let msg_id = [0x5Au8; 32];
        let sealed_msg = vault
            .encrypt_stored_message(&msg_id, "dm-1", 1_700_000_600, true, b"kept history")
            .expect("seal stored");
        let (outgoing, plain) = vault
            .decrypt_stored_message(&msg_id, "dm-1", 1_700_000_600, &sealed_msg)
            .expect("open stored");
        assert!(outgoing);
        assert_eq!(plain, b"kept history");
        assert!(
            vault
                .decrypt_stored_message(&msg_id, "dm-2", 1_700_000_600, &sealed_msg)
                .is_err()
        );

        let tag = vault
            .outbox_destination_tag("peer.b32.i2p")
            .expect("dest tag");
        let tag_same = vault
            .outbox_destination_tag(" peer.b32.i2p ")
            .expect("trimmed tag");
        assert_eq!(tag, tag_same);
        let sealed_dest = vault
            .encrypt_outbox_destination(&msg_id, "dm-1", &tag, b"peer.b32.i2p")
            .expect("seal dest");
        let opened_dest = vault
            .decrypt_outbox_destination(&msg_id, "dm-1", &tag, &sealed_dest)
            .expect("open dest");
        assert_eq!(opened_dest, b"peer.b32.i2p");
        assert!(
            vault
                .decrypt_outbox_destination(&msg_id, "dm-other", &tag, &sealed_dest)
                .is_err()
        );
    }

    #[test]
    fn transport_destination_round_trips_and_rejects_wrong_b32_aad() {
        let mut vault = VaultEnclave::new(TarpitPolicy::for_testing());
        let (_hdr, _) = vault.create(b"dest-pw", None, false).expect("create");
        let b32 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst.b32.i2p";
        let sam_key = b"MockSamPrivateDestinationBase64~-==";

        assert!(vault.encrypt_transport_destination("", sam_key).is_err());
        assert!(vault.encrypt_transport_destination(b32, b"").is_err());

        let sealed = vault
            .encrypt_transport_destination(b32, sam_key)
            .expect("seal transport dest");
        let opened = vault
            .decrypt_transport_destination(b32, &sealed)
            .expect("open transport dest");
        assert_eq!(opened, sam_key);

        assert!(
            vault
                .decrypt_transport_destination("other.b32.i2p", &sealed)
                .is_err()
        );
    }
}
