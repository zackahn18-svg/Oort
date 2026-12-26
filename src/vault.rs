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
    RandomnessFailed,
    KdfFailed,
    CryptoFailed,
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
            Self::RandomnessFailed => write!(f, "OS cryptographic randomness unavailable"),
            Self::KdfFailed => write!(f, "Argon2id key derivation failed"),
            Self::CryptoFailed => write!(f, "authenticated encryption failed"),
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

/// Bus 1 — Offline Vault & Key Enclave.
/// Holds unlocked Ristretto255, X25519, and ChaCha20-Poly1305 keys strictly in RAM
/// and zeroizes them deterministically via `fastops::securezero` on lock or drop.
pub struct VaultEnclave {
    keys: Option<UnlockedKeys>,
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

    /// Immediately drops and deterministically wipes all unlocked keys from RAM.
    pub fn zeroize_all(&mut self) {
        self.keys = None;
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
    pub fn sign(&self, message: &[u8]) -> Result<[u8; 64], VaultError> {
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

    /// Computes a deterministic 32-byte BLAKE3 identity digest for verification UI.
    pub fn fingerprint(public_key: &[u8; 32]) -> [u8; 32] {
        *blake3::hash(public_key).as_bytes()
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
}
