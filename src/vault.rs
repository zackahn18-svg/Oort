#![allow(dead_code)]

use crate::bus::Bus1Message;
use crate::fastops::{SecretBytes, cteq, securezero};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fmt;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

const VAULT_VERSION: u8 = 1;
const VAULT_AAD: &[u8] = b"oort.vault.v1";
const KEYFILE_CONTEXT: &str = "oort.vault.keyfile.v1";
const TARPIT_CONTEXT: &str = "oort.vault.tarpit.v1";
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

/// Errors returned by Bus 1 enclave operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    Locked,
    InvalidPassphrase,
    MissingKeyfile,
    InvalidTotp,
    UnsupportedVersion,
    CorruptEnvelope,
    RandomnessFailed,
    KdfFailed,
    CryptoFailed,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => write!(f, "vault is locked"),
            Self::InvalidPassphrase => write!(f, "invalid passphrase or keyfile"),
            Self::MissingKeyfile => write!(f, "keyfile is required to unlock this vault"),
            Self::InvalidTotp => write!(f, "invalid offline TOTP code"),
            Self::UnsupportedVersion => write!(f, "unsupported vault format version"),
            Self::CorruptEnvelope => write!(f, "corrupt vault key bundle"),
            Self::RandomnessFailed => write!(f, "OS cryptographic randomness unavailable"),
            Self::KdfFailed => write!(f, "Argon2id key derivation failed"),
            Self::CryptoFailed => write!(f, "authenticated encryption failed"),
        }
    }
}

impl std::error::Error for VaultError {}

struct UnlockedKeys {
    ed25519_seed: SecretBytes<32>,
    x25519_secret: SecretBytes<32>,
    storage_key: SecretBytes<32>,
    totp_secret: Option<SecretBytes<32>>,
}

/// Bus 1 — Offline Vault & Key Enclave.
/// Holds unlocked Ed25519, X25519, and ChaCha20-Poly1305 keys strictly in RAM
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
    pub fn handle_bus_message(&mut self, msg: Bus1Message) {
        match msg {
            Bus1Message::StatusRequest => {}
            Bus1Message::Lock | Bus1Message::ZeroizeKeys => self.zeroize_all(),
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
            ed25519_seed: SecretBytes::new(ed_bytes),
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
            ed25519_seed: SecretBytes::new(ed_bytes),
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

    pub fn ed25519_public_key(&self) -> Result<[u8; 32], VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        let signing = SigningKey::from_bytes(keys.ed25519_seed.as_array());
        Ok(signing.verifying_key().to_bytes())
    }

    pub fn x25519_public_key(&self) -> Result<[u8; 32], VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        let secret = StaticSecret::from(*keys.x25519_secret.as_array());
        Ok(X25519PublicKey::from(&secret).to_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> Result<[u8; 64], VaultError> {
        let keys = self.keys.as_ref().ok_or(VaultError::Locked)?;
        let signing = SigningKey::from_bytes(keys.ed25519_seed.as_array());
        Ok(signing.sign(message).to_bytes())
    }

    pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        let Ok(verifying) = VerifyingKey::from_bytes(public_key) else {
            return false;
        };
        let sig = Signature::from_bytes(signature);
        verifying.verify(message, &sig).is_ok()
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

fn fill_random(dest: &mut [u8]) -> Result<(), VaultError> {
    getrandom::fill(dest).map_err(|_| VaultError::RandomnessFailed)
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

        let pubkey_before = vault.ed25519_public_key().expect("public key");
        vault.handle_bus_message(Bus1Message::ZeroizeKeys);
        assert!(!vault.is_unlocked());
        assert_eq!(vault.ed25519_public_key(), Err(VaultError::Locked));

        let err = vault.unlock(&header, b"wrong password", None, None, 1_700_000_000);
        assert_eq!(err, Err(VaultError::InvalidPassphrase));
        assert_eq!(vault.failed_attempts(), 1);

        vault
            .unlock(&header, b"correct horse battery", None, None, 1_700_000_000)
            .expect("unlock with valid passphrase");
        assert_eq!(vault.failed_attempts(), 0);
        assert_eq!(
            vault.ed25519_public_key().expect("public key"),
            pubkey_before
        );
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
        let alice_ed = alice.ed25519_public_key().expect("ed pub");
        assert!(VaultEnclave::verify(&alice_ed, msg, &sig));
        assert!(!VaultEnclave::verify(&alice_ed, b"tampered", &sig));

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
    }
}
