#![allow(dead_code)]

use crate::fastops::{SecretBytes, cteq, securezero};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use std::fmt;

const RELEASE_SK_CONTEXT: &str = "oort.release.schnorr.sk.v1";
const RELEASE_NONCE_KEY_CONTEXT: &str = "oort.release.schnorr.noncekey.v1";
const RELEASE_NONCE_CONTEXT: &str = "oort.release.schnorr.nonce.v1";
const RELEASE_CHALLENGE_CONTEXT: &str = "oort.release.schnorr.challenge.v1";
const RELEASE_TRANSCRIPT_CONTEXT: &[u8] = b"oort.release.manifest.v1";

pub const RELEASE_SIG_HEADER: &str = "oort-release-signature-v1";
pub const RELEASE_SIG_ALGO: &str = "ristretto255-blake3-schnorr";
pub const MAX_RELEASE_LABEL_LEN: usize = 128;

/// Errors returned when generating keys, signing releases, or verifying signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    InvalidHex,
    InvalidKeyLength,
    InvalidLabel,
    InvalidSignatureFormat,
    PubkeyMismatch,
    DigestMismatch,
    SignatureInvalid,
    RandomnessFailed,
    CryptoFailed,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex => write!(f, "invalid hexadecimal encoding"),
            Self::InvalidKeyLength => write!(f, "invalid release key length"),
            Self::InvalidLabel => write!(f, "invalid release label"),
            Self::InvalidSignatureFormat => write!(f, "invalid release signature format"),
            Self::PubkeyMismatch => write!(f, "signature public key does not match expected key"),
            Self::DigestMismatch => write!(f, "file BLAKE3 digest does not match signature"),
            Self::SignatureInvalid => {
                write!(f, "Ristretto255-BLAKE3 signature verification failed")
            }
            Self::RandomnessFailed => write!(f, "OS cryptographic randomness unavailable"),
            Self::CryptoFailed => write!(f, "release signing operation failed"),
        }
    }
}

impl std::error::Error for SignError {}

/// Armored Ristretto255 + BLAKE3 Schnorr signature over a release manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSignature {
    pub label: String,
    pub blake3: [u8; 32],
    pub pubkey: [u8; 32],
    pub signature: [u8; 64],
}

impl ReleaseSignature {
    /// Encodes the signature into the canonical 6-line LF-terminated armor format.
    pub fn to_armor(&self) -> String {
        format!(
            "{RELEASE_SIG_HEADER}\n\
             algorithm: {RELEASE_SIG_ALGO}\n\
             label: {}\n\
             blake3: {}\n\
             pubkey: {}\n\
             signature: {}\n",
            self.label,
            encode_hex(&self.blake3),
            encode_hex(&self.pubkey),
            encode_hex(&self.signature),
        )
    }

    /// Parses a release signature armor block strictly, rejecting unknown, duplicate,
    /// missing, or malformed fields.
    pub fn from_armor(text: &str) -> Result<Self, SignError> {
        let mut lines = text
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line));

        let header = lines.next().ok_or(SignError::InvalidSignatureFormat)?;
        if header != RELEASE_SIG_HEADER {
            return Err(SignError::InvalidSignatureFormat);
        }

        let mut algorithm: Option<&str> = None;
        let mut label: Option<&str> = None;
        let mut blake3_hex: Option<&str> = None;
        let mut pubkey_hex: Option<&str> = None;
        let mut sig_hex: Option<&str> = None;
        let mut seen_fields = 0usize;

        for line in lines {
            if line.is_empty() {
                if seen_fields == 5 {
                    continue;
                }
                return Err(SignError::InvalidSignatureFormat);
            }
            let (key, val) = line
                .split_once(": ")
                .ok_or(SignError::InvalidSignatureFormat)?;
            match key {
                "algorithm" => {
                    if algorithm.replace(val).is_some() {
                        return Err(SignError::InvalidSignatureFormat);
                    }
                }
                "label" => {
                    if label.replace(val).is_some() {
                        return Err(SignError::InvalidSignatureFormat);
                    }
                }
                "blake3" => {
                    if blake3_hex.replace(val).is_some() {
                        return Err(SignError::InvalidSignatureFormat);
                    }
                }
                "pubkey" => {
                    if pubkey_hex.replace(val).is_some() {
                        return Err(SignError::InvalidSignatureFormat);
                    }
                }
                "signature" => {
                    if sig_hex.replace(val).is_some() {
                        return Err(SignError::InvalidSignatureFormat);
                    }
                }
                _ => return Err(SignError::InvalidSignatureFormat),
            }
            seen_fields += 1;
        }

        if seen_fields != 5 {
            return Err(SignError::InvalidSignatureFormat);
        }

        let algorithm = algorithm.ok_or(SignError::InvalidSignatureFormat)?;
        if algorithm != RELEASE_SIG_ALGO {
            return Err(SignError::InvalidSignatureFormat);
        }

        let label = label.ok_or(SignError::InvalidSignatureFormat)?;
        validate_release_label(label)?;

        let blake3 = decode_hex_array::<32>(blake3_hex.ok_or(SignError::InvalidSignatureFormat)?)
            .map_err(|_| SignError::InvalidSignatureFormat)?;
        let pubkey = decode_hex_array::<32>(pubkey_hex.ok_or(SignError::InvalidSignatureFormat)?)
            .map_err(|_| SignError::InvalidSignatureFormat)?;
        let signature = decode_hex_array::<64>(sig_hex.ok_or(SignError::InvalidSignatureFormat)?)
            .map_err(|_| SignError::InvalidSignatureFormat)?;

        Ok(Self {
            label: label.to_owned(),
            blake3,
            pubkey,
            signature,
        })
    }
}

/// Generates a fresh 32-byte release signing seed and checks that its derived scalar is non-zero.
pub fn generate_release_seed() -> Result<SecretBytes<32>, SignError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|_| SignError::RandomnessFailed)?;
    let seed = SecretBytes::new(raw);
    securezero(&mut raw);
    let _ = derive_release_scalar(seed.as_array())?;
    Ok(seed)
}

/// Derives the compressed Ristretto255 public key for a release signing seed.
pub fn derive_release_public_key(seed: &SecretBytes<32>) -> Result<[u8; 32], SignError> {
    let sk = derive_release_scalar(seed.as_array())?;
    let pk = (RISTRETTO_BASEPOINT_POINT * sk).compress().to_bytes();
    if cteq(&pk, &[0u8; 32]) {
        return Err(SignError::CryptoFailed);
    }
    Ok(pk)
}

/// Signs `payload` under `label` using a hedged Ristretto255 + BLAKE3 Schnorr signature.
pub fn sign_release_payload(
    seed: &SecretBytes<32>,
    label: &str,
    payload: &[u8],
) -> Result<ReleaseSignature, SignError> {
    validate_release_label(label)?;

    let sk = derive_release_scalar(seed.as_array())?;
    let pk_bytes = (RISTRETTO_BASEPOINT_POINT * sk).compress().to_bytes();
    if cteq(&pk_bytes, &[0u8; 32]) {
        return Err(SignError::CryptoFailed);
    }

    let payload_blake3 = *blake3::hash(payload).as_bytes();
    let transcript = build_release_transcript(label, payload.len() as u64, &payload_blake3);

    let nonce_prefix = SecretBytes::new(blake3::derive_key(
        RELEASE_NONCE_KEY_CONTEXT,
        seed.as_array(),
    ));
    let mut aux_rand = [0u8; 32];
    getrandom::fill(&mut aux_rand).map_err(|_| SignError::RandomnessFailed)?;

    let mut nonce_hasher = blake3::Hasher::new_derive_key(RELEASE_NONCE_CONTEXT);
    nonce_hasher.update(nonce_prefix.as_slice());
    nonce_hasher.update(&aux_rand);
    nonce_hasher.update(&pk_bytes);
    nonce_hasher.update(&(transcript.len() as u64).to_be_bytes());
    nonce_hasher.update(&transcript);
    let mut r_wide = [0u8; 64];
    nonce_hasher.finalize_xof().fill(&mut r_wide);
    securezero(&mut aux_rand);

    let r = Scalar::from_bytes_mod_order_wide(&r_wide);
    securezero(&mut r_wide);
    if cteq(&r.to_bytes(), &[0u8; 32]) {
        return Err(SignError::CryptoFailed);
    }

    let r_bytes = (RISTRETTO_BASEPOINT_POINT * r).compress().to_bytes();
    let c = compute_release_challenge(&r_bytes, &pk_bytes, &transcript);
    let s = r + (c * sk);
    let s_bytes = s.to_bytes();
    if cteq(&r_bytes, &[0u8; 32]) || cteq(&s_bytes, &[0u8; 32]) {
        return Err(SignError::CryptoFailed);
    }

    let mut signature = [0u8; 64];
    signature[0..32].copy_from_slice(&r_bytes);
    signature[32..64].copy_from_slice(&s_bytes);

    Ok(ReleaseSignature {
        label: label.to_owned(),
        blake3: payload_blake3,
        pubkey: pk_bytes,
        signature,
    })
}

/// Verifies an armored release signature against `payload` and `expected_pubkey`.
/// Fails closed on malformed armor, key mismatch, digest mismatch, identity points,
/// non-canonical scalars, or invalid Schnorr equations.
pub fn verify_release_signature(
    payload: &[u8],
    sig_text: &str,
    expected_pubkey: &[u8; 32],
) -> Result<ReleaseSignature, SignError> {
    if cteq(expected_pubkey, &[0u8; 32]) {
        return Err(SignError::PubkeyMismatch);
    }

    let parsed = ReleaseSignature::from_armor(sig_text)?;
    if cteq(&parsed.pubkey, &[0u8; 32]) || !cteq(&parsed.pubkey, expected_pubkey) {
        return Err(SignError::PubkeyMismatch);
    }

    let actual_hash = *blake3::hash(payload).as_bytes();
    if !cteq(&parsed.blake3, &actual_hash) {
        return Err(SignError::DigestMismatch);
    }

    let Some(pk_point) = CompressedRistretto(parsed.pubkey).decompress() else {
        return Err(SignError::SignatureInvalid);
    };

    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&parsed.signature[0..32]);
    s_bytes.copy_from_slice(&parsed.signature[32..64]);
    if cteq(&r_bytes, &[0u8; 32]) || cteq(&s_bytes, &[0u8; 32]) {
        return Err(SignError::SignatureInvalid);
    }

    let Some(r_point) = CompressedRistretto(r_bytes).decompress() else {
        return Err(SignError::SignatureInvalid);
    };
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
        return Err(SignError::SignatureInvalid);
    };

    let transcript = build_release_transcript(&parsed.label, payload.len() as u64, &actual_hash);
    let c = compute_release_challenge(&r_bytes, &parsed.pubkey, &transcript);
    let lhs: RistrettoPoint = RISTRETTO_BASEPOINT_POINT * s;
    let rhs: RistrettoPoint = r_point + (pk_point * c);
    if !cteq(&lhs.compress().to_bytes(), &rhs.compress().to_bytes()) {
        return Err(SignError::SignatureInvalid);
    }

    Ok(parsed)
}

/// Encodes arbitrary bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Strictly decodes a fixed-size hexadecimal string into `[u8; N]`.
pub fn decode_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], SignError> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return Err(SignError::InvalidKeyLength);
    }
    let mut out = [0u8; N];
    for (dst, chunk) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

/// Decodes a 64-character hex signing seed into a zeroizing `SecretBytes<32>`.
pub fn parse_seed_hex(hex: &str) -> Result<SecretBytes<32>, SignError> {
    let trimmed = hex.trim();
    let mut raw = decode_hex_array::<32>(trimmed)?;
    let seed = SecretBytes::new(raw);
    securezero(&mut raw);
    let _ = derive_release_scalar(seed.as_array())?;
    Ok(seed)
}

fn hex_nibble(byte: u8) -> Result<u8, SignError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(SignError::InvalidHex),
    }
}

fn validate_release_label(label: &str) -> Result<(), SignError> {
    if label.is_empty() || label.len() > MAX_RELEASE_LABEL_LEN {
        return Err(SignError::InvalidLabel);
    }
    if !label.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(SignError::InvalidLabel);
    }
    Ok(())
}

fn build_release_transcript(label: &str, payload_len: u64, payload_blake3: &[u8; 32]) -> Vec<u8> {
    let label_bytes = label.as_bytes();
    let mut out =
        Vec::with_capacity(RELEASE_TRANSCRIPT_CONTEXT.len() + 4 + label_bytes.len() + 8 + 32);
    out.extend_from_slice(RELEASE_TRANSCRIPT_CONTEXT);
    out.extend_from_slice(&(label_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(label_bytes);
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload_blake3);
    out
}

fn derive_release_scalar(seed: &[u8; 32]) -> Result<Scalar, SignError> {
    let mut hasher = blake3::Hasher::new_derive_key(RELEASE_SK_CONTEXT);
    hasher.update(seed);
    let mut wide = [0u8; 64];
    hasher.finalize_xof().fill(&mut wide);
    let sk = Scalar::from_bytes_mod_order_wide(&wide);
    securezero(&mut wide);
    if cteq(&sk.to_bytes(), &[0u8; 32]) {
        return Err(SignError::CryptoFailed);
    }
    Ok(sk)
}

fn compute_release_challenge(r_bytes: &[u8; 32], pk_bytes: &[u8; 32], message: &[u8]) -> Scalar {
    let mut hasher = blake3::Hasher::new_derive_key(RELEASE_CHALLENGE_CONTEXT);
    hasher.update(r_bytes);
    hasher.update(pk_bytes);
    hasher.update(&(message.len() as u64).to_be_bytes());
    hasher.update(message);
    let mut wide = [0u8; 64];
    hasher.finalize_xof().fill(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_signature_round_trip_succeeds() {
        let seed = generate_release_seed().expect("generate seed");
        let pubkey = derive_release_public_key(&seed).expect("derive pubkey");
        let payload = b"deadbeef Oort.dmg\ncafebabe oort.exe\n";

        let sig = sign_release_payload(&seed, "v0.1.0", payload).expect("sign payload");
        let armor = sig.to_armor();
        let verified = verify_release_signature(payload, &armor, &pubkey).expect("verify ok");
        assert_eq!(verified, sig);
    }

    #[test]
    fn release_signature_detects_payload_pubkey_and_signature_tampering() {
        let seed = generate_release_seed().expect("generate seed");
        let pubkey = derive_release_public_key(&seed).expect("derive pubkey");
        let other_seed = generate_release_seed().expect("other seed");
        let other_pubkey = derive_release_public_key(&other_seed).expect("other pubkey");

        let payload = b"0123456789abcdef Oort.dmg\n";
        let sig = sign_release_payload(&seed, "v0.1.0", payload).expect("sign payload");
        let armor = sig.to_armor();

        let mut tampered_payload = payload.to_vec();
        tampered_payload[0] ^= 0x01;
        assert_eq!(
            verify_release_signature(&tampered_payload, &armor, &pubkey),
            Err(SignError::DigestMismatch)
        );

        assert_eq!(
            verify_release_signature(payload, &armor, &other_pubkey),
            Err(SignError::PubkeyMismatch)
        );

        assert_eq!(
            verify_release_signature(payload, &armor, &[0u8; 32]),
            Err(SignError::PubkeyMismatch)
        );

        let mut tampered_sig = sig.clone();
        tampered_sig.signature[63] ^= 0x01;
        assert_eq!(
            verify_release_signature(payload, &tampered_sig.to_armor(), &pubkey),
            Err(SignError::SignatureInvalid)
        );
    }

    #[test]
    fn release_signature_rejects_non_canonical_scalar_and_bad_armor() {
        let seed = generate_release_seed().expect("generate seed");
        let pubkey = derive_release_public_key(&seed).expect("derive pubkey");
        let payload = b"manifest";
        let sig = sign_release_payload(&seed, "v1.0.0", payload).expect("sign");

        // All 0xFF is never a canonical Ristretto255 scalar.
        let mut bad_scalar = sig.clone();
        bad_scalar.signature[32..64].copy_from_slice(&[0xFFu8; 32]);
        assert_eq!(
            verify_release_signature(payload, &bad_scalar.to_armor(), &pubkey),
            Err(SignError::SignatureInvalid)
        );

        // Missing line, duplicate field, unknown field, and invalid header must fail closed.
        let armor = sig.to_armor();
        let bad_header = armor.replace(RELEASE_SIG_HEADER, "other-header-v1");
        assert_eq!(
            ReleaseSignature::from_armor(&bad_header),
            Err(SignError::InvalidSignatureFormat)
        );

        let duplicate = format!("{armor}label: v1.0.0\n");
        assert_eq!(
            ReleaseSignature::from_armor(&duplicate),
            Err(SignError::InvalidSignatureFormat)
        );

        let extra_field = format!("{armor}note: forged\n");
        assert_eq!(
            ReleaseSignature::from_armor(&extra_field),
            Err(SignError::InvalidSignatureFormat)
        );

        assert_eq!(
            ReleaseSignature::from_armor("truncated\n"),
            Err(SignError::InvalidSignatureFormat)
        );

        assert_eq!(
            sign_release_payload(&seed, "bad label", payload),
            Err(SignError::InvalidLabel)
        );
        assert_eq!(
            sign_release_payload(&seed, "", payload),
            Err(SignError::InvalidLabel)
        );
    }

    #[test]
    fn seed_hex_round_trips_and_rejects_bad_input() {
        let seed = generate_release_seed().expect("generate seed");
        let hex = encode_hex(seed.as_slice());
        let parsed = parse_seed_hex(&format!("  {hex}\n")).expect("parse seed hex");
        assert!(seed.cteq(&parsed));

        assert_eq!(
            parse_seed_hex("abcd").err(),
            Some(SignError::InvalidKeyLength)
        );
        assert_eq!(
            parse_seed_hex(&"zz".repeat(32)).err(),
            Some(SignError::InvalidHex)
        );
    }
}
