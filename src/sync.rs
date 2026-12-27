#![allow(dead_code)]

use crate::bus::{Bus2Message, Bus3Message, Bus4Message, Bus5Message, TransportEvent};
use crate::db::{
    DeliveryStatus, MessageRecord, OutboxDestinationPayload, OutboxRecord, fallback_outbox_tag,
};
use crate::transport::{OpaquePacket, TransportError, resolve_route};
use crate::vault::{PeerIdentity, VaultEnclave};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

const SHORT_PREFIX: &str = "oort://i/";
const INVITE_PREFIX: &str = "oort://invite/v1/";
const INVITE_SIGN_CONTEXT: &[u8] = b"oort.sync.invite.v1";
const MEMBER_KEY_BIND_CONTEXT: &[u8] = b"oort.sync.keybind.v1";
const MEMBER_ADD_SIGN_CONTEXT: &[u8] = b"oort.sync.memberadd.v1";
const SYNC_MAGIC: [u8; 4] = *b"OSYN";
const SYNC_PAD_MAGIC: [u8; 4] = *b"OPAD";
const PACKET_DIRECT_OR_GROUP: u8 = 0x01;
const PACKET_DIGEST_SUMMARY: u8 = 0x02;
const PACKET_FETCH_MISSING: u8 = 0x03;
const PACKET_SIGNED_MEMBER_ADD: u8 = 0x04;

/// Maximum digests carried in a single summary or fetch frame.
pub const MAX_GOSSIP_DIGESTS: usize = 512;
const MAX_SEEN_CACHE: usize = 4_096;
const MAX_CONVERSATION_ID_LEN: usize = 128;

/// Fixed inner size for every `DigestSummary` payload:
/// `4 (magic) + 1 (kind) + 2 (conv_len) + 128 (conv slot) + 2 (real_count) + 512 * 32 = 16,521` bytes.
pub const FIXED_DIGEST_SUMMARY_WIRE_LEN: usize =
    4 + 1 + 2 + MAX_CONVERSATION_ID_LEN + 2 + (MAX_GOSSIP_DIGESTS * 32);

/// Fixed outer wire size for every `SyncWirePacket` (messages, digest summaries,
/// fetch requests, and member additions) so network observers cannot infer
/// packet types or message lengths from frame sizes.
pub const FIXED_WIRE_PACKET_LEN: usize = 16_640;

/// Replay window bounds (Decision 8):
/// - Reject messages timestamped more than 10 minutes ahead of local clock.
/// - Reject messages timestamped more than 30 days behind local clock.
pub const MAX_FUTURE_SKEW_SECS: i64 = 10 * 60;
pub const MAX_PAST_AGE_SECS: i64 = 30 * 24 * 60 * 60;

/// Exponential backoff policy for deferred deliveries before falling back to
/// periodic background digest reconciliation (Decision 5).
pub const DEFAULT_BASE_RETRY_SECS: u64 = 4;
pub const DEFAULT_MAX_RETRY_BACKOFF_SECS: u64 = 300;
pub const DEFAULT_MAX_DIRECT_RETRY_ATTEMPTS: u32 = 6;

/// Periodic background anti-entropy sync timer with randomized jitter (Decision 4).
pub const DEFAULT_SYNC_INTERVAL_SECS: u64 = 90;
pub const DEFAULT_SYNC_JITTER_SECS: u64 = 30;

/// 64 distinct nature/astronomy emojis (6 bits each -> 96-bit visual verification across 16 emojis).
const FINGERPRINT_EMOJIS: [&str; 64] = [
    "🪐", "☄️", "🌙", "⭐", "🌟", "🌑", "🌕", "🌍", "🌋", "🏔️", "🌲", "🌳", "🌴", "🌵", "🌾", "🌿",
    "🍀", "🍁", "🍂", "🍄", "🌰", "🌸", "🌻", "🌼", "🌷", "🌱", "🪨", "🐚", "🌊", "💧", "❄️", "🔥",
    "🌈", "☀️", "⛅", "⚡", "🦉", "🦅", "🦆", "🦢", "🐢", "🦎", "🐋", "🐬", "🐙", "🦀", "🐝", "🦋",
    "🐞", "🐌", "🦊", "🐺", "🦌", "🐻", "🦦", "🦫", "🦔", "🐇", "🪶", "🧭", "⛺", "🛶", "⚓", "🔮",
];

/// Number of emojis in a visual key verification fingerprint (16 × 6 bits = 96 bits).
pub const EMOJI_FINGERPRINT_LEN: usize = 16;
/// Number of 5-digit groups in a numeric safety number (12 × 5 = 60 digits, ~199 bits).
pub const SAFETY_NUMBER_GROUPS: usize = 12;

const EMOJI_FINGERPRINT_CONTEXT: &str = "oort.sync.fingerprint.emoji.v3";
const PAIRWISE_EMOJI_CONTEXT: &str = "oort.sync.fingerprint.pairwiseemoji.v3";
const SAFETY_NUMBER_CONTEXT: &str = "oort.sync.safetynumber.v3";
const PAIRWISE_SAFETY_CONTEXT: &str = "oort.sync.pairwisesafety.v3";

/// Derives a deterministic 16-emoji (96-bit) verification fingerprint bound to both
/// a peer's Ristretto255 signing key and X25519 encryption key.
pub fn emoji_fingerprint(
    signing_public: &[u8; 32],
    x25519_public: &[u8; 32],
) -> [&'static str; EMOJI_FINGERPRINT_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key(EMOJI_FINGERPRINT_CONTEXT);
    hasher.update(signing_public);
    hasher.update(x25519_public);
    map_digest_to_emojis(hasher.finalize().as_bytes())
}

/// Derives a symmetric 16-emoji (96-bit) verification fingerprint shared by two peers,
/// binding both signing and X25519 public keys. Order-independent.
pub fn pairwise_emoji_fingerprint(
    first: &PeerIdentity,
    second: &PeerIdentity,
) -> [&'static str; EMOJI_FINGERPRINT_LEN] {
    let (lo, hi) = sorted_identity_pair(first, second);
    let mut hasher = blake3::Hasher::new_derive_key(PAIRWISE_EMOJI_CONTEXT);
    hasher.update(&lo.signing_public);
    hasher.update(&lo.x25519_public);
    hasher.update(&hi.signing_public);
    hasher.update(&hi.x25519_public);
    map_digest_to_emojis(hasher.finalize().as_bytes())
}

/// Formats a 16-emoji BLAKE3 verification fingerprint as 4 readable groups of 4 emojis.
pub fn emoji_fingerprint_string(signing_public: &[u8; 32], x25519_public: &[u8; 32]) -> String {
    format_emoji_groups(&emoji_fingerprint(signing_public, x25519_public))
}

/// Formats a symmetric pairwise 16-emoji verification fingerprint as 4 groups of 4 emojis.
pub fn pairwise_emoji_fingerprint_string(first: &PeerIdentity, second: &PeerIdentity) -> String {
    format_emoji_groups(&pairwise_emoji_fingerprint(first, second))
}

/// Derives a 60-digit (12 groups of 5 digits, ~199 bits) BLAKE3 safety number bound to
/// both the signing key and X25519 encryption key.
pub fn safety_number(signing_public: &[u8; 32], x25519_public: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new_derive_key(SAFETY_NUMBER_CONTEXT);
    hasher.update(signing_public);
    hasher.update(x25519_public);
    let mut raw = [0u8; SAFETY_NUMBER_GROUPS * 8];
    hasher.finalize_xof().fill(&mut raw);
    format_safety_number_groups(&raw)
}

/// Derives a symmetric 60-digit (12 groups of 5 digits, ~199 bits) BLAKE3 safety number
/// shared by two peers, binding both signing and X25519 public keys. Order-independent.
pub fn pairwise_safety_number(first: &PeerIdentity, second: &PeerIdentity) -> String {
    let (lo, hi) = sorted_identity_pair(first, second);
    let mut hasher = blake3::Hasher::new_derive_key(PAIRWISE_SAFETY_CONTEXT);
    hasher.update(&lo.signing_public);
    hasher.update(&lo.x25519_public);
    hasher.update(&hi.signing_public);
    hasher.update(&hi.x25519_public);
    let mut raw = [0u8; SAFETY_NUMBER_GROUPS * 8];
    hasher.finalize_xof().fill(&mut raw);
    format_safety_number_groups(&raw)
}

fn sorted_identity_pair<'a>(
    a: &'a PeerIdentity,
    b: &'a PeerIdentity,
) -> (&'a PeerIdentity, &'a PeerIdentity) {
    if (a.signing_public, a.x25519_public) <= (b.signing_public, b.x25519_public) {
        (a, b)
    } else {
        (b, a)
    }
}

fn map_digest_to_emojis(digest: &[u8; 32]) -> [&'static str; EMOJI_FINGERPRINT_LEN] {
    let mut picks = [""; EMOJI_FINGERPRINT_LEN];
    for (slot, &byte) in picks
        .iter_mut()
        .zip(digest.iter().take(EMOJI_FINGERPRINT_LEN))
    {
        // 256 is an exact multiple of 64, so masking the low 6 bits has zero modulo bias.
        *slot = FINGERPRINT_EMOJIS[(byte & 0x3F) as usize];
    }
    picks
}

fn format_emoji_groups(picks: &[&'static str; EMOJI_FINGERPRINT_LEN]) -> String {
    let mut out = String::new();
    for (i, group) in picks.chunks_exact(4).enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        out.push_str(group[0]);
        out.push(' ');
        out.push_str(group[1]);
        out.push(' ');
        out.push_str(group[2]);
        out.push(' ');
        out.push_str(group[3]);
    }
    out
}

fn format_safety_number_groups(raw: &[u8; SAFETY_NUMBER_GROUPS * 8]) -> String {
    let mut out = String::with_capacity(SAFETY_NUMBER_GROUPS * 6);
    for (i, chunk) in raw.chunks_exact(8).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let val = u64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]) % 100_000;
        out.push_str(&format!("{val:05}"));
    }
    out
}

/// Generates a fresh 128-bit random serverless group conversation ID (`grp<32-hex>`).
pub fn generate_random_group_id() -> Result<String, SyncError> {
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy).map_err(|_| SyncError::RandomnessUnavailable)?;
    Ok(format!("grp{}", encode_hex(&entropy)))
}

/// Canonical domain-separated transcript signed by Bus 1 (`VaultEnclave::sign`) for an invite.
pub fn invite_signing_transcript(
    destination: &str,
    signing_public: &[u8; 32],
    x25519_public: &[u8; 32],
    nickname_hint: Option<&str>,
    route_override: Option<&str>,
) -> Vec<u8> {
    let dest = destination.trim().as_bytes();
    let nick = nickname_hint.map(str::trim).unwrap_or("");
    let route = route_override.map(str::trim).unwrap_or("");

    let mut out = Vec::with_capacity(
        INVITE_SIGN_CONTEXT.len() + 4 + dest.len() + 64 + 8 + nick.len() + route.len(),
    );
    out.extend_from_slice(INVITE_SIGN_CONTEXT);
    append_len_prefixed(&mut out, dest);
    out.extend_from_slice(signing_public);
    out.extend_from_slice(x25519_public);
    append_len_prefixed(&mut out, nick.as_bytes());
    append_len_prefixed(&mut out, route.as_bytes());
    out
}

/// Ristretto255-BLAKE3 Schnorr signed one-click serverless friend invite:
/// `oort://invite/v1/<destination>/<signing_hex>/<x25519_hex>/<sig_hex>[?nick=...&route=...]`.
/// Bus 1 signs the canonical transcript; Bus 4 verifies the signature before accepting,
/// while preserving the 16-emoji + 60-digit BLAKE3 verification codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendInvite {
    pub destination: String,
    pub signing_public: [u8; 32],
    pub x25519_public: [u8; 32],
    pub nickname_hint: Option<String>,
    pub route_override: Option<String>,
    pub signature: [u8; 64],
}

impl FriendInvite {
    /// Constructs a verified `FriendInvite` from fields and a 64-byte Ristretto255-BLAKE3 signature
    /// produced by Bus 1 (`VaultEnclave::sign(&invite_signing_transcript(...))`).
    pub fn new_signed(
        destination: String,
        signing_public: [u8; 32],
        x25519_public: [u8; 32],
        nickname_hint: Option<String>,
        route_override: Option<String>,
        signature: [u8; 64],
    ) -> Result<Self, SyncError> {
        let normalized = Self {
            destination: destination.trim().to_owned(),
            signing_public,
            x25519_public,
            nickname_hint: clean_optional_field(nickname_hint),
            route_override: clean_optional_field(route_override),
            signature,
        };
        let _ = resolve_route(
            &normalized.destination,
            normalized.route_override.as_deref(),
            true,
        )
        .map_err(SyncError::InvalidDestination)?;
        normalized.verify_signature()?;
        Ok(normalized)
    }

    pub fn emoji_fingerprint(&self) -> [&'static str; EMOJI_FINGERPRINT_LEN] {
        emoji_fingerprint(&self.signing_public, &self.x25519_public)
    }

    pub fn safety_number(&self) -> String {
        safety_number(&self.signing_public, &self.x25519_public)
    }

    /// Canonical byte transcript covered by `self.signature`.
    pub fn signing_transcript(&self) -> Vec<u8> {
        invite_signing_transcript(
            &self.destination,
            &self.signing_public,
            &self.x25519_public,
            self.nickname_hint.as_deref(),
            self.route_override.as_deref(),
        )
    }

    /// Cryptographically verifies the Ristretto255-BLAKE3 Schnorr signature against `self.signing_public`.
    pub fn verify_signature(&self) -> Result<(), SyncError> {
        let transcript = self.signing_transcript();
        if VaultEnclave::verify(&self.signing_public, &transcript, &self.signature) {
            Ok(())
        } else {
            Err(SyncError::InvalidInviteSignature)
        }
    }

    /// Binary envelope for the same signed fields as v1. No directory or redirect.
    /// First two bytes are the destination size (zero = packed 32-byte I2P address),
    /// then address, two public keys, signature, route length, route and nickname.
    pub fn compact_uri(&self) -> Result<String, SyncError> {
        use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
        self.verify_signature()?;
        let dest = self.destination.as_bytes();
        let route = self.route_override.as_deref().unwrap_or("").as_bytes();
        let nick = self.nickname_hint.as_deref().unwrap_or("").as_bytes();
        if dest.is_empty() || dest.len() > 1024 || route.len() > 256 || nick.len() > 256 {
            return Err(SyncError::InvalidInviteUri("invalid field length"));
        }
        let packed = self.destination.strip_suffix(".b32.i2p")
            .filter(|s| s.len() == 52 && *s == s.to_ascii_lowercase())
            .and_then(|s| BASE32_NOPAD.decode(s.to_ascii_uppercase().as_bytes()).ok())
            .filter(|bytes| bytes.len() == 32);
        let mut bytes = Vec::new();
        if let Some(addr) = packed {
            bytes.extend_from_slice(&[0, 0]);
            bytes.extend_from_slice(&addr);
        } else {
            bytes.extend_from_slice(&(dest.len() as u16).to_be_bytes());
            bytes.extend_from_slice(dest);
        }
        bytes.extend_from_slice(&self.signing_public);
        bytes.extend_from_slice(&self.x25519_public);
        bytes.extend_from_slice(&self.signature);
        bytes.extend_from_slice(&(route.len() as u16).to_be_bytes());
        bytes.extend_from_slice(route);
        bytes.extend_from_slice(nick);
        Ok(format!("{SHORT_PREFIX}{}", BASE64URL_NOPAD.encode(&bytes)))
    }

    fn from_compact(payload: &str) -> Result<Self, SyncError> {
        use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
        let invalid = || SyncError::InvalidInviteUri("incomplete or invalid short invitation");
        if payload.len() > 2300 { return Err(invalid()); }
        let bytes = BASE64URL_NOPAD.decode(payload.as_bytes()).map_err(|_| invalid())?;
        let mut input = bytes.as_slice();
        let mut take = |n: usize| {
            let (head, tail) = input.split_at_checked(n).ok_or_else(invalid)?;
            input = tail;
            Ok::<_, SyncError>(head)
        };
        let size = u16::from_be_bytes(take(2)?.try_into().map_err(|_| invalid())?) as usize;
        if size > 1024 { return Err(invalid()); }
        let text = |b: &[u8]| std::str::from_utf8(b).map(str::to_owned).map_err(|_| invalid());
        let destination = if size == 0 {
            format!("{}.b32.i2p", BASE32_NOPAD.encode(take(32)?).to_ascii_lowercase())
        } else { text(take(size)?)? };
        let signing = take(32)?.try_into().map_err(|_| invalid())?;
        let x = take(32)?.try_into().map_err(|_| invalid())?;
        let sig = take(64)?.try_into().map_err(|_| invalid())?;
        let len = u16::from_be_bytes(take(2)?.try_into().map_err(|_| invalid())?) as usize;
        if len > 256 { return Err(invalid()); }
        let route = if len == 0 { None } else { Some(text(take(len)?)?) };
        if input.len() > 256 { return Err(invalid()); }
        let nick = if input.is_empty() { None } else { Some(text(input)?) };
        Self::new_signed(destination, signing, x, nick, route, sig)
    }

    /// Formats the signed invite into a self-contained `oort://invite/v1/...` URI.
    pub fn to_uri(&self) -> Result<String, SyncError> {
        let _ = resolve_route(&self.destination, self.route_override.as_deref(), true)
            .map_err(SyncError::InvalidDestination)?;
        self.verify_signature()?;

        let mut uri = format!(
            "{INVITE_PREFIX}{}/{}/{}/{}",
            self.destination.trim(),
            encode_hex(&self.signing_public),
            encode_hex(&self.x25519_public),
            encode_hex(&self.signature),
        );

        let mut params = Vec::new();
        if let Some(ref nick) = self.nickname_hint {
            let trimmed = nick.trim();
            if !trimmed.is_empty() {
                params.push(format!("nick={}", percent_encode(trimmed)));
            }
        }
        if let Some(ref route) = self.route_override {
            let trimmed = route.trim();
            if !trimmed.is_empty() {
                params.push(format!("route={}", percent_encode(trimmed)));
            }
        }
        if !params.is_empty() {
            uri.push('?');
            uri.push_str(&params.join("&"));
        }
        Ok(uri)
    }

    /// Parses and cryptographically verifies an `oort://invite/v1/...` URI under fail-closed rules.
    pub fn from_uri(raw: &str) -> Result<Self, SyncError> {
        let trimmed = raw.trim();
        if let Some(payload) = trimmed.strip_prefix(SHORT_PREFIX) {
            return Self::from_compact(payload);
        }
        let rest = trimmed
            .strip_prefix(INVITE_PREFIX)
            .ok_or(SyncError::InvalidInviteUri(
                "missing oort://invite/v1/ prefix",
            ))?;

        let (path_part, query_part) = match rest.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rest, None),
        };

        let mut segments = path_part.split('/');
        let destination = segments
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(SyncError::InvalidInviteUri("missing peer destination"))?
            .to_owned();
        let ed_hex = segments
            .next()
            .ok_or(SyncError::InvalidInviteUri("missing signing public key"))?;
        let x_hex = segments
            .next()
            .ok_or(SyncError::InvalidInviteUri("missing X25519 public key"))?;
        let sig_hex = segments
            .next()
            .ok_or(SyncError::InvalidInviteUri("missing signing signature"))?;
        if segments.next().is_some() {
            return Err(SyncError::InvalidInviteUri(
                "unexpected trailing path segments",
            ));
        }

        let signing_public = decode_hex_fixed::<32>(ed_hex, SyncError::InvalidHexKey)?;
        let x25519_public = decode_hex_fixed::<32>(x_hex, SyncError::InvalidHexKey)?;
        let signature = decode_hex_fixed::<64>(sig_hex, SyncError::InvalidInviteSignature)?;

        let mut nickname_hint = None;
        let mut route_override = None;
        if let Some(query) = query_part {
            for pair in query.split('&').filter(|s| !s.is_empty()) {
                let (k, v) = pair
                    .split_once('=')
                    .ok_or(SyncError::InvalidInviteUri("malformed query parameter"))?;
                let decoded = percent_decode(v)?;
                match k {
                    "nick" if !decoded.trim().is_empty() => {
                        nickname_hint = Some(decoded.trim().to_owned());
                    }
                    "route" if !decoded.trim().is_empty() => {
                        route_override = Some(decoded.trim().to_owned());
                    }
                    "nick" | "route" => {}
                    _ => return Err(SyncError::InvalidInviteUri("unknown invite query key")),
                }
            }
        }

        Self::new_signed(
            destination,
            signing_public,
            x25519_public,
            nickname_hint,
            route_override,
            signature,
        )
    }
}

/// Reachable overlay endpoint and identity keys for a member of a 1:1 or group conversation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PeerEndpoint {
    pub destination: String,
    pub signing_public: [u8; 32],
    pub x25519_public: [u8; 32],
    pub route_override: Option<String>,
}

/// Canonical transcript signed by the **new member** proving they own both the
/// Ristretto255 signing key and the X25519 encryption key bound to `destination`.
pub fn member_key_binding_transcript(
    destination: &str,
    signing_public: &[u8; 32],
    x25519_public: &[u8; 32],
) -> Vec<u8> {
    let dest = destination.trim().as_bytes();
    let mut out = Vec::with_capacity(MEMBER_KEY_BIND_CONTEXT.len() + 4 + dest.len() + 64);
    out.extend_from_slice(MEMBER_KEY_BIND_CONTEXT);
    append_len_prefixed(&mut out, dest);
    out.extend_from_slice(signing_public);
    out.extend_from_slice(x25519_public);
    out
}

/// Canonical domain-separated transcript signed by an existing group member (via Bus 1)
/// to authorize adding `new_member` (and their self-signed key binding) to `conversation_id`.
pub fn member_addition_signing_transcript(
    conversation_id: &str,
    new_member: &PeerEndpoint,
    member_binding_sig: &[u8; 64],
    added_by_signing: &[u8; 32],
    added_at: i64,
) -> Vec<u8> {
    let conv = conversation_id.as_bytes();
    let dest = new_member.destination.trim().as_bytes();
    let route = new_member
        .route_override
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .as_bytes();

    let mut out = Vec::with_capacity(
        MEMBER_ADD_SIGN_CONTEXT.len() + conv.len() + dest.len() + route.len() + 192,
    );
    out.extend_from_slice(MEMBER_ADD_SIGN_CONTEXT);
    append_len_prefixed(&mut out, conv);
    append_len_prefixed(&mut out, dest);
    out.extend_from_slice(&new_member.signing_public);
    out.extend_from_slice(&new_member.x25519_public);
    append_len_prefixed(&mut out, route);
    out.extend_from_slice(member_binding_sig);
    out.extend_from_slice(added_by_signing);
    out.extend_from_slice(&added_at.to_be_bytes());
    out
}

/// Cryptographically signed group member-addition certificate (Decision 3).
/// Requires BOTH:
/// 1. `member_sig_hi || member_sig_lo`: self-signature by `new_member.signing_public`
///    binding their own `destination`, `signing_public`, and `x25519_public` so no
///    existing member can swap their encryption key.
/// 2. `signature_hi || signature_lo`: signature by `added_by_signing` (an existing member).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMemberAddition {
    pub conversation_id: String,
    pub new_member: PeerEndpoint,
    pub member_sig_hi: [u8; 32],
    pub member_sig_lo: [u8; 32],
    pub added_by_signing: [u8; 32],
    pub added_at: i64,
    pub signature_hi: [u8; 32],
    pub signature_lo: [u8; 32],
}

impl SignedMemberAddition {
    pub fn from_signature(
        conversation_id: String,
        new_member: PeerEndpoint,
        member_binding_sig: [u8; 64],
        added_by_signing: [u8; 32],
        added_at: i64,
        signature: [u8; 64],
    ) -> Self {
        let mut member_sig_hi = [0u8; 32];
        let mut member_sig_lo = [0u8; 32];
        member_sig_hi.copy_from_slice(&member_binding_sig[0..32]);
        member_sig_lo.copy_from_slice(&member_binding_sig[32..64]);

        let mut signature_hi = [0u8; 32];
        let mut signature_lo = [0u8; 32];
        signature_hi.copy_from_slice(&signature[0..32]);
        signature_lo.copy_from_slice(&signature[32..64]);
        Self {
            conversation_id,
            new_member,
            member_sig_hi,
            member_sig_lo,
            added_by_signing,
            added_at,
            signature_hi,
            signature_lo,
        }
    }

    pub fn member_binding_signature_bytes(&self) -> [u8; 64] {
        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(&self.member_sig_hi);
        sig[32..64].copy_from_slice(&self.member_sig_lo);
        sig
    }

    pub fn signature_bytes(&self) -> [u8; 64] {
        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(&self.signature_hi);
        sig[32..64].copy_from_slice(&self.signature_lo);
        sig
    }

    pub fn verify_signature(&self) -> Result<(), SyncError> {
        let _ = validate_conversation_id(&self.conversation_id)?;
        let _ = resolve_route(
            &self.new_member.destination,
            self.new_member.route_override.as_deref(),
            true,
        )
        .map_err(SyncError::InvalidDestination)?;

        let member_sig = self.member_binding_signature_bytes();
        let bind_transcript = member_key_binding_transcript(
            &self.new_member.destination,
            &self.new_member.signing_public,
            &self.new_member.x25519_public,
        );
        if !VaultEnclave::verify(
            &self.new_member.signing_public,
            &bind_transcript,
            &member_sig,
        ) {
            return Err(SyncError::InvalidMemberKeyBinding);
        }

        let transcript = member_addition_signing_transcript(
            &self.conversation_id,
            &self.new_member,
            &member_sig,
            &self.added_by_signing,
            self.added_at,
        );
        let sig = self.signature_bytes();
        if VaultEnclave::verify(&self.added_by_signing, &transcript, &sig) {
            Ok(())
        } else {
            Err(SyncError::InvalidMemberSignature)
        }
    }

    /// Computes a deterministic 32-byte BLAKE3 event ID for deduplicating gossip relays.
    pub fn certificate_id(&self) -> [u8; 32] {
        let member_sig = self.member_binding_signature_bytes();
        let mut hasher = blake3::Hasher::new_derive_key("oort.sync.membercert.v2");
        let transcript = member_addition_signing_transcript(
            &self.conversation_id,
            &self.new_member,
            &member_sig,
            &self.added_by_signing,
            self.added_at,
        );
        hasher.update(&transcript);
        hasher.update(&self.signature_hi);
        hasher.update(&self.signature_lo);
        *hasher.finalize().as_bytes()
    }
}

/// Pre-encrypted outbound message submitted to Bus 4 for direct or group P2P fanout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundEnvelope {
    pub conversation_id: String,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub timestamp: i64,
}

/// Computes a deterministic 32-byte BLAKE3 message ID over `(conversation_id, timestamp, nonce, ciphertext)`.
pub fn compute_message_id(
    conversation_id: &str,
    timestamp: i64,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("oort.sync.msgid.v1");
    let conv_bytes = conversation_id.as_bytes();
    hasher.update(&(conv_bytes.len() as u32).to_be_bytes());
    hasher.update(conv_bytes);
    hasher.update(&timestamp.to_be_bytes());
    hasher.update(nonce);
    hasher.update(ciphertext);
    *hasher.finalize().as_bytes()
}

/// Validates whether `msg_timestamp` falls within the allowed replay window around `now_secs`
/// (`now - 30 days <= msg_timestamp <= now + 10 minutes`).
pub fn check_replay_window(now_secs: i64, msg_timestamp: i64) -> Result<(), SyncError> {
    if msg_timestamp > now_secs.saturating_add(MAX_FUTURE_SKEW_SECS) {
        return Err(SyncError::TimestampOutsideReplayWindow);
    }
    if msg_timestamp < now_secs.saturating_sub(MAX_PAST_AGE_SECS) {
        return Err(SyncError::TimestampOutsideReplayWindow);
    }
    Ok(())
}

/// Binary gossip payload carried inside `OpaquePacket.ciphertext_frame` across Bus 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncWirePacket {
    /// Carries a single pre-encrypted message (1:1 or serverless group fanout/relay).
    EncryptedMessage {
        conversation_id: String,
        timestamp: i64,
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },
    /// Fixed-size padded list of known 32-byte BLAKE3 message digests (`FIXED_DIGEST_SUMMARY_WIRE_LEN`).
    DigestSummary {
        conversation_id: String,
        digests: Vec<[u8; 32]>,
    },
    /// Requests specific missing messages by their 32-byte BLAKE3 message digests.
    FetchMissing {
        conversation_id: String,
        missing: Vec<[u8; 32]>,
    },
    /// Propagates a Ristretto255-BLAKE3-signed group member-addition certificate.
    MemberAdded(SignedMemberAddition),
}

impl SyncWirePacket {
    /// Encodes any `SyncWirePacket` into a uniform `FIXED_WIRE_PACKET_LEN`-byte frame
    /// (`OPAD` magic + 4-byte inner length + inner payload + random padding).
    pub fn encode(&self) -> Result<Vec<u8>, SyncError> {
        let inner = self.encode_inner()?;
        let max_inner = FIXED_WIRE_PACKET_LEN - 8;
        if inner.len() > max_inner {
            return Err(SyncError::MalformedWirePacket(
                "wire packet exceeds fixed frame size",
            ));
        }

        let mut out = vec![0u8; FIXED_WIRE_PACKET_LEN];
        out[0..4].copy_from_slice(&SYNC_PAD_MAGIC);
        out[4..8].copy_from_slice(&(inner.len() as u32).to_be_bytes());
        out[8..8 + inner.len()].copy_from_slice(&inner);
        getrandom::fill(&mut out[8 + inner.len()..])
            .map_err(|_| SyncError::MalformedWirePacket("OS CSPRNG unavailable for padding"))?;
        Ok(out)
    }

    fn encode_inner(&self) -> Result<Vec<u8>, SyncError> {
        match self {
            Self::EncryptedMessage {
                conversation_id,
                timestamp,
                nonce,
                ciphertext,
            } => {
                let conv = validate_conversation_id(conversation_id)?;
                let mut out = Vec::with_capacity(7 + conv.len() + 8 + 12 + 4 + ciphertext.len());
                out.extend_from_slice(&SYNC_MAGIC);
                out.push(PACKET_DIRECT_OR_GROUP);
                out.extend_from_slice(&(conv.len() as u16).to_be_bytes());
                out.extend_from_slice(conv);
                out.extend_from_slice(&timestamp.to_be_bytes());
                out.extend_from_slice(nonce);
                let ct_len = u32::try_from(ciphertext.len())
                    .map_err(|_| SyncError::MalformedWirePacket("ciphertext too large"))?;
                out.extend_from_slice(&ct_len.to_be_bytes());
                out.extend_from_slice(ciphertext);
                Ok(out)
            }
            Self::DigestSummary {
                conversation_id,
                digests,
            } => encode_padded_digest_summary(conversation_id, digests),
            Self::FetchMissing {
                conversation_id,
                missing,
            } => encode_fetch_missing(conversation_id, missing),
            Self::MemberAdded(cert) => encode_member_addition(cert),
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SyncError> {
        if bytes.len() != FIXED_WIRE_PACKET_LEN || bytes[0..4] != SYNC_PAD_MAGIC {
            return Err(SyncError::MalformedWirePacket(
                "invalid fixed-size wire frame",
            ));
        }
        let inner_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if inner_len < 7 || 8 + inner_len > FIXED_WIRE_PACKET_LEN {
            return Err(SyncError::MalformedWirePacket(
                "invalid padded inner length",
            ));
        }
        Self::decode_inner(&bytes[8..8 + inner_len])
    }

    fn decode_inner(bytes: &[u8]) -> Result<Self, SyncError> {
        if bytes.len() < 7 || bytes[0..4] != SYNC_MAGIC {
            return Err(SyncError::MalformedWirePacket("invalid OSYN magic"));
        }
        let kind = bytes[4];
        if kind == PACKET_DIGEST_SUMMARY {
            return decode_padded_digest_summary(bytes);
        }

        let conv_len = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
        if conv_len == 0 || conv_len > MAX_CONVERSATION_ID_LEN || bytes.len() < 7 + conv_len {
            return Err(SyncError::MalformedWirePacket(
                "invalid conversation_id length",
            ));
        }
        let conv_str = std::str::from_utf8(&bytes[7..7 + conv_len])
            .map_err(|_| SyncError::MalformedWirePacket("non-UTF8 conversation_id"))?
            .to_owned();
        let tail = &bytes[7 + conv_len..];

        match kind {
            PACKET_DIRECT_OR_GROUP => {
                if tail.len() < 8 + 12 + 4 {
                    return Err(SyncError::MalformedWirePacket("truncated message packet"));
                }
                let timestamp = i64::from_be_bytes(tail[0..8].try_into().unwrap());
                let nonce: [u8; 12] = tail[8..20].try_into().unwrap();
                let ct_len = u32::from_be_bytes(tail[20..24].try_into().unwrap()) as usize;
                if tail.len() != 24 + ct_len {
                    return Err(SyncError::MalformedWirePacket("ciphertext length mismatch"));
                }
                Ok(Self::EncryptedMessage {
                    conversation_id: conv_str,
                    timestamp,
                    nonce,
                    ciphertext: tail[24..].to_vec(),
                })
            }
            PACKET_FETCH_MISSING => Ok(Self::FetchMissing {
                conversation_id: conv_str,
                missing: decode_digest_tail(tail)?,
            }),
            PACKET_SIGNED_MEMBER_ADD => decode_member_addition_tail(conv_str, tail),
            _ => Err(SyncError::MalformedWirePacket("unknown OSYN packet kind")),
        }
    }
}

/// Computes `(missing_locally, missing_on_peer)` by comparing sorted/deduplicated
/// 32-byte BLAKE3 digest sets without revealing unrelated conversations.
pub fn reconcile_digests(
    local_digests: &[[u8; 32]],
    remote_digests: &[[u8; 32]],
) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let local_set: BTreeSet<[u8; 32]> = local_digests.iter().copied().collect();
    let remote_set: BTreeSet<[u8; 32]> = remote_digests.iter().copied().collect();

    let missing_locally = remote_set.difference(&local_set).copied().collect();
    let missing_on_peer = local_set.difference(&remote_set).copied().collect();
    (missing_locally, missing_on_peer)
}

/// Tunable retry and background anti-entropy timer settings for `SyncEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncPolicy {
    pub base_retry_secs: u64,
    pub max_retry_backoff_secs: u64,
    pub max_direct_retry_attempts: u32,
    pub sync_interval_secs: u64,
    pub sync_jitter_secs: u64,
}

impl Default for SyncPolicy {
    fn default() -> Self {
        Self {
            base_retry_secs: DEFAULT_BASE_RETRY_SECS,
            max_retry_backoff_secs: DEFAULT_MAX_RETRY_BACKOFF_SECS,
            max_direct_retry_attempts: DEFAULT_MAX_DIRECT_RETRY_ATTEMPTS,
            sync_interval_secs: DEFAULT_SYNC_INTERVAL_SECS,
            sync_jitter_secs: DEFAULT_SYNC_JITTER_SECS,
        }
    }
}

impl SyncPolicy {
    /// Computes exponential backoff seconds (`base * 2^(attempt - 1)`, capped) for 1-indexed `attempt`.
    pub fn retry_delay_secs(&self, attempt: u32) -> u64 {
        let shift = attempt.saturating_sub(1).min(16);
        self.base_retry_secs
            .saturating_mul(1u64 << shift)
            .min(self.max_retry_backoff_secs)
    }

    /// Computes a randomized anti-entropy sync delay in `[sync_interval_secs, sync_interval_secs + sync_jitter_secs]`.
    pub fn next_jittered_sync_duration(&self) -> Duration {
        if self.sync_jitter_secs == 0 {
            return Duration::from_secs(self.sync_interval_secs);
        }
        let mut buf = [0u8; 8];
        let jitter = if getrandom::fill(&mut buf).is_ok() {
            u64::from_le_bytes(buf) % (self.sync_jitter_secs + 1)
        } else {
            self.sync_jitter_secs / 2
        };
        Duration::from_secs(self.sync_interval_secs.saturating_add(jitter))
    }
}

/// Errors returned by Bus 4 sync and gossip operations.
#[derive(Debug, PartialEq, Eq)]
pub enum SyncError {
    InvalidInviteUri(&'static str),
    InvalidHexKey,
    InvalidInviteSignature,
    InvalidMemberSignature,
    InvalidMemberKeyBinding,
    ConflictingMemberKey,
    UnauthorizedMemberAdder,
    InvalidDestination(TransportError),
    MalformedWirePacket(&'static str),
    TooManyDigests(usize),
    MessageIdMismatch,
    TimestampOutsideReplayWindow,
    UnauthorizedPeer,
    RandomnessUnavailable,
    Bus2Disconnected,
    Bus3Disconnected,
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInviteUri(msg) => write!(f, "invalid oort://invite URI: {msg}"),
            Self::InvalidHexKey => write!(f, "invalid 32-byte hex public key in invite"),
            Self::InvalidInviteSignature => {
                write!(
                    f,
                    "invite Ristretto255-BLAKE3 signature verification failed"
                )
            }
            Self::InvalidMemberSignature => {
                write!(
                    f,
                    "group member-addition Ristretto255-BLAKE3 signature verification failed"
                )
            }
            Self::InvalidMemberKeyBinding => {
                write!(
                    f,
                    "new group member did not sign their own encryption key binding"
                )
            }
            Self::ConflictingMemberKey => {
                write!(
                    f,
                    "group member addition conflicts with an already-registered member key"
                )
            }
            Self::UnauthorizedMemberAdder => {
                write!(f, "group member-addition signer is not an existing member")
            }
            Self::InvalidDestination(err) => write!(f, "invalid overlay destination: {err}"),
            Self::MalformedWirePacket(msg) => write!(f, "malformed Bus 4 gossip packet: {msg}"),
            Self::TooManyDigests(n) => write!(f, "gossip digest count {n} exceeds cap"),
            Self::MessageIdMismatch => {
                write!(f, "inbound BLAKE3 message ID failed integrity check")
            }
            Self::TimestampOutsideReplayWindow => {
                write!(
                    f,
                    "inbound message timestamp falls outside allowed replay window"
                )
            }
            Self::UnauthorizedPeer => write!(f, "inbound packet from a non-member was dropped"),
            Self::RandomnessUnavailable => write!(f, "OS cryptographic randomness unavailable"),
            Self::Bus2Disconnected => write!(f, "Bus 2 storage channel is closed"),
            Self::Bus3Disconnected => write!(f, "Bus 3 transport channel is closed"),
        }
    }
}

impl std::error::Error for SyncError {}

#[derive(Debug, Clone)]
struct PeerRetryState {
    route_override: Option<String>,
    wire_bytes: Vec<u8>,
    attempts: u32,
    next_retry_at: Option<i64>,
}

/// Decrypted outbox entry returned by Vault IPC so Bus 4 can resume pending deliveries
/// without storing plaintext peer addresses inside SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOutboxEntry {
    pub msg_id: [u8; 32],
    pub conversation_id: String,
    pub destination: String,
    pub route_override: Option<String>,
    pub packet_blob: Vec<u8>,
    pub status: DeliveryStatus,
    pub attempts: u32,
    pub updated_at: i64,
}

struct PendingFanout {
    remaining_peers: BTreeMap<String, PeerRetryState>,
}

/// Bus 4 — Isolated Serverless Group Gossip & Peer Sync coordinator.
/// Coordinates between Bus 2 (`db.rs`), Bus 3 (`transport.rs`), and Bus 5 (`ui.rs`)
/// without holding raw private keys or plaintext messages.
pub struct SyncEngine {
    local_destination: Option<String>,
    local_signing_public: Option<[u8; 32]>,
    conversations: HashMap<String, BTreeMap<String, PeerEndpoint>>,
    known_digests: HashMap<String, BTreeSet<[u8; 32]>>,
    cached_messages: BTreeMap<[u8; 32], MessageRecord>,
    pending_fanout: HashMap<[u8; 32], PendingFanout>,
    seen_order: VecDeque<[u8; 32]>,
    seen_set: HashSet<[u8; 32]>,
    manual_clock_secs: Option<i64>,
    policy: SyncPolicy,
    bus2_tx: mpsc::Sender<Bus2Message>,
    bus3_tx: mpsc::Sender<Bus3Message>,
    bus5_tx: Option<mpsc::Sender<Bus5Message>>,
}

impl SyncEngine {
    pub fn new(bus2_tx: mpsc::Sender<Bus2Message>, bus3_tx: mpsc::Sender<Bus3Message>) -> Self {
        Self {
            local_destination: None,
            local_signing_public: None,
            conversations: HashMap::new(),
            known_digests: HashMap::new(),
            cached_messages: BTreeMap::new(),
            pending_fanout: HashMap::new(),
            seen_order: VecDeque::new(),
            seen_set: HashSet::new(),
            manual_clock_secs: None,
            policy: SyncPolicy::default(),
            bus2_tx,
            bus3_tx,
            bus5_tx: None,
        }
    }

    /// Attaches the Bus 5 UI sender so Bus 4 notifies Bus 5 of newly stored encrypted message IDs
    /// without decrypting messages in the background (Decision 7).
    pub fn with_bus5(mut self, bus5_tx: mpsc::Sender<Bus5Message>) -> Self {
        self.bus5_tx = Some(bus5_tx);
        self
    }

    pub fn with_policy(mut self, policy: SyncPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Sets our own public Ristretto255-BLAKE3 verifying key so local member-addition signatures
    /// can be validated alongside peer signatures without exposing private keys to Bus 4.
    pub fn set_local_signing_public(&mut self, public_key: [u8; 32]) {
        self.local_signing_public = Some(public_key);
    }

    pub fn local_destination(&self) -> Option<&str> {
        self.local_destination.as_deref()
    }

    /// Pins a deterministic Unix clock (in seconds) for reproducible tests; when unset,
    /// `SyncEngine` reads `SystemTime::now()`.
    pub fn set_clock_secs(&mut self, unix_secs: i64) {
        self.manual_clock_secs = Some(unix_secs);
    }

    pub fn current_clock_secs(&self) -> i64 {
        if let Some(pinned) = self.manual_clock_secs {
            return pinned;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    /// Registers or replaces the peer membership set for a 1:1 or group conversation.
    pub fn set_conversation_peers(
        &mut self,
        conversation_id: impl Into<String>,
        peers: impl IntoIterator<Item = PeerEndpoint>,
    ) {
        let mut map = BTreeMap::new();
        for peer in peers {
            map.insert(peer.destination.clone(), peer);
        }
        self.conversations.insert(conversation_id.into(), map);
    }

    /// Returns the registered peers for `conversation_id`.
    pub fn conversation_peers(&self, conversation_id: &str) -> Vec<PeerEndpoint> {
        self.conversations
            .get(conversation_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Seeds local message records (loaded from Bus 2 on startup) so offline
    /// peers can reconcile missing messages via BLAKE3 digest comparisons.
    pub fn seed_known_message(&mut self, record: MessageRecord) {
        self.mark_seen(record.msg_id);
        self.known_digests
            .entry(record.conversation_id.clone())
            .or_default()
            .insert(record.msg_id);
        self.cached_messages.insert(record.msg_id, record);
    }

    /// Decrypted outbox entry returned from the Vault process so Bus 4 can resume
    /// pending deliveries without storing plaintext destinations in SQLite.
    /// Restores pending per-peer outbox entries so partially delivered group messages
    /// resume cleanly without duplicate resends to peers that already ACKed before restart.
    pub fn restore_pending_outbox(
        &mut self,
        entries: impl IntoIterator<Item = PendingOutboxEntry>,
    ) {
        for entry in entries {
            if entry.status == DeliveryStatus::Delivered {
                continue;
            }
            let route_override = entry.route_override.or_else(|| {
                self.authorized_peer_route(&entry.conversation_id, &entry.destination)
                    .flatten()
            });
            let fanout = self
                .pending_fanout
                .entry(entry.msg_id)
                .or_insert_with(|| PendingFanout {
                    remaining_peers: BTreeMap::new(),
                });
            let next_retry_at = if entry.attempts >= self.policy.max_direct_retry_attempts {
                None
            } else {
                Some(entry.updated_at)
            };
            fanout.remaining_peers.insert(
                entry.destination,
                PeerRetryState {
                    route_override,
                    wire_bytes: entry.packet_blob,
                    attempts: entry.attempts,
                    next_retry_at,
                },
            );
        }
    }

    /// Verifies and applies a Ristretto255-BLAKE3-signed group member addition (Decision 3),
    /// then gossips the certificate to all members of `cert.conversation_id`.
    pub async fn apply_and_gossip_member_addition(
        &mut self,
        cert: SignedMemberAddition,
    ) -> Result<bool, SyncError> {
        self.verify_and_insert_member(&cert)?;
        let cert_id = cert.certificate_id();
        if !self.mark_seen(cert_id) {
            return Ok(false);
        }
        self.gossip_member_addition(&cert, None).await?;
        Ok(true)
    }

    /// Persists an outbound pre-encrypted message in Bus 2 (`Saved`) and fans it out
    /// directly to all conversation peers over Bus 3 (zero central relay servers).
    pub async fn fanout_outbound(
        &mut self,
        envelope: OutboundEnvelope,
    ) -> Result<[u8; 32], SyncError> {
        let msg_id = compute_message_id(
            &envelope.conversation_id,
            envelope.timestamp,
            &envelope.nonce,
            &envelope.ciphertext,
        );

        let record = MessageRecord {
            msg_id,
            conversation_id: envelope.conversation_id.clone(),
            nonce: envelope.nonce,
            ciphertext: envelope.ciphertext.clone(),
            timestamp: envelope.timestamp,
            status: DeliveryStatus::Saved,
        };
        self.seed_known_message(record.clone());
        self.send_bus2(Bus2Message::StoreMessage(record)).await?;

        let wire_bytes = SyncWirePacket::EncryptedMessage {
            conversation_id: envelope.conversation_id.clone(),
            timestamp: envelope.timestamp,
            nonce: envelope.nonce,
            ciphertext: envelope.ciphertext,
        }
        .encode()?;

        let peers = self.conversation_peers(&envelope.conversation_id);
        if !peers.is_empty() {
            let mut remaining_peers = BTreeMap::new();
            for peer in &peers {
                remaining_peers.insert(
                    peer.destination.clone(),
                    PeerRetryState {
                        route_override: peer.route_override.clone(),
                        wire_bytes: wire_bytes.clone(),
                        attempts: 0,
                        next_retry_at: None,
                    },
                );
            }
            self.pending_fanout
                .insert(msg_id, PendingFanout { remaining_peers });
        }

        for peer in peers {
            let dest_payload = OutboxDestinationPayload {
                destination: peer.destination.clone(),
                route_override: peer.route_override.clone(),
            }
            .encode()
            .unwrap_or_default();
            let outbox = OutboxRecord {
                msg_id,
                conversation_id: envelope.conversation_id.clone(),
                destination_tag: fallback_outbox_tag(&peer.destination),
                dest_nonce: [0u8; 12],
                dest_ciphertext: dest_payload,
                nonce: envelope.nonce,
                packet_blob: wire_bytes.clone(),
                status: DeliveryStatus::Saved,
                attempts: 0,
                queued_at: envelope.timestamp,
                updated_at: envelope.timestamp,
            };
            self.send_bus2(Bus2Message::EnqueueOutbox(outbox)).await?;

            let packet = OpaquePacket {
                msg_id,
                destination: peer.destination,
                route_override: peer.route_override,
                ciphertext_frame: wire_bytes.clone(),
            };
            self.send_bus3(Bus3Message::QueueOutbound(packet)).await?;
        }

        Ok(msg_id)
    }

    /// Broadcasts fixed-size padded BLAKE3 digest summaries (`FIXED_DIGEST_SUMMARY_WIRE_LEN`)
    /// for `target_conversation` (or all active conversations when `None`) so offline peers
    /// catch up even past 512 messages without leaking message counts (Decision 4).
    pub async fn broadcast_digest_sync(
        &mut self,
        target_conversation: Option<&str>,
    ) -> Result<usize, SyncError> {
        let conv_ids: Vec<String> = match target_conversation {
            Some(id) => vec![id.to_owned()],
            None => self.conversations.keys().cloned().collect(),
        };

        let mut sent = 0usize;
        for conv_id in conv_ids {
            let peers = self.conversation_peers(&conv_id);
            if peers.is_empty() {
                continue;
            }
            let all_digests: Vec<[u8; 32]> = self
                .known_digests
                .get(&conv_id)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();

            let pages: Vec<&[[u8; 32]]> = if all_digests.is_empty() {
                vec![&[]]
            } else {
                all_digests.chunks(MAX_GOSSIP_DIGESTS).collect()
            };

            for page in pages {
                let payload = SyncWirePacket::DigestSummary {
                    conversation_id: conv_id.clone(),
                    digests: page.to_vec(),
                }
                .encode()?;
                debug_assert_eq!(payload.len(), FIXED_WIRE_PACKET_LEN);
                let control_id = *blake3::hash(&payload).as_bytes();

                for peer in &peers {
                    self.send_bus3(Bus3Message::QueueOutbound(OpaquePacket {
                        msg_id: control_id,
                        destination: peer.destination.clone(),
                        route_override: peer.route_override.clone(),
                        ciphertext_frame: payload.clone(),
                    }))
                    .await?;
                    sent += 1;
                }
            }
        }
        Ok(sent)
    }

    /// Fires any exponential-backoff retries whose deadline has arrived (`now_secs`).
    /// Once a peer reaches `policy.max_direct_retry_attempts`, direct retries stop and
    /// delivery falls back to the periodic background digest comparison (Decision 5).
    pub async fn poll_due_retries(&mut self, now_secs: i64) -> Result<usize, SyncError> {
        let mut due_packets = Vec::new();
        for (&msg_id, fanout) in &mut self.pending_fanout {
            for (destination, state) in &mut fanout.remaining_peers {
                if let Some(deadline) = state.next_retry_at
                    && now_secs >= deadline
                {
                    state.next_retry_at = None;
                    due_packets.push(OpaquePacket {
                        msg_id,
                        destination: destination.clone(),
                        route_override: state.route_override.clone(),
                        ciphertext_frame: state.wire_bytes.clone(),
                    });
                }
            }
        }

        let count = due_packets.len();
        for pkt in due_packets {
            self.send_bus3(Bus3Message::QueueOutbound(pkt)).await?;
        }
        Ok(count)
    }

    /// Runs the Bus 4 async event loop, combining:
    /// - inbound Bus 4 commands & Bus 3 transport events,
    /// - exponential backoff retry polling, and
    /// - automatic randomized-jitter anti-entropy digest comparisons (Decision 4).
    pub async fn run(&mut self, mut bus4_rx: mpsc::Receiver<Bus4Message>) -> Result<(), SyncError> {
        let mut retry_tick = tokio::time::interval(Duration::from_secs(1));
        retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let next_sync = tokio::time::sleep(self.policy.next_jittered_sync_duration());
        tokio::pin!(next_sync);

        loop {
            tokio::select! {
                maybe_msg = bus4_rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        return Ok(());
                    };
                    let _ = self.handle_bus_message(msg).await;
                }
                _ = retry_tick.tick() => {
                    let now = self.current_clock_secs();
                    let _ = self.poll_due_retries(now).await;
                }
                () = &mut next_sync => {
                    if self.local_destination.is_some() {
                        let _ = self.broadcast_digest_sync(None).await;
                    }
                    next_sync
                        .as_mut()
                        .reset(tokio::time::Instant::now() + self.policy.next_jittered_sync_duration());
                }
            }
        }
    }

    /// Processes an inbound typed Bus 4 message.
    pub async fn handle_bus_message(&mut self, msg: Bus4Message) -> Result<(), SyncError> {
        match msg {
            Bus4Message::StatusRequest => Ok(()),
            Bus4Message::RegisterConversationPeers {
                conversation_id,
                peers,
            } => {
                self.set_conversation_peers(conversation_id, peers);
                Ok(())
            }
            Bus4Message::ApplySignedMemberAdd(cert) => {
                let _ = self.apply_and_gossip_member_addition(cert).await?;
                Ok(())
            }
            Bus4Message::FanoutOutbound(envelope) => {
                let _ = self.fanout_outbound(envelope).await?;
                Ok(())
            }
            Bus4Message::RequestDigestSync => {
                let _ = self.broadcast_digest_sync(None).await?;
                Ok(())
            }
            Bus4Message::Transport(event) => self.handle_transport_event(event).await,
        }
    }

    async fn handle_transport_event(&mut self, event: TransportEvent) -> Result<(), SyncError> {
        match event {
            TransportEvent::SessionReady { local_destination } => {
                self.local_destination = Some(local_destination);
                // Decision 4: Automatically trigger padded digest sync when I2P session comes up,
                // and flush any restored/queued retries immediately.
                let now = self.current_clock_secs();
                let _ = self.poll_due_retries(now).await?;
                let _ = self.broadcast_digest_sync(None).await?;
                Ok(())
            }
            TransportEvent::OutboundWaiting {
                msg_id,
                destination,
            } => {
                let now = self.current_clock_secs();
                if let Some(fanout) = self.pending_fanout.get_mut(&msg_id)
                    && let Some(peer_state) = fanout.remaining_peers.get_mut(&destination)
                {
                    peer_state.attempts = peer_state.attempts.saturating_add(1);
                    peer_state.next_retry_at = None;
                    self.send_bus2(Bus2Message::UpdateDeliveryStatus {
                        msg_id,
                        destination,
                        status: DeliveryStatus::Waiting,
                        increment_attempts: true,
                        updated_at: now,
                    })
                    .await?;
                }
                Ok(())
            }
            TransportEvent::PeerAcked {
                msg_id,
                destination,
            } => {
                let now = self.current_clock_secs();
                let mut tracked_peer = false;
                let mut all_acked = false;
                if let Some(fanout) = self.pending_fanout.get_mut(&msg_id)
                    && fanout.remaining_peers.remove(&destination).is_some()
                {
                    tracked_peer = true;
                    all_acked = fanout.remaining_peers.is_empty();
                }

                if all_acked {
                    self.pending_fanout.remove(&msg_id);
                }

                if tracked_peer {
                    // Bus 2 updates this `(msg_id, destination)` outbox row to `Delivered`
                    // and promotes the parent `messages` row to `Delivered` only when zero
                    // undelivered peer outbox rows remain (Decisions 1 & 5).
                    self.send_bus2(Bus2Message::UpdateDeliveryStatus {
                        msg_id,
                        destination,
                        status: DeliveryStatus::Delivered,
                        increment_attempts: false,
                        updated_at: now,
                    })
                    .await?;
                }
                Ok(())
            }
            TransportEvent::DeliveryDeferred {
                msg_id,
                destination,
                ..
            } => {
                let now = self.current_clock_secs();
                let max_attempts = self.policy.max_direct_retry_attempts;
                let mut update_bus2 = false;
                if let Some(fanout) = self.pending_fanout.get_mut(&msg_id)
                    && let Some(peer_state) = fanout.remaining_peers.get_mut(&destination)
                {
                    update_bus2 = true;
                    let attempt_num = peer_state.attempts.max(1);
                    if peer_state.attempts < max_attempts {
                        let backoff = self.policy.retry_delay_secs(attempt_num) as i64;
                        peer_state.next_retry_at = Some(now.saturating_add(backoff));
                    } else {
                        // Max direct retry attempts reached -> rely on next background digest sync.
                        peer_state.next_retry_at = None;
                    }
                }

                if update_bus2 {
                    self.send_bus2(Bus2Message::UpdateDeliveryStatus {
                        msg_id,
                        destination,
                        status: DeliveryStatus::Waiting,
                        increment_attempts: false,
                        updated_at: now,
                    })
                    .await?;
                }
                Ok(())
            }
            TransportEvent::InboundCiphertext {
                receipt_id,
                peer_destination,
                msg_id,
                ciphertext,
            } => {
                let result = self
                    .handle_inbound_wire_packet(peer_destination, msg_id, &ciphertext)
                    .await;
                if receipt_id != 0 {
                    // Report acceptance strictly after validation and Bus 2 persistence so Bus 3
                    // never writes `WireFrame::Ack` for a rejected message.
                    let _ = self
                        .send_bus3(Bus3Message::InboundDecision {
                            receipt_id,
                            msg_id,
                            accepted: result.is_ok(),
                        })
                        .await;
                }
                result
            }
        }
    }

    async fn handle_inbound_wire_packet(
        &mut self,
        peer_destination: Option<String>,
        wire_msg_id: [u8; 32],
        raw_packet: &[u8],
    ) -> Result<(), SyncError> {
        let packet = SyncWirePacket::decode(raw_packet)?;
        match packet {
            SyncWirePacket::EncryptedMessage {
                conversation_id,
                timestamp,
                nonce,
                ciphertext,
            } => {
                let computed = compute_message_id(&conversation_id, timestamp, &nonce, &ciphertext);
                if computed != wire_msg_id {
                    return Err(SyncError::MessageIdMismatch);
                }
                // Fail closed: only registered conversation members may inject or relay messages.
                let Some(ref sender_dest) = peer_destination else {
                    return Err(SyncError::UnauthorizedPeer);
                };
                if self
                    .authorized_peer_route(&conversation_id, sender_dest)
                    .is_none()
                {
                    return Err(SyncError::UnauthorizedPeer);
                }

                // Decision 8: Enforce [-30 days, +10 minutes] replay window before caching/storing.
                check_replay_window(self.current_clock_secs(), timestamp)?;

                // Strict BLAKE3 message-ID deduplication prevents gossip loops and replays.
                if !self.mark_seen(wire_msg_id) {
                    return Ok(());
                }

                let record = MessageRecord {
                    msg_id: wire_msg_id,
                    conversation_id: conversation_id.clone(),
                    nonce,
                    ciphertext,
                    timestamp,
                    status: DeliveryStatus::Delivered,
                };
                self.seed_known_message(record.clone());
                self.send_bus2(Bus2Message::StoreMessage(record)).await?;

                // Decision 7: Keep stored message encrypted at rest; notify Bus 5 of the new
                // message ID so Bus 5 requests decryption from Bus 1 only for the active screen.
                self.notify_bus5_new_message(&conversation_id, wire_msg_id, timestamp);

                // Decision 6: Immediately relay new group messages to all other group peers
                // (excluding the sender and ourselves), strictly deduplicated by `mark_seen`.
                self.relay_group_message(&conversation_id, sender_dest, wire_msg_id, raw_packet)
                    .await?;
                Ok(())
            }
            SyncWirePacket::DigestSummary {
                conversation_id,
                digests,
            } => {
                let Some(peer_dest) = peer_destination else {
                    return Err(SyncError::UnauthorizedPeer);
                };
                let Some(route_override) = self.authorized_peer_route(&conversation_id, &peer_dest)
                else {
                    return Err(SyncError::UnauthorizedPeer);
                };

                let local_vec: Vec<[u8; 32]> = self
                    .known_digests
                    .get(&conversation_id)
                    .map(|s| s.iter().copied().collect())
                    .unwrap_or_default();
                let (missing_locally, mut missing_on_peer) =
                    reconcile_digests(&local_vec, &digests);

                // A full 512-entry summary covers one paginated slice of the peer's sorted
                // digests; entries outside `[min..=max]` belong to other pages, not missing.
                if digests.len() >= MAX_GOSSIP_DIGESTS
                    && let (Some(lower), Some(upper)) =
                        (digests.iter().min().copied(), digests.iter().max().copied())
                {
                    missing_on_peer.retain(|d| *d >= lower && *d <= upper);
                }
                missing_on_peer.truncate(MAX_GOSSIP_DIGESTS);

                if !missing_locally.is_empty() {
                    let req_bytes = SyncWirePacket::FetchMissing {
                        conversation_id: conversation_id.clone(),
                        missing: missing_locally,
                    }
                    .encode()?;
                    let req_id = *blake3::hash(&req_bytes).as_bytes();
                    self.send_bus3(Bus3Message::QueueOutbound(OpaquePacket {
                        msg_id: req_id,
                        destination: peer_dest.clone(),
                        route_override: route_override.clone(),
                        ciphertext_frame: req_bytes,
                    }))
                    .await?;
                }

                for missing_id in missing_on_peer {
                    self.push_cached_message(&missing_id, &peer_dest, route_override.clone())
                        .await?;
                }
                Ok(())
            }
            SyncWirePacket::FetchMissing {
                conversation_id,
                missing,
            } => {
                let Some(peer_dest) = peer_destination else {
                    return Err(SyncError::UnauthorizedPeer);
                };
                let Some(route_override) = self.authorized_peer_route(&conversation_id, &peer_dest)
                else {
                    return Err(SyncError::UnauthorizedPeer);
                };

                for requested_id in missing {
                    if let Some(rec) = self.cached_messages.get(&requested_id)
                        && rec.conversation_id == conversation_id
                    {
                        self.push_cached_message(&requested_id, &peer_dest, route_override.clone())
                            .await?;
                    }
                }
                Ok(())
            }
            SyncWirePacket::MemberAdded(cert) => {
                let Some(ref sender_dest) = peer_destination else {
                    return Err(SyncError::UnauthorizedPeer);
                };
                if self
                    .authorized_peer_route(&cert.conversation_id, sender_dest)
                    .is_none()
                {
                    return Err(SyncError::UnauthorizedPeer);
                }
                check_replay_window(self.current_clock_secs(), cert.added_at)?;
                let cert_id = cert.certificate_id();
                if !self.mark_seen(cert_id) {
                    return Ok(());
                }
                self.verify_and_insert_member(&cert)?;
                self.gossip_member_addition(&cert, Some(sender_dest))
                    .await?;
                Ok(())
            }
        }
    }

    fn verify_and_insert_member(&mut self, cert: &SignedMemberAddition) -> Result<(), SyncError> {
        cert.verify_signature()?;

        let authorized_signer = self
            .local_signing_public
            .is_some_and(|local_pk| local_pk == cert.added_by_signing)
            || self
                .conversations
                .get(&cert.conversation_id)
                .is_some_and(|peers| {
                    peers
                        .values()
                        .any(|p| p.signing_public == cert.added_by_signing)
                });

        if !authorized_signer {
            return Err(SyncError::UnauthorizedMemberAdder);
        }

        // Don't add our own local destination into the remote peer fanout table.
        if self
            .local_destination
            .as_deref()
            .is_some_and(|me| me == cert.new_member.destination)
        {
            return Ok(());
        }

        let conv_peers = self
            .conversations
            .entry(cert.conversation_id.clone())
            .or_default();
        for existing in conv_peers.values() {
            let same_dest = existing.destination == cert.new_member.destination;
            let same_sig = existing.signing_public == cert.new_member.signing_public;
            if (same_dest || same_sig)
                && (existing.destination != cert.new_member.destination
                    || existing.signing_public != cert.new_member.signing_public
                    || existing.x25519_public != cert.new_member.x25519_public)
            {
                return Err(SyncError::ConflictingMemberKey);
            }
        }

        conv_peers.insert(cert.new_member.destination.clone(), cert.new_member.clone());
        Ok(())
    }

    async fn gossip_member_addition(
        &self,
        cert: &SignedMemberAddition,
        exclude_destination: Option<&str>,
    ) -> Result<(), SyncError> {
        let peers = self.conversation_peers(&cert.conversation_id);
        if peers.is_empty() {
            return Ok(());
        }
        let wire_bytes = SyncWirePacket::MemberAdded(cert.clone()).encode()?;
        let cert_id = cert.certificate_id();

        for peer in peers {
            if exclude_destination.is_some_and(|ex| ex == peer.destination) {
                continue;
            }
            if self
                .local_destination
                .as_deref()
                .is_some_and(|me| me == peer.destination)
            {
                continue;
            }
            self.send_bus3(Bus3Message::QueueOutbound(OpaquePacket {
                msg_id: cert_id,
                destination: peer.destination,
                route_override: peer.route_override,
                ciphertext_frame: wire_bytes.clone(),
            }))
            .await?;
        }
        Ok(())
    }

    async fn relay_group_message(
        &self,
        conversation_id: &str,
        sender_destination: &str,
        msg_id: [u8; 32],
        raw_wire_frame: &[u8],
    ) -> Result<(), SyncError> {
        let Some(peers) = self.conversations.get(conversation_id) else {
            return Ok(());
        };
        if peers.len() <= 1 {
            return Ok(());
        }

        for peer in peers.values() {
            if peer.destination == sender_destination {
                continue;
            }
            if self
                .local_destination
                .as_deref()
                .is_some_and(|me| me == peer.destination)
            {
                continue;
            }
            self.send_bus3(Bus3Message::QueueOutbound(OpaquePacket {
                msg_id,
                destination: peer.destination.clone(),
                route_override: peer.route_override.clone(),
                ciphertext_frame: raw_wire_frame.to_vec(),
            }))
            .await?;
        }
        Ok(())
    }

    fn notify_bus5_new_message(&self, conversation_id: &str, msg_id: [u8; 32], timestamp: i64) {
        if let Some(ref tx) = self.bus5_tx {
            // Non-blocking `try_send` so UI frame rendering can never stall network gossip.
            let _ = tx.try_send(Bus5Message::NewEncryptedMessageAvailable {
                conversation_id: conversation_id.to_owned(),
                msg_id,
                timestamp,
            });
        }
    }

    fn authorized_peer_route(
        &self,
        conversation_id: &str,
        peer_destination: &str,
    ) -> Option<Option<String>> {
        let peers = self.conversations.get(conversation_id)?;
        peers
            .get(peer_destination)
            .map(|p| p.route_override.clone())
    }

    async fn push_cached_message(
        &self,
        msg_id: &[u8; 32],
        destination: &str,
        route_override: Option<String>,
    ) -> Result<(), SyncError> {
        let Some(record) = self.cached_messages.get(msg_id) else {
            return Ok(());
        };
        let wire_bytes = SyncWirePacket::EncryptedMessage {
            conversation_id: record.conversation_id.clone(),
            timestamp: record.timestamp,
            nonce: record.nonce,
            ciphertext: record.ciphertext.clone(),
        }
        .encode()?;

        self.send_bus3(Bus3Message::QueueOutbound(OpaquePacket {
            msg_id: record.msg_id,
            destination: destination.to_owned(),
            route_override,
            ciphertext_frame: wire_bytes,
        }))
        .await
    }

    fn mark_seen(&mut self, msg_id: [u8; 32]) -> bool {
        if !self.seen_set.insert(msg_id) {
            return false;
        }
        self.seen_order.push_back(msg_id);
        while self.seen_order.len() > MAX_SEEN_CACHE {
            if let Some(oldest) = self.seen_order.pop_front() {
                self.seen_set.remove(&oldest);
            }
        }
        true
    }

    async fn send_bus2(&self, msg: Bus2Message) -> Result<(), SyncError> {
        self.bus2_tx
            .send(msg)
            .await
            .map_err(|_| SyncError::Bus2Disconnected)
    }

    async fn send_bus3(&self, msg: Bus3Message) -> Result<(), SyncError> {
        self.bus3_tx
            .send(msg)
            .await
            .map_err(|_| SyncError::Bus3Disconnected)
    }
}

fn append_len_prefixed(buf: &mut Vec<u8>, slice: &[u8]) {
    let len = u32::try_from(slice.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(slice);
}

fn clean_optional_field(input: Option<String>) -> Option<String> {
    input.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

pub(crate) fn validate_conversation_id(conversation_id: &str) -> Result<&[u8], SyncError> {
    let bytes = conversation_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CONVERSATION_ID_LEN {
        return Err(SyncError::MalformedWirePacket(
            "invalid conversation_id length",
        ));
    }
    Ok(bytes)
}

/// Encodes a `DigestSummary` into a constant `FIXED_DIGEST_SUMMARY_WIRE_LEN`-byte frame,
/// padding unused conversation-ID and digest slots with BLAKE3 XOF stream bytes so packet
/// lengths are invariant across 0..=512 messages and arbitrary conversation ID lengths.
fn encode_padded_digest_summary(
    conversation_id: &str,
    digests: &[[u8; 32]],
) -> Result<Vec<u8>, SyncError> {
    if digests.len() > MAX_GOSSIP_DIGESTS {
        return Err(SyncError::TooManyDigests(digests.len()));
    }
    let conv = validate_conversation_id(conversation_id)?;

    let mut mask = vec![0u8; FIXED_DIGEST_SUMMARY_WIRE_LEN];
    let mut pad_hasher = blake3::Hasher::new_derive_key("oort.sync.summarypad.v1");
    let mut pad_seed = [0u8; 16];
    if getrandom::fill(&mut pad_seed).is_ok() {
        pad_hasher.update(&pad_seed);
    }
    pad_hasher.update(conv);
    pad_hasher.update(&(digests.len() as u16).to_be_bytes());
    for d in digests {
        pad_hasher.update(d);
    }
    pad_hasher.finalize_xof().fill(&mut mask);

    let mut out = mask;
    out[0..4].copy_from_slice(&SYNC_MAGIC);
    out[4] = PACKET_DIGEST_SUMMARY;
    out[5..7].copy_from_slice(&(conv.len() as u16).to_be_bytes());
    out[7..7 + conv.len()].copy_from_slice(conv);

    let count_offset = 7 + MAX_CONVERSATION_ID_LEN;
    out[count_offset..count_offset + 2].copy_from_slice(&(digests.len() as u16).to_be_bytes());

    let digests_offset = count_offset + 2;
    for (idx, digest) in digests.iter().enumerate() {
        let start = digests_offset + idx * 32;
        out[start..start + 32].copy_from_slice(digest);
    }
    Ok(out)
}

fn decode_padded_digest_summary(bytes: &[u8]) -> Result<SyncWirePacket, SyncError> {
    if bytes.len() != FIXED_DIGEST_SUMMARY_WIRE_LEN {
        return Err(SyncError::MalformedWirePacket(
            "digest summary violates fixed padding length",
        ));
    }
    let conv_len = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
    if conv_len == 0 || conv_len > MAX_CONVERSATION_ID_LEN {
        return Err(SyncError::MalformedWirePacket(
            "invalid conversation_id length",
        ));
    }
    let conv_str = std::str::from_utf8(&bytes[7..7 + conv_len])
        .map_err(|_| SyncError::MalformedWirePacket("non-UTF8 conversation_id"))?
        .to_owned();

    let count_offset = 7 + MAX_CONVERSATION_ID_LEN;
    let count = u16::from_be_bytes([bytes[count_offset], bytes[count_offset + 1]]) as usize;
    if count > MAX_GOSSIP_DIGESTS {
        return Err(SyncError::TooManyDigests(count));
    }

    let digests_offset = count_offset + 2;
    let mut digests = Vec::with_capacity(count);
    for idx in 0..count {
        let start = digests_offset + idx * 32;
        let entry: [u8; 32] = bytes[start..start + 32].try_into().unwrap();
        digests.push(entry);
    }

    Ok(SyncWirePacket::DigestSummary {
        conversation_id: conv_str,
        digests,
    })
}

fn encode_fetch_missing(conversation_id: &str, digests: &[[u8; 32]]) -> Result<Vec<u8>, SyncError> {
    if digests.len() > MAX_GOSSIP_DIGESTS {
        return Err(SyncError::TooManyDigests(digests.len()));
    }
    let conv = validate_conversation_id(conversation_id)?;
    let mut out = Vec::with_capacity(9 + conv.len() + digests.len() * 32);
    out.extend_from_slice(&SYNC_MAGIC);
    out.push(PACKET_FETCH_MISSING);
    out.extend_from_slice(&(conv.len() as u16).to_be_bytes());
    out.extend_from_slice(conv);
    out.extend_from_slice(&(digests.len() as u16).to_be_bytes());
    for digest in digests {
        out.extend_from_slice(digest);
    }
    Ok(out)
}

fn decode_digest_tail(tail: &[u8]) -> Result<Vec<[u8; 32]>, SyncError> {
    if tail.len() < 2 {
        return Err(SyncError::MalformedWirePacket("missing digest count"));
    }
    let count = u16::from_be_bytes([tail[0], tail[1]]) as usize;
    if count > MAX_GOSSIP_DIGESTS {
        return Err(SyncError::TooManyDigests(count));
    }
    if tail.len() != 2 + count * 32 {
        return Err(SyncError::MalformedWirePacket(
            "digest list length mismatch",
        ));
    }
    let mut out = Vec::with_capacity(count);
    for chunk in tail[2..].chunks_exact(32) {
        out.push(chunk.try_into().unwrap());
    }
    Ok(out)
}

fn encode_member_addition(cert: &SignedMemberAddition) -> Result<Vec<u8>, SyncError> {
    let conv = validate_conversation_id(&cert.conversation_id)?;
    let dest = cert.new_member.destination.trim().as_bytes();
    let route = cert
        .new_member
        .route_override
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .as_bytes();
    if dest.is_empty() || dest.len() > u16::MAX as usize || route.len() > u16::MAX as usize {
        return Err(SyncError::MalformedWirePacket(
            "invalid member endpoint length",
        ));
    }

    let mut out = Vec::with_capacity(7 + conv.len() + 2 + dest.len() + 2 + route.len() + 232);
    out.extend_from_slice(&SYNC_MAGIC);
    out.push(PACKET_SIGNED_MEMBER_ADD);
    out.extend_from_slice(&(conv.len() as u16).to_be_bytes());
    out.extend_from_slice(conv);
    out.extend_from_slice(&(dest.len() as u16).to_be_bytes());
    out.extend_from_slice(dest);
    out.extend_from_slice(&cert.new_member.signing_public);
    out.extend_from_slice(&cert.new_member.x25519_public);
    out.extend_from_slice(&(route.len() as u16).to_be_bytes());
    out.extend_from_slice(route);
    out.extend_from_slice(&cert.member_sig_hi);
    out.extend_from_slice(&cert.member_sig_lo);
    out.extend_from_slice(&cert.added_by_signing);
    out.extend_from_slice(&cert.added_at.to_be_bytes());
    out.extend_from_slice(&cert.signature_hi);
    out.extend_from_slice(&cert.signature_lo);
    Ok(out)
}

fn decode_member_addition_tail(
    conversation_id: String,
    tail: &[u8],
) -> Result<SyncWirePacket, SyncError> {
    if tail.len() < 2 {
        return Err(SyncError::MalformedWirePacket("truncated member addition"));
    }
    let dest_len = u16::from_be_bytes([tail[0], tail[1]]) as usize;
    if dest_len == 0 || tail.len() < 2 + dest_len + 64 + 2 {
        return Err(SyncError::MalformedWirePacket(
            "truncated member endpoint fields",
        ));
    }
    let destination = std::str::from_utf8(&tail[2..2 + dest_len])
        .map_err(|_| SyncError::MalformedWirePacket("non-UTF8 member destination"))?
        .to_owned();

    let mut pos = 2 + dest_len;
    let signing_public: [u8; 32] = tail[pos..pos + 32].try_into().unwrap();
    pos += 32;
    let x25519_public: [u8; 32] = tail[pos..pos + 32].try_into().unwrap();
    pos += 32;

    let route_len = u16::from_be_bytes([tail[pos], tail[pos + 1]]) as usize;
    pos += 2;
    if tail.len() != pos + route_len + 64 + 32 + 8 + 64 {
        return Err(SyncError::MalformedWirePacket(
            "member addition length mismatch",
        ));
    }
    let route_override = if route_len == 0 {
        None
    } else {
        let r = std::str::from_utf8(&tail[pos..pos + route_len])
            .map_err(|_| SyncError::MalformedWirePacket("non-UTF8 member route"))?;
        Some(r.to_owned())
    };
    pos += route_len;

    let member_sig_hi: [u8; 32] = tail[pos..pos + 32].try_into().unwrap();
    pos += 32;
    let member_sig_lo: [u8; 32] = tail[pos..pos + 32].try_into().unwrap();
    pos += 32;
    let added_by_signing: [u8; 32] = tail[pos..pos + 32].try_into().unwrap();
    pos += 32;
    let added_at = i64::from_be_bytes(tail[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let signature_hi: [u8; 32] = tail[pos..pos + 32].try_into().unwrap();
    pos += 32;
    let signature_lo: [u8; 32] = tail[pos..pos + 32].try_into().unwrap();

    Ok(SyncWirePacket::MemberAdded(SignedMemberAddition {
        conversation_id,
        new_member: PeerEndpoint {
            destination,
            signing_public,
            x25519_public,
            route_override,
        },
        member_sig_hi,
        member_sig_lo,
        added_by_signing,
        added_at,
        signature_hi,
        signature_lo,
    }))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn decode_hex_fixed<const N: usize>(input: &str, err: SyncError) -> Result<[u8; N], SyncError> {
    if input.len() != N * 2 {
        return Err(err);
    }
    let mut out = [0u8; N];
    let raw = input.as_bytes();
    for i in 0..N {
        let hi = hex_nibble(raw[i * 2]).ok_or_else(|| copy_hex_err(&err))?;
        let lo = hex_nibble(raw[i * 2 + 1]).ok_or_else(|| copy_hex_err(&err))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn copy_hex_err(err: &SyncError) -> SyncError {
    match err {
        SyncError::InvalidInviteSignature => SyncError::InvalidInviteSignature,
        _ => SyncError::InvalidHexKey,
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(b as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String, SyncError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 3 > bytes.len() {
                return Err(SyncError::InvalidInviteUri("truncated percent-encoding"));
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or(SyncError::InvalidInviteUri("bad percent-encoding"))?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or(SyncError::InvalidInviteUri("bad percent-encoding"))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| SyncError::InvalidInviteUri("non-UTF8 query parameter"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{test_schnorr_public_key, test_schnorr_sign};

    fn test_identity(seed_byte: u8, dest: &str) -> ([u8; 32], PeerEndpoint) {
        let seed = [seed_byte; 32];
        let pk = test_schnorr_public_key(&seed);
        let peer = PeerEndpoint {
            destination: dest.to_owned(),
            signing_public: pk,
            x25519_public: [seed_byte.wrapping_add(1); 32],
            route_override: None,
        };
        (seed, peer)
    }

    #[test]
    fn signed_invite_uri_verifies_schnorr_and_rejects_tampering_or_clearnet() {
        let (sk, peer) = test_identity(0x11, "friendnode.b32.i2p");
        let transcript = invite_signing_transcript(
            &peer.destination,
            &peer.signing_public,
            &peer.x25519_public,
            Some("Ada Lovelace"),
            None,
        );
        let sig = test_schnorr_sign(&sk, &transcript);

        let invite = FriendInvite::new_signed(
            peer.destination.clone(),
            peer.signing_public,
            peer.x25519_public,
            Some("Ada Lovelace".to_owned()),
            None,
            sig,
        )
        .expect("valid signed invite");

        let uri = invite.to_uri().expect("format signed invite");
        assert!(uri.starts_with("oort://invite/v1/friendnode.b32.i2p/"));
        let parsed = FriendInvite::from_uri(&uri).expect("parse signed invite");
        assert_eq!(parsed, invite);
        assert_eq!(parsed.emoji_fingerprint().len(), EMOJI_FINGERPRINT_LEN);
        assert_eq!(
            parsed.safety_number().split(' ').count(),
            SAFETY_NUMBER_GROUPS
        );
        assert_eq!(
            parsed
                .safety_number()
                .chars()
                .filter(|c| c.is_ascii_digit())
                .count(),
            60
        );

        // Tampering with the nickname query invalidates the Ristretto255-BLAKE3 signature.
        let tampered_uri = uri.replace("Ada%20Lovelace", "Mallory");
        assert_eq!(
            FriendInvite::from_uri(&tampered_uri),
            Err(SyncError::InvalidInviteSignature)
        );

        // Clearnet destinations fail closed even with a valid signature over that string.
        let clear_transcript = invite_signing_transcript(
            "evil.example.com",
            &peer.signing_public,
            &peer.x25519_public,
            None,
            None,
        );
        let clear_sig = test_schnorr_sign(&sk, &clear_transcript);
        assert!(matches!(
            FriendInvite::new_signed(
                "evil.example.com".to_owned(),
                peer.signing_public,
                peer.x25519_public,
                None,
                None,
                clear_sig,
            ),
            Err(SyncError::InvalidDestination(_))
        ));
    }

    #[test]
    fn all_wire_packets_are_padded_to_constant_size() {
        let short_msg = SyncWirePacket::EncryptedMessage {
            conversation_id: "dm".to_owned(),
            timestamp: 1_700_000_001,
            nonce: [0x11; 12],
            ciphertext: b"ok".to_vec(),
        }
        .encode()
        .expect("encode short msg");
        let long_msg = SyncWirePacket::EncryptedMessage {
            conversation_id: "grp0123456789abcdef0123456789abcdef".to_owned(),
            timestamp: 1_700_000_002,
            nonce: [0x22; 12],
            ciphertext: vec![0xAB; 2_048],
        }
        .encode()
        .expect("encode long msg");
        let empty_pkt = SyncWirePacket::DigestSummary {
            conversation_id: "g".to_owned(),
            digests: vec![],
        }
        .encode()
        .expect("encode empty");
        let many_pkt = SyncWirePacket::DigestSummary {
            conversation_id: "grp0123456789abcdef0123456789abcdef".to_owned(),
            digests: vec![[0x42; 32]; 19],
        }
        .encode()
        .expect("encode 19");
        let fetch_pkt = SyncWirePacket::FetchMissing {
            conversation_id: "dm".to_owned(),
            missing: vec![[0x99; 32]],
        }
        .encode()
        .expect("encode fetch");
        let (sk, peer) = test_identity(0x55, "peer.b32.i2p");
        let bind_tx = member_key_binding_transcript(
            &peer.destination,
            &peer.signing_public,
            &peer.x25519_public,
        );
        let member_bind_sig = test_schnorr_sign(&sk, &bind_tx);
        let transcript = member_addition_signing_transcript(
            "grp",
            &peer,
            &member_bind_sig,
            &peer.signing_public,
            1_700_000_010,
        );
        let member_pkt = SyncWirePacket::MemberAdded(SignedMemberAddition::from_signature(
            "grp".to_owned(),
            peer.clone(),
            member_bind_sig,
            peer.signing_public,
            1_700_000_010,
            test_schnorr_sign(&sk, &transcript),
        ))
        .encode()
        .expect("encode member add");

        for frame in [
            &short_msg,
            &long_msg,
            &empty_pkt,
            &many_pkt,
            &fetch_pkt,
            &member_pkt,
        ] {
            assert_eq!(frame.len(), FIXED_WIRE_PACKET_LEN);
        }

        // Truncated or oversized frames must be rejected.
        assert!(SyncWirePacket::decode(&short_msg[..FIXED_WIRE_PACKET_LEN - 1]).is_err());
        let oversized = SyncWirePacket::EncryptedMessage {
            conversation_id: "dm".to_owned(),
            timestamp: 1_700_000_003,
            nonce: [0x33; 12],
            ciphertext: vec![0xCD; FIXED_WIRE_PACKET_LEN],
        }
        .encode();
        assert!(oversized.is_err());

        match SyncWirePacket::decode(&many_pkt).expect("decode padded") {
            SyncWirePacket::DigestSummary {
                conversation_id,
                digests,
            } => {
                assert_eq!(conversation_id, "grp0123456789abcdef0123456789abcdef");
                assert_eq!(digests.len(), 19);
                assert_eq!(digests[0], [0x42; 32]);
            }
            other => panic!("unexpected packet: {other:?}"),
        }
        match SyncWirePacket::decode(&short_msg).expect("decode short msg") {
            SyncWirePacket::EncryptedMessage { ciphertext, .. } => {
                assert_eq!(ciphertext, b"ok");
            }
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    #[tokio::test]
    async fn signed_member_addition_accepts_existing_member_and_rejects_outsider() {
        let (bus2_tx, _bus2_rx) = mpsc::channel(16);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(16);
        let mut engine = SyncEngine::new(bus2_tx, bus3_tx);
        engine.set_clock_secs(1_700_000_000);

        let group_id = generate_random_group_id().expect("random group id");
        let (ada_sk, ada_peer) = test_identity(0x21, "ada.b32.i2p");
        let (soren_sk, soren_peer) = test_identity(0x31, "soren.b32.i2p");
        let (mallory_sk, mallory_peer) = test_identity(0x41, "mallory.b32.i2p");

        engine.set_conversation_peers(&group_id, vec![ada_peer.clone()]);

        let soren_bind_tx = member_key_binding_transcript(
            &soren_peer.destination,
            &soren_peer.signing_public,
            &soren_peer.x25519_public,
        );
        let soren_bind_sig = test_schnorr_sign(&soren_sk, &soren_bind_tx);

        // Outsider tries to sign a member addition -> rejected.
        let bad_transcript = member_addition_signing_transcript(
            &group_id,
            &soren_peer,
            &soren_bind_sig,
            &mallory_peer.signing_public,
            1_700_000_010,
        );
        let bad_cert = SignedMemberAddition::from_signature(
            group_id.clone(),
            soren_peer.clone(),
            soren_bind_sig,
            mallory_peer.signing_public,
            1_700_000_010,
            test_schnorr_sign(&mallory_sk, &bad_transcript),
        );
        assert_eq!(
            engine.apply_and_gossip_member_addition(bad_cert).await,
            Err(SyncError::UnauthorizedMemberAdder)
        );

        // Existing member Ada signs Soren's addition -> accepted & gossiped.
        let good_transcript = member_addition_signing_transcript(
            &group_id,
            &soren_peer,
            &soren_bind_sig,
            &ada_peer.signing_public,
            1_700_000_010,
        );
        let good_cert = SignedMemberAddition::from_signature(
            group_id.clone(),
            soren_peer.clone(),
            soren_bind_sig,
            ada_peer.signing_public,
            1_700_000_010,
            test_schnorr_sign(&ada_sk, &good_transcript),
        );
        let added = engine
            .apply_and_gossip_member_addition(good_cert)
            .await
            .expect("valid member add");
        assert!(added);
        assert_eq!(engine.conversation_peers(&group_id).len(), 2);

        // Gossiped to both Ada and Soren.
        assert!(bus3_rx.try_recv().is_ok());
        assert!(bus3_rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn group_fanout_per_peer_acks_and_exponential_backoff_cap() {
        let (bus2_tx, mut bus2_rx) = mpsc::channel(32);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(32);
        let policy = SyncPolicy {
            base_retry_secs: 4,
            max_retry_backoff_secs: 60,
            max_direct_retry_attempts: 2,
            sync_interval_secs: 90,
            sync_jitter_secs: 10,
        };
        let mut engine = SyncEngine::new(bus2_tx, bus3_tx).with_policy(policy);
        engine.set_clock_secs(1_000);

        let (_ada_sk, ada_peer) = test_identity(0x21, "ada.b32.i2p");
        let (_soren_sk, soren_peer) = test_identity(0x31, "soren.b32.i2p");
        engine.set_conversation_peers("grp1", vec![ada_peer, soren_peer]);

        let msg_id = engine
            .fanout_outbound(OutboundEnvelope {
                conversation_id: "grp1".to_owned(),
                nonce: [9u8; 12],
                ciphertext: vec![0xCA, 0xFE],
                timestamp: 1_000,
            })
            .await
            .expect("fanout");

        // Drain initial StoreMessage + 2 EnqueueOutbox + 2 QueueOutbound.
        for _ in 0..3 {
            assert!(bus2_rx.try_recv().is_ok());
        }
        for _ in 0..2 {
            assert!(bus3_rx.try_recv().is_ok());
        }

        // Ada ACKs -> Bus 2 gets per-peer Delivered update for Ada.
        engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::PeerAcked {
                msg_id,
                destination: "ada.b32.i2p".to_owned(),
            }))
            .await
            .expect("ada ack");
        match bus2_rx.try_recv().expect("ada bus2 update") {
            Bus2Message::UpdateDeliveryStatus {
                destination,
                status,
                ..
            } => {
                assert_eq!(destination, "ada.b32.i2p");
                assert_eq!(status, DeliveryStatus::Delivered);
            }
            other => panic!("unexpected bus2 msg: {other:?}"),
        }

        // Soren attempt 1 starts and defers -> retry scheduled at 1_000 + 4 = 1_004.
        engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::OutboundWaiting {
                msg_id,
                destination: "soren.b32.i2p".to_owned(),
            }))
            .await
            .expect("soren waiting 1");
        let _ = bus2_rx.try_recv();
        engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::DeliveryDeferred {
                msg_id,
                destination: "soren.b32.i2p".to_owned(),
                reason: "peer offline".to_owned(),
            }))
            .await
            .expect("soren deferred 1");
        let _ = bus2_rx.try_recv();

        assert_eq!(engine.poll_due_retries(1_003).await.expect("early"), 0);
        assert_eq!(engine.poll_due_retries(1_004).await.expect("due"), 1);
        assert!(bus3_rx.try_recv().is_ok());

        // Soren attempt 2 (hits max_direct_retry_attempts = 2) -> no more direct retries;
        // waits for background digest sync instead.
        engine.set_clock_secs(1_005);
        engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::OutboundWaiting {
                msg_id,
                destination: "soren.b32.i2p".to_owned(),
            }))
            .await
            .expect("soren waiting 2");
        let _ = bus2_rx.try_recv();
        engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::DeliveryDeferred {
                msg_id,
                destination: "soren.b32.i2p".to_owned(),
                reason: "still offline".to_owned(),
            }))
            .await
            .expect("soren deferred 2");
        let _ = bus2_rx.try_recv();

        assert_eq!(
            engine.poll_due_retries(10_000).await.expect("capped"),
            0,
            "direct retries stop at max_direct_retry_attempts"
        );
    }

    #[tokio::test]
    async fn inbound_group_message_enforces_replay_window_relays_to_peers_and_notifies_bus5() {
        let (bus2_tx, mut bus2_rx) = mpsc::channel(16);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(16);
        let (bus5_tx, mut bus5_rx) = mpsc::channel(16);
        let mut engine = SyncEngine::new(bus2_tx, bus3_tx).with_bus5(bus5_tx);
        let now = 2_000_000_000i64;
        engine.set_clock_secs(now);

        let (_ada_sk, ada_peer) = test_identity(0x21, "ada.b32.i2p");
        let (_soren_sk, soren_peer) = test_identity(0x31, "soren.b32.i2p");
        engine.set_conversation_peers("grp-relay", vec![ada_peer, soren_peer]);

        // 1. Far-future message (+15 min > +10 min limit) is rejected.
        let future_ts = now + 15 * 60;
        let future_id = compute_message_id("grp-relay", future_ts, &[1u8; 12], &[0x01]);
        let future_frame = SyncWirePacket::EncryptedMessage {
            conversation_id: "grp-relay".to_owned(),
            timestamp: future_ts,
            nonce: [1u8; 12],
            ciphertext: vec![0x01],
        }
        .encode()
        .unwrap();
        assert_eq!(
            engine
                .handle_bus_message(Bus4Message::Transport(TransportEvent::InboundCiphertext {
                    receipt_id: 0,
                    peer_destination: Some("ada.b32.i2p".to_owned()),
                    msg_id: future_id,
                    ciphertext: future_frame,
                }))
                .await,
            Err(SyncError::TimestampOutsideReplayWindow)
        );

        // 2. Expired message (-31 days < -30 days limit) is rejected.
        let stale_ts = now - (31 * 24 * 60 * 60);
        let stale_id = compute_message_id("grp-relay", stale_ts, &[2u8; 12], &[0x02]);
        let stale_frame = SyncWirePacket::EncryptedMessage {
            conversation_id: "grp-relay".to_owned(),
            timestamp: stale_ts,
            nonce: [2u8; 12],
            ciphertext: vec![0x02],
        }
        .encode()
        .unwrap();
        assert_eq!(
            engine
                .handle_bus_message(Bus4Message::Transport(TransportEvent::InboundCiphertext {
                    receipt_id: 0,
                    peer_destination: Some("ada.b32.i2p".to_owned()),
                    msg_id: stale_id,
                    ciphertext: stale_frame,
                }))
                .await,
            Err(SyncError::TimestampOutsideReplayWindow)
        );

        // 3. Valid inbound message from Ada -> stored encrypted in Bus 2, notified to Bus 5,
        // and immediately relayed to Soren (excluding sender Ada), deduplicated on repeat.
        let valid_id = compute_message_id("grp-relay", now - 5, &[3u8; 12], &[0xAA, 0xBB]);
        let valid_frame = SyncWirePacket::EncryptedMessage {
            conversation_id: "grp-relay".to_owned(),
            timestamp: now - 5,
            nonce: [3u8; 12],
            ciphertext: vec![0xAA, 0xBB],
        }
        .encode()
        .unwrap();

        engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::InboundCiphertext {
                receipt_id: 0,
                peer_destination: Some("ada.b32.i2p".to_owned()),
                msg_id: valid_id,
                ciphertext: valid_frame.clone(),
            }))
            .await
            .expect("valid inbound");

        assert!(matches!(
            bus2_rx.try_recv().ok(),
            Some(Bus2Message::StoreMessage(_))
        ));
        assert_eq!(
            bus5_rx.try_recv().ok(),
            Some(Bus5Message::NewEncryptedMessageAvailable {
                conversation_id: "grp-relay".to_owned(),
                msg_id: valid_id,
                timestamp: now - 5,
            })
        );
        match bus3_rx.try_recv().expect("relayed to soren") {
            Bus3Message::QueueOutbound(pkt) => {
                assert_eq!(pkt.destination, "soren.b32.i2p");
                assert_eq!(pkt.msg_id, valid_id);
            }
            other => panic!("unexpected bus3 msg: {other:?}"),
        }
        assert!(bus3_rx.try_recv().is_err());

        // Duplicate delivery from Soren is dropped by BLAKE3 dedup cache without re-relaying.
        engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::InboundCiphertext {
                receipt_id: 0,
                peer_destination: Some("soren.b32.i2p".to_owned()),
                msg_id: valid_id,
                ciphertext: valid_frame,
            }))
            .await
            .expect("duplicate dropped");
        assert!(bus2_rx.try_recv().is_err());
        assert!(bus3_rx.try_recv().is_err());
        assert!(bus5_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn session_ready_automatically_broadcasts_padded_digest_sync_and_reconciles() {
        let (bus2_tx, _bus2_rx) = mpsc::channel(16);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(16);
        let mut engine = SyncEngine::new(bus2_tx, bus3_tx);
        engine.set_clock_secs(1_700_000_100);

        let (_ada_sk, ada_peer) = test_identity(0x21, "ada.b32.i2p");
        engine.set_conversation_peers("grp-stone", vec![ada_peer]);

        let local_id = compute_message_id("grp-stone", 1_700_000_050, &[1u8; 12], &[0xAA]);
        engine.seed_known_message(MessageRecord {
            msg_id: local_id,
            conversation_id: "grp-stone".to_owned(),
            nonce: [1u8; 12],
            ciphertext: vec![0xAA],
            timestamp: 1_700_000_050,
            status: DeliveryStatus::Delivered,
        });

        // SessionReady triggers automatic padded DigestSummary broadcast.
        engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::SessionReady {
                local_destination: "me.b32.i2p".to_owned(),
            }))
            .await
            .expect("session ready");

        match bus3_rx.try_recv().expect("auto summary on session ready") {
            Bus3Message::QueueOutbound(pkt) => {
                assert_eq!(pkt.ciphertext_frame.len(), FIXED_WIRE_PACKET_LEN);
            }
            other => panic!("unexpected bus3 msg: {other:?}"),
        }

        // Inbound padded summary from Ada triggers FetchMissing + push of local_id.
        let remote_only_id = [0x77u8; 32];
        let summary_bytes = SyncWirePacket::DigestSummary {
            conversation_id: "grp-stone".to_owned(),
            digests: vec![remote_only_id],
        }
        .encode()
        .expect("encode summary");
        let summary_id = *blake3::hash(&summary_bytes).as_bytes();

        engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::InboundCiphertext {
                receipt_id: 0,
                peer_destination: Some("ada.b32.i2p".to_owned()),
                msg_id: summary_id,
                ciphertext: summary_bytes,
            }))
            .await
            .expect("process digest summary");

        let first = match bus3_rx.try_recv().expect("fetch missing") {
            Bus3Message::QueueOutbound(pkt) => {
                SyncWirePacket::decode(&pkt.ciphertext_frame).unwrap()
            }
            other => panic!("unexpected bus3 msg: {other:?}"),
        };
        assert_eq!(
            first,
            SyncWirePacket::FetchMissing {
                conversation_id: "grp-stone".to_owned(),
                missing: vec![remote_only_id],
            }
        );

        let second = match bus3_rx.try_recv().expect("push missing") {
            Bus3Message::QueueOutbound(pkt) => {
                SyncWirePacket::decode(&pkt.ciphertext_frame).unwrap()
            }
            other => panic!("unexpected bus3 msg: {other:?}"),
        };
        assert!(matches!(second, SyncWirePacket::EncryptedMessage { .. }));
    }

    #[tokio::test]
    async fn inbound_message_from_non_member_is_dropped() {
        let (bus2_tx, mut bus2_rx) = mpsc::channel(8);
        let (bus3_tx, _bus3_rx) = mpsc::channel(8);
        let mut engine = SyncEngine::new(bus2_tx, bus3_tx);
        engine.set_clock_secs(1_700_000_200);

        let (_ada_sk, ada_peer) = test_identity(0x21, "ada.b32.i2p");
        engine.set_conversation_peers("grp-stone", vec![ada_peer]);

        let nonce = [4u8; 12];
        let ciphertext = vec![0xBE, 0xEF];
        let msg_id = compute_message_id("grp-stone", 1_700_000_200, &nonce, &ciphertext);
        let frame = SyncWirePacket::EncryptedMessage {
            conversation_id: "grp-stone".to_owned(),
            timestamp: 1_700_000_200,
            nonce,
            ciphertext,
        }
        .encode()
        .expect("encode");

        let result = engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::InboundCiphertext {
                receipt_id: 0,
                peer_destination: Some("stranger.b32.i2p".to_owned()),
                msg_id,
                ciphertext: frame,
            }))
            .await;
        assert_eq!(result, Err(SyncError::UnauthorizedPeer));
        assert!(bus2_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn inbound_decision_reports_false_on_reject_and_true_on_accept() {
        let (bus2_tx, mut bus2_rx) = mpsc::channel(8);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(8);
        let mut engine = SyncEngine::new(bus2_tx, bus3_tx);
        let now = 1_700_000_200i64;
        engine.set_clock_secs(now);

        let (_ada_sk, ada_peer) = test_identity(0x21, "ada.b32.i2p");
        engine.set_conversation_peers("grp-ack", vec![ada_peer]);

        let nonce = [7u8; 12];
        let ciphertext = vec![0xDE, 0xAD];
        let msg_id = compute_message_id("grp-ack", now, &nonce, &ciphertext);
        let frame = SyncWirePacket::EncryptedMessage {
            conversation_id: "grp-ack".to_owned(),
            timestamp: now,
            nonce,
            ciphertext,
        }
        .encode()
        .expect("encode");

        // 1. Unauthorized sender -> InboundDecision { accepted: false }.
        let err = engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::InboundCiphertext {
                receipt_id: 41,
                peer_destination: Some("stranger.b32.i2p".to_owned()),
                msg_id,
                ciphertext: frame.clone(),
            }))
            .await;
        assert_eq!(err, Err(SyncError::UnauthorizedPeer));
        assert!(bus2_rx.try_recv().is_err());
        assert!(matches!(
            bus3_rx.try_recv().expect("reject decision"),
            Bus3Message::InboundDecision {
                receipt_id: 41,
                msg_id: got_id,
                accepted: false,
            } if got_id == msg_id
        ));

        // 2. Authorized DigestSummary from stranger -> also rejected with accepted: false.
        let summary_bytes = SyncWirePacket::DigestSummary {
            conversation_id: "grp-ack".to_owned(),
            digests: vec![],
        }
        .encode()
        .expect("encode summary");
        let sum_id = *blake3::hash(&summary_bytes).as_bytes();
        assert_eq!(
            engine
                .handle_bus_message(Bus4Message::Transport(TransportEvent::InboundCiphertext {
                    receipt_id: 42,
                    peer_destination: Some("stranger.b32.i2p".to_owned()),
                    msg_id: sum_id,
                    ciphertext: summary_bytes,
                }))
                .await,
            Err(SyncError::UnauthorizedPeer)
        );
        assert!(matches!(
            bus3_rx.try_recv().expect("reject summary decision"),
            Bus3Message::InboundDecision {
                receipt_id: 42,
                msg_id: got_id,
                accepted: false,
            } if got_id == sum_id
        ));

        // 3. Valid authorized message -> stored in Bus 2 and accepted: true.
        engine
            .handle_bus_message(Bus4Message::Transport(TransportEvent::InboundCiphertext {
                receipt_id: 43,
                peer_destination: Some("ada.b32.i2p".to_owned()),
                msg_id,
                ciphertext: frame,
            }))
            .await
            .expect("accepted valid message");
        assert!(matches!(
            bus2_rx.try_recv().ok(),
            Some(Bus2Message::StoreMessage(_))
        ));
        assert!(matches!(
            bus3_rx.try_recv().expect("accept decision"),
            Bus3Message::InboundDecision {
                receipt_id: 43,
                msg_id: got_id,
                accepted: true,
            } if got_id == msg_id
        ));
    }

    #[test]
    fn pairwise_emoji_and_safety_number_are_symmetric_and_distinct() {
        let a = PeerIdentity {
            signing_public: [0x11u8; 32],
            x25519_public: [0xA1u8; 32],
        };
        let b = PeerIdentity {
            signing_public: [0x22u8; 32],
            x25519_public: [0xB2u8; 32],
        };
        let c = PeerIdentity {
            signing_public: [0x33u8; 32],
            x25519_public: [0xC3u8; 32],
        };

        assert_eq!(
            pairwise_emoji_fingerprint(&a, &b),
            pairwise_emoji_fingerprint(&b, &a)
        );
        assert_eq!(
            pairwise_emoji_fingerprint_string(&a, &b),
            pairwise_emoji_fingerprint_string(&b, &a)
        );
        assert_eq!(
            pairwise_safety_number(&a, &b),
            pairwise_safety_number(&b, &a)
        );
        assert_ne!(
            pairwise_safety_number(&a, &b),
            pairwise_safety_number(&a, &c)
        );
        assert_eq!(
            pairwise_safety_number(&a, &b).split(' ').count(),
            SAFETY_NUMBER_GROUPS
        );
        assert_eq!(
            pairwise_safety_number(&a, &b)
                .chars()
                .filter(|ch| ch.is_ascii_digit())
                .count(),
            60
        );
    }

    #[tokio::test]
    async fn swapped_x25519_key_changes_verification_codes_and_fails_group_add() {
        let (ada_sk, ada_peer) = test_identity(0x21, "ada.b32.i2p");
        let (soren_sk, soren_peer) = test_identity(0x31, "soren.b32.i2p");

        let real_id = PeerIdentity {
            signing_public: soren_peer.signing_public,
            x25519_public: soren_peer.x25519_public,
        };
        let swapped_id = PeerIdentity {
            signing_public: soren_peer.signing_public,
            x25519_public: [0xEEu8; 32],
        };
        assert_ne!(
            emoji_fingerprint(&real_id.signing_public, &real_id.x25519_public),
            emoji_fingerprint(&swapped_id.signing_public, &swapped_id.x25519_public)
        );
        assert_ne!(
            safety_number(&real_id.signing_public, &real_id.x25519_public),
            safety_number(&swapped_id.signing_public, &swapped_id.x25519_public)
        );

        let (bus2_tx, _bus2_rx) = mpsc::channel(16);
        let (bus3_tx, _bus3_rx) = mpsc::channel(16);
        let mut engine = SyncEngine::new(bus2_tx, bus3_tx);
        engine.set_clock_secs(1_700_000_000);
        engine.set_conversation_peers("grp-sec", vec![ada_peer.clone()]);

        let genuine_bind = test_schnorr_sign(
            &soren_sk,
            &member_key_binding_transcript(
                &soren_peer.destination,
                &soren_peer.signing_public,
                &soren_peer.x25519_public,
            ),
        );
        let mut forged_peer = soren_peer.clone();
        forged_peer.x25519_public = [0xEEu8; 32];
        let ada_sig = test_schnorr_sign(
            &ada_sk,
            &member_addition_signing_transcript(
                "grp-sec",
                &forged_peer,
                &genuine_bind,
                &ada_peer.signing_public,
                1_700_000_010,
            ),
        );
        let forged_cert = SignedMemberAddition::from_signature(
            "grp-sec".to_owned(),
            forged_peer,
            genuine_bind,
            ada_peer.signing_public,
            1_700_000_010,
            ada_sig,
        );
        assert_eq!(
            engine.apply_and_gossip_member_addition(forged_cert).await,
            Err(SyncError::InvalidMemberKeyBinding)
        );
    }

    #[tokio::test]
    async fn digest_sync_paginates_past_512_messages_without_dropping_any() {
        let (bus2_tx, _bus2_rx) = mpsc::channel(16);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(16);
        let mut engine = SyncEngine::new(bus2_tx, bus3_tx);
        let (_ada_sk, ada_peer) = test_identity(0x21, "ada.b32.i2p");
        engine.set_conversation_peers("big-grp", vec![ada_peer]);

        for i in 0..550u32 {
            let msg_id = *blake3::hash(&i.to_be_bytes()).as_bytes();
            engine.seed_known_message(MessageRecord {
                msg_id,
                conversation_id: "big-grp".to_owned(),
                nonce: [i as u8; 12],
                ciphertext: vec![0x42],
                timestamp: 1_700_000_000 + i64::from(i),
                status: DeliveryStatus::Delivered,
            });
        }

        let sent = engine
            .broadcast_digest_sync(Some("big-grp"))
            .await
            .expect("broadcast paginated");
        assert_eq!(sent, 2);

        let mut total_digests = 0usize;
        for _ in 0..2 {
            match bus3_rx.try_recv().expect("queued page") {
                Bus3Message::QueueOutbound(pkt) => {
                    match SyncWirePacket::decode(&pkt.ciphertext_frame).expect("decode page") {
                        SyncWirePacket::DigestSummary { digests, .. } => {
                            total_digests += digests.len();
                        }
                        other => panic!("expected DigestSummary, got {other:?}"),
                    }
                }
                other => panic!("expected QueueOutbound, got {other:?}"),
            }
        }
        assert_eq!(total_digests, 550);
    }
}
