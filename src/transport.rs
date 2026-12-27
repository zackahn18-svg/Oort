#![allow(dead_code)]

use crate::bus::{Bus3Message, Bus4Message, TransportEvent};
use crate::config::TransportConfig;
use crate::fastops::securezero;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot};

const DEFAULT_TOR_SOCKS: &str = "127.0.0.1:9050";
const DEFAULT_VIRTUAL_PORT: u16 = 7650;
const FRAME_MAGIC: [u8; 4] = *b"OORT";
const FRAME_KIND_DATA: u8 = 0x01;
const FRAME_KIND_ACK: u8 = 0x02;
const FRAME_HEADER_LEN: usize = 9;
const MSG_ID_LEN: usize = 32;
const MAX_FRAME_BYTES: usize = 65_536;
const SAM_LINE_CAP: usize = 8_192;
const ACK_TIMEOUT_SECS: u64 = 15;
const HEADER_READ_TIMEOUT_SECS: u64 = 10;
const CONNECT_TIMEOUT_SECS: u64 = 10;
const HANDSHAKE_TIMEOUT_SECS: u64 = 10;
const WRITE_TIMEOUT_SECS: u64 = 10;
const TARPIT_WRITE_TIMEOUT_SECS: u64 = 5;
const STREAM_CONNECT_TIMEOUT_SECS: u64 = 65;
const MIN_I2P_DESTINATION_BYTES: usize = 387;
const MAX_I2P_DESTINATION_BYTES: usize = 4_096;
const MAX_CONCURRENT_TARPITS: usize = 64;
const MAX_TRACKED_PEERS: usize = 256;
const MAX_HOST_LEN: usize = 253;
const TARPIT_BANNER: &[u8] = b"OORT-WAIT\r\n";

/// Dedicated SAMv3 session material supplied once at session startup by Bus 1
/// (derived separately from the user's chat signing identity).
/// Zeroized deterministically in RAM once handed to the local `i2pd` bridge.
#[derive(Clone, Serialize, Deserialize)]
pub struct SamSessionMaterial {
    bytes: Vec<u8>,
}

impl SamSessionMaterial {
    pub fn from_sam_base64(material: impl Into<String>) -> Result<Self, TransportError> {
        let mut text = material.into();
        let trimmed = text.trim();
        if trimmed.is_empty()
            || !trimmed.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || c == '-'
                    || c == '~'
                    || c == '+'
                    || c == '/'
                    || c == '='
            })
        {
            let mut raw = text.into_bytes();
            securezero(&mut raw);
            return Err(TransportError::InvalidSessionMaterial);
        }
        let valid = trimmed.as_bytes().to_vec();
        unsafe {
            securezero(text.as_bytes_mut());
        }
        Ok(Self { bytes: valid })
    }

    pub fn as_str(&self) -> Result<&str, TransportError> {
        std::str::from_utf8(&self.bytes).map_err(|_| TransportError::InvalidSessionMaterial)
    }

    pub fn zeroize(&mut self) {
        securezero(&mut self.bytes);
        self.bytes.clear();
    }
}

impl Drop for SamSessionMaterial {
    fn drop(&mut self) {
        securezero(&mut self.bytes);
    }
}

impl fmt::Debug for SamSessionMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SamSessionMaterial([REDACTED])")
    }
}

/// Opaque wire envelope handed to Bus 3.
/// Contains strictly pre-encrypted ciphertext bytes — Bus 3 never receives
/// plaintext messages, `oort://invite/...` URIs, or raw chat identity keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaquePacket {
    pub msg_id: [u8; MSG_ID_LEN],
    pub destination: String,
    pub route_override: Option<String>,
    pub ciphertext_frame: Vec<u8>,
}

/// Typed wire frame multiplexed on `OORT` peer streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    /// Pre-encrypted payload carrying its 32-byte BLAKE3 message ID for explicit ACKs.
    Data {
        msg_id: [u8; MSG_ID_LEN],
        ciphertext: Vec<u8>,
    },
    /// Explicit application-level delivery receipt for `msg_id`.
    Ack { msg_id: [u8; MSG_ID_LEN] },
}

/// Overlay route kind selected per contact or by global default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteKind {
    /// Local i2pd SAMv3 bridge (default `127.0.0.1:7656`).
    I2pSam,
    /// Local Tor SOCKS5h proxy (default `127.0.0.1:9050`, remote hostname resolution only).
    TorSocks5 { proxy: SocketAddr },
    /// Custom local SOCKS5h or mesh overlay proxy on loopback.
    CustomSocks5 { proxy: SocketAddr },
}

/// Outcome of handling a single inbound peer stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundOutcome {
    Accepted {
        peer_destination: Option<String>,
        msg_id: [u8; MSG_ID_LEN],
    },
    /// Bus 4 (`sync.rs`) rejected the frame (unauthorized peer, replay window, bad ID,
    /// or storage failure). Bus 3 closed the stream without sending `WireFrame::Ack`.
    RejectedBySync {
        peer_destination: Option<String>,
        msg_id: [u8; MSG_ID_LEN],
    },
    AckReceived {
        peer_destination: Option<String>,
        msg_id: [u8; MSG_ID_LEN],
    },
    Tarpitted {
        dripped_bytes: usize,
    },
    DroppedCapReached,
}

/// Errors enforced by Bus 3 fail-closed routing and protocol handlers.
#[derive(Debug, PartialEq, Eq)]
pub enum TransportError {
    Frozen,
    SessionNotActive,
    InvalidSessionMaterial,
    NonLoopbackBridge(String),
    ClearnetDestinationBlocked(String),
    RouteDestinationMismatch,
    UnsupportedRouteOverride(String),
    FrameTooLarge(usize),
    InvalidFrameMagic,
    InvalidFrameKind(u8),
    InvalidAckFrame,
    AckMismatch,
    AckTimeout,
    SamProtocolError(String),
    Socks5Error(String),
    TarpitExhausted,
    Timeout(&'static str),
    Bus4Disconnected,
    Io(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frozen => write!(f, "transport bus is frozen"),
            Self::SessionNotActive => write!(f, "SAMv3 primary session is not active"),
            Self::InvalidSessionMaterial => write!(f, "invalid SAMv3 destination key material"),
            Self::NonLoopbackBridge(addr) => {
                write!(f, "fail-closed rejected non-loopback bridge: {addr}")
            }
            Self::ClearnetDestinationBlocked(dest) => {
                write!(f, "fail-closed blocked non-overlay destination: {dest}")
            }
            Self::RouteDestinationMismatch => {
                write!(f, "destination type does not match selected overlay route")
            }
            Self::UnsupportedRouteOverride(spec) => {
                write!(f, "unsupported per-contact route override: {spec}")
            }
            Self::FrameTooLarge(len) => write!(f, "frame exceeds safety cap ({len} bytes)"),
            Self::InvalidFrameMagic => write!(f, "invalid OORT wire frame header"),
            Self::InvalidFrameKind(kind) => write!(f, "unknown OORT wire frame kind 0x{kind:02x}"),
            Self::InvalidAckFrame => write!(f, "malformed application-level ACK frame"),
            Self::AckMismatch => write!(f, "peer returned ACK for a different message ID"),
            Self::AckTimeout => write!(f, "timed out waiting for peer application-level ACK"),
            Self::SamProtocolError(msg) => write!(f, "SAMv3 bridge error: {msg}"),
            Self::Socks5Error(msg) => write!(f, "SOCKS5h proxy error: {msg}"),
            Self::TarpitExhausted => write!(f, "incoming peer closed during drip-feed tarpit"),
            Self::Timeout(op) => write!(f, "transport operation timed out: {op}"),
            Self::Bus4Disconnected => write!(f, "Bus 4 sync channel is closed"),
            Self::Io(msg) => write!(f, "transport I/O error: {msg}"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<io::Error> for TransportError {
    fn from(err: io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

pub type DriverFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

/// Modular overlay driver trait (`SPEC.md` Section 3).
/// Every driver transmits an opaque ciphertext packet and waits for an explicit
/// application-level `WireFrame::Ack` matching `packet.msg_id`.
pub trait TransportDriver: Send + Sync {
    fn name(&self) -> &'static str;

    fn send_with_ack<'a>(
        &'a self,
        destination: &'a str,
        msg_id: &'a [u8; MSG_ID_LEN],
        ciphertext: &'a [u8],
        ack_timeout: Duration,
    ) -> DriverFuture<'a, ()>;
}

/// Validates that a local bridge address parses as a strict loopback IP literal
/// (`127.0.0.0/8` or `::1`) without triggering DNS resolution.
pub fn parse_loopback_bridge(raw: &str, fail_closed: bool) -> Result<SocketAddr, TransportError> {
    let addr: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|_| TransportError::NonLoopbackBridge(raw.to_owned()))?;
    if fail_closed && !addr.ip().is_loopback() {
        return Err(TransportError::NonLoopbackBridge(raw.to_owned()));
    }
    Ok(addr)
}

/// Resolves the overlay route for a contact destination and optional override,
/// enforcing strict fail-closed destination rules (zero clearnet IPs or DNS hosts).
pub fn resolve_route(
    destination: &str,
    route_override: Option<&str>,
    fail_closed: bool,
) -> Result<RouteKind, TransportError> {
    let dest = sanitize_destination(destination)?;
    let (host, _port) = split_host_port(dest)?;

    if !is_valid_host_chars(host) {
        return Err(TransportError::ClearnetDestinationBlocked(dest.to_owned()));
    }

    let route = match route_override.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("i2p") => RouteKind::I2pSam,
        Some("tor") => {
            let proxy = parse_loopback_bridge(DEFAULT_TOR_SOCKS, fail_closed)?;
            RouteKind::TorSocks5 { proxy }
        }
        Some(spec) if spec.starts_with("tor:") => {
            let proxy = parse_loopback_bridge(&spec[4..], fail_closed)?;
            RouteKind::TorSocks5 { proxy }
        }
        Some(spec) if spec.starts_with("socks5:") => {
            let proxy = parse_loopback_bridge(&spec[7..], fail_closed)?;
            RouteKind::CustomSocks5 { proxy }
        }
        Some(other) => return Err(TransportError::UnsupportedRouteOverride(other.to_owned())),
    };

    if fail_closed {
        if host.parse::<IpAddr>().is_ok() {
            return Err(TransportError::ClearnetDestinationBlocked(dest.to_owned()));
        }

        let lower = host.to_ascii_lowercase();
        match route {
            RouteKind::I2pSam => {
                if validate_overlay_host(host, ".b32.i2p").is_err()
                    && (lower == "b32.i2p" || validate_overlay_host(host, ".i2p").is_err())
                {
                    return Err(TransportError::ClearnetDestinationBlocked(dest.to_owned()));
                }
            }
            RouteKind::TorSocks5 { .. } => {
                if validate_overlay_host(host, ".onion").is_err() {
                    if lower.ends_with(".i2p")
                        || lower.ends_with(".mesh")
                        || lower.ends_with(".oort")
                    {
                        return Err(TransportError::RouteDestinationMismatch);
                    }
                    return Err(TransportError::ClearnetDestinationBlocked(dest.to_owned()));
                }
            }
            RouteKind::CustomSocks5 { .. } => {
                let allowed_overlay = (lower != "b32.i2p"
                    && validate_overlay_host(host, ".i2p").is_ok())
                    || validate_overlay_host(host, ".b32.i2p").is_ok()
                    || validate_overlay_host(host, ".onion").is_ok()
                    || validate_overlay_host(host, ".mesh").is_ok()
                    || validate_overlay_host(host, ".oort").is_ok();
                if !allowed_overlay {
                    return Err(TransportError::ClearnetDestinationBlocked(dest.to_owned()));
                }
            }
        }
    }

    Ok(route)
}

/// Encodes a `WireFrame` onto the wire:
/// `[b"OORT" (4B) | kind (1B) | body_len u32 BE (4B) | body...]`.
/// - `Data`: `body = [msg_id (32B) | ciphertext]`
/// - `Ack`:  `body = [msg_id (32B)]`
pub fn encode_wire_frame(frame: &WireFrame) -> Result<Vec<u8>, TransportError> {
    match frame {
        WireFrame::Data { msg_id, ciphertext } => {
            if ciphertext.is_empty() {
                return Err(TransportError::InvalidFrameMagic);
            }
            let body_len = MSG_ID_LEN.saturating_add(ciphertext.len());
            if body_len > MAX_FRAME_BYTES {
                return Err(TransportError::FrameTooLarge(body_len));
            }
            let len_u32 =
                u32::try_from(body_len).map_err(|_| TransportError::FrameTooLarge(body_len))?;
            let mut out = Vec::with_capacity(FRAME_HEADER_LEN + body_len);
            out.extend_from_slice(&FRAME_MAGIC);
            out.push(FRAME_KIND_DATA);
            out.extend_from_slice(&len_u32.to_be_bytes());
            out.extend_from_slice(msg_id);
            out.extend_from_slice(ciphertext);
            Ok(out)
        }
        WireFrame::Ack { msg_id } => {
            let len_u32 = MSG_ID_LEN as u32;
            let mut out = Vec::with_capacity(FRAME_HEADER_LEN + MSG_ID_LEN);
            out.extend_from_slice(&FRAME_MAGIC);
            out.push(FRAME_KIND_ACK);
            out.extend_from_slice(&len_u32.to_be_bytes());
            out.extend_from_slice(msg_id);
            Ok(out)
        }
    }
}

/// Reads and validates a single `WireFrame` from an async stream.
pub async fn read_wire_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<WireFrame, TransportError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    if header[0..4] != FRAME_MAGIC {
        return Err(TransportError::InvalidFrameMagic);
    }
    let kind = header[4];
    let body_len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if body_len > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge(body_len));
    }

    match kind {
        FRAME_KIND_DATA => {
            if body_len <= MSG_ID_LEN {
                return Err(TransportError::InvalidFrameMagic);
            }
            let mut msg_id = [0u8; MSG_ID_LEN];
            reader.read_exact(&mut msg_id).await?;
            let mut ciphertext = vec![0u8; body_len - MSG_ID_LEN];
            reader.read_exact(&mut ciphertext).await?;
            Ok(WireFrame::Data { msg_id, ciphertext })
        }
        FRAME_KIND_ACK => {
            if body_len != MSG_ID_LEN {
                return Err(TransportError::InvalidAckFrame);
            }
            let mut msg_id = [0u8; MSG_ID_LEN];
            reader.read_exact(&mut msg_id).await?;
            Ok(WireFrame::Ack { msg_id })
        }
        other => Err(TransportError::InvalidFrameKind(other)),
    }
}

async fn write_frame_and_await_ack<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    msg_id: &[u8; MSG_ID_LEN],
    ciphertext: &[u8],
    ack_timeout: Duration,
) -> Result<(), TransportError> {
    let wire = encode_wire_frame(&WireFrame::Data {
        msg_id: *msg_id,
        ciphertext: ciphertext.to_vec(),
    })?;
    tokio::time::timeout(ack_timeout, async {
        stream.write_all(&wire).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("writing outbound wire frame"))??;

    let reply = tokio::time::timeout(ack_timeout, read_wire_frame(stream))
        .await
        .map_err(|_| TransportError::AckTimeout)??;

    match reply {
        WireFrame::Ack { msg_id: ack_id } if &ack_id == msg_id => Ok(()),
        WireFrame::Ack { .. } => Err(TransportError::AckMismatch),
        WireFrame::Data { .. } => Err(TransportError::InvalidAckFrame),
    }
}

/// Asymmetric TCP drip-feed tarpit against incoming connection spam (`SPEC.md` Section 4).
/// Trickles `banner` 1 byte per `byte_delay` while enforcing a strict semaphore cap
/// (`MAX_CONCURRENT_TARPITS`) so connection floods can never exhaust file descriptors.
#[derive(Debug, Clone)]
pub struct DripTarpit {
    pub byte_delay: Duration,
    pub max_bytes: usize,
    pub write_timeout: Duration,
    slots: Arc<Semaphore>,
}

impl Default for DripTarpit {
    fn default() -> Self {
        Self::new(Duration::from_millis(1_000), 32, MAX_CONCURRENT_TARPITS)
    }
}

impl DripTarpit {
    pub fn new(byte_delay: Duration, max_bytes: usize, max_concurrent: usize) -> Self {
        Self {
            byte_delay,
            max_bytes,
            write_timeout: Duration::from_secs(TARPIT_WRITE_TIMEOUT_SECS),
            slots: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    pub fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = timeout;
        self
    }

    pub fn available_slots(&self) -> usize {
        self.slots.available_permits()
    }

    /// Attempts to tarpit an abusive stream if a concurrency slot is available.
    /// Returns `Ok(None)` immediately (so the socket drops cleanly) when the cap is full.
    pub async fn drip_if_slot_available<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        banner: &[u8],
    ) -> Result<Option<usize>, TransportError> {
        let Ok(_permit) = self.slots.try_acquire() else {
            return Ok(None);
        };
        let count = banner.len().min(self.max_bytes);
        for &byte in &banner[..count] {
            tokio::time::sleep(self.byte_delay).await;
            tokio::time::timeout(self.write_timeout, async {
                writer.write_all(&[byte]).await?;
                writer.flush().await
            })
            .await
            .map_err(|_| TransportError::TarpitExhausted)?
            .map_err(|_| TransportError::TarpitExhausted)?;
        }
        Ok(Some(count))
    }
}

/// Sliding-window inbound connection rate limiter (per-peer and global)
/// determining when incoming streams are diverted into `DripTarpit`.
/// Stores fixed 32-byte BLAKE3 digests of peer keys and enforces `max_tracked_peers`
/// so floods of distinct destinations cannot cause unbounded memory growth.
pub struct InboundRateLimiter {
    window: Duration,
    per_peer_max: usize,
    global_max: usize,
    max_tracked_peers: usize,
    global_hits: VecDeque<Instant>,
    peer_hits: HashMap<[u8; 32], VecDeque<Instant>>,
}

impl Default for InboundRateLimiter {
    fn default() -> Self {
        Self::new(Duration::from_secs(10), 16, 128)
    }
}

impl InboundRateLimiter {
    pub fn new(window: Duration, per_peer_max: usize, global_max: usize) -> Self {
        let global_max = global_max.max(1);
        Self {
            window,
            per_peer_max: per_peer_max.max(1),
            global_max,
            max_tracked_peers: global_max.max(MAX_TRACKED_PEERS),
            global_hits: VecDeque::new(),
            peer_hits: HashMap::new(),
        }
    }

    pub fn with_max_tracked_peers(mut self, max_peers: usize) -> Self {
        self.max_tracked_peers = max_peers.max(1);
        self
    }

    pub fn tracked_peer_count(&self) -> usize {
        self.peer_hits.len()
    }

    /// Records an inbound connection attempt at `now`. Returns `true` if allowed,
    /// or `false` if global, per-peer, or tracked-peer limits were exceeded (triggering tarpit).
    pub fn allow(&mut self, peer: Option<&str>, now: Instant) -> bool {
        prune_older_than(&mut self.global_hits, now, self.window);
        self.peer_hits.retain(|_, q| {
            prune_older_than(q, now, self.window);
            !q.is_empty()
        });

        if self.global_hits.len() >= self.global_max {
            return false;
        }

        if let Some(peer_key) = peer {
            let digest = *blake3::hash(peer_key.as_bytes()).as_bytes();
            if let Some(queue) = self.peer_hits.get_mut(&digest) {
                if queue.len() >= self.per_peer_max {
                    return false;
                }
                queue.push_back(now);
            } else {
                if self.peer_hits.len() >= self.max_tracked_peers {
                    return false;
                }
                let mut queue = VecDeque::with_capacity(1);
                queue.push_back(now);
                self.peer_hits.insert(digest, queue);
            }
        }

        self.global_hits.push_back(now);
        true
    }
}

fn prune_older_than(queue: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while let Some(&front) = queue.front() {
        if now.saturating_duration_since(front) >= window {
            queue.pop_front();
        } else {
            break;
        }
    }
}

/// Live SAMv3 control session held open for the lifetime of the I2P tunnel.
pub struct SamControlSession<S = TcpStream> {
    control_stream: BufReader<S>,
    session_id: String,
    local_destination: String,
}

impl<S> SamControlSession<S> {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn local_destination(&self) -> &str {
        &self.local_destination
    }
}

/// Primary I2P (i2pd) SAMv3 transport driver using split unidirectional tunnels
/// and `STREAM ACCEPT` workers (zero open local listening ports).
pub struct I2pSamDriver {
    sam_bridge: SocketAddr,
    tunnel_hops: u8,
    session_id: String,
    fail_closed: bool,
    io_timeout: Duration,
    stream_connect_timeout: Duration,
}

impl I2pSamDriver {
    pub fn new(
        config: &TransportConfig,
        session_id: impl Into<String>,
    ) -> Result<Self, TransportError> {
        let sam_bridge = parse_loopback_bridge(&config.sam_address, config.fail_closed)?;
        Ok(Self {
            sam_bridge,
            tunnel_hops: config.tunnel_hops.clamp(1, 6),
            session_id: sanitize_token(&session_id.into()),
            fail_closed: config.fail_closed,
            io_timeout: Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
            stream_connect_timeout: Duration::from_secs(STREAM_CONNECT_TIMEOUT_SECS),
        })
    }

    pub fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    pub fn with_stream_connect_timeout(mut self, timeout: Duration) -> Self {
        self.stream_connect_timeout = timeout;
        self
    }

    pub fn sam_bridge(&self) -> SocketAddr {
        self.sam_bridge
    }

    /// Formats `SESSION CREATE` using Bus 1's dedicated SAM destination key material
    /// (adding `SIGNATURE_TYPE=7` only for `TRANSIENT` sessions, as required by SAMv3)
    /// and split inbound/outbound unidirectional tunnel lengths.
    fn build_session_create_bytes(
        &self,
        material: &mut SamSessionMaterial,
    ) -> Result<Vec<u8>, TransportError> {
        let dest_key = material.as_str()?;
        let hops = self.tunnel_hops;
        let mut cmd = Vec::with_capacity(128 + dest_key.len());
        cmd.extend_from_slice(b"SESSION CREATE STYLE=STREAM ID=");
        cmd.extend_from_slice(self.session_id.as_bytes());
        cmd.extend_from_slice(b" DESTINATION=");
        cmd.extend_from_slice(dest_key.as_bytes());
        if dest_key.eq_ignore_ascii_case("TRANSIENT") {
            cmd.extend_from_slice(b" SIGNATURE_TYPE=7");
        }
        cmd.extend_from_slice(b" inbound.length=");
        cmd.extend_from_slice(hops.to_string().as_bytes());
        cmd.extend_from_slice(b" outbound.length=");
        cmd.extend_from_slice(hops.to_string().as_bytes());
        cmd.push(b'\n');
        material.zeroize();
        Ok(cmd)
    }

    /// Performs the SAMv3 `HELLO VERSION` handshake on a buffered SAM stream.
    pub async fn sam_hello<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut BufReader<S>,
    ) -> Result<(), TransportError> {
        Self::sam_hello_with_timeout(stream, Duration::from_secs(HANDSHAKE_TIMEOUT_SECS)).await
    }

    async fn sam_hello_with_timeout<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut BufReader<S>,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        let reply = tokio::time::timeout(timeout, async {
            stream
                .get_mut()
                .write_all(b"HELLO VERSION MIN=3.1 MAX=3.3\n")
                .await?;
            stream.get_mut().flush().await?;
            read_sam_line(stream).await
        })
        .await
        .map_err(|_| TransportError::Timeout("SAMv3 HELLO handshake"))??;
        ensure_sam_reply(&reply, "HELLO REPLY")
    }

    /// Establishes the persistent SAMv3 control session on an open stream and
    /// deterministically zeroizes `material` immediately after sending `SESSION CREATE`.
    pub async fn create_session_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        raw_stream: S,
        mut material: SamSessionMaterial,
    ) -> Result<SamControlSession<S>, TransportError> {
        let mut stream = BufReader::new(raw_stream);
        Self::sam_hello_with_timeout(&mut stream, self.io_timeout).await?;

        let mut cmd = self.build_session_create_bytes(&mut material)?;
        let write_res = tokio::time::timeout(self.io_timeout, async {
            stream.get_mut().write_all(&cmd).await?;
            stream.get_mut().flush().await
        })
        .await;
        securezero(&mut cmd);
        write_res.map_err(|_| TransportError::Timeout("SAMv3 SESSION CREATE write"))??;

        let mut reply = tokio::time::timeout(self.io_timeout, read_sam_line(&mut stream))
            .await
            .map_err(|_| TransportError::Timeout("SAMv3 SESSION CREATE reply"))??;
        let check = ensure_sam_reply(&reply, "SESSION STATUS");
        unsafe {
            securezero(reply.as_bytes_mut());
        }
        check?;

        // `NAMING LOOKUP NAME=ME` returns our full I2P Base64 Destination (never a `.b32.i2p`
        // address). Convert it to canonical lowercase `<52-char>.b32.i2p` so `SessionReady` matches
        // Bus 4 (`sync.rs`) and private key material from `SESSION STATUS` is never kept in Bus 3.
        let naming_reply = tokio::time::timeout(self.io_timeout, async {
            stream
                .get_mut()
                .write_all(b"NAMING LOOKUP NAME=ME\n")
                .await?;
            stream.get_mut().flush().await?;
            read_sam_line(&mut stream).await
        })
        .await
        .map_err(|_| TransportError::Timeout("SAMv3 NAMING LOOKUP"))??;
        ensure_sam_reply(&naming_reply, "NAMING REPLY")?;
        let raw_local_dest = extract_sam_kv(&naming_reply, "VALUE")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                TransportError::SamProtocolError("NAMING REPLY missing VALUE".to_owned())
            })?;
        let local_destination = i2p_destination_to_b32(&raw_local_dest)?;

        Ok(SamControlSession {
            control_stream: stream,
            session_id: self.session_id.clone(),
            local_destination,
        })
    }

    /// Opens a persistent SAMv3 control session against the configured local bridge.
    pub async fn open_control_session(
        &self,
        material: SamSessionMaterial,
    ) -> Result<SamControlSession<TcpStream>, TransportError> {
        let tcp = tokio::time::timeout(self.io_timeout, TcpStream::connect(self.sam_bridge))
            .await
            .map_err(|_| TransportError::Timeout("connecting to SAMv3 bridge"))??;
        self.create_session_on_stream(tcp, material).await
    }

    /// Runs `HELLO VERSION` and `DEST GENERATE SIGNATURE_TYPE=7` over an open SAM stream,
    /// zeroizing raw reply and key buffers while returning `(material, local_b32)`.
    pub async fn generate_destination_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        raw_stream: S,
    ) -> Result<(SamSessionMaterial, String), TransportError> {
        let mut stream = BufReader::new(raw_stream);
        Self::sam_hello_with_timeout(&mut stream, self.io_timeout).await?;

        let mut reply = tokio::time::timeout(self.io_timeout, async {
            stream
                .get_mut()
                .write_all(b"DEST GENERATE SIGNATURE_TYPE=7\n")
                .await?;
            stream.get_mut().flush().await?;
            read_sam_line(&mut stream).await
        })
        .await
        .map_err(|_| TransportError::Timeout("SAMv3 DEST GENERATE"))??;

        let is_dest_reply = reply.starts_with("DEST REPLY ");
        let pub_b64 = if is_dest_reply {
            extract_sam_kv(&reply, "PUB")
        } else {
            None
        };
        let mut priv_b64 = if is_dest_reply {
            extract_sam_kv(&reply, "PRIV")
        } else {
            None
        };
        unsafe {
            securezero(reply.as_bytes_mut());
        }

        let Some(pub_str) = pub_b64.filter(|s| !s.is_empty()) else {
            if let Some(mut p) = priv_b64 {
                unsafe {
                    securezero(p.as_bytes_mut());
                }
            }
            return Err(TransportError::SamProtocolError(
                "DEST REPLY missing PUB or PRIV".to_owned(),
            ));
        };
        let Some(priv_str) = priv_b64.take().filter(|s| !s.is_empty()) else {
            return Err(TransportError::SamProtocolError(
                "DEST REPLY missing PUB or PRIV".to_owned(),
            ));
        };

        let local_b32 = match i2p_destination_to_b32(&pub_str) {
            Ok(b32) => b32,
            Err(err) => {
                let mut p = priv_str;
                unsafe {
                    securezero(p.as_bytes_mut());
                }
                return Err(err);
            }
        };
        let material = SamSessionMaterial::from_sam_base64(priv_str)?;
        Ok((material, local_b32))
    }

    /// Connects to the local SAMv3 bridge and asks `i2pd` to generate a fresh Ed25519
    /// (`SIGNATURE_TYPE=7`) transport destination separate from the chat identity key.
    pub async fn generate_destination(
        &self,
    ) -> Result<(SamSessionMaterial, String), TransportError> {
        let tcp = tokio::time::timeout(self.io_timeout, TcpStream::connect(self.sam_bridge))
            .await
            .map_err(|_| TransportError::Timeout("connecting to SAMv3 bridge"))??;
        self.generate_destination_on_stream(tcp).await
    }

    /// Performs `STREAM ACCEPT` on a dedicated SAM worker socket (zero local listening ports).
    /// Converts the peer's full I2P Base64 Destination banner (stripping optional SAM 3.2/3.3
    /// `FROM_PORT=`/`TO_PORT=` suffixes) into canonical lowercase `<52-char>.b32.i2p`.
    pub async fn sam_stream_accept_on<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        raw_stream: S,
    ) -> Result<(String, BufReader<S>), TransportError> {
        let mut stream = BufReader::new(raw_stream);
        Self::sam_hello_with_timeout(&mut stream, self.io_timeout).await?;

        let cmd = format!("STREAM ACCEPT ID={} SILENT=false\n", self.session_id);
        let status = tokio::time::timeout(self.io_timeout, async {
            stream.get_mut().write_all(cmd.as_bytes()).await?;
            stream.get_mut().flush().await?;
            read_sam_line(&mut stream).await
        })
        .await
        .map_err(|_| TransportError::Timeout("SAMv3 STREAM ACCEPT setup"))??;
        ensure_sam_reply(&status, "STREAM STATUS")?;

        // With SILENT=false, SAMv3 sends `<full_base64_dest> [FROM_PORT=n] [TO_PORT=n]\n`
        // once a remote peer connects.
        let peer_line = read_sam_line(&mut stream).await?;
        let raw_peer_dest = peer_line.split_whitespace().next().unwrap_or("");
        if raw_peer_dest.is_empty() {
            return Err(TransportError::SamProtocolError(
                "missing peer destination on STREAM ACCEPT".to_owned(),
            ));
        }
        let peer_dest = i2p_destination_to_b32(raw_peer_dest)?;

        Ok((peer_dest, stream))
    }

    /// Connects a new `STREAM ACCEPT` worker socket to `127.0.0.1:7656` and waits for one inbound peer.
    pub async fn accept_inbound_stream(
        &self,
    ) -> Result<(String, BufReader<TcpStream>), TransportError> {
        let tcp = tokio::time::timeout(self.io_timeout, TcpStream::connect(self.sam_bridge))
            .await
            .map_err(|_| TransportError::Timeout("connecting to SAMv3 bridge"))??;
        self.sam_stream_accept_on(tcp).await
    }

    /// Opens an outbound SAMv3 `STREAM CONNECT` on `stream`.
    /// Resolves `.b32.i2p` / `.i2p` names via `NAMING LOOKUP` first (as required by SAMv3),
    /// checks that the returned Base64 destination hashes back to any `.b32.i2p` address,
    /// and then passes the full Base64 destination to `STREAM CONNECT`.
    pub async fn sam_stream_connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut BufReader<S>,
        destination: &str,
    ) -> Result<(), TransportError> {
        let _ = resolve_route(destination, Some("i2p"), self.fail_closed)?;
        let (host, _) = split_host_port(sanitize_destination(destination)?)?;
        let host_lower = host.to_ascii_lowercase();
        Self::sam_hello_with_timeout(stream, self.io_timeout).await?;

        let lookup_cmd = format!("NAMING LOOKUP NAME={host}\n");
        let naming_reply = tokio::time::timeout(self.stream_connect_timeout, async {
            stream.get_mut().write_all(lookup_cmd.as_bytes()).await?;
            stream.get_mut().flush().await?;
            read_sam_line(stream).await
        })
        .await
        .map_err(|_| TransportError::Timeout("SAMv3 NAMING LOOKUP"))??;
        ensure_sam_reply(&naming_reply, "NAMING REPLY")?;
        let resolved_dest = extract_sam_kv(&naming_reply, "VALUE")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                TransportError::SamProtocolError("NAMING REPLY missing VALUE".to_owned())
            })?;
        if host_lower.ends_with(".b32.i2p") && i2p_destination_to_b32(&resolved_dest)? != host_lower
        {
            return Err(TransportError::SamProtocolError(
                "NAMING REPLY destination does not match .b32.i2p address".to_owned(),
            ));
        }

        let cmd = format!(
            "STREAM CONNECT ID={} DESTINATION={} SILENT=false\n",
            self.session_id, resolved_dest
        );
        // SAMv3 specifies that routers may take ~1 minute for LeaseSet lookup and tunnel setup.
        let reply = tokio::time::timeout(self.stream_connect_timeout, async {
            stream.get_mut().write_all(cmd.as_bytes()).await?;
            stream.get_mut().flush().await?;
            read_sam_line(stream).await
        })
        .await
        .map_err(|_| TransportError::Timeout("SAMv3 STREAM CONNECT"))??;
        ensure_sam_reply(&reply, "STREAM STATUS")
    }
}

impl TransportDriver for I2pSamDriver {
    fn name(&self) -> &'static str {
        "i2p-samv3"
    }

    fn send_with_ack<'a>(
        &'a self,
        destination: &'a str,
        msg_id: &'a [u8; MSG_ID_LEN],
        ciphertext: &'a [u8],
        ack_timeout: Duration,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let raw_stream =
                tokio::time::timeout(self.io_timeout, TcpStream::connect(self.sam_bridge))
                    .await
                    .map_err(|_| TransportError::Timeout("connecting to SAMv3 bridge"))??;
            let mut stream = BufReader::new(raw_stream);
            self.sam_stream_connect(&mut stream, destination).await?;
            write_frame_and_await_ack(&mut stream, msg_id, ciphertext, ack_timeout).await
        })
    }
}

/// SOCKS5h overlay driver for Tor (`.onion`) and custom local mesh proxies.
/// Always uses domain-name addressing (`ATYP = 0x03`) so hostname resolution
/// never leaks to the OS DNS resolver.
pub struct Socks5OverlayDriver {
    proxy: SocketAddr,
    driver_name: &'static str,
    route_tag: &'static str,
    fail_closed: bool,
    io_timeout: Duration,
}

impl Socks5OverlayDriver {
    pub fn new_tor(proxy: SocketAddr, fail_closed: bool) -> Result<Self, TransportError> {
        if fail_closed && !proxy.ip().is_loopback() {
            return Err(TransportError::NonLoopbackBridge(proxy.to_string()));
        }
        Ok(Self {
            proxy,
            driver_name: "tor-socks5h",
            route_tag: "tor",
            fail_closed,
            io_timeout: Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
        })
    }

    pub fn new_custom(proxy: SocketAddr, fail_closed: bool) -> Result<Self, TransportError> {
        if fail_closed && !proxy.ip().is_loopback() {
            return Err(TransportError::NonLoopbackBridge(proxy.to_string()));
        }
        Ok(Self {
            proxy,
            driver_name: "custom-socks5h",
            route_tag: "socks5",
            fail_closed,
            io_timeout: Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
        })
    }

    pub fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    pub async fn socks5h_connect<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        host: &str,
        port: u16,
    ) -> Result<(), TransportError> {
        if port == 0 {
            return Err(TransportError::Socks5Error(
                "invalid destination port 0".to_owned(),
            ));
        }
        let host_bytes = host.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            return Err(TransportError::Socks5Error(
                "invalid destination host length".to_owned(),
            ));
        }

        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        stream.flush().await?;
        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice != [0x05, 0x00] {
            return Err(TransportError::Socks5Error(
                "proxy rejected no-auth greeting".to_owned(),
            ));
        }

        let mut req = Vec::with_capacity(7 + host_bytes.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
        req.extend_from_slice(host_bytes);
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x00 || head[2] != 0x00 {
            return Err(TransportError::Socks5Error(format!(
                "connect failed with code 0x{:02x}",
                head[1]
            )));
        }

        let tail_len = match head[3] {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => {
                let mut dlen = [0u8; 1];
                stream.read_exact(&mut dlen).await?;
                usize::from(dlen[0]) + 2
            }
            other => {
                return Err(TransportError::Socks5Error(format!(
                    "unknown SOCKS5 ATYP 0x{other:02x}"
                )));
            }
        };
        let mut tail = vec![0u8; tail_len];
        stream.read_exact(&mut tail).await?;
        Ok(())
    }
}

impl TransportDriver for Socks5OverlayDriver {
    fn name(&self) -> &'static str {
        self.driver_name
    }

    fn send_with_ack<'a>(
        &'a self,
        destination: &'a str,
        msg_id: &'a [u8; MSG_ID_LEN],
        ciphertext: &'a [u8],
        ack_timeout: Duration,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let override_spec = if self.route_tag == "tor" {
                format!("tor:{}", self.proxy)
            } else {
                format!("socks5:{}", self.proxy)
            };
            let _ = resolve_route(destination, Some(&override_spec), self.fail_closed)?;
            let (host, port) = split_host_port(sanitize_destination(destination)?)?;

            let mut stream = tokio::time::timeout(self.io_timeout, TcpStream::connect(self.proxy))
                .await
                .map_err(|_| TransportError::Timeout("connecting to SOCKS5h proxy"))??;
            tokio::time::timeout(
                self.io_timeout,
                Self::socks5h_connect(&mut stream, host, port),
            )
            .await
            .map_err(|_| TransportError::Timeout("SOCKS5h handshake"))??;
            write_frame_and_await_ack(&mut stream, msg_id, ciphertext, ack_timeout).await
        })
    }
}

/// Tracks in-flight inbound streams awaiting `Bus3Message::InboundDecision` from Bus 4
/// (`sync.rs`) so `WireFrame::Ack` is written strictly after validation and Bus 2 storage.
#[derive(Clone)]
pub struct InboundAckRegistry {
    next_id: Arc<AtomicU64>,
    pending: Arc<Mutex<HashMap<u64, ([u8; MSG_ID_LEN], oneshot::Sender<bool>)>>>,
}

impl Default for InboundAckRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl InboundAckRegistry {
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Registers a non-zero receipt token for `msg_id` and returns a receiver plus an RAII
    /// guard that cleans up the entry if the inbound stream drops or times out.
    pub fn register(
        &self,
        msg_id: [u8; MSG_ID_LEN],
    ) -> (u64, oneshot::Receiver<bool>, InboundReceiptGuard) {
        let mut receipt_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if receipt_id == 0 {
            receipt_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        }
        let (tx, rx) = oneshot::channel();
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(receipt_id, (msg_id, tx));
        (
            receipt_id,
            rx,
            InboundReceiptGuard {
                receipt_id,
                pending: Arc::clone(&self.pending),
            },
        )
    }

    /// Delivers Bus 4's acceptance decision for `(receipt_id, msg_id)`.
    /// If `msg_id` does not match the registered frame ID, forces `false` (fail closed).
    pub fn resolve(&self, receipt_id: u64, msg_id: [u8; MSG_ID_LEN], accepted: bool) -> bool {
        let entry = {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&receipt_id)
        };
        let Some((expected_id, tx)) = entry else {
            return false;
        };
        let verdict = accepted && expected_id == msg_id;
        tx.send(verdict).is_ok()
    }

    /// Rejects and clears all pending inbound receipts (called when transport freezes).
    pub fn reject_all(&self) {
        let entries: Vec<_> = {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().collect()
        };
        for (_, (_, tx)) in entries {
            let _ = tx.send(false);
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Removes an unresolved receipt entry from `InboundAckRegistry` when dropped.
pub struct InboundReceiptGuard {
    receipt_id: u64,
    pending: Arc<Mutex<HashMap<u64, ([u8; MSG_ID_LEN], oneshot::Sender<bool>)>>>,
}

impl Drop for InboundReceiptGuard {
    fn drop(&mut self) {
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&self.receipt_id);
    }
}

/// Processes a single inbound peer stream:
/// - Enforces per-peer and global rate limits (`InboundRateLimiter`).
/// - Diverts rate-limited or malformed/oversized streams into `DripTarpit`
///   (capped at `MAX_CONCURRENT_TARPITS`).
/// - Forwards valid `WireFrame::Data` frames to Bus 4 (`sync.rs`) and waits for
///   `Bus3Message::InboundDecision` via `ack_registry` before writing `WireFrame::Ack`.
///   Rejected frames close the stream without an ACK so senders never see a false `Delivered`.
#[allow(clippy::too_many_arguments)]
pub async fn process_inbound_peer_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer_destination: Option<String>,
    rate_allowed: bool,
    tarpit: &DripTarpit,
    header_timeout: Duration,
    ack_timeout: Duration,
    ack_registry: &InboundAckRegistry,
    bus4_tx: &mpsc::Sender<Bus4Message>,
) -> Result<InboundOutcome, TransportError> {
    if !rate_allowed {
        return divert_to_tarpit(stream, tarpit).await;
    }

    let read_res = tokio::time::timeout(header_timeout, read_wire_frame(stream)).await;
    let frame = match read_res {
        Ok(Ok(valid_frame)) => valid_frame,
        Ok(Err(
            TransportError::InvalidFrameMagic
            | TransportError::InvalidFrameKind(_)
            | TransportError::InvalidAckFrame
            | TransportError::FrameTooLarge(_),
        )) => {
            return divert_to_tarpit(stream, tarpit).await;
        }
        Ok(Err(other)) => return Err(other),
        Err(_) => return divert_to_tarpit(stream, tarpit).await,
    };

    match frame {
        WireFrame::Data { msg_id, ciphertext } => {
            let (receipt_id, decision_rx, _receipt_guard) = ack_registry.register(msg_id);
            emit_bus4(
                bus4_tx,
                TransportEvent::InboundCiphertext {
                    receipt_id,
                    peer_destination: peer_destination.clone(),
                    msg_id,
                    ciphertext,
                },
            )
            .await?;

            // Wait strictly for Bus 4 (`sync.rs`) to validate and store the frame before ACKing.
            let accepted = match tokio::time::timeout(ack_timeout, decision_rx).await {
                Ok(Ok(verdict)) => verdict,
                Ok(Err(_)) => false,
                Err(_) => return Err(TransportError::AckTimeout),
            };
            if !accepted {
                let _ = stream.shutdown().await;
                return Ok(InboundOutcome::RejectedBySync {
                    peer_destination,
                    msg_id,
                });
            }

            let ack = encode_wire_frame(&WireFrame::Ack { msg_id })?;
            tokio::time::timeout(header_timeout, async {
                stream.write_all(&ack).await?;
                stream.flush().await
            })
            .await
            .map_err(|_| TransportError::Timeout("writing inbound ACK frame"))??;

            Ok(InboundOutcome::Accepted {
                peer_destination,
                msg_id,
            })
        }
        WireFrame::Ack { msg_id } => {
            emit_bus4(
                bus4_tx,
                TransportEvent::PeerAcked {
                    msg_id,
                    destination: peer_destination.clone().unwrap_or_default(),
                },
            )
            .await?;

            Ok(InboundOutcome::AckReceived {
                peer_destination,
                msg_id,
            })
        }
    }
}

async fn divert_to_tarpit<W: AsyncWrite + Unpin>(
    stream: &mut W,
    tarpit: &DripTarpit,
) -> Result<InboundOutcome, TransportError> {
    match tarpit.drip_if_slot_available(stream, TARPIT_BANNER).await? {
        Some(dripped_bytes) => Ok(InboundOutcome::Tarpitted { dripped_bytes }),
        None => Ok(InboundOutcome::DroppedCapReached),
    }
}

async fn emit_bus4(
    bus4_tx: &mpsc::Sender<Bus4Message>,
    event: TransportEvent,
) -> Result<(), TransportError> {
    bus4_tx
        .send(Bus4Message::Transport(event))
        .await
        .map_err(|_| TransportError::Bus4Disconnected)
}

const MAX_CONCURRENT_OUTBOUND: usize = 32;

#[derive(Clone)]
struct TransportDispatchHandle {
    config: TransportConfig,
    session_id: String,
    bus4_tx: mpsc::Sender<Bus4Message>,
    frozen: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    has_session: Arc<AtomicBool>,
    ack_timeout: Duration,
    io_timeout: Duration,
    stream_connect_timeout: Duration,
    outbound_slots: Arc<Semaphore>,
}

impl TransportDispatchHandle {
    async fn dispatch_packet(&self, packet: &OpaquePacket) -> Result<(), TransportError> {
        if self.frozen.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
            return Err(TransportError::Frozen);
        }

        let route = resolve_route(
            &packet.destination,
            packet.route_override.as_deref(),
            self.config.fail_closed,
        )?;

        if matches!(route, RouteKind::I2pSam) && !self.has_session.load(Ordering::SeqCst) {
            let _ = emit_bus4(
                &self.bus4_tx,
                TransportEvent::DeliveryDeferred {
                    msg_id: packet.msg_id,
                    destination: packet.destination.clone(),
                    reason: TransportError::SessionNotActive.to_string(),
                },
            )
            .await;
            return Err(TransportError::SessionNotActive);
        }

        emit_bus4(
            &self.bus4_tx,
            TransportEvent::OutboundWaiting {
                msg_id: packet.msg_id,
                destination: packet.destination.clone(),
            },
        )
        .await?;

        let send_result = match route {
            RouteKind::I2pSam => {
                let driver = I2pSamDriver::new(&self.config, self.session_id.clone())?
                    .with_io_timeout(self.io_timeout)
                    .with_stream_connect_timeout(self.stream_connect_timeout);
                driver
                    .send_with_ack(
                        &packet.destination,
                        &packet.msg_id,
                        &packet.ciphertext_frame,
                        self.ack_timeout,
                    )
                    .await
            }
            RouteKind::TorSocks5 { proxy } => {
                let driver = Socks5OverlayDriver::new_tor(proxy, self.config.fail_closed)?
                    .with_io_timeout(self.io_timeout);
                driver
                    .send_with_ack(
                        &packet.destination,
                        &packet.msg_id,
                        &packet.ciphertext_frame,
                        self.ack_timeout,
                    )
                    .await
            }
            RouteKind::CustomSocks5 { proxy } => {
                let driver = Socks5OverlayDriver::new_custom(proxy, self.config.fail_closed)?
                    .with_io_timeout(self.io_timeout);
                driver
                    .send_with_ack(
                        &packet.destination,
                        &packet.msg_id,
                        &packet.ciphertext_frame,
                        self.ack_timeout,
                    )
                    .await
            }
        };

        match send_result {
            Ok(()) => {
                emit_bus4(
                    &self.bus4_tx,
                    TransportEvent::PeerAcked {
                        msg_id: packet.msg_id,
                        destination: packet.destination.clone(),
                    },
                )
                .await?;
                Ok(())
            }
            Err(err) => {
                let _ = emit_bus4(
                    &self.bus4_tx,
                    TransportEvent::DeliveryDeferred {
                        msg_id: packet.msg_id,
                        destination: packet.destination.clone(),
                        reason: err.to_string(),
                    },
                )
                .await;
                Err(err)
            }
        }
    }
}

/// Bus 3 — Isolated Transport & Routing coordinator.
/// Never communicates directly with Bus 2 (`db.rs`) or Bus 1 (`vault.rs`);
/// all delivery state transitions and inbound opaque frames flow through Bus 4 (`sync.rs`).
pub struct TransportRouter {
    config: TransportConfig,
    session_id: String,
    control_session: Option<SamControlSession<TcpStream>>,
    bus4_tx: mpsc::Sender<Bus4Message>,
    frozen: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    has_session: Arc<AtomicBool>,
    ack_timeout: Duration,
    header_timeout: Duration,
    io_timeout: Duration,
    stream_connect_timeout: Duration,
    tarpit: DripTarpit,
    limiter: Arc<Mutex<InboundRateLimiter>>,
    ack_registry: InboundAckRegistry,
    outbound_slots: Arc<Semaphore>,
}

impl TransportRouter {
    pub fn new(
        config: TransportConfig,
        session_id: impl Into<String>,
        bus4_tx: mpsc::Sender<Bus4Message>,
    ) -> Result<Self, TransportError> {
        let _ = parse_loopback_bridge(&config.sam_address, config.fail_closed)?;
        Ok(Self {
            config,
            session_id: sanitize_token(&session_id.into()),
            control_session: None,
            bus4_tx,
            frozen: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(AtomicBool::new(false)),
            has_session: Arc::new(AtomicBool::new(false)),
            ack_timeout: Duration::from_secs(ACK_TIMEOUT_SECS),
            header_timeout: Duration::from_secs(HEADER_READ_TIMEOUT_SECS),
            io_timeout: Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
            stream_connect_timeout: Duration::from_secs(STREAM_CONNECT_TIMEOUT_SECS),
            tarpit: DripTarpit::default(),
            limiter: Arc::new(Mutex::new(InboundRateLimiter::default())),
            ack_registry: InboundAckRegistry::new(),
            outbound_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_OUTBOUND)),
        })
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen.load(Ordering::SeqCst)
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    pub fn has_active_session(&self) -> bool {
        self.has_session.load(Ordering::SeqCst) && self.control_session.is_some()
    }

    pub fn session_active_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.has_session)
    }

    fn dispatch_handle(&self) -> TransportDispatchHandle {
        TransportDispatchHandle {
            config: self.config.clone(),
            session_id: self.session_id.clone(),
            bus4_tx: self.bus4_tx.clone(),
            frozen: Arc::clone(&self.frozen),
            shutdown: Arc::clone(&self.shutdown),
            has_session: Arc::clone(&self.has_session),
            ack_timeout: self.ack_timeout,
            io_timeout: self.io_timeout,
            stream_connect_timeout: self.stream_connect_timeout,
            outbound_slots: Arc::clone(&self.outbound_slots),
        }
    }

    /// Probes the persistent SAMv3 control socket without blocking.
    /// Drops `control_session` and returns `false` if the bridge closed or errored.
    pub fn check_control_session_alive(&mut self) -> bool {
        let Some(ref session) = self.control_session else {
            self.has_session.store(false, Ordering::SeqCst);
            return false;
        };
        let mut probe = [0u8; 1];
        match session.control_stream.get_ref().try_read(&mut probe) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => true,
            Ok(0) | Err(_) => {
                self.control_session = None;
                self.has_session.store(false, Ordering::SeqCst);
                false
            }
            Ok(_) => true,
        }
    }

    pub fn tarpit(&self) -> &DripTarpit {
        &self.tarpit
    }

    pub fn set_tarpit(&mut self, tarpit: DripTarpit) {
        self.tarpit = tarpit;
    }

    pub fn set_rate_limiter(&mut self, limiter: InboundRateLimiter) {
        self.limiter = Arc::new(Mutex::new(limiter));
    }

    pub fn set_ack_timeout(&mut self, timeout: Duration) {
        self.ack_timeout = timeout;
    }

    pub fn set_io_timeout(&mut self, timeout: Duration) {
        self.io_timeout = timeout;
    }

    pub fn set_stream_connect_timeout(&mut self, timeout: Duration) {
        self.stream_connect_timeout = timeout;
    }

    pub fn ack_registry(&self) -> &InboundAckRegistry {
        &self.ack_registry
    }

    /// Freezes all network egress/ingress immediately, rejects pending inbound ACKs,
    /// and drops any live SAMv3 session.
    pub fn freeze(&mut self) {
        self.frozen.store(true, Ordering::SeqCst);
        self.has_session.store(false, Ordering::SeqCst);
        self.control_session = None;
        self.ack_registry.reject_all();
    }

    /// Starts the persistent SAMv3 control session using Bus 1's dedicated transport
    /// destination material, zeroizes the material, and notifies Bus 4 of our public destination.
    pub async fn start_sam_session(
        &mut self,
        material: SamSessionMaterial,
    ) -> Result<String, TransportError> {
        if self.is_frozen() || self.is_shutdown() {
            return Err(TransportError::Frozen);
        }
        let driver = I2pSamDriver::new(&self.config, self.session_id.clone())?
            .with_io_timeout(self.io_timeout);
        let session = driver.open_control_session(material).await?;
        let local_dest = session.local_destination().to_owned();
        self.control_session = Some(session);
        self.has_session.store(true, Ordering::SeqCst);

        emit_bus4(
            &self.bus4_tx,
            TransportEvent::SessionReady {
                local_destination: local_dest.clone(),
            },
        )
        .await?;
        Ok(local_dest)
    }

    /// Accepts and handles one inbound `STREAM ACCEPT` peer connection over `127.0.0.1:7656`
    /// (opening zero local listening ports).
    pub async fn accept_one_sam_inbound(&mut self) -> Result<InboundOutcome, TransportError> {
        if self.is_frozen() || self.is_shutdown() {
            return Err(TransportError::Frozen);
        }
        if !self.has_active_session() {
            return Err(TransportError::SessionNotActive);
        }

        let driver = I2pSamDriver::new(&self.config, self.session_id.clone())?
            .with_io_timeout(self.io_timeout);
        let (peer_dest, mut stream) = driver.accept_inbound_stream().await?;
        let allowed = self
            .limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allow(Some(&peer_dest), Instant::now());

        process_inbound_peer_stream(
            &mut stream,
            Some(peer_dest),
            allowed,
            &self.tarpit,
            self.header_timeout,
            self.ack_timeout,
            &self.ack_registry,
            &self.bus4_tx,
        )
        .await
    }

    /// Spawns a background task that continuously accepts inbound SAMv3 streams and handles
    /// each one concurrently so simultaneous sends and receives never block each other.
    pub fn spawn_inbound_accept_loop(&self) -> tokio::task::JoinHandle<()> {
        let config = self.config.clone();
        let session_id = self.session_id.clone();
        let frozen = Arc::clone(&self.frozen);
        let shutdown = Arc::clone(&self.shutdown);
        let has_session = Arc::clone(&self.has_session);
        let limiter = Arc::clone(&self.limiter);
        let tarpit = self.tarpit.clone();
        let ack_registry = self.ack_registry.clone();
        let bus4_tx = self.bus4_tx.clone();
        let header_timeout = self.header_timeout;
        let ack_timeout = self.ack_timeout;
        let io_timeout = self.io_timeout;

        tokio::spawn(async move {
            while !frozen.load(Ordering::SeqCst) && !shutdown.load(Ordering::SeqCst) {
                if !has_session.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                let Ok(driver) = I2pSamDriver::new(&config, session_id.clone()) else {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let driver = driver.with_io_timeout(io_timeout);
                let Ok((peer_dest, mut stream)) = driver.accept_inbound_stream().await else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let allowed = limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .allow(Some(&peer_dest), Instant::now());
                let tarpit_clone = tarpit.clone();
                let ack_clone = ack_registry.clone();
                let bus4_clone = bus4_tx.clone();
                tokio::spawn(async move {
                    let _ = process_inbound_peer_stream(
                        &mut stream,
                        Some(peer_dest),
                        allowed,
                        &tarpit_clone,
                        header_timeout,
                        ack_timeout,
                        &ack_clone,
                        &bus4_clone,
                    )
                    .await;
                });
            }
        })
    }

    /// Dispatches an opaque packet over its resolved overlay driver, reporting
    /// `OutboundWaiting` before transit and `PeerAcked` only after an explicit
    /// application-level ACK frame matching `packet.msg_id` is received.
    pub async fn dispatch_packet(&self, packet: &OpaquePacket) -> Result<(), TransportError> {
        self.dispatch_handle().dispatch_packet(packet).await
    }

    /// Processes an inbound typed Bus 3 message.
    pub async fn handle_bus_message(&mut self, msg: Bus3Message) -> Result<(), TransportError> {
        match msg {
            Bus3Message::StatusRequest => {
                let _ = self.check_control_session_alive();
                Ok(())
            }
            Bus3Message::StartSession(material) => {
                let _ = self.start_sam_session(material).await?;
                Ok(())
            }
            Bus3Message::FreezeTransport => {
                self.freeze();
                Ok(())
            }
            Bus3Message::QueueOutbound(packet) => self.dispatch_packet(&packet).await,
            Bus3Message::InboundDecision {
                receipt_id,
                msg_id,
                accepted,
            } => {
                let _ = self.ack_registry.resolve(receipt_id, msg_id, accepted);
                Ok(())
            }
            Bus3Message::Shutdown => {
                self.freeze();
                self.shutdown.store(true, Ordering::SeqCst);
                Ok(())
            }
        }
    }

    /// Runs the Bus 3 message loop until `bus3_rx` closes or `Bus3Message::Shutdown` arrives.
    /// Outbound sends run concurrently on bounded Tokio tasks so an in-flight send never
    /// blocks `InboundDecision`, `FreezeTransport`, or `Shutdown`.
    pub async fn run(
        &mut self,
        mut bus3_rx: mpsc::Receiver<Bus3Message>,
    ) -> Result<(), TransportError> {
        let mut health_tick = tokio::time::interval(Duration::from_secs(5));
        health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                maybe_msg = bus3_rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        break;
                    };
                    match msg {
                        Bus3Message::QueueOutbound(packet) => {
                            let handle = self.dispatch_handle();
                            tokio::spawn(async move {
                                let Ok(_permit) = handle.outbound_slots.clone().acquire_owned().await
                                else {
                                    return;
                                };
                                let _ = handle.dispatch_packet(&packet).await;
                            });
                        }
                        other => {
                            let _ = self.handle_bus_message(other).await;
                            if self.is_shutdown() {
                                break;
                            }
                        }
                    }
                }
                _ = health_tick.tick() => {
                    if self.control_session.is_some() {
                        let _ = self.check_control_session_alive();
                    }
                }
            }
        }
        Ok(())
    }
}

fn sanitize_destination(raw: &str) -> Result<&str, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(TransportError::ClearnetDestinationBlocked(raw.to_owned()));
    }
    Ok(trimmed)
}

fn sanitize_token(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '~')
        .collect();
    if filtered.is_empty() {
        "oort0".to_owned()
    } else {
        filtered
    }
}

fn split_host_port(dest: &str) -> Result<(&str, u16), TransportError> {
    if dest.contains('[') || dest.contains(']') {
        return Err(TransportError::ClearnetDestinationBlocked(dest.to_owned()));
    }
    if let Some((host, port_str)) = dest.rsplit_once(':') {
        if host.contains(':') {
            return Err(TransportError::ClearnetDestinationBlocked(dest.to_owned()));
        }
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| TransportError::ClearnetDestinationBlocked(dest.to_owned()))?;
        return Ok((host, port));
    }
    Ok((dest, DEFAULT_VIRTUAL_PORT))
}

fn is_valid_host_chars(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_HOST_LEN
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn validate_overlay_host(host: &str, suffix: &str) -> Result<(), TransportError> {
    if !is_valid_host_chars(host)
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err(TransportError::ClearnetDestinationBlocked(host.to_owned()));
    }
    for label in host.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return Err(TransportError::ClearnetDestinationBlocked(host.to_owned()));
        }
    }
    let lower = host.to_ascii_lowercase();
    if lower.ends_with(suffix) && lower.len() > suffix.len() {
        Ok(())
    } else {
        Err(TransportError::ClearnetDestinationBlocked(host.to_owned()))
    }
}

async fn read_sam_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<String, TransportError> {
    let mut line = Vec::new();
    let mut limited = reader.take((SAM_LINE_CAP + 1) as u64);
    let read = limited.read_until(b'\n', &mut line).await?;
    if read == 0 {
        return Err(TransportError::SamProtocolError(
            "unexpected EOF from SAMv3 bridge".to_owned(),
        ));
    }
    if line.len() > SAM_LINE_CAP {
        return Err(TransportError::SamProtocolError(
            "SAMv3 reply exceeded line cap".to_owned(),
        ));
    }
    if !line.ends_with(b"\n") {
        return Err(TransportError::SamProtocolError(
            "truncated SAMv3 reply without newline".to_owned(),
        ));
    }
    let text = String::from_utf8(line)
        .map_err(|_| TransportError::SamProtocolError("non-UTF8 SAMv3 reply".to_owned()))?;
    Ok(text.trim().to_owned())
}

fn ensure_sam_reply(reply: &str, expected_prefix: &str) -> Result<(), TransportError> {
    if reply.starts_with(expected_prefix) && reply.split_whitespace().any(|tok| tok == "RESULT=OK")
    {
        Ok(())
    } else {
        Err(TransportError::SamProtocolError(reply.to_owned()))
    }
}

fn extract_sam_kv(reply: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    reply
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix(&prefix).map(str::to_owned))
}

/// Converts a full I2P SAMv3 Base64 Destination (516+ chars in I2P's `A-Za-z0-9-~` alphabet,
/// decoding to 387..=4096 bytes) into its canonical lowercase `<52-char>.b32.i2p` address.
///
/// The I2P network defines `.b32.i2p` as `lowercase_base32_nopad(SHA-256(raw_destination)) + ".b32.i2p"`.
pub fn i2p_destination_to_b32(base64_dest: &str) -> Result<String, TransportError> {
    let raw = decode_i2p_base64(base64_dest)?;
    if !(MIN_I2P_DESTINATION_BYTES..=MAX_I2P_DESTINATION_BYTES).contains(&raw.len()) {
        return Err(TransportError::SamProtocolError(
            "invalid I2P destination length".to_owned(),
        ));
    }
    let digest = i2p_addr_sha256(&raw);
    let mut b32 = encode_rfc4648_base32_lower_nopad(&digest);
    b32.push_str(".b32.i2p");
    Ok(b32)
}

/// Strictly decodes I2P's modified Base64 alphabet (`A-Z`, `a-z`, `0-9`, `-`, `~`, `=` padding).
/// Rejects standard `+`/`/`, whitespace, invalid padding positions, and non-zero trailing pad bits.
fn decode_i2p_base64(input: &str) -> Result<Vec<u8>, TransportError> {
    let max_b64_len = MAX_I2P_DESTINATION_BYTES.div_ceil(3) * 4;
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > max_b64_len || !bytes.len().is_multiple_of(4) {
        return Err(TransportError::SamProtocolError(
            "invalid I2P Base64 destination length".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let last_chunk_start = bytes.len() - 4;
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx * 4 == last_chunk_start;
        let b0 = chunk[0];
        let b1 = chunk[1];
        let b2 = chunk[2];
        let b3 = chunk[3];

        if b0 == b'=' || b1 == b'=' {
            return Err(TransportError::SamProtocolError(
                "invalid I2P Base64 padding".to_owned(),
            ));
        }

        let v0 = i2p_base64_value(b0)?;
        let v1 = i2p_base64_value(b1)?;

        match (b2, b3) {
            (b'=', b'=') => {
                if !is_last || (v1 & 0x0F) != 0 {
                    return Err(TransportError::SamProtocolError(
                        "non-canonical I2P Base64 padding".to_owned(),
                    ));
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            (b'=', _) => {
                return Err(TransportError::SamProtocolError(
                    "invalid I2P Base64 padding".to_owned(),
                ));
            }
            (_, b'=') => {
                if !is_last {
                    return Err(TransportError::SamProtocolError(
                        "invalid I2P Base64 padding".to_owned(),
                    ));
                }
                let v2 = i2p_base64_value(b2)?;
                if (v2 & 0x03) != 0 {
                    return Err(TransportError::SamProtocolError(
                        "non-canonical I2P Base64 padding".to_owned(),
                    ));
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            _ => {
                let v2 = i2p_base64_value(b2)?;
                let v3 = i2p_base64_value(b3)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
        }
    }

    Ok(out)
}

fn i2p_base64_value(byte: u8) -> Result<u8, TransportError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'~' => Ok(63),
        _ => Err(TransportError::SamProtocolError(
            "invalid character in I2P Base64 destination".to_owned(),
        )),
    }
}

/// Strictly for external I2P `.b32.i2p` wire-address derivation per the I2P addressing
/// specification (`base32(SHA-256(raw_destination)) + ".b32.i2p"`).
/// Never use this helper for Oort cryptography (which uses BLAKE3, Argon2id,
/// ChaCha20-Poly1305, Ristretto255, and X25519 exclusively).
fn i2p_addr_sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = u64::try_from(data.len()).unwrap_or(0).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn encode_rfc4648_base32_lower_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    const TEST_LOCAL_B32: &str = "yzgongppzb5b7ebl7sduz2m5vrhnhrnvr7wr3fdoz3xxr75mdvua.b32.i2p";
    const TEST_PEER_B32: &str = "cfb4vdrvuxoh4ys46adm7oc63ypphxcupfzgzzxg3zitvx7iuiiq.b32.i2p";
    const TEST_MIN_B32: &str = "gnfaqaobm4pb2nppy3k54yhopqoi56i5mgzkvkygchbc4y74ompa.b32.i2p";

    fn test_local_dest_bytes() -> Vec<u8> {
        (0..391).map(|i| ((i * 37 + 0xFB) & 0xFF) as u8).collect()
    }

    fn test_peer_dest_bytes() -> Vec<u8> {
        (0..391).map(|i| ((i * 53 + 0xCE) & 0xFF) as u8).collect()
    }

    fn test_min_dest_bytes() -> Vec<u8> {
        (0..387).map(|i| ((i * 19 + 0xFF) & 0xFF) as u8).collect()
    }

    fn encode_test_i2p_base64(raw: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~";
        let mut out = String::with_capacity(raw.len().div_ceil(3) * 4);
        for chunk in raw.chunks(3) {
            let b0 = chunk[0];
            let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
            out.push(ALPHABET[usize::from(b0 >> 2)] as char);
            out.push(ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[usize::from(b2 & 0x3F)] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn fail_closed_blocks_clearnet_and_non_loopback_bridges() {
        assert!(parse_loopback_bridge("127.0.0.1:7656", true).is_ok());
        assert!(parse_loopback_bridge("[::1]:7656", true).is_ok());
        assert!(matches!(
            parse_loopback_bridge("192.168.1.10:7656", true),
            Err(TransportError::NonLoopbackBridge(_))
        ));
        assert!(matches!(
            parse_loopback_bridge("sam.example.com:7656", true),
            Err(TransportError::NonLoopbackBridge(_))
        ));

        assert_eq!(
            resolve_route("peeraddress.b32.i2p", None, true),
            Ok(RouteKind::I2pSam)
        );
        assert!(matches!(
            resolve_route("example.com", None, true),
            Err(TransportError::ClearnetDestinationBlocked(_))
        ));
        assert!(matches!(
            resolve_route("8.8.8.8:443", None, true),
            Err(TransportError::ClearnetDestinationBlocked(_))
        ));
        assert!(matches!(
            resolve_route("peeraddress.b32.i2p", Some("tor"), true),
            Err(TransportError::RouteDestinationMismatch)
        ));
        assert!(resolve_route("v3hiddenserviceaddress.onion", Some("tor"), true).is_ok());
    }

    #[test]
    fn session_material_redacts_debug_and_zeroizes_after_session_cmd() {
        let mut mat =
            SamSessionMaterial::from_sam_base64("DedicatedSamDestKeyBase64~-==").expect("valid");
        assert_eq!(format!("{mat:?}"), "SamSessionMaterial([REDACTED])");

        let cfg = TransportConfig::default();
        let driver = I2pSamDriver::new(&cfg, "oortsess1").expect("driver");
        let cmd = driver
            .build_session_create_bytes(&mut mat)
            .expect("build session create");
        let cmd_str = std::str::from_utf8(&cmd).expect("utf8");
        assert!(cmd_str.contains("DESTINATION=DedicatedSamDestKeyBase64~-=="));
        assert!(!cmd_str.contains("SIGNATURE_TYPE=7"));
        assert!(cmd_str.contains("inbound.length=2"));
        assert!(cmd_str.contains("outbound.length=2"));
        assert!(mat.bytes.is_empty());

        let mut transient = SamSessionMaterial::from_sam_base64("TRANSIENT").expect("transient");
        let t_cmd = driver
            .build_session_create_bytes(&mut transient)
            .expect("build transient session create");
        let t_str = std::str::from_utf8(&t_cmd).expect("utf8");
        assert!(t_str.contains("DESTINATION=TRANSIENT"));
        assert!(t_str.contains("SIGNATURE_TYPE=7"));
    }

    #[tokio::test]
    async fn samv3_session_outbound_explicit_ack_and_bus4_routing() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock sam");
        let addr = listener.local_addr().expect("local addr");
        let expected_id = [0x5Au8; 32];
        let local_b64 = encode_test_i2p_base64(&test_local_dest_bytes());
        let peer_b64 = encode_test_i2p_base64(&[0x42u8; 391]);
        let peer_b32 = i2p_destination_to_b32(&peer_b64).expect("peer b32");
        let peer_b32_srv = peer_b32.clone();
        let peer_b64_srv = peer_b64.clone();

        let server = tokio::spawn(async move {
            // 1. Control socket: HELLO + SESSION CREATE + NAMING LOOKUP NAME=ME
            let (mut ctrl, _) = listener.accept().await.expect("accept ctrl");
            let mut ctrl_reader = BufReader::new(&mut ctrl);
            let mut line = String::new();
            ctrl_reader.read_line(&mut line).await.expect("ctrl hello");
            ctrl_reader
                .get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n")
                .await
                .expect("hello ok");

            line.clear();
            ctrl_reader
                .read_line(&mut line)
                .await
                .expect("session create");
            assert!(
                line.contains("SESSION CREATE STYLE=STREAM ID=oorttest DESTINATION=SamKeyBlob")
            );
            ctrl_reader
                .get_mut()
                .write_all(b"SESSION STATUS RESULT=OK DESTINATION=SamKeyBlob\n")
                .await
                .expect("session ok");

            line.clear();
            ctrl_reader
                .read_line(&mut line)
                .await
                .expect("naming lookup");
            assert_eq!(line, "NAMING LOOKUP NAME=ME\n");
            let naming_reply = format!("NAMING REPLY RESULT=OK NAME=ME VALUE={local_b64}\n");
            ctrl_reader
                .get_mut()
                .write_all(naming_reply.as_bytes())
                .await
                .expect("naming ok");

            // 2. Outbound NAMING LOOKUP + STREAM CONNECT socket + explicit WireFrame::Ack
            let (mut out_sock, _) = listener.accept().await.expect("accept outbound");
            let mut out_reader = BufReader::new(&mut out_sock);
            line.clear();
            out_reader.read_line(&mut line).await.expect("out hello");
            out_reader
                .get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n")
                .await
                .expect("out hello ok");

            line.clear();
            out_reader
                .read_line(&mut line)
                .await
                .expect("out naming lookup");
            assert_eq!(line, format!("NAMING LOOKUP NAME={peer_b32_srv}\n"));
            let peer_naming_reply =
                format!("NAMING REPLY RESULT=OK NAME={peer_b32_srv} VALUE={peer_b64_srv}\n");
            out_reader
                .get_mut()
                .write_all(peer_naming_reply.as_bytes())
                .await
                .expect("peer naming ok");

            line.clear();
            out_reader.read_line(&mut line).await.expect("out connect");
            assert!(line.starts_with(&format!(
                "STREAM CONNECT ID=oorttest DESTINATION={peer_b64_srv} "
            )));
            out_reader
                .get_mut()
                .write_all(b"STREAM STATUS RESULT=OK\n")
                .await
                .expect("stream ok");

            let frame = read_wire_frame(&mut out_reader).await.expect("read data");
            let ack = encode_wire_frame(&WireFrame::Ack {
                msg_id: expected_id,
            })
            .expect("encode ack");
            out_reader
                .get_mut()
                .write_all(&ack)
                .await
                .expect("write ack");
            out_reader.get_mut().flush().await.expect("flush ack");

            // Keep control socket alive until outbound finishes.
            let _ = ctrl_reader;
            frame
        });

        let cfg = TransportConfig {
            fail_closed: true,
            sam_address: addr.to_string(),
            tunnel_hops: 2,
        };
        let (bus4_tx, mut bus4_rx) = mpsc::channel(16);
        let mut router = TransportRouter::new(cfg, "oorttest", bus4_tx).expect("router");

        let mat = SamSessionMaterial::from_sam_base64("SamKeyBlob").expect("material");
        router
            .handle_bus_message(Bus3Message::StartSession(mat))
            .await
            .expect("start session");
        assert!(router.has_active_session());

        let packet = OpaquePacket {
            msg_id: expected_id,
            destination: peer_b32.clone(),
            route_override: None,
            ciphertext_frame: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        router
            .handle_bus_message(Bus3Message::QueueOutbound(packet.clone()))
            .await
            .expect("send with ack");

        let received = server.await.expect("join mock sam");
        assert_eq!(
            received,
            WireFrame::Data {
                msg_id: expected_id,
                ciphertext: vec![0xDE, 0xAD, 0xBE, 0xEF],
            }
        );

        // Verify Bus 4 received SessionReady -> OutboundWaiting -> PeerAcked in order.
        assert_eq!(
            bus4_rx.try_recv().ok(),
            Some(Bus4Message::Transport(TransportEvent::SessionReady {
                local_destination: TEST_LOCAL_B32.to_owned(),
            }))
        );
        assert_eq!(
            bus4_rx.try_recv().ok(),
            Some(Bus4Message::Transport(TransportEvent::OutboundWaiting {
                msg_id: expected_id,
                destination: peer_b32.clone(),
            }))
        );
        assert_eq!(
            bus4_rx.try_recv().ok(),
            Some(Bus4Message::Transport(TransportEvent::PeerAcked {
                msg_id: expected_id,
                destination: peer_b32,
            }))
        );

        router
            .handle_bus_message(Bus3Message::FreezeTransport)
            .await
            .expect("freeze");
        assert!(router.is_frozen());
        assert!(!router.has_active_session());
        assert_eq!(
            router.dispatch_packet(&packet).await,
            Err(TransportError::Frozen)
        );
    }

    #[tokio::test]
    async fn stream_accept_inbound_acks_valid_frames_and_tarpits_abuse() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let inbound_id = [0x33u8; 32];
        let peer_b64 = encode_test_i2p_base64(&test_peer_dest_bytes());

        let sam_mock = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept worker");
            let mut reader = BufReader::new(&mut sock);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("hello");
            reader
                .get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n")
                .await
                .expect("hello ok");

            line.clear();
            reader.read_line(&mut line).await.expect("stream accept");
            assert_eq!(line, "STREAM ACCEPT ID=oortin SILENT=false\n");
            let banner = format!("STREAM STATUS RESULT=OK\n{peer_b64} FROM_PORT=4096 TO_PORT=0\n");
            reader
                .get_mut()
                .write_all(banner.as_bytes())
                .await
                .expect("accept banner");

            let data = encode_wire_frame(&WireFrame::Data {
                msg_id: inbound_id,
                ciphertext: vec![9, 8, 7],
            })
            .expect("encode inbound");
            reader
                .get_mut()
                .write_all(&data)
                .await
                .expect("write inbound");
            reader.get_mut().flush().await.expect("flush inbound");

            // Bus 3 must write an explicit application-level ACK back on the same stream.
            read_wire_frame(&mut reader).await.expect("read ack")
        });

        let cfg = TransportConfig {
            fail_closed: true,
            sam_address: addr.to_string(),
            tunnel_hops: 2,
        };
        let driver = I2pSamDriver::new(&cfg, "oortin").expect("driver");
        let (peer_dest, mut stream) = driver.accept_inbound_stream().await.expect("accept");
        assert_eq!(peer_dest, TEST_PEER_B32);

        let (bus4_tx, mut bus4_rx) = mpsc::channel(8);
        let tarpit = DripTarpit::new(Duration::from_millis(1), 3, 1);
        let ack_registry = InboundAckRegistry::new();
        let bus4_tx_task = bus4_tx.clone();
        let tarpit_task = tarpit.clone();
        let reg_task = ack_registry.clone();
        let peer_dest_task = peer_dest.clone();

        let accept_task = tokio::spawn(async move {
            process_inbound_peer_stream(
                &mut stream,
                Some(peer_dest_task),
                true,
                &tarpit_task,
                Duration::from_secs(2),
                Duration::from_secs(2),
                &reg_task,
                &bus4_tx_task,
            )
            .await
        });

        // Bus 4 receives InboundCiphertext with a non-zero receipt_id before any ACK is written.
        let (receipt_id, peer_got, msg_got, ct_got) =
            match bus4_rx.recv().await.expect("bus4 event") {
                Bus4Message::Transport(TransportEvent::InboundCiphertext {
                    receipt_id,
                    peer_destination,
                    msg_id,
                    ciphertext,
                }) => (receipt_id, peer_destination, msg_id, ciphertext),
                other => panic!("unexpected bus4 event: {other:?}"),
            };
        assert_ne!(receipt_id, 0);
        assert_eq!(peer_got, Some(TEST_PEER_B32.to_owned()));
        assert_eq!(msg_got, inbound_id);
        assert_eq!(ct_got, vec![9, 8, 7]);
        assert!(ack_registry.resolve(receipt_id, msg_got, true));

        let outcome = accept_task
            .await
            .expect("join accept task")
            .expect("process valid inbound");

        assert_eq!(
            outcome,
            InboundOutcome::Accepted {
                peer_destination: Some(TEST_PEER_B32.to_owned()),
                msg_id: inbound_id,
            }
        );
        assert_eq!(
            sam_mock.await.expect("join mock"),
            WireFrame::Ack { msg_id: inbound_id }
        );

        // Malformed magic triggers drip tarpit.
        let (mut spam_client, mut spam_server) = tokio::io::duplex(64);
        spam_client
            .write_all(b"HTTP/1.1 GET /\r\n")
            .await
            .expect("write garbage");
        let tarpitted = process_inbound_peer_stream(
            &mut spam_server,
            Some("scanner.b32.i2p".to_owned()),
            true,
            &tarpit,
            Duration::from_secs(1),
            Duration::from_secs(1),
            &ack_registry,
            &bus4_tx,
        )
        .await
        .expect("tarpit garbage");
        assert_eq!(tarpitted, InboundOutcome::Tarpitted { dripped_bytes: 3 });

        // Rate-limit breach also diverts to tarpit, and cap saturation drops cleanly.
        let mut limiter = InboundRateLimiter::new(Duration::from_secs(60), 1, 4);
        let now = Instant::now();
        assert!(limiter.allow(Some("flood.b32.i2p"), now));
        assert!(!limiter.allow(Some("flood.b32.i2p"), now));

        let capped_tarpit = DripTarpit::new(Duration::from_millis(50), 4, 1);
        let _held = capped_tarpit.slots.try_acquire().expect("hold only slot");
        let (mut _c2, mut s2) = tokio::io::duplex(32);
        let dropped = process_inbound_peer_stream(
            &mut s2,
            Some("flood.b32.i2p".to_owned()),
            false,
            &capped_tarpit,
            Duration::from_secs(1),
            Duration::from_secs(1),
            &ack_registry,
            &bus4_tx,
        )
        .await
        .expect("cap drop");
        assert_eq!(dropped, InboundOutcome::DroppedCapReached);
    }

    #[tokio::test]
    async fn socks5h_requires_explicit_ack_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind socks");
        let addr = listener.local_addr().expect("socks addr");
        let msg_id = [0x91u8; 32];

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept socks");
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.expect("greet");
            sock.write_all(&[0x05, 0x00]).await.expect("greet ok");

            let mut head = [0u8; 5];
            sock.read_exact(&mut head).await.expect("req head");
            assert_eq!(&head[0..4], &[0x05, 0x01, 0x00, 0x03]);
            let host_len = usize::from(head[4]);
            let mut rest = vec![0u8; host_len + 2];
            sock.read_exact(&mut rest).await.expect("req rest");

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1D, 0xE2])
                .await
                .expect("connect ok");

            let frame = read_wire_frame(&mut sock).await.expect("frame");
            let ack = encode_wire_frame(&WireFrame::Ack { msg_id }).expect("ack");
            sock.write_all(&ack).await.expect("write ack");
            sock.flush().await.expect("flush ack");
            frame
        });

        let driver = Socks5OverlayDriver::new_tor(addr, true).expect("tor driver");
        driver
            .send_with_ack(
                "peerhiddenservice.onion:7650",
                &msg_id,
                &[1, 2, 3, 4],
                Duration::from_secs(2),
            )
            .await
            .expect("send over socks5h with ack");
        assert_eq!(
            server.await.expect("join socks"),
            WireFrame::Data {
                msg_id,
                ciphertext: vec![1, 2, 3, 4],
            }
        );
    }

    #[test]
    fn resolve_route_rejects_bare_suffixes_zero_port_bad_chars_and_ipv6_brackets() {
        for bad in [
            ".b32.i2p",
            "b32.i2p",
            ".i2p",
            "peer.b32.i2p:0",
            "foo=bar.b32.i2p",
            "peer..b32.i2p",
            "-peer.b32.i2p",
            "[::1]:7650",
        ] {
            assert!(
                matches!(
                    resolve_route(bad, None, true),
                    Err(TransportError::ClearnetDestinationBlocked(_))
                ),
                "expected {bad:?} to be blocked"
            );
        }

        assert!(matches!(
            resolve_route(".onion", Some("tor"), true),
            Err(TransportError::ClearnetDestinationBlocked(_))
        ));
        assert!(matches!(
            resolve_route("onion.onion:0", Some("tor"), true),
            Err(TransportError::ClearnetDestinationBlocked(_))
        ));
    }

    #[tokio::test]
    async fn empty_data_frame_is_rejected_and_tarpitted() {
        let msg_id = [0x44u8; 32];
        assert_eq!(
            encode_wire_frame(&WireFrame::Data {
                msg_id,
                ciphertext: Vec::new(),
            }),
            Err(TransportError::InvalidFrameMagic)
        );

        let mut raw = Vec::new();
        raw.extend_from_slice(&FRAME_MAGIC);
        raw.push(FRAME_KIND_DATA);
        raw.extend_from_slice(&(MSG_ID_LEN as u32).to_be_bytes());
        raw.extend_from_slice(&msg_id);

        let mut slice = raw.as_slice();
        assert_eq!(
            read_wire_frame(&mut slice).await,
            Err(TransportError::InvalidFrameMagic)
        );

        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&raw).await.expect("write empty frame");
        let (bus4_tx, mut bus4_rx) = mpsc::channel(4);
        let tarpit = DripTarpit::new(Duration::from_millis(1), 2, 1);
        let ack_registry = InboundAckRegistry::new();
        let outcome = process_inbound_peer_stream(
            &mut server,
            Some("empty.b32.i2p".to_owned()),
            true,
            &tarpit,
            Duration::from_secs(1),
            Duration::from_secs(1),
            &ack_registry,
            &bus4_tx,
        )
        .await
        .expect("divert empty frame");
        assert_eq!(outcome, InboundOutcome::Tarpitted { dripped_bytes: 2 });
        assert!(bus4_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn inbound_does_not_ack_when_bus4_is_disconnected() {
        let msg_id = [0x55u8; 32];
        let (mut client, mut server) = tokio::io::duplex(128);
        let frame = encode_wire_frame(&WireFrame::Data {
            msg_id,
            ciphertext: vec![1, 2, 3],
        })
        .expect("encode frame");
        client.write_all(&frame).await.expect("write frame");
        client.shutdown().await.expect("shutdown client write half");

        let (bus4_tx, bus4_rx) = mpsc::channel(1);
        drop(bus4_rx);

        let tarpit = DripTarpit::new(Duration::from_millis(1), 2, 1);
        let ack_registry = InboundAckRegistry::new();
        let res = process_inbound_peer_stream(
            &mut server,
            Some("peer.b32.i2p".to_owned()),
            true,
            &tarpit,
            Duration::from_secs(1),
            Duration::from_secs(1),
            &ack_registry,
            &bus4_tx,
        )
        .await;
        assert_eq!(res, Err(TransportError::Bus4Disconnected));
        assert_eq!(ack_registry.pending_count(), 0);
        drop(server);

        let mut ack_buf = Vec::new();
        client.read_to_end(&mut ack_buf).await.expect("read eof");
        assert!(ack_buf.is_empty(), "must not send ACK if Bus 4 failed");
    }

    #[tokio::test]
    async fn tarpit_releases_slot_when_write_times_out() {
        let (client, mut server) = tokio::io::duplex(1);
        // Fill the 1-byte duplex buffer so the next write blocks until timeout.
        server.write_all(&[0xAA]).await.expect("fill buffer");

        let tarpit = DripTarpit::new(Duration::from_millis(1), 4, 1)
            .with_write_timeout(Duration::from_millis(30));
        let res = tarpit
            .drip_if_slot_available(&mut server, TARPIT_BANNER)
            .await;
        assert_eq!(res, Err(TransportError::TarpitExhausted));
        assert_eq!(tarpit.available_slots(), 1);
        drop(client);
    }

    #[test]
    fn rate_limiter_prunes_on_reject_and_enforces_peer_cap() {
        let mut limiter =
            InboundRateLimiter::new(Duration::from_secs(10), 2, 10).with_max_tracked_peers(2);
        let t0 = Instant::now();

        assert!(limiter.allow(Some("a.b32.i2p"), t0));
        assert!(limiter.allow(Some("b.b32.i2p"), t0));
        assert_eq!(limiter.tracked_peer_count(), 2);

        // New third distinct peer rejected at cap.
        assert!(!limiter.allow(Some("c.b32.i2p"), t0));
        assert_eq!(limiter.tracked_peer_count(), 2);

        // After window expires, stale entries are pruned before checking cap.
        let t1 = t0 + Duration::from_secs(11);
        assert!(limiter.allow(Some("c.b32.i2p"), t1));
        assert_eq!(limiter.tracked_peer_count(), 1);
    }

    #[tokio::test]
    async fn create_session_fails_closed_on_missing_naming_value_and_truncated_line() {
        let cfg = TransportConfig::default();
        let driver = I2pSamDriver::new(&cfg, "oortstrict").expect("driver");

        // 1. NAMING REPLY missing VALUE= must fail closed.
        let (mut client, server) = tokio::io::duplex(256);
        let mock = tokio::spawn(async move {
            let mut reader = BufReader::new(&mut client);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("hello");
            reader
                .get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n")
                .await
                .unwrap();
            line.clear();
            reader.read_line(&mut line).await.expect("create");
            reader
                .get_mut()
                .write_all(b"SESSION STATUS RESULT=OK DESTINATION=Key\n")
                .await
                .unwrap();
            line.clear();
            reader.read_line(&mut line).await.expect("naming");
            reader
                .get_mut()
                .write_all(b"NAMING REPLY RESULT=OK NAME=ME\n")
                .await
                .unwrap();
        });
        let mat = SamSessionMaterial::from_sam_base64("Key").expect("mat");
        let res = driver.create_session_on_stream(server, mat).await;
        mock.await.unwrap();
        assert!(matches!(res, Err(TransportError::SamProtocolError(_))));

        // 2. Truncated line without trailing newline must fail closed.
        let (mut client2, server2) = tokio::io::duplex(256);
        let mock2 = tokio::spawn(async move {
            let mut reader = BufReader::new(&mut client2);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("hello");
            reader
                .get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.3")
                .await
                .unwrap();
            let _ = reader.get_mut().shutdown().await;
        });
        let mat2 = SamSessionMaterial::from_sam_base64("Key").expect("mat2");
        let res2 = driver.create_session_on_stream(server2, mat2).await;
        mock2.await.unwrap();
        assert!(matches!(res2, Err(TransportError::SamProtocolError(_))));
    }

    #[tokio::test]
    async fn dispatch_i2p_without_session_returns_error_without_emitting_waiting() {
        let cfg = TransportConfig::default();
        let (bus4_tx, mut bus4_rx) = mpsc::channel(4);
        let router = TransportRouter::new(cfg, "oortnosess", bus4_tx).expect("router");
        let packet = OpaquePacket {
            msg_id: [0x12u8; 32],
            destination: "friend.b32.i2p".to_owned(),
            route_override: None,
            ciphertext_frame: vec![1, 2, 3],
        };
        assert_eq!(
            router.dispatch_packet(&packet).await,
            Err(TransportError::SessionNotActive)
        );
        assert!(matches!(
            bus4_rx.try_recv(),
            Ok(Bus4Message::Transport(TransportEvent::DeliveryDeferred {
                msg_id,
                destination,
                ..
            })) if msg_id == [0x12u8; 32] && destination == "friend.b32.i2p"
        ));
        assert!(bus4_rx.try_recv().is_err());
    }

    #[test]
    fn i2p_destination_to_b32_matches_spec_and_rejects_malformed_inputs() {
        fn to_hex(bytes: &[u8]) -> String {
            let mut s = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                s.push_str(&format!("{b:02x}"));
            }
            s
        }

        assert_eq!(
            to_hex(&i2p_addr_sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&i2p_addr_sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let local_b64 = encode_test_i2p_base64(&test_local_dest_bytes());
        let peer_b64 = encode_test_i2p_base64(&test_peer_dest_bytes());
        let min_b64 = encode_test_i2p_base64(&test_min_dest_bytes());

        for (encoded, expected) in [
            (&local_b64, TEST_LOCAL_B32),
            (&peer_b64, TEST_PEER_B32),
            (&min_b64, TEST_MIN_B32),
        ] {
            assert!(encoded.contains('-') && encoded.contains('~'));
            let converted = i2p_destination_to_b32(encoded).expect("valid destination");
            assert_eq!(converted.len(), 60);
            assert_eq!(converted, expected);
        }

        // Short `.b32.i2p` strings and empty strings must fail closed.
        for bad in ["", "peerfriend.b32.i2p", "AAAA"] {
            assert!(matches!(
                i2p_destination_to_b32(bad),
                Err(TransportError::SamProtocolError(_))
            ));
        }

        // Standard Base64 `+` and `/` must be rejected.
        let with_plus = local_b64.replacen('-', "+", 1);
        let with_slash = local_b64.replacen('~', "/", 1);
        assert!(matches!(
            i2p_destination_to_b32(&with_plus),
            Err(TransportError::SamProtocolError(_))
        ));
        assert!(matches!(
            i2p_destination_to_b32(&with_slash),
            Err(TransportError::SamProtocolError(_))
        ));

        // Length bounds (< 387 bytes and > 4096 bytes) must fail closed.
        let too_short = encode_test_i2p_base64(&vec![0x42u8; 386]);
        let too_long = encode_test_i2p_base64(&vec![0x42u8; 4_097]);
        assert!(matches!(
            i2p_destination_to_b32(&too_short),
            Err(TransportError::SamProtocolError(_))
        ));
        assert!(matches!(
            i2p_destination_to_b32(&too_long),
            Err(TransportError::SamProtocolError(_))
        ));

        // Length not divisible by 4 must fail closed.
        let unaligned = &local_b64[..local_b64.len() - 1];
        assert!(matches!(
            i2p_destination_to_b32(unaligned),
            Err(TransportError::SamProtocolError(_))
        ));

        // Non-canonical trailing pad bits in final `XX==` quartet must fail closed.
        assert!(local_b64.ends_with("=="));
        let mut non_canonical = local_b64.clone().into_bytes();
        let pad_idx = non_canonical.len() - 3;
        let orig_val = i2p_base64_value(non_canonical[pad_idx]).expect("valid b64 char");
        let flipped_val = orig_val ^ 0x01;
        let b64_alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~";
        non_canonical[pad_idx] = b64_alphabet[usize::from(flipped_val)];
        let non_canonical_str = String::from_utf8(non_canonical).expect("ascii");
        assert!(matches!(
            i2p_destination_to_b32(&non_canonical_str),
            Err(TransportError::SamProtocolError(_))
        ));
    }

    #[tokio::test]
    async fn stream_accept_full_i2p_destination_matches_sync_engine_b32_lookup() {
        use crate::bus::Bus2Message;
        use crate::sync::{
            PeerEndpoint, SyncEngine, SyncError, SyncWirePacket, compute_message_id,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let peer_b64 = encode_test_i2p_base64(&test_peer_dest_bytes());
        let timestamp = 1_700_000_000i64;
        let nonce = [0x22u8; 12];
        let ciphertext = vec![0xAA, 0xBB, 0xCC, 0xDD];
        let wire_payload = SyncWirePacket::EncryptedMessage {
            conversation_id: "dm-peer".to_owned(),
            timestamp,
            nonce,
            ciphertext: ciphertext.clone(),
        }
        .encode()
        .expect("encode sync packet");
        let msg_id = compute_message_id("dm-peer", timestamp, &nonce, &ciphertext);

        let wire_payload_mock = wire_payload.clone();
        let sam_mock = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept worker");
            let mut reader = BufReader::new(&mut sock);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("hello");
            reader
                .get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n")
                .await
                .expect("hello ok");
            line.clear();
            reader.read_line(&mut line).await.expect("stream accept");
            let banner = format!("STREAM STATUS RESULT=OK\n{peer_b64} FROM_PORT=12345 TO_PORT=0\n");
            reader
                .get_mut()
                .write_all(banner.as_bytes())
                .await
                .expect("banner");
            let data = encode_wire_frame(&WireFrame::Data {
                msg_id,
                ciphertext: wire_payload_mock,
            })
            .expect("encode data");
            reader.get_mut().write_all(&data).await.expect("write data");
            reader.get_mut().flush().await.expect("flush data");
            read_wire_frame(&mut reader).await.expect("read ack")
        });

        let cfg = TransportConfig {
            fail_closed: true,
            sam_address: addr.to_string(),
            tunnel_hops: 2,
        };
        let driver = I2pSamDriver::new(&cfg, "oortxbus").expect("driver");
        let (peer_dest, mut stream) = driver.accept_inbound_stream().await.expect("accept");
        assert_eq!(peer_dest, TEST_PEER_B32);

        let (bus4_tx, mut bus4_rx) = mpsc::channel(8);
        let (bus2_tx, mut bus2_rx) = mpsc::channel(8);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(8);
        let mut sync = SyncEngine::new(bus2_tx, bus3_tx);
        sync.set_clock_secs(1_700_000_010);
        sync.set_conversation_peers(
            "dm-peer",
            [PeerEndpoint {
                destination: TEST_PEER_B32.to_owned(),
                signing_public: [1u8; 32],
                x25519_public: [2u8; 32],
                route_override: None,
            }],
        );

        let tarpit = DripTarpit::new(Duration::from_millis(1), 2, 1);
        let ack_registry = InboundAckRegistry::new();
        let reg_task = ack_registry.clone();
        let accept_task = tokio::spawn(async move {
            process_inbound_peer_stream(
                &mut stream,
                Some(peer_dest),
                true,
                &tarpit,
                Duration::from_secs(2),
                Duration::from_secs(2),
                &reg_task,
                &bus4_tx,
            )
            .await
        });

        let inbound_bus4 = bus4_rx.recv().await.expect("bus4 event");
        sync.handle_bus_message(inbound_bus4)
            .await
            .expect("sync accepts real I2P sender mapped to b32");

        // Route Bus 4's InboundDecision back into Bus 3's receipt registry.
        match bus3_rx.recv().await.expect("bus3 decision") {
            Bus3Message::InboundDecision {
                receipt_id,
                msg_id: got_id,
                accepted,
            } => {
                assert!(accepted);
                assert!(ack_registry.resolve(receipt_id, got_id, accepted));
            }
            other => panic!("expected InboundDecision, got {other:?}"),
        }

        let outcome = accept_task
            .await
            .expect("join accept task")
            .expect("process inbound");
        assert_eq!(
            outcome,
            InboundOutcome::Accepted {
                peer_destination: Some(TEST_PEER_B32.to_owned()),
                msg_id,
            }
        );
        assert_eq!(
            sam_mock.await.expect("join mock"),
            WireFrame::Ack { msg_id }
        );

        match bus2_rx.try_recv().expect("bus2 StoreMessage") {
            Bus2Message::StoreMessage(record) => {
                assert_eq!(record.conversation_id, "dm-peer");
                assert_eq!(record.msg_id, msg_id);
                assert_eq!(record.nonce, nonce);
                assert_eq!(record.ciphertext, ciphertext);
            }
            other => panic!("expected StoreMessage, got {other:?}"),
        }

        // An unregistered peer's converted `.b32.i2p` must still be rejected.
        let unreg_b32 =
            i2p_destination_to_b32(&encode_test_i2p_base64(&test_min_dest_bytes())).expect("b32");
        let rejected = sync
            .handle_bus_message(Bus4Message::Transport(TransportEvent::InboundCiphertext {
                receipt_id: 0,
                peer_destination: Some(unreg_b32),
                msg_id,
                ciphertext: wire_payload,
            }))
            .await;
        assert_eq!(rejected, Err(SyncError::UnauthorizedPeer));

        // A broken SAM bridge emitting a short `.b32.i2p` instead of full Base64 must fail closed.
        let (mut client, server) = tokio::io::duplex(256);
        let bad_mock = tokio::spawn(async move {
            let mut reader = BufReader::new(&mut client);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("hello");
            reader
                .get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n")
                .await
                .unwrap();
            line.clear();
            reader.read_line(&mut line).await.expect("accept");
            reader
                .get_mut()
                .write_all(b"STREAM STATUS RESULT=OK\npeerfriend.b32.i2p\n")
                .await
                .unwrap();
        });
        let bad_res = driver.sam_stream_accept_on(server).await;
        bad_mock.await.unwrap();
        assert!(matches!(bad_res, Err(TransportError::SamProtocolError(_))));
    }

    #[tokio::test]
    async fn unauthorized_inbound_stream_closes_without_ack_when_sync_rejects() {
        use crate::sync::{SyncEngine, SyncError, SyncWirePacket, compute_message_id};

        let timestamp = 1_700_000_000i64;
        let nonce = [0x66u8; 12];
        let ciphertext = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let wire_payload = SyncWirePacket::EncryptedMessage {
            conversation_id: "dm-private".to_owned(),
            timestamp,
            nonce,
            ciphertext: ciphertext.clone(),
        }
        .encode()
        .expect("encode sync packet");
        let msg_id = compute_message_id("dm-private", timestamp, &nonce, &ciphertext);

        let (mut sender_sock, mut receiver_sock) = tokio::io::duplex(512);
        let frame = encode_wire_frame(&WireFrame::Data {
            msg_id,
            ciphertext: wire_payload,
        })
        .expect("encode wire frame");
        sender_sock.write_all(&frame).await.expect("send frame");
        sender_sock.flush().await.expect("flush frame");

        let (bus4_tx, mut bus4_rx) = mpsc::channel(8);
        let (bus2_tx, mut bus2_rx) = mpsc::channel(8);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(8);
        let mut sync = SyncEngine::new(bus2_tx, bus3_tx);
        sync.set_clock_secs(1_700_000_010);

        let tarpit = DripTarpit::new(Duration::from_millis(1), 2, 1);
        let ack_registry = InboundAckRegistry::new();
        let reg_task = ack_registry.clone();
        let recv_task = tokio::spawn(async move {
            process_inbound_peer_stream(
                &mut receiver_sock,
                Some(TEST_MIN_B32.to_owned()),
                true,
                &tarpit,
                Duration::from_secs(2),
                Duration::from_secs(2),
                &reg_task,
                &bus4_tx,
            )
            .await
        });

        let evt = bus4_rx.recv().await.expect("bus4 event");
        let sync_res = sync.handle_bus_message(evt).await;
        assert_eq!(sync_res, Err(SyncError::UnauthorizedPeer));
        assert!(bus2_rx.try_recv().is_err());

        match bus3_rx.recv().await.expect("bus3 decision") {
            Bus3Message::InboundDecision {
                receipt_id,
                msg_id: got_id,
                accepted,
            } => {
                assert!(!accepted);
                assert!(ack_registry.resolve(receipt_id, got_id, accepted));
            }
            other => panic!("expected InboundDecision, got {other:?}"),
        }

        let outcome = recv_task
            .await
            .expect("join recv task")
            .expect("rejected cleanly");
        assert_eq!(
            outcome,
            InboundOutcome::RejectedBySync {
                peer_destination: Some(TEST_MIN_B32.to_owned()),
                msg_id,
            }
        );

        // Sender must observe EOF with zero ACK bytes written.
        let mut reply = Vec::new();
        sender_sock.read_to_end(&mut reply).await.expect("read eof");
        assert!(
            reply.is_empty(),
            "must never ACK a message rejected by sync.rs"
        );
    }

    #[tokio::test]
    async fn outbound_send_in_flight_does_not_stall_inbound_ack_decision() {
        let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind slow proxy");
        let slow_addr = slow_listener.local_addr().expect("slow addr");
        let _slow_server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = slow_listener.accept().await {
                // Accept SOCKS5 greeting and stall before replying so outbound send stays in flight.
                let mut buf = [0u8; 3];
                let _ = sock.read_exact(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });

        let (bus4_tx, _bus4_rx) = mpsc::channel(16);
        let (bus3_tx, bus3_rx) = mpsc::channel(16);
        let mut router =
            TransportRouter::new(TransportConfig::default(), "conctest", bus4_tx).expect("router");
        router.set_io_timeout(Duration::from_secs(2));
        let registry = router.ack_registry().clone();

        let in_msg_id = [0x77u8; 32];
        let (receipt_id, decision_rx, _guard) = registry.register(in_msg_id);

        let router_task = tokio::spawn(async move { router.run(bus3_rx).await });

        // Queue a slow outbound send first, then immediately send an InboundDecision.
        bus3_tx
            .send(Bus3Message::QueueOutbound(OpaquePacket {
                msg_id: [0x88u8; 32],
                destination: "slowpeer.onion".to_owned(),
                route_override: Some(format!("socks5://{slow_addr}")),
                ciphertext_frame: b"outbound".to_vec(),
            }))
            .await
            .expect("queue slow outbound");

        bus3_tx
            .send(Bus3Message::InboundDecision {
                receipt_id,
                msg_id: in_msg_id,
                accepted: true,
            })
            .await
            .expect("send inbound decision");

        // Must resolve almost instantaneously despite the slow outbound send.
        let verdict = tokio::time::timeout(Duration::from_millis(300), decision_rx)
            .await
            .expect("inbound decision must not stall behind outbound send")
            .expect("oneshot ok");
        assert!(verdict);

        let _ = bus3_tx.send(Bus3Message::Shutdown).await;
        let _ = router_task.await;
    }

    #[tokio::test]
    async fn sam_dest_generate_parses_b32_and_returns_session_material() {
        let local_b64 = encode_test_i2p_base64(&test_local_dest_bytes());
        let (client, server) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            let mut reader = BufReader::new(server);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read hello");
            assert!(line.starts_with("HELLO VERSION "));
            reader
                .get_mut()
                .write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n")
                .await
                .expect("write hello reply");

            line.clear();
            reader.read_line(&mut line).await.expect("read dest gen");
            assert_eq!(line, "DEST GENERATE SIGNATURE_TYPE=7\n");
            let reply = format!("DEST REPLY PUB={local_b64} PRIV=MockPrivateDestBlob~-==\n");
            reader
                .get_mut()
                .write_all(reply.as_bytes())
                .await
                .expect("write dest reply");
        });

        let driver = I2pSamDriver::new(&TransportConfig::default(), "destgen").expect("sam driver");
        let (mut mat, b32) = driver
            .generate_destination_on_stream(client)
            .await
            .expect("generate dest");
        assert_eq!(b32, TEST_LOCAL_B32);
        assert_eq!(mat.as_str().expect("mat str"), "MockPrivateDestBlob~-==");
        mat.zeroize();
        server_task.await.expect("server ok");
    }
}
