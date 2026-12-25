#![allow(dead_code)]

use crate::db::{ContactRecord, DeliveryStatus, MessageRecord, OutboxRecord};
use crate::guard::TamperDecision;
use crate::sync::{OutboundEnvelope, PeerEndpoint, SignedMemberAddition};
use crate::transport::{OpaquePacket, SamSessionMaterial};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// Bounded capacity for each typed compartment channel.
pub const CHANNEL_CAPACITY: usize = 64;

/// Bus 0 — Control & Guard (`guard.rs`).
/// Supervisor compartment for self-integrity checks and coordinated lockouts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Bus0Message {
    Heartbeat,
    IntegrityAlert { detail: String },
    OwnerDecision(TamperDecision),
    Shutdown,
}

/// Bus 1 — Vault & Key Enclave (`vault.rs`).
/// Offline cryptographic compartment holding local key material in RAM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Bus1Message {
    StatusRequest,
    Lock,
    ZeroizeKeys,
    /// Zeroizes all unlocked keys in RAM and terminates the Bus 1 enclave worker.
    Shutdown,
}

/// Bus 2 — Local Storage (`db.rs`).
/// Serialized compartment for encrypted local database operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Bus2Message {
    StatusRequest,
    UpsertContact(ContactRecord),
    StoreMessage(MessageRecord),
    EnqueueOutbox(OutboxRecord),
    UpdateDeliveryStatus {
        msg_id: [u8; 32],
        destination: String,
        status: DeliveryStatus,
        increment_attempts: bool,
        updated_at: i64,
    },
    FlushAndClose,
}

/// Bus 3 — Transport & Routing (`transport.rs`).
/// Network compartment restricted to opaque frames and control signals.
/// Never receives raw chat identity keys or plaintext user content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Bus3Message {
    StatusRequest,
    StartSession(SamSessionMaterial),
    FreezeTransport,
    QueueOutbound(OpaquePacket),
    /// Sent from Bus 4 (`sync.rs`) back to Bus 3 (`transport.rs`) so an inbound
    /// `WireFrame::Ack` is written only after `sync.rs` validates and accepts the packet.
    InboundDecision {
        receipt_id: u64,
        msg_id: [u8; 32],
        accepted: bool,
    },
    Shutdown,
}

/// Typed transport events emitted exclusively from Bus 3 into Bus 4 (`sync.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportEvent {
    SessionReady {
        local_destination: String,
    },
    OutboundWaiting {
        msg_id: [u8; 32],
        destination: String,
    },
    PeerAcked {
        msg_id: [u8; 32],
        destination: String,
    },
    DeliveryDeferred {
        msg_id: [u8; 32],
        destination: String,
        reason: String,
    },
    InboundCiphertext {
        /// Non-zero receipt token allocated by Bus 3 when an inbound stream is
        /// waiting for `Bus3Message::InboundDecision` before writing `WireFrame::Ack`.
        receipt_id: u64,
        peer_destination: Option<String>,
        msg_id: [u8; 32],
        ciphertext: Vec<u8>,
    },
}

/// Bus 4 — Group Gossip & Peer Sync (`sync.rs`).
/// Serverless peer fanout and compact BLAKE3 digest synchronization.
/// Carries only pre-encrypted envelopes, signed membership certificates, and overlay endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Bus4Message {
    StatusRequest,
    RegisterConversationPeers {
        conversation_id: String,
        peers: Vec<PeerEndpoint>,
    },
    ApplySignedMemberAdd(SignedMemberAddition),
    FanoutOutbound(OutboundEnvelope),
    RequestDigestSync,
    Transport(TransportEvent),
}

/// Bus 5 — Presentation & Motion (`ui.rs` and `intro.rs`).
/// Isolated user interface compartment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Bus5Message {
    Ready,
    ShowTamperPrompt {
        reason: String,
        /// True only when Bus 0 confirmed that Bus 1 zeroized RAM keys / stopped the vault worker.
        keys_wiped: bool,
    },
    NewEncryptedMessageAvailable {
        conversation_id: String,
        msg_id: [u8; 32],
        timestamp: i64,
    },
}

/// Outbound typed channel handles for Bus 0 through Bus 5.
#[derive(Clone)]
pub struct BusSenders {
    pub bus0: mpsc::Sender<Bus0Message>,
    pub bus1: mpsc::Sender<Bus1Message>,
    pub bus2: mpsc::Sender<Bus2Message>,
    pub bus3: mpsc::Sender<Bus3Message>,
    pub bus4: mpsc::Sender<Bus4Message>,
    pub bus5: mpsc::Sender<Bus5Message>,
}

/// Inbound typed channel receivers for Bus 0 through Bus 5.
pub struct BusReceivers {
    pub bus0: mpsc::Receiver<Bus0Message>,
    pub bus1: mpsc::Receiver<Bus1Message>,
    pub bus2: mpsc::Receiver<Bus2Message>,
    pub bus3: mpsc::Receiver<Bus3Message>,
    pub bus4: mpsc::Receiver<Bus4Message>,
    pub bus5: mpsc::Receiver<Bus5Message>,
}

/// Complete typed message fabric connecting Bus 0 through Bus 5.
pub struct BusFabric {
    pub senders: BusSenders,
    pub receivers: BusReceivers,
}

impl BusFabric {
    /// Initializes bounded typed channels for all six compartments.
    pub fn new() -> Self {
        let (bus0_tx, bus0_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (bus1_tx, bus1_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (bus2_tx, bus2_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (bus3_tx, bus3_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (bus4_tx, bus4_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (bus5_tx, bus5_rx) = mpsc::channel(CHANNEL_CAPACITY);

        Self {
            senders: BusSenders {
                bus0: bus0_tx,
                bus1: bus1_tx,
                bus2: bus2_tx,
                bus3: bus3_tx,
                bus4: bus4_tx,
                bus5: bus5_tx,
            },
            receivers: BusReceivers {
                bus0: bus0_rx,
                bus1: bus1_rx,
                bus2: bus2_rx,
                bus3: bus3_rx,
                bus4: bus4_rx,
                bus5: bus5_rx,
            },
        }
    }
}

impl Default for BusFabric {
    fn default() -> Self {
        Self::new()
    }
}
