//! Standalone v2 peer frames. The daemon uses [`crate::platform::peer::PeerFrame`]
//! directly to retain direct-delivery evidence when relaying upgraded peers.

use fl_core::agent::RegistryEvent;
use fl_core::ferrowire::{DeliveryReceipt, WireMessage};
use serde::{Deserialize, Serialize};

pub use platform_wire::peer::{
    HANDSHAKE_TIMEOUT, PEER_PING_INTERVAL, PEER_READ_TIMEOUT, PeerHandshakeOutcome, PeerRole,
    WIRE_PROTOCOL_VERSION, compute_psk_mac, handshake_peer, verify_psk_mac,
};

/// Legacy frame constructors omit delivery proofs. Use [`crate::platform::peer::PeerFrame`]
/// for clients that need to propagate those fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PeerFrame {
    Challenge {
        protocol_version: u32,
        node_id: String,
        host: String,
        nonce: String,
    },
    Auth {
        mac: String,
        last_msg_seq: u64,
        last_rcpt_seq: u64,
        last_agent_seq: u64,
    },
    SyncBatch {
        registry_events: Vec<RegistryEvent>,
        messages: Vec<WireMessage>,
        receipts: Vec<DeliveryReceipt>,
    },
    Publish {
        message: WireMessage,
        receipts: Vec<DeliveryReceipt>,
    },
    ReceiptUpdate {
        receipt: DeliveryReceipt,
    },
    RegistryUpdate {
        event: RegistryEvent,
    },
}
