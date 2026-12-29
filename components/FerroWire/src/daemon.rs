//! Standalone client compatibility for the shared FerroWire daemon.
//! Use [`crate::platform::daemon`] for the full workspace request API.

use std::io;
use std::path::Path;
use std::time::Duration;

use fl_core::ferrowire::{SendWireArgs, WireFilter};
use fl_core::ids::MessageId;
use platform_wire::daemon as engine;
use serde::{Deserialize, Serialize};

use crate::identity::VendorRoute;

pub use engine::{
    DEFAULT_LOCAL_RPC_TIMEOUT, DaemonConfig, DaemonHandle, DaemonStatus, LocalEvent, LocalResponse,
    MAX_INBOUND_PEER_CONNECTIONS, MAX_LOCAL_REQUEST_BYTES, default_socket_path, spawn_daemon,
};

/// Original standalone caller timeout. Use [`DEFAULT_LOCAL_RPC_TIMEOUT`] for remote stores.
pub const DEFAULT_LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LocalRequest {
    Send {
        args: SendWireArgs,
    },
    Read {
        filter: WireFilter,
        ack: bool,
    },
    Ack {
        message_ids: Vec<MessageId>,
        recipient: String,
    },
    RegisterRoute {
        persona: String,
        route: VendorRoute,
    },
    Subscribe {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipient: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        correlation_id: Option<MessageId>,
    },
    Status,
    Shutdown,
}

impl From<LocalRequest> for engine::LocalRequest {
    fn from(request: LocalRequest) -> Self {
        match request {
            LocalRequest::Send { args } => Self::Send { args },
            LocalRequest::Read { filter, ack } => Self::Read { filter, ack },
            LocalRequest::Ack {
                message_ids,
                recipient,
            } => Self::Ack {
                message_ids,
                recipient,
            },
            // A legacy client supplies no explicit registration or replacement evidence.
            LocalRequest::RegisterRoute { persona, route } => Self::register(persona, route, false),
            LocalRequest::Subscribe {
                recipient,
                correlation_id,
            } => Self::Subscribe {
                recipient,
                correlation_id,
            },
            LocalRequest::Status => Self::Status {
                include_codex_queues: false,
            },
            LocalRequest::Shutdown => Self::Shutdown,
        }
    }
}

pub struct LocalClient(engine::LocalClient);

impl LocalClient {
    pub fn connect(socket_path: &Path, timeout: Duration) -> io::Result<Self> {
        engine::LocalClient::connect(socket_path, timeout).map(Self)
    }

    pub fn request(&mut self, req: &LocalRequest) -> Result<LocalResponse, String> {
        self.0.request(&req.clone().into())
    }

    pub fn subscribe(
        &mut self,
        recipient: Option<String>,
        correlation_id: Option<MessageId>,
    ) -> Result<(), String> {
        self.0.subscribe(recipient, correlation_id)
    }

    pub fn wait_for_event(&mut self, timeout: Duration) -> Result<Option<LocalEvent>, String> {
        self.0.wait_for_event(timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn client_conversion_matches_decoding_a_legacy_request_on_the_daemon() {
        for request in [
            json!({"op":"send","args":{
                "sender_name":"sender", "to":"recipient", "kind":"mail", "urgency":"normal",
                "subject":"fixture", "body":"message", "durable":true, "at":"2026-12-01T12:00:00.000Z"
            }}),
            json!({"op":"read","filter":{"recipient":"recipient"},"ack":true}),
            json!({"op":"ack","message_ids":[],"recipient":"recipient"}),
            json!({"op":"register_route","persona":"recipient","route":{"kind":"codex","thread_id":"fixture"}}),
            json!({"op":"subscribe","recipient":"recipient"}),
            json!({"op":"status"}),
            json!({"op":"shutdown"}),
        ] {
            let legacy: LocalRequest = serde_json::from_value(request.clone()).unwrap();
            let direct: engine::LocalRequest = serde_json::from_value(request).unwrap();
            let converted: engine::LocalRequest = legacy.into();
            assert_eq!(
                serde_json::to_value(converted).unwrap(),
                serde_json::to_value(direct).unwrap(),
            );
        }
    }
}
