//! Bounded bidirectional RPC connection for an attested local app-server.
//!
//! The caller owns session, thread, and operation policy. This connection owns the one
//! reader and writer, and preserves exact RPC replies while callers process server events.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ferrohost_contracts::VendorDaemonLaunchEvidence;

use super::{
    BoundedWriter, Conn, Frame, MAX_MESSAGE, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG, OP_TEXT,
    SecureRandom, Serialize, SystemRandom, Value, connect_for_steering, decode_server_frame,
    encode_client_frame, extract_codex_server_version, json, read_available, read_with_timeout,
    unique_json, write_with_progress,
};

const CONTROL_SOCKET_REL: &str = "app-server-control/app-server-control.sock";
const QUALIFIED_VERSION: &str = "0.180.0";
const MAX_METHOD_BYTES: usize = 128;
const MAX_SERVER_ID_BYTES: usize = 256;
const MAX_PENDING_REPLIES: usize = 16;
const MAX_BUFFERED_EVENTS: usize = 64;
const MAX_POLL_MESSAGES: usize = 8;
const MAX_SERVER_REQUESTS: usize = 64;
const MAX_BUFFERED_BYTES: usize = 2 * MAX_MESSAGE;
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);
const ENDPOINT_MISMATCH: InteractiveReadError =
    InteractiveReadError::Protocol("app-server endpoint evidence is missing or no longer matches");
const ENDPOINT_CONNECT_FAILED: InteractiveReadError =
    InteractiveReadError::Protocol("app-server endpoint connection failed");

/// A client RPC id valid only on the connection that issued it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RpcRequestId {
    epoch: u64,
    wire: i64,
}

/// Server request ids occupy a different namespace from client RPC ids.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(untagged)]
pub enum ServerRequestId {
    Integer(i64),
    String(String),
}

/// Authority to attempt one reply to the exact server request on this connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerRequestToken {
    epoch: u64,
    id: ServerRequestId,
}

impl ServerRequestToken {
    pub fn id(&self) -> &ServerRequestId {
        &self.id
    }
}

pub enum RpcReply {
    Success(Value),
    Error { code: i64, data: Option<Value> },
}

pub enum ServerEvent {
    Notification {
        method: String,
        params: Value,
    },
    Request {
        token: ServerRequestToken,
        method: String,
        params: Value,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InteractiveReadError {
    /// A wait slice ended. Existing bytes and pending requests remain intact.
    Timeout,
    Closed,
    ForeignOrConsumedRequest,
    Protocol(&'static str),
}

impl std::fmt::Display for InteractiveReadError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = match self {
            Self::Timeout => "app-server read deadline expired",
            Self::Closed => "app-server connection closed",
            Self::ForeignOrConsumedRequest => "app-server RPC id is foreign or already consumed",
            Self::Protocol(reason) => reason,
        };
        output.write_str(reason)
    }
}

impl std::error::Error for InteractiveReadError {}

/// A supervised startup may retry only failures before a transport connection is established.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupervisedConnectError {
    /// The OS refused a connection to the sampled socket.
    ConnectionRefused,
    /// The same socket inode has a newer metadata identity. Its owner must resample it.
    SocketMetadataChanged,
    /// An attestation, transport, or protocol failure that must not be retried.
    Failed(InteractiveReadError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteDisposition {
    ProvedZeroBytesWritten,
    WrittenOrUnknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InteractiveWriteError {
    pub disposition: WriteDisposition,
    pub reason: &'static str,
}

impl InteractiveWriteError {
    fn zero(reason: &'static str) -> Self {
        Self {
            disposition: WriteDisposition::ProvedZeroBytesWritten,
            reason,
        }
    }
}

impl std::fmt::Display for InteractiveWriteError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(self.reason)
    }
}

impl std::error::Error for InteractiveWriteError {}

struct Buffered<T> {
    value: T,
    bytes: usize,
}

enum ReceiveMode {
    Wait,
    Buffered,
    Poll { read_socket: bool },
}

pub struct InteractiveConnection {
    endpoint: VendorDaemonLaunchEvidence,
    wire: Option<Conn>,
    epoch: u64,
    next_id: i64,
    fragment: Option<Vec<u8>>,
    pending_pong: Option<Vec<u8>>,
    buffered_bytes: usize,
    replies: BTreeMap<i64, Option<Buffered<RpcReply>>>,
    events: VecDeque<Buffered<ServerEvent>>,
    // Keep completed ids too. A repeated server id in this epoch cannot mint a new token.
    server_requests: BTreeMap<ServerRequestId, bool>,
}

impl InteractiveConnection {
    pub fn connect(
        endpoint: &VendorDaemonLaunchEvidence,
        deadline: Instant,
    ) -> Result<Self, InteractiveReadError> {
        Self::connect_checked(endpoint, deadline, |path| {
            if path_matches(endpoint, path) {
                Ok(())
            } else {
                Err(SupervisedConnectError::Failed(ENDPOINT_MISMATCH))
            }
        })
        .map_err(|error| match error {
            SupervisedConnectError::ConnectionRefused => ENDPOINT_CONNECT_FAILED,
            SupervisedConnectError::SocketMetadataChanged => ENDPOINT_MISMATCH,
            SupervisedConnectError::Failed(error) => error,
        })
    }

    /// Attempt one connection to a direct socket for an already supervised worker.
    /// A retryable error occurs before any protocol bytes are written.
    #[cfg(target_os = "linux")]
    pub fn connect_supervised(
        endpoint: &VendorDaemonLaunchEvidence,
        deadline: Instant,
    ) -> Result<Self, SupervisedConnectError> {
        Self::connect_checked(endpoint, deadline, |path| {
            match (endpoint.socket_identity, direct_socket_identity(path)) {
                (Some(expected), Ok(Some(current))) if expected == current => Ok(()),
                (Some(expected), Ok(Some(current)))
                    if (expected.0, expected.1) == (current.0, current.1) =>
                {
                    Err(SupervisedConnectError::SocketMetadataChanged)
                }
                _ => Err(SupervisedConnectError::Failed(ENDPOINT_MISMATCH)),
            }
        })
    }

    fn connect_checked(
        endpoint: &VendorDaemonLaunchEvidence,
        deadline: Instant,
        check_socket: impl Fn(&Path) -> Result<(), SupervisedConnectError>,
    ) -> Result<Self, SupervisedConnectError> {
        use SupervisedConnectError::{ConnectionRefused, Failed, SocketMetadataChanged};

        if !endpoint.config_home.is_absolute()
            || endpoint.socket != endpoint.config_home.join(CONTROL_SOCKET_REL)
        {
            return Err(Failed(ENDPOINT_MISMATCH));
        }
        check_socket(&endpoint.socket)?;
        let mut metadata_changed = false;
        let stream = connect_for_steering(&endpoint.socket, deadline, |path| {
            check_socket(path).map_err(|error| {
                metadata_changed = error == SocketMetadataChanged;
                io::ErrorKind::PermissionDenied.into()
            })
        })
        .map_err(|error| {
            if metadata_changed {
                return SocketMetadataChanged;
            }
            match error.kind() {
                io::ErrorKind::ConnectionRefused => ConnectionRefused,
                io::ErrorKind::TimedOut => Failed(InteractiveReadError::Timeout),
                _ => Failed(ENDPOINT_CONNECT_FAILED),
            }
        })?;
        // Once connected, any attestation mismatch is terminal. In particular, a different PID
        // cannot qualify an endpoint by changing its pathname metadata.
        if super::interrupt::local_peer_pid(&stream) != endpoint.peer_pid
            || endpoint.peer_pid.is_none()
            || check_socket(&endpoint.socket).is_err()
        {
            return Err(Failed(ENDPOINT_MISMATCH));
        }
        Self::initialize(endpoint, stream, deadline).map_err(Failed)
    }

    fn initialize(
        endpoint: &VendorDaemonLaunchEvidence,
        stream: UnixStream,
        deadline: Instant,
    ) -> Result<Self, InteractiveReadError> {
        use InteractiveReadError::Protocol;
        let mut wire = Conn {
            stream,
            rbuf: Vec::new(),
            rng: SystemRandom::new(),
            deadline,
        };
        wire.handshake()
            .map_err(|_| Protocol("app-server WebSocket upgrade failed"))?;
        let epoch = NEXT_EPOCH
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Protocol("app-server connection identity exhausted"))?;
        let mut conn = Self {
            endpoint: endpoint.clone(),
            wire: Some(wire),
            epoch,
            next_id: 1,
            fragment: None,
            pending_pong: None,
            buffered_bytes: 0,
            replies: BTreeMap::new(),
            events: VecDeque::new(),
            server_requests: BTreeMap::new(),
        };
        let id = conn
            .begin_request(
                "initialize",
                json!({
                    "clientInfo":{"name":"ferroloop","version":"0.1.0"},
                    "capabilities":{"experimentalApi":true}
                }),
                deadline,
            )
            .map_err(|error| Protocol(error.reason))?;
        let RpcReply::Success(result) = conn.wait_reply(id, deadline)? else {
            return Err(Protocol("app-server initialize was rejected"));
        };
        if !conn.events.is_empty()
            || extract_codex_server_version(&result) != Some(QUALIFIED_VERSION)
            || result
                .get("serverInfo")
                .and_then(|info| info.get("version"))
                .is_some_and(|version| version.as_str() != Some(QUALIFIED_VERSION))
        {
            return Err(Protocol("app-server profile could not be qualified"));
        }
        conn.write_frame(OP_TEXT, br#"{"method":"initialized"}"#, deadline)
            .map_err(|error| Protocol(error.reason))?;
        Ok(conn)
    }

    /// The exact app-server version verified during initialization.
    pub fn version(&self) -> &'static str {
        QUALIFIED_VERSION
    }

    pub fn is_open(&self) -> bool {
        self.wire.is_some()
    }

    pub fn begin_request(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
    ) -> Result<RpcRequestId, InteractiveWriteError> {
        #[derive(Serialize)]
        struct Request<'a> {
            id: i64,
            method: &'a str,
            params: &'a Value,
        }
        if !valid_method(method) || !params.is_object() {
            return Err(InteractiveWriteError::zero("invalid app-server request"));
        }
        if self.replies.len() >= MAX_PENDING_REPLIES {
            return Err(InteractiveWriteError::zero(
                "app-server pending RPC limit reached",
            ));
        }
        let next = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| InteractiveWriteError::zero("app-server RPC id space exhausted"))?;
        let wire_id = self.next_id;
        let payload = encode(&Request {
            id: wire_id,
            method,
            params: &params,
        })?;
        self.write_frame(OP_TEXT, &payload, deadline)?;
        self.next_id = next;
        self.replies.insert(wire_id, None);
        Ok(RpcRequestId {
            epoch: self.epoch,
            wire: wire_id,
        })
    }

    /// Wait for an exact reply, retaining events and other pending replies in bounded buffers.
    pub fn wait_reply(
        &mut self,
        id: RpcRequestId,
        deadline: Instant,
    ) -> Result<RpcReply, InteractiveReadError> {
        if !self.is_open() {
            return Err(InteractiveReadError::Closed);
        }
        if id.epoch != self.epoch {
            return Err(InteractiveReadError::ForeignOrConsumedRequest);
        }
        loop {
            check_read_deadline(deadline)?;
            let slot = self
                .replies
                .get(&id.wire)
                .ok_or(InteractiveReadError::ForeignOrConsumedRequest)?;
            if slot.is_some() {
                // A coalesced conflicting reply must fence the connection before this slot
                // can be consumed. Events from the same read are routed in receive order.
                self.flush_buffered(deadline)?;
                let reply = self
                    .replies
                    .remove(&id.wire)
                    .flatten()
                    .ok_or(InteractiveReadError::ForeignOrConsumedRequest)?;
                self.buffered_bytes -= reply.bytes;
                return Ok(reply.value);
            }
            self.receive_one(deadline, &mut ReceiveMode::Wait)?;
        }
    }

    /// Route complete messages already read into the WebSocket buffer without reading more.
    /// A false result means a partial frame or fragmented message still needs classification.
    pub fn flush_buffered(&mut self, deadline: Instant) -> Result<bool, InteractiveReadError> {
        while self.receive_one(deadline, &mut ReceiveMode::Buffered)? {}
        Ok(self.wire.is_some() && !self.has_unclassified_input())
    }

    /// Route ready events and replies without waiting for socket data.
    ///
    /// Reads at most one socket chunk. A pending Pong uses a nonblocking send and is
    /// kept for the next read or flush if the peer's receive buffer is full.
    pub fn poll_available(&mut self, deadline: Instant) -> Result<(), InteractiveReadError> {
        let mut mode = ReceiveMode::Poll { read_socket: true };
        for _ in 0..MAX_POLL_MESSAGES {
            if !self.receive_one(deadline, &mut mode)? {
                break;
            }
        }
        Ok(())
    }

    /// Whether input already read from the socket still needs classification.
    /// This can be true after a bounded poll, even if all routed events were drained.
    pub fn has_unclassified_input(&self) -> bool {
        self.fragment.is_some() || self.wire.as_ref().is_some_and(|wire| !wire.rbuf.is_empty())
    }

    /// Take an already buffered reply for the exact request without reading from the socket.
    pub fn take_reply(&mut self, id: RpcRequestId) -> Option<RpcReply> {
        if !self.is_open() || id.epoch != self.epoch {
            return None;
        }
        let reply = self.replies.get_mut(&id.wire)?.take()?;
        self.replies.remove(&id.wire);
        self.buffered_bytes -= reply.bytes;
        Some(reply.value)
    }

    pub fn pop_event(&mut self) -> Option<ServerEvent> {
        self.events.pop_front().map(|event| {
            self.buffered_bytes -= event.bytes;
            event.value
        })
    }

    /// Receive an event while keeping replies available for their exact request id.
    pub fn next_event(&mut self, deadline: Instant) -> Result<ServerEvent, InteractiveReadError> {
        if !self.is_open() {
            return Err(InteractiveReadError::Closed);
        }
        loop {
            check_read_deadline(deadline)?;
            if let Some(event) = self.pop_event() {
                return Ok(event);
            }
            self.receive_one(deadline, &mut ReceiveMode::Wait)?;
        }
    }

    /// Write one response for a server request. A completed write does not confirm its effect.
    pub fn respond(
        &mut self,
        token: &ServerRequestToken,
        result: Value,
        deadline: Instant,
    ) -> Result<(), InteractiveWriteError> {
        #[derive(Serialize)]
        struct Response<'a> {
            id: &'a ServerRequestId,
            result: &'a Value,
        }
        if token.epoch != self.epoch || self.server_requests.get(&token.id) != Some(&false) {
            return Err(InteractiveWriteError::zero(
                "app-server request is stale or already answered",
            ));
        }
        let payload = encode(&Response {
            id: &token.id,
            result: &result,
        })?;
        let write = self.write_frame(OP_TEXT, &payload, deadline);
        if self.is_open()
            && !matches!(
                write,
                Err(InteractiveWriteError {
                    disposition: WriteDisposition::ProvedZeroBytesWritten,
                    ..
                })
            )
        {
            self.server_requests.insert(token.id.clone(), true);
        }
        write
    }

    /// Close the pinned descriptor. No thread mutation is sent.
    pub fn close(&mut self, deadline: Instant) {
        let _ = self.write_frame(OP_CLOSE, &1000u16.to_be_bytes(), deadline);
        self.disconnect();
    }

    #[cfg(all(target_os = "linux", feature = "test-support"))]
    #[doc(hidden)]
    pub fn limit_test_send_buffer(&self) -> io::Result<()> {
        socket2::SockRef::from(&self.wire.as_ref().expect("connected fixture").stream)
            .set_send_buffer_size(4096)
    }

    fn disconnect(&mut self) {
        self.wire = None;
        self.fragment = None;
        self.pending_pong = None;
        self.replies.clear();
        self.events.clear();
        self.server_requests.clear();
        self.buffered_bytes = 0;
    }

    fn write_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<(), InteractiveWriteError> {
        let (wire, frame) = self.prepare_frame(opcode, payload, deadline)?;
        if let Err(error) = write_with_progress(&wire.stream, &frame, deadline) {
            self.disconnect();
            return Err(InteractiveWriteError {
                disposition: if error.wrote {
                    WriteDisposition::WrittenOrUnknown
                } else {
                    WriteDisposition::ProvedZeroBytesWritten
                },
                reason: "app-server write failed",
            });
        }
        Ok(())
    }

    fn prepare_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<(&Conn, Vec<u8>), InteractiveWriteError> {
        if Instant::now() >= deadline {
            return Err(InteractiveWriteError::zero(
                "app-server write deadline expired",
            ));
        }
        if self.is_open() && !path_matches(&self.endpoint, &self.endpoint.socket) {
            self.disconnect();
            return Err(InteractiveWriteError::zero(
                "app-server socket identity changed",
            ));
        }
        let wire = self
            .wire
            .as_ref()
            .ok_or_else(|| InteractiveWriteError::zero("app-server connection closed"))?;
        let mut mask = [0; 4];
        wire.rng
            .fill(&mut mask)
            .map_err(|_| InteractiveWriteError::zero("app-server frame mask unavailable"))?;
        Ok((wire, encode_client_frame(opcode, payload, mask)))
    }

    fn try_write_pong(
        &mut self,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<bool, InteractiveReadError> {
        let Ok((wire, frame)) = self.prepare_frame(OP_PONG, payload, deadline) else {
            return Err(self.pong_write_error(deadline));
        };
        check_read_deadline(deadline)?;
        let socket = socket2::SockRef::from(&wire.stream);
        match socket.send_with_flags(&frame, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) {
            Ok(written) if written == frame.len() => Ok(true),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                Ok(false)
            }
            // A short frame poisons the stream. Do not queue the full Pong for another attempt.
            _ => Err(InteractiveReadError::Closed),
        }
    }

    fn pong_write_error(&self, deadline: Instant) -> InteractiveReadError {
        if self.is_open() && Instant::now() >= deadline {
            InteractiveReadError::Timeout
        } else {
            InteractiveReadError::Closed
        }
    }

    fn receive_one(
        &mut self,
        deadline: Instant,
        mode: &mut ReceiveMode,
    ) -> Result<bool, InteractiveReadError> {
        let result = self.read_message(deadline, mode).and_then(|message| {
            if let Some(bytes) = message {
                self.route(bytes)?;
                Ok(true)
            } else {
                Ok(false)
            }
        });
        if matches!(
            result,
            Err(InteractiveReadError::Closed | InteractiveReadError::Protocol(_))
        ) {
            self.disconnect();
        }
        result
    }

    fn read_message(
        &mut self,
        deadline: Instant,
        mode: &mut ReceiveMode,
    ) -> Result<Option<Vec<u8>>, InteractiveReadError> {
        use InteractiveReadError::{Closed, Protocol};
        loop {
            check_read_deadline(deadline)?;
            if let Some(payload) = self.pending_pong.take() {
                let sent = if matches!(mode, ReceiveMode::Poll { .. }) {
                    self.try_write_pong(&payload, deadline)
                } else {
                    self.write_frame(OP_PONG, &payload, deadline)
                        .map(|()| true)
                        .map_err(|_| self.pong_write_error(deadline))
                };
                match sent {
                    Ok(true) => {}
                    Ok(false) => {
                        self.pending_pong = Some(payload);
                        return Ok(None);
                    }
                    Err(error) => {
                        if error == InteractiveReadError::Timeout {
                            self.pending_pong = Some(payload);
                        }
                        return Err(error);
                    }
                }
            }
            let wire = self.wire.as_mut().ok_or(Closed)?;
            let frame = match mode {
                ReceiveMode::Wait => read_frame(wire, deadline)?,
                ReceiveMode::Buffered => {
                    let Some(frame) = take_buffered_frame(wire)? else {
                        return Ok(None);
                    };
                    frame
                }
                ReceiveMode::Poll { read_socket } => {
                    if let Some(frame) = take_buffered_frame(wire)? {
                        frame
                    } else if std::mem::take(read_socket) && buffer_available(wire)? {
                        continue;
                    } else {
                        return Ok(None);
                    }
                }
            };
            match frame.opcode {
                OP_PING => self.pending_pong = Some(frame.payload),
                OP_PONG => {}
                OP_CLOSE => return Err(Closed),
                OP_BINARY => return Err(Protocol("unexpected app-server binary frame")),
                OP_TEXT if self.fragment.is_some() => {
                    return Err(Protocol("app-server fragmented message was interrupted"));
                }
                OP_TEXT if frame.fin => return Ok(Some(frame.payload)),
                OP_TEXT => self.fragment = Some(frame.payload),
                _ => {
                    let partial = self
                        .fragment
                        .as_mut()
                        .ok_or(Protocol("unexpected app-server continuation frame"))?;
                    if partial.len() + frame.payload.len() > MAX_MESSAGE {
                        return Err(Protocol("app-server fragmented message exceeds its limit"));
                    }
                    partial.extend_from_slice(&frame.payload);
                    if frame.fin {
                        let payload = std::mem::take(partial);
                        self.fragment = None;
                        return Ok(Some(payload));
                    }
                }
            }
        }
    }

    fn route(&mut self, bytes: Vec<u8>) -> Result<(), InteractiveReadError> {
        use InteractiveReadError::Protocol;
        let parsed = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|raw| unique_json::from_str(raw).ok())
            .ok_or(Protocol("app-server message is not unique-key JSON"))?;
        let Value::Object(mut fields) = parsed else {
            return Err(Protocol("invalid app-server RPC envelope"));
        };
        let id = fields.remove("id");
        let method = fields.remove("method");
        let params = fields.remove("params");
        let result = fields.remove("result");
        let error = fields.remove("error");
        if !fields.is_empty() {
            return Err(Protocol("unknown app-server RPC envelope fields"));
        }
        let size = bytes.len();
        if self.buffered_bytes + size > MAX_BUFFERED_BYTES {
            return Err(Protocol("app-server receive buffer exceeds its limit"));
        }
        match (method, id, params, result, error) {
            (Some(Value::String(method)), id, params, None, None) if valid_method(&method) => {
                let params = params.unwrap_or(Value::Null);
                if !params.is_null() && !params.is_object() {
                    return Err(Protocol("invalid app-server event params"));
                }
                if self.events.len() >= MAX_BUFFERED_EVENTS {
                    return Err(Protocol("app-server event queue exceeds its limit"));
                }
                let value = if let Some(id) = id {
                    let id = parse_server_id(id)?;
                    if self.server_requests.len() >= MAX_SERVER_REQUESTS
                        || self.server_requests.contains_key(&id)
                    {
                        return Err(Protocol("app-server server-request id is unavailable"));
                    }
                    self.server_requests.insert(id.clone(), false);
                    ServerEvent::Request {
                        token: ServerRequestToken {
                            epoch: self.epoch,
                            id,
                        },
                        method,
                        params,
                    }
                } else {
                    ServerEvent::Notification { method, params }
                };
                self.events.push_back(Buffered { value, bytes: size });
            }
            (None, Some(Value::Number(id)), None, result, error) => {
                let slot = id
                    .as_i64()
                    .and_then(|id| self.replies.get_mut(&id))
                    .filter(|slot| slot.is_none())
                    .ok_or(Protocol("unmatched or repeated app-server reply id"))?;
                let value = match (result, error) {
                    (Some(result), None) => RpcReply::Success(result),
                    (None, Some(Value::Object(mut error))) => {
                        let code = error
                            .remove("code")
                            .and_then(|code| code.as_i64())
                            .ok_or(Protocol("invalid app-server RPC error code"))?;
                        if !matches!(error.remove("message"), Some(Value::String(_))) {
                            return Err(Protocol("invalid app-server RPC error message"));
                        }
                        let data = error.remove("data");
                        if !error.is_empty() {
                            return Err(Protocol("invalid app-server RPC error fields"));
                        }
                        RpcReply::Error { code, data }
                    }
                    _ => return Err(Protocol("ambiguous app-server RPC reply")),
                };
                *slot = Some(Buffered { value, bytes: size });
            }
            _ => return Err(Protocol("invalid app-server RPC envelope")),
        }
        self.buffered_bytes += size;
        Ok(())
    }
}

/// Device, inode, and change time of the pathname of a Unix socket.
#[cfg(target_os = "linux")]
pub type SocketIdentity = (u64, u64, i64, i64);

/// Inspect a supervised socket pathname without following a symlink.
#[cfg(target_os = "linux")]
pub fn direct_socket_identity(path: &Path) -> io::Result<Option<SocketIdentity>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => Ok(Some((
            metadata.dev(),
            metadata.ino(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        ))),
        Ok(_) => Err(io::ErrorKind::InvalidData.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn path_matches(endpoint: &VendorDaemonLaunchEvidence, path: &Path) -> bool {
    endpoint.socket_identity.is_some()
        && endpoint.socket_identity == VendorDaemonLaunchEvidence::socket_identity(path)
}

fn valid_method(method: &str) -> bool {
    !method.is_empty()
        && method.len() <= MAX_METHOD_BYTES
        && method.bytes().all(|ch| ch.is_ascii_graphic())
}

fn parse_server_id(id: Value) -> Result<ServerRequestId, InteractiveReadError> {
    match id {
        Value::String(id)
            if !id.trim().is_empty()
                && id.len() <= MAX_SERVER_ID_BYTES
                && !id.chars().any(char::is_control) =>
        {
            Ok(ServerRequestId::String(id))
        }
        Value::Number(id) if id.is_i64() => Ok(ServerRequestId::Integer(id.as_i64().unwrap())),
        _ => Err(InteractiveReadError::Protocol(
            "invalid app-server server-request id",
        )),
    }
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, InteractiveWriteError> {
    let mut bytes = Vec::new();
    serde_json::to_writer(
        BoundedWriter {
            inner: &mut bytes,
            left: MAX_MESSAGE,
        },
        value,
    )
    .map_err(|_| InteractiveWriteError::zero("app-server RPC encoding exceeds its limit"))?;
    Ok(bytes)
}

fn check_read_deadline(deadline: Instant) -> Result<(), InteractiveReadError> {
    if Instant::now() >= deadline {
        return Err(InteractiveReadError::Timeout);
    }
    Ok(())
}

fn take_buffered_frame(wire: &mut Conn) -> Result<Option<Frame>, InteractiveReadError> {
    let Some((frame, used)) = decode_server_frame(&wire.rbuf)
        .map_err(|_| InteractiveReadError::Protocol("invalid app-server WebSocket frame"))?
    else {
        return Ok(None);
    };
    wire.rbuf.drain(..used);
    Ok(Some(frame))
}

fn buffer_available(wire: &mut Conn) -> Result<bool, InteractiveReadError> {
    let mut chunk = [0; 8192];
    match read_available(&wire.stream, &mut chunk) {
        Ok(0) => Err(InteractiveReadError::Closed),
        Ok(n) => {
            wire.rbuf.extend_from_slice(&chunk[..n]);
            Ok(true)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) =>
        {
            Ok(false)
        }
        Err(_) => Err(InteractiveReadError::Closed),
    }
}

fn read_frame(wire: &mut Conn, deadline: Instant) -> Result<Frame, InteractiveReadError> {
    use InteractiveReadError::Closed;
    wire.deadline = deadline;
    loop {
        check_read_deadline(deadline)?;
        if let Some(frame) = take_buffered_frame(wire)? {
            return Ok(frame);
        }
        let mut chunk = [0; 8192];
        let budget = wire
            .io_budget()
            .map_err(|_| InteractiveReadError::Timeout)?;
        match read_with_timeout(&wire.stream, &mut chunk, budget) {
            Ok(0) => return Err(Closed),
            Ok(n) => wire.rbuf.extend_from_slice(&chunk[..n]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                ) => {}
            Err(_) => return Err(Closed),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
