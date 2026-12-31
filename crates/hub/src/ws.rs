//! Multiplexed `/ws/v1` (and `/api/v1/stream`) RFC 6455 WebSocket event bus,
//! `HubServer` TCP listener, and client helper (spec §4.1, §4.2).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream as StdTcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use fl_core::vendor_adapter::{
    InteractivePendingPermission, InteractiveSessionConfig, InteractiveUsageSnapshot,
};
use fl_wire::ws::{WsError, WsFrame, WsOpcode};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch};

use crate::api::{
    AuthLookup, HttpRequest, HttpResponse, authenticate_headers, drain_ready_session_queues,
    handle_http_request, parse_http_request,
};
use crate::auth::HubAuthority;
use crate::terminal::TerminalManager;
use crate::ws_accept::{AcceptAction, AcceptGuard, Acceptor};
use crate::{HubServerConfig, HubState, HubWsFrame};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub(crate) const MAX_HTTP_REQUEST_BYTES: usize = 24 * 1024 * 1024;
const MAX_WS_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(15);

fn usage_error_backoff(failures: &mut u32) -> Duration {
    let exponent = (*failures).min(4);
    *failures = failures.saturating_add(1);
    Duration::from_secs((30u64 << exponent).min(300))
}

#[cfg(test)]
#[test]
fn usage_error_backoff_is_bounded_and_can_be_reset() {
    let mut failures = 0;
    assert_eq!(usage_error_backoff(&mut failures), Duration::from_secs(30));
    assert_eq!(usage_error_backoff(&mut failures), Duration::from_secs(60));
    for _ in 0..10 {
        usage_error_backoff(&mut failures);
    }
    assert_eq!(usage_error_backoff(&mut failures), Duration::from_secs(300));
    failures = 0;
    assert_eq!(usage_error_backoff(&mut failures), Duration::from_secs(30));
}

/// The most connections the hub serves at once, every phase counted: reading a request,
/// running a handler, and a WebSocket session. The accept loop answers `503` to any more. A
/// FerroDeck tab uses a handful of short connections and one WebSocket, so 256 leaves room for
/// many tabs, peers and CLI calls; it is low enough that the request buffers an attacker can
/// hold open stay in the low gigabytes at worst (each grows only with the bytes it receives).
pub(crate) const MAX_CONCURRENT_CONNECTIONS: usize = 256;
/// The most upgraded WebSocket sessions at once. Each holds a broadcast receiver and a
/// terminal manager for as long as the client stays.
pub(crate) const MAX_WS_SESSIONS: usize = 64;
/// The most of those the peer tier may hold, so a peer-token holder cannot take every slot from
/// the Owner. A peer's identity (`X-Fl-Agent`) and an Owner's login (`Tailscale-User-Login`) are
/// names the client chooses, so a per-name cap would not bind; the cap is per authority tier.
pub(crate) const MAX_PEER_WS_SESSIONS: usize = MAX_WS_SESSIONS / 2;
/// `Retry-After` seconds on a refused WebSocket upgrade.
const WS_RETRY_AFTER_SECS: u32 = 5;

/// The concurrency caps of one [`HubServer`]. [`HubServer::with_limits`] replaces the defaults;
/// there is no config file key, as for the other server limits in this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Connections in any phase, past which the accept loop answers `503`.
    pub connections: usize,
    /// Upgraded WebSocket sessions in all.
    pub ws_sessions: usize,
    /// Upgraded WebSocket sessions held by peer-tier authority.
    pub peer_ws_sessions: usize,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            connections: MAX_CONCURRENT_CONNECTIONS,
            ws_sessions: MAX_WS_SESSIONS,
            peer_ws_sessions: MAX_PEER_WS_SESSIONS,
        }
    }
}

/// The semaphores behind [`ConnectionLimits`]. A permit is held for exactly as long as what it
/// counts lives, and released by `Drop`, including when the task panics or returns early.
#[derive(Debug, Clone)]
struct ConnectionGates {
    connections: Arc<Semaphore>,
    ws_total: Arc<Semaphore>,
    ws_peer: Arc<Semaphore>,
}

/// The WebSocket slots one session holds; dropping it frees them.
struct WsSlots {
    _total: OwnedSemaphorePermit,
    _peer: Option<OwnedSemaphorePermit>,
}

impl ConnectionGates {
    fn new(limits: ConnectionLimits) -> Self {
        Self {
            connections: Arc::new(Semaphore::new(limits.connections)),
            ws_total: Arc::new(Semaphore::new(limits.ws_sessions)),
            ws_peer: Arc::new(Semaphore::new(limits.peer_ws_sessions)),
        }
    }

    fn try_acquire_ws(&self, authority: &HubAuthority) -> Option<WsSlots> {
        let peer = if authority.is_owner() {
            None
        } else {
            Some(self.ws_peer.clone().try_acquire_owned().ok()?)
        };
        // If this fails, `peer` drops here and frees its slot.
        let total = self.ws_total.clone().try_acquire_owned().ok()?;
        Some(WsSlots {
            _total: total,
            _peer: peer,
        })
    }
}

/// The reply to a connection past the cap (`Retry-After` one second). Fixed bytes: the request is
/// never parsed.
const OVERLOADED_RESPONSE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Refuse `stream` without awaiting, so a slow or hostile client cannot hold up the accept
/// loop: a non-blocking write of a few bytes into a fresh socket buffer, one non-blocking read of
/// at most 1 KiB into a scratch buffer, to discard what has already arrived without keeping or
/// parsing it (closing a socket with unread data resets the connection
/// and can destroy the reply), then the stream drops.
fn reject_overloaded(stream: TcpStream) {
    // `TcpStream::try_write` would do, but it waits on readiness tokio has not polled yet for a
    // stream just accepted, and refuses with `WouldBlock`. A std socket asks the kernel.
    let Ok(mut std_stream) = stream.into_std() else {
        return;
    };
    let _ = std_stream.set_nonblocking(true);
    let _ = std_stream.write(OVERLOADED_RESPONSE);
    let mut scratch = [0u8; 1024];
    let _ = std_stream.read(&mut scratch);
}

/// Bound FerroLoop Hub HTTP/1.1 + `/ws/v1` WebSocket server (spec §2, §3, §4).
pub struct HubServer {
    state: HubState,
    listener: TcpListener,
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    gates: ConnectionGates,
    /// Set when `serve` reconciles restored tmux panes and agents after a host boot.
    boot_reconcile: Option<crate::boot_reconcile::Plan>,
}

impl HubServer {
    /// Bind a [`HubServer`] on `config.listen` (e.g. `"127.0.0.1:8420"` or `"127.0.0.1:0"`).
    pub async fn bind(config: HubServerConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(&config.listen).await?;
        let local_addr = listener.local_addr()?;
        let state = HubState::new(config);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(Self {
            state,
            listener,
            local_addr,
            shutdown_tx,
            shutdown_rx,
            gates: ConnectionGates::new(ConnectionLimits::default()),
            boot_reconcile: None,
        })
    }

    /// Construct a [`HubServer`] from an already-bound `std::net::TcpListener`.
    pub fn from_std(
        config: HubServerConfig,
        std_listener: std::net::TcpListener,
    ) -> io::Result<Self> {
        std_listener.set_nonblocking(true)?;
        let local_addr = std_listener.local_addr()?;
        let listener = TcpListener::from_std(std_listener)?;
        let state = HubState::new(config);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(Self {
            state,
            listener,
            local_addr,
            shutdown_tx,
            shutdown_rx,
            gates: ConnectionGates::new(ConnectionLimits::default()),
            boot_reconcile: None,
        })
    }

    /// Replace the default [`ConnectionLimits`]. Call it before [`HubServer::serve`].
    #[must_use]
    pub fn with_limits(mut self, limits: ConnectionLimits) -> Self {
        self.gates = ConnectionGates::new(limits);
        self
    }

    /// Use the launcher’s Wire route file for Hub lookups, discovery and route writes.
    #[must_use]
    pub fn with_wire_routes_path(mut self, path: PathBuf) -> Self {
        self.state.wire_routes_path = Some(path);
        self
    }

    /// Make [`HubServer::serve`] reconcile the host's restored tmux panes with the agent registry
    /// and tell each active agent once per boot that the host restarted (see
    /// [`crate::boot_reconcile`]). Off by default: it reads the host's tmux and route table, so
    /// only the daemon (`fl hub serve`) turns it on.
    #[must_use]
    pub fn with_boot_reconcile(mut self) -> Self {
        self.boot_reconcile = Some(crate::boot_reconcile::Plan::host());
        self
    }

    /// [`Self::with_boot_reconcile`] with the host and tmux given, so a test never reads the
    /// real ones.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_boot_reconcile_plan(mut self, plan: crate::boot_reconcile::Plan) -> Self {
        self.boot_reconcile = Some(plan);
        self
    }

    /// Whether [`Self::serve`] will run the boot reconciliation.
    #[cfg(test)]
    pub(crate) fn boot_reconcile_enabled(&self) -> bool {
        self.boot_reconcile.is_some()
    }

    /// Bound local socket address (useful when `config.listen` uses port `0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Shared [`HubState`] backing this server.
    pub fn state(&self) -> &HubState {
        &self.state
    }

    /// Return a handle that can signal [`HubServer::serve`] to stop accepting connections.
    pub fn shutdown_handle(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    /// Run the accept loop until shutdown is signaled or an unrecoverable accept error occurs.
    /// A transient accept error (no free descriptors, a connection reset in the queue, ...) is
    /// logged and retried after a backoff; see [`crate::ws_accept`].
    pub async fn serve(self) -> io::Result<()> {
        self.serve_with(|listener| listener, AcceptGuard::default())
            .await
    }

    /// [`HubServer::serve`] with the accept source and the error policy replaced, so a test can
    /// make `accept` fail on cue.
    pub(crate) async fn serve_with<A: Acceptor>(
        self,
        make_acceptor: impl FnOnce(TcpListener) -> A,
        guard: AcceptGuard,
    ) -> io::Result<()> {
        self.serve_with_queue_drain(make_acceptor, guard, drain_ready_session_queues)
            .await
    }

    pub(crate) async fn serve_with_queue_drain<A: Acceptor>(
        self,
        make_acceptor: impl FnOnce(TcpListener) -> A,
        mut guard: AcceptGuard,
        drain_queues: impl Fn(&HubState) + Clone + Send + 'static,
    ) -> io::Result<()> {
        // `shutdown_tx` stays alive for the whole loop: with every sender gone, the receiver
        // reports a change and the loop would end.
        let HubServer {
            state,
            listener,
            shutdown_tx: _shutdown_tx,
            mut shutdown_rx,
            gates,
            boot_reconcile,
            ..
        } = self;
        let mut acceptor = make_acceptor(listener);
        crate::artifact_dirs::ensure_startup_dirs(&state)?;
        let _wire_ingress = crate::api::acp::WireIngress::start(&state)
            .inspect_err(|error| eprintln!("hub: ACP Wire endpoint unavailable: {error}"))
            .ok();
        let run_hosted_reconcile = boot_reconcile.is_some();
        if let Some(plan) = boot_reconcile {
            // Not awaited: the reconciliation never holds up the accept loop. It ends with
            // `serve`: a shutdown stops the passes between two of them.
            let mut stop = shutdown_rx.clone();
            let reconcile_state = state.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = crate::boot_reconcile::run(reconcile_state, plan) => {}
                    _ = stop.wait_for(|down| *down) => {}
                }
            });
        }
        // One hub-owned worker performs scans serially, away from the async accept loop.
        let usage_state = state.clone();
        let mut usage_stop = shutdown_rx.clone();
        tokio::spawn(async move {
            let scheduler = std::sync::Arc::new(std::sync::Mutex::new(
                crate::usage::collector::CollectionScheduler::default(),
            ));
            let mut failures = 0;
            loop {
                let work = usage_state.clone();
                let collector = scheduler.clone();
                let delay = match tokio::task::spawn_blocking(move || {
                    let mut schedule = collector.lock().unwrap_or_else(|e| e.into_inner());
                    crate::usage::collector::collect_hub(&work, &mut schedule)
                })
                .await
                {
                    Ok(Ok(pending)) => {
                        failures = 0;
                        Duration::from_secs(if pending { 1 } else { 30 })
                    }
                    Ok(Err(error))
                        if error
                            .downcast_ref::<crate::usage::collector::UsageUnsupported>()
                            .is_some() =>
                    {
                        eprintln!("usage collector stopped: {error}");
                        break;
                    }
                    Ok(Err(error)) => {
                        eprintln!("usage collector failed: {error}");
                        usage_error_backoff(&mut failures)
                    }
                    Err(error) => {
                        eprintln!("usage collector task failed: {error}");
                        usage_error_backoff(&mut failures)
                    }
                };
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {},
                    _ = usage_stop.wait_for(|down| *down) => break,
                }
            }
        });
        // Independent from hosted recovery: a daemon read can consume its whole deadline.
        if run_hosted_reconcile {
            // Warm registered vendor catalogs asynchronously on daemon boot/restart so live CLI
            // probes (such as `agy --no-server models`) are already populated or in flight before
            // the first UI picker open.
            state.vendor_catalogs.warm_registered(
                crate::vendors_api::CatalogInputs::for_hub(&state),
                crate::vendors_api::At::now(),
            );
            let version_state = state.clone();
            let mut version_stop = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut observer = crate::lifecycle::launch_versions::VersionObserver::default();
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = tick.tick() => {}
                        _ = version_stop.wait_for(|down| *down) => break,
                    }
                    let state = version_state.clone();
                    observer = tokio::task::spawn_blocking(move || {
                        let _ = observer.observe_launches(&state);
                        observer
                    })
                    .await
                    .unwrap_or_default();
                }
            });
        }
        let mut drain_tick = tokio::time::interval(Duration::from_secs(1));
        drain_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut drain_worker = tokio::task::JoinSet::new();
        let mut hosted_reconcile_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + crate::boot_reconcile::RETRY_INTERVAL,
            crate::boot_reconcile::RETRY_INTERVAL,
        );
        hosted_reconcile_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let hosted_reconcile_in_flight =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hosted_blocker_sampler = std::sync::Arc::new(std::sync::Mutex::new(
            crate::lifecycle::blockers::Sampler::default(),
        ));
        // The first tick fires at once: one attachment sweep when the hub starts, then hourly.
        let mut attachment_sweep_tick =
            tokio::time::interval(crate::attachments::ATTACHMENT_SWEEP_INTERVAL);
        attachment_sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut pr_feedback_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + crate::pr_feedback::POLL_INTERVAL,
            crate::pr_feedback::POLL_INTERVAL,
        );
        pr_feedback_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Between a failed accept and the next one the loop sleeps, but only on this arm: the
        // drain, the sweep and shutdown keep running.
        let cooldown = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(cooldown);
        let mut cooling = false;
        let result = loop {
            tokio::select! {
                accept_res = acceptor.accept(), if !cooling => {
                    match guard.on_result(accept_res, std::time::Instant::now()) {
                        AcceptAction::Serve(stream, _peer_addr) => {
                            // The permit is taken before the task exists and moves into it, so
                            // it lives as long as the connection and is freed on any exit.
                            match gates.connections.clone().try_acquire_owned() {
                                Ok(permit) => {
                                    let state = state.clone();
                                    let gates = gates.clone();
                                    tokio::spawn(async move {
                                        let _permit = permit;
                                        let _ = handle_connection(stream, state, gates).await;
                                    });
                                }
                                Err(_) => reject_overloaded(stream),
                            }
                        }
                        AcceptAction::Retry { delay, log } => {
                            if let Some(line) = log {
                                eprintln!("{line}");
                            }
                            cooldown.as_mut().reset(tokio::time::Instant::now() + delay);
                            cooling = true;
                        }
                        AcceptAction::Stop(e) => break Err(e),
                    }
                }
                () = &mut cooldown, if cooling => {
                    cooling = false;
                }
                _ = drain_tick.tick(), if drain_worker.is_empty() => {
                    if !state.queued_session_keys().is_empty() {
                        let state = state.clone();
                        let drain_queues = drain_queues.clone();
                        drain_worker.spawn_blocking(move || drain_queues(&state));
                    }
                }
                _ = drain_worker.join_next(), if !drain_worker.is_empty() => {}
                _ = hosted_reconcile_tick.tick(), if run_hosted_reconcile => {
                    if hosted_reconcile_in_flight
                        .compare_exchange(
                            false,
                            true,
                            std::sync::atomic::Ordering::AcqRel,
                            std::sync::atomic::Ordering::Acquire,
                        )
                        .is_err()
                    {
                        continue;
                    }
                    struct ReconcileFlightGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);
                    impl Drop for ReconcileFlightGuard {
                        fn drop(&mut self) {
                            self.0.store(false, std::sync::atomic::Ordering::Release);
                        }
                    }
                    let flight_guard = ReconcileFlightGuard(hosted_reconcile_in_flight.clone());
                    // Not awaited: hosted session reconcile and respawn never holds up the accept loop.
                    let state = state.clone();
                    let hosted_blocker_sampler = hosted_blocker_sampler.clone();
                    drop(tokio::task::spawn_blocking(move || {
                        let _flight_guard = flight_guard;
                        let _ = crate::lifecycle::reconcile_and_respawn_hosted_sessions_in_hub(&state);
                        if let Ok(mut sampler) = hosted_blocker_sampler.lock() {
                            sampler.reconcile(&state, &crate::api::lifecycle_env(&state), || {
                                fl_host_proto::HostEndpoint::discover().ok()
                            });
                        }
                    }));
                }
                _ = attachment_sweep_tick.tick() => {
                    // Not awaited: a sweep never holds up the accept loop.
                    let state = state.clone();
                    drop(tokio::task::spawn_blocking(move || {
                        crate::attachments::run_attachment_sweep(&state);
                    }));
                }
                _ = pr_feedback_tick.tick() => {
                    // Not awaited: a GitHub poll never holds up the accept loop.
                    let state = state.clone();
                    drop(tokio::task::spawn_blocking(move || {
                        crate::pr_feedback::run_poll(&state);
                    }));
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break Ok(());
                    }
                }
            }
        };
        // Close the listener as soon as shutdown wins. An admitted sweep still
        // finishes its transport and receipt work before serve returns.
        drop(acceptor);
        let _ = drain_worker.join_next().await;
        result
    }
}

fn is_ws_path(path: &str) -> bool {
    path == "/ws/v1" || path == "/api/v1/stream"
}

fn has_websocket_upgrade_header(req: &HttpRequest) -> bool {
    req.headers
        .get("upgrade")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
}

fn authenticate_ws_request(state: &HubState, req: &HttpRequest) -> Option<HubAuthority> {
    match authenticate_headers(state, &req.headers, &req.query) {
        AuthLookup::Authorized(authority) => Some(authority),
        AuthLookup::Rejected | AuthLookup::StoreUnavailable => None,
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: HubState,
    gates: ConnectionGates,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];

    let (req, consumed) = loop {
        match parse_http_request(&buf) {
            Ok(Some(parsed)) => break parsed,
            Ok(None) => {
                if buf.len() >= MAX_HTTP_REQUEST_BYTES {
                    let resp =
                        HttpResponse::json(400, json!({ "error": "HTTP request too large" }));
                    let _ = stream.write_all(&resp.to_http_bytes(false)).await;
                    let _ = stream.flush().await;
                    return Ok(());
                }
                let read_res =
                    tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut chunk)).await;
                match read_res {
                    Ok(Ok(0)) => return Ok(()),
                    Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Ok(()),
                }
            }
            Err(e) => {
                let resp = HttpResponse::json(400, json!({ "error": e }));
                let _ = stream.write_all(&resp.to_http_bytes(false)).await;
                let _ = stream.flush().await;
                return Ok(());
            }
        }
    };

    if is_ws_path(&req.path) {
        let Some(authority) = authenticate_ws_request(&state, &req) else {
            let resp = HttpResponse::json(401, json!({ "error": "unauthorized" }));
            stream.write_all(&resp.to_http_bytes(false)).await?;
            stream.flush().await?;
            return Ok(());
        };

        if req.method != "GET" || !has_websocket_upgrade_header(&req) {
            let resp = HttpResponse::json(
                400,
                json!({ "error": "expected GET request with Upgrade: websocket header" }),
            );
            stream.write_all(&resp.to_http_bytes(false)).await?;
            stream.flush().await?;
            return Ok(());
        }

        let Some(sec_key) = req
            .headers
            .get("sec-websocket-key")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            let resp = HttpResponse::json(400, json!({ "error": "missing Sec-WebSocket-Key" }));
            stream.write_all(&resp.to_http_bytes(false)).await?;
            stream.flush().await?;
            return Ok(());
        };

        let Some(slots) = gates.try_acquire_ws(&authority) else {
            let resp = HttpResponse::json(503, json!({ "error": "too many WebSocket sessions" }))
                .with_header("Retry-After", WS_RETRY_AFTER_SECS.to_string());
            stream.write_all(&resp.to_http_bytes(false)).await?;
            stream.flush().await?;
            return Ok(());
        };

        let accept = compute_accept_key(sec_key);
        let leftover = buf[consumed..].to_vec();
        return handle_websocket_session(stream, state, authority, &accept, leftover, slots).await;
    }

    let is_head = req.method == "HEAD";
    let state_for_http = state.clone();
    let resp = match tokio::task::spawn_blocking(move || handle_http_request(&state_for_http, &req))
        .await
    {
        Ok(r) => r,
        Err(e) => HttpResponse::json(500, json!({ "error": format!("internal task error: {e}") })),
    };

    stream.write_all(&resp.to_http_bytes(is_head)).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_websocket_session(
    mut stream: TcpStream,
    state: HubState,
    authority: HubAuthority,
    accept_key: &str,
    mut read_buf: Vec<u8>,
    // Held until this function returns, whatever the way out.
    _slots: WsSlots,
) -> io::Result<()> {
    let mut bcast_rx = state.subscribe();

    let handshake_resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept_key}\r\n\r\n"
    );
    stream.write_all(handshake_resp.as_bytes()).await?;
    stream.flush().await?;

    let (mut reader, mut writer) = stream.into_split();

    let connected = HubWsFrame {
        channel: "system".to_string(),
        event: "connected".to_string(),
        data: json!({
            "authority": authority,
        }),
    };
    write_ws_json(&mut writer, &connected).await?;

    // The manager owns the bounded output queue: a client that reads slowly holds the child's
    // output back instead of growing the hub's memory (see the `terminal` module comment).
    let mut terminal_mgr = TerminalManager::new();
    let mut tmp = [0u8; 4096];

    let loop_res: io::Result<()> = async {
        loop {
            while let Some(frame) = try_parse_ws_frame(&mut read_buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
            {
                let keep_open = handle_incoming_ws_frame(
                    frame,
                    &state,
                    &authority,
                    &mut terminal_mgr,
                    &mut writer,
                )
                .await?;
                if !keep_open {
                    return Ok(());
                }
            }

            tokio::select! {
                read_res = reader.read(&mut tmp) => {
                    match read_res {
                        Ok(0) => return Ok(()),
                        Ok(n) => {
                            read_buf.extend_from_slice(&tmp[..n]);
                        }
                        Err(e) => return Err(e),
                    }
                }
                bcast_res = bcast_rx.recv() => {
                    match bcast_res {
                        Ok(frame) => {
                            write_ws_json(&mut writer, &frame).await?;
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return Ok(()),
                    }
                }
                Some(term_frame) = terminal_mgr.next_frame() => {
                    write_ws_json(&mut writer, &term_frame).await?;
                }
            }
        }
    }
    .await;

    // `shutdown_all` closes the output queue first, so a reader blocked on a full queue fails
    // at once and the children stop instead of the teardown waiting for them.
    terminal_mgr.shutdown_all().await;
    loop_res
}

async fn handle_incoming_ws_frame(
    frame: WsFrame,
    state: &HubState,
    authority: &HubAuthority,
    terminal_mgr: &mut TerminalManager,
    writer: &mut OwnedWriteHalf,
) -> io::Result<bool> {
    match frame.opcode {
        WsOpcode::Ping => {
            write_ws_raw_frame(writer, WsOpcode::Pong, &frame.payload).await?;
            Ok(true)
        }
        WsOpcode::Pong => Ok(true),
        WsOpcode::Close => {
            let _ = write_ws_raw_frame(writer, WsOpcode::Close, &[]).await;
            Ok(false)
        }
        WsOpcode::Text | WsOpcode::Binary => {
            match serde_json::from_slice::<HubWsFrame>(&frame.payload) {
                Ok(ws_frame) => match ws_frame.channel.as_str() {
                    "system" => {
                        if ws_frame.event == "ping" {
                            let pong = HubWsFrame {
                                channel: "system".to_string(),
                                event: "pong".to_string(),
                                data: ws_frame.data,
                            };
                            write_ws_json(writer, &pong).await?;
                        }
                    }
                    "terminal" => {
                        // Written here, in order, not queued: this loop is the output queue's
                        // only consumer and must not wait on it. For a close or a replacing
                        // open the frames start with what the old session had queued, so its
                        // `exited` is written before the new `opened`.
                        let replies = terminal_mgr
                            .handle_frame(
                                authority,
                                state.config.enable_terminal,
                                &state.config.repo_root,
                                &ws_frame.event,
                                &ws_frame.data,
                            )
                            .await;
                        for reply in &replies {
                            write_ws_json(writer, reply).await?;
                        }
                    }
                    other => {
                        let err_frame = HubWsFrame {
                            channel: "system".to_string(),
                            event: "error".to_string(),
                            data: json!({
                                "status": 400,
                                "message": format!("unsupported channel `{other}`"),
                            }),
                        };
                        write_ws_json(writer, &err_frame).await?;
                    }
                },
                Err(e) => {
                    let err_frame = HubWsFrame {
                        channel: "system".to_string(),
                        event: "error".to_string(),
                        data: json!({
                            "status": 400,
                            "message": format!("invalid JSON WebSocket frame: {e}"),
                        }),
                    };
                    write_ws_json(writer, &err_frame).await?;
                }
            }
            Ok(true)
        }
        WsOpcode::Continuation => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected continuation frame",
        )),
    }
}

async fn write_ws_json(writer: &mut OwnedWriteHalf, frame: &HubWsFrame) -> io::Result<()> {
    let bytes = serde_json::to_vec(frame)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    write_ws_raw_frame(writer, WsOpcode::Text, &bytes).await
}

async fn write_ws_raw_frame(
    writer: &mut OwnedWriteHalf,
    opcode: WsOpcode,
    payload: &[u8],
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(10 + payload.len());
    buf.push(0x80 | (opcode as u8));
    if payload.len() < 126 {
        buf.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        buf.push(126);
        buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        buf.push(127);
        buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    buf.extend_from_slice(payload);
    writer.write_all(&buf).await?;
    writer.flush().await
}

fn opcode_from_u8(b: u8) -> Result<WsOpcode, WsError> {
    match b {
        0x0 => Ok(WsOpcode::Continuation),
        0x1 => Ok(WsOpcode::Text),
        0x2 => Ok(WsOpcode::Binary),
        0x8 => Ok(WsOpcode::Close),
        0x9 => Ok(WsOpcode::Ping),
        0xA => Ok(WsOpcode::Pong),
        other => Err(WsError::Protocol(format!("unknown opcode 0x{other:x}"))),
    }
}

/// Non-destructively check `buf` for a complete RFC 6455 frame; if complete, drain and return it.
pub fn try_parse_ws_frame(buf: &mut Vec<u8>) -> Result<Option<WsFrame>, WsError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let opcode = opcode_from_u8(buf[0] & 0x0F)?;
    let masked = (buf[1] & 0x80) != 0;
    let len_byte = (buf[1] & 0x7F) as usize;

    let (payload_len, mut offset) = if len_byte < 126 {
        (len_byte, 2usize)
    } else if len_byte == 126 {
        if buf.len() < 4 {
            return Ok(None);
        }
        let ext = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        (ext, 4usize)
    } else {
        if buf.len() < 10 {
            return Ok(None);
        }
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&buf[2..10]);
        let ext = usize::try_from(u64::from_be_bytes(arr))
            .map_err(|_| WsError::Protocol("frame payload too large".into()))?;
        (ext, 10usize)
    };

    if payload_len > MAX_WS_PAYLOAD_BYTES {
        return Err(WsError::Protocol(format!(
            "frame payload {payload_len} exceeds maximum ({MAX_WS_PAYLOAD_BYTES})"
        )));
    }

    let mask_len = if masked { 4 } else { 0 };
    let total_frame_len = offset + mask_len + payload_len;
    if buf.len() < total_frame_len {
        return Ok(None);
    }

    let mut mask = [0u8; 4];
    if masked {
        mask.copy_from_slice(&buf[offset..offset + 4]);
        offset += 4;
    }

    let mut payload = buf[offset..offset + payload_len].to_vec();
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }

    buf.drain(..total_frame_len);
    Ok(Some(WsFrame { opcode, payload }))
}

/// Compute RFC 6455 `Sec-WebSocket-Accept` header value for `sec_key`.
pub fn compute_accept_key(sec_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1_digest(&input);
    BASE64.encode(digest)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Synchronous RFC 6455 WebSocket client supporting custom HTTP headers (`Cookie`,
/// `Authorization`, `Tailscale-User-Login`, `X-Fl-Agent`) for `fl-hub` integration testing.
pub struct HubWsClient {
    tcp: StdTcpStream,
    rng: SystemRandom,
}

impl HubWsClient {
    pub fn connect(
        url: &str,
        extra_headers: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<Self, WsError> {
        let rest = url
            .strip_prefix("ws://")
            .ok_or_else(|| WsError::InvalidUrl(url.to_string()))?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let addr = host_port
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no socket addr"))?;
        let mut tcp = StdTcpStream::connect_timeout(&addr, timeout)?;
        tcp.set_nodelay(true)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;

        let rng = SystemRandom::new();
        let mut key_bytes = [0u8; 16];
        rng.fill(&mut key_bytes)
            .map_err(|_| WsError::Handshake("RNG failure".into()))?;
        let sec_key = BASE64.encode(key_bytes);

        let mut req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {sec_key}\r\n\
             Sec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");

        tcp.write_all(req.as_bytes())?;
        tcp.flush()?;

        let mut hdr_buf = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while hdr_buf.len() < 16_384 {
            let n = tcp.read(&mut byte)?;
            if n == 0 {
                return Err(WsError::Handshake("unexpected EOF reading headers".into()));
            }
            hdr_buf.push(byte[0]);
            if hdr_buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let hdr_str = String::from_utf8_lossy(&hdr_buf);
        let mut lines = hdr_str.lines();
        let status_line = lines.next().unwrap_or("");
        if !status_line.starts_with("HTTP/1.1 101") {
            return Err(WsError::Handshake(format!(
                "expected 101 Switching Protocols, got `{status_line}`"
            )));
        }
        let expected_accept = compute_accept_key(&sec_key);
        let mut accept_ok = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
                && v.trim() == expected_accept
            {
                accept_ok = true;
            }
        }
        if !accept_ok {
            return Err(WsError::Handshake(
                "missing or mismatched Sec-WebSocket-Accept header".into(),
            ));
        }

        Ok(Self { tcp, rng })
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.tcp.set_read_timeout(dur)
    }

    pub fn send_frame(&mut self, frame: &HubWsFrame) -> Result<(), WsError> {
        let payload = serde_json::to_vec(frame)?;
        self.write_raw_frame(WsOpcode::Text, &payload)
    }

    pub fn recv_frame(&mut self) -> Result<HubWsFrame, WsError> {
        loop {
            let raw = self.read_raw_frame()?;
            match raw.opcode {
                WsOpcode::Text | WsOpcode::Binary => {
                    return Ok(serde_json::from_slice(&raw.payload)?);
                }
                WsOpcode::Ping => {
                    self.write_raw_frame(WsOpcode::Pong, &raw.payload)?;
                }
                WsOpcode::Pong => continue,
                WsOpcode::Close => {
                    let _ = self.write_raw_frame(WsOpcode::Close, &[]);
                    return Err(WsError::Closed);
                }
                WsOpcode::Continuation => {
                    return Err(WsError::Protocol("unexpected continuation frame".into()));
                }
            }
        }
    }

    pub fn close(&mut self) -> Result<(), WsError> {
        self.write_raw_frame(WsOpcode::Close, &[])
    }

    fn write_raw_frame(&mut self, opcode: WsOpcode, payload: &[u8]) -> Result<(), WsError> {
        let mut buf = Vec::with_capacity(14 + payload.len());
        buf.push(0x80 | (opcode as u8));
        if payload.len() < 126 {
            buf.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            buf.push(0x80 | 126);
            buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            buf.push(0x80 | 127);
            buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        self.rng
            .fill(&mut mask)
            .map_err(|_| WsError::Protocol("RNG failure".into()))?;
        buf.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            buf.push(b ^ mask[i & 3]);
        }
        self.tcp.write_all(&buf)?;
        self.tcp.flush()?;
        Ok(())
    }

    fn read_raw_frame(&mut self) -> Result<WsFrame, WsError> {
        let mut hdr = [0u8; 2];
        if let Err(e) = self.tcp.read_exact(&mut hdr) {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                return Err(WsError::Closed);
            }
            return Err(WsError::Io(e));
        }
        let opcode = opcode_from_u8(hdr[0] & 0x0F)?;
        let masked = (hdr[1] & 0x80) != 0;
        let mut len = (hdr[1] & 0x7F) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            self.tcp.read_exact(&mut ext)?;
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            self.tcp.read_exact(&mut ext)?;
            len = usize::try_from(u64::from_be_bytes(ext))
                .map_err(|_| WsError::Protocol("frame payload too large".into()))?;
        }
        let mut mask = [0u8; 4];
        if masked {
            self.tcp.read_exact(&mut mask)?;
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            self.tcp.read_exact(&mut payload)?;
        }
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        Ok(WsFrame { opcode, payload })
    }
}

/// WebSocket channel carrying live interactive ACP control, permission, config, and usage events.
pub const ACP_WS_CHANNEL: &str = "acp";
/// Event name emitted when an interactive ACP session opens a pending permission prompt.
pub const ACP_EVENT_PERMISSION_REQUESTED: &str = "acp.permission_requested";
/// Event name emitted when an interactive ACP permission prompt resolves or becomes unknown.
pub const ACP_EVENT_PERMISSION_RESOLVED: &str = "acp.permission_resolved";
/// Event name emitted when an interactive ACP session's advertised live config changes.
pub const ACP_EVENT_CONFIG_UPDATED: &str = "acp.config_updated";
/// Event name emitted when an interactive ACP session reports updated context/token usage.
pub const ACP_EVENT_USAGE_UPDATED: &str = "acp.usage_updated";

/// Normalized outcome reported for an interactive ACP permission response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpPermissionOutcome {
    Confirmed,
    CancelledOrExpired,
    OutcomeUnknown,
}

impl AcpPermissionOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::CancelledOrExpired => "cancelled_or_expired",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

/// Payload for [`ACP_EVENT_PERMISSION_REQUESTED`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpPermissionRequestedEvent {
    pub session_id: String,
    pub permission: InteractivePendingPermission,
}

/// Payload for [`ACP_EVENT_PERMISSION_RESOLVED`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpPermissionResolvedEvent {
    pub session_id: String,
    pub permission_id: String,
    pub outcome: AcpPermissionOutcome,
}

/// Payload for [`ACP_EVENT_CONFIG_UPDATED`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpConfigUpdatedEvent {
    pub session_id: String,
    pub config: InteractiveSessionConfig,
}

/// Payload for [`ACP_EVENT_USAGE_UPDATED`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpUsageUpdatedEvent {
    pub session_id: String,
    pub usage: InteractiveUsageSnapshot,
}

/// Construct a [`HubWsFrame`] for [`ACP_EVENT_PERMISSION_REQUESTED`].
pub fn acp_permission_requested_frame(
    session_id: impl Into<String>,
    permission: InteractivePendingPermission,
) -> HubWsFrame {
    let payload = AcpPermissionRequestedEvent {
        session_id: session_id.into(),
        permission,
    };
    HubWsFrame {
        channel: ACP_WS_CHANNEL.to_string(),
        event: ACP_EVENT_PERMISSION_REQUESTED.to_string(),
        data: serde_json::to_value(payload).unwrap_or_else(|_| json!({})),
    }
}

/// Construct a [`HubWsFrame`] for [`ACP_EVENT_PERMISSION_RESOLVED`].
pub fn acp_permission_resolved_frame(
    session_id: impl Into<String>,
    permission_id: impl Into<String>,
    outcome: AcpPermissionOutcome,
) -> HubWsFrame {
    let payload = AcpPermissionResolvedEvent {
        session_id: session_id.into(),
        permission_id: permission_id.into(),
        outcome,
    };
    HubWsFrame {
        channel: ACP_WS_CHANNEL.to_string(),
        event: ACP_EVENT_PERMISSION_RESOLVED.to_string(),
        data: serde_json::to_value(payload).unwrap_or_else(|_| json!({})),
    }
}

/// Construct a [`HubWsFrame`] for [`ACP_EVENT_CONFIG_UPDATED`].
pub fn acp_config_updated_frame(
    session_id: impl Into<String>,
    config: InteractiveSessionConfig,
) -> HubWsFrame {
    let payload = AcpConfigUpdatedEvent {
        session_id: session_id.into(),
        config,
    };
    HubWsFrame {
        channel: ACP_WS_CHANNEL.to_string(),
        event: ACP_EVENT_CONFIG_UPDATED.to_string(),
        data: serde_json::to_value(payload).unwrap_or_else(|_| json!({})),
    }
}

/// Construct a [`HubWsFrame`] for [`ACP_EVENT_USAGE_UPDATED`].
pub fn acp_usage_updated_frame(
    session_id: impl Into<String>,
    usage: InteractiveUsageSnapshot,
) -> HubWsFrame {
    let payload = AcpUsageUpdatedEvent {
        session_id: session_id.into(),
        usage,
    };
    HubWsFrame {
        channel: ACP_WS_CHANNEL.to_string(),
        event: ACP_EVENT_USAGE_UPDATED.to_string(),
        data: serde_json::to_value(payload).unwrap_or_else(|_| json!({})),
    }
}

/// Broadcast [`ACP_EVENT_PERMISSION_REQUESTED`] to all connected `/ws/v1` clients.
#[allow(dead_code)] // Consumed by Phase 2B Hub ACP session observer bridge.
pub fn broadcast_acp_permission_requested(
    state: &HubState,
    session_id: impl Into<String>,
    permission: InteractivePendingPermission,
) {
    let frame = acp_permission_requested_frame(session_id, permission);
    state.broadcast(&frame.channel, &frame.event, frame.data);
}

/// Broadcast [`ACP_EVENT_PERMISSION_RESOLVED`] to all connected `/ws/v1` clients.
pub fn broadcast_acp_permission_resolved(
    state: &HubState,
    session_id: impl Into<String>,
    permission_id: impl Into<String>,
    outcome: AcpPermissionOutcome,
) {
    let frame = acp_permission_resolved_frame(session_id, permission_id, outcome);
    state.broadcast(&frame.channel, &frame.event, frame.data);
}

/// Broadcast [`ACP_EVENT_CONFIG_UPDATED`] to all connected `/ws/v1` clients.
pub fn broadcast_acp_config_updated(
    state: &HubState,
    session_id: impl Into<String>,
    config: InteractiveSessionConfig,
) {
    let frame = acp_config_updated_frame(session_id, config);
    state.broadcast(&frame.channel, &frame.event, frame.data);
}

/// Broadcast [`ACP_EVENT_USAGE_UPDATED`] to all connected `/ws/v1` clients.
#[allow(dead_code)] // Consumed by Phase 2B Hub ACP session observer bridge.
pub fn broadcast_acp_usage_updated(
    state: &HubState,
    session_id: impl Into<String>,
    usage: InteractiveUsageSnapshot,
) {
    let frame = acp_usage_updated_frame(session_id, usage);
    state.broadcast(&frame.channel, &frame.event, frame.data);
}

#[cfg(test)]
mod acp_ws_event_tests {
    use super::*;
    use fl_core::vendor_adapter::{
        AdapterIdentityBinding, InteractiveConfigAxis, InteractiveConfigOption, PermissionRequest,
    };

    #[test]
    fn acp_ws_frames_serialize_expected_channel_event_and_payloads() {
        let permission = InteractivePendingPermission {
            request: PermissionRequest {
                binding: AdapterIdentityBinding {
                    agent_id: "fiona".into(),
                    host_session: "sess-1".into(),
                    vendor_session_id: Some("v-sess-1".into()),
                    pid_birth: None,
                    generation: 1,
                },
                turn_id: "turn-7".into(),
                request_id: "perm-42".into(),
            },
            tool_call_id: "tc-99".into(),
            tool_name: Some("run_command".into()),
            title: Some("Run tests".into()),
            allow_once_available: true,
            deny_available: true,
        };
        let requested = acp_permission_requested_frame("sess-1", permission.clone());
        assert_eq!(requested.channel, ACP_WS_CHANNEL);
        assert_eq!(requested.event, ACP_EVENT_PERMISSION_REQUESTED);
        let decoded_req: AcpPermissionRequestedEvent =
            serde_json::from_value(requested.data).unwrap();
        assert_eq!(decoded_req.session_id, "sess-1");
        assert_eq!(decoded_req.permission, permission);

        let resolved = acp_permission_resolved_frame(
            "sess-1",
            "perm-42",
            AcpPermissionOutcome::OutcomeUnknown,
        );
        assert_eq!(resolved.channel, ACP_WS_CHANNEL);
        assert_eq!(resolved.event, ACP_EVENT_PERMISSION_RESOLVED);
        assert_eq!(
            resolved.data,
            json!({
                "session_id": "sess-1",
                "permission_id": "perm-42",
                "outcome": "outcome_unknown",
            })
        );

        let config = InteractiveSessionConfig {
            model: Some(InteractiveConfigAxis {
                id: "model".into(),
                name: "Model".into(),
                current_value: "model-a".into(),
                options: vec![InteractiveConfigOption {
                    value: "model-a".into(),
                    name: "Model A".into(),
                    description: None,
                }],
            }),
            thought_level: None,
            mode: None,
            tier_name: Some("Standard".into()),
        };
        let cfg_frame = acp_config_updated_frame("sess-1", config.clone());
        assert_eq!(cfg_frame.channel, ACP_WS_CHANNEL);
        assert_eq!(cfg_frame.event, ACP_EVENT_CONFIG_UPDATED);
        let decoded_cfg: AcpConfigUpdatedEvent = serde_json::from_value(cfg_frame.data).unwrap();
        assert_eq!(decoded_cfg.session_id, "sess-1");
        assert_eq!(decoded_cfg.config, config);

        let usage = InteractiveUsageSnapshot {
            used_tokens: Some(12_500),
            context_window_tokens: Some(200_000),
            input_tokens: Some(10_000),
            output_tokens: Some(2_500),
            cached_read_tokens: Some(4_000),
            cached_write_tokens: Some(1_200),
            thought_tokens: Some(500),
            total_tokens: Some(12_500),
        };
        let usage_frame = acp_usage_updated_frame("sess-1", usage.clone());
        assert_eq!(usage_frame.channel, ACP_WS_CHANNEL);
        assert_eq!(usage_frame.event, ACP_EVENT_USAGE_UPDATED);
        let decoded_usage: AcpUsageUpdatedEvent = serde_json::from_value(usage_frame.data).unwrap();
        assert_eq!(decoded_usage.session_id, "sess-1");
        assert_eq!(decoded_usage.usage, usage);

        let unmeasured = InteractiveUsageSnapshot {
            used_tokens: None,
            context_window_tokens: None,
            input_tokens: Some(1_000),
            output_tokens: Some(500),
            cached_read_tokens: None,
            cached_write_tokens: Some(250),
            thought_tokens: None,
            total_tokens: Some(1_500),
        };
        let unmeasured_frame = acp_usage_updated_frame("sess-1", unmeasured.clone());
        assert!(unmeasured_frame.data["usage"].get("used_tokens").is_none());
        assert!(
            unmeasured_frame.data["usage"]
                .get("context_window_tokens")
                .is_none()
        );
        assert_eq!(unmeasured_frame.data["usage"]["cached_write_tokens"], 250);
        let decoded_unmeasured: AcpUsageUpdatedEvent =
            serde_json::from_value(unmeasured_frame.data).unwrap();
        assert_eq!(decoded_unmeasured.usage, unmeasured);
    }
}
