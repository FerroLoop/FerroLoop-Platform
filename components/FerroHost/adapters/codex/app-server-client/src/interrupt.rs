//! Single-connection Codex 0.180.0 interrupt. Schema coverage alone is not
//! evidence of a live vendor run.
use super::*;
use ferrohost_contracts::interactive::{
    InteractiveOperation, Qualification, TurnInterrupt, TurnRequest, require_operation,
};
use ferrohost_contracts::{
    Adapter, AdapterIdentityBinding, TurnDeliveryOutcome, VendorDaemonLaunchEvidence,
};
use std::path::PathBuf;
use std::sync::Mutex;

// The server speaks the protocol. A newer CLI executable does not qualify an
// already-running daemon, and this qualification does not cover queue methods.
const SUPPORTED: &[Qualification] = &[Qualification {
    version: "0.180.0",
    operations: &[InteractiveOperation::Interrupt],
}];

/// An observed turn and the one connection on which it may be interrupted.
pub struct PreparedInterrupt {
    binding: AdapterIdentityBinding,
    turn_id: String,
    socket: PathBuf,
    identity: (u64, u64, i64, i64),
    conn: Mutex<Option<Conn>>,
}

impl std::fmt::Debug for PreparedInterrupt {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("PreparedInterrupt")
            .finish_non_exhaustive()
    }
}

impl Adapter for PreparedInterrupt {
    fn vendor_id(&self) -> &'static str {
        "codex"
    }
}

// The app-server belongs to this user. Keep the connected descriptor for
// preflight and submission, and also recheck the path at the mutation boundary.
#[cfg(target_os = "linux")]
pub(super) fn local_peer_pid(stream: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt initializes this buffer on success. Check the returned
    // size before reading it. The borrowed socket stays open for the call.
    unsafe {
        if libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut len,
        ) != 0
            || len as usize != std::mem::size_of::<libc::ucred>()
        {
            return None;
        }
        let peer = credentials.assume_init();
        if peer.pid <= 0 || peer.uid != libc::geteuid() {
            return None;
        }
        u32::try_from(peer.pid).ok()
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn local_peer_pid(_: &UnixStream) -> Option<u32> {
    None
}

impl PreparedInterrupt {
    /// Read the exact thread and newest turn without loading a conversation,
    /// starting a turn, or changing queued input. The deadline covers the write too.
    pub fn observe(
        socket: &Path,
        binding: &AdapterIdentityBinding,
        cwd: Option<&Path>,
        timeout: Duration,
        check_socket: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<Self, String> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or("invalid interrupt deadline")?;
        let thread = binding
            .vendor_session_id
            .as_deref()
            .ok_or("missing native thread")?;
        if !socket.is_absolute()
            || thread.len() != 36
            || !thread.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        {
            return Err("invalid local interrupt target".into());
        }
        TurnRequest::new(binding, thread).map_err(|e| e.to_string())?;
        let identity = VendorDaemonLaunchEvidence::socket_identity(socket)
            .ok_or("interrupt socket unavailable")?;
        let stream = connect_for_steering(socket, deadline, check_socket)
            .map_err(|_| "cannot connect to interrupt socket")?;
        if local_peer_pid(&stream).is_none()
            || VendorDaemonLaunchEvidence::socket_identity(socket) != Some(identity)
        {
            return Err("cannot confirm local interrupt peer".into());
        }
        let mut conn = Conn {
            stream,
            rbuf: Vec::new(),
            rng: SystemRandom::new(),
            deadline,
        };
        conn.handshake().map_err(|_| "interrupt handshake failed")?;
        let rpc = |c: &mut Conn, id, method: &str, params| -> Result<Value, String> {
            c.send_json(&json!({"id": id, "method":method, "params":params}))
                .and_then(|()| c.await_exact_rpc_reply(id, method))
                .ok()
                .and_then(Result::ok)
                .ok_or_else(|| format!("interrupt preflight could not confirm {method}"))
        };
        let init = rpc(
            &mut conn,
            1,
            "initialize",
            json!({"clientInfo":{"name":"ferroloop","version":"0.1.0"}}),
        )?;
        require_operation(
            SUPPORTED,
            InteractiveOperation::Interrupt,
            extract_codex_server_version(&init),
        )
        .map_err(|e| e.to_string())?;
        conn.send_json(&json!({"method":"initialized","params":{}}))?;
        let result = rpc(
            &mut conn,
            2,
            "thread/read",
            json!({"threadId":thread,"includeTurns":false}),
        )?;
        let observed = &result["thread"];
        if observed["id"].as_str() != Some(thread)
            || observed["status"]["type"].as_str() != Some("active")
            || cwd.is_some_and(|expected| {
                !expected.is_absolute()
                    || expected.to_str().is_none()
                    || observed["cwd"].as_str() != expected.to_str()
            })
        {
            return Err("interrupt requires the exact active thread and workspace".into());
        }
        let turns = rpc(
            &mut conn,
            3,
            "thread/turns/list",
            json!({"threadId":thread,"limit":1,"sortDirection":"desc","itemsView":"notLoaded"}),
        )?;
        let turn_id = active_turn_from_latest_page(&turns, thread)
            .map_err(|_| "interrupt requires an unambiguous active turn")?;
        TurnRequest::new(binding, turn_id).map_err(|e| e.to_string())?;
        if turn_id.len() > 256 {
            return Err("invalid active turn identity".into());
        }
        Ok(Self {
            binding: binding.clone(),
            turn_id: turn_id.into(),
            socket: socket.to_owned(),
            identity,
            conn: Mutex::new(Some(conn)),
        })
    }

    pub fn turn_id(&self) -> &str {
        &self.turn_id
    }
}

impl TurnInterrupt for PreparedInterrupt {
    fn interrupt(
        &self,
        binding: &AdapterIdentityBinding,
        turn_id: &str,
        timeout: Duration,
    ) -> TurnDeliveryOutcome {
        let refuse = |reason: &str| TurnDeliveryOutcome::Rejected {
            reason: reason.into(),
        };
        if binding != &self.binding || turn_id != self.turn_id {
            return refuse("interrupt binding or active turn changed");
        }
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return refuse("invalid interrupt deadline");
        };
        let Some(mut conn) = self.conn.lock().ok().and_then(|mut c| c.take()) else {
            return refuse("interrupt was already attempted");
        };
        conn.deadline = conn.deadline.min(deadline);
        if VendorDaemonLaunchEvidence::socket_identity(&self.socket) != Some(self.identity)
            || conn.io_budget().is_err()
        {
            return refuse("interrupt socket changed or deadline expired");
        }
        let method = "turn/interrupt";
        let request = json!({"id":4,"method":method,"params":{"threadId":binding.vendor_session_id,"turnId":turn_id}});
        // The generated response type is an empty object. A successful write,
        // EOF, or an unrelated RPC reply does not confirm acceptance.
        match conn
            .send_json(&request)
            .and_then(|()| conn.await_exact_rpc_reply(4, method))
        {
            Ok(Ok(result)) if result.as_object().is_some_and(|value| value.is_empty()) => {
                TurnDeliveryOutcome::Accepted {
                    turn_id: Some(turn_id.into()),
                }
            }
            _ => TurnDeliveryOutcome::OutcomeUnknown {
                stage: method.into(),
                message: "interrupt acknowledgement unconfirmed; check the turn before retrying"
                    .into(),
            },
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::fake_server::{ServerConn, serve};
    use std::os::unix::net::UnixListener;

    const THREAD: &str = "019df4e5-99d9-727b-926d-5b4c819270b7";
    const TIMEOUT: Duration = Duration::from_secs(3);
    fn binding() -> AdapterIdentityBinding {
        AdapterIdentityBinding::new("agent", 2, "slot", None).with_vendor_session_id(THREAD)
    }

    fn initialize(c: &mut ServerConn, version: &str) {
        c.handshake();
        assert_eq!(c.expect_json()["method"], "initialize");
        c.send_text(
            &json!({"id":1,"result":{"userAgent":format!("Codex Desktop/{version} (Linux)")}})
                .to_string(),
        );
    }

    fn active(c: &mut ServerConn, id: &str, cwd: &str) {
        initialize(c, "0.180.0");
        assert_eq!(c.expect_json()["method"], "initialized");
        assert_eq!(
            c.expect_json(),
            json!({"id":2,"method":"thread/read","params":{"threadId":THREAD,"includeTurns":false}})
        );
        c.send_text(
            &json!({"id":2,"result":{"thread":{"id":id,"cwd":cwd,"status":{"type":"active"}}}})
                .to_string(),
        );
    }

    fn preflight(c: &mut ServerConn, status: &str) {
        active(c, THREAD, "/work");
        assert_eq!(
            c.expect_json(),
            json!({"id":3,"method":"thread/turns/list","params":{"threadId":THREAD,"limit":1,"sortDirection":"desc","itemsView":"notLoaded"}})
        );
        c.send_text(
            &json!({"id":3,"result":{"data":[{"id":"turn-1","status":status}]}}).to_string(),
        );
    }

    fn fixture(
        script: impl FnOnce(&mut ServerConn) + Send + 'static,
        check: impl FnOnce(Result<PreparedInterrupt, String>, &Path),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sock");
        let listener = Box::new(UnixListener::bind(&path).unwrap());
        let server = serve(listener, script);
        let prepared = PreparedInterrupt::observe(
            &path,
            &binding(),
            Some(Path::new("/work")),
            TIMEOUT,
            |_| Ok(()),
        );
        check(prepared, &path);
        server.join().unwrap();
    }

    #[test]
    fn preflight_refuses_unqualified_or_unrelated_evidence_without_writing() {
        for case in 0..4 {
            fixture(
                move |c| {
                    match case {
                        0 => initialize(c, "0.181.0"),
                        1 => active(c, "other", "/work"),
                        2 => active(c, THREAD, "/other"),
                        _ => preflight(c, "completed"),
                    }
                    assert!(c.read_client_frame().is_none());
                },
                |result, _| assert!(result.is_err()),
            );
        }
    }

    #[test]
    fn stale_binding_turn_deadline_and_replaced_socket_never_receive_an_interrupt() {
        for case in 0..4 {
            fixture(
                |c| {
                    preflight(c, "inProgress");
                    assert!(c.read_client_frame().is_none());
                },
                |result, path| {
                    let prepared = result.unwrap();
                    let mut request = binding();
                    if case == 0 {
                        request.generation += 1;
                    }
                    if case == 1 {
                        std::fs::remove_file(path).unwrap();
                    }
                    let _other = (case == 1).then(|| UnixListener::bind(path).unwrap());
                    let id = if case == 2 { "turn-2" } else { "turn-1" };
                    let timeout = if case == 3 { Duration::ZERO } else { TIMEOUT };
                    assert!(prepared.interrupt(&request, id, timeout).is_rejected());
                },
            );
        }
    }

    #[test]
    fn single_write_accepts_only_exact_ack_and_never_repeats_on_uncertainty() {
        for reply in [
            Some(r#"{"id":4,"result":{}}"#),
            None,
            Some(r#"{"id":4,"result":{"turnId":"other"}}"#),
            Some(r#"{"id":4,"id":4,"result":{}}"#),
            Some(r#"{"id":3,"result":{}}"#),
            Some(r#"{"id":4,"result":{},"error":null}"#),
        ] {
            fixture(
                move |c| {
                    preflight(c, "inProgress");
                    assert_eq!(
                        c.expect_json(),
                        json!({"id":4,"method":"turn/interrupt","params":{"threadId":THREAD,"turnId":"turn-1"}})
                    );
                    if let Some(reply) = reply {
                        c.send_text(reply);
                        assert!(c.read_client_frame().is_none());
                    }
                },
                |result, _| {
                    let prepared = result.unwrap();
                    let outcome = prepared.interrupt(&binding(), prepared.turn_id(), TIMEOUT);
                    if reply == Some(r#"{"id":4,"result":{}}"#) {
                        assert_eq!(
                            outcome,
                            TurnDeliveryOutcome::Accepted {
                                turn_id: Some("turn-1".into())
                            }
                        );
                    } else {
                        assert!(outcome.is_outcome_unknown(), "{outcome:?}");
                    }
                    assert!(
                        prepared
                            .interrupt(&binding(), prepared.turn_id(), TIMEOUT)
                            .is_rejected()
                    );
                },
            );
        }
    }
}
