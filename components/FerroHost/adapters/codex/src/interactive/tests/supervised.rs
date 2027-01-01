use std::fs;
use std::io::Read;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::thread;

use ferrohost_contracts::interactive::{PendingPermission, PermissionDecision, PermissionRequest};

use super::*;

const FIXTURE_PID: &str = "fixture-pid";
const FIXTURE_MODE: &str = "fixture-mode";
const FIXTURE_CALLS: &str = "fixture-calls";
const FIXTURE_BOUND: &str = "fixture-bound";
const FIXTURE_LISTEN: &str = "fixture-listen";
const FIXTURE_RECEIVED: &str = "fixture-received";
const FAKE_EXEC_ENV: &str = "FERROHOST_CODEX_C1_FAKE_EXEC";

struct PrivateFixture {
    home: TempDir,
    factory: CodexInteractiveSessionFactory,
}

impl PrivateFixture {
    fn new(mode: &str) -> Self {
        let home = tempfile::Builder::new().prefix("c1-").tempdir().unwrap();
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let endpoint = home.path().join(crate::CODEX_CONTROL_SOCKET_REL);
        let parent = endpoint.parent().unwrap();
        fs::create_dir(parent).unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(home.path().join(FIXTURE_MODE), mode).unwrap();
        let executable = home.path().join("fake-app-server");
        let test_executable = std::env::current_exe().unwrap();
        let escaped = test_executable.to_str().unwrap().replace('\'', "'\"'\"'");
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\n[ \"$#\" -eq 3 ] && [ \"$1\" = 'app-server' ] && [ \"$2\" = '--listen' ] && [ \"$3\" = 'unix://' ] || exit 97\n\
                 {FAKE_EXEC_ENV}=1 exec '{escaped}' --exact interactive::tests::supervised::fake_exec_entry\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let factory = CodexInteractiveSessionFactory::with_supervised_endpoint(
            executable,
            home.path().into(),
        );
        Self { home, factory }
    }

    fn socket(&self) -> PathBuf {
        self.home.path().join(crate::CODEX_CONTROL_SOCKET_REL)
    }

    fn pid(&self) -> u32 {
        let deadline = Instant::now() + TEST_WAIT;
        loop {
            if let Ok(pid) = fs::read_to_string(self.home.path().join(FIXTURE_PID))
                && let Ok(pid) = pid.parse()
            {
                return pid;
            }
            assert!(
                Instant::now() < deadline,
                "offline fake executable was never entered"
            );
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn has_home_lease(&self) -> bool {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| fs::read_link(entry.path()).ok())
            .any(|target| target == self.home.path())
    }

    fn wait_for_received(&self, expected: &[u8]) {
        let received = self.home.path().join(FIXTURE_RECEIVED);
        let deadline = Instant::now() + TEST_WAIT;
        while fs::read(&received).ok().as_deref() != Some(expected) {
            assert!(
                Instant::now() < deadline,
                "worker did not receive the expected request"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn wait_for_reap(&self) {
        let pid = self.pid();
        let deadline = Instant::now() + TEST_WAIT;
        while Path::new(&format!("/proc/{pid}")).exists() || self.has_home_lease() {
            assert!(
                Instant::now() < deadline,
                "the owned worker or its home lease survived"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn assert_no_socket_anchor(&self) {
        let socket = self.socket();
        let control = socket.parent().unwrap();
        assert!(
            fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(Result::ok)
                .filter_map(|entry| fs::read_link(entry.path()).ok())
                .all(|target| !target.starts_with(control)),
            "a supervised socket pathname descriptor was leaked",
        );
    }

    fn assert_clean(&self) {
        let pid = self.pid();
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "owned worker {pid} survived"
        );
        assert_eq!(
            open_connections(pid),
            0,
            "owned worker {pid} connection was leaked"
        );
        assert!(!self.has_home_lease(), "the private home lease was leaked");
        self.assert_no_socket_anchor();
    }

    fn open(&self) -> Result<CodexInteractiveSession, VendorAdapterError> {
        self.factory.open(
            &bind(),
            self.home.path(),
            interactive_permissions(Posture::Ask, true).unwrap(),
            None,
            TEST_WAIT,
        )
    }
}

fn socket_peer_pid(fd: RawFd) -> Option<u32> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of_val(&credentials) as libc::socklen_t;
    // SO_PEERCRED only inspects the kernel-owned socket; unrelated or closed FDs return an error.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut credentials).cast(),
            &mut size,
        )
    };
    (result == 0).then_some(credentials.pid as u32)
}

fn open_connections(pid: u32) -> usize {
    fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter(|&fd| socket_peer_pid(fd) == Some(pid))
        .count()
}

#[test]
fn fake_exec_entry() {
    if std::env::var_os(FAKE_EXEC_ENV).as_deref() != Some("1".as_ref()) {
        return;
    }
    let home = PathBuf::from(std::env::var_os("CODEX_HOME").unwrap());
    assert_eq!(std::env::var_os("HOME").as_deref(), Some(home.as_os_str()));
    assert_eq!(std::env::current_dir().unwrap(), home);
    for key in ["OPENAI_API_KEY", "AGENT_PERSONA", "PATH"] {
        assert!(
            std::env::var_os(key).is_none(),
            "unexpected inherited {key}"
        );
    }
    assert!(
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| fs::read_link(entry.path()).ok())
            .all(|target| !target.ends_with("fixture-inheritable-fd")),
        "the worker inherited a parent descriptor"
    );
    fs::write(home.join(FIXTURE_PID), std::process::id().to_string()).unwrap();
    let mode = fs::read_to_string(home.join(FIXTURE_MODE)).unwrap();
    if matches!(mode.as_str(), "no-listener" | "wrong-peer") {
        thread::sleep(Duration::from_secs(15));
        return;
    }
    let socket = home.join(crate::CODEX_CONTROL_SOCKET_REL);
    if mode == "symlink" {
        let target = socket.with_extension("real");
        let _listener = UnixListener::bind(&target).unwrap();
        symlink(target, socket).unwrap();
        thread::sleep(Duration::from_secs(15));
        return;
    }
    let listener = if mode == "bound-before-listen" {
        use socket2::{Domain, SockAddr, Socket, Type};

        let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        listener.bind(&SockAddr::unix(&socket).unwrap()).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(home.join(FIXTURE_BOUND), b"bound").unwrap();
        let deadline = Instant::now() + TEST_WAIT;
        while !home.join(FIXTURE_LISTEN).exists() {
            assert!(Instant::now() < deadline, "listener was never released");
            thread::sleep(Duration::from_millis(1));
        }
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        listener.listen(1).unwrap();
        let descriptor: std::os::fd::OwnedFd = listener.into();
        UnixListener::from(descriptor)
    } else {
        UnixListener::bind(&socket).unwrap()
    };
    let server = serve(Box::new(listener), move |conn| match mode.as_str() {
        "replaced" => {
            conn.handshake();
            let initialize = rpc(conn, "initialize");
            fs::rename(&socket, socket.with_extension("original")).unwrap();
            fs::write(&socket, b"foreign replacement").unwrap();
            reply(conn, &initialize, json!({"userAgent":"codex-cli/0.180.0"}));
            assert!(conn.read_client_frame().is_none());
        }
        "resume-mismatch" => {
            ready(conn);
            let resume = conn.expect_json();
            let method = resume["method"].as_str().unwrap();
            fs::write(home.join(FIXTURE_CALLS), method).unwrap();
            assert_eq!(method, "thread/resume");
            assert_eq!(
                resume["params"],
                json!({"threadId":THREAD,"excludeTurns":true})
            );
            reply(conn, &resume, allocation(&home, OTHER));
            if let Some(frame) = conn.read_client_frame()
                && frame.opcode == OP_TEXT
            {
                fs::write(home.join(FIXTURE_CALLS), b"unexpected additional request").unwrap();
            }
        }
        "stalled-attach" => {
            conn.handshake();
            rpc(conn, "initialize");
            thread::sleep(Duration::from_secs(15));
        }
        "accepted-receipt" | "rejected-receipt" | "unknown-receipt" | "waiting-receipt" => {
            serve_receipt(conn, &home, &mode);
        }
        "pending-turn-preflight" => {
            boot(conn, &home);
            rpc(conn, "thread/read");
            fs::write(home.join(FIXTURE_RECEIVED), b"thread/read").unwrap();
            if let Some(frame) = conn.read_client_frame() {
                assert_eq!(frame.opcode, OP_CLOSE, "no turn write was expected");
            }
        }
        "ready" | "bound-before-listen" => {
            boot(conn, &home);
            while let Some(frame) = conn.read_client_frame() {
                if frame.opcode == OP_CLOSE {
                    break;
                }
                let request = frame.json();
                match request["method"].as_str() {
                    Some("thread/read") => {
                        reply(
                            conn,
                            &request,
                            json!({"thread":thread(&home,THREAD,"idle")}),
                        );
                    }
                    Some("thread/turns/list") => {
                        reply(conn, &request, json!({"data":[],"nextCursor":null}));
                    }
                    _ => panic!("unexpected request: {request}"),
                }
            }
        }
        _ => panic!("unknown fixture mode"),
    });
    server.join().unwrap();
    thread::sleep(Duration::from_secs(15));
}

fn serve_receipt(conn: &mut ServerConn, home: &Path, mode: &str) {
    boot(conn, home);
    read_thread(conn, home, "idle");
    turns(conn, false, json!([]));
    let start = rpc(conn, "turn/start");
    assert_eq!(start["params"]["input"][0]["text"], "hello");
    match mode {
        "unknown-receipt" => return,
        "waiting-receipt" => fs::write(home.join(FIXTURE_RECEIVED), b"turn/start").unwrap(),
        "rejected-receipt" => conn.send_text(
            &json!({"id":start["id"],"error":{"code":-32601,"message":"unsupported"}}).to_string(),
        ),
        "accepted-receipt" => {
            notice(
                conn,
                "turn/started",
                json!({"threadId":THREAD,"turn":exact_turn("one","inProgress")}),
            );
            conn.send_text(
                &json!({"id":7,"method":"item/commandExecution/requestApproval",
                    "params":{"threadId":THREAD,"turnId":"one","itemId":"item",
                        "availableDecisions":["decline"]}})
                .to_string(),
            );
            reply(conn, &start, json!({"turn":exact_turn("one","inProgress")}));
            read_thread(conn, home, "active");
            turns(conn, false, json!([exact_turn("one", "inProgress")]));
            assert_eq!(
                conn.expect_json(),
                json!({"id":7,"result":{"decision":"decline"}})
            );
            fs::write(home.join(FIXTURE_RECEIVED), b"decline").unwrap();
        }
        _ => unreachable!(),
    }
    if let Some(frame) = conn.read_client_frame() {
        assert_eq!(frame.opcode, OP_CLOSE, "no further requests are expected");
    }
}

#[test]
fn startup_waits_for_bound_socket_to_finish_chmod_and_listen() {
    let fixture = PrivateFixture::new("bound-before-listen");
    thread::scope(|scope| {
        let (finished, result) = std::sync::mpsc::channel();
        let worker_fixture = &fixture;
        scope.spawn(move || finished.send(worker_fixture.open()).unwrap());
        let deadline = Instant::now() + TEST_WAIT;
        while !fixture.home.path().join(FIXTURE_BOUND).exists() {
            assert!(Instant::now() < deadline, "worker did not bind the socket");
            thread::sleep(Duration::from_millis(1));
        }
        let initial = VendorDaemonLaunchEvidence::socket_identity(&fixture.socket()).unwrap();
        assert!(
            matches!(
                result.recv_timeout(Duration::from_millis(100)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "startup failed while the owned socket was bound but not listening"
        );
        fs::write(fixture.home.path().join(FIXTURE_LISTEN), b"listen").unwrap();
        let session = result.recv_timeout(TEST_WAIT).unwrap().unwrap();
        fixture.assert_no_socket_anchor();
        let attached = VendorDaemonLaunchEvidence::socket_identity(&fixture.socket()).unwrap();
        assert_eq!((initial.0, initial.1), (attached.0, attached.1));
        assert_ne!((initial.2, initial.3), (attached.2, attached.3));
        assert_eq!(
            session.observe(&session.binding(), TEST_WAIT).unwrap(),
            AdapterReadiness::ReadyIdle,
        );
        session.close_session(TEST_WAIT).unwrap();
        fixture.assert_clean();
    });
}

#[test]
fn rejects_special_bits_and_non_private_home_or_control_modes_before_spawning() {
    let private_mode_error =
        config_error("supervision requires current-user-owned mode 0700 directories");
    for is_home in [false, true] {
        for mode in [0o750, 0o1700, 0o2700, 0o4700] {
            let fixture = PrivateFixture::new("ready");
            let socket = fixture.socket();
            let directory = if is_home {
                fixture.home.path()
            } else {
                socket.parent().unwrap()
            };
            fs::set_permissions(directory, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                fs::symlink_metadata(directory).unwrap().mode() & 0o7777,
                mode
            );
            let result = fixture.open();
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                result.err(),
                Some(private_mode_error.clone()),
                "accepted mode {mode:o}"
            );
            assert!(!fixture.home.path().join(FIXTURE_PID).exists());
        }
    }
}

#[test]
fn rejects_symlinked_home_and_control_directories_before_spawning() {
    let fixture = PrivateFixture::new("ready");
    let alias_dir = tempfile::tempdir().unwrap();
    let aliased_home = alias_dir.path().join("home");
    symlink(fixture.home.path(), &aliased_home).unwrap();
    let aliased_factory = CodexInteractiveSessionFactory::with_supervised_endpoint(
        fixture.home.path().join("fake-app-server"),
        aliased_home,
    );
    assert_eq!(
        aliased_factory
            .launch(&launch_request(&fixture.home), TEST_WAIT)
            .err(),
        Some(config_error(
            "the supervised home must be a canonical absolute path"
        )),
    );
    let socket = fixture.socket();
    let control = socket.parent().unwrap();
    let original = fixture.home.path().join("original-control");
    fs::rename(control, &original).unwrap();
    symlink(&original, control).unwrap();
    assert_eq!(
        fixture.open().err(),
        Some(config_error(
            "supervision requires current-user-owned mode 0700 directories"
        )),
    );
    assert!(!fixture.home.path().join(FIXTURE_PID).exists());
}

#[test]
fn validates_the_home_mode_before_attempting_to_lease_it() {
    let fixture = PrivateFixture::new("ready");
    let directory = fs::File::open(fixture.home.path()).unwrap();
    // The descriptor owns the independent lock until it drops.
    assert_eq!(
        unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    fs::set_permissions(fixture.home.path(), fs::Permissions::from_mode(0o750)).unwrap();
    let result = fixture.open();
    fs::set_permissions(fixture.home.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        result.err(),
        Some(config_error(
            "supervision requires current-user-owned mode 0700 directories"
        )),
    );
    assert!(!fixture.home.path().join(FIXTURE_PID).exists());
}

#[test]
fn two_sessions_close_and_drop_without_affecting_the_other() {
    let first = PrivateFixture::new("ready");
    let second = PrivateFixture::new("ready");
    let first_session = first.open().unwrap();
    let second_session = second.open().unwrap();
    let first_pid = first.pid();
    let second_pid = second.pid();
    assert_ne!(first_pid, second_pid);
    assert_eq!(open_connections(first_pid), 1);
    assert_eq!(open_connections(second_pid), 1);
    let socket = first.socket();
    fs::rename(&socket, socket.with_extension("original")).unwrap();
    assert_eq!(
        first.open().err(),
        Some(config_error("the supervised home is already in use"))
    );
    assert_eq!(
        fs::symlink_metadata(&socket).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(first.pid(), first_pid);
    let _foreign = UnixListener::bind(&socket).unwrap();
    let foreign = VendorDaemonLaunchEvidence::socket_identity(&socket);
    assert!(first.open().is_err());
    first_session.close_session(TEST_WAIT).unwrap();
    first_session.close_session(TEST_WAIT).unwrap();
    first.assert_clean();
    assert_eq!(
        VendorDaemonLaunchEvidence::socket_identity(&socket),
        foreign
    );
    assert_eq!(open_connections(second_pid), 1);
    assert_eq!(
        second_session
            .observe(&second_session.binding(), TEST_WAIT)
            .unwrap(),
        AdapterReadiness::ReadyIdle
    );
    drop(second_session);
    second.assert_clean();
}

#[test]
fn foreign_endpoint_is_preserved_without_spawning() {
    for kind in ["file", "dangling", "socket"] {
        let fixture = PrivateFixture::new("ready");
        let socket = fixture.socket();
        let _listener = match kind {
            "file" => {
                fs::write(&socket, b"foreign").unwrap();
                None
            }
            "dangling" => {
                symlink(fixture.home.path().join("missing"), &socket).unwrap();
                None
            }
            _ => Some(UnixListener::bind(&socket).unwrap()),
        };
        let before = fs::symlink_metadata(&socket).unwrap();
        assert!(fixture.open().is_err());
        assert!(!fixture.home.path().join(FIXTURE_PID).exists());
        let after = fs::symlink_metadata(&socket).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    }
}

#[test]
fn rejects_wrong_peer_and_replacement_without_unlinking() {
    let fixture = PrivateFixture::new("wrong-peer");
    let socket = fixture.socket();
    thread::scope(|scope| {
        let attach = scope.spawn(|| fixture.open());
        fixture.pid();
        let foreign = UnixListener::bind(&socket).unwrap();
        foreign.set_nonblocking(true).unwrap();
        assert!(attach.join().unwrap().is_err());
        let (mut connection, _) = foreign.accept().unwrap();
        connection.set_read_timeout(Some(TEST_WAIT)).unwrap();
        assert_eq!(
            connection.read(&mut [0]).unwrap(),
            0,
            "wrong peer received bytes"
        );
        fixture.assert_clean();
        assert!(
            fs::symlink_metadata(&socket)
                .unwrap()
                .file_type()
                .is_socket()
        );
    });
    let fixture = PrivateFixture::new("replaced");
    assert!(fixture.open().is_err());
    fixture.assert_clean();
    assert_eq!(fs::read(fixture.socket()).unwrap(), b"foreign replacement");
}

#[test]
fn rejects_a_symlink_even_when_its_socket_belongs_to_the_owned_worker() {
    let fixture = PrivateFixture::new("symlink");
    assert!(fixture.open().is_err());
    fixture.assert_clean();
    assert_eq!(
        fs::read_link(fixture.socket()).unwrap(),
        fixture.socket().with_extension("real")
    );
}

#[test]
fn startup_and_attach_timeouts_reap_workers_and_connections() {
    for mode in ["no-listener", "stalled-attach"] {
        let fixture = PrivateFixture::new(mode);
        let started = Instant::now();
        assert!(
            fixture
                .factory
                .launch(&launch_request(&fixture.home), Duration::from_millis(350))
                .is_err()
        );
        assert!(
            started.elapsed() < TEST_WAIT,
            "timeout cleanup was unbounded"
        );
        fixture.assert_clean();
    }
}

#[test]
fn exact_resume_failure_never_allocates_another_thread_or_disturbs_a_separate_worker() {
    let survivor = PrivateFixture::new("ready");
    let survivor_session = survivor.open().unwrap();
    let survivor_pid = survivor.pid();
    let fixture = PrivateFixture::new("resume-mismatch");
    let request = InteractiveResumeRequest {
        request: AttachOrResumeRequest::new(bind().with_vendor_session_id(THREAD), THREAD),
        cwd: fixture.home.path().to_owned(),
        posture: Posture::Ask,
        sandbox: true,
        binary_override: None,
        extra_env: Vec::new(),
        mode: InteractiveResumeMode::Load,
    };
    assert!(fixture.factory.resume(&request, TEST_WAIT).is_err());
    assert_eq!(
        fs::read_to_string(fixture.home.path().join(FIXTURE_CALLS)).unwrap(),
        "thread/resume"
    );
    fixture.assert_clean();
    assert_eq!(open_connections(survivor_pid), 1);
    assert_eq!(
        survivor_session
            .observe(&survivor_session.binding(), TEST_WAIT)
            .unwrap(),
        AdapterReadiness::ReadyIdle,
    );
    drop(survivor_session);
    survivor.assert_clean();
}

#[test]
fn concurrent_close_under_state_contention_reaps_child_and_closes_connection() {
    let fixture = PrivateFixture::new("ready");
    let session = fixture.open().unwrap();
    let pid = fixture.pid();
    let state = session.lock(Instant::now() + TEST_WAIT).unwrap();
    thread::scope(|scope| {
        let first = scope.spawn(|| session.close_session(Duration::from_millis(300)));
        let second = scope.spawn(|| session.close_session(Duration::from_millis(300)));
        let deadline = Instant::now() + TEST_WAIT;
        while Path::new(&format!("/proc/{pid}")).exists() {
            assert!(
                Instant::now() < deadline,
                "state contention delayed child cleanup"
            );
            thread::sleep(Duration::from_millis(1));
        }
        drop(state);
        first.join().unwrap().unwrap();
        second.join().unwrap().unwrap();
    });
    fixture.assert_clean();
    assert!(session.lock(Instant::now() + TEST_WAIT).is_err());
}

#[test]
fn expired_close_kills_eagerly_and_finishes_when_the_state_guard_releases() {
    let fixture = PrivateFixture::new("ready");
    let session = fixture.open().unwrap();
    let pid = fixture.pid();
    let state = session.lock(Instant::now() + TEST_WAIT).unwrap();
    let started = Instant::now();
    assert!(session.close_session(Duration::ZERO).is_err());
    assert!(started.elapsed() < Duration::from_millis(200));
    assert!(session.lock(Instant::now() + TEST_WAIT).is_err());
    fixture.wait_for_reap();
    assert_eq!(open_connections(pid), 1);
    drop(state);
    fixture.assert_clean();
    assert_eq!(
        session.transcript_snapshot().unavailable_reason.as_deref(),
        Some("source_not_available"),
    );
    session.close_session(TEST_WAIT).unwrap();
}

fn deny(request: &PermissionRequest) -> PermissionResponse {
    PendingPermission::new(request.clone())
        .unwrap()
        .decide(request, PermissionDecision::Deny)
        .unwrap()
}

fn assert_unknown(outcome: TurnDeliveryOutcome) {
    assert!(
        matches!(outcome, TurnDeliveryOutcome::OutcomeUnknown { .. }),
        "{outcome:?}"
    );
}

#[test]
fn supervised_close_preserves_exact_accepted_turn_and_written_permission_receipts() {
    for close_under_contention in [false, true] {
        let fixture = PrivateFixture::new("accepted-receipt");
        let session = fixture.open().unwrap();
        let binding = session.binding();
        let turn = || TurnRequest::new(&binding, "one-attempt").unwrap();
        let outcome = accepted("one".into());
        assert_eq!(session.deliver(turn(), "hello", TEST_WAIT), outcome);
        let permission = session.pending_permissions().remove(0).request;
        assert_eq!(
            session
                .respond_with_disposition(deny(&permission), TEST_WAIT)
                .write_disposition,
            PermissionWriteDisposition::WrittenOrUnknown,
        );
        fixture.wait_for_received(b"decline");
        if close_under_contention {
            let state = session.lock(Instant::now() + TEST_WAIT).unwrap();
            assert!(session.close_session(Duration::ZERO).is_err());
            let timeout = Duration::from_millis(10);
            assert_unknown(session.deliver(turn(), "hello", timeout));
            assert_unknown(session.reconcile(turn(), timeout));
            let response = session.respond_with_disposition(deny(&permission), timeout);
            assert_unknown(response.outcome);
            assert_eq!(
                response.write_disposition,
                PermissionWriteDisposition::WrittenOrUnknown
            );
            drop(state);
            fixture.wait_for_reap();
        } else {
            session.close_session(TEST_WAIT).unwrap();
        }
        fixture.assert_clean();
        assert_eq!(session.deliver(turn(), "hello", TEST_WAIT), outcome);
        assert_eq!(session.reconcile(turn(), TEST_WAIT), outcome);
        let response = session.respond_with_disposition(deny(&permission), TEST_WAIT);
        assert_unknown(response.outcome);
        assert_eq!(
            response.write_disposition,
            PermissionWriteDisposition::WrittenOrUnknown
        );

        let wrong_binding = bind().with_vendor_session_id(OTHER);
        let wrong_turn = TurnRequest::new(&wrong_binding, "one-attempt").unwrap();
        let unseen_turn = TurnRequest::new(&binding, "unseen-attempt").unwrap();
        assert!(matches!(
            session.deliver(wrong_turn, "hello", TEST_WAIT),
            TurnDeliveryOutcome::Rejected { .. }
        ));
        assert!(matches!(
            session.deliver(unseen_turn, "hello", TEST_WAIT),
            TurnDeliveryOutcome::Rejected { .. }
        ));
        assert!(matches!(
            session.deliver(turn(), "different", TEST_WAIT),
            TurnDeliveryOutcome::Rejected { .. }
        ));
        assert_unknown(session.reconcile(wrong_turn, TEST_WAIT));
        assert_unknown(session.reconcile(unseen_turn, TEST_WAIT));

        for nonmatching in [
            PermissionRequest {
                turn_id: "other".into(),
                ..permission.clone()
            },
            PermissionRequest {
                binding: wrong_binding,
                ..permission.clone()
            },
        ] {
            assert_eq!(
                session
                    .respond_with_disposition(deny(&nonmatching), TEST_WAIT)
                    .write_disposition,
                PermissionWriteDisposition::ProvedZeroBytesWritten,
            );
        }
    }
}

#[test]
fn supervised_close_preserves_rejected_and_unknown_turn_receipts() {
    for (mode, expected) in [
        (
            "rejected-receipt",
            rejected("app-server did not implement turn/start"),
        ),
        (
            "unknown-receipt",
            unknown(
                "turn/start",
                "the possible write has no exact proof of acceptance",
            ),
        ),
    ] {
        let fixture = PrivateFixture::new(mode);
        let session = fixture.open().unwrap();
        let binding = session.binding();
        let turn = || TurnRequest::new(&binding, "one-attempt").unwrap();
        assert_eq!(session.deliver(turn(), "hello", TEST_WAIT), expected);
        session.close_session(TEST_WAIT).unwrap();
        fixture.assert_clean();
        assert_eq!(session.deliver(turn(), "hello", TEST_WAIT), expected);
        assert_eq!(session.reconcile(turn(), TEST_WAIT), expected);
    }
}

#[test]
fn supervised_close_during_turn_preflight_proves_rejection() {
    let fixture = PrivateFixture::new("pending-turn-preflight");
    let session = fixture.open().unwrap();
    let binding = session.binding();
    let turn = || TurnRequest::new(&binding, "one-attempt").unwrap();
    thread::scope(|scope| {
        let sender = scope.spawn(|| session.deliver(turn(), "hello", TEST_WAIT));
        fixture.wait_for_received(b"thread/read");
        let state = session.lock(Instant::now() + TEST_WAIT).unwrap();
        assert!(matches!(
            state.turns[turn().request_id()].attempt,
            TurnAttempt::Preparing(_)
        ));
        assert!(session.close_session(Duration::ZERO).is_err());
        drop(state);
        assert!(matches!(
            sender.join().unwrap(),
            TurnDeliveryOutcome::Rejected { .. }
        ));
    });
    fixture.wait_for_reap();
    fixture.assert_clean();

    let outcome = rejected("turn preflight aborted by close");
    assert_eq!(session.reconcile(turn(), TEST_WAIT), outcome);
    assert_eq!(session.deliver(turn(), "hello", TEST_WAIT), outcome);
}

#[test]
fn supervised_close_during_pending_turn_write_never_reports_rejection() {
    let fixture = PrivateFixture::new("waiting-receipt");
    let session = fixture.open().unwrap();
    let binding = session.binding();
    let turn = || TurnRequest::new(&binding, "one-attempt").unwrap();
    thread::scope(|scope| {
        let sender = scope.spawn(|| session.deliver(turn(), "hello", TEST_WAIT));
        fixture.wait_for_received(b"turn/start");
        let state = session.lock(Instant::now() + TEST_WAIT).unwrap();
        assert!(matches!(
            state.turns[turn().request_id()].attempt,
            TurnAttempt::Waiting { .. }
        ));
        assert!(session.close_session(Duration::ZERO).is_err());
        drop(state);
        assert_unknown(sender.join().unwrap());
    });
    fixture.wait_for_reap();
    fixture.assert_clean();
    assert_unknown(session.deliver(turn(), "hello", TEST_WAIT));
    assert_unknown(session.reconcile(turn(), TEST_WAIT));
}

#[test]
fn contended_close_recovers_a_poisoned_state_without_retry() {
    let fixture = PrivateFixture::new("ready");
    let session = fixture.open().unwrap();
    // Hold the raw state lock so the normal operation guard does not repair the poison.
    let state = session.state.lock().unwrap();
    thread::scope(|scope| {
        let closer = scope.spawn(|| session.close_session(TEST_WAIT));
        fixture.wait_for_reap();
        thread::sleep(Duration::from_millis(25));
        let poison = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _state = state;
            panic!("poison the contended state");
        }));
        assert!(poison.is_err());
        closer.join().unwrap().unwrap();
    });
    fixture.assert_clean();
}

#[test]
fn poisoned_snapshot_releases_connection_after_the_close_gate() {
    let fixture = PrivateFixture::new("ready");
    let session = fixture.open().unwrap();
    let pid = fixture.pid();
    let poison = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _state = session.state.lock().unwrap();
        panic!("poison the snapshot state");
    }));
    assert!(poison.is_err());

    // Arrange the deferred close without letting close_session acquire the state.
    session
        .supervised
        .as_ref()
        .unwrap()
        .stop(Instant::now() + TEST_WAIT)
        .unwrap();
    assert_eq!(open_connections(pid), 1);
    assert_eq!(
        session.transcript_snapshot().unavailable_reason.as_deref(),
        Some("unstable_or_unreadable"),
    );
    assert!(session.state.is_poisoned());
    fixture.assert_clean();
}

#[test]
fn borrowed_close_and_drop_preserve_an_external_endpoint() {
    let (tmp, factory, listener) = fixture();
    let socket = tmp.path().join(crate::CODEX_CONTROL_SOCKET_REL);
    let identity = VendorDaemonLaunchEvidence::socket_identity(&socket);
    for close in [true, false] {
        let cwd = tmp.path().to_owned();
        let server = serve(Box::new(listener.try_clone().unwrap()), move |conn| {
            boot(conn, &cwd);
            if close {
                assert_eq!(conn.read_client_frame().unwrap().opcode, OP_CLOSE);
            } else {
                assert!(conn.read_client_frame().is_none());
            }
        });
        let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
        if close {
            session.close_session(TEST_WAIT).unwrap();
        }
        drop(session);
        server.join().unwrap();
        assert_eq!(
            VendorDaemonLaunchEvidence::socket_identity(&socket),
            identity
        );
    }
}

#[test]
fn owned_worker_does_not_inherit_a_non_cloexec_descriptor() {
    let fixture = PrivateFixture::new("ready");
    let file = fs::File::create(fixture.home.path().join("fixture-inheritable-fd")).unwrap();
    // Make a descriptor intentionally inheritable for this test. The parent retains its copy.
    assert_eq!(
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) },
        0
    );
    let session = fixture.open().unwrap();
    assert!(file.metadata().is_ok());
    drop(session);
    fixture.assert_clean();
}
