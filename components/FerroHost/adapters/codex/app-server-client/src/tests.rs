use super::fake_server::{Received, ServerConn, serve};
use super::*;
use ferrohost_codex_app_server_protocol::OP_CONTINUATION;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::thread::JoinHandle;
use tempfile::TempDir;

const SHORT: Duration = Duration::from_secs(10);
const QUEUE_PROBE_BUDGET: Duration = Duration::from_millis(750);

fn allow_socket(_: &Path) -> io::Result<()> {
    Ok(())
}

fn spawn(
    dir: &Path,
    script: impl FnOnce(&mut ServerConn) + Send + 'static,
) -> (PathBuf, JoinHandle<Vec<Received>>) {
    let sock = dir.join("codex.sock");
    let listener = UnixListener::bind(&sock).expect("bind fake control socket");
    (sock, serve(Box::new(listener), script))
}

fn compact_thread(sock: &Path, thread_id: &str, timeout: Duration) -> Result<(), String> {
    super::compact_thread(sock, thread_id, timeout, allow_socket)
}

fn inspect_thread_queues(
    sock: &Path,
    thread_ids: &[&str],
    now_ms: u64,
    timeout: Duration,
) -> Vec<CodexQueueInspection> {
    super::inspect_thread_queues(sock, thread_ids, now_ms, timeout, allow_socket)
}

fn steer_active_turn(
    sock: &Path,
    thread_id: &str,
    text: &str,
    timeout: Duration,
) -> Result<CodexSteerAck, CodexSteerError> {
    super::steer_active_turn(sock, thread_id, text, timeout, allow_socket)
}

#[test]
fn steering_refuses_oversized_input_before_connecting_or_writing_any_bytes() {
    for (thread_id, text) in [
        ("thread-9".to_owned(), "x".repeat(MAX_MESSAGE + 1)),
        ("thread-9".to_owned(), "\0".repeat(MAX_MESSAGE / 6)),
        ("x".repeat(MAX_MESSAGE + 1), "hello".to_owned()),
        ("\0".repeat(MAX_MESSAGE / 6), "hello".to_owned()),
    ] {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("no-bytes.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let result = steer_active_turn(&sock, &thread_id, &text, Duration::from_millis(50));
        assert!(
            matches!(
                result,
                Err(CodexSteerError::Refused {
                    stage: CodexSteerStage::Steer,
                    reason: CodexSteerRefusalReason::Rejected,
                    ..
                })
            ),
            "oversized request must be refused before transport: {result:?}"
        );
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn steering_refuses_combined_encoded_overflow_before_mutating_write() {
    let mut replies = steer_replies();
    replies.truncate(3);
    let mut turns = active_turn_reply();
    turns["result"]["data"][0]["id"] = json!("t".repeat(1024));
    replies[2] = turns.to_string();
    let (result, log) = steer_exchange(
        replies,
        &"x".repeat(MAX_MESSAGE - 512),
        Duration::from_millis(500),
    );
    assert!(
        matches!(
            result,
            Err(CodexSteerError::Refused {
                stage: CodexSteerStage::Steer,
                reason: CodexSteerRefusalReason::Rejected,
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(
        methods(&log),
        [
            "initialize",
            "initialized",
            "thread/read",
            "thread/turns/list"
        ]
    );
}

#[test]
fn steering_accepts_a_request_at_the_encoded_limit() {
    // Independent literal wire fixture, including the proven thread and turn IDs.
    let empty = r#"{"id":4,"method":"turn/steer","params":{"threadId":"thread-9","expectedTurnId":"turn-7","input":[{"type":"text","text":""}]}}"#;
    let text = "x".repeat(MAX_MESSAGE - empty.len());
    let (result, log) = steer_exchange(steer_replies(), &text, SHORT);
    assert_eq!(result.unwrap().turn_id, "turn-7");
    let steer = log
        .iter()
        .find(|frame| frame.opcode == OP_TEXT && frame.json()["method"] == "turn/steer")
        .unwrap();
    assert_eq!(steer.payload.len(), MAX_MESSAGE);
    assert_eq!(steer.json()["params"]["input"][0]["text"], text);
}

fn assert_blocking(stream: &UnixStream) {
    use std::os::fd::AsRawFd;
    // SAFETY: F_GETFL reads flags from the live descriptor without altering it.
    let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFL) };
    assert_ne!(flags, -1);
    assert_eq!(
        flags & libc::O_NONBLOCK,
        0,
        "blocking mode must be restored"
    );
}

#[test]
fn socket_writes_restore_blocking_mode_on_success_and_failures() {
    let (stream, mut peer) = UnixStream::pair().unwrap();
    write_with_deadline(&stream, b"hello", Instant::now() + SHORT).unwrap();
    assert_blocking(&stream);
    let mut received = [0; 5];
    peer.read_exact(&mut received).unwrap();
    assert_eq!(&received, b"hello");

    let error = write_with_deadline(&stream, b"expired", Instant::now()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_blocking(&stream);
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.read(&mut received).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    drop(peer);
    assert!(write_with_deadline(&stream, b"closed", Instant::now() + SHORT).is_err());
    assert_blocking(&stream);
}

#[test]
fn socket_write_deadline_bounds_a_slow_reader_despite_continuous_progress() {
    use std::sync::mpsc;
    let (stream, mut peer) = UnixStream::pair().unwrap();
    socket2::SockRef::from(&stream)
        .set_send_buffer_size(4096)
        .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        let mut total = 0;
        let mut chunk = [0u8; 4096];
        loop {
            match peer.read(&mut chunk) {
                Ok(0) | Err(_) => return total,
                Ok(n) => total += n,
            }
            // Pace actual socket reads, while allowing prompt deterministic cleanup.
            if stop_rx.recv_timeout(Duration::from_millis(20))
                != Err(mpsc::RecvTimeoutError::Timeout)
            {
                return total;
            }
        }
    });
    ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let started = Instant::now();
    let mut conn = Conn {
        stream,
        rbuf: Vec::new(),
        rng: SystemRandom::new(),
        deadline: started + Duration::from_millis(100),
    };
    let result = conn.send(OP_TEXT, &vec![b'x'; 128 * 1024]);
    let elapsed = started.elapsed();
    stop_tx.send(()).ok();
    let read = reader.join().unwrap();
    assert_blocking(&conn.stream);
    assert!(read > 0, "the reader must make real progress");
    assert!(result.unwrap_err().contains("timed out"));
    assert!(
        elapsed < Duration::from_millis(300),
        "write took {elapsed:?}"
    );
}

#[test]
fn steering_connect_refuses_an_expired_deadline_without_connecting() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("expired.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let error = connect_for_steering(&path, Instant::now(), |_| {
        panic!("expired before admission")
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn steering_connect_reports_a_local_refused_socket() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("refused.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    drop(listener);
    let error = connect_for_steering(&path, Instant::now() + SHORT, allow_socket).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
}

// Linux Unix sockets report EAGAIN on a full backlog without initiating a connection.
// The helper must fail promptly rather than block or mistake writability for success.
#[cfg(target_os = "linux")]
#[test]
fn steering_connect_is_bounded_when_the_local_backlog_is_full() {
    use socket2::{Domain, SockAddr, Socket, Type};
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("backlog.sock");
    let address = SockAddr::unix(&path).unwrap();
    let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
    listener.bind(&address).unwrap();
    listener.listen(0).unwrap();
    let filler = UnixStream::connect(&path).unwrap();
    // Release the backlog eventually even if a regression makes connect block.
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        listener.accept().unwrap();
    });
    let started = Instant::now();
    let result = connect_for_steering(&path, started + Duration::from_millis(50), allow_socket);
    let elapsed = started.elapsed();
    release.join().unwrap();
    drop(filler);
    assert!(
        result.is_err(),
        "full backlog must not yield a connected stream"
    );
    assert!(
        elapsed < Duration::from_millis(250),
        "connect took {elapsed:?}"
    );
}

// These fixtures mirror the required fields of the generated Codex 0.166.0 schemas.
// They establish our boundary contract, not runtime vendor conformance.
fn active_thread_reply() -> Value {
    json!({"id": 2, "result": {"thread": {
        "id": "thread-9", "sessionId": "session-9", "cliVersion": "0.166.0",
        "createdAt": 1, "updatedAt": 2, "cwd": "/tmp/mock-project", "ephemeral": false,
        "modelProvider": "openai", "preview": "fixture", "projectId": null,
        "source": "cli", "status": {"type": "active", "activeFlags": []},
        "canAcceptDirectInput": true, "turns": []
    }}})
}

fn active_turn_reply() -> Value {
    json!({"id": 3, "result": {"data": [{
        "id": "turn-7", "status": "inProgress", "items": [], "itemsView": "notLoaded"
    }], "nextCursor": null, "backwardsCursor": null}})
}

fn steer_exchange(
    replies: Vec<String>,
    text: &str,
    timeout: Duration,
) -> (
    Result<CodexSteerAck, CodexSteerError>,
    Vec<fake_server::Received>,
) {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), move |c| {
        c.handshake();
        for (index, reply) in replies.iter().enumerate() {
            c.expect_json();
            c.send_text(reply);
            if index == 0 {
                // Initialized notification follows a successful initialization.
                c.expect_json();
            }
        }
        c.drain_until_eof();
    });
    let result = steer_active_turn(&sock, "thread-9", text, timeout);
    (result, server.join().unwrap())
}

fn steer_replies() -> Vec<String> {
    vec![
        json!({"id": 1, "result": {}}).to_string(),
        active_thread_reply().to_string(),
        active_turn_reply().to_string(),
        json!({"id": 4, "result": {"turnId": "turn-7"}}).to_string(),
    ]
}

fn methods(log: &[fake_server::Received]) -> Vec<String> {
    log.iter()
        .filter(|frame| frame.opcode == OP_TEXT)
        .map(|frame| frame.json()["method"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn steering_proves_active_thread_and_turn_and_preserves_escaped_input() {
    let text = "owner says \"stop\"\nnext line\t\\ café";
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        for (index, reply) in steer_replies().iter().enumerate() {
            c.expect_json();
            c.send_text(r#"{"method":"thread/status/changed","params":{"threadId":"thread-9","status":{"type":"active","activeFlags":[]}}}"#);
            c.send_text(reply);
            if index == 0 {
                c.expect_json();
            }
        }
        c.drain_until_eof();
    });
    let result = steer_active_turn(&sock, "thread-9", text, SHORT);
    assert_eq!(
        result.unwrap(),
        CodexSteerAck {
            turn_id: "turn-7".into()
        }
    );
    let log = server.join().unwrap();
    assert_eq!(
        methods(&log),
        [
            "initialize",
            "initialized",
            "thread/read",
            "thread/turns/list",
            "turn/steer"
        ]
    );
    assert!(log.iter().all(|frame| frame.masked));
    assert_eq!(
        log[2].json()["params"],
        json!({"threadId": "thread-9", "includeTurns": false})
    );
    assert_eq!(
        log[3].json()["params"],
        json!({"threadId": "thread-9", "limit": 1, "sortDirection": "desc", "itemsView": "notLoaded"})
    );
    assert_eq!(
        log[4].json()["params"],
        json!({"threadId": "thread-9", "expectedTurnId": "turn-7", "input": [{"type": "text", "text": text}]})
    );
}

#[test]
fn steering_idle_refusal_is_typed_and_distinct_from_other_inactive_states() {
    for (state, direct_input, reason) in [
        ("idle", true, CodexSteerRefusalReason::Idle),
        (
            "idle",
            false,
            CodexSteerRefusalReason::DirectInputUnavailable,
        ),
        ("notLoaded", true, CodexSteerRefusalReason::NotLoaded),
        ("systemError", true, CodexSteerRefusalReason::NotActive),
        (
            "futureState",
            true,
            CodexSteerRefusalReason::InvalidResponse,
        ),
    ] {
        let mut thread = active_thread_reply();
        thread["result"]["thread"]["status"] = json!({"type": state});
        thread["result"]["thread"]["canAcceptDirectInput"] = json!(direct_input);
        let replies = vec![json!({"id":1,"result":{}}).to_string(), thread.to_string()];
        let (result, log) = steer_exchange(replies, "hello", SHORT);
        let error = result.unwrap_err();
        assert_eq!(error.stage(), CodexSteerStage::ThreadRead);
        assert_eq!(error.refusal_reason(), Some(reason));
        assert_eq!(methods(&log), ["initialize", "initialized", "thread/read"]);
    }
}

#[test]
fn steering_refuses_unproven_thread_state_before_requesting_turns() {
    for (field, value) in [
        ("id", json!("other-thread")),
        ("id", Value::Null),
        ("status", json!({"type": "idle"})),
        ("status", json!({"type": "notLoaded"})),
        ("status", json!({"type": "systemError"})),
        ("status", json!({"type": "futureState"})),
        ("status", Value::Null),
        ("canAcceptDirectInput", json!(false)),
        ("canAcceptDirectInput", Value::Null),
        ("canAcceptDirectInput", json!("true")),
    ] {
        let mut thread = active_thread_reply();
        thread["result"]["thread"][field] = value;
        let replies = vec![
            json!({"id": 1, "result": {}}).to_string(),
            thread.to_string(),
        ];
        let (result, log) = steer_exchange(replies, "hello", SHORT);
        assert!(
            matches!(result, Err(CodexSteerError::Refused { .. })),
            "{field}: {result:?}"
        );
        assert_eq!(methods(&log), ["initialize", "initialized", "thread/read"]);
    }
}

#[test]
fn steering_only_classifies_valid_empty_or_terminal_pages_as_no_active_turn() {
    use CodexSteerRefusalReason::{InvalidResponse, NoActiveTurn};
    for (page, reason) in [
        (json!({"data": [], "nextCursor": null}), NoActiveTurn),
        (
            json!({"data": [{"id": "turn-7", "status": "completed"}]}),
            NoActiveTurn,
        ),
        (
            json!({"data": [{"id": "turn-7", "status": "interrupted"}]}),
            NoActiveTurn,
        ),
        (
            json!({"data": [{"id": "turn-7", "status": "failed"}]}),
            NoActiveTurn,
        ),
        (
            json!({"data": [], "nextCursor": "ambiguous"}),
            InvalidResponse,
        ),
        (json!({"data": [], "nextCursor": 5}), InvalidResponse),
        (
            json!({"data": [], "threadId": "a different thread"}),
            InvalidResponse,
        ),
        (json!({"data": null}), InvalidResponse),
        (
            json!({"data": [{"id": "turn-7", "status": "futureState"}]}),
            InvalidResponse,
        ),
        (
            json!({"data": [{"id": "", "status": "inProgress"}]}),
            InvalidResponse,
        ),
        (
            json!({"data": [{"id": " ", "status": "inProgress"}]}),
            InvalidResponse,
        ),
        (json!({"data": [{"status": "inProgress"}]}), InvalidResponse),
        (json!({"data": [{"status": "completed"}]}), InvalidResponse),
        (
            json!({"data": [{"id": "turn-7", "status": "inProgress"}, {"id": "turn-8", "status": "inProgress"}]}),
            InvalidResponse,
        ),
    ] {
        let mut reply = active_turn_reply();
        reply["result"] = page;
        let mut replies = steer_replies();
        replies.truncate(3);
        replies[2] = reply.to_string();
        let (result, log) = steer_exchange(replies, "hello", SHORT);
        let error = result.unwrap_err();
        assert_eq!(error.refusal_reason(), Some(reason), "{error:?}");
        assert_eq!(
            methods(&log),
            [
                "initialize",
                "initialized",
                "thread/read",
                "thread/turns/list"
            ]
        );
    }
}

#[test]
fn steering_rpc_errors_never_retry_and_only_validation_rejection_is_refused() {
    for (stage, code, message) in [
        (1, -32601, "method unsupported"),
        (2, -32601, "turn listing unsupported"),
        (3, -32601, "steering unsupported"),
        (3, -32602, "invalid parameters"),
        (3, -32603, "internal error"),
        (3, -32000, "expected turn is stale"),
        (3, -32000, "no active turn"),
    ] {
        let mut replies = steer_replies();
        replies.truncate(stage + 1);
        replies[stage] =
            json!({"id": stage + 1, "error": {"code": code, "message": message}}).to_string();
        let (result, log) = steer_exchange(replies, "hello", SHORT);
        match result {
            Err(CodexSteerError::Refused { message: error, .. })
                if stage < 3 || matches!(code, -32601 | -32602) =>
            {
                assert!(error.contains(message), "{error}")
            }
            Err(CodexSteerError::Unconfirmed { message: error, .. })
                if stage == 3 && !matches!(code, -32601 | -32602) =>
            {
                assert!(error.contains(message), "{error}")
            }
            result => panic!("{code}: {result:?}"),
        }
        assert_eq!(methods(&log).len(), stage + 2);
        assert_eq!(
            methods(&log)
                .iter()
                .filter(|method| *method == "turn/steer")
                .count(),
            usize::from(stage == 3)
        );
    }
}

#[test]
fn steering_malformed_or_mismatched_ack_is_unconfirmed_without_retry() {
    for reply in [
        "not json",
        r#"{"id":99,"result":{"turnId":"turn-7"}}"#,
        r#"{"id":"4","result":{"turnId":"turn-7"}}"#,
        r#"{"id":4,"result":{"turnId":"other-turn"}}"#,
        r#"{"id":4,"result":{"turnId":""}}"#,
        r#"{"id":4,"result":{"threadId":"other-thread","turnId":"turn-7"}}"#,
        r#"{"id":4,"result":{}}"#,
        r#"{"id":4,"result":null}"#,
        r#"{"id":4}"#,
        r#"{"id":4,"result":{"turnId":"turn-7"},"error":{"code":1,"message":"ambiguous"}}"#,
    ] {
        let mut replies = steer_replies();
        replies[3] = reply.into();
        let (result, log) = steer_exchange(replies, "hello", Duration::from_millis(250));
        assert!(
            matches!(result, Err(CodexSteerError::Unconfirmed { .. })),
            "{reply}: {result:?}"
        );
        assert_eq!(
            methods(&log),
            [
                "initialize",
                "initialized",
                "thread/read",
                "thread/turns/list",
                "turn/steer"
            ]
        );
    }
}

#[test]
fn steering_preflight_malformed_or_wrong_rpc_id_is_refused_without_mutation() {
    for reply in [
        "not json",
        r#"{"id":99,"result":{}}"#,
        r#"{"id":2}"#,
        r#"{"id":2,"result":null}"#,
    ] {
        let mut replies = steer_replies();
        replies.truncate(2);
        replies[1] = reply.into();
        let (result, log) = steer_exchange(replies, "hello", Duration::from_millis(250));
        assert!(
            matches!(result, Err(CodexSteerError::Refused { .. })),
            "{reply}: {result:?}"
        );
        assert_eq!(methods(&log), ["initialize", "initialized", "thread/read"]);
    }
}

#[test]
fn steering_timeout_before_mutation_is_refused_and_after_write_is_unconfirmed() {
    for stage in [1, 2, 3] {
        let mut replies = steer_replies();
        replies.truncate(stage); // Server drains the next request without replying.
        let started = Instant::now();
        let (result, log) = steer_exchange(replies, "hello", Duration::from_millis(150));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(
            result.as_ref().unwrap_err().stage(),
            match stage {
                1 => CodexSteerStage::ThreadRead,
                2 => CodexSteerStage::TurnsList,
                _ => CodexSteerStage::Steer,
            }
        );
        match result {
            Err(CodexSteerError::Refused { message: error, .. }) if stage < 3 => {
                assert!(error.contains("timed out"), "{error}")
            }
            Err(CodexSteerError::Unconfirmed { message: error, .. }) if stage == 3 => {
                assert!(error.contains("timed out"), "{error}")
            }
            result => panic!("stage {stage}: {result:?}"),
        }
        assert_eq!(methods(&log).len(), stage + 2);
    }
}

// ---- frame codec -------------------------------------------------------------------

#[test]
fn encode_matches_the_rfc_6455_masked_hello_example() {
    let frame = encode_client_frame(OP_TEXT, b"Hello", [0x37, 0xfa, 0x21, 0x3d]);
    assert_eq!(
        frame,
        [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58
        ]
    );
}

#[test]
fn encode_uses_7_16_and_64_bit_lengths_and_always_masks() {
    let mask = [1, 2, 3, 4];
    for (len, header) in [
        (0usize, 2usize),
        (125, 2),
        (126, 4),
        (65535, 4),
        (65536, 10),
    ] {
        let payload = vec![0xAB; len];
        let frame = encode_client_frame(OP_TEXT, &payload, mask);
        assert_eq!(frame[0], 0x81, "FIN | text for len {len}");
        assert_eq!(frame[1] & 0x80, 0x80, "mask bit for len {len}");
        match len {
            0..=125 => assert_eq!(frame[1] & 0x7F, len as u8),
            126..=65535 => {
                assert_eq!(frame[1] & 0x7F, 126);
                assert_eq!(u16::from_be_bytes([frame[2], frame[3]]) as usize, len);
            }
            _ => {
                assert_eq!(frame[1] & 0x7F, 127);
                assert_eq!(
                    u64::from_be_bytes(frame[2..10].try_into().unwrap()),
                    len as u64
                );
            }
        }
        assert_eq!(&frame[header..header + 4], &mask);
        assert_eq!(frame.len(), header + 4 + len);
        assert!(
            frame[header + 4..]
                .iter()
                .enumerate()
                .all(|(i, b)| b ^ mask[i & 3] == 0xAB)
        );
    }
}

#[test]
fn decode_reads_unmasked_server_frames_of_every_length_form() {
    for len in [0usize, 5, 125, 126, 300, 65535, 65536, 70_000] {
        let payload = vec![b'x'; len];
        let mut wire = vec![0x81];
        if len < 126 {
            wire.push(len as u8);
        } else if len <= 65535 {
            wire.push(126);
            wire.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            wire.push(127);
            wire.extend_from_slice(&(len as u64).to_be_bytes());
        }
        wire.extend_from_slice(&payload);
        wire.extend_from_slice(&[0x89, 0x00]); // a following ping stays in the buffer
        let (frame, used) = decode_server_frame(&wire).unwrap().unwrap();
        assert_eq!(used, wire.len() - 2);
        assert_eq!(
            frame,
            Frame {
                fin: true,
                opcode: OP_TEXT,
                payload
            }
        );
    }
}

#[test]
fn decode_waits_for_more_bytes() {
    let wire = [0x81, 0x05, b'H', b'e', b'l'];
    for cut in 0..wire.len() {
        assert_eq!(
            decode_server_frame(&wire[..cut]).unwrap(),
            None,
            "cut {cut}"
        );
    }
    assert_eq!(decode_server_frame(&[0x81, 126, 0x01]).unwrap(), None);
    assert_eq!(decode_server_frame(&[0x81, 127, 0, 0, 0]).unwrap(), None);
}

#[test]
fn decode_handles_ping_pong_close_and_fragments() {
    let (ping, _) = decode_server_frame(&[0x89, 0x02, 1, 2]).unwrap().unwrap();
    assert_eq!(
        (ping.opcode, ping.fin, ping.payload),
        (OP_PING, true, vec![1, 2])
    );
    let (pong, _) = decode_server_frame(&[0x8A, 0x00]).unwrap().unwrap();
    assert_eq!((pong.opcode, pong.payload.len()), (OP_PONG, 0));
    let (close, _) = decode_server_frame(&[0x88, 0x02, 0x03, 0xE8])
        .unwrap()
        .unwrap();
    assert_eq!((close.opcode, close.payload), (OP_CLOSE, vec![0x03, 0xE8]));
    assert_eq!(
        close_error(&[0x03, 0xE8]),
        "Codex app-server closed the connection (code 1000)"
    );
    let (first, _) = decode_server_frame(&[0x01, 0x01, b'a']).unwrap().unwrap();
    assert_eq!((first.opcode, first.fin), (OP_TEXT, false));
    let (last, _) = decode_server_frame(&[0x80, 0x01, b'b']).unwrap().unwrap();
    assert_eq!((last.opcode, last.fin), (OP_CONTINUATION, true));
}

#[test]
fn decode_refuses_invalid_frames_from_the_header_alone() {
    // Masked server frame.
    assert!(decode_server_frame(&[0x81, 0x80, 0, 0, 0, 0]).is_err());
    // Reserved bit.
    assert!(decode_server_frame(&[0xC1, 0x00]).is_err());
    // Unknown opcodes.
    assert!(decode_server_frame(&[0x83, 0x00]).is_err());
    assert!(decode_server_frame(&[0x8B, 0x00]).is_err());
    // Fragmented and oversize control frames.
    assert!(decode_server_frame(&[0x09, 0x00]).is_err());
    assert!(decode_server_frame(&[0x89, 126, 0, 200]).is_err());
    // Declared length over the bound: refused without the payload.
    let mut huge = vec![0x81, 127];
    huge.extend_from_slice(&((MAX_MESSAGE as u64) + 1).to_be_bytes());
    assert!(decode_server_frame(&huge).unwrap_err().contains("exceeds"));
}

// ---- client against a scripted server ---------------------------------------------

/// Serve the full happy path, tolerating noise before each response.
fn happy_script(c: &mut ServerConn) {
    c.handshake();
    let init = c.expect_json();
    assert_eq!(init["id"], 1);
    c.send_text(r#"{"method":"remote/noise","params":{}}"#);
    c.send_frame(true, OP_PING, b"hi");
    c.send_text(r#"{"id":99,"result":{}}"#);
    c.send_text(r#"{"id":1,"method":"server/request","params":{}}"#);
    c.send_text("not json at all");
    c.send_frame(true, OP_PONG, b"");
    c.send_text(r#"{"id":1,"result":{"userAgent":"codex/test"}}"#);
    let pong = c.read_client_frame().expect("pong for the ping");
    assert_eq!((pong.opcode, &pong.payload[..]), (OP_PONG, &b"hi"[..]));
    let initialized = c.expect_json();
    assert_eq!(initialized["method"], "initialized");
    let compact = c.expect_json();
    assert_eq!(compact["id"], 2);
    c.send_text(r#"{"method":"thread/compacted","params":{}}"#);
    // The reply, fragmented, with a ping in the middle.
    c.send_frame(false, OP_TEXT, br#"{"id":2,"#);
    c.send_frame(true, OP_PING, b"mid");
    c.send_frame(true, OP_CONTINUATION, br#""result":{}}"#);
    c.drain_until_eof();
}

#[test]
fn compacts_with_the_exact_message_sequence_all_masked() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), happy_script);
    compact_thread(&sock, "thread-123", SHORT).expect("compact succeeds");
    let log = server.join().unwrap();

    assert!(log.iter().all(|f| f.masked), "every client frame is masked");
    let ops: Vec<u8> = log.iter().map(|f| f.opcode).collect();
    assert_eq!(
        ops,
        [OP_TEXT, OP_PONG, OP_TEXT, OP_TEXT, OP_PONG, OP_CLOSE],
        "initialize, pong(ping), initialized, compact, pong(ping), close"
    );
    assert_eq!(
        log[0].json(),
        json!({"id":1,"method":"initialize",
               "params":{"clientInfo":{"name":"ferroloop","version":"0.1.0"}}})
    );
    assert_eq!(log[1].payload, b"hi");
    assert_eq!(log[2].json(), json!({"method":"initialized","params":{}}));
    assert_eq!(
        log[3].json(),
        json!({"id":2,"method":"thread/compact/start","params":{"threadId":"thread-123"}})
    );
    assert_eq!(log[4].payload, b"mid");
    assert_eq!(&log[5].payload[..], &1000u16.to_be_bytes());
}

#[test]
fn compaction_rechecks_admission_at_the_mutation_boundary() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_text(r#"{"id":1,"result":{}}"#);
        c.expect_json();
        c.drain_until_eof();
    });
    let checks = std::cell::Cell::new(0);
    let error = super::compact_thread(&sock, "thread-1", SHORT, |_| {
        checks.set(checks.get() + 1);
        if checks.get() == 1 {
            Ok(())
        } else {
            Err(io::Error::other("replaced fixture"))
        }
    })
    .unwrap_err();
    assert!(error.contains("replaced fixture"), "{error}");
    assert_eq!(checks.get(), 2);
    assert_eq!(
        methods(&server.join().unwrap()),
        ["initialize", "initialized"]
    );
}

#[test]
fn thread_ids_are_escaped_in_the_request() {
    let dir = TempDir::new().unwrap();
    let tricky = "a\"b\\c\n</x>\u{1F600}";
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_text(r#"{"id":1,"result":{}}"#);
        c.expect_json();
        c.expect_json();
        c.send_text(r#"{"id":2,"result":{}}"#);
        c.drain_until_eof();
    });
    compact_thread(&sock, tricky, SHORT).unwrap();
    let log = server.join().unwrap();
    let raw = std::str::from_utf8(&log[2].payload).unwrap();
    assert!(
        raw.contains(r#""threadId":"a\"b\\c\n</x>"#),
        "escaped on the wire: {raw}"
    );
    assert_eq!(log[2].json()["params"]["threadId"], tricky);
}

#[test]
fn large_replies_in_16_and_64_bit_frames_are_read() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        let pad = "p".repeat(300);
        c.send_text(&format!(r#"{{"id":1,"result":{{"pad":"{pad}"}}}}"#));
        c.expect_json();
        c.expect_json();
        let pad = "p".repeat(70_000);
        c.send_text(&format!(r#"{{"id":2,"result":{{"pad":"{pad}"}}}}"#));
        c.drain_until_eof();
    });
    compact_thread(&sock, "t", SHORT).unwrap();
    server.join().unwrap();
}

#[test]
fn rpc_error_on_compact_is_returned_with_its_message() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_text(r#"{"id":1,"result":{}}"#);
        c.expect_json();
        c.expect_json();
        c.send_text(r#"{"id":2,"error":{"code":-32600,"message":"thread not found: t-9"}}"#);
        c.drain_until_eof();
    });
    let err = compact_thread(&sock, "t-9", SHORT).unwrap_err();
    server.join().unwrap();
    assert!(err.contains("thread/compact/start"), "{err}");
    assert!(err.contains("thread not found: t-9"), "{err}");
    assert!(err.contains("-32600"), "{err}");
}

#[test]
fn rpc_error_on_initialize_stops_before_compact() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_text(r#"{"id":1,"error":{"code":-32002,"message":"Not initialized"}}"#);
        c.drain_until_eof();
    });
    let err = compact_thread(&sock, "t", SHORT).unwrap_err();
    let log = server.join().unwrap();
    assert!(
        err.contains("initialize") && err.contains("Not initialized"),
        "{err}"
    );
    assert!(
        log.iter()
            .all(|f| f.opcode != OP_TEXT || f.json()["method"] != "thread/compact/start"),
        "compact must not be requested after a failed initialize"
    );
}

#[test]
fn long_error_text_is_bounded() {
    let long = "e".repeat(5000);
    let err = describe_rpc_error(&json!({"message": long, "code": 1}));
    assert!(
        err.chars().count() <= MAX_ERROR_TEXT + 3 + 10,
        "{}",
        err.len()
    );
    assert!(err.ends_with("..."));
}

/// Run a client against a server that, after the handshake and `initialize` request, runs
/// `script`; returns the client's error text.
fn error_after_initialize(script: impl FnOnce(&mut ServerConn) + Send + 'static) -> String {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), move |c| {
        c.handshake();
        c.expect_json();
        script(c);
        c.drain_until_eof();
    });
    let err = compact_thread(&sock, "t", SHORT).unwrap_err();
    let _ = server.join();
    err
}

#[test]
fn rpc_error_text_is_only_message_and_code_without_control_characters() {
    let data = "D".repeat(100_000);
    let err = describe_rpc_error(&json!({
        "code": -32000,
        "message": "bad\nthing\x1b[31m\r\t\u{7f}\u{85}",
        "data": {"secret": "token-abc", "pad": data},
    }));
    assert_eq!(err, "badthing[31m (code -32000)");
    assert!(!err.contains("token-abc") && !err.chars().any(char::is_control));

    // No message: the code alone, never the raw JSON.
    let err = describe_rpc_error(&json!({"code": 7, "data": "token-abc\n"}));
    assert_eq!(err, "(code 7)");
    let err = describe_rpc_error(&json!({"data": "token-abc"}));
    assert_eq!(err, "no message");
    // A non-string message and a non-number code are ignored.
    let err = describe_rpc_error(&json!({"message": {"x": "token-abc"}, "code": "c"}));
    assert_eq!(err, "no message");
    assert!(
        describe_rpc_error(&json!({"message": "m".repeat(9000)}))
            .chars()
            .count()
            < 400
    );
}

#[test]
fn null_error_with_a_result_is_success() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_text(r#"{"id":1,"result":{},"error":null}"#);
        c.expect_json();
        c.expect_json();
        c.send_text(r#"{"id":2,"error":null,"result":{"started":true}}"#);
        c.drain_until_eof();
    });
    compact_thread(&sock, "t", SHORT).expect("null error is no error");
    server.join().unwrap();
}

#[test]
fn response_with_neither_result_nor_error_is_malformed() {
    for reply in [r#"{"id":1}"#, r#"{"id":1,"error":null}"#] {
        let err = error_after_initialize(move |c| c.send_text(reply));
        assert!(
            err.contains("malformed response") && err.contains("initialize"),
            "{reply}: {err}"
        );
    }
}

#[test]
fn error_text_on_the_wire_is_sanitised_end_to_end() {
    let err = error_after_initialize(|c| {
        let data = "D".repeat(50_000);
        c.send_text(
            &json!({"id":1,"error":{"code":5,"message":"line1\nline2\u{1b}[0m","data":data}})
                .to_string(),
        );
    });
    assert!(err.contains("line1line2[0m (code 5)"), "{err}");
    assert!(
        !err.chars().any(char::is_control) && err.len() < 500,
        "{err}"
    );
}

#[test]
fn slow_handshake_reply_cannot_outlast_the_deadline() {
    let dir = TempDir::new().unwrap();
    let (sock, _server) = spawn(dir.path(), |c| {
        c.read_upgrade_request();
        // One byte per 100 ms, never finishing the headers: each read succeeds, so only an
        // overall deadline (not a per-read timeout) can stop the client. Not joined.
        for byte in b"HTTP/1.1 101 Switching".iter().take(20) {
            c.write_raw(&[*byte]);
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let started = Instant::now();
    let err = compact_thread(&sock, "t", Duration::from_millis(300)).unwrap_err();
    assert!(
        started.elapsed() < Duration::from_millis(1200),
        "took {:?}",
        started.elapsed()
    );
    assert!(err.contains("timed out"), "{err}");
}

#[test]
fn invalid_utf8_in_a_reassembled_message_is_an_error() {
    let err = error_after_initialize(|c| {
        c.send_frame(false, OP_TEXT, &[b'{', 0xC3]);
        c.send_frame(true, OP_CONTINUATION, &[0x28, b'}']); // 0xC3 0x28 is invalid
    });
    assert!(err.contains("not UTF-8"), "{err}");
}

#[test]
fn stray_continuation_frame_is_an_error() {
    let err = error_after_initialize(|c| c.send_frame(true, OP_CONTINUATION, b"x"));
    assert!(err.contains("stray continuation"), "{err}");
}

#[test]
fn new_data_frame_inside_a_fragmented_message_is_an_error() {
    for second in [OP_TEXT, OP_BINARY] {
        let err = error_after_initialize(move |c| {
            c.send_frame(false, OP_TEXT, b"{\"id\":");
            c.send_frame(true, second, b"1}");
        });
        assert!(err.contains("inside a fragmented"), "{err}");
    }
}

#[test]
fn fragmented_message_over_the_bound_is_an_error() {
    let err = error_after_initialize(|c| {
        let part = vec![b'x'; MAX_MESSAGE / 2 + 1];
        c.send_frame(false, OP_TEXT, &part);
        c.send_frame(false, OP_CONTINUATION, &part);
        c.send_frame(true, OP_CONTINUATION, b"y");
    });
    assert!(err.contains("exceeds"), "{err}");
}

#[test]
fn masked_server_frame_is_an_error_through_the_client() {
    let err = error_after_initialize(|c| {
        c.write_raw(&[0x81, 0x82, 1, 2, 3, 4, b'{' ^ 1, b'}' ^ 2]);
    });
    assert!(err.contains("masked"), "{err}");
}

#[test]
fn deadline_reader_drains_buffered_reply_after_peer_disconnects() {
    let (stream, mut peer) = UnixStream::pair().unwrap();
    peer.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    drop(peer);

    let mut reader = DeadlineReader {
        stream: &stream,
        deadline: Instant::now() + SHORT,
    };
    assert!(
        read_http_headers(&mut reader)
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden\r\n")
    );
    assert_eq!(reader.read(&mut [0]).unwrap(), 0);
}

#[test]
fn handshake_rejection_is_an_error() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.read_upgrade_request();
        c.write_raw(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    });
    let err = compact_thread(&sock, "t", SHORT).unwrap_err();
    server.join().unwrap();
    assert!(
        err.contains("refused the WebSocket upgrade") && err.contains("403"),
        "{err}"
    );
}

#[test]
fn wrong_or_missing_accept_key_is_an_error() {
    for reply in [
        "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
    ] {
        let dir = TempDir::new().unwrap();
        let (sock, server) = spawn(dir.path(), move |c| {
            c.read_upgrade_request();
            c.write_raw(reply.as_bytes());
        });
        let err = compact_thread(&sock, "t", SHORT).unwrap_err();
        server.join().unwrap();
        assert!(err.contains("Sec-WebSocket-Accept"), "{err}");
    }
}

#[test]
fn server_closing_early_is_an_error() {
    // Drops the socket after the handshake and the initialize request.
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
    });
    let err = compact_thread(&sock, "t", SHORT).unwrap_err();
    server.join().unwrap();
    assert!(err.contains("closed the connection"), "{err}");

    // Drops the socket before answering the handshake.
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.read_upgrade_request();
    });
    assert!(compact_thread(&sock, "t", SHORT).is_err());
    server.join().unwrap();
}

#[test]
fn server_close_frame_is_an_error() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_frame(true, OP_CLOSE, &1011u16.to_be_bytes());
        c.drain_until_eof();
    });
    let err = compact_thread(&sock, "t", SHORT).unwrap_err();
    server.join().unwrap();
    assert!(
        err.contains("closed the connection") && err.contains("1011"),
        "{err}"
    );
}

#[test]
fn silence_after_the_request_times_out() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        c.drain_until_eof(); // never answers; ends when the client gives up
    });
    let started = Instant::now();
    let err = compact_thread(&sock, "t", Duration::from_millis(300)).unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "bounded by the deadline"
    );
    assert!(err.contains("timed out"), "{err}");
    server.join().unwrap();
}

#[test]
fn endless_pings_cannot_outlast_the_deadline() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        for _ in 0..2000 {
            c.send_frame(true, OP_PING, b"");
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let started = Instant::now();
    let err = compact_thread(&sock, "t", Duration::from_millis(300)).unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(err.contains("timed out") || err.contains("closed"), "{err}");
    let _ = server.join();
}

fn make_uuid_v7(ts_ms: u64, variant_nibble: u8) -> String {
    assert!(ts_ms <= 0xFFFF_FFFF_FFFF);
    assert!(matches!(variant_nibble, 0x8..=0xB));
    format!(
        "{:08x}-{:04x}-7123-{:01x}abc-0123456789ab",
        (ts_ms >> 16) as u32,
        (ts_ms & 0xFFFF) as u16,
        variant_nibble,
    )
}

fn verified_init_reply(id: i64) -> String {
    queue_init_reply(id, MIN_CODEX_QUEUE_RPC_VERSION)
}

fn queue_init_reply(id: i64, version: &str) -> String {
    json!({
        "id": id,
        "result": {
            "userAgent": format!(
                "ferroloop/{version} (Ubuntu 26.4.0; x86_64) dumb (ferroloop; 0.1.0)"
            ),
            "codexHome": "/tmp/mock-codex",
            "platformFamily": "unix",
            "platformOs": "linux",
        }
    })
    .to_string()
}

// Sanitized initialize reply from the managed 0.172.0 daemon.
const CODEX_DESKTOP_QUEUE_INIT: &str = r#"{
    "id": 1,
    "result": {
        "userAgent": "Codex Desktop/0.172.0 (Ubuntu 26.4.0; x86_64) dumb (ferroloop; 0.1.0)",
        "codexHome": "/tmp/mock-codex",
        "platformFamily": "unix",
        "platformOs": "linux"
    }
}"#;

const COMMENT_ONLY_USER_AGENT: &str = "(Linux/26.4.0 x86_64)";
const EXACT_THREAD: &str = "exact-codex-thread";
const EXACT_ROLLOUT: &str = "/isolated/codex/sessions/exact-rollout.jsonl";

fn exact_thread_reply(id: &str, path: &str, status: &str, can_accept_input: bool) -> Value {
    json!({"result": {"thread": {
        "id": id,
        "path": path,
        "status": {"type": status},
        "canAcceptDirectInput": can_accept_input,
    }}})
}

fn exact_queue_idle_probe(version: &str, replies: Vec<Value>) -> CodexExactQueueIdle {
    exact_queue_idle_probe_with_init(queue_init_reply(1, version), replies)
}

fn exact_queue_idle_probe_with_init(
    init_reply: String,
    replies: Vec<Value>,
) -> CodexExactQueueIdle {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), move |c| {
        c.handshake();
        let init = c.expect_json();
        assert_eq!(init["method"], "initialize");
        assert_eq!(init["params"]["capabilities"]["experimentalApi"], true);
        c.send_text(&init_reply);
        assert_eq!(
            c.expect_json(),
            json!({"method": "initialized", "params": {}})
        );

        let read_params = json!({"threadId": EXACT_THREAD, "includeTurns": false});
        let list_params = json!({"threadId": EXACT_THREAD, "limit": 1});
        let requests = [
            (2, "thread/read", read_params.clone()),
            (3, "thread/queue/list", list_params),
            (4, "thread/read", read_params),
        ];
        let expected = replies.len();
        for ((id, method, params), mut reply) in requests.into_iter().zip(replies) {
            assert_eq!(
                c.expect_json(),
                json!({"id": id, "method": method, "params": params})
            );
            reply["id"] = id.into();
            c.send_text(&reply.to_string());
        }
        c.drain_until_eof();
        assert_eq!(methods(&c.log).len(), expected + 2);
    });
    let outcome = inspect_exact_queue_idle(
        &sock,
        EXACT_THREAD,
        Path::new(EXACT_ROLLOUT),
        SHORT,
        allow_socket,
    );
    server.join().unwrap();
    outcome
}

#[test]
fn exact_queue_idle_checks_the_exact_thread_on_both_sides_of_the_empty_page() {
    let idle = exact_thread_reply(EXACT_THREAD, EXACT_ROLLOUT, "idle", true);
    for empty in [json!({"data": []}), json!({"data": [], "nextCursor": null})] {
        assert_eq!(
            exact_queue_idle_probe(
                MIN_CODEX_QUEUE_RPC_VERSION,
                vec![idle.clone(), json!({"result": empty}), idle.clone()],
            ),
            CodexExactQueueIdle::IdleEmpty,
        );
    }
}

#[test]
fn exact_queue_idle_accepts_the_codex_desktop_initialize_fixture() {
    let idle = exact_thread_reply(EXACT_THREAD, EXACT_ROLLOUT, "idle", true);
    assert_eq!(
        exact_queue_idle_probe_with_init(
            CODEX_DESKTOP_QUEUE_INIT.to_owned(),
            vec![
                idle.clone(),
                json!({"result": {"data": [], "nextCursor": null}}),
                idle,
            ],
        ),
        CodexExactQueueIdle::IdleEmpty,
    );
}

#[test]
fn exact_queue_idle_stops_after_initialize_for_comment_only_user_agent() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        assert_eq!(c.expect_json()["method"], "initialize");
        c.send_text(
            &json!({"id": 1, "result": {"userAgent": COMMENT_ONLY_USER_AGENT}}).to_string(),
        );
        c.drain_until_eof();
    });

    assert_eq!(
        inspect_exact_queue_idle(
            &sock,
            EXACT_THREAD,
            Path::new(EXACT_ROLLOUT),
            SHORT,
            allow_socket,
        ),
        CodexExactQueueIdle::Unavailable,
    );
    assert_eq!(methods(&server.join().unwrap()), ["initialize"]);
}

#[test]
fn exact_queue_idle_vetoes_occupied_queue_or_active_turn() {
    let idle = exact_thread_reply(EXACT_THREAD, EXACT_ROLLOUT, "idle", true);
    let active = exact_thread_reply(EXACT_THREAD, EXACT_ROLLOUT, "active", false);
    let empty = json!({"result": {"data": []}});
    let occupied = json!({"result": {"data": [{"id": "queued-item"}], "nextCursor": "cursor"}});
    for replies in [
        vec![active.clone()],
        vec![idle.clone(), occupied],
        vec![idle, empty, active],
    ] {
        assert_eq!(
            exact_queue_idle_probe(MIN_CODEX_QUEUE_RPC_VERSION, replies),
            CodexExactQueueIdle::Occupied,
        );
    }
}

#[test]
fn exact_queue_idle_rejects_wrong_source_and_unreliable_evidence() {
    let idle = exact_thread_reply(EXACT_THREAD, EXACT_ROLLOUT, "idle", true);
    let empty = json!({"result": {"data": []}});
    let wrong_path = exact_thread_reply(EXACT_THREAD, "/isolated/another.jsonl", "idle", true);
    for replies in [
        vec![exact_thread_reply(
            "wrong-thread",
            EXACT_ROLLOUT,
            "active",
            true,
        )],
        vec![wrong_path.clone()],
        vec![exact_thread_reply(
            EXACT_THREAD,
            EXACT_ROLLOUT,
            "idle",
            false,
        )],
        vec![exact_thread_reply(
            EXACT_THREAD,
            EXACT_ROLLOUT,
            "notLoaded",
            false,
        )],
        vec![idle.clone(), empty, wrong_path],
        vec![
            idle.clone(),
            json!({"result": {"data": [], "nextCursor": "cursor"}}),
        ],
        vec![
            idle.clone(),
            json!({"result": {"data": [{"id": "item"}], "nextCursor": 1}}),
        ],
        vec![
            idle,
            json!({"error": {"code": -32603, "message": "internal failure"}}),
        ],
    ] {
        assert_eq!(
            exact_queue_idle_probe(MIN_CODEX_QUEUE_RPC_VERSION, replies),
            CodexExactQueueIdle::Unavailable,
        );
    }
}

#[test]
fn exact_queue_idle_distinguishes_old_servers_and_missing_methods() {
    let idle = exact_thread_reply(EXACT_THREAD, EXACT_ROLLOUT, "idle", true);
    let active = exact_thread_reply(EXACT_THREAD, EXACT_ROLLOUT, "active", true);
    assert_eq!(
        exact_queue_idle_probe("0.166.0", vec![idle.clone()]),
        CodexExactQueueIdle::Unsupported,
    );
    assert_eq!(
        exact_queue_idle_probe("0.166.0", vec![active]),
        CodexExactQueueIdle::Occupied,
    );
    let unsupported = json!({"error": {"code": -32601, "message": "method not found"}});
    assert_eq!(
        exact_queue_idle_probe(MIN_CODEX_QUEUE_RPC_VERSION, vec![idle, unsupported]),
        CodexExactQueueIdle::Unsupported,
    );
}

#[test]
fn exact_queue_idle_requires_both_native_thread_reads() {
    let idle = exact_thread_reply(EXACT_THREAD, EXACT_ROLLOUT, "idle", true);
    let empty = json!({"result": {"data": []}});
    let unsupported = json!({"error": {"code": -32601, "message": "method not found"}});
    for replies in [vec![unsupported.clone()], vec![idle, empty, unsupported]] {
        assert_eq!(
            exact_queue_idle_probe(MIN_CODEX_QUEUE_RPC_VERSION, replies),
            CodexExactQueueIdle::Unavailable,
        );
    }
}

#[test]
fn exact_queue_idle_keeps_one_deadline_and_applies_socket_admission() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_text(&verified_init_reply(1));
        c.expect_json();
        c.expect_json();
        c.send_text(
            &json!({"id": 2, "result": exact_thread_reply(
                EXACT_THREAD, EXACT_ROLLOUT, "idle", true
            )["result"]})
            .to_string(),
        );
        c.expect_json();
        c.send_text(&json!({"id": 3, "result": {"data": []}}).to_string());
        c.expect_json();
        c.drain_until_eof(); // Stall on the final thread/read.
    });
    let rollout = Path::new(EXACT_ROLLOUT);
    let start = Instant::now();
    assert_eq!(
        inspect_exact_queue_idle(
            &sock,
            EXACT_THREAD,
            rollout,
            QUEUE_PROBE_BUDGET,
            allow_socket
        ),
        CodexExactQueueIdle::Unavailable,
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "elapsed {:?}",
        start.elapsed()
    );
    assert_eq!(
        methods(&server.join().unwrap()),
        [
            "initialize",
            "initialized",
            "thread/read",
            "thread/queue/list",
            "thread/read"
        ],
    );

    let sock = dir.path().join("refused.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        inspect_exact_queue_idle(&sock, EXACT_THREAD, rollout, SHORT, |path| {
            assert_eq!(path, sock);
            Err(io::ErrorKind::PermissionDenied.into())
        }),
        CodexExactQueueIdle::Unavailable,
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn uuid_v7_parser_enforces_rfc9562_and_age_estimation_bounds() {
    let now_ms: u64 = 1_762_000_050_500;
    let oldest_ms: u64 = 1_762_000_038_100; // 12.4s ago -> 12s
    for variant in [0x8, 0x9, 0xA, 0xB] {
        let v7 = make_uuid_v7(oldest_ms, variant);
        assert_eq!(parse_uuid_v7_unix_ms(&v7), Some(oldest_ms));
        assert_eq!(
            parse_uuid_v7_age_upper(&v7, oldest_ms),
            Some(oldest_ms),
            "uppercase hex must parse identically"
        );
        assert_eq!(estimate_uuid_v7_age_secs(&v7, now_ms), Some(12));
    }

    fn parse_uuid_v7_age_upper(v7: &str, _expected: u64) -> Option<u64> {
        parse_uuid_v7_unix_ms(&v7.to_ascii_uppercase())
    }

    // Small sub-5s clock skew clamps to 0s; >5s future timestamp returns None.
    let jitter_future = make_uuid_v7(now_ms + 3_200, 0x8);
    assert_eq!(estimate_uuid_v7_age_secs(&jitter_future, now_ms), Some(0));
    let implausible_future = make_uuid_v7(now_ms + 5_001, 0x8);
    assert_eq!(estimate_uuid_v7_age_secs(&implausible_future, now_ms), None);

    // Reject UUIDv4, UUIDv1, non-RFC9562 variants, URN prefix, non-canonical lengths, and opaque IDs.
    for invalid in [
        "550e8400-e29b-41d4-a716-446655440000", // UUIDv4
        "6ba7b810-9dad-11d1-80b4-00c04fd430c8", // UUIDv1
        "01900000-0000-7000-0000-000000000001", // NCS variant 0b0xxx
        "01900000-0000-7000-c000-000000000001", // Microsoft variant 0b110x
        "01900000-0000-7000-f000-000000000001", // Future variant 0b111x
        "urn:uuid:01900000-0000-7000-8000-000000000001",
        "01900000000070008000000000000001",
        "01900000_0000-7000-8000-000000000001",
        "01900000-0000-7000-8000-00000000000g",
        "msg-1",
        "",
    ] {
        assert_eq!(
            parse_uuid_v7_unix_ms(invalid),
            None,
            "must reject {invalid}"
        );
        assert_eq!(estimate_uuid_v7_age_secs(invalid, now_ms), None);
    }
}

#[test]
fn extract_codex_server_version_handles_user_agent_and_fallback() {
    let live = json!({
        "userAgent": "ferroloop/0.167.0 (Ubuntu 26.4.0; x86_64) dumb (ferroloop; 0.1.0)",
        "codexHome": "/home/test/.codex",
        "platformFamily": "unix",
        "platformOs": "linux"
    });
    assert_eq!(extract_codex_server_version(&live), Some("0.167.0"));
    assert_eq!(
        extract_codex_server_version(&json!({"userAgent": "codex_cli_rs/0.168.0 (Linux)"})),
        Some("0.168.0")
    );
    assert_eq!(
        extract_codex_server_version(&json!({"userAgent": "codex-tui/0.167.0-beta.1 (Linux)"})),
        Some("0.167.0-beta.1")
    );
    assert_eq!(
        extract_codex_server_version(&json!({"userAgent": "codex_cli_rs/0.167.0+build1"})),
        Some("0.167.0+build1")
    );
    assert_eq!(
        extract_codex_server_version(&json!({"userAgent": "latched!#$%&'*+-.^_`|~123/0.172.0"})),
        Some("0.172.0")
    );
    assert_eq!(
        extract_codex_server_version(&json!({"serverInfo": {"version": "0.167.0"}})),
        Some("0.167.0")
    );
    for missing in [
        json!({}),
        json!({"userAgent": ""}),
        json!({"userAgent": "ferroloop"}),
        json!({"userAgent": "ferroloop/"}),
        json!({"userAgent": "/0.167.0"}),
        json!({"userAgent": "Codex Other/0.172.0 (Linux)"}),
        json!({"userAgent": "Codex Desktop/ 0.172.0 (Linux)"}),
        json!({"userAgent": "Codex Desktop (client/0.177.1)"}),
        json!({"userAgent": "linux:x86_64/26.4.0"}),
        json!({"userAgent": "códex/0.172.0"}),
        json!({
            "userAgent": COMMENT_ONLY_USER_AGENT,
            "serverInfo": {"version": "0.172.0"},
        }),
        json!({"userAgent": 42, "serverInfo": {"version": "0.167.0"}}),
    ] {
        assert_eq!(
            extract_codex_server_version(&missing),
            None,
            "must reject {missing}"
        );
    }
}

#[test]
fn inspect_thread_queues_known_exact_bounded_uuidv7_non_uuid_and_empty_in_one_session() {
    let now_ms: u64 = 1_762_000_100_000;
    let oldest_v7 = make_uuid_v7(now_ms - 12_400, 0x8);
    let newer_v7 = make_uuid_v7(now_ms - 3_000, 0x9);
    let oldest_v7_for_server = oldest_v7.clone();
    let newer_v7_for_server = newer_v7.clone();

    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), move |c| {
        c.handshake();
        let init = c.expect_json();
        assert_eq!(init["id"], 1);
        assert_eq!(init["method"], "initialize");
        assert_eq!(
            init["params"]["capabilities"],
            json!({
                "experimentalApi": true,
                "requestAttestation": false,
                "optOutNotificationMethods": null,
            })
        );
        c.send_text(&verified_init_reply(1));
        let initialized = c.expect_json();
        assert_eq!(initialized["method"], "initialized");

        // Route 0 ("thread-exact"): 2 items, UUIDv7 oldest, nextCursor = null.
        let q1 = c.expect_json();
        assert_eq!(q1["id"], 2);
        assert_eq!(q1["method"], "thread/queue/list");
        assert_eq!(
            q1["params"],
            json!({"threadId": "thread-exact", "limit": CODEX_QUEUE_LIST_LIMIT})
        );
        c.send_text(
            &json!({
                "id": 2,
                "result": {
                    "data": [
                        {"id": oldest_v7_for_server, "clientUserMessageId": "c1", "input": []},
                        {"id": newer_v7_for_server, "clientUserMessageId": "c2", "input": []},
                    ],
                    "nextCursor": null,
                }
            })
            .to_string(),
        );

        // Route 1 ("thread-bounded"): 3 items returned, nextCursor = "100", UUIDv4 id.
        let q2 = c.expect_json();
        assert_eq!(q2["id"], 3);
        assert_eq!(q2["params"]["threadId"], "thread-bounded");
        c.send_text(
            &json!({
                "id": 3,
                "result": {
                    "data": [
                        {"id": "550e8400-e29b-41d4-a716-446655440000", "clientUserMessageId": "c3", "input": []},
                        {"id": "msg-2", "clientUserMessageId": "c4", "input": []},
                        {"id": "msg-3", "clientUserMessageId": "c5", "input": []},
                    ],
                    "nextCursor": "100",
                }
            })
            .to_string(),
        );

        // Route 2 ("thread-empty"): empty queue on verified 0.167.0.
        let q3 = c.expect_json();
        assert_eq!(q3["id"], 4);
        assert_eq!(q3["params"]["threadId"], "thread-empty");
        c.send_text(
            &json!({
                "id": 4,
                "result": {
                    "data": [],
                    "nextCursor": null,
                }
            })
            .to_string(),
        );
        c.drain_until_eof();
    });

    // Include a threadless route alongside the three live routes to prove one session serves
    // all valid routes while threadless routes fail to Unknown without RPC calls.
    let out = inspect_thread_queues(
        &sock,
        &["thread-exact", "", "thread-bounded", "thread-empty"],
        now_ms,
        SHORT,
    );
    let log = server.join().unwrap();
    assert_eq!(
        methods(&log),
        [
            "initialize",
            "initialized",
            "thread/queue/list",
            "thread/queue/list",
            "thread/queue/list",
        ]
    );

    assert_eq!(
        out[0],
        CodexQueueInspection::Known {
            depth: 2,
            has_more: false,
            estimated_oldest_age_secs: Some(12),
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
        }
    );
    assert!(matches!(
        &out[1],
        CodexQueueInspection::Unknown { reason, detected_codex_version: None, .. }
            if reason.contains("no thread_id")
    ));
    assert_eq!(
        out[2],
        CodexQueueInspection::Known {
            depth: 3,
            has_more: true,
            estimated_oldest_age_secs: None,
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
        }
    );
    assert_eq!(
        out[3],
        CodexQueueInspection::Known {
            depth: 0,
            has_more: false,
            estimated_oldest_age_secs: None,
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
        }
    );
}

#[test]
fn inspect_thread_queues_probes_supported_versions() {
    for (version, init_reply) in [
        ("0.172.0", CODEX_DESKTOP_QUEUE_INIT.to_owned()),
        ("0.167.0+build1", queue_init_reply(1, "0.167.0+build1")),
        ("0.173.0-beta.1", queue_init_reply(1, "0.173.0-beta.1")),
        ("0.1000.0", queue_init_reply(1, "0.1000.0")),
    ] {
        let dir = TempDir::new().unwrap();
        let (sock, server) = spawn(dir.path(), move |c| {
            c.handshake();
            let init = c.expect_json();
            assert_eq!(init["method"], "initialize");
            assert_eq!(init["params"]["capabilities"]["experimentalApi"], true);
            c.send_text(&init_reply);
            assert_eq!(c.expect_json()["method"], "initialized");
            assert_eq!(
                c.expect_json(),
                json!({
                    "id": 2,
                    "method": "thread/queue/list",
                    "params": {"threadId": "registered-thread", "limit": CODEX_QUEUE_LIST_LIMIT},
                })
            );
            // Sanitized response from the managed 0.172.0 daemon on a registered thread.
            c.send_text(r#"{"id":2,"result":{"data":[],"nextCursor":null}}"#);
            c.drain_until_eof();
        });
        assert_eq!(
            inspect_thread_queues(&sock, &["registered-thread"], 0, SHORT),
            [CodexQueueInspection::Known {
                depth: 0,
                has_more: false,
                estimated_oldest_age_secs: None,
                verified_codex_version: version.into(),
            }],
            "{version} should reach the read-only capability probe"
        );
        assert_eq!(
            methods(&server.join().unwrap()),
            ["initialize", "initialized", "thread/queue/list"]
        );
    }
}

#[test]
fn inspect_thread_queues_rejects_a_valid_page_with_the_wrong_response_id() {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        assert_eq!(c.expect_json()["method"], "initialize");
        c.send_text(&queue_init_reply(1, "0.172.0"));
        assert_eq!(c.expect_json()["method"], "initialized");
        let request = c.expect_json();
        assert_eq!(request["id"], 2);
        assert_eq!(request["method"], "thread/queue/list");
        c.send_text(r#"{"id":3,"result":{"data":[],"nextCursor":null}}"#);
        c.drain_until_eof();
    });

    assert_eq!(
        inspect_thread_queues(&sock, &["registered-thread"], 0, SHORT),
        [CodexQueueInspection::Unknown {
            reason: "Codex app-server response ID did not match `thread/queue/list`".into(),
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
            detected_codex_version: Some("0.172.0".into()),
        }]
    );
    server.join().unwrap();
}

#[test]
fn inspect_thread_queues_fails_closed_to_unknown_never_zero() {
    let now_ms: u64 = 1_762_000_100_000;

    // 1. Missing / offline socket -> Unknown (never embeds socket filesystem path).
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("missing.sock");
    let listener = std::os::unix::net::UnixListener::bind(&missing).unwrap();
    drop(listener);
    let out = inspect_thread_queues(&missing, &["thread-1"], now_ms, SHORT);
    assert!(matches!(
        &out[0],
        CodexQueueInspection::Unknown {
            reason,
            verified_codex_version,
            detected_codex_version: None,
        } if reason.contains("offline")
            && !reason.contains("missing.sock")
            && verified_codex_version == MIN_CODEX_QUEUE_RPC_VERSION
    ));

    // 2. Route without thread_id -> Unknown without connecting to listener.
    let untouched = dir.path().join("untouched.sock");
    let listener = UnixListener::bind(&untouched).unwrap();
    let out = inspect_thread_queues(&untouched, &["   "], now_ms, SHORT);
    assert!(matches!(
        &out[0],
        CodexQueueInspection::Unknown { reason, .. } if reason.contains("no thread_id")
    ));
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    // 3. Older, malformed, and missing versions are rejected before a queue request.
    for (init_result, expected_detected, expected_reason) in [
        (
            json!({"userAgent": "ferroloop/0.99.0 (Linux; x86_64)"}),
            Some("0.99.0"),
            "below the minimum",
        ),
        (
            json!({"userAgent": "Codex Desktop/0.166.0 (Linux) (client; 0.177.1)"}),
            Some("0.166.0"),
            "below the minimum",
        ),
        (
            json!({"userAgent": "Codex Desktop/invalid (Linux) (client; 0.177.1)"}),
            None,
            "malformed server version",
        ),
        (
            json!({"userAgent": "codex-tui/0.167.0-beta.1 (Linux)"}),
            Some("0.167.0-beta.1"),
            "below the minimum",
        ),
        (
            json!({"userAgent": "codex_cli_rs/0.17\u{0}2.0"}),
            None,
            "malformed server version",
        ),
        (
            json!({"serverInfo": {"version": format!("0.172.0+{}!", "a".repeat(64))}}),
            None,
            "malformed server version",
        ),
        (
            json!({"userAgent": COMMENT_ONLY_USER_AGENT}),
            None,
            "missing server version",
        ),
        (
            json!({"codexHome": "/tmp/.codex"}),
            None,
            "missing server version",
        ),
    ] {
        let sub = TempDir::new().unwrap();
        let (sock, server) = spawn(sub.path(), move |c| {
            c.handshake();
            c.expect_json();
            c.send_text(&json!({"id": 1, "result": init_result}).to_string());
            c.drain_until_eof();
        });
        let out = inspect_thread_queues(&sock, &["thread-1", "thread-2"], now_ms, SHORT);
        let log = server.join().unwrap();
        assert_eq!(methods(&log), ["initialize"]);
        for item in &out {
            match item {
                CodexQueueInspection::Unknown {
                    reason,
                    verified_codex_version,
                    detected_codex_version,
                } => {
                    assert_eq!(verified_codex_version, MIN_CODEX_QUEUE_RPC_VERSION);
                    assert_eq!(detected_codex_version.as_deref(), expected_detected);
                    assert!(
                        reason.contains(MIN_CODEX_QUEUE_RPC_VERSION)
                            && reason.contains(expected_reason),
                        "{reason}"
                    );
                }
                other => panic!("expected Unknown, got {other:?}"),
            }
        }
    }

    // 4. JSON-RPC errors (-32600, -32601) -> Unknown (and per-route error keeps session alive for sibling route).
    let sub = TempDir::new().unwrap();
    let (sock, server) = spawn(sub.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_text(&queue_init_reply(1, "0.172.0"));
        c.expect_json(); // initialized
        c.expect_json(); // route 0
        c.send_text(r#"{"id":2,"error":{"code":-32600,"message":"invalid request"}}"#);
        c.expect_json(); // route 1
        c.send_text(r#"{"id":3,"error":{"code":-32601,"message":"method not found"}}"#);
        c.expect_json(); // route 2
        c.send_text(
            r#"{"id":4,"result":{"data":[{"id":"msg-ok","clientUserMessageId":"c","input":[]}],"nextCursor":null}}"#,
        );
        c.drain_until_eof();
    });
    let out = inspect_thread_queues(&sock, &["t-32600", "t-32601", "t-ok"], now_ms, SHORT);
    server.join().unwrap();
    assert!(matches!(
        &out[0],
        CodexQueueInspection::Unknown { reason, detected_codex_version: Some(v), .. }
            if reason.contains("-32600") && v == "0.172.0"
    ));
    assert!(matches!(
        &out[1],
        CodexQueueInspection::Unknown { reason, detected_codex_version: Some(v), .. }
            if reason.contains("-32601") && v == "0.172.0"
    ));
    assert_eq!(
        out[2],
        CodexQueueInspection::Known {
            depth: 1,
            has_more: false,
            estimated_oldest_age_secs: None,
            verified_codex_version: "0.172.0".into(),
        }
    );

    // 5. Malformed empty page with non-empty nextCursor -> Unknown (never Known { depth: 0, has_more: true }).
    let version = "0.172.0";
    let empty_cursor =
        parse_queue_list_result(&json!({ "data": [], "nextCursor": "100" }), now_ms, version);
    assert!(
        matches!(
            &empty_cursor,
            CodexQueueInspection::Unknown {
                reason,
                verified_codex_version,
                detected_codex_version: Some(v),
            } if reason.contains("empty page with `nextCursor`")
                && verified_codex_version == MIN_CODEX_QUEUE_RPC_VERSION
                && v == "0.172.0"
        ),
        "expected Unknown for empty page with nextCursor, got {empty_cursor:?}"
    );

    let sub = TempDir::new().unwrap();
    let (sock, server) = spawn(sub.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_text(&queue_init_reply(1, "0.172.0"));
        c.expect_json(); // initialized
        c.expect_json(); // route 0
        c.send_text(r#"{"id":2,"result":{"data":[],"nextCursor":"100"}}"#);
        c.drain_until_eof();
    });
    let out = inspect_thread_queues(&sock, &["t-empty-cursor"], now_ms, SHORT);
    server.join().unwrap();
    assert!(matches!(
        &out[0],
        CodexQueueInspection::Unknown { reason, .. }
            if reason.contains("empty page with `nextCursor`")
    ));

    // 6. Timeout -> Unknown.
    let sub = TempDir::new().unwrap();
    let (sock, server) = spawn(sub.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_text(&queue_init_reply(1, "0.172.0"));
        c.expect_json();
        c.expect_json();
        c.drain_until_eof(); // stalls on thread/queue/list
    });
    let out = inspect_thread_queues(&sock, &["t-stall"], now_ms, Duration::from_millis(120));
    server.join().unwrap();
    assert!(matches!(
        &out[0],
        CodexQueueInspection::Unknown { reason, .. } if reason.contains("timed out")
    ));
}

#[test]
fn inspect_thread_queues_hung_handshake_completes_under_850ms() {
    let now_ms: u64 = 1_762_000_100_000;
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.read_upgrade_request();
        c.drain_until_eof(); // accepts and reads upgrade request, never sends HTTP 101
    });
    let started = Instant::now();
    let out = inspect_thread_queues(&sock, &["thread-hung"], now_ms, QUEUE_PROBE_BUDGET);
    let elapsed = started.elapsed();
    server.join().unwrap();
    assert!(
        elapsed < Duration::from_millis(850),
        "hung handshake took {elapsed:?} (expected < 850ms)"
    );
    assert!(matches!(
        &out[0],
        CodexQueueInspection::Unknown { reason, .. } if reason.contains("timed out")
    ));
}

#[test]
fn inspect_thread_queues_multi_route_stall_completes_under_850ms() {
    let now_ms: u64 = 1_762_000_100_000;
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), |c| {
        c.handshake();
        c.expect_json();
        c.send_text(&verified_init_reply(1));
        c.expect_json(); // initialized
        let q1 = c.expect_json();
        assert_eq!(q1["params"]["threadId"], "t-1");
        // Answer first route slowly, then stall on second route so 4 routes share one budget.
        std::thread::sleep(Duration::from_millis(150));
        c.send_text(
            r#"{"id":2,"result":{"data":[{"id":"msg-1","clientUserMessageId":"c1","input":[]}],"nextCursor":null}}"#,
        );
        let q2 = c.expect_json();
        assert_eq!(q2["params"]["threadId"], "t-2");
        c.drain_until_eof();
    });
    let started = Instant::now();
    let out = inspect_thread_queues(
        &sock,
        &["t-1", "t-2", "t-3", "t-4"],
        now_ms,
        QUEUE_PROBE_BUDGET,
    );
    let elapsed = started.elapsed();
    server.join().unwrap();
    assert!(
        elapsed < Duration::from_millis(850),
        "4-route stall took {elapsed:?} (expected < 850ms)"
    );
    assert_eq!(out.len(), 4);
    assert_eq!(
        out[0],
        CodexQueueInspection::Known {
            depth: 1,
            has_more: false,
            estimated_oldest_age_secs: None,
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
        }
    );
    for item in &out[1..] {
        assert!(
            matches!(
                item,
                CodexQueueInspection::Unknown { reason, .. } if reason.contains("timed out")
            ),
            "expected Unknown timeout for stalled sibling route, got {item:?}"
        );
    }
}

#[test]
fn empty_string_and_whitespace_cursors_and_reordered_pages_behave_strictly() {
    let now_ms: u64 = 1_762_000_100_000;
    let version = MIN_CODEX_QUEUE_RPC_VERSION;
    let newer_v7 = make_uuid_v7(now_ms - 4_200, 0x8); // ~4s old
    let middle_v7 = make_uuid_v7(now_ms - 19_800, 0x9); // ~19s old
    let oldest_v7 = make_uuid_v7(now_ms - 47_600, 0xA); // ~47s old
    let future_implausible_v7 = make_uuid_v7(now_ms + 9_000, 0x8); // > +5s, ignored

    // 1. Unit: non-null string cursor `""` or `"   "` on non-empty page -> Known { has_more: true },
    //    and on empty page (`data: []`) -> Unknown.
    for cursor in ["", "   "] {
        let non_empty = parse_queue_list_result(
            &json!({
                "data": [{"id": "custom-1", "clientUserMessageId": "c1", "input": []}],
                "nextCursor": cursor,
            }),
            now_ms,
            version,
        );
        assert_eq!(
            non_empty,
            CodexQueueInspection::Known {
                depth: 1,
                has_more: true,
                estimated_oldest_age_secs: None,
                verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
            },
            "cursor {cursor:?} on non-empty page must set has_more = true"
        );

        let empty = parse_queue_list_result(
            &json!({ "data": [], "nextCursor": cursor }),
            now_ms,
            version,
        );
        assert!(
            matches!(
                &empty,
                CodexQueueInspection::Unknown { reason, .. }
                    if reason.contains("empty page with `nextCursor`")
            ),
            "cursor {cursor:?} on empty page must fail closed to Unknown, got {empty:?}"
        );
    }

    // 2. Unit: reordered page uses minimum plausible UUIDv7 timestamp across all items.
    let reordered_newer_first = parse_queue_list_result(
        &json!({
            "data": [
                {"id": newer_v7, "clientUserMessageId": "c1", "input": []},
                {"id": oldest_v7, "clientUserMessageId": "c2", "input": []},
                {"id": middle_v7, "clientUserMessageId": "c3", "input": []},
            ],
            "nextCursor": null,
        }),
        now_ms,
        version,
    );
    assert_eq!(
        reordered_newer_first,
        CodexQueueInspection::Known {
            depth: 3,
            has_more: false,
            estimated_oldest_age_secs: Some(47),
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
        }
    );

    let reordered_non_v7_and_future_first = parse_queue_list_result(
        &json!({
            "data": [
                {"id": "custom-id", "clientUserMessageId": "c1", "input": []},
                {"id": future_implausible_v7, "clientUserMessageId": "c2", "input": []},
                {"id": middle_v7, "clientUserMessageId": "c3", "input": []},
            ],
            "nextCursor": null,
        }),
        now_ms,
        version,
    );
    assert_eq!(
        reordered_non_v7_and_future_first,
        CodexQueueInspection::Known {
            depth: 3,
            has_more: false,
            estimated_oldest_age_secs: Some(19),
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
        }
    );

    let no_valid_v7 = parse_queue_list_result(
        &json!({
            "data": [
                {"id": "custom-id", "clientUserMessageId": "c1", "input": []},
                {"id": "550e8400-e29b-41d4-a716-446655440000", "clientUserMessageId": "c2", "input": []},
                {"id": future_implausible_v7, "clientUserMessageId": "c3", "input": []},
            ],
            "nextCursor": null,
        }),
        now_ms,
        version,
    );
    assert_eq!(
        no_valid_v7,
        CodexQueueInspection::Known {
            depth: 3,
            has_more: false,
            estimated_oldest_age_secs: None,
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
        }
    );

    // 3. Mock socket end-to-end verification of `""` cursor and reordered page.
    let newer_for_srv = newer_v7;
    let oldest_for_srv = oldest_v7;
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), move |c| {
        c.handshake();
        c.expect_json();
        c.send_text(&verified_init_reply(1));
        c.expect_json(); // initialized

        // Route 0: non-empty page with `nextCursor: ""` and reordered IDs (`custom-id`, newer, oldest).
        c.expect_json();
        c.send_text(
            &json!({
                "id": 2,
                "result": {
                    "data": [
                        {"id": "custom-id", "clientUserMessageId": "c0", "input": []},
                        {"id": newer_for_srv, "clientUserMessageId": "c1", "input": []},
                        {"id": oldest_for_srv, "clientUserMessageId": "c2", "input": []},
                    ],
                    "nextCursor": "",
                }
            })
            .to_string(),
        );

        // Route 1: empty page with `nextCursor: ""` -> Unknown.
        c.expect_json();
        c.send_text(r#"{"id":3,"result":{"data":[],"nextCursor":""}}"#);

        // Route 2: page with no UUIDv7 IDs -> None age.
        c.expect_json();
        c.send_text(
            r#"{"id":4,"result":{"data":[{"id":"opaque-a","clientUserMessageId":"c3","input":[]},{"id":"opaque-b","clientUserMessageId":"c4","input":[]}],"nextCursor":null}}"#,
        );
        c.drain_until_eof();
    });

    let out = inspect_thread_queues(
        &sock,
        &[
            "t-reordered-empty-cursor",
            "t-empty-page-empty-cursor",
            "t-opaque",
        ],
        now_ms,
        SHORT,
    );
    server.join().unwrap();
    assert_eq!(
        out[0],
        CodexQueueInspection::Known {
            depth: 3,
            has_more: true,
            estimated_oldest_age_secs: Some(47),
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
        }
    );
    assert!(matches!(
        &out[1],
        CodexQueueInspection::Unknown { reason, .. }
            if reason.contains("empty page with `nextCursor`")
    ));
    assert_eq!(
        out[2],
        CodexQueueInspection::Known {
            depth: 2,
            has_more: false,
            estimated_oldest_age_secs: None,
            verified_codex_version: MIN_CODEX_QUEUE_RPC_VERSION.into(),
        }
    );
}

#[test]
fn codex_queue_inspection_deserializes_unknown_future_state_with_extra_fields() {
    let parsed: CodexQueueInspection =
        serde_json::from_str(r#"{"state":"future_v2","extra":42,"nested":{"items":[1,2,3]}}"#)
            .expect("future queue state with extra fields must deserialize to Unsupported");
    assert_eq!(parsed, CodexQueueInspection::Unsupported);
    assert_eq!(
        serde_json::to_value(&parsed).unwrap(),
        json!({"state": "unsupported"})
    );
}

#[test]
fn websocket_accept_key_matches_rfc_6455() {
    assert_eq!(
        compute_accept_key("  dGhlIHNhbXBsZSBub25jZQ==  "),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn malformed_upgrade_preserves_handshake_diagnostics() {
    for (bytes, diagnostic) in [
        (Vec::new(), "unexpected EOF reading headers"),
        (
            b"\xff\r\n\r\n".to_vec(),
            "non-UTF8 HTTP headers: invalid utf-8 sequence of 1 bytes from index 0",
        ),
        (vec![b'x'; 16_384], "HTTP headers exceeded 16 KB"),
    ] {
        let dir = TempDir::new().unwrap();
        let (sock, server) = spawn(dir.path(), move |c| {
            c.read_upgrade_request();
            c.write_raw(&bytes);
        });
        let result = compact_thread(&sock, "thread-9", SHORT);
        assert_eq!(
            result,
            Err(format!(
                "Codex app-server WebSocket handshake failed: WebSocket handshake failed: {diagnostic}"
            )),
        );
        assert!(server.join().unwrap().is_empty());
    }
}

const MESSAGE_ID: &str = "00000000-0000-4000-8000-000000000001";
const EXACT_TEXT: &str = "private fixture \"typed\"\ntext";

fn exact_exchange(
    intent: CodexExactPromptIntent,
    version: &'static str,
    thread: Value,
    mutation_reply: Option<String>,
) -> (
    Result<CodexExactPromptAck, CodexExactPromptError>,
    Vec<Received>,
) {
    let dir = TempDir::new().unwrap();
    let (sock, server) = spawn(dir.path(), move |c| {
        c.handshake();
        let init = c.expect_json();
        assert_eq!(init["method"], "initialize");
        assert_eq!(init["params"]["capabilities"]["experimentalApi"], true);
        let mut initialize = json!({
            "codexHome": "/fixture/.codex",
            "platformFamily": "unix",
            "platformOs": "linux",
        });
        if !version.is_empty() {
            initialize["userAgent"] = json!(format!(
                "ferroloop/{version} (Ubuntu 26.4.0; x86_64) unknown (ferroloop; 0.1.0)"
            ));
        }
        c.send_text(&json!({"id": 1, "result": initialize}).to_string());
        assert_eq!(c.expect_json()["method"], "initialized");
        assert_eq!(
            c.expect_json(),
            json!({"id": 2, "method": "thread/read", "params": {"threadId": "thread-9", "includeTurns": false}})
        );
        let active_owner =
            intent == CodexExactPromptIntent::OwnerSendNow && thread["status"]["type"] == "active";
        c.send_text(&json!({"id": 2, "result": {"thread": thread}}).to_string());
        if active_owner {
            assert_eq!(c.expect_json()["method"], "thread/turns/list");
            c.send_text(&active_turn_reply().to_string());
        }
        if let Some(reply) = mutation_reply {
            let mutation = c.expect_json();
            assert_eq!(mutation["params"]["threadId"], "thread-9");
            assert_eq!(
                mutation["params"]["input"],
                json!([{"type": "text", "text": EXACT_TEXT}])
            );
            if active_owner {
                assert_eq!(mutation["method"], "turn/steer");
                assert_eq!(mutation["params"]["expectedTurnId"], "turn-7");
            } else {
                assert_eq!(mutation["method"], "thread/queue/add");
                assert_eq!(mutation["params"]["clientUserMessageId"], MESSAGE_ID);
                assert!(
                    mutation["params"]
                        .get("responsesapiClientMetadata")
                        .is_none()
                );
            }
            if reply.is_empty() {
                return; // Lose the acknowledgment after reading the mutation.
            }
            c.send_text(r#"{"method":"thread/status/changed","params":{}}"#);
            c.send_text(&reply);
        }
        c.drain_until_eof();
    });
    let result = submit_exact_prompt(
        &sock,
        "thread-9",
        EXACT_TEXT,
        MESSAGE_ID,
        intent,
        SHORT,
        allow_socket,
    );
    (result, server.join().unwrap())
}

fn exact_thread(status: &str) -> Value {
    json!({"id": "thread-9", "status": {"type": status}, "canAcceptDirectInput": status != "notLoaded"})
}

fn exact_queue_ack() -> Value {
    json!({"id": 3, "result": {"queuedSubmission": {
        "id": "019bd66b-0c00-7333-8222-000000000001",
        "clientUserMessageId": MESSAGE_ID,
        "input": [{"type": "text", "text": EXACT_TEXT, "text_elements": []}],
        "responsesapiClientMetadata": null,
    }}})
}

#[test]
fn exact_prompt_queues_on_the_connection_that_proved_the_thread() {
    use CodexExactPromptIntent::{Ordinary, OwnerSendNow};
    for (intent, status, version, omit_metadata) in [
        (Ordinary, "active", "0.177.1", false),
        (Ordinary, "notLoaded", "0.175.0", false),
        (Ordinary, "idle", "0.172.0", true),
        (Ordinary, "active", "0.172.0", false),
        (OwnerSendNow, "idle", "0.177.1", false),
    ] {
        let mut reply = exact_queue_ack();
        if omit_metadata {
            reply["result"]["queuedSubmission"]
                .as_object_mut()
                .unwrap()
                .remove("responsesapiClientMetadata");
        }
        let (result, log) = exact_exchange(
            intent,
            version,
            exact_thread(status),
            Some(reply.to_string()),
        );
        assert_eq!(result, Ok(CodexExactPromptAck::Queued));
        assert_eq!(
            methods(&log),
            [
                "initialize",
                "initialized",
                "thread/read",
                "thread/queue/add"
            ]
        );
    }
}

#[test]
fn exact_owner_active_uses_the_existing_turn_precondition_even_without_queue_support() {
    let (result, log) = exact_exchange(
        CodexExactPromptIntent::OwnerSendNow,
        "0.171.0",
        exact_thread("active"),
        Some(json!({"id": 4, "result": {"turnId": "turn-7"}}).to_string()),
    );
    assert_eq!(
        result,
        Ok(CodexExactPromptAck::Steered(CodexSteerAck {
            turn_id: "turn-7".into()
        }))
    );
    assert_eq!(
        methods(&log),
        [
            "initialize",
            "initialized",
            "thread/read",
            "thread/turns/list",
            "turn/steer"
        ]
    );
}

#[test]
fn exact_prompt_preflight_writes_no_mutation_without_identity_or_eligibility() {
    use CodexExactPromptIntent::{Ordinary, OwnerSendNow};
    let mut wrong = exact_thread("idle");
    wrong["id"] = json!("different-thread");
    let mut busy = exact_thread("idle");
    busy["canAcceptDirectInput"] = json!(false);
    for (intent, version, thread) in [
        (Ordinary, "0.177.1", wrong),
        (Ordinary, "0.171.0", exact_thread("active")),
        (OwnerSendNow, "0.171.0", exact_thread("idle")),
        (Ordinary, "0.172.0-beta.1", exact_thread("idle")),
        (Ordinary, "", exact_thread("idle")),
        (OwnerSendNow, "0.177.1", exact_thread("notLoaded")),
        (OwnerSendNow, "0.177.1", busy),
    ] {
        let (result, log) = exact_exchange(intent, version, thread, None);
        if matches!(version, "0.171.0" | "0.172.0-beta.1" | "") {
            assert_eq!(
                result,
                Err(CodexExactPromptError::QueueRefused(
                    CodexQueueAddRefusal::Unsupported
                ))
            );
        } else {
            assert!(
                matches!(
                    result,
                    Err(CodexExactPromptError::Steer(
                        CodexSteerError::Refused { .. }
                    ))
                ),
                "{result:?}"
            );
        }
        assert_eq!(methods(&log), ["initialize", "initialized", "thread/read"]);
    }
}

#[test]
fn exact_queue_uncertain_ack_never_replays() {
    let mut wrong_id = exact_queue_ack();
    wrong_id["id"] = json!(4);
    let mut wrong_echo = exact_queue_ack();
    wrong_echo["result"]["queuedSubmission"]["clientUserMessageId"] = json!("another-input");
    let mut wrong_thread = exact_queue_ack();
    wrong_thread["result"]["threadId"] = json!("another-thread");
    let mut bad_id = exact_queue_ack();
    bad_id["result"]["queuedSubmission"]["id"] = json!(" ");
    let mut unexpected_metadata = exact_queue_ack();
    unexpected_metadata["result"]["queuedSubmission"]["responsesapiClientMetadata"] =
        json!({"fixture": "retained"});
    let malformed_inputs = [
        Value::Null,
        json!([]),
        json!([null]),
        json!([{"type": "text", "text": format!("{EXACT_TEXT} ")}]),
        json!([{"type": "image", "text": EXACT_TEXT}]),
        json!([{"text": EXACT_TEXT}]),
        json!([{"type": "text", "text": null}]),
        json!([{"type": "text", "text": EXACT_TEXT, "text_elements": null}]),
        json!([{"type": "text", "text": EXACT_TEXT}, null]),
    ]
    .into_iter()
    .map(|input| {
        let mut reply = exact_queue_ack();
        reply["result"]["queuedSubmission"]["input"] = input;
        reply.to_string()
    });
    for reply in [
        String::new(),
        "{".into(),
        wrong_id.to_string(),
        wrong_echo.to_string(),
        wrong_thread.to_string(),
        bad_id.to_string(),
        unexpected_metadata.to_string(),
        exact_queue_ack().to_string().replacen(
            "\"clientUserMessageId\":",
            "\"clientUserMessageId\":\"other\",\"clientUserMessageId\":",
            1,
        ),
        json!({"id": 3, "error": {"code": -32600, "message": EXACT_TEXT}}).to_string(),
        json!({"id": 3, "error": {"code": -32603, "message": EXACT_TEXT}}).to_string(),
    ]
    .into_iter()
    .chain(malformed_inputs)
    {
        let (result, log) = exact_exchange(
            CodexExactPromptIntent::Ordinary,
            "0.177.1",
            exact_thread("active"),
            Some(reply),
        );
        assert_eq!(result, Err(CodexExactPromptError::QueueUnconfirmed));
        assert_eq!(
            methods(&log),
            [
                "initialize",
                "initialized",
                "thread/read",
                "thread/queue/add"
            ]
        );
    }
}

#[test]
fn exact_queue_recognizes_unambiguous_protocol_refusals() {
    use CodexQueueAddRefusal::{Rejected, Unsupported};
    for (code, message, expected) in [
        (
            -32600,
            "thread/queue/add requires experimentalApi capability",
            Unsupported,
        ),
        (
            -32600,
            "Invalid request: unknown variant `thread/queue/add`, expected one of ...",
            Unsupported,
        ),
        (-32601, "Method not found", Unsupported),
        (-32602, EXACT_TEXT, Rejected { code: -32602 }),
    ] {
        let reply = json!({"id": 3, "error": {"code": code, "message": message}});
        let (result, log) = exact_exchange(
            CodexExactPromptIntent::OwnerSendNow,
            "0.177.1",
            exact_thread("idle"),
            Some(reply.to_string()),
        );
        assert_eq!(result, Err(CodexExactPromptError::QueueRefused(expected)));
        assert_eq!(
            methods(&log),
            [
                "initialize",
                "initialized",
                "thread/read",
                "thread/queue/add"
            ]
        );
    }
}
