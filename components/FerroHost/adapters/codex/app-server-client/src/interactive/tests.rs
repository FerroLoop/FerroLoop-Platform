use super::*;
use crate::fake_server::{ServerConn, serve};
use ferrohost_codex_app_server_protocol::OP_CONTINUATION;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;
use std::time::Duration;
use tempfile::TempDir;

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

fn fixture() -> (TempDir, VendorDaemonLaunchEvidence, UnixListener) {
    let home = tempfile::tempdir().unwrap();
    let socket = home.path().join(CONTROL_SOCKET_REL);
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let evidence = VendorDaemonLaunchEvidence {
        config_home: home.path().into(),
        peer_pid: Some(std::process::id()),
        socket_identity: VendorDaemonLaunchEvidence::socket_identity(&socket),
        socket,
    };
    (home, evidence, listener)
}

fn initialize(conn: &mut ServerConn, version: &str) {
    conn.handshake();
    let request = conn.expect_json();
    assert_eq!(request["method"], "initialize");
    conn.send_text(
        &json!({"id":request["id"],"result":{"userAgent":format!("codex-cli/{version}")}})
            .to_string(),
    );
}

fn ready(conn: &mut ServerConn) {
    initialize(conn, QUALIFIED_VERSION);
    assert_eq!(conn.expect_json()["method"], "initialized");
}

#[cfg(target_os = "linux")]
#[test]
fn supervised_connect_retries_same_inode_chmod_without_connecting_to_a_replacement() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let (_home, mut endpoint, listener) = fixture();
    listener.set_nonblocking(true).unwrap();
    let initial = endpoint.socket_identity.unwrap();
    let deadline = deadline();
    // Ensure the change time differs even on a filesystem that uses a coarse clock.
    std::thread::sleep(Duration::from_millis(10));
    std::fs::set_permissions(&endpoint.socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let changed = direct_socket_identity(&endpoint.socket).unwrap().unwrap();
    assert_eq!((changed.0, changed.1), (initial.0, initial.1));
    assert_ne!((changed.2, changed.3), (initial.2, initial.3));
    assert_eq!(
        InteractiveConnection::connect_supervised(&endpoint, deadline).err(),
        Some(SupervisedConnectError::SocketMetadataChanged),
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
    );

    let original = endpoint.socket.with_extension("original");
    std::fs::rename(&endpoint.socket, &original).unwrap();
    let replacement = UnixListener::bind(&endpoint.socket).unwrap();
    replacement.set_nonblocking(true).unwrap();
    assert_eq!(
        InteractiveConnection::connect_supervised(&endpoint, deadline).err(),
        Some(SupervisedConnectError::Failed(ENDPOINT_MISMATCH)),
    );
    assert_eq!(
        replacement.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
    );

    std::fs::remove_file(&endpoint.socket).unwrap();
    symlink(original, &endpoint.socket).unwrap();
    endpoint.socket_identity = VendorDaemonLaunchEvidence::socket_identity(&endpoint.socket);
    assert!(endpoint.socket_identity.is_some());
    assert_eq!(
        InteractiveConnection::connect_supervised(&endpoint, deadline).err(),
        Some(SupervisedConnectError::Failed(ENDPOINT_MISMATCH)),
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
    );
}

#[test]
fn interleaved_replies_and_server_requests_use_independent_typed_ids() {
    let (_home, endpoint, listener) = fixture();
    let server = serve(Box::new(listener), |conn| {
        ready(conn);
        let first = conn.expect_json();
        let second = conn.expect_json();
        let integer = first["id"].as_i64().unwrap();
        let text = integer.to_string();
        for event in [
            json!({"method":"item/started","params":{"itemId":"fixture"}}),
            json!({"method":"item/request","id":integer,"params":{}}),
            json!({"method":"item/request","id":text,"params":{}}),
            json!({"id":second["id"],"result":{"value":2}}),
            json!({"id":first["id"],"result":{"value":1}}),
        ] {
            conn.send_text(&event.to_string());
        }
        assert_eq!(
            conn.expect_json(),
            json!({"id":integer,"result":{"answer":1}})
        );
        assert_eq!(conn.expect_json(), json!({"id":text,"result":{"answer":2}}));
        assert_eq!(conn.read_client_frame().unwrap().opcode, OP_CLOSE);
    });

    let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    assert_eq!(conn.version(), QUALIFIED_VERSION);
    let first = conn.begin_request("first", json!({}), deadline()).unwrap();
    let second = conn.begin_request("second", json!({}), deadline()).unwrap();
    assert!(matches!(
        conn.wait_reply(first, deadline()).unwrap(),
        RpcReply::Success(value) if value == json!({"value":1})
    ));
    assert!(matches!(
        conn.wait_reply(second, deadline()).unwrap(),
        RpcReply::Success(value) if value == json!({"value":2})
    ));
    assert!(matches!(
        conn.pop_event(),
        Some(ServerEvent::Notification { method, .. }) if method == "item/started"
    ));
    let Some(ServerEvent::Request { token: integer, .. }) = conn.pop_event() else {
        panic!("integer server request was lost");
    };
    let Some(ServerEvent::Request { token: string, .. }) = conn.pop_event() else {
        panic!("string server request was lost");
    };
    assert!(matches!(integer.id(), ServerRequestId::Integer(2)));
    assert!(matches!(string.id(), ServerRequestId::String(id) if id == "2"));
    conn.respond(&integer, json!({"answer":1}), deadline())
        .unwrap();
    assert_eq!(
        conn.respond(&integer, json!({}), deadline())
            .unwrap_err()
            .disposition,
        WriteDisposition::ProvedZeroBytesWritten
    );
    conn.respond(&string, json!({"answer":2}), deadline())
        .unwrap();
    assert!(conn.pop_event().is_none());
    conn.close(deadline());
    server.join().unwrap();
}

#[test]
fn a_wait_slice_preserves_fragmented_reply_and_exact_pending_id() {
    let (_home, endpoint, listener) = fixture();
    let (fragment_sent, fragment_seen) = mpsc::sync_channel(1);
    let (continue_tx, continue_rx) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |conn| {
        ready(conn);
        let request = conn.expect_json();
        let reply = json!({"id":request["id"],"result":{"turn":"exact"}}).to_string();
        let split = reply.len() / 2;
        conn.send_frame(false, OP_TEXT, &reply.as_bytes()[..split]);
        let continuation = &reply.as_bytes()[split..];
        conn.write_raw(&[
            0x80 | OP_CONTINUATION,
            continuation.len() as u8,
            continuation[0],
        ]);
        fragment_sent.send(()).unwrap();
        continue_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        conn.write_raw(&continuation[1..]);
    });
    let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    let request = conn.begin_request("start", json!({}), deadline()).unwrap();
    fragment_seen.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        conn.wait_reply(request, Instant::now() + Duration::from_millis(20)),
        Err(InteractiveReadError::Timeout)
    ));
    continue_tx.send(()).unwrap();
    assert!(matches!(
        conn.wait_reply(request, deadline()).unwrap(),
        RpcReply::Success(value) if value == json!({"turn":"exact"})
    ));
    server.join().unwrap();
}

#[test]
fn snapshot_only_poll_answers_ping_before_peer_publishes() {
    let (_home, endpoint, listener) = fixture();
    let server = serve(Box::new(listener), |conn| {
        ready(conn);
        conn.send_frame(true, OP_PING, b"snapshot");
        let pong = conn
            .read_client_frame()
            .expect("snapshot poll should answer Ping");
        assert!(pong.masked);
        assert_eq!(pong.opcode, OP_PONG);
        assert_eq!(pong.payload, b"snapshot");
        conn.send_text(r#"{"method":"item/started","params":{"itemId":"after-pong"}}"#);
        assert_eq!(conn.read_client_frame().unwrap().opcode, OP_CLOSE);
    });

    let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    let end = deadline();
    let event = loop {
        conn.poll_available(end)
            .expect("snapshot poll should receive the notification");
        if let Some(event) = conn.pop_event() {
            break event;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(matches!(
        event,
        ServerEvent::Notification { method, params }
            if method == "item/started" && params["itemId"] == "after-pong"
    ));
    conn.close(deadline());
    server.join().unwrap();
}

#[test]
fn nonblocking_poll_routes_events_and_preserves_partial_reply() {
    let (_home, endpoint, listener) = fixture();
    let (prefix_sent, prefix_seen) = mpsc::sync_channel(1);
    let (continue_tx, continue_rx) = mpsc::sync_channel(1);
    let server = serve(Box::new(listener), move |conn| {
        ready(conn);
        let request = conn.expect_json();
        let reply = json!({"id":request["id"],"result":{"turn":"exact"}}).to_string();
        let split = reply.len() / 2;
        conn.send_frame(true, OP_PING, b"fixture");
        conn.send_text(r#"{"method":"item/started","params":{}}"#);
        conn.send_frame(false, OP_TEXT, &reply.as_bytes()[..split]);
        prefix_sent.send(()).unwrap();
        let pong = conn.read_client_frame().unwrap();
        assert!(pong.masked);
        assert_eq!(pong.opcode, OP_PONG);
        assert_eq!(pong.payload, b"fixture");
        continue_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        conn.send_frame(true, OP_CONTINUATION, &reply.as_bytes()[split..]);
        assert_eq!(conn.read_client_frame().unwrap().opcode, OP_CLOSE);
    });

    let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    let request = conn.begin_request("read", json!({}), deadline()).unwrap();
    prefix_seen.recv_timeout(Duration::from_secs(2)).unwrap();
    conn.poll_available(deadline()).unwrap();
    assert!(matches!(
        conn.pop_event(),
        Some(ServerEvent::Notification { method, .. }) if method == "item/started"
    ));
    assert!(conn.pending_pong.is_none());
    assert!(conn.fragment.is_some());
    continue_tx.send(()).unwrap();
    assert!(matches!(
        conn.wait_reply(request, deadline()).unwrap(),
        RpcReply::Success(value) if value == json!({"turn":"exact"})
    ));
    conn.close(deadline());
    server.join().unwrap();
}

#[test]
fn malformed_or_foreign_reply_fences_connection() {
    for invalid in [
        r#"{"id":2,"result":{"turn":"a","turn":"b"}}"#,
        r#"{"id":2,"result":{},"method":"pretendNotification"}"#,
        r#"{"id":"2","result":{}}"#,
        r#"{"id":70,"result":{}}"#,
        r#"{"id":2,"error":{"code":"-1","message":"bad"}}"#,
    ] {
        let (_home, endpoint, listener) = fixture();
        let server = serve(Box::new(listener), move |conn| {
            ready(conn);
            assert_eq!(conn.expect_json()["id"], 2);
            conn.send_text(invalid);
            assert!(conn.read_client_frame().is_none());
        });
        let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
        let id = conn.begin_request("read", json!({}), deadline()).unwrap();
        assert!(matches!(
            conn.wait_reply(id, deadline()),
            Err(InteractiveReadError::Protocol(_))
        ));
        assert_eq!(
            conn.begin_request("second", json!({}), deadline())
                .unwrap_err()
                .disposition,
            WriteDisposition::ProvedZeroBytesWritten
        );
        server.join().unwrap();
    }
}

#[test]
fn conflicting_reply_discards_all_buffered_connection_evidence() {
    let (_home, endpoint, listener) = fixture();
    let server = serve(Box::new(listener), |conn| {
        ready(conn);
        let first = conn.expect_json();
        conn.expect_json();
        for frame in [
            json!({"id":7,"method":"approval","params":{}}),
            json!({"method":"item/started","params":{"itemId":"buffered"}}),
            json!({"id":first["id"],"result":{"turn":"original"}}),
            json!({"id":first["id"],"result":{"turn":"conflicting"}}),
        ] {
            conn.send_text(&frame.to_string());
        }
        assert!(conn.read_client_frame().is_none());
    });

    let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    let first = conn.begin_request("first", json!({}), deadline()).unwrap();
    let second = conn.begin_request("second", json!({}), deadline()).unwrap();
    let ServerEvent::Request { token, .. } = conn.next_event(deadline()).unwrap() else {
        panic!("missing server request");
    };
    assert!(matches!(
        conn.wait_reply(second, deadline()),
        Err(InteractiveReadError::Protocol(
            "unmatched or repeated app-server reply id"
        ))
    ));
    assert!(matches!(
        conn.wait_reply(first, deadline()),
        Err(InteractiveReadError::Closed)
    ));
    assert!(matches!(
        conn.next_event(deadline()),
        Err(InteractiveReadError::Closed)
    ));
    assert!(conn.pop_event().is_none());
    assert_eq!(
        conn.respond(&token, json!({}), deadline())
            .unwrap_err()
            .reason,
        "app-server request is stale or already answered"
    );
    assert_eq!(conn.buffered_bytes, 0);
    server.join().unwrap();
}

#[test]
fn coalesced_conflicting_reply_fences_before_returning_the_exact_reply() {
    let (_home, endpoint, listener) = fixture();
    let server = serve(Box::new(listener), |conn| {
        ready(conn);
        let request = conn.expect_json();
        conn.send_text_batch(&[
            &json!({"id":request["id"],"result":{"turn":"original"}}).to_string(),
            &json!({"id":request["id"],"result":{"turn":"conflicting"}}).to_string(),
        ]);
    });
    let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    let id = conn.begin_request("read", json!({}), deadline()).unwrap();
    assert!(matches!(
        conn.wait_reply(id, deadline()),
        Err(InteractiveReadError::Protocol(
            "unmatched or repeated app-server reply id"
        ))
    ));
    assert!(!conn.is_open());
    server.join().unwrap();
}

#[test]
fn full_event_queue_fences_connection_instead_of_dropping_requests() {
    let (_home, endpoint, listener) = fixture();
    let server = serve(Box::new(listener), |conn| {
        ready(conn);
        let request = conn.expect_json();
        for id in 0..=MAX_BUFFERED_EVENTS {
            conn.send_text(&json!({"id":id,"method":"approval","params":{}}).to_string());
        }
        conn.send_text(&json!({"id":request["id"],"result":{}}).to_string());
        assert!(conn.read_client_frame().is_none());
    });
    let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    let id = conn
        .begin_request("observe", json!({}), deadline())
        .unwrap();
    assert!(matches!(
        conn.wait_reply(id, deadline()),
        Err(InteractiveReadError::Protocol(_))
    ));
    assert!(!conn.is_open());
    server.join().unwrap();
}

#[test]
fn unknown_profile_does_not_initialize_interactive_operations() {
    let (_home, endpoint, listener) = fixture();
    let server = serve(Box::new(listener), |conn| {
        initialize(conn, "0.181.0");
        assert!(conn.read_client_frame().is_none());
    });
    assert!(matches!(
        InteractiveConnection::connect(&endpoint, deadline()),
        Err(InteractiveReadError::Protocol(_))
    ));
    server.join().unwrap();
}

#[test]
fn refuses_wrong_process_and_a_replaced_path_before_any_write() {
    let (_home, mut endpoint, listener) = fixture();
    endpoint.peer_pid = Some(u32::MAX);
    let server = serve(Box::new(listener), |conn| {
        assert!(conn.read_client_frame().is_none());
    });
    assert!(matches!(
        InteractiveConnection::connect(&endpoint, deadline()),
        Err(InteractiveReadError::Protocol(_))
    ));
    server.join().unwrap();

    let (_home, endpoint, listener) = fixture();
    let server = serve(Box::new(listener), |conn| {
        ready(conn);
        assert!(conn.read_client_frame().is_none());
    });
    let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    std::fs::rename(&endpoint.socket, endpoint.socket.with_extension("old")).unwrap();
    let _successor = UnixListener::bind(&endpoint.socket).unwrap();
    assert_eq!(
        conn.begin_request("turn/start", json!({}), deadline())
            .unwrap_err()
            .disposition,
        WriteDisposition::ProvedZeroBytesWritten
    );
    server.join().unwrap();
}

#[test]
fn expired_and_oversize_writes_are_proved_zero_without_consuming_an_id() {
    let (_home, endpoint, listener) = fixture();
    let server = serve(Box::new(listener), |conn| {
        ready(conn);
        let only = conn.expect_json();
        assert_eq!(only["id"], 2);
        assert_eq!(only["method"], "second");
        conn.send_text(r#"{"id":2,"result":{}}"#);
    });
    let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    for (params, end) in [
        (json!({}), Instant::now()),
        (json!({"text":"x".repeat(MAX_MESSAGE)}), deadline()),
    ] {
        assert_eq!(
            conn.begin_request("never", params, end)
                .unwrap_err()
                .disposition,
            WriteDisposition::ProvedZeroBytesWritten
        );
    }
    let id = conn.begin_request("second", json!({}), deadline()).unwrap();
    assert!(matches!(
        conn.wait_reply(id, deadline()).unwrap(),
        RpcReply::Success(_)
    ));
    server.join().unwrap();
}

#[test]
fn a_write_that_progressed_before_timeout_has_unknown_disposition() {
    let (stream, _peer) = UnixStream::pair().unwrap();
    socket2::SockRef::from(&stream)
        .set_send_buffer_size(4096)
        .unwrap();
    let error = write_with_progress(
        &stream,
        &vec![b'x'; MAX_MESSAGE],
        Instant::now() + Duration::from_millis(100),
    )
    .unwrap_err();
    assert!(error.wrote);
    assert_eq!(error.source.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn identical_wire_ids_cannot_reuse_tokens_on_another_connection() {
    let (_home, endpoint, listener) = fixture();
    let older = serve(Box::new(listener), |conn| {
        ready(conn);
        conn.expect_json();
        conn.send_text(r#"{"id":7,"method":"approval","params":{}}"#);
    });
    let mut older_conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    let old_id = older_conn
        .begin_request("read", json!({}), deadline())
        .unwrap();
    let ServerEvent::Request {
        token: old_token, ..
    } = older_conn.next_event(deadline()).unwrap()
    else {
        panic!("missing server request");
    };
    older.join().unwrap();

    let (_home, endpoint, listener) = fixture();
    let newer = serve(Box::new(listener), |conn| {
        ready(conn);
        let request = conn.expect_json();
        conn.send_text(r#"{"id":7,"method":"approval","params":{}}"#);
        conn.send_text(&json!({"id":request["id"],"result":{"exact":true}}).to_string());
        assert_eq!(
            conn.expect_json(),
            json!({"id":7,"result":{"answer":"new"}})
        );
    });
    let mut newer_conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
    let new_id = newer_conn
        .begin_request("read", json!({}), deadline())
        .unwrap();
    assert!(matches!(
        newer_conn.wait_reply(old_id, deadline()),
        Err(InteractiveReadError::ForeignOrConsumedRequest)
    ));
    let ServerEvent::Request {
        token: new_token, ..
    } = newer_conn.next_event(deadline()).unwrap()
    else {
        panic!("missing server request");
    };
    assert_eq!(old_token.id(), new_token.id());
    assert_eq!(
        newer_conn
            .respond(&old_token, json!({"answer":"old"}), deadline())
            .unwrap_err()
            .disposition,
        WriteDisposition::ProvedZeroBytesWritten
    );
    newer_conn
        .respond(&new_token, json!({"answer":"new"}), deadline())
        .unwrap();
    assert!(matches!(
        newer_conn.wait_reply(new_id, deadline()).unwrap(),
        RpcReply::Success(value) if value == json!({"exact":true})
    ));
    newer.join().unwrap();
}

#[test]
fn invalid_string_server_request_ids_never_create_pending_approvals() {
    for invalid in [" ", "\u{2003}", "with\ncontrol", "with\u{7f}control", ""] {
        let (_home, endpoint, listener) = fixture();
        let (published, await_publication) = mpsc::sync_channel(1);
        let server = serve(Box::new(listener), move |conn| {
            ready(conn);
            conn.send_text(
                &json!({"id":invalid,"method":"item/commandExecution/requestApproval","params":{}})
                    .to_string(),
            );
            published.send(()).unwrap();
            assert!(conn.read_client_frame().is_none());
        });
        let mut conn = InteractiveConnection::connect(&endpoint, deadline()).unwrap();
        await_publication
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert!(matches!(
            conn.poll_available(deadline()),
            Err(InteractiveReadError::Protocol(
                "invalid app-server server-request id"
            ))
        ));
        assert!(conn.pop_event().is_none());
        assert!(!conn.is_open());
        server.join().unwrap();
    }
}
