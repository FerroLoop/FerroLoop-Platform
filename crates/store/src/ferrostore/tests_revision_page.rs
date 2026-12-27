use super::super::doc;
use super::super::tests_auth::{Net, RawWs};
use super::*;
use fl_core::at::At;
use fl_core::ids::StateId;
use fl_core::state::{
    MergeMode, RuntimeEntry, SensitivityPatch, StatePayload, StateRevision, StateScope,
    UpsertStateArgs,
};
use fl_core::store::StateStore;
use sha2::{Digest, Sha256};
use std::os::unix::fs::OpenOptionsExt;

const METHOD: &str = "state_revisions_page";
const UNSUPPORTED: &str = "no such method `state_revisions_page`";
const BOUNDARY_JSON_BYTES: usize = MAX_FRAME_BYTES as usize - 1 - 10;
const LAST_REVISION_KEY: u64 = 2_000_000;

fn seed(store: &impl StateStore, slug: &str) -> StateRevision {
    let entry = store
        .upsert_state(UpsertStateArgs {
            scope: StateScope::Workspace,
            slug: slug.into(),
            sensitivity: SensitivityPatch::Inherit,
            payload: StatePayload::Runtime(RuntimeEntry {
                value: json!(0),
                merge_mode: MergeMode::LastWriter,
            }),
            at: At::from_unix_millis(1),
            by: "test".into(),
        })
        .unwrap();
    store.state_revisions(&entry.id).unwrap().pop().unwrap()
}

fn put_row(store: &FerroStore, key: u64, row: &Value) {
    store
        .put_doc(doc::STATE_REVISIONS, &key.to_string(), row)
        .unwrap();
}

fn after_seq(seq: u64) -> Value {
    json!({"kind":"after","seq":seq})
}

fn entry_ids(ids: &[&StateId]) -> Value {
    json!({"kind":"entry_ids","ids":ids})
}

#[test]
fn sparse_keys_page_in_physical_order_and_keep_the_session_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("store.sock");
    let store = FerroStore::in_memory();
    let primary = seed(&store, "primary");
    let other = seed(&store, "other");
    let alias = StateId(crate::mint().unwrap());
    store
        .put_doc(doc::IDS, alias.as_str(), &json!("alias"))
        .unwrap();
    store
        .put_doc(doc::ALIASES, alias.as_str(), &json!(primary.entry_id))
        .unwrap();
    let mut historical = primary.clone();
    historical.entry_id = alias.clone();
    put_row(&store, 3, &json!(historical));
    for index in 1..=520 {
        let mut revision = if index % 3 == 0 { &other } else { &primary }.clone();
        revision.at = At::from_unix_millis(index);
        put_row(&store, index * 101, &json!(revision));
    }
    put_row(&store, u64::MAX, &json!(primary));
    put_row(&store, 0, &json!(other));
    store
        .put_doc(doc::META, doc::NEXT_STATE_REV, &json!(1))
        .unwrap();
    let expected = store.state_revisions_after(0).unwrap();
    assert_eq!(expected.len(), 524);
    assert_eq!(expected.last().unwrap().0, u64::MAX);
    let expected_history = store.state_revisions(&alias).unwrap();
    assert!(!expected_history.contains(&historical));

    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
    for cutoff in [0, 101, 102, u64::MAX - 1, u64::MAX] {
        let suffix = expected.partition_point(|(seq, _)| *seq <= cutoff);
        assert_eq!(
            client.state_revisions_after(cutoff).unwrap(),
            expected[suffix..]
        );
    }
    assert_eq!(client.state_revisions(&alias).unwrap(), expected_history);
    assert_eq!(
        client.state_revisions(&primary.entry_id).unwrap(),
        expected_history
    );

    let live = server.store();
    for legacy in [false, true] {
        // Resolve the old alias through the actual server, then retarget it
        // just before the first page request. The API must use the lookup's pin.
        let history = with_peer(
            dir.path(),
            |wire| {
                let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
                let mut session = Value::Null;
                loop {
                    let Incoming::Value(request) =
                        wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                    else {
                        panic!("expected request on the pinned connection");
                    };
                    let method = request["method"].as_str().unwrap();
                    assert!(matches!(method, "txn_read" | METHOD | "close_session"));
                    let params = request["params"].clone();
                    if !session.is_null() {
                        assert_eq!(params["session"], session);
                    }
                    if method == METHOD && params["after"].is_null() {
                        live.put_doc(doc::ALIASES, alias.as_str(), &json!(other.entry_id))
                            .unwrap();
                        if legacy {
                            reject(wire, &request, UNSUPPORTED);
                            continue;
                        }
                    }
                    let result = upstream.call(method, params).unwrap();
                    if session.is_null() {
                        session = result["session"].clone();
                        assert!(session.is_u64());
                    }
                    if method == "close_session" {
                        break;
                    }
                    reply(wire, &request, result);
                }
            },
            |client| client.state_revisions(&alias),
        )
        .unwrap();
        assert_eq!(history, expected_history);
        live.put_doc(doc::ALIASES, alias.as_str(), &json!(primary.entry_id))
            .unwrap();
    }

    let raw = connect_unix(socket.to_str().unwrap()).unwrap();
    let session = raw.call("open_session", json!({})).unwrap()["session"].clone();
    assert!(raw.call(METHOD, json!({})).is_err());
    let foreign = connect_unix(socket.to_str().unwrap()).unwrap();
    let params = json!({"session": session, "filter": after_seq(0)});
    assert!(foreign.call(METHOD, params.clone()).is_err());
    assert!(raw.call(METHOD, json!({"session": session})).is_err());
    let first = raw.call(METHOD, params).unwrap();
    assert_eq!(first["rows"].as_array().unwrap().len(), 255);
    assert!(first["next_after"].is_string());
    assert_eq!(first["rows"][0][0], "1");

    // "9" is past the first page. A replacement for a late key also stays invisible.
    put_row(live, 9, &json!(other));
    put_row(live, u64::MAX, &json!(other));
    live.put_doc(doc::META, doc::NEXT_STATE_REV, &json!(u64::MAX))
        .unwrap();
    let mut page = first;
    let mut physical = Vec::<(String, StateRevision)>::new();
    loop {
        let rows: Vec<_> = serde_json::from_value(page["rows"].take()).unwrap();
        assert!(rows.len() <= 256);
        physical.extend(rows);
        let Some(after) = page["next_after"].as_str() else {
            break;
        };
        page = raw
            .call(
                METHOD,
                json!({"session": session, "after": after, "filter": after_seq(0)}),
            )
            .unwrap();
    }
    assert!(physical.windows(2).all(|pair| pair[0].0 < pair[1].0));
    let mut pinned: Vec<_> = physical
        .into_iter()
        .map(|(id, revision)| (id.parse::<u64>().unwrap(), revision))
        .collect();
    pinned.sort_by_key(|(seq, _)| *seq);
    assert_eq!(pinned, expected);
    let latest = client.state_revisions_after(0).unwrap();
    assert_eq!(latest.len(), expected.len() + 1);
    assert_eq!(latest.last().unwrap().1, other);
}

fn request(stream: &mut UnixStream, id: u64, method: &str, params: Value) -> (Value, usize) {
    write_frame(
        stream,
        &json!({"id": id, "method": method, "params": params}),
    )
    .unwrap();
    read_frame(stream, MAX_FRAME_BYTES as usize).unwrap()
}

#[test]
fn empty_filtered_pages_advance_past_unrelated_oversized_rows() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("store.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let other = seed(&store, "unrelated");
    let unrelated = json!(other);
    let mut oversized = unrelated.clone();
    oversized["by"] = json!("\0".repeat(MAX_FRAME_BYTES as usize / 6 + 1));
    put_row(&store, 1, &oversized);
    for key in 1000..=1260 {
        put_row(&store, key, &unrelated);
    }
    let mut stored_target = json!(target);
    stored_target["entry_id"] = json!(target.entry_id.as_str().to_ascii_uppercase());
    put_row(&store, 9000, &stored_target);

    let _server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let raw = connect_unix(socket.to_str().unwrap()).unwrap();
    let session = raw.call("open_session", json!({})).unwrap()["session"].clone();
    for filter in [after_seq(8999), entry_ids(&[&target.entry_id])] {
        let first = raw
            .call(METHOD, json!({"session": session, "filter": filter}))
            .unwrap();
        assert_eq!(first, json!({"rows": [], "next_after":"1254"}));
        let last = raw
            .call(
                METHOD,
                json!({"session": session, "after": first["next_after"], "filter": filter}),
            )
            .unwrap();
        assert_eq!(
            last,
            json!({"rows":[["9000", stored_target]], "next_after":null})
        );
    }

    let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
    assert_eq!(
        client.state_revisions(&target.entry_id).unwrap().as_slice(),
        std::slice::from_ref(&target)
    );
    assert_eq!(
        client.state_revisions_after(8999).unwrap(),
        [(9000, target)]
    );
}

fn boundary_revision(store: &FerroStore) -> (Value, String) {
    let mut revision = json!(seed(store, "large"));
    // A NUL takes six bytes in JSON. Use the full envelope with a wide
    // frame ID and the continuation to set the exact encoded row size.
    let mut payload = "\0".repeat(2_000_000);
    revision["by"] = json!(payload);
    let sample = json!({
        "id": u64::MAX, "ok": true, "result": {"rows": [["1", revision]], "next_after": "1"}
    });
    let fill = BOUNDARY_JSON_BYTES - serde_json::to_vec(&sample).unwrap().len();
    payload.push_str(&"x".repeat(fill));
    revision["by"] = json!(payload);
    (revision, payload)
}

fn assert_boundary_pages(
    revision: &Value,
    header_bytes: usize,
    mut call: impl FnMut(u64, &str, Value) -> (Value, usize),
) -> Value {
    let session = call(u64::MAX, "open_session", json!({})).0["result"]["session"].clone();
    let (first, bytes) = call(
        u64::MAX,
        METHOD,
        json!({"session": session, "filter": after_seq(0)}),
    );
    assert_eq!(first["id"], u64::MAX);
    assert_eq!(first["ok"], true);
    assert_eq!(first["result"]["next_after"], "1");
    assert!(first["result"]["rows"] == json!([["1", revision]]));
    assert_eq!(bytes, BOUNDARY_JSON_BYTES + header_bytes);
    assert!(bytes < MAX_FRAME_BYTES as usize, "read {bytes} bytes");

    let params =
        json!({"session": session, "filter": after_seq(0), "after": first["result"]["next_after"]});
    // The final row's key adds six bytes and its null cursor adds one. With
    // the same ID, the old JSON-only budget sent a frame of at least 16 MiB.
    let (oversized, bytes) = call(u64::MAX, METHOD, params.clone());
    assert!(bytes < MAX_FRAME_BYTES as usize, "read {bytes} bytes");
    assert_eq!(oversized["id"], u64::MAX);
    assert_eq!(oversized["ok"], false);
    assert!(
        oversized["error"]
            .as_str()
            .unwrap()
            .contains("16 MiB frame budget")
    );

    // Recover all seven bytes with a shorter ID on the same pin and cursor.
    let short_id = 1_000_000_000_000;
    let (last, bytes) = call(short_id, METHOD, params);
    assert_eq!(last["id"], short_id);
    assert_eq!(last["ok"], true);
    assert_eq!(last["result"]["next_after"], Value::Null);
    assert!(last["result"]["rows"] == json!([[LAST_REVISION_KEY.to_string(), revision]]));
    assert_eq!(bytes, BOUNDARY_JSON_BYTES + header_bytes);
    assert!(bytes < MAX_FRAME_BYTES as usize, "read {bytes} bytes");
    session
}

#[test]
fn frame_budget_counts_escaped_bytes_and_returns_an_error_for_a_single_oversized_row() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("store.sock");
    let store = FerroStore::in_memory();
    let (mut revision, mut payload) = boundary_revision(&store);
    put_row(&store, 1, &revision);
    put_row(&store, LAST_REVISION_KEY, &revision);
    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let mut stream = UnixStream::connect(&socket).unwrap();
    stream.set_read_timeout(Some(CALL_TIMEOUT)).unwrap();
    assert_eq!(read_frame(&mut stream, 1024).unwrap().0["auth"], "ok");
    let session = assert_boundary_pages(&revision, 4, |id, method, params| {
        request(&mut stream, id, method, params)
    });

    let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
    // The normal client has a shorter frame id and can read both rows separately.
    let rows = client.state_revisions_after(0).unwrap();
    assert_eq!(
        rows.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        [1, LAST_REVISION_KEY]
    );
    assert!(rows.iter().all(|(_, row)| row.by == payload));

    // Exercise the old scan on the actual server, then relay its overflow
    // through an old-server fixture missing the paging method.
    let legacy = request(
        &mut stream,
        u64::MAX,
        "txn_read",
        json!({"session": session, "read": {"p": "scan", "collection": "state_revisions"}}),
    )
    .0;
    assert_eq!(legacy["ok"], false);
    let scan_error = legacy["error"].as_str().unwrap();
    assert!(
        scan_error.contains("more than one 16 MiB frame holds"),
        "{scan_error}"
    );
    let result = with_peer(
        dir.path(),
        |wire| {
            open_pin(wire);
            let page = next_request(wire, METHOD);
            reject(wire, &page, UNSUPPORTED);
            let scan = next_request(wire, "txn_read");
            reject(wire, &scan, scan_error);
            next_request(wire, "close_session");
        },
        |client| client.state_revisions_after(0),
    );
    let error = result.unwrap_err();
    assert!(
        error.to_string().contains("upgrade the FerroStore server"),
        "{error}"
    );

    payload.push_str(&"x".repeat(64));
    revision["by"] = json!(payload);
    put_row(server.store(), 1, &revision);
    let result = client.state_revisions_after(0);
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("16 MiB frame budget")
    );
}

#[test]
fn authenticated_websocket_page_counts_escaped_bytes_and_continues() {
    let dir = tempfile::tempdir().unwrap();
    let tokens = dir.path().join("tokens");
    let token = "revision-page-test-reader";
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tokens)
        .unwrap();
    writeln!(file, "{:x} read", Sha256::digest(token.as_bytes())).unwrap();
    drop(file);

    let store = FerroStore::in_memory();
    let (large, _) = boundary_revision(&store);
    put_row(&store, 1, &large);
    put_row(&store, LAST_REVISION_KEY, &large);
    let auth = ServerAuth::new().with_token_file(&tokens).unwrap();
    let server = FerroStoreServer::bind_tcp("127.0.0.1:0", store, auth).unwrap();
    let mut wire = RawWs::over(Net::Ws, server.local_addr(), Some(token));
    let auth = wire.recv().unwrap();
    assert_eq!(auth["auth"], "ok");
    assert_eq!(auth["scope"], "read");
    assert_boundary_pages(&large, 10, |id, method, params| {
        wire.send(&json!({"id": id, "method": method, "params": params}));
        // The reader consumes the actual frame header and payload from the socket.
        let mut reader = (&mut wire.stream).take(u64::MAX);
        let ws::WsEvent::Data(payload) =
            ws::read_event(&mut reader, true, ws::MAX_PAYLOAD).unwrap()
        else {
            panic!("expected a WebSocket reply");
        };
        let bytes = (u64::MAX - reader.limit()) as usize;
        (serde_json::from_slice(&payload).unwrap(), bytes)
    });
}

fn with_peer<T>(
    dir: &Path,
    script: impl FnOnce(&mut UnixIo) + Send,
    read: impl FnOnce(&FerroStore) -> T,
) -> T {
    let socket = dir.join("peer.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let result = thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(CALL_TIMEOUT)).unwrap();
            let mut wire = UnixIo::new(stream, FrameCounter::default());
            wire.write_value(&json!({"auth":"ok","scope":"read"}))
                .unwrap();
            script(&mut wire);
        });
        let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
        let result = read(&client);
        worker.join().unwrap();
        result
    });
    fs::remove_file(socket).unwrap();
    result
}

fn next_request(wire: &mut UnixIo, method: &str) -> Value {
    let Incoming::Value(request) = wire.read_value(MAX_FRAME_BYTES as usize).unwrap() else {
        panic!("expected request {method}");
    };
    assert_eq!(request["method"], method);
    request
}

fn reply(wire: &mut UnixIo, request: &Value, result: Value) {
    wire.write_value(&json!({"id":request["id"], "ok":true, "result":result}))
        .unwrap();
}

fn reject(wire: &mut UnixIo, request: &Value, error: &str) {
    wire.write_value(&json!({"id":request["id"], "ok":false, "error":error}))
        .unwrap();
}

fn open_pin(wire: &mut UnixIo) {
    let request = next_request(wire, "open_session");
    reply(wire, &request, json!({"session":12,"base_seq":34}));
}

#[test]
fn legacy_fallback_requires_exact_unsupported_and_keeps_the_pin() {
    let dir = tempfile::tempdir().unwrap();
    let row = seed(&FerroStore::in_memory(), "legacy");
    for error in [UNSUPPORTED.to_owned(), backend(UNSUPPORTED).to_string()] {
        let rows = with_peer(
            dir.path(),
            |wire| {
                open_pin(wire);
                let page = next_request(wire, METHOD);
                assert_eq!(
                    page["params"],
                    json!({"session":12, "filter":after_seq(2), "after":null})
                );
                reject(wire, &page, &error);
                let scan = next_request(wire, "txn_read");
                assert_eq!(
                    scan["params"],
                    json!({
                        "session":12, "read":{"p":"scan","collection":"state_revisions"}
                    })
                );
                reply(
                    wire,
                    &scan,
                    json!({
                        "result":[["10", row],["2", row],["5", row]], "hash":"a".repeat(64)
                    }),
                );
                assert_eq!(next_request(wire, "close_session")["params"]["session"], 12);
            },
            |client| client.state_revisions_after(2),
        )
        .unwrap();
        assert_eq!(rows, [(5, row.clone()), (10, row.clone())]);
    }

    let unrelated = format!("request rejected: {UNSUPPORTED}");
    let error = with_peer(
        dir.path(),
        |wire| {
            open_pin(wire);
            let page = next_request(wire, METHOD);
            reject(wire, &page, &unrelated);
            next_request(wire, "close_session");
        },
        |client| client.state_revisions_after(0),
    )
    .unwrap_err();
    assert!(matches!(error, StoreError::Backend(detail) if detail == unrelated));
}

#[test]
fn a_page_failure_never_returns_partial_history_or_retries_with_a_scan() {
    let dir = tempfile::tempdir().unwrap();
    let row = seed(&FerroStore::in_memory(), "interrupted");
    for (first_rows, failure, expected) in [
        (json!([["1", row]]), "disconnect", "connection closed"),
        (json!([["1", row]]), "unsupported", UNSUPPORTED),
        (json!([]), "unsupported", UNSUPPORTED),
        (
            json!([["1", row]]),
            "missing cursor",
            "missing field `next_after`",
        ),
    ] {
        let error = with_peer(
            dir.path(),
            |wire| {
                open_pin(wire);
                let first = next_request(wire, METHOD);
                reply(wire, &first, json!({"rows":first_rows, "next_after":"1"}));
                let second = next_request(wire, METHOD);
                assert_eq!(
                    second["params"],
                    json!({"session":12, "filter":after_seq(0), "after":"1"})
                );
                match failure {
                    "disconnect" => return,
                    "unsupported" => reject(wire, &second, UNSUPPORTED),
                    _ => reply(wire, &second, json!({"rows":[]})),
                }
                next_request(wire, "close_session");
            },
            |client| client.state_revisions_after(0),
        )
        .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn client_rejects_out_of_order_unfiltered_and_invalid_cursor_replies() {
    let dir = tempfile::tempdir().unwrap();
    let row = seed(&FerroStore::in_memory(), "malformed");
    for (page, expected) in [
        (
            json!({"rows":[], "next_after":"01"}),
            "invalid State revision sequence key",
        ),
        (
            json!({"rows":[], "next_after":"1"}),
            "did not advance the cursor",
        ),
        (
            json!({"rows":[["3", row],["3", row]], "next_after":null}),
            "out of order",
        ),
        (
            json!({"rows":[["3", row]], "next_after":"2"}),
            "outside the cursor bounds",
        ),
        (
            json!({"rows":[["1", row]], "next_after":null}),
            "outside the cursor bounds",
        ),
        (
            json!({"rows":[["2", row]], "next_after":null}),
            "outside the requested filter",
        ),
    ] {
        let error = with_peer(
            dir.path(),
            |wire| {
                open_pin(wire);
                let first = next_request(wire, METHOD);
                reply(wire, &first, json!({"rows":[], "next_after":"1"}));
                let second = next_request(wire, METHOD);
                reply(wire, &second, page);
                next_request(wire, "close_session");
            },
            |client| client.state_revisions_after(2),
        )
        .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    }
}

fn add_unrelated_history(store: &FerroStore) {
    let unrelated = seed(store, "unrelated");
    let mut large = json!(unrelated);
    large["by"] = json!("x".repeat(192 * 1024));
    // These rows have valid revisions and push a full scan over 16 MiB.
    for seq in 1000..1090 {
        large["revision_id"] = json!(crate::mint().unwrap());
        put_row(store, seq, &large);
    }
}

fn later_revision(parent: &StateRevision) -> StateRevision {
    let mut revision = parent.clone();
    revision.revision_id = fl_core::ids::RevisionId(crate::mint().unwrap());
    revision.parent_revisions = vec![parent.revision_id.clone()];
    revision.at = At::from_unix_millis(3);
    revision
}

#[test]
fn state_import_many_lineages_shares_history_selection() {
    check_many_lineage_import(false);
}

#[test]
fn state_import_many_lineages_bounds_validation_after_unrelated_revision() {
    check_many_lineage_import(true);
}

fn check_many_lineage_import(change_before_commit: bool) {
    const LINEAGES: usize = 24;
    const UNRELATED_ROWS: usize = 2_048;
    const FIRST_UNRELATED_KEY: u64 = 10_000;

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::open(dir.path().join("history.fls")).unwrap();
    let unrelated = seed(&store, "unrelated");
    let incoming: Vec<_> = (0..LINEAGES)
        .map(|index| later_revision(&seed(&store, &format!("short-{index}"))))
        .collect();
    store
        .with_write(|txn| {
            for offset in 0..UNRELATED_ROWS {
                let key = FIRST_UNRELATED_KEY + offset as u64;
                doc::put_json(
                    txn,
                    doc::STATE_REVISIONS,
                    &key.to_string(),
                    &later_revision(&unrelated),
                )?;
            }
            let last_retained = FIRST_UNRELATED_KEY + UNRELATED_ROWS as u64 - 1;
            doc::put_json(txn, doc::META, doc::NEXT_STATE_REV, &last_retained)
        })
        .unwrap();

    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let live = server.store();
    let before = live.last_seq().unwrap();
    let visits = Arc::clone(live.read_state().unwrap().docs.state_import_visits());
    let served = || visits.served.load(Ordering::Relaxed);
    let validation = || visits.validation.load(Ordering::Relaxed);
    assert_eq!((served(), validation()), (0, 0));

    let unread: std::collections::BTreeSet<_> = incoming
        .iter()
        .map(|revision| revision.entry_id.as_str())
        .collect();
    with_peer(
        dir.path(),
        |wire| {
            let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
            let mut unread = unread;
            loop {
                let Incoming::Value(request) = wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                else {
                    panic!("expected import read or commit");
                };
                let method = request["method"].as_str().unwrap();
                assert!(matches!(method, "txn_read" | "commit_txn"));
                let params = &request["params"];
                if method == "commit_txn" {
                    assert!(unread.is_empty(), "missing lineage pages: {unread:?}");
                    let reads = params["reads"].as_array().unwrap();
                    assert_eq!(
                        reads
                            .iter()
                            .filter(|read| read["read"]["p"] == IMPORT_PAGE)
                            .count(),
                        LINEAGES
                    );
                    if change_before_commit {
                        put_row(
                            live,
                            FIRST_UNRELATED_KEY - 1,
                            &json!(later_revision(&unrelated)),
                        );
                    }
                }
                let result = upstream.call(method, params.clone()).unwrap();
                if params["read"]["p"] == IMPORT_PAGE {
                    let ids = params["read"]["ids"].as_array().unwrap();
                    assert_eq!(ids.len(), 1);
                    assert!(params["read"]["after"].is_null());
                    assert_eq!(result["result"]["complete"], true);
                    assert_eq!(result["result"]["rows"].as_array().unwrap().len(), 1);
                    assert!(unread.remove(ids[0].as_str().unwrap()));
                }
                if method == "commit_txn" {
                    assert_eq!(result["committed"], true);
                    reply(wire, &request, result);
                    break;
                }
                reply(wire, &request, result);
            }
        },
        |client| client.import_state_revisions(&incoming, At::from_unix_millis(4)),
    )
    .unwrap();
    assert_eq!(
        live.last_seq().unwrap(),
        before + 1 + u64::from(change_before_commit)
    );

    let rows = LINEAGES + 1 + UNRELATED_ROWS;
    let served_limit = rows + LINEAGES;
    let validation_limit = LINEAGES + if change_before_commit { rows + 1 } else { 0 };
    eprintln!(
        "{LINEAGES} short lineages, {UNRELATED_ROWS} unrelated rows, changed snapshot {change_before_commit}: pinned visits {}, validation visits {}",
        served(),
        validation(),
    );
    assert!(
        (LINEAGES..=served_limit).contains(&served())
            && (LINEAGES..=validation_limit).contains(&validation()),
        "pinned visits {} (limit {served_limit}), validation visits {} (limit {validation_limit})",
        served(),
        validation(),
    );
    for revision in &incoming {
        let entry = live.get_state(&revision.entry_id).unwrap().unwrap();
        assert_eq!(entry.head_revision, revision.revision_id);
    }
}

#[test]
fn state_import_page_bounds_cold_tail_for_single_commit() {
    check_cold_tail_import_page(false);
}

#[test]
fn state_import_page_bounds_cold_tail_for_grouped_commit() {
    check_cold_tail_import_page(true);
}

fn check_cold_tail_import_page(grouped: bool) {
    const FIRST_UNRELATED_KEY: u64 = 10_000;
    const UNRELATED_ROWS: u64 = 2_048;
    const AFTER: &str = "80000";
    const THROUGH: u64 = 80_002;
    const TAIL_ROWS: usize = 4;

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::open(dir.path().join("history.fls")).unwrap();
    let unrelated = later_revision(&seed(&store, "unrelated"));
    let first = later_revision(&seed(&store, "target"));
    let last = later_revision(&first);
    store
        .with_write(|txn| {
            for key in FIRST_UNRELATED_KEY..FIRST_UNRELATED_KEY + UNRELATED_ROWS {
                doc::put_json(txn, doc::STATE_REVISIONS, &key.to_string(), &unrelated)?;
            }
            for (key, revision) in [
                (AFTER, json!(first)),
                ("80001", json!(first)),
                ("80002", json!(unrelated)),
                ("80003", json!({"entry_id": 123})),
                ("9", json!(last)),
            ] {
                doc::put_json(txn, doc::STATE_REVISIONS, key, &revision)?;
            }
            Ok(())
        })
        .unwrap();

    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let live = server.store();
    let visits = Arc::clone(live.read_state().unwrap().docs.state_import_visits());
    let raw = connect_unix(socket.to_str().unwrap()).unwrap();
    let pin = raw.call("open_session", json!({})).unwrap();
    let ids = json!([first.entry_id]);
    let read = |after| json!({"p": IMPORT_PAGE, "ids": ids, "through": THROUGH, "after": after});
    let read_pinned = |after| {
        raw.call(
            "txn_read",
            json!({"session": pin["session"], "read": read(after)}),
        )
        .unwrap()
    };

    let tail = read_pinned(Some(AFTER));
    let served_visits = visits.served.load(Ordering::Relaxed);
    assert_eq!(
        tail["result"],
        json!({"complete": true, "rows": [["80001", first], ["9", last]]})
    );
    read_pinned(None);
    let indexed_tail = read_pinned(Some(AFTER));
    assert_eq!(indexed_tail["result"], tail["result"]);
    assert_eq!(indexed_tail["hash"], tail["hash"]);

    // Invalidate the owner's index without changing the pinned tail.
    put_row(
        live,
        FIRST_UNRELATED_KEY + UNRELATED_ROWS,
        &json!(later_revision(&unrelated)),
    );
    let before = live.last_seq().unwrap();
    let check = if grouped {
        json!({"read": {
            "p": IMPORT_PAGES, "ids": ids, "through": THROUGH, "pages": [[AFTER, tail["hash"]]],
        }})
    } else {
        json!({"read": read(Some(AFTER)), "hash": tail["hash"]})
    };
    let result = raw
        .call_req(
            "commit_txn",
            json!({
                "session": pin["session"], "base_seq": pin["base_seq"], "reads": [check],
                "ops": [op_value(&Op::Put {
                    collection: "marker".into(),
                    id: "cold-tail".into(),
                    doc: json!(true),
                })],
            }),
        )
        .unwrap();
    assert_eq!(result["committed"], true);
    assert_eq!(live.last_seq().unwrap(), before + 1);
    assert_eq!(
        live.get_doc("marker", "cold-tail").unwrap(),
        Some(json!(true))
    );

    let validation_visits = visits.validation.load(Ordering::Relaxed);
    eprintln!(
        "grouped {grouped}: cold tail served visits {served_visits}, validation visits {validation_visits} (limit {TAIL_ROWS})"
    );
    assert!(
        (1..=TAIL_ROWS).contains(&served_visits) && (1..=TAIL_ROWS).contains(&validation_visits),
        "cold tail visited {served_visits} rows when served and {validation_visits} during validation, limit {TAIL_ROWS} apiece",
    );
}

#[test]
fn state_import_page_preserves_reachable_malformed_rows() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    store
        .with_write(|txn| {
            for seq in 1_000..=1_256 {
                doc::put_json(txn, doc::STATE_REVISIONS, &seq.to_string(), &target)?;
            }
            doc::put_json(
                txn,
                doc::STATE_REVISIONS,
                "80000",
                &json!({"entry_id": 123}),
            )?;
            doc::put_json(txn, doc::STATE_REVISIONS, "zz-invalid", &target)?;
            Ok(())
        })
        .unwrap();
    let _server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let raw = connect_unix(socket.to_str().unwrap()).unwrap();
    let pin = raw.call("open_session", json!({})).unwrap()["session"].clone();
    let read = |after: Option<&str>, through| {
        raw.call(
            "txn_read",
            json!({
                "session": pin,
                "read": {"p": IMPORT_PAGE, "ids": [target.entry_id], "through": through, "after": after},
            }),
        )
    };

    let cold_entry_error = read(Some("1255"), 80_000).unwrap_err();
    assert!(
        cold_entry_error
            .to_string()
            .contains("State revision `80000` has no entry_id"),
        "{cold_entry_error}"
    );
    let cold_key_error = read(Some("1255"), 2_000).unwrap_err();
    assert!(
        cold_key_error
            .to_string()
            .contains("sequence key `zz-invalid`"),
        "{cold_key_error}"
    );

    let cold_long_tail = read(Some("0"), u64::MAX).unwrap();
    let early = &read(None, u64::MAX).unwrap()["result"];
    assert_eq!(&cold_long_tail["result"], early);
    let rows = early["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 256);
    assert_eq!(early["complete"], false);
    let after = rows.last().unwrap()[0].as_str().unwrap();
    let bad_entry = read(Some(after), 80_000).unwrap_err();
    assert!(
        bad_entry
            .to_string()
            .contains("State revision `80000` has no entry_id"),
        "{bad_entry}"
    );
    let bad_key = read(Some(after), 2_000).unwrap_err();
    assert!(
        bad_key.to_string().contains("sequence key `zz-invalid`"),
        "{bad_key}"
    );
}

#[test]
fn state_import_fast_forwards_and_rolls_back_above_the_scan_limit() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::open(dir.path().join("history.fls")).unwrap();
    let target = seed(&store, "target");
    add_unrelated_history(&store);
    let _server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
    let next = later_revision(&target);
    let mut invalid = later_revision(&next);
    invalid
        .parent_revisions
        .push(fl_core::ids::RevisionId(crate::mint().unwrap()));
    let error = client
        .import_state_revisions(&[next.clone(), invalid], At::from_unix_millis(4))
        .unwrap_err();
    assert!(
        matches!(error, StoreError::InvalidState(ref message) if message.contains("unknown parent")),
        "{error}"
    );
    assert_eq!(
        client.state_revisions(&target.entry_id).unwrap().as_slice(),
        std::slice::from_ref(&target)
    );

    let last = later_revision(&next);
    client
        .import_state_revisions(&[next.clone(), last.clone()], At::from_unix_millis(4))
        .unwrap();
    assert_eq!(
        client.state_revisions(&target.entry_id).unwrap(),
        [target, next, last.clone()]
    );
    assert_eq!(
        client
            .get_state(&last.entry_id)
            .unwrap()
            .unwrap()
            .head_revision,
        last.revision_id
    );
}

#[test]
fn state_import_relocates_a_lineage_above_the_scan_limit() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let local = seed(&store, "collision");
    let remote = seed(&FerroStore::in_memory(), "collision");
    let next = later_revision(&remote);
    add_unrelated_history(&store);
    let _server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();

    client
        .import_state_revisions(&[remote.clone(), next.clone()], At::from_unix_millis(4))
        .unwrap();
    assert_eq!(
        client.get_state(&local.entry_id).unwrap().unwrap().id,
        remote.entry_id
    );
    let history = client.state_revisions(&remote.entry_id).unwrap();
    assert_eq!(history.len(), 5);
    assert_eq!(history[0].revision_id, local.revision_id);
    assert_eq!(history[1], remote);
    assert_eq!(history[3], next);
    assert!(history[4].parent_revisions.contains(&next.revision_id));
}

const IMPORT_SLOT: &str = "state_import_slot";
const IMPORT_PAGE: &str = "state_import_page";
const IMPORT_PAGES: &str = "state_import_pages";
const LEGACY_IMPORT_SLOT_ERROR: &str = concat!(
    "read primitive: unknown variant `state_import_slot`, expected one of ",
    "`get`, `scan`, `query`, `columns`, `vector_params`, `get_vector`, `inventory`",
);
const LEGACY_IMPORT_PAGE_ERROR: &str = concat!(
    "read primitive: unknown variant `state_import_page`, expected one of ",
    "`get`, `scan`, `query`, `columns`, `vector_params`, `get_vector`, `inventory`",
);

#[test]
fn state_import_page_groups_are_commit_only_and_reject_invalid_checks() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let raw = connect_unix(socket.to_str().unwrap()).unwrap();
    let mut read = json!({
        "p": IMPORT_PAGES, "ids": [target.entry_id], "through": 100, "pages": [[null, "hash"]]
    });
    let error = raw.call("txn_read", json!({"read":read})).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unknown variant `state_import_pages`")
    );

    for (pages, expected) in [
        (json!([]), "missing page checks"),
        (json!([[null]]), "state_import_pages"),
        (json!([["invalid", "hash"]]), "is not a u64"),
    ] {
        read["pages"] = pages;
        let error = raw
            .call_req(
                "commit_txn",
                json!({
                    "reads":[{"read":read}],
                    "ops":[op_value(&Op::Put {
                        collection:"marker".into(),
                        id:"malformed".into(),
                        doc:json!(true),
                    })]
                }),
            )
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
        assert!(
            server
                .store()
                .get_doc("marker", "malformed")
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn state_import_page_validates_changes_inside_its_lineage() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    add_unrelated_history(&store);
    let mut historical = json!(later_revision(&target));
    historical["entry_id"] = json!(target.entry_id.as_str().to_ascii_uppercase());
    for seq in (10..270).filter(|&seq| seq != 95) {
        put_row(&store, seq, &historical);
    }
    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let raw = connect_unix(socket.to_str().unwrap()).unwrap();
    let missing = StateId(crate::mint().unwrap());
    for (id, seq, commit) in [
        (&target.entry_id, 1000, true), // unrelated replacement
        (&target.entry_id, 260, false), // replacement within a page
        (&target.entry_id, 95, false),  // insertion at the page boundary
        (&target.entry_id, 400, false), // insertion within a page
        (&missing, 700, false),         // insertion into an empty result
        (&target.entry_id, 900, true),  // insertion outside the history cutoff
        (&target.entry_id, 261, false), // deletion of a returned row
    ] {
        let pin = raw.call("open_session", json!({})).unwrap();
        let mut reads = Vec::new();
        let mut after = Value::Null;
        let mut keys = Vec::new();
        loop {
            let read = json!({"p":IMPORT_PAGE,"ids":[id],"through":800,"after":after});
            let answer = raw
                .call("txn_read", json!({"session":pin["session"],"read":read}))
                .unwrap();
            reads.push(json!({"read":read,"hash":answer["hash"]}));
            keys.extend(
                answer["result"]["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row[0].clone()),
            );
            if answer["result"]["complete"] == true {
                break;
            }
            after = keys.last().unwrap().clone();
        }
        if id == &missing {
            assert!(keys.is_empty());
        } else {
            assert_eq!(reads.len(), 2);
            assert!(keys.contains(&json!("269")));
            assert!(
                keys.iter()
                    .all(|key| key.as_str().unwrap().parse::<u64>().unwrap() <= 800)
            );
        }
        let live = server.store();
        if seq == 261 {
            assert!(keys.contains(&json!("261")));
            live.delete_doc(doc::STATE_REVISIONS, "261").unwrap();
        } else {
            if seq == 95 {
                assert_eq!(reads[1]["read"]["after"], "94");
                assert_eq!(keys[256], "96");
            }
            let mut mutation = if seq == 1000 {
                live.get_doc(doc::STATE_REVISIONS, "1000").unwrap().unwrap()
            } else {
                let mut row = historical.clone();
                row["entry_id"] = json!(id);
                row
            };
            mutation["by"] = json!("concurrent edit");
            put_row(live, seq, &mutation);
        }
        let result = raw
            .call_req(
                "commit_txn",
                json!({
                    "session":pin["session"], "base_seq":pin["base_seq"], "reads":reads,
                    "ops":[op_value(&Op::Put {
                        collection:"marker".into(),
                        id:seq.to_string(),
                        doc:json!(true),
                    })]
                }),
            )
            .unwrap();
        assert_eq!(result["committed"], commit, "concurrent edit at key {seq}");
        assert_eq!(
            server
                .store()
                .get_doc("marker", &seq.to_string())
                .unwrap()
                .is_some(),
            commit
        );
    }
}

#[test]
fn state_import_refuses_an_occupied_sequence_without_partial_writes() {
    for (synthetic_merge, prefix) in [
        (false, ""),
        (true, ""),
        (false, "+"),
        (true, "00"),
        (false, "+00"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("import.sock");
        let store = FerroStore::in_memory();
        let target = seed(&store, "target");
        let unrelated = seed(&store, "unrelated");
        let mut incoming = vec![later_revision(&target)];
        if synthetic_merge {
            store
                .import_state_revisions(&[later_revision(&target)], At::from_unix_millis(4))
                .unwrap();
        } else {
            incoming.push(later_revision(&incoming[0]));
        }
        let original_entry = store.get_state(&target.entry_id).unwrap().unwrap();
        let original_history = store.state_revisions(&target.entry_id).unwrap();
        let counter = store
            .get_doc(doc::META, doc::NEXT_STATE_REV)
            .unwrap()
            .unwrap()
            .as_u64()
            .unwrap();
        let occupied_seq = counter + 2;
        let occupied_key = format!("{prefix}{occupied_seq}");
        let occupied = json!(later_revision(&unrelated));
        let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
        let live = server.store();

        let mut commits = Vec::new();
        let mut retry_closed = false;
        let error = with_peer(
            dir.path(),
            |wire| {
                let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
                let mut first_pin = Value::Null;
                loop {
                    let Incoming::Value(request) =
                        wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                    else {
                        panic!("expected an import request");
                    };
                    let method = request["method"].as_str().unwrap();
                    let params = &request["params"];
                    match method {
                        "commit_txn" => {
                            if commits.is_empty() {
                                first_pin = params["session"].clone();
                                assert!(first_pin.is_u64());
                                live.put_doc(doc::STATE_REVISIONS, &occupied_key, &occupied)
                                    .unwrap();
                            }
                            let result = upstream.call(method, params.clone()).unwrap();
                            commits.push(result["committed"].as_bool().unwrap());
                            reply(wire, &request, result);
                            if *commits.last().unwrap() || commits.len() > 1 {
                                break;
                            }
                        }
                        "txn_read" => {
                            reply(
                                wire,
                                &request,
                                upstream.call(method, params.clone()).unwrap(),
                            );
                        }
                        "close_session" => {
                            assert!(params["session"].is_u64());
                            assert_ne!(params["session"], first_pin);
                            retry_closed = true;
                            break;
                        }
                        _ => panic!("unexpected import request: {method}"),
                    }
                }
            },
            |client| client.import_state_revisions(&incoming, At::from_unix_millis(5)),
        );

        assert_eq!(
            commits,
            [false],
            "occupied key: {occupied_key}, synthetic merge: {synthetic_merge}"
        );
        assert!(retry_closed);
        assert!(
            matches!(error, Err(StoreError::InvalidState(ref message))
                if message.contains(&occupied_seq.to_string()) && message.contains("already occupied")),
            "{error:?}"
        );
        assert_eq!(
            live.get_doc(doc::STATE_REVISIONS, &occupied_key).unwrap(),
            Some(occupied)
        );
        assert!(
            live.get_doc(doc::STATE_REVISIONS, &(counter + 1).to_string())
                .unwrap()
                .is_none()
        );
        if !prefix.is_empty() {
            assert!(
                live.get_doc(doc::STATE_REVISIONS, &occupied_seq.to_string())
                    .unwrap()
                    .is_none()
            );
        }
        for row in incoming {
            assert!(
                live.get_doc(doc::STATE_REVISION_IDS, row.revision_id.as_str())
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(
            live.get_doc(doc::META, doc::NEXT_STATE_REV).unwrap(),
            Some(json!(counter))
        );
        assert_eq!(
            live.get_state(&target.entry_id).unwrap(),
            Some(original_entry)
        );
        assert_eq!(
            live.state_revisions(&target.entry_id).unwrap(),
            original_history
        );
    }
}

#[test]
fn state_import_refuses_a_preexisting_noncanonical_sequence_without_partial_writes() {
    for key in ["+3", "003", "+003"] {
        let store = FerroStore::in_memory();
        let target = seed(&store, "target");
        let unrelated = seed(&store, "unrelated");
        let incoming = later_revision(&target);
        let occupied = json!(later_revision(&unrelated));
        store.put_doc(doc::STATE_REVISIONS, key, &occupied).unwrap();
        let before = store.last_seq().unwrap();

        let error = store
            .import_state_revisions(std::slice::from_ref(&incoming), At::from_unix_millis(4))
            .unwrap_err();

        assert!(
            matches!(error, StoreError::InvalidState(ref message)
                if message.contains("sequence `3` is already occupied")),
            "{error:?}"
        );
        assert_eq!(store.last_seq().unwrap(), before);
        assert_eq!(
            store.get_doc(doc::STATE_REVISIONS, key).unwrap(),
            Some(occupied)
        );
        assert!(store.get_doc(doc::STATE_REVISIONS, "3").unwrap().is_none());
        assert!(
            store
                .get_doc(doc::STATE_REVISION_IDS, incoming.revision_id.as_str())
                .unwrap()
                .is_none()
        );
        assert_eq!(store.state_revisions(&target.entry_id).unwrap(), [target]);
    }
}

#[test]
fn state_import_refuses_a_competing_noncanonical_legacy_relocation_destination() {
    check_legacy_relocation_destination("001000", false, |_, replacement| {
        let mut row = json!(replacement);
        row["entry_id"] = json!(StateId(crate::mint().unwrap()));
        row
    });
}

#[test]
fn state_import_refuses_a_concurrently_occupied_legacy_relocation_destination() {
    check_legacy_relocation_destination("1000", false, |_, replacement| {
        let mut row = json!(replacement);
        row["entry_id"] = json!(StateId(crate::mint().unwrap()));
        row
    });
}

#[test]
fn state_import_refuses_a_changed_legacy_relocation_destination() {
    check_legacy_relocation_destination("1000", false, |_, replacement| {
        let mut row = replacement.clone();
        row.payload = StatePayload::Runtime(RuntimeEntry {
            value: json!(1),
            merge_mode: MergeMode::LastWriter,
        });
        json!(row)
    });
}

#[test]
fn state_import_refuses_a_damaged_legacy_relocation_destination() {
    check_legacy_relocation_destination("1000", false, |_, replacement| {
        let mut row = json!(replacement);
        row["payload"] = Value::Null;
        row
    });
}

#[test]
fn state_import_accepts_duplicate_legacy_relocation_destinations() {
    check_legacy_relocation_destination("1000", true, |source, _| json!(source));
    check_legacy_relocation_destination("1000", true, |_, replacement| json!(replacement));
}

fn check_legacy_relocation_destination(
    occupied_key: &str,
    accepts: bool,
    canonical_row: impl FnOnce(&StateRevision, &StateRevision) -> Value,
) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let local = seed(&store, "collision");
    let incoming = seed(&FerroStore::in_memory(), "collision");
    let legacy_key = "+1000";
    let source = later_revision(&local);
    let mut replacement = source.clone();
    replacement.entry_id = incoming.entry_id.clone();
    let legacy = json!(source);
    store
        .put_doc(doc::STATE_REVISIONS, legacy_key, &legacy)
        .unwrap();
    let occupied = canonical_row(&source, &replacement);
    let original_entry = store.get_state(&local.entry_id).unwrap().unwrap();
    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let live = server.store();
    let mut commits = Vec::new();
    let mut retry_closed = false;
    let result = with_peer(
        dir.path(),
        |wire| {
            let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
            let mut first_pin = Value::Null;
            loop {
                let Incoming::Value(request) = wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                else {
                    panic!("expected an import request");
                };
                let method = request["method"].as_str().unwrap();
                let params = &request["params"];
                match method {
                    "commit_txn" => {
                        if commits.is_empty() {
                            first_pin = params["session"].clone();
                            assert!(first_pin.is_u64());
                            live.put_doc(doc::STATE_REVISIONS, occupied_key, &occupied)
                                .unwrap();
                        }
                        let result = upstream.call(method, params.clone()).unwrap();
                        commits.push(result["committed"].as_bool().unwrap());
                        reply(wire, &request, result);
                        if *commits.last().unwrap() || commits.len() > 1 {
                            break;
                        }
                    }
                    "txn_read" => reply(
                        wire,
                        &request,
                        upstream.call(method, params.clone()).unwrap(),
                    ),
                    "close_session" => {
                        assert!(params["session"].is_u64());
                        assert_ne!(params["session"], first_pin);
                        retry_closed = true;
                        reply(
                            wire,
                            &request,
                            upstream.call(method, params.clone()).unwrap(),
                        );
                        break;
                    }
                    _ => panic!("unexpected import request: {method}"),
                }
            }
        },
        |client| {
            client.import_state_revisions(std::slice::from_ref(&incoming), At::from_unix_millis(4))
        },
    );

    if accepts {
        assert_eq!(commits, [false, true]);
        result.unwrap();
        assert_eq!(
            live.get_doc(doc::STATE_REVISIONS, "1000").unwrap(),
            Some(json!(replacement))
        );
        assert_eq!(
            live.get_state(&local.entry_id).unwrap().unwrap().id,
            incoming.entry_id
        );
        return;
    }

    assert_eq!(commits, [false]);
    assert!(retry_closed);
    assert!(
        matches!(result, Err(StoreError::InvalidState(ref message))
            if message.contains("1000") && message.contains("already occupied")),
        "{result:?}"
    );
    assert_eq!(
        live.get_doc(doc::STATE_REVISIONS, occupied_key).unwrap(),
        Some(occupied)
    );
    assert_eq!(
        live.get_doc(doc::STATE_REVISIONS, legacy_key).unwrap(),
        Some(legacy)
    );
    if occupied_key != "1000" {
        assert!(
            live.get_doc(doc::STATE_REVISIONS, "1000")
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        live.get_state(&local.entry_id).unwrap(),
        Some(original_entry)
    );
    assert!(
        live.get_doc(doc::STATE_ENTRIES, incoming.entry_id.as_str())
            .unwrap()
            .is_none()
    );
    assert!(
        live.get_doc(doc::IDS, incoming.entry_id.as_str())
            .unwrap()
            .is_none()
    );
    assert!(
        live.get_doc(doc::STATE_REVISION_IDS, incoming.revision_id.as_str())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        live.get_doc(doc::META, doc::NEXT_STATE_REV).unwrap(),
        Some(json!(1))
    );
}

#[test]
fn state_import_retries_after_a_concurrent_edit_above_the_scan_limit() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let incoming = later_revision(&target);
    add_unrelated_history(&store);
    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let live = server.store();

    with_peer(
        dir.path(),
        |wire| {
            let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
            let mut attempts = 0;
            loop {
                let Incoming::Value(request) = wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                else {
                    panic!("expected an import request");
                };
                let method = request["method"].as_str().unwrap();
                assert!(matches!(method, "txn_read" | "commit_txn"));
                if method == "commit_txn" {
                    attempts += 1;
                    if attempts == 1 {
                        live.upsert_state(UpsertStateArgs {
                            scope: StateScope::Workspace,
                            slug: target.slug.clone(),
                            sensitivity: SensitivityPatch::Inherit,
                            payload: StatePayload::Runtime(RuntimeEntry {
                                value: json!("concurrent edit"),
                                merge_mode: MergeMode::LastWriter,
                            }),
                            at: At::from_unix_millis(2),
                            by: "test".into(),
                        })
                        .unwrap();
                    }
                }
                let result = upstream.call(method, request["params"].clone()).unwrap();
                if method == "commit_txn" {
                    assert_eq!(result["committed"], attempts == 2);
                }
                reply(wire, &request, result);
                if attempts == 2 {
                    break;
                }
            }
        },
        |client| {
            client.import_state_revisions(std::slice::from_ref(&incoming), At::from_unix_millis(4))
        },
    )
    .unwrap();
    let history = live.state_revisions(&target.entry_id).unwrap();
    assert_eq!(history.len(), 4);
    assert_eq!(history[2], incoming);
    assert!(
        history[3]
            .parent_revisions
            .contains(&history[1].revision_id)
    );
    assert!(history[3].parent_revisions.contains(&incoming.revision_id));
}

#[test]
fn state_import_legacy_server_validates_the_scan_on_the_original_pin() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let incoming = later_revision(&target);
    let _server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    with_peer(
        dir.path(),
        |wire| {
            let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
            let mut pin = Value::Null;
            let mut attempted = false;
            let mut scan_hash = None;
            loop {
                let Incoming::Value(request) = wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                else {
                    panic!("expected an import request");
                };
                let method = request["method"].as_str().unwrap();
                let params = &request["params"];
                if !pin.is_null() {
                    assert_eq!(params["session"], pin);
                }
                if params["read"]["p"] == IMPORT_SLOT {
                    assert!(pin.is_u64());
                    assert!(!attempted);
                    attempted = true;
                    reject(wire, &request, LEGACY_IMPORT_SLOT_ERROR);
                    continue;
                }
                assert_ne!(params["read"]["p"], IMPORT_PAGE);
                if method == "commit_txn" {
                    let reads = params["reads"].as_array().unwrap();
                    assert!(reads.iter().any(|read| {
                        read["read"] == json!({"p":"scan","collection":doc::STATE_REVISIONS})
                            && Some(&read["hash"]) == scan_hash.as_ref()
                    }));
                    assert!(!reads.iter().any(|read| {
                        let tag = &read["read"]["p"];
                        tag == IMPORT_SLOT || tag == IMPORT_PAGE || tag == IMPORT_PAGES
                    }));
                }
                let result = upstream.call(method, params.clone()).unwrap();
                if pin.is_null() {
                    pin = result["session"].clone();
                }
                if params["read"] == json!({"p":"scan","collection":doc::STATE_REVISIONS}) {
                    assert!(attempted);
                    scan_hash = Some(result["hash"].clone());
                }
                reply(wire, &request, result);
                if method == "commit_txn" {
                    break;
                }
            }
        },
        |client| client.import_state_revisions(&[incoming], At::from_unix_millis(4)),
    )
    .unwrap();
}

#[test]
fn state_import_page_splits_matching_rows_at_the_encoded_frame_limit() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let mut row = json!(later_revision(&target));
    // NUL requires six bytes on the wire. Three rows exceed the frame;
    // two fit with room for the transaction reply envelope.
    row["by"] = json!("\0".repeat(1_000_000));
    for key in 2..=4 {
        put_row(&store, key, &row);
    }
    let _server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let raw = connect_unix(socket.to_str().unwrap()).unwrap();
    let page = |pin: Value, after: &str| {
        let mut params = json!({"read":{
            "p":IMPORT_PAGE, "ids":[target.entry_id], "through":4, "after":after,
        }});
        if !pin.is_null() {
            params["session"] = pin;
        }
        raw.call("txn_read", params).unwrap()
    };
    // The first transactional read also sends the new session and base_seq.
    let first = page(Value::Null, "1");
    assert!(first["session"].is_u64() && first["base_seq"].is_u64());
    assert_eq!(first["result"]["complete"], false);
    assert_eq!(first["result"]["rows"].as_array().unwrap().len(), 2);
    assert_eq!(first["result"]["rows"][1][0], "3");
    let last = page(first["session"].clone(), "3");
    assert_eq!(last["result"]["complete"], true);
    assert_eq!(last["result"]["rows"].as_array().unwrap().len(), 1);
    assert_eq!(last["result"]["rows"][0][0], "4");
}

#[test]
fn state_import_page_rejects_invalid_cursors_but_accepts_legacy_spellings() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let row = json!(target);
    store.put_doc(doc::STATE_REVISIONS, "+1", &row).unwrap();
    store.put_doc(doc::STATE_REVISIONS, "001", &row).unwrap();
    let _server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let raw = connect_unix(socket.to_str().unwrap()).unwrap();
    let read = |after| json!({"p":IMPORT_PAGE,"ids":[target.entry_id],"through":1,"after":after});

    let invalid = read("not-a-sequence");
    let error = raw.call("txn_read", json!({"read":invalid})).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("sequence key `not-a-sequence` is not a u64"),
        "{error}"
    );
    let error = raw
        .call_req(
            "commit_txn",
            json!({"reads":[{"read":invalid,"hash":"unused"}],"ops":[]}),
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("sequence key `not-a-sequence` is not a u64"),
        "{error}"
    );

    let first = raw.call("txn_read", json!({"read":read("+1")})).unwrap();
    assert_eq!(
        first["result"],
        json!({"complete":true,"rows":[["001",row],["1",row]]})
    );
    let last = raw
        .call(
            "txn_read",
            json!({"session":first["session"],"read":read("001")}),
        )
        .unwrap();
    assert_eq!(last["result"], json!({"complete":true,"rows":[["1",row]]}));
}

#[test]
fn state_import_page_loses_read_set_when_a_row_grows_past_the_frame_limit() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let live = server.store();
    let raw = connect_unix(socket.to_str().unwrap()).unwrap();
    let read = json!({"p":IMPORT_PAGE,"ids":[target.entry_id],"through":1});
    let first = raw.call("txn_read", json!({"read":read})).unwrap();
    assert_eq!(first["result"]["rows"], json!([["1", target]]));

    let mut oversized = json!(target);
    oversized["by"] = json!("\0".repeat(MAX_FRAME_BYTES as usize / 6 + 1));
    put_row(live, 1, &oversized);

    let result = raw.call_req(
        "commit_txn",
        json!({
            "session":first["session"],"base_seq":first["base_seq"],
            "reads":[{"read":read,"hash":first["hash"]}],
            "ops":[op_value(&Op::Put { collection:"marker".into(), id:"1".into(), doc:json!(true) })]
        }),
    );
    let error = raw.call("txn_read", json!({"read":read})).unwrap_err();
    assert!(error.to_string().contains("16 MiB frame budget"), "{error}");
    assert_eq!(result.unwrap()["committed"], false);
    assert!(live.get_doc("marker", "1").unwrap().is_none());
}

#[test]
fn state_import_refuses_near_legacy_errors_and_exact_errors_after_a_slot_read() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let incoming = later_revision(&target);
    let _server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    for (tag, failure) in [
        (
            IMPORT_SLOT,
            format!("{LEGACY_IMPORT_SLOT_ERROR}; unexpected suffix"),
        ),
        (IMPORT_PAGE, LEGACY_IMPORT_PAGE_ERROR.to_owned()),
    ] {
        let error = with_peer(
            dir.path(),
            |wire| {
                let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
                let mut slot_read = false;
                loop {
                    let Incoming::Value(request) =
                        wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                    else {
                        panic!("expected an import request");
                    };
                    let method = request["method"].as_str().unwrap();
                    let params = &request["params"];
                    if method == "close_session" {
                        break;
                    }
                    assert_eq!(method, "txn_read");
                    let primitive = params["read"]["p"].as_str().unwrap();
                    if primitive == tag {
                        assert_eq!(slot_read, tag == IMPORT_PAGE);
                        reject(wire, &request, &failure);
                    } else {
                        assert!(
                            primitive != "scan"
                                || params["read"]["collection"] != doc::STATE_REVISIONS,
                            "unexpected fallback to scan"
                        );
                        reply(
                            wire,
                            &request,
                            upstream.call(method, params.clone()).unwrap(),
                        );
                        slot_read |= primitive == IMPORT_SLOT;
                    }
                }
            },
            |client| {
                client.import_state_revisions(
                    std::slice::from_ref(&incoming),
                    At::from_unix_millis(4),
                )
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains(&failure), "{error}");
    }
}

#[test]
fn state_import_page_preserves_the_legacy_scan_row_size() {
    const LEGACY_SCAN_BYTES: usize = MAX_FRAME_BYTES as usize - 4096;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let mut row = json!(target);
    let mut by = "\0".repeat(1024);
    row["by"] = json!(by);
    let size = serde_json::to_vec(&json!([["1", row]])).unwrap().len();
    by.push_str(&"x".repeat(LEGACY_SCAN_BYTES - size));
    row["by"] = json!(by);
    put_row(&store, 1, &row);
    let _server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let mut wire = UnixStream::connect(&socket).unwrap();
    wire.set_read_timeout(Some(CALL_TIMEOUT)).unwrap();
    assert_eq!(read_frame(&mut wire, 1024).unwrap().0["auth"], "ok");

    let (scan, _) = request(
        &mut wire,
        u64::MAX,
        "txn_read",
        json!({"read":{"p":"scan","collection":doc::STATE_REVISIONS}}),
    );
    assert_eq!(scan["ok"], true);
    assert_eq!(
        serde_json::to_vec(&scan["result"]["result"]).unwrap().len(),
        LEGACY_SCAN_BYTES
    );
    drop(scan);

    let (mut page, bytes) = request(
        &mut wire,
        u64::MAX,
        "txn_read",
        json!({"read":{"p":IMPORT_PAGE,"ids":[target.entry_id],"through":1}}),
    );
    assert_eq!(page["ok"], true, "{}", page["error"]);
    assert_eq!(page["result"]["result"]["complete"], true);
    assert!(page["result"]["result"]["rows"] == json!([["1", row]]));
    assert_eq!(page["result"]["hash"].as_str().unwrap().len(), 64);
    assert!(bytes < MAX_FRAME_BYTES as usize);
    assert!(page["result"]["session"].is_u64() && page["result"]["base_seq"].is_u64());
    for key in ["session", "base_seq"] {
        page["result"][key] = json!(u64::MAX);
    }
    assert!(serde_json::to_vec(&page).unwrap().len() + 10 < MAX_FRAME_BYTES as usize);
    drop(page);

    let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
    let next = later_revision(&target);
    client
        .import_state_revisions(std::slice::from_ref(&next), At::from_unix_millis(4))
        .unwrap();
    assert_eq!(
        client
            .get_state(&target.entry_id)
            .unwrap()
            .unwrap()
            .head_revision,
        next.revision_id
    );
}

#[test]
fn state_import_retries_after_editing_a_later_page_without_advancing_the_counter() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("import.sock");
    let store = FerroStore::open(dir.path().join("history.fls")).unwrap();
    let target = seed(&store, "target");
    let incoming = later_revision(&target);
    for seq in 10..270 {
        put_row(&store, seq, &json!(later_revision(&target)));
    }
    let mut edited = store.get_doc(doc::STATE_REVISIONS, "99").unwrap().unwrap();
    edited["by"] = json!("concurrent edit");
    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let live = server.store();

    with_peer(
        dir.path(),
        |wire| {
            let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
            let mut attempts = 0;
            let mut read_late_row = false;
            let mut page_checks = Vec::new();
            loop {
                let Incoming::Value(request) = wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                else {
                    panic!("expected an import request");
                };
                let method = request["method"].as_str().unwrap();
                let params = &request["params"];
                if method == "commit_txn" {
                    assert!(read_late_row, "attempt omitted the later page");
                    assert_eq!(page_checks.len(), 2);
                    let reads = params["reads"].as_array().unwrap();
                    let groups: Vec<_> = reads
                        .iter()
                        .filter(|item| item["read"]["p"] == IMPORT_PAGES)
                        .collect();
                    assert_eq!(
                        groups,
                        [&json!({"read":{
                            "p":IMPORT_PAGES, "ids":[target.entry_id], "through":u64::MAX,
                            "pages":page_checks
                        }})]
                    );
                    assert!(!reads.iter().any(|item| item["read"]["p"] == IMPORT_PAGE));
                    page_checks.clear();
                    read_late_row = false;
                    attempts += 1;
                    if attempts == 1 {
                        put_row(live, 99, &edited);
                        assert_eq!(
                            live.get_doc(doc::META, doc::NEXT_STATE_REV).unwrap(),
                            Some(json!(1))
                        );
                    }
                }
                let result = upstream.call(method, params.clone()).unwrap();
                if params["read"]["p"] == IMPORT_PAGE {
                    page_checks.push(json!([params["read"]["after"], result["hash"]]));
                    let rows = result["result"]["rows"].as_array().unwrap();
                    if let Some(row) = rows.iter().find(|row| row[0] == "99") {
                        assert!(params["read"]["after"].is_string());
                        assert_eq!(
                            row[1]["by"],
                            if attempts == 0 {
                                json!("test")
                            } else {
                                edited["by"].clone()
                            }
                        );
                        read_late_row = true;
                    }
                }
                reply(wire, &request, result.clone());
                if method == "commit_txn" {
                    assert_eq!(result["committed"], attempts == 2);
                    if attempts == 2 {
                        break;
                    }
                }
            }
        },
        |client| {
            client.import_state_revisions(std::slice::from_ref(&incoming), At::from_unix_millis(4))
        },
    )
    .unwrap();

    assert_eq!(
        live.get_doc(doc::STATE_REVISIONS, "99").unwrap(),
        Some(edited)
    );
    assert_eq!(
        live.get_state(&target.entry_id)
            .unwrap()
            .unwrap()
            .head_revision,
        incoming.revision_id
    );
}

fn seed_large_native_history(store: &impl StateStore) {
    let padding = "x".repeat(256 * 1024);
    for seq in 0..65 {
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: "retained".into(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: json!(seq),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: At::from_unix_millis(seq),
                by: padding.clone(),
            })
            .unwrap();
    }
}

fn native_import_recovers_after_staged_failure(open: impl Fn(&Path) -> crate::AnyStore) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("native.store");
    let store = open(&path);
    let target = seed(&store, "target");
    let mut conflict_args = UpsertStateArgs {
        scope: StateScope::Workspace,
        slug: "conflict".into(),
        sensitivity: SensitivityPatch::Inherit,
        payload: StatePayload::Runtime(RuntimeEntry {
            value: json!("base"),
            merge_mode: MergeMode::Conflict,
        }),
        at: At::from_unix_millis(1),
        by: "local".into(),
    };
    let conflicting_entry = store.upsert_state(conflict_args.clone()).unwrap();
    let common = store
        .state_revisions(&conflicting_entry.id)
        .unwrap()
        .pop()
        .unwrap();
    conflict_args.payload = StatePayload::Runtime(RuntimeEntry {
        value: json!("local"),
        merge_mode: MergeMode::Conflict,
    });
    let local_head = store.upsert_state(conflict_args).unwrap().head_revision;
    let mut conflicting = later_revision(&common);
    conflicting.payload = StatePayload::Runtime(RuntimeEntry {
        value: json!("remote"),
        merge_mode: MergeMode::Conflict,
    });
    seed_large_native_history(&store);
    let local_alias = seed(&store, "alias");
    let remote_alias = seed(&FerroStore::in_memory(), "alias");
    let next = later_revision(&target);
    let mut invalid = later_revision(&next);
    invalid
        .parent_revisions
        .push(fl_core::ids::RevisionId(crate::mint().unwrap()));
    let original_entries = store.list_state(None, None).unwrap();
    let original_revisions = store.state_revisions_after(0).unwrap();
    assert!(serde_json::to_vec(&original_revisions).unwrap().len() > MAX_FRAME_BYTES as usize);
    let last_sequence = original_revisions.last().unwrap().0;

    // Both preceding imports stage records, the alias, revision IDs and head updates
    // before validation detects the missing parent in the third revision.
    let mut valid = vec![remote_alias.clone(), next.clone(), conflicting.clone()];
    let error = store
        .import_state_revisions(
            &[valid[0].clone(), valid[1].clone(), invalid],
            At::from_unix_millis(4),
        )
        .unwrap_err();
    assert!(
        matches!(error, StoreError::InvalidState(ref message) if message.contains("unknown parent")),
        "{error}"
    );
    drop(store);

    let store = open(&path);
    assert!(store.list_state(None, None).unwrap() == original_entries);
    assert!(store.state_revisions_after(0).unwrap() == original_revisions);
    assert!(store.list_conflicts().unwrap().is_empty());
    let unowned = store.get_state(&remote_alias.entry_id);
    assert!(
        matches!(unowned, Err(StoreError::NotOwned { ref id, .. }) if id == remote_alias.entry_id.iri()),
        "{unowned:?}"
    );
    assert_eq!(
        store.get_state(&local_alias.entry_id).unwrap().unwrap().id,
        local_alias.entry_id
    );

    store
        .import_state_revisions(&valid, At::from_unix_millis(4))
        .unwrap();
    assert_eq!(
        store
            .get_state(&target.entry_id)
            .unwrap()
            .unwrap()
            .head_revision,
        next.revision_id
    );
    assert_eq!(
        store.get_state(&local_alias.entry_id).unwrap().unwrap().id,
        remote_alias.entry_id
    );
    let conflicts = store.list_conflicts().unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].entry_id, conflicting_entry.id);
    assert_eq!(conflicts[0].local_head, local_head);
    assert_eq!(conflicts[0].remote_head, conflicting.revision_id);
    assert_eq!(
        store
            .get_state(&conflicting_entry.id)
            .unwrap()
            .unwrap()
            .head_revision,
        local_head
    );
    let appended = store.state_revisions_after(last_sequence).unwrap();
    assert_eq!(appended[0], (last_sequence + 1, remote_alias));
    for revision in &valid {
        assert_eq!(
            appended.iter().filter(|(_, row)| row == revision).count(),
            1
        );
    }
    store
        .import_state_revisions(&valid, At::from_unix_millis(5))
        .unwrap();
    assert_eq!(
        store.state_revisions_after(last_sequence).unwrap(),
        appended
    );

    valid[1].by = "tampered replay".into();
    assert!(matches!(
        store.import_state_revisions(&valid, At::from_unix_millis(5)),
        Err(StoreError::Tampered { .. })
    ));
    assert_eq!(
        store.state_revisions_after(last_sequence).unwrap(),
        appended
    );
}

#[test]
fn state_import_disk_ferro_recovers_after_staged_failure() {
    native_import_recovers_after_staged_failure(|path| FerroStore::open(path).unwrap().into());
}

#[test]
fn state_import_disk_redb_recovers_after_staged_failure() {
    native_import_recovers_after_staged_failure(|path| {
        crate::RedbStore::open(path).unwrap().into()
    });
}

#[test]
fn state_import_reconciles_connection_loss_before_and_after_commit() {
    for send_commit in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.fls");
        let socket = dir.path().join("owner.sock");
        let store = FerroStore::open(&path).unwrap();
        let target = seed(&store, "target");
        let local_alias = seed(&store, "alias");
        let remote_alias = seed(&FerroStore::in_memory(), "alias");
        add_unrelated_history(&store);
        let incoming = [remote_alias.clone(), later_revision(&target)];
        let original_entries = store.list_state(None, None).unwrap();
        let counter = store
            .get_doc(doc::META, doc::NEXT_STATE_REV)
            .unwrap()
            .unwrap();
        let server = FerroStoreServer::bind_unix(&socket, store).unwrap();

        let result = with_peer(
            dir.path(),
            |wire| {
                let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
                let mut page_seen = false;
                loop {
                    let Incoming::Value(request) =
                        wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                    else {
                        panic!("expected an import request");
                    };
                    let method = request["method"].as_str().unwrap();
                    let params = &request["params"];
                    match method {
                        "commit_txn" => {
                            assert!(page_seen);
                            if send_commit {
                                let commit = upstream.call(method, params.clone()).unwrap();
                                assert_eq!(commit["committed"], true);
                            }
                            // Stop forwarding before returning a reply to the writer.
                            break;
                        }
                        "txn_read" => {
                            page_seen |= params["read"]["p"] == IMPORT_PAGE;
                            reply(
                                wire,
                                &request,
                                upstream.call(method, params.clone()).unwrap(),
                            );
                        }
                        _ => panic!("unexpected import request: {method}"),
                    }
                }
            },
            |client| client.import_state_revisions(&incoming, At::from_unix_millis(4)),
        );
        assert!(result.is_err(), "the import client did not receive a reply");
        drop(server);

        let reopened = FerroStore::open(&path).unwrap();
        let expected_counter = counter.as_u64().unwrap();
        if send_commit {
            assert!(
                reopened
                    .get_doc(doc::META, doc::NEXT_STATE_REV)
                    .unwrap()
                    .unwrap()
                    .as_u64()
                    .unwrap()
                    > expected_counter
            );
        } else {
            assert_eq!(
                reopened.get_doc(doc::META, doc::NEXT_STATE_REV).unwrap(),
                Some(counter)
            );
            assert_eq!(reopened.list_state(None, None).unwrap(), original_entries);
            let unowned = reopened.get_state(&remote_alias.entry_id);
            assert!(
                matches!(unowned, Err(StoreError::NotOwned { ref id, .. }) if id == remote_alias.entry_id.iri()),
                "{unowned:?}"
            );
        }
        for revision in &incoming {
            let sequence = reopened
                .get_doc(doc::STATE_REVISION_IDS, revision.revision_id.as_str())
                .unwrap();
            if send_commit {
                let key = sequence.unwrap().as_u64().unwrap().to_string();
                assert_eq!(
                    reopened.get_doc(doc::STATE_REVISIONS, &key).unwrap(),
                    Some(json!(revision))
                );
            } else {
                assert!(sequence.is_none());
            }
        }
        let persisted = reopened.state_revisions_after(0).unwrap();
        reopened
            .import_state_revisions(&incoming, At::from_unix_millis(5))
            .unwrap();
        let recovered = reopened.state_revisions_after(0).unwrap();
        if send_commit {
            assert!(recovered == persisted);
        } else {
            assert!(recovered.len() > persisted.len());
        }
        reopened
            .import_state_revisions(&incoming, At::from_unix_millis(6))
            .unwrap();
        assert!(reopened.state_revisions_after(0).unwrap() == recovered);
        assert_eq!(
            reopened
                .get_state(&local_alias.entry_id)
                .unwrap()
                .unwrap()
                .id,
            remote_alias.entry_id
        );
        assert_eq!(
            reopened
                .get_state(&target.entry_id)
                .unwrap()
                .unwrap()
                .head_revision,
            incoming[1].revision_id
        );
    }
}

#[test]
fn state_import_refuses_an_oversized_commit_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("owner.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let mut incoming = later_revision(&target);
    // The same author is encoded in both the revision row and the updated entry.
    incoming.by = "x".repeat(MAX_FRAME_BYTES as usize / 2);
    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();
    let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
    let error = client
        .import_state_revisions(std::slice::from_ref(&incoming), At::from_unix_millis(4))
        .unwrap_err();
    assert!(error.to_string().contains("frame"), "{error}");
    let owner = server.store();
    assert_eq!(
        owner.get_doc(doc::META, doc::NEXT_STATE_REV).unwrap(),
        Some(json!(1))
    );
    assert!(
        owner
            .get_doc(doc::STATE_REVISION_IDS, incoming.revision_id.as_str())
            .unwrap()
            .is_none()
    );
    assert_eq!(owner.state_revisions(&target.entry_id).unwrap(), [target]);

    incoming.by = "now fits".into();
    client
        .import_state_revisions(std::slice::from_ref(&incoming), At::from_unix_millis(4))
        .unwrap();
    assert_eq!(
        owner
            .get_doc(doc::STATE_REVISION_IDS, incoming.revision_id.as_str())
            .unwrap(),
        Some(json!(2))
    );
}

#[test]
fn state_import_never_falls_back_after_accepting_a_page() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("owner.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let outside = seed(&store, "unrelated");
    let incoming = later_revision(&target);
    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();

    let wrong_key = json!({"rows":[["invalid",target]], "complete":true});
    let repeated_key = json!({"rows":[["1",target]], "complete":true});
    let wrong_lineage = json!({"rows":[["2",outside]], "complete":true});
    let empty_incomplete = json!({"rows":[], "complete":false});
    let missing_complete = json!({"rows":[]});
    let unknown_field = json!({"rows":[], "complete":true, "next_after":"2"});
    for (last_reply, next_lineage, expected) in [
        (None, false, LEGACY_IMPORT_PAGE_ERROR),
        (None, true, LEGACY_IMPORT_PAGE_ERROR),
        (Some(wrong_key), false, "is not a u64"),
        (Some(repeated_key), false, "out of order"),
        (Some(wrong_lineage), false, "outside the requested filter"),
        (Some(empty_incomplete), false, "invalid row count"),
        (Some(missing_complete), false, "missing field"),
        (Some(unknown_field), false, "unknown field"),
    ] {
        let mut revisions = vec![incoming.clone()];
        if next_lineage {
            revisions.push(later_revision(&outside));
        }
        let error = with_peer(
            dir.path(),
            |wire| {
                let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
                let mut pages = 0;
                loop {
                    let Incoming::Value(request) =
                        wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                    else {
                        panic!("expected an import request");
                    };
                    let method = request["method"].as_str().unwrap();
                    let params = &request["params"];
                    if method == "close_session" {
                        assert_eq!(pages, 2, "the second page was never attempted");
                        break;
                    }
                    assert_eq!(method, "txn_read");
                    assert_ne!(
                        params["read"],
                        json!({"p":"scan", "collection":doc::STATE_REVISIONS}),
                        "fell back after accepting a page"
                    );
                    if params["read"]["p"] != IMPORT_PAGE {
                        reply(
                            wire,
                            &request,
                            upstream.call(method, params.clone()).unwrap(),
                        );
                        continue;
                    }

                    pages += 1;
                    if pages == 1 {
                        let mut result = upstream.call(method, params.clone()).unwrap();
                        assert_eq!(result["result"]["complete"], true);
                        if !next_lineage {
                            result["result"]["complete"] = json!(false);
                        }
                        reply(wire, &request, result);
                    } else {
                        let after = if next_lineage {
                            Value::Null
                        } else {
                            json!("1")
                        };
                        assert_eq!(params["read"]["after"], after);
                        if let Some(last_reply) = &last_reply {
                            reply(
                                wire,
                                &request,
                                json!({"result":last_reply, "hash":"a".repeat(64)}),
                            );
                        } else {
                            reject(wire, &request, LEGACY_IMPORT_PAGE_ERROR);
                        }
                    }
                }
            },
            |client| client.import_state_revisions(&revisions, At::from_unix_millis(4)),
        )
        .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    }
    assert_eq!(
        server.store().state_revisions(&target.entry_id).unwrap(),
        [target]
    );
    assert_eq!(
        server
            .store()
            .get_doc(doc::META, doc::NEXT_STATE_REV)
            .unwrap(),
        Some(json!(2))
    );
}

#[test]
fn state_import_legacy_overflow_refuses_on_the_original_pin() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("owner.sock");
    let store = FerroStore::in_memory();
    let target = seed(&store, "target");
    let incoming = later_revision(&target);
    add_unrelated_history(&store);
    let server = FerroStoreServer::bind_unix(&socket, store).unwrap();

    let error = with_peer(
        dir.path(),
        |wire| {
            let upstream = connect_unix(socket.to_str().unwrap()).unwrap();
            let mut pin = Value::Null;
            let mut legacy_scan = false;
            loop {
                let Incoming::Value(request) = wire.read_value(MAX_FRAME_BYTES as usize).unwrap()
                else {
                    panic!("expected an import request");
                };
                let method = request["method"].as_str().unwrap();
                let params = &request["params"];
                if method == "close_session" {
                    assert!(legacy_scan);
                    assert_eq!(params["session"], pin);
                    break;
                }
                assert_eq!(method, "txn_read");
                if params["read"]["p"] == IMPORT_SLOT {
                    assert!(pin.is_u64());
                    assert_eq!(params["session"], pin);
                    reject(wire, &request, LEGACY_IMPORT_SLOT_ERROR);
                    continue;
                }
                if params["read"]["p"] == "scan"
                    && params["read"]["collection"] == doc::STATE_REVISIONS
                {
                    assert_eq!(params["session"], pin);
                    let error = upstream.call(method, params.clone()).unwrap_err();
                    legacy_scan = true;
                    let StoreError::Backend(message) = error else {
                        panic!("expected a scan backend error: {error}");
                    };
                    reject(wire, &request, &message);
                    continue;
                }
                let result = upstream.call(method, params.clone()).unwrap();
                if pin.is_null() {
                    pin = result["session"].clone();
                }
                reply(wire, &request, result);
            }
        },
        |client| {
            client.import_state_revisions(std::slice::from_ref(&incoming), At::from_unix_millis(4))
        },
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("State import history exceeds the legacy server's 16 MiB frame limit"),
        "{error}"
    );
    assert_eq!(
        server.store().state_revisions(&target.entry_id).unwrap(),
        [target]
    );
    assert_eq!(
        server
            .store()
            .get_doc(doc::META, doc::NEXT_STATE_REV)
            .unwrap(),
        Some(json!(2))
    );
}
