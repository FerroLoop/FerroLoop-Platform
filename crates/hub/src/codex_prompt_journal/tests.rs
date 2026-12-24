use super::*;
use crate::api::HttpRequest;
use crate::{TMUX_ENV_LOCK, handle_http_request};
use serde_json::{Value, json};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use tempfile::TempDir;

const THREAD: &str = "73000000-0000-4000-8000-000000000007";
const OTHER: &str = "73000000-0000-4000-8000-000000000008";
const OWNER: &str = "owner-tok-secret";
const PROMPT: &str = "sensitive journal fixture input";
const OBSERVER: &str = "/api/v1/doctor/prompt-queue";

fn private_dir() -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn state(tmp: &TempDir) -> HubState {
    crate::tests::test_hub_state_at(tmp, tmp.path(), tmp.path())
}

fn journal(state: &HubState) -> Journal {
    Journal::open(&state.config.store_path, true)
        .unwrap()
        .unwrap()
}

fn install_route(state: &HubState, thread_id: &str, generation: Uuid) {
    let path = state.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert_explicit_with_meta(
        "seat",
        VendorRoute::codex(thread_id.into(), state.config.home_override.clone()),
        stamp::now(),
        Some("codex:seat".into()),
        Some(generation.to_string()),
        false,
    );
    table.save(Some(&path)).unwrap();
}

fn post(state: &HubState, thread_id: &str, send_now: bool, attach: bool) -> Value {
    let mut payload = json!({"prompt": PROMPT, "send_now": send_now});
    if attach {
        payload["attachments"] = json!([{"name":"evidence.txt", "data_base64":"aGVsbG8="}]);
    }
    handle_http_request(
        state,
        &HttpRequest::new("POST", format!("/api/v1/sessions/{thread_id}/prompt"))
            .with_header("Authorization", format!("Bearer {OWNER}"))
            .with_json_body(&payload),
    )
    .json_value()
    .unwrap()
}

fn observe_http(state: &HubState, token: &str) -> crate::api::HttpResponse {
    handle_http_request(
        state,
        &HttpRequest::new("GET", OBSERVER).with_header("Authorization", format!("Bearer {token}")),
    )
}

struct RestoreEnv(&'static str, Option<std::ffi::OsString>);

impl RestoreEnv {
    // The caller holds TMUX_ENV_LOCK for the lifetime of this override.
    fn set(key: &'static str, value: &Path) -> Self {
        let previous = std::env::var_os(key);
        unsafe { std::env::set_var(key, value) };
        Self(key, previous)
    }
}

impl Drop for RestoreEnv {
    fn drop(&mut self) {
        unsafe {
            match &self.1 {
                Some(value) => std::env::set_var(self.0, value),
                None => std::env::remove_var(self.0),
            }
        }
    }
}

#[test]
fn queue_child_sees_commit_before_write_and_lost_outcome_survives_reopening() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let live = state(&tmp);
    install_route(&live, THREAD, Uuid::now_v7());
    let journal_file = journal_path(&live.config.store_path).unwrap().join(JOURNAL);
    let native = tmp.path().join("native-attempts");
    let binary = tmp.path().join("codex");
    fs::write(
        &binary,
        format!(
            "#!/bin/sh\nset -eu\n/usr/bin/cp '{}' '{}/seen'\nprintf '%s\\n' \"$3\" >> '{}'\nexit 9\n",
            journal_file.display(), tmp.path().display(), native.display()
        ),
    ).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let _bin = RestoreEnv::set("FL_WIRE_CODEX_BIN", &binary);

    let result = post(&live, THREAD, false, true);
    assert_eq!(result["delivery_stage"], "unconfirmed", "{result}");
    let before = observe_http(&live, OWNER).json_value().unwrap();
    let row = &before["codex_direct_journal"]["pending"][0];
    assert_eq!(row["status"], "unresolved");
    assert_eq!(row["thread_id"], THREAD);
    let bytes = fs::read_to_string(tmp.path().join("seen")).unwrap();
    let at_write: Value = serde_json::from_str(&bytes).unwrap();
    assert_eq!(at_write["pending"][0], *row);
    assert!(!bytes.contains(PROMPT));
    assert!(!bytes.contains("evidence.txt"));
    assert!(!bytes.contains(tmp.path().to_str().unwrap()));
    assert_eq!(fs::read_to_string(&native).unwrap(), format!("{THREAD}\n"));
    assert_eq!(observe_http(&live, "peer-tok-secret").status, 403);
    let attachment = result["attachments"][0]["path"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(fs::read(attachment).unwrap(), b"hello");

    drop(live);
    let reopened = state(&tmp);
    let after = observe_http(&reopened, OWNER).json_value().unwrap();
    assert_ne!(after["queue_epoch"], before["queue_epoch"]);
    assert_eq!(
        after["codex_direct_journal"],
        before["codex_direct_journal"]
    );
    assert_eq!(after["unconfirmed_dispatches"][0]["id"], row["attempt_id"]);
    assert_eq!(after["unconfirmed_dispatches"][0]["session_id"], THREAD);
    assert_eq!(after["queue"], json!([]));
    crate::api::drain_ready_session_queues(&reopened);
    assert_eq!(fs::read_to_string(&native).unwrap(), format!("{THREAD}\n"));
    for now in [false, true] {
        let refused = post(&reopened, THREAD, now, false);
        assert_eq!(refused["delivery_stage"], "refused", "{refused}");
        assert_eq!(refused["refusal_reason"], "codex_delivery_pending");
    }
    assert_eq!(fs::read_to_string(&native).unwrap(), format!("{THREAD}\n"));

    install_route(&reopened, OTHER, Uuid::now_v7());
    fs::write(&binary, "#!/bin/sh\nexit 0\n").unwrap();
    let accepted = post(&reopened, OTHER, false, false);
    assert_eq!(accepted["delivery_stage"], "vendor_queued", "{accepted}");
    let after_success = observe_http(&state(&tmp), OWNER).json_value().unwrap();
    assert_eq!(
        after_success["codex_direct_journal"],
        after["codex_direct_journal"]
    );
}

#[test]
fn send_now_refuses_same_native_id_when_generation_changes() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let replacement = hub.clone();
    crate::api::before_next_prompt_dispatch(move || {
        install_route(&replacement, THREAD, Uuid::now_v7())
    });
    let socket = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    let response = post(&hub, THREAD, true, false);
    assert_eq!(response["delivery_stage"], "refused", "{response}");
    assert_eq!(response["failure_stage"], "Route");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(observe(&hub).unwrap().is_none());
}

#[test]
fn queued_send_now_refuses_replacement_of_its_admitted_codex_generation() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    hub.mark_session_in_flight_from_turns(THREAD, &[]);
    let admission = post(&hub, THREAD, false, false);
    let item = admission["queue"][0]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{admission}"));
    install_route(&hub, THREAD, Uuid::now_v7());
    let socket = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);

    let response = handle_http_request(
        &hub,
        &HttpRequest::new(
            "POST",
            format!("/api/v1/sessions/{THREAD}/queue/{item}/send-now"),
        )
        .with_header("Authorization", format!("Bearer {OWNER}"))
        .with_json_body(&json!({})),
    )
    .json_value()
    .unwrap();
    assert_eq!(response["delivery_stage"], "refused", "{response}");
    assert_eq!(response["refusal_reason"], "InvalidResponse", "{response}");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(observe(&hub).unwrap().is_none());
}

#[test]
fn drain_does_not_bind_an_old_draft_to_a_new_codex_route_or_mark_it_in_flight() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let (item, _) = hub.enqueue_session_prompt(
        THREAD,
        Some("seat".into()),
        PROMPT.into(),
        PROMPT.into(),
        "ferris".into(),
        Vec::new(),
    );
    install_route(&hub, THREAD, Uuid::now_v7());
    let binary = tmp.path().join("queue");
    let writes = tmp.path().join("native-writes");
    fs::write(
        &binary,
        format!("#!/bin/sh\ntouch '{}'\n", writes.display()),
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let _bin = RestoreEnv::set("FL_WIRE_CODEX_BIN", &binary);

    crate::api::drain_ready_session_queues(&hub);
    let rows = hub.session_queue(THREAD);
    assert_eq!(rows[0].id, item.id);
    assert_eq!(rows[0].delivery_state, crate::QueuedDeliveryState::Refused);
    assert!(
        !hub.prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .contains_key(THREAD)
    );
    assert!(!writes.exists());
    assert!(observe(&hub).unwrap().is_none());
}

#[test]
fn missing_initialized_journal_is_unavailable_and_never_recreated() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let opened = journal(&hub);
    opened.stage(THREAD, "a".repeat(64)).unwrap();
    let path = opened.path.join(JOURNAL);
    fs::remove_file(&path).unwrap();
    drop(opened);

    assert!(observe(&hub).is_err());
    assert!(matches!(
        journal(&hub).stage(THREAD, "a".repeat(64)),
        Err(Refusal::Unavailable)
    ));
    assert!(!path.exists());
}

#[test]
fn journal_unavailability_refuses_before_vendor_and_cleans_unsubmitted_attachments() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let opened = journal(&hub);
    let journal_file = opened.path.join(JOURNAL);
    let unrelated = tmp.path().join("keep");
    fs::write(&unrelated, b"unrelated").unwrap();
    fs::remove_file(&journal_file).unwrap();
    symlink(&unrelated, &journal_file).unwrap();
    drop(opened);
    let socket = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);

    let response = post(&hub, THREAD, true, true);
    assert_eq!(response["delivery_stage"], "refused", "{response}");
    assert_eq!(response["refusal_reason"], "codex_journal_unavailable");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let path = response["attachments"][0]["path"].as_str().unwrap();
    assert!(!Path::new(path).exists());
    assert_eq!(fs::read(unrelated).unwrap(), b"unrelated");
    assert!(journal_file.symlink_metadata().unwrap().is_symlink());
    let observed = observe_http(&hub, OWNER).json_value().unwrap();
    assert_eq!(observed["codex_direct_journal_available"], false);
}

#[test]
fn journal_bounds_and_idempotent_settlement_preserve_a_new_attempt() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let journal = journal(&hub);
    let registration = "a".repeat(64);
    let first = journal.stage(THREAD, registration.clone()).unwrap();
    let hub_id = journal.snapshot().unwrap().unwrap().hub_id;
    let mode = |name| fs::metadata(journal.path.join(name)).unwrap().mode() & 0o777;
    assert_eq!(mode(JOURNAL), 0o600);
    assert_eq!(mode("journal.lock"), 0o600);
    assert_eq!(mode(""), 0o700);
    assert!(matches!(
        journal.stage(THREAD, "b".repeat(64)),
        Err(Refusal::Pending)
    ));

    journal.settle(&first).unwrap();
    let second = journal.stage(THREAD, registration).unwrap();
    assert_ne!(first.attempt_id, second.attempt_id);
    journal.settle(&first).unwrap();
    let mut snapshot = journal.snapshot().unwrap().unwrap();
    assert_eq!(snapshot.hub_id, hub_id);
    assert_eq!(snapshot.pending[0].attempt_id, second.attempt_id);
    for index in 1..MAX_PENDING {
        let mut intent = second.clone();
        intent.attempt_id = Uuid::now_v7();
        intent.thread_id = format!("native-{index}");
        snapshot.pending.push(intent);
    }
    journal.write(JOURNAL, &snapshot).unwrap();
    assert!(matches!(
        journal.stage(OTHER, "c".repeat(64)),
        Err(Refusal::Unavailable)
    ));
    assert_eq!(
        journal.snapshot().unwrap().unwrap().pending.len(),
        MAX_PENDING
    );
}

#[test]
fn interrupted_settlement_retains_fence_and_unknown_versions_are_not_overwritten() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let opened = journal(&hub);
    let registration = "a".repeat(64);
    let first = opened.stage(THREAD, registration.clone()).unwrap();
    let mut candidate = opened.snapshot().unwrap().unwrap();
    opened.write(BEFORE_SETTLE, &candidate).unwrap();
    candidate.pending.clear();
    opened.write(JOURNAL, &candidate).unwrap();
    drop(opened);

    let reopened = journal(&hub);
    assert_eq!(
        reopened.snapshot().unwrap().unwrap().pending[0].attempt_id,
        first.attempt_id
    );
    assert!(matches!(
        reopened.stage(THREAD, registration.clone()),
        Err(Refusal::Pending)
    ));
    reopened.stage(OTHER, registration.clone()).unwrap();
    assert_eq!(reopened.snapshot().unwrap().unwrap().pending.len(), 2);

    let mut future = reopened.snapshot().unwrap().unwrap();
    future.version += 1;
    reopened.write(JOURNAL, &future).unwrap();
    let path = reopened.path.join(JOURNAL);
    let before = fs::read(&path).unwrap();
    assert!(reopened.snapshot().is_err());
    assert!(matches!(
        reopened.stage(OTHER, registration),
        Err(Refusal::Unavailable)
    ));
    assert_eq!(fs::read(path).unwrap(), before);
}
