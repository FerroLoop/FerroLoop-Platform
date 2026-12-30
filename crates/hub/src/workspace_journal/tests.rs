use super::*;
use crate::lifecycle::LifecycleError;
use crate::{
    TMUX_ENV_LOCK,
    api::{
        self, HttpRequest,
        prompt_delivery::{
            AFTER_DISPATCH_LIFECYCLE, DispatchError, Refusal, admit_control, capture, dispatch,
            lifecycle_authorizes,
        },
    },
    handle_http_request, lifecycle,
};
use fl_core::{AgentRegistry, AgentRole, RegisterAgentArgs, StateConcern, StateScope, StateStore};
use fl_wire::{
    dispatcher::OperatorPromptIntent,
    identity::{RouteTable, VendorRoute},
};
use serde_json::{Value, json};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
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

fn served_observer_fixture(tmp: &TempDir) -> (HubState, PathBuf, PathBuf, UnixListener) {
    let mut hub = state(tmp);
    hub.store_backend = Some(fl_store::BackendKind::Ferro);
    let workspace = Workspace::from_hub(&hub).unwrap();
    let physical = workspace.physical.clone();
    File::create(&physical).unwrap();
    let physical = physical.canonicalize().unwrap();
    let socket = workspace.served_socket().unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let endpoint = StoreEndpoint::read(&socket).unwrap().unwrap();
    let path = authority_path(&workspace.logical).unwrap();
    initialize_authority(&workspace, path.clone(), &|| {
        workspace.resolve_owner_with(|| Ok(Some((physical.clone(), endpoint.path.clone()))))
    })
    .unwrap();

    (hub, physical, path, listener)
}

#[test]
fn observer_releases_journal_locks_for_lookup_and_skips_it_when_degraded() {
    let tmp = private_dir();
    let (hub, physical, path, _listener) = served_observer_fixture(&tmp);
    let available = observe_with(&hub, |_, _| {
        let (authority, _) = PrivateDirectory::open(path.clone(), false)?.unwrap();
        let files = authority.child(JOURNAL_DIR, false)?;
        authority.directory.try_lock()?;
        files.directory.try_lock()?;
        Ok(physical.clone())
    });
    assert!(available.available);
    let snapshot = available.snapshot.unwrap();
    assert!(snapshot.pending.is_empty());

    fs::remove_file(journal_path(&hub).unwrap().join(JOURNAL.to_str().unwrap())).unwrap();
    let degraded = observe_with(&hub, |_, _| {
        panic!("missing primary must skip Store lookup")
    });
    assert!(!degraded.available);
    assert!(degraded.snapshot.unwrap() == snapshot);
}

#[test]
fn observer_returns_saved_intent_without_lookup_when_binding_is_missing() {
    let tmp = private_dir();
    let (hub, physical, path, _listener) = served_observer_fixture(&tmp);
    let journal = lock_workspace_journal(&Workspace::from_hub(&hub).unwrap(), LockMode::Exclusive)
        .unwrap()
        .unwrap();
    let intent = journal.stage(THREAD, "a".repeat(64)).unwrap();
    drop(journal);
    fs::remove_file(
        path.join(BINDING_DIR.to_str().unwrap())
            .join(BINDING.to_str().unwrap()),
    )
    .unwrap();

    let mut lookups = 0;
    let observed = observe_with(&hub, |_, _| {
        lookups += 1;
        Ok(physical)
    });
    assert!(!observed.available);
    assert_eq!(
        observed.snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
    assert_eq!(lookups, 0);
}

#[test]
fn dispatch_owner_consistency_checks_typed_owner_results() {
    let tmp = private_dir();
    let path = tmp.path().join("owner.fls");
    File::create(&path).unwrap();
    let file = existing_store_file(&path).unwrap().unwrap();
    let owner = || StoreOwner {
        path: file.path.clone(),
        file_identity: Some(file.identity),
        literal: path.clone(),
        ferro_spelling: path.clone(),
        configured: Some(file.path.clone()),
        endpoint: None,
    };

    assert!(require_same_owner(&file, Ok(owner())).is_ok());
    assert!(require_same_owner(&file, Err(io::Error::other("owner unavailable"))).is_err());
    assert!(
        require_same_owner(
            &file,
            Ok(StoreOwner {
                file_identity: None,
                ..owner()
            })
        )
        .is_err()
    );
    assert!(
        require_same_owner(
            &file,
            Ok(StoreOwner {
                file_identity: Some((file.identity.0, file.identity.1.wrapping_add(1))),
                ..owner()
            })
        )
        .is_err()
    );
    assert!(
        require_same_owner(
            &file,
            Ok(StoreOwner {
                path: tmp.path().join("other.fls"),
                ..owner()
            })
        )
        .is_err()
    );
}

fn state(tmp: &TempDir) -> HubState {
    crate::tests::test_hub_state_at(tmp, tmp.path(), tmp.path())
}

fn journal_path(state: &HubState) -> io::Result<PathBuf> {
    let logical = Workspace::logical_path(&state.config.store_path)?;
    Ok(authority_path(&logical)?.join(JOURNAL_DIR.to_str().unwrap()))
}

fn journal(state: &HubState) -> Journal {
    open_workspace_journal(state).unwrap()
}

fn fixture_journal(path: &Path) -> (PrivateDirectory, Intent) {
    let (dir, created) = PrivateDirectory::open(path.into(), true).unwrap().unwrap();
    assert!(created);
    let mut snapshot = Snapshot::empty();
    let intent = Intent {
        attempt_id: Uuid::now_v7(),
        thread_id: THREAD.into(),
        registration_id: "a".repeat(64),
        staged_at_ms: stamp::now().unix_millis(),
        status: IntentStatus::Unresolved,
    };
    snapshot.pending.push(intent.clone());
    dir.write_json(JOURNAL, &snapshot).unwrap();
    dir.create_file(MARKER).unwrap().sync_all().unwrap();
    dir.directory.sync_all().unwrap();
    (dir, intent)
}

fn saved_checkpoint(journal: &Journal) -> Checkpoint {
    Checkpoint::read(&journal.authority).unwrap()
}

fn install_route(state: &HubState, thread_id: &str, generation: Uuid) {
    save_record(state, &hosted_record(thread_id, generation));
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

fn hosted_record(thread_id: &str, generation: Uuid) -> lifecycle::HostedSessionRecord {
    serde_json::from_value(json!({
        "session_id": "codex:seat",
        "persona": "seat",
        "project": "fixture",
        "role": "assistant",
        "vendor": "codex",
        "node_id": "local",
        "hosted": true,
        "status": lifecycle::STATUS_RUNNING,
        "restart_policy": "on-failure",
        "restart_count": 0,
        "hydration_dispatched": true,
        "hydration_generation": generation,
        "vendor_session_id": thread_id,
        "created_at_ms": 1,
        "updated_at_ms": 1,
    }))
    .unwrap()
}

fn save_record(state: &HubState, record: &lifecycle::HostedSessionRecord) {
    lifecycle::persist_hosted_session(&*state.open_store().unwrap(), record, "fixture").unwrap();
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

fn send_queued_now(state: &HubState, item: &str) -> Value {
    handle_http_request(
        state,
        &HttpRequest::new(
            "POST",
            format!("/api/v1/sessions/{THREAD}/queue/{item}/send-now"),
        )
        .with_header("Authorization", format!("Bearer {OWNER}"))
        .with_json_body(&json!({})),
    )
    .json_value()
    .unwrap()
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

fn serve_queue_add(listener: UnixListener, thread: &str, add: impl FnMut(&Value) -> Option<Value>) {
    let (stream, _) = listener.accept().unwrap();
    serve_queue_add_stream(stream, thread, add);
    listener.set_nonblocking(true).unwrap();
    assert_fixture_idle(&listener);
}

fn serve_queue_add_stream(
    stream: UnixStream,
    thread: &str,
    mut add: impl FnMut(&Value) -> Option<Value>,
) {
    let methods = crate::tests::serve_mock_codex_control(stream, |request| match request["method"]
        .as_str()
        .unwrap()
    {
        "initialize" => {
            assert_eq!(request["params"]["capabilities"]["experimentalApi"], true);
            Some(json!({"userAgent": "codex-cli/0.177.1"}))
        }
        "thread/read" => {
            assert_eq!(
                request["params"],
                json!({"threadId": thread, "includeTurns": false})
            );
            Some(
                json!({"thread": {"id": thread, "status": {"type": "idle"}, "canAcceptDirectInput": true}}),
            )
        }
        "thread/queue/add" => {
            assert_eq!(request["params"]["threadId"], thread);
            add(&request["params"])
        }
        method => panic!("unexpected native queue method: {method}"),
    });
    assert_eq!(
        methods,
        [
            "initialize",
            "initialized",
            "thread/read",
            "thread/queue/add"
        ]
    );
}

fn queue_listener(tmp: &TempDir) -> (RestoreEnv, UnixListener) {
    let socket = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let env = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    (env, listener)
}

fn post_with_queue_ack(
    hub: &HubState,
    listener: &UnixListener,
    thread: &'static str,
    calls: &Path,
) {
    use std::io::Write;

    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let peer = listener.try_clone().unwrap();
    peer.set_nonblocking(false).unwrap();
    let calls = calls.to_owned();
    let server = std::thread::spawn(move || {
        serve_queue_add(peer, thread, |params| {
            let mut calls = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&calls)
                .unwrap();
            writeln!(calls, "{thread}").unwrap();
            Some(crate::tests::codex_queue_add_ack(params))
        });
    });
    let result = post(hub, thread, false, false);
    assert_eq!(result["delivery_stage"], "vendor_queued", "{result}");
    server.join().unwrap();
}

fn record_vendor_calls(tmp: &TempDir) -> (RestoreEnv, PathBuf) {
    let calls = tmp.path().join("calls");
    let binary = tmp.path().join("codex");
    fs::write(
        &binary,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$3\" >> '{}'\n",
            calls.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    (RestoreEnv::set("FL_WIRE_CODEX_BIN", &binary), calls)
}

#[test]
fn unwritten_store_and_default_backend_alias_share_one_journal() {
    let tmp = private_dir();
    let mut hub = state(&tmp);
    let logical = &hub.config.store_path;
    let physical = logical.with_extension("fls");
    let resolve = |path: &Path| authority_path(&Workspace::logical_path(path).unwrap()).unwrap();
    let path = resolve(logical);
    assert_eq!(path, resolve(&physical));
    assert!(!logical.exists());
    assert!(!physical.exists());

    let opened = journal(&hub);
    let intent = opened.stage(THREAD, "a".repeat(64)).unwrap();
    drop(opened);
    assert!(
        !physical.exists(),
        "the journal may precede creation of the DB"
    );

    drop(fl_store::open_store(&physical).unwrap());
    assert_eq!(resolve(logical), path);
    assert_eq!(resolve(&physical), path);
    assert_eq!(
        observe(&hub).snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
    hub.config.store_path = physical;
    let observation = observe(&hub);
    assert!(observation.available);
    assert_eq!(
        observation.snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
    assert!(matches!(
        journal(&hub).stage(THREAD, "b".repeat(64)),
        Err(StageError::Pending)
    ));
}

#[test]
fn store_identity_refuses_unresolvable_or_unreadable_aliases() {
    let tmp = private_dir();
    let logical = tmp.path().join("store.redb");
    let physical = logical.with_extension("fls");
    let resolve =
        |path: &Path| Workspace::new(path, None, None).and_then(|workspace| workspace.owner());
    assert_eq!(
        Workspace::new(&logical, None, Some("invalid-backend"))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidInput
    );

    let dangling_parent = tmp.path().join("absent-parent");
    symlink(tmp.path().join("missing"), &dangling_parent).unwrap();
    assert!(resolve(&dangling_parent.join("store.fls")).is_err());
    symlink(tmp.path().join("missing.fls"), &physical).unwrap();
    assert!(
        resolve(&logical).is_err(),
        "selected backend leaf is dangling"
    );
    fs::remove_file(&physical).unwrap();

    symlink(&logical, &logical).unwrap();
    assert!(resolve(&logical).is_err(), "configured alias has a loop");
    fs::remove_file(&logical).unwrap();

    fs::write(&logical, b"legacy store").unwrap();
    assert!(
        resolve(&logical).is_err(),
        "a lone migration source may still be in use"
    );
    fs::remove_file(&logical).unwrap();
    fs::create_dir(&physical).unwrap();
    assert!(resolve(&logical).is_err(), "a DB must be a regular file");
    fs::remove_dir(&physical).unwrap();

    let linked = tmp.path().join("linked.fls");
    fs::write(&linked, b"hard-linked store").unwrap();
    fs::hard_link(&linked, &physical).unwrap();
    assert!(
        resolve(&logical).is_err(),
        "multiply linked Stores are ambiguous"
    );
    fs::remove_file(&physical).unwrap();

    let unreadable = tmp.path().join("private.fls");
    fs::write(&unreadable, b"private store").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    symlink(&unreadable, &physical).unwrap();
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(
            resolve(&logical).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}

#[test]
fn selected_store_ignores_unused_logical_leaf_but_checks_its_sidecar() {
    let tmp = private_dir();
    let logical = tmp.path().join("alias.redb");
    let physical = logical.with_extension("fls");
    let backing = tmp.path().join("backing.fls");
    drop(fl_store::FerroStore::open(&backing).unwrap());
    symlink(&backing, &physical).unwrap();
    symlink(tmp.path().join("missing.redb"), &logical).unwrap();

    let mut hub = state(&tmp);
    hub.config.store_path = logical.clone();
    hub.store_backend = Some(fl_store::BackendKind::Ferro);
    let workspace = Workspace::from_hub(&hub).unwrap();
    assert_eq!(
        workspace.owner().unwrap().path,
        backing.canonicalize().unwrap()
    );
    let journal = journal(&hub);
    let intent = journal.stage(THREAD, "a".repeat(64)).unwrap();
    drop(journal);

    fs::create_dir(sidecar_path(&logical).unwrap()).unwrap();
    assert!(
        open_workspace_journal(&hub).is_err(),
        "the old alias journal still conflicts"
    );
    assert_eq!(
        observe(&hub).snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
}

#[test]
fn attached_store_authenticates_for_admission_without_relocating_the_journal() {
    let tmp = private_dir();
    let mut hub = state(&tmp);
    hub.store_backend = Some(fl_store::BackendKind::Ferro);
    let physical = hub.config.store_path.with_extension("fls");
    drop(fl_store::FerroStore::open(&physical).unwrap());
    let relocated = tmp.path().join("relocated.fls");
    let custom = tmp.path().join("owner.sock");
    let socket = fl_store::default_socket_path_for_store(&physical);
    let mut server = fl_store::FerroStoreServer::bind_unix(
        &custom,
        fl_store::FerroStore::open(&relocated).unwrap(),
    )
    .unwrap();
    symlink(&custom, &socket).unwrap();

    let owner_path = relocated.canonicalize().unwrap();
    {
        let workspace = hub.open_store().unwrap();
        assert!(workspace.is_remote());
        assert_eq!(workspace.registry_path().unwrap(), owner_path);
    }
    let relocated_sidecar = sidecar_path(&owner_path).unwrap();
    let stale_sidecar = sidecar_path(&physical).unwrap();
    assert_ne!(journal_path(&hub).unwrap(), relocated_sidecar);
    assert!(observe(&hub).snapshot.is_none());

    let claimed = journal(&hub);
    let intent = claimed.stage(THREAD, "a".repeat(64)).unwrap();
    drop(claimed);
    assert_eq!(
        observe(&hub).snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
    assert!(!stale_sidecar.exists());

    fs::create_dir(&stale_sidecar).unwrap();
    assert!(
        open_workspace_journal(&hub).is_err(),
        "the old sidecar still conflicts"
    );
    fs::remove_dir(&stale_sidecar).unwrap();

    let moved = tmp.path().join("detached.fls");
    fs::rename(&relocated, &moved).unwrap();
    assert!(
        open_workspace_journal(&hub).is_err(),
        "the owner's file must still exist"
    );
    symlink(&moved, &relocated).unwrap();
    assert!(
        open_workspace_journal(&hub).is_err(),
        "the owner's path must not redirect"
    );
    fs::remove_file(&relocated).unwrap();
    fs::rename(&moved, &relocated).unwrap();
    server.shutdown().unwrap();
    assert!(
        open_workspace_journal(&hub).is_err(),
        "the configured endpoint is disconnected"
    );
    assert!(!stale_sidecar.exists());

    drop(UnixListener::bind(&custom).unwrap());
    assert!(!hub.open_store().unwrap().is_remote());
    assert!(
        open_workspace_journal(&hub).is_err(),
        "an endpoint refusing connections is stale"
    );
    assert!(!stale_sidecar.exists());
    fs::remove_file(&custom).unwrap();

    let _unbound =
        fl_store::FerroStoreServer::bind_unix(&custom, fl_store::FerroStore::in_memory()).unwrap();
    assert!(hub.open_store().unwrap().is_remote());
    assert!(
        open_workspace_journal(&hub).is_err(),
        "the owner must identify a workspace file"
    );
    assert!(!stale_sidecar.exists());
    assert!(!relocated_sidecar.exists());
    assert_eq!(
        observe(&hub).snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
}

#[test]
fn uncertain_attempt_survives_store_owner_rebind_and_hub_restart() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let live = state(&tmp);
    let config = live.config.clone();
    let socket = fl_store::default_socket_path_for_store(config.store_path.with_extension("fls"));
    let first = tmp.path().join("first.fls");
    let second = tmp.path().join("second.fls");
    let serve = |path: &Path| {
        fl_store::FerroStoreServer::bind_unix(&socket, fl_store::FerroStore::open(path).unwrap())
            .unwrap()
    };
    let mut original = serve(&first);
    let generation = Uuid::now_v7();
    install_route(&live, THREAD, generation);
    let writes = tmp.path().join("writes");
    let (_control, listener) = queue_listener(&tmp);
    let peer = listener.try_clone().unwrap();
    peer.set_nonblocking(false).unwrap();
    let queue_writes = writes.clone();
    let server = std::thread::spawn(move || {
        serve_queue_add(peer, THREAD, |_| {
            fs::write(&queue_writes, format!("{THREAD}\n")).unwrap();
            None
        });
    });
    let first_result = post(&live, THREAD, false, false);
    assert_eq!(
        first_result["delivery_stage"], "unconfirmed",
        "{first_result}"
    );
    server.join().unwrap();
    let before = observe(&live);
    assert!(before.available);
    let before = before.snapshot.unwrap();
    assert_eq!(before.pending.len(), 1);
    let first_journal = journal_path(&live).unwrap().join(JOURNAL.to_str().unwrap());
    let evidence = fs::read(&first_journal).unwrap();
    original.shutdown().unwrap();
    let mut replacement = serve(&second);
    assert_eq!(
        live.open_store().unwrap().registry_path().unwrap(),
        second.canonicalize().unwrap()
    );

    let unverified = post(&live, THREAD, true, false);
    assert_eq!(unverified["delivery_stage"], "refused", "{unverified}");
    assert_eq!(unverified["failure_stage"], "Route", "{unverified}");
    assert_eq!(fs::read(&first_journal).unwrap(), evidence);
    assert_fixture_idle(&listener);
    // Restore lifecycle authority on the replacement Store to exercise the
    // separate journal owner fence with the same route and generation.
    save_record(&live, &hosted_record(THREAD, generation));

    let assert_refused = |hub: &HubState| {
        let result = post(hub, THREAD, true, false);
        assert_eq!(result["delivery_stage"], "refused", "{result}");
        assert_eq!(result["refusal_reason"], "codex_journal_unavailable");
        let observed = observe_http(hub, OWNER).json_value().unwrap();
        assert_eq!(observed["codex_direct_journal_available"], false);
        assert_eq!(
            observed["codex_direct_journal"]["pending"][0]["attempt_id"],
            json!(before.pending[0].attempt_id)
        );
        assert!(!sidecar_path(&second).unwrap().exists());
        assert_eq!(fs::read(&first_journal).unwrap(), evidence);
        assert_eq!(fs::read_to_string(&writes).unwrap(), format!("{THREAD}\n"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    };
    assert_refused(&live);
    drop(live);
    let restarted = HubState::new(config);
    assert_refused(&restarted);

    replacement.shutdown().unwrap();
    let _restored = serve(&first);
    let after = observe(&restarted);
    assert!(after.available);
    let after = after.snapshot.unwrap();
    assert_eq!(after.hub_id, before.hub_id);
    assert_eq!(after.pending.len(), 1);
    assert_eq!(after.pending[0].attempt_id, before.pending[0].attempt_id);
    assert_eq!(
        post(&restarted, THREAD, true, false)["refusal_reason"],
        "codex_delivery_pending"
    );
    assert_eq!(fs::read_to_string(&writes).unwrap(), format!("{THREAD}\n"));
}

#[test]
fn reappearing_served_owner_cannot_admit_prompt_or_compact_checked_against_embedded_store() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let mut hub = state(&tmp);
    hub.store_backend = Some(fl_store::BackendKind::Ferro);
    let workspace = Workspace::from_hub(&hub).unwrap();
    let socket = workspace.served_socket().unwrap();
    let served_socket = tmp.path().join("owner.sock");
    let served_file = tmp.path().join("served.fls");
    let generation = Uuid::now_v7();
    install_route(&hub, THREAD, generation);

    let _server = fl_store::FerroStoreServer::bind_unix(
        &served_socket,
        fl_store::FerroStore::open(&served_file).unwrap(),
    )
    .unwrap();
    symlink(&served_socket, &socket).unwrap();
    save_record(&hub, &hosted_record(THREAD, generation));
    assert_eq!(
        hub.open_store().unwrap().registry_path().unwrap(),
        served_file
    );

    // With one authenticated owner, both native entry points can admit work.
    let calls = tmp.path().join("calls");
    {
        let (_control, listener) = queue_listener(&tmp);
        post_with_queue_ack(&hub, &listener, THREAD, &calls);
        assert_fixture_idle(&listener);
    }
    hub.clear_session_in_flight(THREAD);
    let control = tmp.path().join("compact.sock");
    let _control = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &control);
    assert_compact_under_shared_authority(CompactEntry::Direct, &hub, &control);
    assert_compact_under_shared_authority(CompactEntry::Bulk, &hub, &control);

    let recovery: lifecycle::HostedRespawnState = serde_json::from_value(json!({
        "handback": {
            "generation": generation,
            "predecessor": THREAD,
            "successor": OTHER,
            "successor_route": VendorRoute::codex(OTHER.into(), Some(tmp.path().into())),
            "assignment": format!("urn:uuid:{}", Uuid::now_v7()),
            "predecessor_route": VendorRoute::codex(THREAD.into(), Some(tmp.path().into())),
            "primary": hub.route_files().primary(),
        }
    }))
    .unwrap();
    lifecycle::save_hosted_respawn_state(
        &*hub.open_store().unwrap(),
        "codex:seat",
        &recovery,
        "fixture",
    )
    .unwrap();
    let authority = authority_path(&workspace.logical).unwrap();
    let witness = witness_path(&authority);
    let checkpoint = fs::read(&witness).unwrap();
    let listener = UnixListener::bind(&control).unwrap();
    listener.set_nonblocking(true).unwrap();

    let response = post(&hub, THREAD, false, false);
    assert_eq!(
        response["refusal_reason"], "route_registration_busy",
        "{response}"
    );
    assert_fixture_idle(&listener);

    for compact in [None, Some(CompactEntry::Direct), Some(CompactEntry::Bulk)] {
        fs::remove_file(&socket).unwrap();
        assert!(!hub.open_store().unwrap().is_remote());
        // Keep the original server and socket inode alive. Return its alias
        // immediately after the lifecycle read of the embedded running record.
        let (alias, endpoint) = (socket.clone(), served_socket.clone());
        AFTER_DISPATCH_LIFECYCLE.set(Some(Box::new(move || symlink(endpoint, alias).unwrap())));
        if let Some(entry) = compact {
            entry.assert_refused(entry.call(&hub));
        } else {
            let response = post(&hub, THREAD, false, false);
            assert_eq!(response["delivery_stage"], "refused", "{response}");
            assert_eq!(
                response["refusal_reason"], "codex_journal_unavailable",
                "{response}"
            );
        }
        assert_fixture_idle(&listener);
        assert!(AFTER_DISPATCH_LIFECYCLE.take().is_none());
        let store = hub.open_store().unwrap();
        assert_eq!(store.registry_path().unwrap(), served_file);
        assert_eq!(
            lifecycle::load_hosted_respawn_state(&*store, "codex:seat").unwrap(),
            recovery
        );
        assert!(matches!(
            lifecycle::reject_pending_handback(&*store, "seat"),
            Err(LifecycleError::Conflict(_))
        ));
        assert_eq!(fs::read(&witness).unwrap(), checkpoint);
    }
}

#[test]
fn relocated_owner_refuses_both_known_unbound_legacy_sidecars() {
    for use_canonical in [false, true] {
        let tmp = private_dir();
        let mut hub = state(&tmp);
        let physical = hub.config.store_path.with_extension("fls");
        let configured = tmp.path().join("configured.fls");
        drop(fl_store::FerroStore::open(&configured).unwrap());
        symlink(&configured, &physical).unwrap();
        let relocated = tmp.path().join("relocated.fls");
        let _server = fl_store::FerroStoreServer::bind_unix(
            fl_store::default_socket_path_for_store(&physical),
            fl_store::FerroStore::open(&relocated).unwrap(),
        )
        .unwrap();
        hub.store_backend = Some(fl_store::BackendKind::Ferro);

        let prior = sidecar_path(if use_canonical {
            &configured
        } else {
            &hub.config.store_path
        })
        .unwrap();
        fixture_journal(&prior);
        let file = prior.join(JOURNAL.to_str().unwrap());
        let evidence = fs::read(&file).unwrap();
        assert!(!observe(&hub).available);
        assert!(open_workspace_journal(&hub).is_err());
        assert_eq!(fs::read(file).unwrap(), evidence);
        assert!(!sidecar_path(&relocated).unwrap().exists());
    }
}

#[test]
fn workspace_authority_refuses_literal_physical_sidecar_after_owner_moves() {
    let tmp = private_dir();
    let mut hub = state(&tmp);
    hub.config.store_path = tmp.path().join("workspace.db");
    hub.store_backend = Some(fl_store::BackendKind::Ferro);
    let physical = hub.config.store_path.with_extension("fls");
    let recovered = tmp.path().join("recovered.fls");
    let socket = fl_store::default_socket_path_for_store(&physical);
    let serve = |path: &Path| {
        fl_store::FerroStoreServer::bind_unix(&socket, fl_store::FerroStore::open(path).unwrap())
            .unwrap()
    };

    // A preview could leave the journal at the literal physical name while
    // the owner was there. The .db spelling derives a different sidecar.
    let prior = sidecar_path(&physical).unwrap();
    assert_ne!(prior, sidecar_path(&hub.config.store_path).unwrap());
    fixture_journal(&prior);
    let evidence = prior.join(JOURNAL.to_str().unwrap());
    let expected = fs::read(&evidence).unwrap();

    let mut original = serve(&physical);
    original.shutdown().unwrap();
    fs::rename(&physical, &recovered).unwrap();
    let _replacement = serve(&recovered);
    assert!(
        open_workspace_journal(&hub).is_err(),
        "ignored literal .fls evidence"
    );
    assert_eq!(fs::read(evidence).unwrap(), expected);
    assert!(!sidecar_path(&recovered).unwrap().exists());
}

#[test]
fn workspace_authority_refuses_missing_owner_record_and_missing_binding_directory() {
    for remove_directory in [false, true] {
        let tmp = private_dir();
        let hub = state(&tmp);
        let opened = journal(&hub);
        let intent = opened.stage(THREAD, "a".repeat(64)).unwrap();
        let evidence = opened.files.path.join(JOURNAL.to_str().unwrap());
        let expected = fs::read(&evidence).unwrap();
        let witness = witness_path(&opened.authority.path);
        let established = fs::read(&witness).unwrap();
        let binding = opened.authority.path.join(BINDING_DIR.to_str().unwrap());
        drop(opened);

        let owner = binding.join(BINDING.to_str().unwrap());
        fs::remove_file(&owner).unwrap();
        if remove_directory {
            fs::remove_dir(&binding).unwrap();
        }

        assert!(
            open_workspace_journal(&hub).is_err(),
            "recreated missing owner authority"
        );
        assert_eq!(fs::read(&witness).unwrap(), established);
        assert_eq!(fs::read(&evidence).unwrap(), expected);
        assert!(!owner.exists());
        assert_eq!(binding.exists(), !remove_directory);
        assert_retained_degraded_evidence(&hub, &serde_json::to_value(&intent).unwrap());
    }
}

#[test]
fn workspace_authority_refuses_missing_directory_if_the_sibling_witness_survives() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let opened = journal(&hub);
    opened.stage(THREAD, "a".repeat(64)).unwrap();
    let authority = opened.authority.path.clone();
    let relative_journal = opened
        .files
        .path
        .strip_prefix(&authority)
        .unwrap()
        .to_owned();
    let witness = witness_path(&authority);
    let established = fs::read(&witness).unwrap();
    let parked = tmp.path().join("parked-authority");
    let evidence = relative_journal.join(JOURNAL.to_str().unwrap());
    let expected = fs::read(authority.join(&evidence)).unwrap();
    drop(opened);
    fs::rename(&authority, &parked).unwrap();

    assert!(open_workspace_journal(&hub).is_err());
    let observation = observe(&hub);
    assert!(!observation.available);
    assert_eq!(observation.snapshot.unwrap().pending.len(), 1);
    assert!(!authority.exists());
    assert_eq!(fs::read(&witness).unwrap(), established);
    assert_eq!(fs::read(parked.join(evidence)).unwrap(), expected);
}

#[test]
fn workspace_authority_distinguishes_owners_with_the_same_legacy_sidecar() {
    let tmp = private_dir();
    let mut hub = state(&tmp);
    hub.config.store_path = tmp.path().join("workspace.db");
    hub.store_backend = Some(fl_store::BackendKind::Ferro);
    let socket =
        fl_store::default_socket_path_for_store(hub.config.store_path.with_extension("fls"));
    let first = tmp.path().join("store.fls");
    let second = tmp.path().join("store.redb");
    assert_eq!(
        sidecar_path(&first).unwrap(),
        sidecar_path(&second).unwrap()
    );
    let serve = |path: &Path| {
        fl_store::FerroStoreServer::bind_unix(&socket, fl_store::FerroStore::open(path).unwrap())
            .unwrap()
    };
    let mut original = serve(&first);
    assert_eq!(hub.open_store().unwrap().registry_path().unwrap(), first);
    let opened = journal(&hub);
    let intent = opened.stage(THREAD, "a".repeat(64)).unwrap();
    let evidence = opened.files.path.join(JOURNAL.to_str().unwrap());
    let expected = fs::read(&evidence).unwrap();
    drop(opened);
    original.shutdown().unwrap();
    let _replacement = serve(&second);
    assert_eq!(hub.open_store().unwrap().registry_path().unwrap(), second);

    assert!(
        open_workspace_journal(&hub).is_err(),
        "sidecar collision admitted replacement owner"
    );
    assert_eq!(fs::read(evidence).unwrap(), expected);
    assert_eq!(
        observe(&hub).snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
}

#[cfg(target_os = "linux")]
#[test]
fn authenticated_store_endpoint_accepts_registered_long_canonical_path() {
    use crate::isolate_host_before_tests::CLAUDE_PEER_WIRE_GUARD_CHILD;
    use std::os::unix::net::SocketAddr;

    // Install the real fixture validator before the child starts any threads.
    if !fl_wire::test_isolation::is_enabled() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "workspace_journal::tests::authenticated_store_endpoint_accepts_registered_long_canonical_path",
            ])
            .env(CLAUDE_PEER_WIRE_GUARD_CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }

    let tmp = private_dir();
    let mut hub = state(&tmp);
    hub.store_backend = Some(fl_store::BackendKind::Ferro);
    let workspace = Workspace::from_hub(&hub).unwrap();
    let configured = workspace.served_socket().unwrap();
    let deep = tmp.path().join("directory-".repeat(15));
    fs::create_dir(&deep).unwrap();
    let short_dir = tmp.path().join("short");
    symlink(&deep, &short_dir).unwrap();
    let bind_path = short_dir.join("owner.sock");
    let owner = tmp.path().join("owner.fls");
    let server = fl_store::FerroStoreServer::bind_unix(
        &bind_path,
        fl_store::FerroStore::open(&owner).unwrap(),
    )
    .unwrap();
    let canonical = bind_path.canonicalize().unwrap();
    let _fixture = fl_wire::test_isolation::register_unix_socket(&canonical).unwrap();
    symlink(&canonical, &configured).unwrap();
    assert!(SocketAddr::from_pathname(&configured).is_ok());
    assert!(SocketAddr::from_pathname(&canonical).is_err());

    let expected = owner.canonicalize().unwrap();
    let observed = workspace.owner().unwrap();
    assert_eq!(observed.endpoint.as_deref(), Some(canonical.as_path()));
    assert_eq!(observed.path, expected);
    let authorized = AuthorizedOwner::authorize(
        &hub,
        |store| {
            assert_eq!(store.registry_path().unwrap(), expected);
            Ok(())
        },
        io::Error::other,
        |error| error,
    )
    .unwrap();
    let resolved = authorized.resolve().unwrap();
    assert_eq!(resolved.endpoint, observed.endpoint);
    assert_eq!(resolved.path, expected);
    assert_eq!(resolved.file_identity, observed.file_identity);
    authorized.recheck().unwrap();

    drop(server);
    let listener = UnixListener::bind(&bind_path).unwrap();
    let _stale_fixture = fl_wire::test_isolation::register_unix_socket(&canonical).unwrap();
    drop(listener);
    let error = workspace.owner().err().unwrap();
    assert!(error.to_string().contains("Connection refused"), "{error}");
}

#[test]
fn authenticated_store_endpoint_accepts_non_utf8_socket_path() {
    let tmp = private_dir();
    let mut hub = state(&tmp);
    hub.config.store_path = tmp.path().join(OsStr::from_bytes(b"store-\xff.fls"));
    let socket = fl_store::default_socket_path_for_store(&hub.config.store_path);
    assert!(socket.to_str().is_none());
    let owner = tmp.path().join(OsStr::from_bytes(b"owner-\xfe.fls"));
    let _server =
        fl_store::FerroStoreServer::bind_unix(&socket, fl_store::FerroStore::open(&owner).unwrap())
            .unwrap();
    assert_eq!(
        hub.open_store().unwrap().registry_path().unwrap(),
        owner.canonicalize().unwrap()
    );
    let claimed = journal(&hub);
    let attempt = claimed.stage(THREAD, "a".repeat(64)).unwrap();
    assert_eq!(claimed.files.path, journal_path(&hub).unwrap());
    let binding = claimed
        .authority
        .child(BINDING_DIR, false)
        .unwrap()
        .read_json::<Binding>(BINDING)
        .unwrap()
        .unwrap();
    assert_eq!(
        binding.physical_path,
        owner.canonicalize().unwrap().as_os_str().as_bytes()
    );
    drop(claimed);
    assert_eq!(
        observe(&hub).snapshot.unwrap().pending[0].attempt_id,
        attempt.attempt_id
    );
}

#[test]
fn known_steer_receipt_settles_the_admitted_journal_after_store_alias_retarget() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let mut hub = state(&tmp);
    let first = tmp.path().join("first.fls");
    let second = tmp.path().join("second.fls");
    let alias = tmp.path().join("alias.fls");
    let next_alias = tmp.path().join("next-alias");
    drop(fl_store::open_store(&first).unwrap());
    drop(fl_store::open_store(&second).unwrap());
    symlink(&first, &alias).unwrap();
    symlink(&second, &next_alias).unwrap();
    hub.config.store_path = alias.clone();
    install_route(&hub, THREAD, Uuid::now_v7());
    let admitted_path = journal_path(&hub).unwrap();
    let socket = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    let listener_dir = admitted_path.clone();
    let listener_alias = alias.clone();
    let lock_probe = hub.clone();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut staged = None;
        crate::tests::serve_mock_codex_control(stream, |request| {
            Some(match request["method"].as_str().unwrap() {
                "initialize" => json!({}),
                "thread/read" => json!({"thread":{
                    "id":THREAD, "status":{"type":"active"}, "canAcceptDirectInput":true
                }}),
                "thread/turns/list" => json!({
                    "data":[{"id":"fixture-turn","status":"inProgress","items":[],"itemsView":"notLoaded"}],
                    "nextCursor":null,"backwardsCursor":null
                }),
                "turn/steer" => {
                    assert!(lock_probe.store_lock.try_lock().is_ok());
                    let workspace = Workspace::from_hub(&lock_probe).unwrap();
                    let held = journal(&lock_probe);
                    let (probe, _) =
                        PrivateDirectory::open(authority_path(&workspace.logical).unwrap(), false)
                            .unwrap()
                            .unwrap();
                    assert!(matches!(
                        probe.directory.try_lock(),
                        Err(TryLockError::WouldBlock)
                    ));
                    drop(held);
                    let data = fs::read(listener_dir.join(JOURNAL.to_str().unwrap())).unwrap();
                    staged = Some(serde_json::from_slice::<Snapshot>(&data).unwrap());
                    fs::rename(&next_alias, &listener_alias).unwrap();
                    json!({"turnId":"fixture-turn"})
                }
                method => panic!("unexpected Codex method {method}"),
            })
        });
        staged.unwrap()
    });

    let result = post(&hub, THREAD, true, false);
    assert_eq!(result["delivery_stage"], "app_server_accepted", "{result}");
    let at_write = server.join().unwrap();
    assert_eq!(at_write.pending.len(), 1);
    assert_eq!(at_write.pending[0].thread_id, THREAD);
    assert_eq!(fs::read_link(&alias).unwrap(), second);
    assert!(open_workspace_journal(&hub).is_err());
    let settled = observe(&hub).snapshot.unwrap();
    assert_eq!(settled.hub_id, at_write.hub_id);
    assert!(settled.pending.is_empty());
    Workspace::from_hub(&hub)
        .unwrap()
        .lock_authority(LockMode::Exclusive)
        .unwrap()
        .unwrap();
}

#[test]
fn settlement_uses_the_locked_directory_if_its_name_changes_after_lock() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let admitted = journal(&hub);
    let intent = admitted.stage(THREAD, "a".repeat(64)).unwrap();

    // Simulate replacement after the last pathname check on the locked directory.
    let moved = tmp.path().join("moved.codex-direct");
    fs::rename(&admitted.files.path, &moved).unwrap();
    let (replacement, other) = fixture_journal(&admitted.files.path);

    admitted.settle(&intent).unwrap();
    let original = admitted
        .files
        .read_json::<Snapshot>(JOURNAL)
        .unwrap()
        .unwrap();
    assert!(original.pending.is_empty());
    let replacement_snapshot = replacement.read_json::<Snapshot>(JOURNAL).unwrap().unwrap();
    assert_eq!(replacement_snapshot.pending[0].attempt_id, other.attempt_id);
    admitted.files.directory.unlock().unwrap();
    assert!(
        admitted.files.lock(LockMode::Exclusive).is_err(),
        "relocking must reject a replaced name"
    );
    drop(admitted);
    assert!(
        open_workspace_journal(&hub).is_err(),
        "a replacement journal has a different ID"
    );
    assert!(observe(&hub).snapshot.unwrap().pending.is_empty());
}

#[test]
fn hosted_authority_refuses_old_route_after_prepare_and_wrong_native_generation() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let generation = Uuid::now_v7();
    install_route(&hub, THREAD, generation);
    let (_binary, calls) = record_vendor_calls(&tmp);
    let (_control, listener) = queue_listener(&tmp);
    let original = hosted_record(THREAD, generation);
    let registration = capture(hub.route_files(), Some(THREAD)).unwrap().unwrap();

    {
        let store = hub.open_store().unwrap();
        let target = lifecycle::SessionTarget::resolve(&*store, "codex:seat", None).unwrap();
        let result = lifecycle::prepare_decommission(
            &*store,
            &api::lifecycle_env(&hub),
            &target,
            "fixture",
            lifecycle::Caller::Owner,
        )
        .unwrap();
        assert_eq!(result.status, lifecycle::STATUS_DECOMMISSIONING);
    }
    let after_prepare = fs::read(&calls).ok();
    for record in [
        None,
        Some(hosted_record(THREAD, Uuid::now_v7())),
        Some(hosted_record(OTHER, generation)),
        Some(lifecycle::HostedSessionRecord {
            status: lifecycle::STATUS_STOPPED.into(),
            ..original.clone()
        }),
    ] {
        if let Some(record) = record {
            save_record(&hub, &record);
        }
        let current = capture(hub.route_files(), Some(THREAD)).unwrap().unwrap();
        assert!(current.same_registration_identity(&registration));
        let result = post(&hub, THREAD, false, false);
        assert_eq!(result["delivery_stage"], "refused", "{result}");
        assert_eq!(result["failure_stage"], "Route", "{result}");
        assert_eq!(fs::read(&calls).ok(), after_prepare);
        let observation = observe(&hub);
        assert!(observation.available);
        assert!(observation.snapshot.is_none());
    }

    save_record(&hub, &original);
    post_with_queue_ack(&hub, &listener, THREAD, &calls);
    let mut expected = after_prepare.unwrap_or_default();
    expected.extend_from_slice(format!("{THREAD}\n").as_bytes());
    assert_eq!(fs::read(&calls).unwrap(), expected);
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.unwrap().pending.is_empty());
}

#[test]
fn hosted_registration_supplies_the_exact_thread_for_a_running_record_without_one() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let generation = Uuid::now_v7();
    install_route(&hub, THREAD, generation);
    let (_binary, calls) = record_vendor_calls(&tmp);
    let (_control, listener) = queue_listener(&tmp);
    let record = lifecycle::HostedSessionRecord {
        vendor_session_id: None,
        ..hosted_record(THREAD, generation)
    };
    save_record(
        &hub,
        &lifecycle::HostedSessionRecord {
            hydration_generation: Some(Uuid::now_v7().to_string()),
            ..record.clone()
        },
    );
    let result = post(&hub, THREAD, false, false);
    assert_eq!(result["delivery_stage"], "refused", "{result}");
    assert!(!calls.exists());
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.is_none());

    save_record(&hub, &record);
    let stored_record = || {
        hub.open_store()
            .unwrap()
            .get_state_by_key(
                &StateScope::Workspace,
                StateConcern::Runtime,
                &lifecycle::hosted_session_slug(&record.session_id),
            )
            .unwrap()
            .unwrap()
    };
    let before = stored_record();

    post_with_queue_ack(&hub, &listener, THREAD, &calls);
    assert_eq!(fs::read_to_string(calls).unwrap(), format!("{THREAD}\n"));
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.unwrap().pending.is_empty());
    assert_eq!(stored_record(), before);
}

#[test]
fn pending_hosted_handback_blocks_the_old_route_until_the_successor_is_published() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let generation = Uuid::now_v7();
    install_route(&hub, THREAD, generation);
    let (_binary, calls) = record_vendor_calls(&tmp);
    let (_control, listener) = queue_listener(&tmp);
    let mut predecessor = hosted_record(THREAD, generation);
    predecessor.supervisor_transfer = true;
    predecessor.runtime_spawned = true;
    save_record(&hub, &predecessor);
    let primary = hub.route_files().primary();
    let route = |thread_id: &str| VendorRoute::codex(thread_id.into(), Some(tmp.path().into()));
    let assignment = format!("urn:uuid:{}", Uuid::now_v7());
    let save_handback = |published| {
        let recovery = serde_json::from_value::<lifecycle::HostedRespawnState>(json!({
            "handback": {
                "generation": generation,
                "predecessor": THREAD,
                "successor": OTHER,
                "successor_route": route(OTHER),
                "assignment": assignment,
                "predecessor_route": route(THREAD),
                "primary": primary,
                "runtime_released": published,
                "published": published,
            }
        }))
        .unwrap();
        lifecycle::save_hosted_respawn_state(
            &*hub.open_store().unwrap(),
            "codex:seat",
            &recovery,
            "fixture",
        )
        .unwrap();
    };

    save_handback(false);
    let result = post(&hub, THREAD, false, false);
    assert_eq!(result["delivery_stage"], "refused", "{result}");
    assert_eq!(
        result["refusal_reason"], "route_registration_busy",
        "{result}"
    );
    assert!(!calls.exists());
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.is_none());

    predecessor.status = lifecycle::STATUS_DECOMMISSIONED.into();
    predecessor.runtime_spawned = false;
    predecessor.hydration_generation = None;
    predecessor.tombstone_ids.push(THREAD.into());
    save_record(&hub, &predecessor);
    let mut external = RouteTable::default();
    external.upsert_external_rebind(
        "seat",
        THREAD.parse().unwrap(),
        OTHER.parse().unwrap(),
        tmp.path().to_path_buf(),
        stamp::now(),
    );
    external.save(Some(&primary)).unwrap();
    save_handback(true);

    post_with_queue_ack(&hub, &listener, OTHER, &calls);
    assert_eq!(fs::read_to_string(calls).unwrap(), format!("{OTHER}\n"));
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.unwrap().pending.is_empty());
}

#[test]
fn hosted_authority_preserves_external_registrations_and_rejects_legacy_claims() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let (_binary, calls) = record_vendor_calls(&tmp);
    let (_control, listener) = queue_listener(&tmp);
    let path = hub.route_files().primary();
    let mut external = RouteTable::default();
    external.upsert_explicit(
        "seat",
        VendorRoute::codex(OTHER.into(), Some(tmp.path().to_path_buf())),
        stamp::now(),
    );
    external.save(Some(&path)).unwrap();
    post_with_queue_ack(&hub, &listener, OTHER, &calls);
    hub.clear_session_in_flight(OTHER);

    let mut incumbent = hosted_record(THREAD, Uuid::now_v7());
    incumbent.status = lifecycle::STATUS_DECOMMISSIONING.into();
    incumbent.hydration_generation = None;
    save_record(&hub, &incumbent);
    let result = post(&hub, OTHER, false, false);
    assert_eq!(result["delivery_stage"], "refused", "{result}");
    assert_eq!(result["failure_stage"], "Route", "{result}");
    assert_eq!(fs::read_to_string(&calls).unwrap(), format!("{OTHER}\n"));
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.unwrap().pending.is_empty());

    external.upsert_external_rebind(
        "seat",
        THREAD.parse().unwrap(),
        OTHER.parse().unwrap(),
        tmp.path().to_path_buf(),
        stamp::now(),
    );
    external.save(Some(&path)).unwrap();
    post_with_queue_ack(&hub, &listener, OTHER, &calls);
    assert_eq!(
        fs::read_to_string(&calls).unwrap(),
        format!("{OTHER}\n{OTHER}\n")
    );
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.unwrap().pending.is_empty());
}

#[test]
fn hosted_authority_refuses_a_legacy_route_adopted_by_prepare() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let (_binary, calls) = record_vendor_calls(&tmp);
    let mut table = RouteTable::default();
    table.upsert_explicit(
        "seat",
        VendorRoute::codex(THREAD.into(), Some(tmp.path().to_path_buf())),
        stamp::now(),
    );
    table.save(Some(&hub.route_files().primary())).unwrap();

    let mut env = api::lifecycle_env(&hub);
    env.runtime = &lifecycle::TmuxRuntime;
    {
        let store = hub.open_store().unwrap();
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Seat".into(),
                email: None,
                project: "fixture".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: true,
                replace: false,
                at: stamp::now(),
                by: "fixture".into(),
            })
            .unwrap();
        let target = lifecycle::SessionTarget::resolve(
            &*store,
            THREAD,
            Some((THREAD.into(), Some("seat".into()))),
        )
        .unwrap();
        let result = lifecycle::prepare_decommission(
            &*store,
            &env,
            &target,
            "fixture",
            lifecycle::Caller::Owner,
        )
        .unwrap();
        assert_eq!(result.session_id, THREAD);
        assert_eq!(result.status, lifecycle::STATUS_DECOMMISSIONING);
    }
    let after_prepare = fs::read(&calls).ok();
    let result = post(&hub, THREAD, false, false);
    assert_eq!(result["delivery_stage"], "refused", "{result}");
    assert_eq!(result["failure_stage"], "Route", "{result}");
    assert_eq!(fs::read(&calls).ok(), after_prepare);
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.is_none());
}

#[test]
fn hosted_authority_reports_busy_without_waiting_under_a_held_store() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let (_binary, calls) = record_vendor_calls(&tmp);
    let observed = capture(hub.route_files(), Some(THREAD)).unwrap().unwrap();
    let attempt = || {
        dispatch(
            &hub,
            &observed,
            &observed.route,
            PROMPT,
            OperatorPromptIntent::Ordinary,
        )
    };

    let store = hub.open_store().unwrap();
    assert!(matches!(
        attempt(),
        Err(DispatchError::Refused(Refusal::RouteBusy))
    ));
    drop(store);
    let mut env = api::lifecycle_env(&hub);
    env.runtime = &lifecycle::TmuxRuntime;
    lifecycle::with_lifecycle_fence(&env, "seat", "prepare", |_| {
        assert!(matches!(
            attempt(),
            Err(DispatchError::Refused(Refusal::RouteBusy))
        ));
        Ok(())
    })
    .unwrap();
    assert!(!calls.exists());
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.is_none());

    let held = journal(&hub);
    assert!(matches!(
        attempt(),
        Err(DispatchError::Refused(Refusal::Unavailable))
    ));
    assert!(
        held.admission_checkpoint()
            .unwrap()
            .snapshot
            .pending
            .is_empty()
    );
    assert!(!calls.exists());
}

#[test]
fn queue_add_sees_commit_before_write_and_lost_ack_survives_alias_reopen() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let live = state(&tmp);
    install_route(&live, THREAD, Uuid::now_v7());
    let journal_file = journal_path(&live).unwrap().join(JOURNAL.to_str().unwrap());
    let socket = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let next = listener.try_clone().unwrap();
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    let server = std::thread::spawn(move || {
        let mut at_write = None;
        serve_queue_add(listener, THREAD, |params| {
            let bytes = fs::read_to_string(&journal_file).unwrap();
            let staged: Value = serde_json::from_str(&bytes).unwrap();
            assert_eq!(
                params["clientUserMessageId"],
                staged["pending"][0]["attempt_id"]
            );
            assert!(!bytes.contains(PROMPT));
            assert!(!bytes.contains("evidence.txt"));
            at_write = Some(bytes);
            None
        });
        at_write.unwrap()
    });

    let result = post(&live, THREAD, false, true);
    assert_eq!(result["delivery_stage"], "unconfirmed", "{result}");
    let before = observe_http(&live, OWNER).json_value().unwrap();
    let row = &before["codex_direct_journal"]["pending"][0];
    assert_eq!(row["status"], "unresolved");
    assert_eq!(row["thread_id"], THREAD);
    let bytes = server.join().unwrap();
    let at_write: Value = serde_json::from_str(&bytes).unwrap();
    assert_eq!(at_write["pending"][0], *row);
    assert!(!bytes.contains(PROMPT));
    assert!(!bytes.contains("evidence.txt"));
    assert!(!bytes.contains(tmp.path().to_str().unwrap()));

    assert_eq!(observe_http(&live, "peer-tok-secret").status, 403);
    let attachment = result["attachments"][0]["path"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(fs::read(attachment).unwrap(), b"hello");

    drop(live);
    let mut config = state(&tmp).config;
    let physical = fl_store::store_identity(&config.store_path);
    assert!(physical.is_file());
    let alias_dir = tmp.path().join("aliases");
    fs::create_dir(&alias_dir).unwrap();
    fs::set_permissions(&alias_dir, fs::Permissions::from_mode(0o775)).unwrap();
    let parent_alias = alias_dir.join("workspace");
    symlink(tmp.path(), &parent_alias).unwrap();
    let alias = parent_alias.join(physical.file_name().unwrap());
    config.store_path = alias.clone();
    let reopened = HubState::new(config);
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

    for now in [false, true] {
        let refused = post(&reopened, THREAD, now, false);
        assert_eq!(refused["delivery_stage"], "refused", "{refused}");
        assert_eq!(refused["refusal_reason"], "codex_delivery_pending");
    }

    assert!(!sidecar_path(&alias).unwrap().exists());

    install_route(&reopened, OTHER, Uuid::now_v7());
    assert_eq!(next.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    next.set_nonblocking(false).unwrap();
    let server = std::thread::spawn(move || {
        serve_queue_add(next, OTHER, |params| {
            Some(crate::tests::codex_queue_add_ack(params))
        });
    });
    let accepted = post(&reopened, OTHER, false, false);
    server.join().unwrap();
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
    assert!(observe(&hub).snapshot.is_none());
}

#[test]
fn prompt_selection_refuses_same_thread_replacement_before_immediate_admission() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let replacement = hub.clone();
    api::before_next_prompt_codex_capture(move || {
        install_route(&replacement, THREAD, Uuid::now_v7());
    });
    let (_env, listener) = queue_listener(&tmp);
    let fixture = listener.try_clone().unwrap();
    let (finished, response_sent) = std::sync::mpsc::channel::<()>();
    let server = std::thread::spawn(move || {
        loop {
            match fixture.accept() {
                Ok((stream, _)) => {
                    serve_queue_add_stream(stream, THREAD, |params| {
                        Some(crate::tests::codex_queue_add_ack(params))
                    });
                    return true;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if !matches!(
                        response_sent.recv_timeout(Duration::from_millis(5)),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                    ) {
                        return false;
                    }
                }
                Err(error) => panic!("test socket accept failed: {error}"),
            }
        }
    });
    let response = post(&hub, THREAD, false, false);
    drop(finished);
    let native_accepted = server.join().unwrap();
    assert_eq!(
        response["refusal_reason"], "registration_unverified",
        "{response}"
    );
    assert!(!native_accepted);
    assert_fixture_idle(&listener);
    assert!(hub.session_queue(THREAD).is_empty());
    assert!(observe(&hub).snapshot.is_none());
}

#[test]
fn prompt_selection_refuses_same_thread_replacement_before_busy_queue_admission() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    hub.mark_session_in_flight_from_turns(THREAD, &[]);
    let replacement = hub.clone();
    api::before_next_prompt_codex_capture(move || {
        install_route(&replacement, THREAD, Uuid::now_v7());
    });
    let (_env, listener) = queue_listener(&tmp);
    // The legacy native alias goes through the full discovery lookup.
    let legacy = format!("codex-{THREAD}");
    let response = post(&hub, &legacy, false, false);
    assert_eq!(
        response["refusal_reason"], "registration_unverified",
        "{response}"
    );
    assert_fixture_idle(&listener);
    assert!(hub.session_queue(THREAD).is_empty());
    assert!(hub.session_queue(&legacy).is_empty());
    assert!(observe(&hub).snapshot.is_none());
}

#[test]
fn prompt_selection_refuses_replacement_after_capture_before_busy_insert() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    hub.mark_session_in_flight_from_turns(THREAD, &[]);
    let replacement = hub.clone();
    api::before_next_prompt_admission(move || {
        install_route(&replacement, THREAD, Uuid::now_v7());
    });
    let (_env, listener) = queue_listener(&tmp);
    let response = post(&hub, THREAD, false, false);
    assert_eq!(
        response["refusal_reason"], "target_unverified",
        "{response}"
    );
    assert_fixture_idle(&listener);
    assert!(hub.queued_session_keys().is_empty());
    assert!(observe(&hub).snapshot.is_none());
}

#[test]
fn prompt_selection_refuses_replacement_after_late_deferral() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let legacy = format!("codex-{THREAD}");
    hub.mark_codex_dispatch_unconfirmed(&legacy, crate::UnconfirmedOrigin::Direct);
    let original = hub.clone();
    api::before_next_prompt_dispatch(move || {
        install_route(&original, THREAD, Uuid::now_v7());
    });
    let replacement = hub.clone();
    let replaced = std::rc::Rc::new(std::cell::Cell::new(false));
    let ran = replaced.clone();
    api::after_next_prompt_dispatch(move || {
        install_route(&replacement, THREAD, Uuid::now_v7());
        ran.set(true);
    });
    let (_env, listener) = queue_listener(&tmp);
    let response = post(&hub, THREAD, false, false);
    assert!(replaced.get(), "{response}");
    assert_eq!(
        response["refusal_reason"], "target_unverified",
        "{response}"
    );
    assert_fixture_idle(&listener);
    assert!(hub.queued_session_keys().is_empty());
    assert!(hub.session_in_flight_unconfirmed(&legacy));
    assert!(observe(&hub).snapshot.is_none());
    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .active_queue_sends
            .is_empty()
    );
}

#[test]
fn prompt_selection_classifies_same_thread_claude_replacement_before_capture() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for send_now in [false, true] {
        let tmp = private_dir();
        let hub = state(&tmp);
        install_route(&hub, THREAD, Uuid::now_v7());
        let (_env, codex) = queue_listener(&tmp);
        let socket_path = tmp.path().join("claude.sock");
        let claude = UnixListener::bind(&socket_path).unwrap();
        claude.set_nonblocking(true).unwrap();
        let key_path = tmp.path().join("claude.key");
        fs::write(&key_path, json!({"peerToken":"fake"}).to_string()).unwrap();
        let path = hub.route_files().primary();
        api::before_next_prompt_codex_capture(move || {
            let mut table = RouteTable::load(Some(&path));
            table.entries.remove("seat").unwrap();
            table.upsert_explicit(
                "seat",
                VendorRoute::Claude {
                    pid: 0,
                    session_id: THREAD.into(),
                    socket_path,
                    key_path: Some(key_path),
                },
                stamp::now(),
            );
            table.save(Some(&path)).unwrap();
            assert!(matches!(
                RouteTable::load(Some(&path)).get("seat").unwrap().route,
                VendorRoute::Claude { .. }
            ));
        });

        let response = post(&hub, THREAD, send_now, false);
        assert_eq!(response["delivery_stage"], "refused", "{response}");
        assert_eq!(response["status"], "delivery_failed", "{response}");
        if send_now {
            assert_eq!(response["failure_stage"], "Route", "{response}");
        } else {
            assert_eq!(
                response["refusal_reason"], "target_unverified",
                "{response}"
            );
        }
        assert_fixture_idle(&codex);
        assert_fixture_idle(&claude);
        assert!(hub.queued_session_keys().is_empty());
        assert!(observe(&hub).snapshot.is_none());
    }
}

#[test]
fn prompt_selection_admits_the_same_passive_registration_once_saved() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let codex_home = tmp.path().join(".codex");
    fs::create_dir_all(&codex_home).unwrap();
    let _home = RestoreEnv::set("CODEX_HOME", &codex_home);
    let index = json!({"id":THREAD,"agentName":"seat","cwd":tmp.path()});
    fs::write(codex_home.join("session_index.jsonl"), format!("{index}\n")).unwrap();
    assert!(capture(hub.route_files(), Some(THREAD)).unwrap().is_none());

    let (_env, listener) = queue_listener(&tmp);
    let calls = tmp.path().join("calls");
    post_with_queue_ack(&hub, &listener, THREAD, &calls);
    assert_eq!(fs::read_to_string(calls).unwrap().trim(), THREAD);
    assert!(capture(hub.route_files(), Some(THREAD)).unwrap().is_some());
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

    let response = send_queued_now(&hub, item);
    assert_eq!(response["delivery_stage"], "refused", "{response}");
    assert_eq!(response["refusal_reason"], "InvalidResponse", "{response}");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(observe(&hub).snapshot.is_none());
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
    assert!(observe(&hub).snapshot.is_none());
}

#[test]
fn legacy_alias_journal_is_preserved_with_a_visible_refusal() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let original = state(&tmp);
    drop(original.open_store().unwrap());
    install_route(&original, THREAD, Uuid::now_v7());

    let resolved_journal = journal_path(&original).unwrap();
    let opened = journal(&original);
    opened.stage(THREAD, "a".repeat(64)).unwrap();
    drop(opened);
    let old_snapshot = fs::read(resolved_journal.join(JOURNAL.to_str().unwrap())).unwrap();

    let alias = tmp.path().join("renamed.fls");
    symlink(
        fl_store::store_identity(&original.config.store_path),
        &alias,
    )
    .unwrap();
    let legacy = sidecar_path(&alias).unwrap();
    fs::rename(&resolved_journal, &legacy).unwrap();
    let mut config = original.config;
    config.store_path = alias;
    let reopened = HubState::new(config);
    let result = post(&reopened, THREAD, false, false);
    assert_eq!(result["delivery_stage"], "refused", "{result}");
    assert_eq!(result["refusal_reason"], "codex_journal_unavailable");
    let observation = observe_http(&reopened, OWNER).json_value().unwrap();
    assert_eq!(observation["codex_direct_journal_available"], false);
    assert_eq!(
        fs::read(legacy.join(JOURNAL.to_str().unwrap())).unwrap(),
        old_snapshot
    );
    assert!(!resolved_journal.exists());
}

#[test]
fn route_lock_contention_holds_send_now_and_allows_automatic_retry() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for auto_drain in [false, true] {
        let tmp = private_dir();
        let hub = state(&tmp);
        install_route(&hub, THREAD, Uuid::now_v7());
        crate::discovery::note_route_file_scan(hub.route_files(), Instant::now());
        hub.mark_session_in_flight_from_turns(THREAD, &[]);
        let admission = post(&hub, THREAD, false, false);
        let item = admission["queue"][0]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{admission}"));
        hub.clear_session_in_flight(THREAD);

        let socket = tmp.path().join("control.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
        let lock = RouteTable::lock_registration_file(&hub.route_files().primary()).unwrap();
        if auto_drain {
            crate::api::drain_ready_session_queues(&hub);
            let queue = hub.session_queue(THREAD);
            assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Pending);
            assert_eq!(
                queue[0].hold_reason.as_deref(),
                Some("route_registration_busy")
            );
            assert_eq!(queue[0].refusal_reason, None);
            assert_eq!(
                queue[0].delivery_error.as_deref(),
                Some(Refusal::RouteBusy.to_string().as_str())
            );
            assert!(!hub.is_composer_held_prompt(THREAD, item));
        } else {
            let response = send_queued_now(&hub, item);
            assert_eq!(response["delivery_stage"], "held", "{response}");
            assert_eq!(
                response["hold_reason"], "route_registration_busy",
                "{response}"
            );
            assert!(response.get("refusal_reason").is_none(), "{response}");
            assert_eq!(
                response["queue"][0]["delivery_state"], "pending",
                "{response}"
            );
            assert_eq!(
                response["queue"][0]["hold_reason"], "route_registration_busy",
                "{response}"
            );
            assert!(
                response["queue"][0].get("refusal_reason").is_none(),
                "{response}"
            );
            let queue = hub.session_queue(THREAD);
            assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Pending);
            assert_eq!(
                queue[0].hold_reason.as_deref(),
                Some("route_registration_busy")
            );
            assert_eq!(queue[0].refusal_reason, None);
            assert!(!hub.is_composer_held_prompt(THREAD, item));
        }
        let observation = observe(&hub);
        assert!(observation.available);
        assert!(observation.snapshot.is_none());
        assert_fixture_idle(&listener);

        drop(lock);
        let server = {
            let listener = listener.try_clone().unwrap();
            listener.set_nonblocking(false).unwrap();
            std::thread::spawn(move || {
                serve_queue_add(listener, THREAD, |params| {
                    Some(crate::tests::codex_queue_add_ack(params))
                });
            })
        };
        crate::api::drain_ready_session_queues(&hub);
        assert!(hub.session_queue(THREAD).is_empty());
        server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_fixture_idle(&listener);
    }
}

#[test]
fn codex_queued_send_now_under_route_lock_preserves_fifo_attachments_and_drains_once() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    crate::discovery::note_route_file_scan(hub.route_files(), Instant::now());
    hub.mark_session_in_flight_from_turns(THREAD, &[]);

    let enqueue_with_attachment = |prompt: &str, name: &str| {
        handle_http_request(
            &hub,
            &HttpRequest::new("POST", format!("/api/v1/sessions/{THREAD}/prompt"))
                .with_header("Authorization", format!("Bearer {OWNER}"))
                .with_json_body(&json!({
                    "prompt": prompt,
                    "send_now": false,
                    "attachments": [{"name": name, "data_base64": "aGVsbG8="}],
                })),
        )
        .json_value()
        .unwrap()
    };

    let first = enqueue_with_attachment("first queued prompt", "first.txt");
    let second = enqueue_with_attachment("second queued prompt", "second.txt");
    let first_id = first["prompt_id"].as_str().unwrap().to_owned();
    let second_id = second["prompt_id"].as_str().unwrap().to_owned();
    let before = hub.session_queue(THREAD);
    assert_eq!(before.len(), 2);
    assert_eq!(before[0].id, first_id);
    assert_eq!(before[1].id, second_id);
    assert_eq!(before[0].attachments.len(), 1);
    assert_eq!(before[1].attachments.len(), 1);
    let first_attachment_path = PathBuf::from(&before[0].attachments[0].path);
    let second_attachment_path = PathBuf::from(&before[1].attachments[0].path);
    assert!(first_attachment_path.exists());
    assert!(second_attachment_path.exists());

    let (_socket, listener) = queue_listener(&tmp);
    let lock = RouteTable::lock_registration_file(&hub.route_files().primary()).unwrap();
    let held = send_queued_now(&hub, &first_id);
    assert_eq!(held["delivery_stage"], "held", "{held}");
    assert_eq!(held["hold_reason"], "route_registration_busy", "{held}");
    assert!(held.get("refusal_reason").is_none(), "{held}");
    assert_eq!(held["delivered"], false, "{held}");
    assert_fixture_idle(&listener);

    let after_hold = hub.session_queue(THREAD);
    assert_eq!(after_hold.len(), 2);
    assert_eq!(after_hold[0].id, first_id);
    assert_eq!(after_hold[1].id, second_id);
    assert_eq!(
        after_hold[0].delivery_state,
        crate::QueuedDeliveryState::Pending
    );
    assert_eq!(
        after_hold[0].hold_reason.as_deref(),
        Some("route_registration_busy")
    );
    assert_eq!(after_hold[0].refusal_reason, None);
    assert_eq!(after_hold[0].attachments, before[0].attachments);
    assert_eq!(after_hold[1].attachments, before[1].attachments);
    assert_eq!(after_hold[0].effective_body, before[0].effective_body);
    assert_eq!(after_hold[1].effective_body, before[1].effective_body);
    assert!(first_attachment_path.exists());
    assert!(second_attachment_path.exists());
    assert!(!hub.is_composer_held_prompt(THREAD, &first_id));

    drop(lock);
    hub.clear_session_in_flight(THREAD);

    let drain_one = |expected_prompt: &'static str, expected_attachment: &'static str| {
        let peer = listener.try_clone().unwrap();
        peer.set_nonblocking(false).unwrap();
        let server = std::thread::spawn(move || {
            let mut captured = None;
            serve_queue_add(peer, THREAD, |params| {
                captured = Some(params.to_string());
                Some(crate::tests::codex_queue_add_ack(params))
            });
            captured.unwrap()
        });
        crate::api::drain_ready_session_queues(&hub);
        let payload = server.join().unwrap();
        assert!(payload.contains(expected_prompt), "{payload}");
        assert!(payload.contains(expected_attachment), "{payload}");
    };

    drain_one("first queued prompt", "first.txt");
    let remaining = hub.session_queue(THREAD);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, second_id);

    hub.clear_session_in_flight(THREAD);
    drain_one("second queued prompt", "second.txt");
    assert!(hub.session_queue(THREAD).is_empty());
    hub.clear_session_in_flight(THREAD);
    crate::api::drain_ready_session_queues(&hub);
    assert_fixture_idle(&listener);

    // A second Send Now after the route lock drops also delivers cleanly once.
    hub.mark_session_in_flight_from_turns(THREAD, &[]);
    let third = enqueue_with_attachment("third queued prompt", "third.txt");
    let third_id = third["prompt_id"].as_str().unwrap().to_owned();
    let lock = RouteTable::lock_registration_file(&hub.route_files().primary()).unwrap();
    let held_again = send_queued_now(&hub, &third_id);
    assert_eq!(held_again["delivery_stage"], "held", "{held_again}");
    assert_eq!(
        held_again["hold_reason"], "route_registration_busy",
        "{held_again}"
    );
    assert_fixture_idle(&listener);
    drop(lock);

    let peer = listener.try_clone().unwrap();
    peer.set_nonblocking(false).unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = peer.accept().unwrap();
        let mut steered = None;
        let methods = crate::tests::serve_mock_codex_control(stream, |request| {
            Some(match request["method"].as_str().unwrap() {
                "initialize" => json!({}),
                "thread/read" => json!({"thread":{
                    "id": THREAD, "status": {"type": "active"}, "canAcceptDirectInput": true
                }}),
                "thread/turns/list" => json!({
                    "data": [{"id": "turn-1", "status": "inProgress", "items": [], "itemsView": "notLoaded"}],
                    "nextCursor": null, "backwardsCursor": null
                }),
                "turn/steer" => {
                    steered = Some(request["params"].to_string());
                    json!({"turnId": "turn-1"})
                }
                method => panic!("unexpected Codex method {method}"),
            })
        });
        assert_eq!(
            methods,
            [
                "initialize",
                "initialized",
                "thread/read",
                "thread/turns/list",
                "turn/steer"
            ]
        );
        steered.unwrap()
    });
    let sent = send_queued_now(&hub, &third_id);
    assert_eq!(sent["delivered"], true, "{sent}");
    assert_eq!(sent["delivery_stage"], "app_server_accepted", "{sent}");
    let steered = server.join().unwrap();
    assert!(steered.contains("third queued prompt"), "{steered}");
    assert!(steered.contains("third.txt"), "{steered}");
    assert!(hub.session_queue(THREAD).is_empty());
    listener.set_nonblocking(true).unwrap();
    assert_fixture_idle(&listener);
}

#[test]
fn codex_send_now_absorbs_brief_transient_store_and_fence_contention() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for hold_fence in [false, true] {
        let tmp = private_dir();
        let hub = state(&tmp);
        install_route(&hub, THREAD, Uuid::now_v7());
        crate::discovery::note_route_file_scan(hub.route_files(), Instant::now());
        hub.mark_session_in_flight_from_turns(THREAD, &[]);
        let admission = post(&hub, THREAD, false, false);
        let item = admission["queue"][0]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{admission}"));

        let (_socket, listener) = queue_listener(&tmp);
        let peer = listener.try_clone().unwrap();
        peer.set_nonblocking(false).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = peer.accept().unwrap();
            let methods = crate::tests::serve_mock_codex_control(stream, |request| {
                Some(match request["method"].as_str().unwrap() {
                    "initialize" => json!({}),
                    "thread/read" => json!({"thread":{
                        "id": THREAD, "status": {"type": "active"}, "canAcceptDirectInput": true
                    }}),
                    "thread/turns/list" => json!({
                        "data": [{"id": "turn-1", "status": "inProgress", "items": [], "itemsView": "notLoaded"}],
                        "nextCursor": null, "backwardsCursor": null
                    }),
                    "turn/steer" => json!({"turnId": "turn-1"}),
                    method => panic!("unexpected Codex method {method}"),
                })
            });
            assert_eq!(
                methods,
                [
                    "initialize",
                    "initialized",
                    "thread/read",
                    "thread/turns/list",
                    "turn/steer"
                ]
            );
        });

        let holder_handle = std::sync::Arc::new(std::sync::Mutex::new(None));
        let holder_slot = holder_handle.clone();
        let holder_hub = hub.clone();
        crate::api::before_next_prompt_dispatch(move || {
            let (tx, rx) = std::sync::mpsc::channel();
            let handle = std::thread::spawn(move || {
                if hold_fence {
                    let mut env = api::lifecycle_env(&holder_hub);
                    env.runtime = &lifecycle::TmuxRuntime;
                    lifecycle::with_lifecycle_fence(&env, "seat", "prepare", |_| {
                        tx.send(()).unwrap();
                        std::thread::sleep(Duration::from_millis(30));
                        Ok(())
                    })
                    .unwrap();
                } else {
                    let store = holder_hub.open_store().unwrap();
                    tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(30));
                    drop(store);
                }
            });
            rx.recv().unwrap();
            *holder_slot.lock().unwrap() = Some(handle);
        });

        let response = send_queued_now(&hub, item);
        if let Some(handle) = holder_handle.lock().unwrap().take() {
            handle.join().unwrap();
        }
        assert_eq!(
            response["delivered"], true,
            "hold_fence={hold_fence}: {response}"
        );
        assert_eq!(
            response["delivery_stage"], "app_server_accepted",
            "hold_fence={hold_fence}: {response}"
        );
        assert!(hub.session_queue(THREAD).is_empty());
        server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_fixture_idle(&listener);
    }
}

#[test]
fn codex_transient_held_prompt_refuses_after_registration_replacement_or_tombstone() {
    #[derive(Clone, Copy)]
    enum Replacement {
        Generation,
        DecommissionedRecord,
        DecommissionedTombstoneFile,
    }

    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for (replacement, send_now) in [
        (Replacement::Generation, false),
        (Replacement::Generation, true),
        (Replacement::DecommissionedRecord, false),
        (Replacement::DecommissionedRecord, true),
        (Replacement::DecommissionedTombstoneFile, false),
        (Replacement::DecommissionedTombstoneFile, true),
    ] {
        let tmp = private_dir();
        let hub = state(&tmp);
        let original_gen = Uuid::now_v7();
        install_route(&hub, THREAD, original_gen);
        crate::discovery::note_route_file_scan(hub.route_files(), Instant::now());
        hub.mark_session_in_flight_from_turns(THREAD, &[]);
        let admission = post(&hub, THREAD, false, false);
        let item = admission["queue"][0]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{admission}"));
        hub.clear_session_in_flight(THREAD);

        let (_socket, listener) = queue_listener(&tmp);
        let lock = RouteTable::lock_registration_file(&hub.route_files().primary()).unwrap();
        let held = send_queued_now(&hub, item);
        assert_eq!(held["delivery_stage"], "held", "{held}");
        assert_eq!(held["hold_reason"], "route_registration_busy", "{held}");
        assert_eq!(
            hub.session_queue(THREAD)[0].delivery_state,
            crate::QueuedDeliveryState::Pending
        );
        drop(lock);

        match replacement {
            Replacement::Generation => {
                install_route(&hub, THREAD, Uuid::now_v7());
            }
            Replacement::DecommissionedRecord => {
                let mut record = hosted_record(THREAD, original_gen);
                record.status = lifecycle::STATUS_DECOMMISSIONED.into();
                record.runtime_spawned = false;
                record.hydration_generation = None;
                record.tombstone_ids.push(THREAD.into());
                save_record(&hub, &record);
            }
            Replacement::DecommissionedTombstoneFile => {
                fl_wire::identity::ensure_decommissioned_session_id(
                    hub.config.home_override.as_deref(),
                    THREAD,
                )
                .unwrap();
            }
        }

        if send_now {
            let response = send_queued_now(&hub, item);
            assert_eq!(response["delivery_stage"], "refused", "{response}");
            assert_eq!(response["failure_stage"], "Route", "{response}");
            let rows = hub.session_queue(THREAD);
            assert_eq!(rows[0].id, item);
            assert_eq!(rows[0].delivery_state, crate::QueuedDeliveryState::Refused);
            assert_eq!(rows[0].hold_reason, None);
        } else {
            crate::api::drain_ready_session_queues(&hub);
            let rows = hub.session_queue(THREAD);
            assert_eq!(rows[0].id, item);
            if matches!(replacement, Replacement::DecommissionedTombstoneFile) {
                // Auto-drain skips tombstoned thread queues without replaying;
                // Send Now still refuses permanently with zero bytes sent.
                let response = send_queued_now(&hub, item);
                assert_eq!(response["delivery_stage"], "refused", "{response}");
                assert_eq!(
                    hub.session_queue(THREAD)[0].delivery_state,
                    crate::QueuedDeliveryState::Refused
                );
            } else {
                assert_eq!(rows[0].delivery_state, crate::QueuedDeliveryState::Refused);
                assert_eq!(rows[0].hold_reason, None);
                assert!(
                    rows[0]
                        .delivery_error
                        .as_deref()
                        .is_some_and(|err| err.contains(&Refusal::Route.to_string())),
                    "{rows:?}"
                );
            }
        }
        assert_fixture_idle(&listener);
        assert!(observe(&hub).snapshot.is_none());
        // Never replayed on later drain ticks.
        crate::api::drain_ready_session_queues(&hub);
        assert_fixture_idle(&listener);
    }
}

#[test]
fn codex_rediscovered_legacy_target_preserves_tracking_and_late_busy_check_across_transient_retry()
{
    #[derive(Clone, Copy)]
    enum Mode {
        DirectRouteFenceSucceeds,
        DirectRouteFenceThenBusyRollout,
        QueuedSendNowRouteFenceSucceeds,
    }

    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let legacy = format!("codex-{THREAD}");
    for mode in [
        Mode::DirectRouteFenceSucceeds,
        Mode::DirectRouteFenceThenBusyRollout,
        Mode::QueuedSendNowRouteFenceSucceeds,
    ] {
        let tmp = private_dir();
        let hub = state(&tmp);
        let codex_home = tmp.path().join(".codex");
        let sessions = codex_home.join("sessions/2026/12/07");
        let rollout = sessions.join(format!("rollout-2026-12-07T01-00-00-{THREAD}.jsonl"));
        let _home = RestoreEnv::set("CODEX_HOME", &codex_home);
        let (_socket, listener) = queue_listener(&tmp);
        let generation = Uuid::now_v7();

        let queued_item_id = matches!(mode, Mode::QueuedSendNowRouteFenceSucceeds).then(|| {
            install_route(&hub, THREAD, generation);
            let (item, _) = hub.enqueue_session_prompt(
                &legacy,
                Some("seat".into()),
                PROMPT.into(),
                PROMPT.into(),
                "owner".into(),
                vec![],
            );
            // Clear the route before Send Now lookup so claim starts on the legacy alias only.
            RouteTable::default()
                .save(Some(&hub.route_files().primary()))
                .unwrap();
            item.id
        });

        let server = match mode {
            Mode::DirectRouteFenceSucceeds => Some({
                let peer = listener.try_clone().unwrap();
                peer.set_nonblocking(false).unwrap();
                std::thread::spawn(move || {
                    serve_queue_add(peer, THREAD, |params| {
                        Some(crate::tests::codex_queue_add_ack(params))
                    });
                })
            }),
            Mode::QueuedSendNowRouteFenceSucceeds => Some({
                let peer = listener.try_clone().unwrap();
                peer.set_nonblocking(false).unwrap();
                std::thread::spawn(move || {
                    let (stream, _) = peer.accept().unwrap();
                    let methods = crate::tests::serve_mock_codex_control(stream, |request| {
                        Some(match request["method"].as_str().unwrap() {
                            "initialize" => json!({}),
                            "thread/read" => json!({"thread":{
                                "id": THREAD, "status": {"type": "active"}, "canAcceptDirectInput": true
                            }}),
                            "thread/turns/list" => json!({
                                "data": [{"id": "turn-1", "status": "inProgress", "items": [], "itemsView": "notLoaded"}],
                                "nextCursor": null, "backwardsCursor": null
                            }),
                            "turn/steer" => json!({"turnId": "turn-1"}),
                            method => panic!("unexpected Codex method {method}"),
                        })
                    });
                    assert_eq!(
                        methods,
                        [
                            "initialize",
                            "initialized",
                            "thread/read",
                            "thread/turns/list",
                            "turn/steer"
                        ]
                    );
                })
            }),
            Mode::DirectRouteFenceThenBusyRollout => None,
        };

        let holder_handle = std::sync::Arc::new(std::sync::Mutex::new(None));
        let holder_slot = holder_handle.clone();
        let setup_hub = hub.clone();
        let setup_sessions = sessions.clone();
        let setup_rollout = rollout.clone();
        let setup_cwd = tmp.path().to_path_buf();
        api::before_next_prompt_dispatch(move || {
            fs::create_dir_all(&setup_sessions).unwrap();
            let meta = json!({"type":"session_meta","payload":{"id":THREAD,"cwd":setup_cwd}});
            fs::write(&setup_rollout, format!("{meta}\n")).unwrap();
            install_route(&setup_hub, THREAD, generation);

            if matches!(mode, Mode::DirectRouteFenceThenBusyRollout) {
                let busy_rollout = setup_rollout.clone();
                api::before_next_transient_busy_retry(move || {
                    let mut turn = crate::prompt_completion::test_turn(
                        &stamp::now().to_string(),
                        "active",
                        "earlier input",
                    );
                    turn[2]["payload"]["phase"] = json!("commentary");
                    let mut file = fs::OpenOptions::new()
                        .append(true)
                        .open(&busy_rollout)
                        .unwrap();
                    for row in &turn[..3] {
                        use std::io::Write;
                        writeln!(file, "{row}").unwrap();
                    }
                });
            }

            let (tx, rx) = std::sync::mpsc::channel();
            let holder_hub = setup_hub.clone();
            let handle = std::thread::spawn(move || {
                let mut env = api::lifecycle_env(&holder_hub);
                env.runtime = &lifecycle::TmuxRuntime;
                lifecycle::with_lifecycle_fence(&env, "seat", "prepare", |_| {
                    tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(35));
                    Ok(())
                })
                .unwrap();
            });
            rx.recv().unwrap();
            *holder_slot.lock().unwrap() = Some(handle);
        });

        api::reset_transient_busy_attempts();
        let response = if let Some(item_id) = queued_item_id.as_deref() {
            handle_http_request(
                &hub,
                &HttpRequest::new(
                    "POST",
                    format!("/api/v1/sessions/{legacy}/queue/{item_id}/send-now"),
                )
                .with_header("Authorization", format!("Bearer {OWNER}"))
                .with_json_body(&json!({})),
            )
            .json_value()
            .unwrap()
        } else {
            post(&hub, &legacy, false, false)
        };
        if let Some(handle) = holder_handle.lock().unwrap().take() {
            handle.join().unwrap();
        }
        assert!(
            api::transient_busy_attempts() >= 2,
            "expected transient busy retry, got {} attempts: {response}",
            api::transient_busy_attempts()
        );
        match mode {
            Mode::DirectRouteFenceSucceeds | Mode::QueuedSendNowRouteFenceSucceeds => {
                assert_eq!(response["delivered"], true, "{response}");
                assert_eq!(response["session_id"], THREAD, "{response}");
                server.unwrap().join().unwrap();
                assert!(!hub.has_in_flight_session(&legacy));
                let completion = hub.codex_in_flight_completion(THREAD).expect(
                    "rediscovered legacy target should record completion under native thread",
                );
                assert!(
                    completion.has_pre_submit_cursor(),
                    "retry should preserve rediscovered rollout cursor"
                );
                if matches!(mode, Mode::DirectRouteFenceSucceeds) {
                    assert_eq!(response["delivery_stage"], "vendor_queued", "{response}");
                    assert!(
                        completion.has_native_queue_receipt(),
                        "retry should preserve native queue receipt"
                    );
                } else {
                    assert_eq!(
                        response["delivery_stage"], "app_server_accepted",
                        "{response}"
                    );
                    assert!(hub.session_queue(&legacy).is_empty());
                }
            }
            Mode::DirectRouteFenceThenBusyRollout => {
                assert_eq!(api::transient_busy_attempts(), 2);
                assert_eq!(response["queued"], true, "{response}");
                assert_eq!(response["session_id"], THREAD, "{response}");
                assert_eq!(hub.session_queue(THREAD).len(), 1);
                assert!(hub.session_queue(&legacy).is_empty());
                assert_fixture_idle(&listener);
                assert!(observe(&hub).snapshot.is_none());
            }
        }
    }
}

#[test]
fn pending_hosted_handback_holds_queued_send_now_and_drain_without_retry_spin_then_refuses_tombstoned_predecessor()
 {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    assert!(!Refusal::HandbackPending.should_retry_in_request());

    for (send_now, write_tombstone_file) in [(false, false), (true, false), (true, true)] {
        let tmp = private_dir();
        let hub = state(&tmp);
        let generation = Uuid::now_v7();
        install_route(&hub, THREAD, generation);
        crate::discovery::note_route_file_scan(hub.route_files(), Instant::now());
        let (_binary, calls) = record_vendor_calls(&tmp);
        let (_control, listener) = queue_listener(&tmp);
        let mut predecessor = hosted_record(THREAD, generation);
        predecessor.supervisor_transfer = true;
        predecessor.runtime_spawned = true;
        save_record(&hub, &predecessor);
        let primary = hub.route_files().primary();
        let route = |thread_id: &str| VendorRoute::codex(thread_id.into(), Some(tmp.path().into()));
        let assignment = format!("urn:uuid:{}", Uuid::now_v7());
        let save_handback = |published| {
            let recovery = serde_json::from_value::<lifecycle::HostedRespawnState>(json!({
                "handback": {
                    "generation": generation,
                    "predecessor": THREAD,
                    "successor": OTHER,
                    "successor_route": route(OTHER),
                    "assignment": assignment,
                    "predecessor_route": route(THREAD),
                    "primary": primary,
                    "runtime_released": published,
                    "published": published,
                }
            }))
            .unwrap();
            lifecycle::save_hosted_respawn_state(
                &*hub.open_store().unwrap(),
                "codex:seat",
                &recovery,
                "fixture",
            )
            .unwrap();
        };

        // Direct HTTP prompt under pending handback refuses immediately without spinning
        // for the 250ms transient-busy retry budget.
        save_handback(false);
        api::reset_transient_busy_attempts();
        let direct_started = Instant::now();
        let direct = post(&hub, THREAD, false, false);
        assert_eq!(direct["delivery_stage"], "refused", "{direct}");
        assert_eq!(
            direct["refusal_reason"], "route_registration_busy",
            "{direct}"
        );
        assert_eq!(api::transient_busy_attempts(), 1);
        assert!(
            direct_started.elapsed() < Duration::from_millis(250),
            "direct handback refusal should not spin for retry budget"
        );
        assert_fixture_idle(&listener);
        assert!(!calls.exists());

        // Enqueue while busy, then verify queued Send Now and auto-drain stay Pending
        // with hold_reason="route_registration_busy" and zero writes.
        hub.mark_session_in_flight_from_turns(THREAD, &[]);
        let admission = post(&hub, THREAD, false, false);
        let item = admission["queue"][0]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{admission}"));
        hub.clear_session_in_flight(THREAD);

        if send_now {
            api::reset_transient_busy_attempts();
            let send_now_started = Instant::now();
            let held = send_queued_now(&hub, item);
            assert_eq!(held["delivery_stage"], "held", "{held}");
            assert_eq!(held["hold_reason"], "route_registration_busy", "{held}");
            assert!(held.get("refusal_reason").is_none(), "{held}");
            assert_eq!(held["delivered"], false, "{held}");
            assert_eq!(api::transient_busy_attempts(), 1);
            assert!(
                send_now_started.elapsed() < Duration::from_millis(250),
                "queued send-now handback hold should not spin for retry budget"
            );
        } else {
            crate::api::drain_ready_session_queues(&hub);
        }
        assert_fixture_idle(&listener);
        assert!(!calls.exists());
        assert!(observe(&hub).snapshot.is_none());

        let held_queue = hub.session_queue(THREAD);
        assert_eq!(held_queue.len(), 1);
        assert_eq!(held_queue[0].id, item);
        assert_eq!(
            held_queue[0].delivery_state,
            crate::QueuedDeliveryState::Pending
        );
        assert_eq!(
            held_queue[0].hold_reason.as_deref(),
            Some("route_registration_busy")
        );
        assert_eq!(held_queue[0].refusal_reason, None);
        assert!(!hub.is_composer_held_prompt(THREAD, item));

        // Finish handback and tombstone predecessor, publishing the external successor.
        predecessor.status = lifecycle::STATUS_DECOMMISSIONED.into();
        predecessor.runtime_spawned = false;
        predecessor.hydration_generation = None;
        predecessor.tombstone_ids.push(THREAD.into());
        save_record(&hub, &predecessor);
        if write_tombstone_file {
            fl_wire::identity::ensure_decommissioned_session_id(
                hub.config.home_override.as_deref(),
                THREAD,
            )
            .unwrap();
        }
        let mut external = RouteTable::default();
        external.upsert_external_rebind(
            "seat",
            THREAD.parse().unwrap(),
            OTHER.parse().unwrap(),
            tmp.path().to_path_buf(),
            stamp::now(),
        );
        external.save(Some(&primary)).unwrap();
        save_handback(true);

        if send_now {
            if write_tombstone_file {
                // Auto-drain skips tombstoned thread queues without replaying to successor.
                crate::api::drain_ready_session_queues(&hub);
                assert_fixture_idle(&listener);
                assert!(!calls.exists());
            }
            let refused = send_queued_now(&hub, item);
            assert_eq!(refused["delivery_stage"], "refused", "{refused}");
            assert_eq!(refused["failure_stage"], "Route", "{refused}");
        } else {
            crate::api::drain_ready_session_queues(&hub);
        }
        let final_queue = hub.session_queue(THREAD);
        assert_eq!(final_queue.len(), 1);
        assert_eq!(final_queue[0].id, item);
        assert_eq!(
            final_queue[0].delivery_state,
            crate::QueuedDeliveryState::Refused
        );
        assert_eq!(final_queue[0].hold_reason, None);
        assert_fixture_idle(&listener);
        assert!(!calls.exists());
        assert!(observe(&hub).snapshot.is_none());

        // Never replayed on later drain ticks; only a fresh prompt reaches the successor.
        crate::api::drain_ready_session_queues(&hub);
        assert_fixture_idle(&listener);
        assert!(!calls.exists());
        post_with_queue_ack(&hub, &listener, OTHER, &calls);
        assert_eq!(fs::read_to_string(&calls).unwrap(), format!("{OTHER}\n"));
    }
}

#[test]
fn passive_busy_route_admission_requires_an_exact_saved_registration() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for saved in [false, true] {
        let tmp = private_dir();
        let hub = state(&tmp);
        let codex_home = tmp.path().join(".codex");
        let sessions = codex_home.join("sessions/2026/12/07");
        fs::create_dir_all(&sessions).unwrap();
        let _home = RestoreEnv::set("CODEX_HOME", &codex_home);
        let rollout = sessions.join(format!("rollout-2026-12-07T01-00-00-{THREAD}.jsonl"));
        let index = json!({"id":THREAD,"agentName":"seat","cwd":tmp.path()});
        fs::write(codex_home.join("session_index.jsonl"), format!("{index}\n")).unwrap();
        let meta = json!({"type":"session_meta","payload":{"id":THREAD,"cwd":tmp.path()}});
        let mut turn = crate::prompt_completion::test_turn(
            &stamp::now().to_string(),
            "active",
            "earlier input",
        );
        turn[2]["payload"]["phase"] = json!("commentary");
        let mut transcript = std::iter::once(&meta)
            .chain(turn[..3].iter())
            .map(|row| format!("{row}\n"))
            .collect::<String>();
        fs::write(&rollout, &transcript).unwrap();
        if saved {
            crate::discovery::scan_and_save_route_table(hub.route_files());
        }

        let socket = tmp.path().join("control.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
        let admission = post(&hub, THREAD, false, false);
        if saved {
            assert_eq!(admission["session_id"], THREAD, "{admission}");
            assert_eq!(admission["queued"], true, "{admission}");
            assert_eq!(
                hub.session_queue(THREAD)[0].delivery_state,
                crate::QueuedDeliveryState::Pending
            );
        } else {
            assert_eq!(admission["delivery_stage"], "refused", "{admission}");
            assert_eq!(admission["refusal_reason"], "target_unverified");
            assert!(hub.session_queue(THREAD).is_empty());
            // Later persistence must never dispatch the refused submission.
            crate::discovery::scan_and_save_route_table(hub.route_files());
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let server = saved.then(|| {
            listener.set_nonblocking(false).unwrap();
            std::thread::spawn(move || {
                serve_queue_add(listener, THREAD, |params| {
                    Some(crate::tests::codex_queue_add_ack(params))
                });
            })
        });

        transcript.push_str(&format!("{}\n", turn[3]));
        fs::write(&rollout, &transcript).unwrap();
        crate::api::drain_ready_session_queues(&hub);
        assert!(hub.session_queue(THREAD).is_empty());
        if let Some(server) = server {
            server.join().unwrap();
        }
    }
}

#[test]
fn missing_initialized_journal_is_unavailable_and_never_recreated() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let opened = journal(&hub);
    let intent = opened.stage(THREAD, "a".repeat(64)).unwrap();
    let path = opened.files.path.join(JOURNAL.to_str().unwrap());
    fs::remove_file(&path).unwrap();
    drop(opened);

    assert_retained_degraded_evidence(&hub, &serde_json::to_value(&intent).unwrap());
    assert!(open_workspace_journal(&hub).is_err());
    assert!(!path.exists());
}

#[test]
fn journal_unavailability_refuses_before_vendor_and_cleans_unsubmitted_attachments() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let opened = journal(&hub);
    let journal_file = opened.files.path.join(JOURNAL.to_str().unwrap());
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
    let hub_id = saved_checkpoint(&journal).snapshot.hub_id;
    let mode = |name| fs::metadata(journal.files.path.join(name)).unwrap().mode() & 0o777;
    assert_eq!(mode(JOURNAL.to_str().unwrap()), 0o600);
    assert_eq!(mode("journal.lock"), 0o600);
    assert_eq!(mode(""), 0o700);
    assert!(matches!(
        journal.stage(THREAD, "b".repeat(64)),
        Err(StageError::Pending)
    ));

    journal.settle(&first).unwrap();
    let second = journal.stage(THREAD, registration).unwrap();
    assert_ne!(first.attempt_id, second.attempt_id);
    journal.settle(&first).unwrap();
    let mut checkpoint = saved_checkpoint(&journal);
    let snapshot = &mut checkpoint.snapshot;
    assert_eq!(snapshot.hub_id, hub_id);
    assert_eq!(snapshot.pending[0].attempt_id, second.attempt_id);
    for index in 1..MAX_PENDING {
        let mut intent = second.clone();
        intent.attempt_id = Uuid::now_v7();
        intent.thread_id = format!("native-{index}");
        snapshot.pending.push(intent);
    }
    journal.files.write_json(JOURNAL, snapshot).unwrap();
    checkpoint.publish(&journal.authority).unwrap();
    assert!(matches!(
        journal.stage(OTHER, "c".repeat(64)),
        Err(StageError::Unavailable)
    ));
    assert_eq!(
        saved_checkpoint(&journal).snapshot.pending.len(),
        MAX_PENDING
    );
}

#[test]
fn interrupted_settlement_and_lost_before_image_preserve_the_unresolved_checkpoint() {
    for interrupted_at in 0..=5 {
        let tmp = private_dir();
        let hub = state(&tmp);
        let opened = journal(&hub);
        let first = opened.stage(THREAD, "a".repeat(64)).unwrap();
        let mut checkpoint = saved_checkpoint(&opened);
        checkpoint.phase = CheckpointPhase::Settling;
        opened
            .authority
            .write_json(CHECKPOINT, &checkpoint)
            .unwrap();
        if interrupted_at >= 1 {
            checkpoint.publish(&opened.authority).unwrap();
        }
        if interrupted_at >= 2 {
            opened
                .files
                .write_json(BEFORE_SETTLE, &checkpoint.snapshot)
                .unwrap();
        }
        if interrupted_at >= 3 {
            checkpoint.snapshot.pending.clear();
            opened
                .files
                .write_json(JOURNAL, &checkpoint.snapshot)
                .unwrap();
        }
        if interrupted_at >= 4 {
            opened.files.remove_file(BEFORE_SETTLE).unwrap();
            opened.files.directory.sync_all().unwrap();
        }
        if interrupted_at == 5 {
            // Terminal checkpoint reached disk, but the independent witness
            // still carries the unsettled attempt.
            checkpoint.phase = CheckpointPhase::Ready;
            checkpoint.revision = Uuid::now_v7();
            opened
                .authority
                .write_json(CHECKPOINT, &checkpoint)
                .unwrap();
        }
        drop(opened);

        let observation = observe(&hub);
        assert!(!observation.available);
        assert_eq!(
            observation.snapshot.unwrap().pending[0].attempt_id,
            first.attempt_id
        );
        assert!(open_workspace_journal(&hub).is_err());
    }
}

#[test]
fn workspace_checkpoint_fences_journal_rollback_and_preserves_unknown_versions() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let opened = journal(&hub);
    let path = opened.files.path.join(JOURNAL.to_str().unwrap());
    let initial = fs::read(&path).unwrap();
    let intent = opened.stage(THREAD, "a".repeat(64)).unwrap();
    let mut future = saved_checkpoint(&opened).snapshot;
    drop(opened);

    fs::write(&path, &initial).unwrap();
    assert!(open_workspace_journal(&hub).is_err());
    assert_eq!(fs::read(&path).unwrap(), initial);
    assert_eq!(
        observe(&hub).snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );

    future.version += 1;
    let unknown = serde_json::to_vec(&future).unwrap();
    fs::write(&path, &unknown).unwrap();
    assert!(open_workspace_journal(&hub).is_err());
    assert_eq!(fs::read(&path).unwrap(), unknown);
}

#[test]
fn restore_guard_on_served_owner_and_exclusive_handoff_both_fence_admission_only() {
    let tmp = private_dir();
    let mut hub = state(&tmp);
    hub.store_backend = Some(fl_store::BackendKind::Ferro);
    let workspace = Workspace::from_hub(&hub).unwrap();
    let owner = tmp.path().join("served.fls");
    let socket = fl_store::default_socket_path_for_store(&workspace.physical);
    let _server =
        fl_store::FerroStoreServer::bind_unix(&socket, fl_store::FerroStore::open(&owner).unwrap())
            .unwrap();
    let opened = journal(&hub);
    let intent = opened.stage(THREAD, "a".repeat(64)).unwrap();
    drop(opened);

    let fence = workspace
        .lock_authority(LockMode::Exclusive)
        .unwrap()
        .unwrap();
    assert!(open_workspace_journal(&hub).is_err());
    assert_eq!(
        observe(&hub).snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
    drop(fence);

    let guard = append_suffix(&owner, ".restore-guard");
    fs::write(&guard, b"present, even though malformed").unwrap();
    assert!(open_workspace_journal(&hub).is_err());
    assert_eq!(
        observe(&hub).snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
    fs::remove_file(guard).unwrap();
    let reopened = journal(&hub);
    assert!(matches!(
        reopened.stage(THREAD, "b".repeat(64)),
        Err(StageError::Pending)
    ));
}

#[test]
fn checkpoint_move_phase_fences_even_without_a_standalone_move_record() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let opened = journal(&hub);
    let intent = opened.stage(THREAD, "a".repeat(64)).unwrap();
    let mut checkpoint = saved_checkpoint(&opened);
    checkpoint.phase = CheckpointPhase::MovePrepared {
        operation_id: Uuid::now_v7(),
        proof_digest: Sha256::digest(b"move proof fixture").into(),
    };
    checkpoint.publish(&opened.authority).unwrap();
    drop(opened);

    assert!(open_workspace_journal(&hub).is_err());
    assert_eq!(
        observe(&hub).snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
}

fn send_unconfirmed_to_fixture(hub: &HubState, listener: &UnixListener) {
    let fixture = listener.try_clone().unwrap();
    let authority =
        authority_path(&Workspace::logical_path(&hub.config.store_path).unwrap()).unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = fixture.accept().unwrap();
        let mut pending_at_write = None;
        let methods = crate::tests::serve_mock_codex_control(stream, |request| {
            Some(match request["method"].as_str().unwrap() {
                "initialize" => json!({}),
                "thread/read" => json!({"thread":{
                    "id":THREAD, "status":{"type":"active"}, "canAcceptDirectInput":true
                }}),
                "thread/turns/list" => json!({
                    "data":[{"id":"fixture-turn","status":"inProgress","items":[],"itemsView":"notLoaded"}],
                    "nextCursor":null,"backwardsCursor":null
                }),
                "turn/steer" => {
                    let checkpoint = Checkpoint::read_witness(&authority).unwrap();
                    let bytes = fs::read_to_string(witness_path(&authority)).unwrap();
                    assert!(!bytes.contains(PROMPT));
                    assert_eq!(checkpoint.snapshot.pending.len(), 1);
                    pending_at_write = Some(checkpoint.snapshot.pending[0].attempt_id);
                    return None; // The request arrived; there is no receipt.
                }
                method => panic!("unexpected Codex method {method}"),
            })
        });
        (methods, pending_at_write.unwrap())
    });
    let result = post(hub, THREAD, true, false);
    assert_eq!(result["delivery_stage"], "unconfirmed", "{result}");
    let (methods, attempt) = server.join().unwrap();
    assert_eq!(
        methods,
        [
            "initialize",
            "initialized",
            "thread/read",
            "thread/turns/list",
            "turn/steer"
        ]
    );
    let observed = observe_http(hub, OWNER).json_value().unwrap();
    assert_eq!(
        observed["codex_direct_journal"]["pending"][0]["attempt_id"],
        json!(attempt)
    );
    listener.set_nonblocking(true).unwrap();
}

fn assert_fixture_idle(listener: &UnixListener) {
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

fn assert_retained_degraded_evidence(hub: &HubState, pending: &Value) {
    let observed = observe_http(hub, OWNER).json_value().unwrap();
    assert_eq!(observed["codex_direct_journal_available"], false);
    assert_eq!(
        observed["codex_direct_journal"]["pending"],
        json!([pending])
    );
    assert_eq!(
        observed["unconfirmed_dispatches"][0]["id"],
        pending["attempt_id"]
    );
    assert_eq!(observe_http(hub, "peer-tok-secret").status, 403);
}

fn assert_journal_refusal(hub: &HubState) {
    let response = post(hub, THREAD, true, false);
    assert_eq!(response["delivery_stage"], "refused", "{response}");
    assert_eq!(response["refusal_reason"], "codex_journal_unavailable");
}

#[derive(Clone, Copy)]
enum RestoredFiles {
    Checkpoint,
    JournalAndCheckpoint,
    Authority,
}

fn assert_rollback_is_fenced(restored: RestoredFiles) {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let live = state(&tmp);
    install_route(&live, THREAD, Uuid::now_v7());
    let opened = journal(&live);
    let authority = opened.authority.path.clone();
    let checkpoint = authority.join(CHECKPOINT.to_str().unwrap());
    let primary = opened.files.path.join(JOURNAL.to_str().unwrap());
    drop(opened);

    let backup = tmp.path().join("backup");
    let status = std::process::Command::new("/usr/bin/cp")
        .arg("-a")
        .arg(&authority)
        .arg(&backup)
        .status()
        .unwrap();
    assert!(status.success());

    let socket = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    send_unconfirmed_to_fixture(&live, &listener);
    let healthy = observe_http(&live, OWNER).json_value().unwrap();
    assert_eq!(healthy["codex_direct_journal_available"], true);
    let pending = &healthy["codex_direct_journal"]["pending"][0];
    assert_eq!(pending["thread_id"], THREAD);
    let config = live.config.clone();
    drop(live);

    match restored {
        RestoredFiles::Checkpoint | RestoredFiles::JournalAndCheckpoint => {
            fs::copy(backup.join(CHECKPOINT.to_str().unwrap()), checkpoint).unwrap();
            if matches!(restored, RestoredFiles::JournalAndCheckpoint) {
                fs::copy(
                    backup.join(primary.strip_prefix(&authority).unwrap()),
                    primary,
                )
                .unwrap();
            }
        }
        RestoredFiles::Authority => {
            fs::rename(&authority, tmp.path().join("after-native-write")).unwrap();
            fs::rename(&backup, &authority).unwrap();
        }
    }

    let restarted = HubState::new(config);
    assert_retained_degraded_evidence(&restarted, pending);
    assert_journal_refusal(&restarted);
    assert_fixture_idle(&listener);
}

#[test]
fn stale_copied_checkpoint_is_degraded_and_retains_the_original_native_attempt() {
    assert_rollback_is_fenced(RestoredFiles::Checkpoint);
}

#[test]
fn stale_copied_primary_and_checkpoint_cannot_hide_the_original_native_attempt() {
    assert_rollback_is_fenced(RestoredFiles::JournalAndCheckpoint);
}

#[test]
fn stale_copied_authority_cannot_hide_the_original_native_attempt() {
    assert_rollback_is_fenced(RestoredFiles::Authority);
}

#[test]
fn second_store_leaf_symlink_cannot_start_an_independent_journal() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let mut live = state(&tmp);
    let owner = tmp.path().join("owner.fls");
    drop(fl_store::open_store(&owner).unwrap());
    let a = tmp.path().join("a.fls");
    let b = tmp.path().join("b.fls");
    symlink(&owner, &a).unwrap();
    symlink(&owner, &b).unwrap();
    live.config.store_path = a;
    install_route(&live, THREAD, Uuid::now_v7());

    let socket = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    send_unconfirmed_to_fixture(&live, &listener);
    let before = observe_http(&live, OWNER).json_value().unwrap();

    let mut other = live.config.clone();
    other.store_path = b;
    let competing = HubState::new(other);
    let competing_authority = journal_path(&competing)
        .unwrap()
        .parent()
        .unwrap()
        .to_owned();
    assert_eq!(
        observe_http(&competing, OWNER).json_value().unwrap()["codex_direct_journal_available"],
        false
    );
    assert_journal_refusal(&competing);
    assert_fixture_idle(&listener);
    assert!(!competing_authority.exists());
    let after = observe_http(&live, OWNER).json_value().unwrap();
    assert_eq!(after["codex_direct_journal_available"], true);
    assert_eq!(
        after["codex_direct_journal"],
        before["codex_direct_journal"]
    );
}

fn owner_claim_fixture(tmp: &TempDir) -> (PathBuf, PathBuf, Uuid) {
    let owner = tmp.path().canonicalize().unwrap().join("owner.fls");
    File::create(&owner).unwrap();
    let authority = authority_path(&owner).unwrap();
    (owner, authority, Uuid::now_v7())
}

#[test]
fn owner_claim_files_reserve_an_empty_namespace_and_verify_both_records() {
    let tmp = private_dir();
    let (owner, authority, hub_id) = owner_claim_fixture(&tmp);
    let workspace = Workspace::new(&owner, Some(fl_store::BackendKind::Ferro), None).unwrap();
    let records = OwnerClaim::paths(&owner);

    assert!(OwnerClaim::verify(&owner, &authority, hub_id).is_err());
    assert!(records.iter().all(|path| !path.exists()));
    let unclaimed = || unclaimed_owner(&workspace, &authority, || workspace.owner());
    assert_eq!(unclaimed().unwrap().path, owner);

    OwnerClaim::reserve(&owner, &authority, hub_id).unwrap();
    OwnerClaim::verify(&owner, &authority, hub_id).unwrap();
    let original = records.each_ref().map(|path| fs::read(path).unwrap());
    assert_eq!(original[0], original[1]);
    assert!(unclaimed().is_err());

    OwnerClaim::reserve(&owner, &authority, hub_id).unwrap();
    assert!(OwnerClaim::reserve(&owner, &authority, Uuid::now_v7()).is_err());
    assert_eq!(records.map(|path| fs::read(path).unwrap()), original);
}

#[test]
fn owner_claim_files_refuse_to_repair_either_missing_record() {
    for missing in 0..2 {
        let tmp = private_dir();
        let (owner, authority, hub_id) = owner_claim_fixture(&tmp);
        let workspace = Workspace::new(&owner, Some(fl_store::BackendKind::Ferro), None).unwrap();
        let records = OwnerClaim::paths(&owner);
        OwnerClaim::reserve(&owner, &authority, hub_id).unwrap();
        fs::remove_file(&records[missing]).unwrap();
        let surviving = &records[1 - missing];
        let original = fs::read(surviving).unwrap();

        assert!(unclaimed_owner(&workspace, &authority, || workspace.owner()).is_err());
        assert!(OwnerClaim::verify(&owner, &authority, hub_id).is_err());
        assert!(OwnerClaim::reserve(&owner, &authority, hub_id).is_err());
        assert!(!records[missing].exists());
        assert_eq!(fs::read(surviving).unwrap(), original);
    }
}

#[test]
fn owner_claim_files_refuse_to_repair_either_malformed_record() {
    for malformed in 0..2 {
        let tmp = private_dir();
        let (owner, authority, hub_id) = owner_claim_fixture(&tmp);
        let records = OwnerClaim::paths(&owner);
        OwnerClaim::reserve(&owner, &authority, hub_id).unwrap();
        fs::write(&records[malformed], b"{").unwrap();
        let original = records.each_ref().map(|path| fs::read(path).unwrap());

        assert!(OwnerClaim::verify(&owner, &authority, hub_id).is_err());
        assert!(OwnerClaim::reserve(&owner, &authority, hub_id).is_err());
        assert_eq!(records.map(|path| fs::read(path).unwrap()), original);
    }
}

#[test]
fn owner_claim_files_refuse_mixed_reservations() {
    let first = private_dir();
    let second = private_dir();
    let (owner, authority, hub_id) = owner_claim_fixture(&first);
    let (other_owner, other_authority, other_hub) = owner_claim_fixture(&second);
    let records = OwnerClaim::paths(&owner);
    let [_, other_witness] = OwnerClaim::paths(&other_owner);
    OwnerClaim::reserve(&owner, &authority, hub_id).unwrap();
    OwnerClaim::reserve(&other_owner, &other_authority, other_hub).unwrap();
    fs::copy(other_witness, &records[1]).unwrap();
    let original = records.each_ref().map(|path| fs::read(path).unwrap());

    assert!(OwnerClaim::verify(&owner, &authority, hub_id).is_err());
    assert!(OwnerClaim::reserve(&owner, &authority, hub_id).is_err());
    assert_eq!(records.map(|path| fs::read(path).unwrap()), original);
}

#[test]
fn owner_claim_serializes_competing_initializers_and_survives_missing_authority() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let store = tmp.path().join("owner.fls");
    drop(fl_store::open_store(&store).unwrap());
    let mut first = state(&tmp);
    let mut second = state(&tmp);
    for (hub, name) in [(&mut first, "a.fls"), (&mut second, "b.fls")] {
        let alias = tmp.path().join(name);
        symlink(&store, &alias).unwrap();
        hub.config.store_path = alias;
    }

    // Both initializers have completed their preflight before either reserves.
    // Stop the winner immediately after the durable reservation.
    let barrier = std::sync::Barrier::new(2);
    let initialize = |hub: &HubState| {
        let workspace = Workspace::from_hub(hub).unwrap();
        let authority = authority_path(&workspace.logical).unwrap();
        let owner = unclaimed_owner(&workspace, &authority, || workspace.owner()).unwrap();
        let hub_id = Uuid::now_v7();
        barrier.wait();
        OwnerClaim::reserve(&owner.path, &authority, hub_id)
    };
    std::thread::scope(|scope| {
        let a = scope.spawn(|| initialize(&first));
        let b = scope.spawn(|| initialize(&second));
        assert_ne!(a.join().unwrap().is_ok(), b.join().unwrap().is_ok());
    });

    let evidence = OwnerClaim::path(&store);
    let reserved = fs::read(&evidence).unwrap();
    let socket = tmp.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    install_route(&first, THREAD, Uuid::now_v7());
    for hub in [&first, &second] {
        assert_journal_refusal(hub);
        assert!(!journal_path(hub).unwrap().parent().unwrap().exists());
        let observation = observe_http(hub, OWNER).json_value().unwrap();
        assert_eq!(observation["codex_direct_journal_available"], false);
        assert_eq!(observation["codex_direct_journal"], Value::Null);
    }
    assert_eq!(fs::read(evidence).unwrap(), reserved);
    assert_fixture_idle(&listener);
}

#[test]
fn checkpoint_from_before_a_completed_settlement_is_stale_even_when_both_sets_are_empty() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let opened = journal(&hub);
    let saved = tmp.path().join("old-checkpoint");
    let checkpoint = opened.authority.path.join(CHECKPOINT.to_str().unwrap());
    fs::copy(&checkpoint, &saved).unwrap();
    let intent = opened.stage(THREAD, "a".repeat(64)).unwrap();
    opened.settle(&intent).unwrap();
    assert!(saved_checkpoint(&opened).snapshot.pending.is_empty());
    drop(opened);

    fs::copy(saved, checkpoint).unwrap();
    let observed = observe_http(&hub, OWNER).json_value().unwrap();
    assert_eq!(observed["codex_direct_journal_available"], false);
    assert_eq!(observed["codex_direct_journal"]["pending"], json!([]));
    assert!(open_workspace_journal(&hub).is_err());
}

#[test]
fn served_ferro_owner_refuses_a_group_writable_prefix_before_private_store_dirs() {
    let tmp = private_dir();
    let mut hub = state(&tmp);
    let prefix = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o750))
        .tempdir()
        .unwrap();
    fs::set_permissions(prefix.path(), fs::Permissions::from_mode(0o750)).unwrap();
    let local = prefix.path().join(".local");
    let share = local.join("share");
    let directory = share.join("fl");
    for (path, mode) in [(&local, 0o775), (&share, 0o700), (&directory, 0o700)] {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    hub.config.store_path = directory.join("fl.redb");
    hub.store_backend = Some(fl_store::BackendKind::Ferro);
    let physical = directory.join("fl.fls");
    let socket = fl_store::default_socket_path_for_store(&physical);
    let _server = fl_store::FerroStoreServer::bind_unix(
        &socket,
        fl_store::FerroStore::open(&physical).unwrap(),
    )
    .unwrap();
    assert_eq!(hub.open_store().unwrap().registry_path().unwrap(), physical);

    let error = open_workspace_journal(&hub).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("requires a private path"));
    assert!(error.to_string().contains(local.to_str().unwrap()));
    assert!(!OwnerClaim::path(&physical).exists());
    assert!(!journal_path(&hub).unwrap().parent().unwrap().exists());
    assert!(!observe(&hub).available);

    // Changing only the reported ancestor mode makes this same served
    // logical/physical pairing admissible. No production path is involved.
    fs::set_permissions(&local, fs::Permissions::from_mode(0o750)).unwrap();
    drop(journal(&hub));
    assert!(observe(&hub).available);
}

#[test]
fn interrupted_stage_exposes_only_the_previous_committed_witness() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let opened = journal(&hub);
    let intent = opened.stage(OTHER, "a".repeat(64)).unwrap();
    let mut checkpoint = saved_checkpoint(&opened);
    checkpoint.revision = Uuid::now_v7();
    checkpoint.snapshot.pending.push(Intent {
        attempt_id: Uuid::now_v7(),
        thread_id: THREAD.into(),
        ..intent.clone()
    });
    opened
        .files
        .write_json(JOURNAL, &checkpoint.snapshot)
        .unwrap();
    opened
        .authority
        .write_json(CHECKPOINT, &checkpoint)
        .unwrap();
    drop(opened);

    // The staged row cannot have reached Codex without the final publication.
    assert_retained_degraded_evidence(&hub, &serde_json::to_value(&intent).unwrap());
    assert!(open_workspace_journal(&hub).is_err());
}

#[test]
fn a_damaged_witness_cannot_supply_degraded_pending_metadata() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let opened = journal(&hub);
    opened.stage(THREAD, "a".repeat(64)).unwrap();
    let path = witness_path(&opened.authority.path);
    drop(opened);

    // Retain valid JSON and a well-formed native ID, but break the digest.
    let witness = fs::read_to_string(&path).unwrap().replace(THREAD, OTHER);
    fs::write(&path, witness).unwrap();
    let observation = observe_http(&hub, OWNER).json_value().unwrap();
    assert_eq!(observation["codex_direct_journal_available"], false);
    assert_eq!(observation["codex_direct_journal"], Value::Null);
    assert_eq!(observation["unconfirmed_dispatches"], json!([]));
    assert!(open_workspace_journal(&hub).is_err());
}

#[derive(Clone, Copy)]
enum CompactEntry {
    Direct,
    Bulk,
}

impl CompactEntry {
    fn call(self, hub: &HubState) -> Value {
        let (path, body) = match self {
            Self::Direct => (
                format!("/api/v1/sessions/{THREAD}/prompt"),
                json!({"prompt":"/compact","send_now":true}),
            ),
            Self::Bulk => (
                "/api/v1/sessions/bulk-action".into(),
                json!({"action":"compact"}),
            ),
        };
        let response = handle_http_request(
            hub,
            &HttpRequest::new("POST", path)
                .with_header("Authorization", format!("Bearer {OWNER}"))
                .with_json_body(&body),
        );
        assert_eq!(response.status, 200);
        response.json_value().unwrap()
    }

    fn assert_refused(self, response: Value) {
        match self {
            Self::Direct => {
                assert_eq!(response["delivery_stage"], "refused", "{response}");
                assert_eq!(response["refusal_reason"], "codex_journal_unavailable");
            }
            Self::Bulk => {
                assert_eq!(response["succeeded"], 0, "{response}");
                assert_eq!(
                    response["results"],
                    json!([{"session_id":THREAD,"ok":false,"error":Refusal::Unavailable.to_string()}])
                );
            }
        }
    }

    fn assert_accepted(self, response: Value) {
        match self {
            Self::Direct => {
                assert_eq!(
                    response["delivery_stage"], "compaction_accepted",
                    "{response}"
                );
            }
            Self::Bulk => {
                assert_eq!(response["succeeded"], 1, "{response}");
                assert_eq!(
                    response["results"],
                    json!([{"session_id":THREAD,"ok":true}])
                );
            }
        }
    }
}

fn assert_compact_under_shared_authority(entry: CompactEntry, hub: &HubState, socket: &Path) {
    let listener = UnixListener::bind(socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let journal_path = journal_path(hub).unwrap();
    let mut route_lock_path = hub.route_files().primary().into_os_string();
    route_lock_path.push(".registration.lock");
    let server_listener = listener.try_clone().unwrap();
    let (finished, response_sent) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match server_listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    if !matches!(
                        response_sent.recv_timeout(Duration::from_millis(5)),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                    ) {
                        return false;
                    }
                }
                Err(error) => panic!("Compact did not reach the test socket: {error}"),
            }
        };
        let methods = crate::tests::serve_mock_codex_control(stream, |request| {
            match request["method"].as_str().unwrap() {
                "initialize" => {}
                "thread/compact/start" => {
                    assert_eq!(request["params"]["threadId"], THREAD);
                    let workspace = File::open(journal_path.parent().unwrap()).unwrap();
                    assert!(matches!(
                        workspace.try_lock(),
                        Err(TryLockError::WouldBlock)
                    ));
                    workspace.try_lock_shared().unwrap();
                    File::open(&journal_path).unwrap().try_lock().unwrap();
                    assert!(matches!(
                        File::open(&route_lock_path).unwrap().try_lock(),
                        Err(TryLockError::WouldBlock)
                    ));
                }
                method => panic!("unexpected Codex method {method}"),
            }
            Some(json!({}))
        });
        assert_eq!(
            methods,
            ["initialize", "initialized", "thread/compact/start"]
        );
        true
    });
    let response = entry.call(hub);
    let _ = finished.send(());
    let called = server.join();
    entry.assert_accepted(response);
    assert!(called.unwrap(), "Compact did not reach the test socket");
    assert_fixture_idle(&listener);
    drop(listener);
    fs::remove_file(socket).unwrap();
}

fn check_compact_workspace_move_gate(entry: CompactEntry) {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let opened = journal(&hub);
    let intent = opened.stage(THREAD, "a".repeat(64)).unwrap();
    let authority_path = opened.authority.path.clone();
    let checkpoint_path = authority_path.join(CHECKPOINT.to_str().unwrap());
    let witness = witness_path(&authority_path);
    let journal_file = opened.files.path.join(JOURNAL.to_str().unwrap());
    let ready = fs::read(&checkpoint_path).unwrap();
    let pending = fs::read(&journal_file).unwrap();
    let mut prepared = saved_checkpoint(&opened);
    drop(opened);

    let socket = tmp.path().join("compact.sock");
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let assert_denied = |hub: &HubState| {
        let response = entry.call(hub);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        entry.assert_refused(response);
    };

    let (authority, _) = PrivateDirectory::open(authority_path.clone(), false)
        .unwrap()
        .unwrap();
    authority.lock(LockMode::Exclusive).unwrap();
    assert_denied(&hub);
    assert_eq!(fs::read(&checkpoint_path).unwrap(), ready);

    prepared.phase = CheckpointPhase::MovePrepared {
        operation_id: Uuid::now_v7(),
        proof_digest: Sha256::digest(b"move proof fixture").into(),
    };
    prepared.publish(&authority).unwrap();
    assert!(Checkpoint::read_witness(&authority_path).is_ok_and(|witness| witness == prepared));
    let prepared_witness = fs::read(&witness).unwrap();
    drop(authority);
    let config = hub.config.clone();
    drop(hub);
    let restarted = HubState::new(config);
    restarted.mark_codex_dispatch_unconfirmed(THREAD, crate::UnconfirmedOrigin::Direct);
    assert_denied(&restarted);
    assert_eq!(
        fs::read(&checkpoint_path).unwrap(),
        bounded_json(&prepared).unwrap()
    );
    assert_eq!(fs::read(&witness).unwrap(), prepared_witness);
    assert_eq!(fs::read(&journal_file).unwrap(), pending);
    let observation = observe(&restarted);
    assert!(!observation.available);
    assert_eq!(
        observation.snapshot.unwrap().pending[0].attempt_id,
        intent.attempt_id
    );
    drop(listener);
    fs::remove_file(&socket).unwrap();

    // Simulate a verified abort restoring admission without changing its pending evidence.
    let (authority, _) = PrivateDirectory::open(authority_path, false)
        .unwrap()
        .unwrap();
    authority.lock(LockMode::Exclusive).unwrap();
    prepared.phase = CheckpointPhase::Ready;
    prepared.publish(&authority).unwrap();
    let ready = fs::read(&checkpoint_path).unwrap();
    let ready_witness = fs::read(&witness).unwrap();
    drop(authority);
    assert_compact_under_shared_authority(entry, &restarted, &socket);
    assert_eq!(fs::read(&checkpoint_path).unwrap(), ready);
    assert_eq!(fs::read(&witness).unwrap(), ready_witness);
    assert_eq!(fs::read(&journal_file).unwrap(), pending);
    let queues = restarted.prompt_queues.lock().unwrap();
    assert!(queues.in_flight[THREAD].direct_unconfirmed.is_some());
    assert!(!queues.in_flight[THREAD].unknown_overridden);
}

#[test]
fn direct_compact_obeys_workspace_move_gate() {
    check_compact_workspace_move_gate(CompactEntry::Direct);
}

#[test]
fn bulk_compact_obeys_workspace_move_gate() {
    check_compact_workspace_move_gate(CompactEntry::Bulk);
}

thread_local! {
    pub(super) static FAIL_WITNESS_PARENT_SYNC: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
}

#[test]
fn compact_requires_durable_terminal_store_move_with_visible_checkpoint() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let opened = journal(&hub);
    let intent = opened.stage(THREAD, "a".repeat(64)).unwrap();
    let authority = opened.authority.path.clone();
    let journal_file = opened.files.path.join("journal.json");
    drop(opened);
    let logical = &hub.config.store_path;
    let operation = handoff::codex_journal(
        logical,
        handoff::CodexJournalAction::PrepareMove(tmp.path().join("moved.fls")),
    )
    .unwrap()
    .operation_id
    .unwrap();
    let abort =
        || handoff::codex_journal(logical, handoff::CodexJournalAction::AbortMove(operation));
    FAIL_WITNESS_PARENT_SYNC.set(true);
    let error = abort().unwrap_err();
    assert_eq!(error.to_string(), "injected witness parent sync failure");

    let checkpoint_bytes = || fs::read(authority.join("checkpoint.json")).unwrap();
    let witness_bytes = || fs::read(witness_path(&authority)).unwrap();
    let terminal = (
        checkpoint_bytes(),
        witness_bytes(),
        fs::read(&journal_file).unwrap(),
    );
    let (dir, _) = PrivateDirectory::open(authority.clone(), false)
        .unwrap()
        .unwrap();
    // Reading the checkpoint proves agreement with the sibling witness.
    assert!(Checkpoint::read(&dir).is_ok_and(|copy| copy.phase == CheckpointPhase::Ready));
    drop(dir);
    let recorded = handoff::codex_journal(logical, handoff::CodexJournalAction::Status).unwrap();
    assert_eq!(recorded.phase, "aborted");
    assert_eq!(recorded.operation_id, Some(operation));
    assert_eq!(recorded.pending_count, Some(1));
    assert!(recorded.recorded_result);
    assert_eq!(
        abort().unwrap_err().to_string(),
        "injected witness parent sync failure"
    );

    let next = tmp.path().join("next.fls");
    let error = handoff::codex_journal(
        logical,
        handoff::CodexJournalAction::PrepareMove(next.clone()),
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "injected witness parent sync failure");
    for path in OwnerClaim::paths(&next) {
        assert!(!entry_exists(&path).unwrap());
    }

    let restarted = HubState::new(hub.config.clone());
    let socket = tmp.path().join("compact.sock");
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let entry = CompactEntry::Direct;
    entry.assert_refused(entry.call(&restarted));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let notice = observe_http(&restarted, OWNER).json_value().unwrap();
    assert_eq!(notice["codex_direct_journal_available"], true);
    assert_eq!(notice["codex_direct_journal"]["pending"], json!([intent]));
    assert_eq!(
        notice["unconfirmed_dispatches"][0]["id"],
        json!(intent.attempt_id)
    );
    assert_eq!(
        (
            checkpoint_bytes(),
            witness_bytes(),
            fs::read(&journal_file).unwrap()
        ),
        terminal
    );

    FAIL_WITNESS_PARENT_SYNC.set(false);
    assert!(abort().unwrap().recorded_result);
    drop(listener);
    fs::remove_file(&socket).unwrap();
    assert_compact_under_shared_authority(entry, &restarted, &socket);
    assert_eq!(
        (
            checkpoint_bytes(),
            witness_bytes(),
            fs::read(&journal_file).unwrap()
        ),
        terminal
    );
}

fn write_codex_discovery_fixture(home: &Path, thread: &str, persona: &str) {
    let codex_home = home.join(".codex");
    let sessions = codex_home.join("sessions/2026/12/07");
    fs::create_dir_all(&sessions).unwrap();
    let index = json!({"id":thread,"agentName":persona,"cwd":home});
    fs::write(codex_home.join("session_index.jsonl"), format!("{index}\n")).unwrap();
    let meta = json!({"type":"session_meta","payload":{"id":thread,"cwd":home}});
    fs::write(
        sessions.join(format!("rollout-2026-12-07T01-00-00-{thread}.jsonl")),
        format!("{meta}\n"),
    )
    .unwrap();
}

#[test]
fn bulk_compact_accepts_codex_discovered_from_an_empty_saved_table() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let _home = RestoreEnv::set("CODEX_HOME", &tmp.path().join(".codex"));
    write_codex_discovery_fixture(tmp.path(), THREAD, "seat");

    let opened = journal(&hub);
    opened.stage(THREAD, "a".repeat(64)).unwrap();
    let evidence = [
        opened.files.path.join(JOURNAL.to_str().unwrap()),
        opened.authority.path.join(CHECKPOINT.to_str().unwrap()),
        witness_path(&opened.authority.path),
    ]
    .map(|path| (fs::read(&path).unwrap(), path));
    drop(opened);
    hub.mark_codex_dispatch_unconfirmed(THREAD, crate::UnconfirmedOrigin::Direct);

    let path = hub.route_files().primary();
    assert!(
        RouteTable::load_for_write(Some(&path))
            .unwrap()
            .entries
            .is_empty()
    );
    let socket = tmp.path().join("compact.sock");
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    assert_compact_under_shared_authority(CompactEntry::Bulk, &hub, &socket);

    let saved = RouteTable::load_for_write(Some(&path)).unwrap();
    let entry = saved.get("seat").unwrap();
    assert!(!entry.explicit && entry.hosted_id.is_none());
    assert_eq!(
        entry.route,
        VendorRoute::codex(THREAD.into(), Some(tmp.path().into()))
    );
    for (before, path) in evidence {
        assert_eq!(fs::read(path).unwrap(), before);
    }
    let queues = hub.prompt_queues.lock().unwrap();
    assert!(queues.in_flight[THREAD].direct_unconfirmed.is_some());
    assert!(!queues.in_flight[THREAD].unknown_overridden);
}

#[test]
fn bulk_compact_does_not_restore_a_route_unregistered_during_discovery() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let path = hub.route_files().primary();
    let original = VendorRoute::codex(THREAD.into(), None);
    let refreshed = VendorRoute::codex(THREAD.into(), Some(tmp.path().into()));
    let mut table = RouteTable::default();
    table.upsert("seat", original.clone(), fl_core::At::from_unix_millis(1));
    assert!(!table.get("seat").unwrap().explicit);
    table.save(Some(&path)).unwrap();

    let codex_home = tmp.path().join(".codex");
    fs::create_dir(&codex_home).unwrap();
    let _home = RestoreEnv::set("CODEX_HOME", &codex_home);
    let index = json!({"id":THREAD,"agentName":"seat","cwd":tmp.path()});
    fs::write(codex_home.join("session_index.jsonl"), format!("{index}\n")).unwrap();

    let route_path = path.clone();
    crate::discovery::before_next_bulk_compact_save(move |scanned| {
        assert_eq!(scanned.get("seat").unwrap().route, refreshed);
        // Same locked route mutation as Wire unregister, with no session tombstone.
        let _writer = RouteTable::lock_registration_file(&route_path).unwrap();
        let mut live = RouteTable::load_for_write(Some(&route_path)).unwrap();
        assert_eq!(live.entries.remove("seat").unwrap().route, original);
        live.save(Some(&route_path)).unwrap();
    });

    drop(journal(&hub));
    let socket = tmp.path().join("no-native-control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);

    let response = CompactEntry::Bulk.call(&hub);
    let native_connection = listener.accept().map(|_| ());
    let saved = RouteTable::load_for_write(Some(&path)).unwrap();
    assert!(
        matches!(native_connection, Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            && saved.entries.is_empty(),
        "stale Compact reached native control or restored a route: {response}, saved: {:?}",
        saved.entries,
    );
    assert_eq!(
        response["results"],
        json!([{"session_id": THREAD, "ok": false, "error": Refusal::Route.to_string()}])
    );
}

#[test]
fn bulk_compact_scan_keeps_a_concurrent_replacement_and_saves_unaffected_discovery() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let path = hub.route_files().primary();
    let mut base = RouteTable::default();
    base.upsert(
        "seat",
        VendorRoute::codex(THREAD.into(), None),
        fl_core::At::from_unix_millis(1),
    );
    base.save(Some(&path)).unwrap();

    let codex_home = tmp.path().join(".codex");
    fs::create_dir(&codex_home).unwrap();
    let _home = RestoreEnv::set("CODEX_HOME", &codex_home);
    let old_alias = Uuid::parse_str(THREAD).unwrap().simple().to_string();
    let independent = Uuid::now_v7().to_string();
    let index: String = [
        (THREAD, "seat"),
        (&old_alias, "old-alias"),
        (OTHER, "new-alias"),
        (&independent, "independent"),
    ]
    .into_iter()
    .map(|(id, name)| format!("{}\n", json!({"id":id,"agentName":name,"cwd":tmp.path()})))
    .collect();
    fs::write(codex_home.join("session_index.jsonl"), index).unwrap();

    let route_path = path.clone();
    let replacement = VendorRoute::codex(OTHER.into(), None);
    let concurrent = replacement.clone();
    crate::discovery::before_next_bulk_compact_save(move |scanned| {
        assert_eq!(scanned.entries.len(), 4);
        let _writer = RouteTable::lock_registration_file(&route_path).unwrap();
        let mut live = RouteTable::load_for_write(Some(&route_path)).unwrap();
        live.upsert("seat", concurrent, fl_core::At::from_unix_millis(2));
        live.save(Some(&route_path)).unwrap();
    });

    let targets = crate::discovery::bulk_compact_targets(&Default::default(), hub.route_files());
    let saved = RouteTable::load_for_write(Some(&path)).unwrap();
    assert_eq!(saved.entries.len(), 2);
    assert_eq!(saved.get("seat").unwrap().route, replacement);
    let unaffected = saved.get("independent").unwrap();
    assert_eq!(
        unaffected.route,
        VendorRoute::codex(independent.clone(), Some(tmp.path().into()))
    );
    assert!(targets.iter().any(|(id, _, entry)| {
        id == &independent
            && entry
                .as_ref()
                .is_some_and(|entry| entry.same_registration_identity(unaffected))
    }));
}

#[test]
fn bulk_compact_refuses_replaced_registration_before_workspace_admission() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for (replacement, unavailable) in [
        (THREAD, false),
        (OTHER, false),
        (THREAD, true),
        (OTHER, true),
    ] {
        let tmp = private_dir();
        let mut hub = state(&tmp);
        hub.store_backend = Some(fl_store::BackendKind::Ferro);
        install_route(&hub, THREAD, Uuid::now_v7());
        let path = hub.route_files().primary();
        let observed = RouteTable::load_for_write(Some(&path))
            .unwrap()
            .get("seat")
            .unwrap()
            .clone();
        let socket = tmp.path().join("no-native-control.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);

        let cwd = hub.config.home_override.clone();
        let store_socket = Workspace::from_hub(&hub).unwrap().served_socket().unwrap();
        crate::api::after_next_bulk_compact_selection(move || {
            let _writer = RouteTable::lock_registration_file(&path).unwrap();
            let mut table = RouteTable::load_for_write(Some(&path)).unwrap();
            let entry = table.entries.get_mut("seat").unwrap();
            if replacement == THREAD {
                entry.hydration_generation = Some(Uuid::now_v7().to_string());
            } else {
                entry.route = VendorRoute::codex(replacement.into(), cwd);
            }
            table.save(Some(&path)).unwrap();
            if unavailable {
                // Leave a stale endpoint entry with an otherwise usable
                // embedded Store. The exact route evidence still takes priority.
                drop(UnixListener::bind(store_socket).unwrap());
            }
        });

        let response = CompactEntry::Bulk.call(&hub);
        assert!(lifecycle_authorizes(&hub.open_store().unwrap(), &observed, THREAD).unwrap());
        assert_fixture_idle(&listener);
        let observation = observe(&hub);
        assert!(
            observation.available != unavailable && observation.snapshot.is_none(),
            "stale bulk selection reached workspace admission: {response}"
        );
        assert_eq!(response["total"], 1);
        assert_eq!(response["succeeded"], 0);
        assert_eq!(
            response["results"],
            json!([{"session_id": THREAD, "ok": false, "error": Refusal::Route.to_string()}])
        );
    }
}

#[test]
fn bulk_compact_keeps_generic_delivery_and_refuses_cross_vendor_fallback() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let socket = tmp.path().join("no-native-control.sock");
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);

    let webhook = tmp.path().join("generic.sock");
    let listener = UnixListener::bind(&webhook).unwrap();
    listener.set_nonblocking(true).unwrap();
    let fallback = tmp.path().join("fallback.sock");
    let fallback_listener = UnixListener::bind(&fallback).unwrap();
    fallback_listener.set_nonblocking(true).unwrap();
    let path = hub.route_files().primary();
    let mut routes = RouteTable::load(Some(&path));
    routes.upsert(
        "generic",
        VendorRoute::Webhook {
            socket_path: webhook,
        },
        stamp::now(),
    );
    let replaced = tmp.path().join("replaced.sock");
    let _replaced_listener = UnixListener::bind(&replaced).unwrap();
    routes.upsert(
        "replaced",
        VendorRoute::Webhook {
            socket_path: replaced,
        },
        stamp::now(),
    );
    routes.save(Some(&path)).unwrap();
    crate::api::after_next_bulk_compact_selection(move || {
        routes.entries.remove("seat");
        routes.upsert(
            "seat",
            VendorRoute::Webhook {
                socket_path: fallback,
            },
            stamp::now(),
        );
        routes.entries.remove("replaced");
        routes.upsert(
            "replaced",
            VendorRoute::codex(OTHER.into(), None),
            stamp::now(),
        );
        routes.save(Some(&path)).unwrap();
    });

    let response = CompactEntry::Bulk.call(&hub);
    assert_eq!(response["total"], 3, "{response}");
    assert_eq!(response["succeeded"], 1, "{response}");
    let results = response["results"].as_array().unwrap();
    assert!(results.contains(&json!({"session_id": "webhook-generic", "ok": true})));
    assert!(results.contains(
        &json!({"session_id": THREAD, "ok": false, "error": Refusal::Route.to_string()})
    ));
    assert!(results.contains(
        &json!({"session_id": "webhook-replaced", "ok": false, "error": Refusal::Route.to_string()})
    ));
    let (stream, _) = listener.accept().unwrap();
    let event: Value = serde_json::from_reader(stream).unwrap();
    assert_eq!(event["kind"], "operator_prompt");
    assert_eq!(event["body"], "/compact");
    assert_eq!(
        fallback_listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.is_none());
}

#[test]
fn bulk_compact_generic_fallback_keeps_discovery_read_only() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let socket = tmp.path().join("no-native-control.sock");
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);

    let webhook = tmp.path().join("generic.sock");
    let listener = UnixListener::bind(&webhook).unwrap();
    listener.set_nonblocking(true).unwrap();
    let path = hub.route_files().primary();
    let mut routes = RouteTable::load(Some(&path));
    routes.upsert(
        "generic",
        VendorRoute::Webhook {
            socket_path: webhook,
        },
        stamp::now(),
    );
    let replaced = tmp.path().join("replaced.sock");
    let _replaced_listener = UnixListener::bind(&replaced).unwrap();
    routes.upsert(
        "replaced",
        VendorRoute::Webhook {
            socket_path: replaced,
        },
        stamp::now(),
    );
    routes.save(Some(&path)).unwrap();
    let after_selection = std::rc::Rc::new(std::cell::OnceCell::new());
    let saved_bytes = after_selection.clone();
    let hook_path = path.clone();
    let discovery_path = tmp.path().to_owned();
    crate::api::after_next_bulk_compact_selection(move || {
        routes.entries.remove("seat");
        routes.entries.remove("replaced");
        routes.upsert(
            "replaced",
            VendorRoute::codex(OTHER.into(), None),
            stamp::now(),
        );
        routes.save(Some(&hook_path)).unwrap();
        saved_bytes.set(fs::read(&hook_path).unwrap()).unwrap();
        // The generic fallback can discover this unrelated session, but must
        // not publish it as a side effect of looking up its own route.
        write_codex_discovery_fixture(&discovery_path, &Uuid::now_v7().to_string(), "unrelated");
    });

    let response = CompactEntry::Bulk.call(&hub);
    assert_eq!(response["total"], 3, "{response}");
    assert_eq!(response["succeeded"], 1, "{response}");
    let results = response["results"].as_array().unwrap();
    assert!(results.contains(&json!({"session_id": "webhook-generic", "ok": true})));
    assert!(results.contains(
        &json!({"session_id": THREAD, "ok": false, "error": Refusal::Route.to_string()})
    ));
    assert!(results.contains(
        &json!({"session_id": "webhook-replaced", "ok": false, "error": Refusal::Route.to_string()})
    ));
    let (stream, _) = listener.accept().unwrap();
    let event: Value = serde_json::from_reader(stream).unwrap();
    assert_eq!(event["kind"], "operator_prompt");
    assert_eq!(event["body"], "/compact");
    assert_eq!(&fs::read(&path).unwrap(), after_selection.get().unwrap());
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.is_none());
}

#[test]
fn pristine_authority_contender_cannot_lock_before_creator_publishes() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let workspace = Workspace::from_hub(&hub).unwrap();
    let path = authority_path(&workspace.logical).unwrap();
    let (created, wait_for_mkdir) = std::sync::mpsc::channel();
    let (resume, wait_for_contender) = std::sync::mpsc::channel();

    let (contender, creation) = std::thread::scope(|scope| {
        let creator = scope.spawn(|| {
            AFTER_AUTHORITY_MKDIR.with_borrow_mut(|hook| {
                *hook = Some(Box::new(move || {
                    created.send(()).unwrap();
                    wait_for_contender
                        .recv_timeout(Duration::from_secs(5))
                        .unwrap();
                }));
            });
            admit_control(&hub)
        });
        wait_for_mkdir.recv_timeout(Duration::from_secs(5)).unwrap();
        let waiting_for_witness = path.is_dir() && !witness_path(&path).exists();
        let contender = workspace.lock_authority(LockMode::Shared);
        resume.send(()).unwrap();
        let creation = creator.join().unwrap();
        assert!(waiting_for_witness);
        (contender, creation)
    });
    let refusal =
        Refusal::from_admission_error(contender.err().expect("contender took the creator's lock"));
    assert!(matches!(refusal, Refusal::Unavailable));
    drop(creation.expect("creator could not establish authority"));

    install_route(&hub, THREAD, Uuid::now_v7());
    let socket = tmp.path().join("first-control.sock");
    let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);
    assert_compact_under_shared_authority(CompactEntry::Bulk, &hub, &socket);
    let observation = observe(&hub);
    assert!(observation.available);
    assert!(observation.snapshot.unwrap().pending.is_empty());
}

#[test]
fn missing_authority_witness_fences_control_without_reinitializing() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let opened = journal(&hub);
    let pending = opened.stage(THREAD, "a".repeat(64)).unwrap();
    let checkpoint = opened.authority.path.join(CHECKPOINT.to_str().unwrap());
    let saved = fs::read(&checkpoint).unwrap();
    let witness = witness_path(&opened.authority.path);
    let saved_witness = fs::read(&witness).unwrap();
    fs::remove_file(&witness).unwrap();
    drop(opened);

    for _ in 0..2 {
        assert!(matches!(admit_control(&hub), Err(Refusal::Unavailable)));
        let observation = observe(&hub);
        assert!(!observation.available);
        assert!(observation.snapshot.is_none());
        assert!(!witness.exists());
        assert_eq!(fs::read(&checkpoint).unwrap(), saved);
    }

    fs::write(&witness, saved_witness).unwrap();
    fs::set_permissions(&witness, fs::Permissions::from_mode(0o600)).unwrap();
    let observation = observe(&hub);
    assert!(observation.available);
    let pending_after_restore = observation.snapshot.unwrap().pending;
    assert_eq!(pending_after_restore.len(), 1);
    assert_eq!(pending_after_restore[0].attempt_id, pending.attempt_id);
}

#[test]
fn first_use_compact_bootstraps_authority_before_vendor_io() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for (entry, backend) in [
        (CompactEntry::Direct, fl_store::BackendKind::Ferro),
        (CompactEntry::Bulk, fl_store::BackendKind::Ferro),
        (CompactEntry::Direct, fl_store::BackendKind::Redb),
        (CompactEntry::Bulk, fl_store::BackendKind::Redb),
    ] {
        let tmp = private_dir();
        let mut hub = state(&tmp);
        hub.store_backend = Some(backend);
        install_route(&hub, THREAD, Uuid::now_v7());
        let socket = tmp.path().join("compact.sock");
        let _socket = RestoreEnv::set("FL_WIRE_CODEX_CONTROL_SOCK", &socket);

        let before = observe(&hub);
        assert!(before.available);
        assert!(before.snapshot.is_none());
        assert_compact_under_shared_authority(entry, &hub, &socket);
        let after = observe(&hub);
        assert!(after.available);
        assert!(after.snapshot.unwrap().pending.is_empty());
        let authority = Workspace::from_hub(&hub)
            .unwrap()
            .lock_authority(LockMode::Exclusive)
            .unwrap();
        assert!(authority.is_some());
    }
}

#[test]
fn workspace_admission_keeps_send_now_and_automatic_drain_retryable_on_lock_contention() {
    enum Fence {
        Locked,
        CorruptJournal,
        PreparedMove,
    }
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for (fence, send_now) in [
        (Fence::Locked, false),
        (Fence::Locked, true),
        (Fence::CorruptJournal, false),
        (Fence::PreparedMove, false),
        (Fence::PreparedMove, true),
    ] {
        let tmp = private_dir();
        let hub = state(&tmp);
        install_route(&hub, THREAD, Uuid::now_v7());
        crate::discovery::note_route_file_scan(hub.route_files(), Instant::now());
        hub.mark_session_in_flight_from_turns(THREAD, &[]);
        let admission = post(&hub, THREAD, false, false);
        let item = admission["queue"][0]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{admission}"));
        hub.clear_session_in_flight(THREAD);

        let opened = journal(&hub);
        let primary = opened.files.path.join(JOURNAL.to_str().unwrap());
        let checkpoint_path = opened.authority.path.join(CHECKPOINT.to_str().unwrap());
        let snapshot = fs::read(&primary).unwrap();
        let mut checkpoint = saved_checkpoint(&opened);
        drop(opened);
        let workspace = Workspace::from_hub(&hub).unwrap();
        let exclusive = match fence {
            Fence::Locked => workspace.lock_authority(LockMode::Exclusive).unwrap(),
            Fence::CorruptJournal => {
                fs::write(&primary, b"corrupt evidence").unwrap();
                None
            }
            Fence::PreparedMove => {
                let authority = workspace
                    .lock_authority(LockMode::Exclusive)
                    .unwrap()
                    .unwrap();
                checkpoint.phase = CheckpointPhase::MovePrepared {
                    operation_id: Uuid::now_v7(),
                    proof_digest: Sha256::digest(b"move proof fixture").into(),
                };
                checkpoint.publish(&authority).unwrap();
                assert!(
                    Checkpoint::read(&authority).is_ok_and(|published| published == checkpoint)
                );
                None
            }
        };

        let (_socket, listener) = queue_listener(&tmp);

        let retries = matches!(fence, Fence::Locked);
        if send_now {
            let response = send_queued_now(&hub, item);
            if retries {
                assert_eq!(response["delivery_stage"], "held", "{response}");
                assert_eq!(response["hold_reason"], "workspace_busy", "{response}");
                assert!(response.get("refusal_reason").is_none(), "{response}");
            } else {
                assert_eq!(response["delivery_stage"], "refused", "{response}");
                assert_eq!(response["refusal_reason"], "codex_journal_unavailable");
            }
        } else {
            crate::api::drain_ready_session_queues(&hub);
        }
        assert_fixture_idle(&listener);
        let blocked = observe(&hub);
        assert!(!blocked.available);
        assert!(blocked.snapshot.unwrap().pending.is_empty());
        let rows = hub.session_queue(THREAD);
        assert_eq!(rows[0].id, item);
        assert_eq!(
            rows[0].delivery_state,
            if retries {
                crate::QueuedDeliveryState::Pending
            } else {
                crate::QueuedDeliveryState::Refused
            }
        );
        if retries {
            assert_eq!(rows[0].hold_reason.as_deref(), Some("workspace_busy"));
            assert_eq!(rows[0].refusal_reason, None);
            assert!(!hub.is_composer_held_prompt(THREAD, item));
        } else {
            assert_eq!(
                rows[0].refusal_reason.as_deref(),
                Some("codex_journal_unavailable")
            );
        }
        match fence {
            Fence::Locked => drop(exclusive),
            Fence::CorruptJournal => {
                assert_eq!(fs::read(&primary).unwrap(), b"corrupt evidence");
                fs::write(&primary, snapshot).unwrap();
            }
            Fence::PreparedMove => {
                assert_eq!(
                    fs::read(&checkpoint_path).unwrap(),
                    bounded_json(&checkpoint).unwrap()
                );
                assert_eq!(fs::read(&primary).unwrap(), snapshot);
                let authority = workspace
                    .lock_authority(LockMode::Exclusive)
                    .unwrap()
                    .unwrap();
                assert!(
                    Checkpoint::read(&authority).is_ok_and(|published| published == checkpoint)
                );
                checkpoint.phase = CheckpointPhase::Ready;
                checkpoint.publish(&authority).unwrap();
            }
        }

        let server = retries.then(|| {
            let listener = listener.try_clone().unwrap();
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                let stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("Queue retry did not reach the test socket: {error}"),
                    }
                };
                serve_queue_add_stream(stream, THREAD, |params| {
                    Some(crate::tests::codex_queue_add_ack(params))
                });
                assert_fixture_idle(&listener);
            })
        });
        crate::api::drain_ready_session_queues(&hub);
        if retries {
            assert!(hub.session_queue(THREAD).is_empty());
            server.unwrap().join().unwrap();
            let after = observe(&hub);
            assert!(after.available);
            assert!(after.snapshot.unwrap().pending.is_empty());
        } else {
            assert_eq!(hub.session_queue(THREAD)[0].id, item);
        }
        crate::api::drain_ready_session_queues(&hub);
        assert_fixture_idle(&listener);
    }
}

#[test]
fn codex_hosted_alias_queue_transcript_and_actions_match_native_thread() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let codex_home = tmp.path().join(".codex");
    let sessions_dir = codex_home.join("sessions/2026/12/07");
    fs::create_dir_all(&sessions_dir).unwrap();
    let _codex_home = RestoreEnv::set("CODEX_HOME", &codex_home);

    let rollout = sessions_dir.join(format!("rollout-2026-12-07T01-00-00-{THREAD}.jsonl"));
    let meta = json!({"type":"session_meta","payload":{"id":THREAD,"cwd":tmp.path()}});
    let mut turn = crate::prompt_completion::test_turn(
        &stamp::now().to_string(),
        "active",
        "earlier active turn",
    );
    turn[2]["payload"]["phase"] = json!("commentary");
    let transcript = std::iter::once(&meta)
        .chain(turn[..3].iter())
        .map(|row| format!("{row}\n"))
        .collect::<String>();
    fs::write(&rollout, transcript).unwrap();

    install_route(&hub, THREAD, Uuid::now_v7());
    crate::discovery::note_route_file_scan(hub.route_files(), Instant::now());
    let (_socket, listener) = queue_listener(&tmp);

    let owner_req = |method: &str, path: String| {
        HttpRequest::new(method, path).with_header("Authorization", format!("Bearer {OWNER}"))
    };
    let enqueue = |target: &str, prompt: &str, attach: bool| {
        let mut payload = json!({"prompt": prompt, "send_now": false});
        if attach {
            payload["attachments"] = json!([{"name": "note.txt", "data_base64": "aGVsbG8="}]);
        }
        let resp = handle_http_request(
            &hub,
            &owner_req("POST", format!("/api/v1/sessions/{target}/prompt"))
                .with_json_body(&payload),
        );
        assert_eq!(resp.status, 200, "{:?}", resp.json_value());
        resp.json_value().unwrap()
    };

    // Queue via native UUID first, then via `codex:seat` (with and without attachment).
    let first = enqueue(THREAD, "first via native", true);
    assert_eq!(first["queued"], true, "{first}");
    assert_eq!(first["session_id"], THREAD, "{first}");
    let id1 = first["prompt_id"].as_str().unwrap().to_owned();

    let second = enqueue("codex:seat", "second via alias", true);
    assert_eq!(second["queued"], true, "{second}");
    assert_eq!(second["session_id"], THREAD, "{second}");
    let id2 = second["prompt_id"].as_str().unwrap().to_owned();

    let third = enqueue("codex:seat", "third to cancel", false);
    assert_eq!(third["queued"], true, "{third}");
    assert_eq!(third["session_id"], THREAD, "{third}");
    let id3 = third["prompt_id"].as_str().unwrap().to_owned();

    assert!(hub.session_queue("codex:seat").is_empty());
    assert_eq!(hub.session_queue(THREAD).len(), 3);

    // Hold workspace authority while calling send-now via `codex:seat` so item 1 gets
    // a real `hold_reason` (`workspace_busy`) while staying `pending`.
    let opened = journal(&hub);
    drop(opened);
    let workspace = Workspace::from_hub(&hub).unwrap();
    let exclusive = workspace.lock_authority(LockMode::Exclusive).unwrap();
    let held_resp = handle_http_request(
        &hub,
        &owner_req(
            "POST",
            format!("/api/v1/sessions/codex:seat/queue/{id1}/send-now"),
        )
        .with_json_body(&json!({})),
    );
    assert_eq!(held_resp.status, 200);
    let held_body = held_resp.json_value().unwrap();
    assert_eq!(held_body["session_id"], THREAD, "{held_body}");
    assert_eq!(held_body["delivery_stage"], "held", "{held_body}");
    assert_eq!(held_body["hold_reason"], "workspace_busy", "{held_body}");
    drop(exclusive);

    // GET /queue via `codex:seat` must be identical to GET /queue via native `THREAD`.
    let native_queue = handle_http_request(
        &hub,
        &owner_req("GET", format!("/api/v1/sessions/{THREAD}/queue")),
    );
    let alias_queue = handle_http_request(
        &hub,
        &owner_req("GET", "/api/v1/sessions/codex:seat/queue".into()),
    );
    assert_eq!(native_queue.status, 200);
    assert_eq!(alias_queue.status, 200);
    let native_body = native_queue.json_value().unwrap();
    let alias_body = alias_queue.json_value().unwrap();
    assert_eq!(alias_body, native_body);
    assert_eq!(alias_body["session_id"], THREAD, "{alias_body}");
    assert_eq!(alias_body["is_busy"], true, "{alias_body}");
    assert_eq!(alias_body["is_working"], true, "{alias_body}");
    let items = alias_body["queue"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["id"], id1);
    assert_eq!(items[0]["hold_reason"], "workspace_busy");
    assert_eq!(items[0]["delivery_state"], "pending");
    assert_eq!(items[0]["attachments"].as_array().unwrap().len(), 1);
    assert_eq!(items[1]["id"], id2);
    assert_eq!(items[1]["attachments"].as_array().unwrap().len(), 1);
    assert_eq!(items[2]["id"], id3);

    // GET /transcript via `codex:seat` resolves to `THREAD`, returns real turns, and
    // exposes the exact same native queue.
    let alias_tx = handle_http_request(
        &hub,
        &owner_req("GET", "/api/v1/sessions/codex:seat/transcript".into()),
    );
    assert_eq!(alias_tx.status, 200, "{:?}", alias_tx.json_value());
    let tx_body = alias_tx.json_value().unwrap();
    assert_eq!(tx_body["session_id"], "codex:seat", "{tx_body}");
    assert_eq!(tx_body["resolved_session_id"], THREAD, "{tx_body}");
    assert_eq!(tx_body["is_working"], true, "{tx_body}");
    assert!(
        !tx_body["turns"].as_array().unwrap().is_empty(),
        "expected parsed Codex rollout turns: {tx_body}"
    );
    assert_eq!(tx_body["queue"], native_body["queue"]);

    // PATCH via `codex:seat` edits item 2 in place on `THREAD`.
    let patch_resp = handle_http_request(
        &hub,
        &owner_req("PATCH", format!("/api/v1/sessions/codex:seat/queue/{id2}"))
            .with_json_body(&json!({"prompt": "second edited via alias"})),
    );
    assert_eq!(patch_resp.status, 200, "{:?}", patch_resp.json_value());
    let patch_body = patch_resp.json_value().unwrap();
    assert_eq!(patch_body["session_id"], THREAD, "{patch_body}");
    assert_eq!(patch_body["status"], "updated", "{patch_body}");
    assert_eq!(
        hub.session_queue(THREAD)[1].prompt,
        "second edited via alias"
    );

    // DELETE via `codex:seat` cancels item 3 on `THREAD`.
    let delete_resp = handle_http_request(
        &hub,
        &owner_req("DELETE", format!("/api/v1/sessions/codex:seat/queue/{id3}")),
    );
    assert_eq!(delete_resp.status, 200, "{:?}", delete_resp.json_value());
    let delete_body = delete_resp.json_value().unwrap();
    assert_eq!(delete_body["session_id"], THREAD, "{delete_body}");
    assert_eq!(delete_body["status"], "cancelled", "{delete_body}");
    assert_eq!(hub.session_queue(THREAD).len(), 2);

    // POST /send-now via `codex:seat` dispatches item 1 to the native Codex thread.
    let server = {
        let listener = listener.try_clone().unwrap();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("Send Now via alias did not reach socket: {error}"),
                }
            };
            serve_queue_add_stream(stream, THREAD, |params| {
                Some(crate::tests::codex_queue_add_ack(params))
            });
            assert_fixture_idle(&listener);
        })
    };
    let send_resp = handle_http_request(
        &hub,
        &owner_req(
            "POST",
            format!("/api/v1/sessions/codex:seat/queue/{id1}/send-now"),
        )
        .with_json_body(&json!({})),
    );
    server.join().unwrap();
    assert_eq!(send_resp.status, 200, "{:?}", send_resp.json_value());
    let send_body = send_resp.json_value().unwrap();
    assert_eq!(send_body["session_id"], THREAD, "{send_body}");
    assert_eq!(send_body["delivered"], true, "{send_body}");
    let remaining = hub.session_queue(THREAD);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, id2);

    // If a literal raw queue exists directly under `codex:seat`, GET /queue must not hide it.
    let (raw_item, _) = hub.enqueue_session_prompt(
        "codex:seat",
        Some("seat".into()),
        "raw alias item".into(),
        "raw alias item".into(),
        "owner".into(),
        vec![],
    );
    let raw_view = handle_http_request(
        &hub,
        &owner_req("GET", "/api/v1/sessions/codex:seat/queue".into()),
    );
    assert_eq!(raw_view.status, 200);
    let raw_body = raw_view.json_value().unwrap();
    assert_eq!(raw_body["session_id"], "codex:seat", "{raw_body}");
    assert_eq!(raw_body["queue"][0]["id"], raw_item.id, "{raw_body}");
}

#[test]
fn hosted_alias_cross_vendor_isolation_blocks_queue_transcript_and_prompt_bleed() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let codex_home = tmp.path().join(".codex");
    let sessions_dir = codex_home.join("sessions/2026/12/07");
    fs::create_dir_all(&sessions_dir).unwrap();
    let _codex_home = RestoreEnv::set("CODEX_HOME", &codex_home);

    let rollout = sessions_dir.join(format!("rollout-2026-12-07T01-00-00-{THREAD}.jsonl"));
    let meta = json!({"type":"session_meta","payload":{"id":THREAD,"cwd":tmp.path()}});
    let mut turn = crate::prompt_completion::test_turn(
        &stamp::now().to_string(),
        "active",
        "private codex turn",
    );
    turn[2]["payload"]["phase"] = json!("commentary");
    let transcript = std::iter::once(&meta)
        .chain(turn[..3].iter())
        .map(|row| format!("{row}\n"))
        .collect::<String>();
    fs::write(&rollout, transcript).unwrap();

    install_route(&hub, THREAD, Uuid::now_v7());
    crate::discovery::note_route_file_scan(hub.route_files(), Instant::now());
    let (_socket, listener) = queue_listener(&tmp);

    let queued = post(&hub, THREAD, false, false);
    assert_eq!(queued["queued"], true, "{queued}");
    let codex_item_id = queued["prompt_id"].as_str().unwrap().to_owned();

    let auth_req = |method: &str, path: &str, token: &str| {
        HttpRequest::new(method, path).with_header("Authorization", format!("Bearer {token}"))
    };

    // Wrong-vendor GET /queue must not resolve to or leak Codex's queue.
    for wrong_alias in ["grok:seat", "claude:seat", "muse:seat"] {
        let resp = handle_http_request(
            &hub,
            &auth_req(
                "GET",
                &format!("/api/v1/sessions/{wrong_alias}/queue"),
                OWNER,
            ),
        );
        assert_eq!(resp.status, 200, "{wrong_alias}");
        let body = resp.json_value().unwrap();
        assert_eq!(body["session_id"], wrong_alias, "{body}");
        assert_eq!(body["queue"], json!([]), "{body}");
        assert_eq!(body["is_busy"], false, "{body}");
    }

    // Wrong-vendor GET /transcript must not leak Codex's transcript or queue.
    let wrong_tx = handle_http_request(
        &hub,
        &auth_req("GET", "/api/v1/sessions/grok:seat/transcript", OWNER),
    );
    assert_eq!(wrong_tx.status, 503, "{:?}", wrong_tx.json_value());
    assert_eq!(wrong_tx.json_value().unwrap()["queue"], json!([]));

    // Wrong-vendor queue actions must not touch Codex's queued item.
    for (method, suffix, body) in [
        ("PATCH", "", Some(json!({"prompt": "hijack"}))),
        ("DELETE", "", None),
        ("POST", "/send-now", Some(json!({}))),
    ] {
        let mut req = auth_req(
            method,
            &format!("/api/v1/sessions/grok:seat/queue/{codex_item_id}{suffix}"),
            OWNER,
        );
        if let Some(payload) = body {
            req = req.with_json_body(&payload);
        }
        let resp = handle_http_request(&hub, &req);
        assert_eq!(
            resp.status,
            404,
            "{method}{suffix}: {:?}",
            resp.json_value()
        );
    }

    // Wrong-vendor POST /prompt (both Owner and Peer, ordinary and send_now, including
    // consecutive ordinary POSTs and attachments) must refuse immediately before admission
    // without touching Codex's queue, queueing under the literal alias, or leaking attachments.
    let att_dir = crate::attachments::attachments_dir(&hub);
    let mut events = hub.subscribe();
    for (token, send_now) in [
        (OWNER, false),
        (OWNER, false),
        (OWNER, true),
        ("peer-tok-secret", false),
        ("peer-tok-secret", false),
        ("peer-tok-secret", true),
    ] {
        let resp = handle_http_request(
            &hub,
            &auth_req("POST", "/api/v1/sessions/grok:seat/prompt", token).with_json_body(&json!({
                "prompt": "wrong vendor prompt",
                "send_now": send_now,
                "attachments": [{"name": "wrong-vendor.txt", "data_base64": "aGVsbG8="}],
            })),
        );
        assert_eq!(
            resp.status,
            200,
            "{token}/{send_now}: {:?}",
            resp.json_value()
        );
        let body = resp.json_value().unwrap();
        assert_eq!(
            body["session_id"], "grok:seat",
            "{token}/{send_now}: {body}"
        );
        assert_eq!(body["persona"], "seat", "{token}/{send_now}: {body}");
        assert_eq!(
            body["status"], "delivery_failed",
            "{token}/{send_now}: {body}"
        );
        assert_eq!(body["delivered"], false, "{token}/{send_now}: {body}");
        assert_eq!(
            body["delivery_stage"], "refused",
            "{token}/{send_now}: {body}"
        );
        assert_eq!(
            body["refusal_reason"], "target_unverified",
            "{token}/{send_now}: {body}"
        );
        assert_eq!(
            body["delivery_error"], "resolved route does not match the requested vendor",
            "{token}/{send_now}: {body}"
        );
        assert_eq!(body["queued"], false, "{token}/{send_now}: {body}");
        assert_eq!(body["is_busy"], false, "{token}/{send_now}: {body}");
        assert_eq!(
            body["in_flight_unconfirmed"], false,
            "{token}/{send_now}: {body}"
        );
        assert_eq!(body["queue"], json!([]), "{token}/{send_now}: {body}");
        assert_eq!(body["attachments"], json!([]), "{token}/{send_now}: {body}");
        assert!(hub.session_queue("grok:seat").is_empty());
        assert!(!hub.is_session_busy_released("grok:seat"));
        if att_dir.exists() {
            assert_eq!(
                fs::read_dir(&att_dir).unwrap().count(),
                0,
                "wrong-vendor attachment leaked for {token}/{send_now}"
            );
        }
    }

    // Absent-persona hosted alias must fail with `not_connected` + `delivery_failed`,
    // clean up uploaded attachments, never mark the literal alias in-flight, and never
    // queue phantom prompts across consecutive `send_now: false` POSTs.
    for token in [OWNER, OWNER, "peer-tok-secret"] {
        let resp = handle_http_request(
            &hub,
            &auth_req("POST", "/api/v1/sessions/grok:absent/prompt", token).with_json_body(
                &json!({
                    "prompt": "absent persona prompt",
                    "send_now": false,
                    "attachments": [{"name": "absent.txt", "data_base64": "aGVsbG8="}],
                }),
            ),
        );
        assert_eq!(resp.status, 200, "{token}: {:?}", resp.json_value());
        let body = resp.json_value().unwrap();
        assert_eq!(body["session_id"], "grok:absent", "{token}: {body}");
        assert_eq!(body["status"], "delivery_failed", "{token}: {body}");
        assert_eq!(body["delivered"], false, "{token}: {body}");
        assert_eq!(body["delivery_stage"], "not_connected", "{token}: {body}");
        assert_eq!(body["queued"], false, "{token}: {body}");
        assert_eq!(body["queue"], json!([]), "{token}: {body}");
        assert!(hub.session_queue("grok:absent").is_empty());
        assert!(!hub.is_session_busy_released("grok:absent"));
        if let Some(path) = body["attachments"][0]["path"].as_str() {
            assert!(!Path::new(path).exists(), "absent attachment not deleted");
        }
        if att_dir.exists() {
            assert_eq!(
                fs::read_dir(&att_dir).unwrap().count(),
                0,
                "absent-persona attachment leaked for {token}"
            );
        }
    }
    while let Ok(frame) = events.try_recv() {
        assert_ne!(frame.event, "prompt_sent");
    }

    // Owner `claude:seat` still enforces `ClaudeRegistrationBinding::from_intent` (409).
    let claude_owner = handle_http_request(
        &hub,
        &auth_req("POST", "/api/v1/sessions/claude:seat/prompt", OWNER)
            .with_json_body(&json!({"prompt": "unbound claude"})),
    );
    assert_eq!(claude_owner.status, 409, "{:?}", claude_owner.json_value());
    assert_eq!(
        claude_owner.json_value().unwrap()["refusal_reason"],
        "registration_unverified"
    );

    // Codex's native queue and socket remain completely untouched.
    let codex_rows = hub.session_queue(THREAD);
    assert_eq!(codex_rows.len(), 1);
    assert_eq!(codex_rows[0].id, codex_item_id);
    assert_eq!(codex_rows[0].prompt, PROMPT);
    assert_fixture_idle(&listener);
}

#[test]
fn non_codex_hosted_alias_queue_resolves_to_native_session() {
    let tmp = private_dir();
    let hub = state(&tmp);
    let path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: "grok-native-42".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "muse-native-77".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&path)).unwrap();
    crate::discovery::note_route_file_scan(hub.route_files(), Instant::now());

    hub.mark_session_in_flight_released("grok-native-42");
    hub.mark_session_in_flight_released("muse-native-77");
    let owner_req = |method: &str, path: &str| {
        HttpRequest::new(method, path).with_header("Authorization", format!("Bearer {OWNER}"))
    };

    let grok_first = handle_http_request(
        &hub,
        &owner_req("POST", "/api/v1/sessions/grok-native-42/prompt")
            .with_json_body(&json!({"prompt": "grok native item"})),
    )
    .json_value()
    .unwrap();
    assert_eq!(grok_first["queued"], true, "{grok_first}");
    assert_eq!(grok_first["session_id"], "grok-native-42", "{grok_first}");

    let grok_second = handle_http_request(
        &hub,
        &owner_req("POST", "/api/v1/sessions/grok:spark/prompt")
            .with_json_body(&json!({"prompt": "grok alias item"})),
    )
    .json_value()
    .unwrap();
    assert_eq!(grok_second["queued"], true, "{grok_second}");
    assert_eq!(grok_second["session_id"], "grok-native-42", "{grok_second}");
    let grok_second_id = grok_second["prompt_id"].as_str().unwrap().to_owned();

    let muse_first = handle_http_request(
        &hub,
        &owner_req("POST", "/api/v1/sessions/muse:lyra/prompt")
            .with_json_body(&json!({"prompt": "muse alias item"})),
    )
    .json_value()
    .unwrap();
    assert_eq!(muse_first["queued"], true, "{muse_first}");
    assert_eq!(muse_first["session_id"], "muse-native-77", "{muse_first}");

    let grok_native_q = handle_http_request(
        &hub,
        &owner_req("GET", "/api/v1/sessions/grok-native-42/queue"),
    )
    .json_value()
    .unwrap();
    let grok_alias_q =
        handle_http_request(&hub, &owner_req("GET", "/api/v1/sessions/grok:spark/queue"))
            .json_value()
            .unwrap();
    assert_eq!(grok_alias_q, grok_native_q);
    assert_eq!(grok_alias_q["session_id"], "grok-native-42");
    assert_eq!(grok_alias_q["queue"].as_array().unwrap().len(), 2);

    let muse_native_q = handle_http_request(
        &hub,
        &owner_req("GET", "/api/v1/sessions/muse-native-77/queue"),
    )
    .json_value()
    .unwrap();
    let muse_alias_q =
        handle_http_request(&hub, &owner_req("GET", "/api/v1/sessions/muse:lyra/queue"))
            .json_value()
            .unwrap();
    assert_eq!(muse_alias_q, muse_native_q);
    assert_eq!(muse_alias_q["session_id"], "muse-native-77");
    assert_eq!(muse_alias_q["queue"].as_array().unwrap().len(), 1);

    // Cross-vendor isolation for non-Codex sessions as well.
    let wrong_grok = handle_http_request(
        &hub,
        &owner_req("GET", "/api/v1/sessions/codex:spark/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(wrong_grok["session_id"], "codex:spark");
    assert_eq!(wrong_grok["queue"], json!([]));

    let wrong_muse =
        handle_http_request(&hub, &owner_req("GET", "/api/v1/sessions/grok:lyra/queue"))
            .json_value()
            .unwrap();
    assert_eq!(wrong_muse["session_id"], "grok:lyra");
    assert_eq!(wrong_muse["queue"], json!([]));

    // PATCH and DELETE via `grok:spark` act on `grok-native-42`.
    let patched = handle_http_request(
        &hub,
        &owner_req(
            "PATCH",
            &format!("/api/v1/sessions/grok:spark/queue/{grok_second_id}"),
        )
        .with_json_body(&json!({"prompt": "grok alias edited"})),
    );
    assert_eq!(patched.status, 200);
    assert_eq!(
        hub.session_queue("grok-native-42")[1].prompt,
        "grok alias edited"
    );

    let deleted = handle_http_request(
        &hub,
        &owner_req(
            "DELETE",
            &format!("/api/v1/sessions/grok:spark/queue/{grok_second_id}"),
        ),
    );
    assert_eq!(deleted.status, 200);
    assert_eq!(hub.session_queue("grok-native-42").len(), 1);
}

#[test]
fn review_766_late_arrival_must_keep_selected_generation_on_busy_retry() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let legacy = format!("codex-{THREAD}");
    let home = tmp.path().join(".codex");
    let _home = RestoreEnv::set("CODEX_HOME", &home);
    let (_socket, listener) = queue_listener(&tmp);
    let original_hub = hub.clone();
    api::before_next_prompt_admission(move || {
        install_route(&original_hub, THREAD, Uuid::now_v7());
    });
    let holder_hub = hub.clone();
    let replacement_hub = hub.clone();
    api::before_next_prompt_dispatch(move || {
        let (ready, wait) = std::sync::mpsc::channel();
        let (release, done) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let mut env = api::lifecycle_env(&holder_hub);
            env.runtime = &lifecycle::TmuxRuntime;
            lifecycle::with_lifecycle_fence(&env, "seat", "prepare", |_| {
                ready.send(()).unwrap();
                let _ = done.recv_timeout(Duration::from_secs(2));
                Ok(())
            })
            .unwrap();
        });
        wait.recv().unwrap();
        api::before_next_transient_busy_retry(move || {
            release.send(()).unwrap();
            holder.join().unwrap();
            install_route(&replacement_hub, THREAD, Uuid::now_v7());
        });
    });
    let server = std::thread::spawn(move || {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            if let Ok((stream, _)) = listener.accept() {
                serve_queue_add_stream(stream, THREAD, |params| {
                    Some(crate::tests::codex_queue_add_ack(params))
                });
                return true;
            }
            std::thread::sleep(Duration::from_millis(3));
        }
        false
    });
    api::reset_transient_busy_attempts();
    let response = post(&hub, &legacy, false, false);
    let sent = server.join().unwrap();
    assert!(api::transient_busy_attempts() > 1, "{response}");
    assert!(!sent, "new generation must not receive the old prompt");
    assert_eq!(response["delivery_stage"], "refused", "{response}");
}

#[test]
fn review_766_rescan_grok() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let set_route = |h: &HubState, id: &str| {
        let path = h.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            "spark",
            VendorRoute::Grok {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("grok:spark".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
    };
    set_route(&hub, "native-first");
    hub.mark_session_in_flight_from_turns("native-first", &[]);
    let result = post(&hub, "grok:spark", false, false);
    assert_eq!(result["queued"], true, "{result}");
    assert_eq!(hub.session_queue("native-first").len(), 1);
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    let next = hub.clone();
    api::before_next_prompt_dispatch(move || set_route(&next, "native-second"));
    let item = result["queue"][0]["id"].as_str().unwrap();
    let response = handle_http_request(
        &hub,
        &HttpRequest::new(
            "POST",
            format!("/api/v1/sessions/grok:spark/queue/{item}/send-now"),
        )
        .with_header("Authorization", format!("Bearer {OWNER}"))
        .with_json_body(&json!({})),
    )
    .json_value()
    .unwrap();
    assert_eq!(api::queued_delivery_calls(), 0);
    assert_eq!(response["delivery_stage"], "refused", "{response}");
    assert_eq!(response["refusal_reason"], "session_replaced", "{response}");
    assert_eq!(
        hub.session_queue("native-first")[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
}

#[test]
fn review_766_rescan_muse() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let set_route = |h: &HubState, id: &str| {
        let path = h.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            "lyra",
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("muse:lyra".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
    };

    // 1. Explicit Send Now refuses when the Muse persona switches from native A to native B.
    set_route(&hub, "muse-native-a");
    hub.mark_session_in_flight_from_turns("muse-native-a", &[]);
    let queued = post(&hub, "muse:lyra", false, false);
    assert_eq!(queued["queued"], true, "{queued}");
    let item_id = queued["queue"][0]["id"].as_str().unwrap().to_owned();
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    let next = hub.clone();
    api::before_next_prompt_dispatch(move || set_route(&next, "muse-native-b"));
    let send_now = handle_http_request(
        &hub,
        &HttpRequest::new(
            "POST",
            format!("/api/v1/sessions/muse:lyra/queue/{item_id}/send-now"),
        )
        .with_header("Authorization", format!("Bearer {OWNER}"))
        .with_json_body(&json!({})),
    )
    .json_value()
    .unwrap();
    assert_eq!(api::queued_delivery_calls(), 0);
    assert_eq!(send_now["delivery_stage"], "refused", "{send_now}");
    assert_eq!(send_now["refusal_reason"], "session_replaced", "{send_now}");
    assert_eq!(
        hub.session_queue("muse-native-a")[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );

    // 2. Automatic drain_ready_session_queues refuses (zero writes) when the persona switches
    // from same-vendor native B to native C before drain runs.
    hub.mark_session_in_flight_from_turns("muse-native-b", &[]);
    let queued_b = post(&hub, "muse:lyra", false, false);
    assert_eq!(queued_b["queued"], true, "{queued_b}");
    assert_eq!(hub.session_queue("muse-native-b").len(), 1);
    set_route(&hub, "muse-native-c");
    hub.clear_session_in_flight("muse-native-b");
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 0);
    let after_drain = hub.session_queue("muse-native-b");
    assert_eq!(after_drain.len(), 1);
    assert_eq!(
        after_drain[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        after_drain[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
}

#[test]
fn review_766_placeholder_classification_and_route_query() {
    // Only bare persona aliases drop RouteQuery.session_id to None.
    for (persona, id) in [(Some("spark"), "spark"), (Some("Spark"), "spark")] {
        assert!(
            !api::concrete_non_alias_session_id(persona, id),
            "expected non-concrete for bare persona={persona:?} id={id:?}"
        );
        let query = api::session_route_query(persona, id);
        assert_eq!(
            query.session_id, None,
            "expected session_id=None for bare persona={persona:?} id={id:?}"
        );
    }

    // Hosted identities and empty IDs are non-concrete but still keep session_id pinned in
    // session_route_query so non-prompt endpoints cannot bleed cross-vendor.
    for (persona, id) in [(Some("spark"), "grok:spark"), (Some("spark"), "")] {
        assert!(
            !api::concrete_non_alias_session_id(persona, id),
            "expected non-concrete for persona={persona:?} id={id:?}"
        );
        let query = api::session_route_query(persona, id);
        assert_eq!(
            query.session_id,
            Some(id),
            "expected pinned session_id for persona={persona:?} id={id:?}"
        );
    }

    // Placeholders AND concrete native IDs (including `{slug}-{persona}` shapes like
    // `session-spark`, `thread-ada`, `claude-ada`) stay concrete and pinned in RouteQuery.
    for (persona, id) in [
        (Some("spark"), "grok-spark"),
        (Some("Spark"), "grok-spark"),
        (Some("lyra"), "muse-lyra"),
        (Some("nova"), "lemonade-nova"),
        (Some("nova"), "ollama-nova"),
        (Some("nova"), "host_cli-nova"),
        (Some("nova"), "custom_cli-nova"),
        (Some("code-reviewer"), "my-cli-code-reviewer"),
        (Some("spark"), "session-spark"),
        (Some("ada"), "thread-ada"),
        (Some("ada"), "claude-ada"),
        (Some("spark"), "grok-native-42"),
        (Some("spark"), "native-first"),
        (Some("lyra"), "muse-native-1"),
        (Some("ada"), "codex-019d7533-1234-7000-8000-000000000001"),
        (Some("spark"), "grok-spark-2"),
        (None, "grok-spark"),
        (Some("other"), "grok-spark"),
        (Some("spark"), "grok--spark"),
        (Some("spark"), "123-spark"),
    ] {
        assert!(
            api::concrete_non_alias_session_id(persona, id),
            "expected concrete for persona={persona:?} id={id:?}"
        );
        let query = api::session_route_query(persona, id);
        assert_eq!(
            query.session_id,
            Some(id),
            "expected pinned session_id for persona={persona:?} id={id:?}"
        );
    }
}

#[test]
fn review_766_empty_id_grok_muse_hostcli_delivery_and_isolation() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    struct Case {
        label: &'static str,
        persona: &'static str,
        placeholder_id: &'static str,
        request_target: &'static str,
        hosted_id: Option<&'static str>,
        make_route: fn(&HubState, &str) -> VendorRoute,
        make_wrong_vendor_route: fn(&HubState) -> VendorRoute,
    }

    let cases = [
        Case {
            label: "grok hosted",
            persona: "spark",
            placeholder_id: "grok-spark",
            request_target: "grok:spark",
            hosted_id: Some("grok:spark"),
            make_route: |h, id| VendorRoute::Grok {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            make_wrong_vendor_route: |h| VendorRoute::Muse {
                session_id: "muse-other-1".into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
        },
        Case {
            label: "grok placeholder target",
            persona: "spark",
            placeholder_id: "grok-spark",
            request_target: "grok-spark",
            hosted_id: Some("grok:spark"),
            make_route: |h, id| VendorRoute::Grok {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            make_wrong_vendor_route: |h| VendorRoute::Muse {
                session_id: String::new(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
        },
        Case {
            label: "muse hosted",
            persona: "lyra",
            placeholder_id: "muse-lyra",
            request_target: "muse:lyra",
            hosted_id: Some("muse:lyra"),
            make_route: |h, id| VendorRoute::Muse {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            make_wrong_vendor_route: |h| VendorRoute::Grok {
                session_id: "grok-other-1".into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
        },
        Case {
            label: "host_cli builtin vendor",
            persona: "nova",
            placeholder_id: "lemonade-nova",
            request_target: "lemonade:nova",
            hosted_id: Some("lemonade:nova"),
            make_route: |h, id| VendorRoute::HostCli {
                vendor: "lemonade".into(),
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            make_wrong_vendor_route: |h| VendorRoute::Grok {
                session_id: "grok-other-2".into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
        },
        Case {
            label: "host_cli custom vendor",
            persona: "vega",
            placeholder_id: "custom_cli-vega",
            request_target: "custom_cli-vega",
            hosted_id: None,
            make_route: |h, id| VendorRoute::HostCli {
                vendor: "custom_cli".into(),
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            make_wrong_vendor_route: |h| VendorRoute::HostCli {
                vendor: "other_cli".into(),
                session_id: String::new(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
        },
    ];

    let _direct_stub = api::stub_direct_delivery_success();
    let _queued_stub = api::stub_queued_delivery_success();

    for case in cases {
        let tmp = private_dir();
        let hub = state(&tmp);
        let save_route = |h: &HubState, route: VendorRoute, hosted: Option<&str>| {
            let path = h.route_files().primary();
            let mut table = RouteTable::load(Some(&path));
            table.upsert_explicit_with_meta(
                case.persona,
                route,
                stamp::now(),
                hosted.map(str::to_owned),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
        };

        // 1. Live empty-session_id route keeps RouteQuery.session_id pinned AND resolves via
        //    find_route / rescan (used by composer probes, interrupt, /compact, and dispatch),
        //    both while empty-id and after first transcript arrives on the same vendor, while
        //    returning None after a cross-vendor swap.
        save_route(&hub, (case.make_route)(&hub, ""), case.hosted_id);
        let query =
            api::prompt_session_route_query(Some(case.persona), case.placeholder_id, false, true);
        assert_eq!(
            query.session_id,
            Some(case.placeholder_id),
            "{}",
            case.label
        );
        assert!(
            crate::lifecycle::find_route(hub.route_files(), query).is_some(),
            "{}: empty-id route must be findable",
            case.label
        );
        assert!(
            crate::lifecycle::rescan_route(hub.route_files(), query).is_some(),
            "{}: empty-id route must survive rescan",
            case.label
        );
        save_route(
            &hub,
            (case.make_route)(&hub, "first-transcript-0"),
            case.hosted_id,
        );
        assert!(
            crate::lifecycle::find_route(hub.route_files(), query).is_some(),
            "{}: same-vendor first transcript must remain findable via placeholder",
            case.label
        );
        let strict_query =
            api::prompt_session_route_query(Some(case.persona), case.placeholder_id, true, false);
        assert!(
            crate::lifecycle::find_route(hub.route_files(), strict_query).is_none(),
            "{}: concrete pinned placeholder-shaped ID must not match replacement session",
            case.label
        );
        save_route(&hub, (case.make_wrong_vendor_route)(&hub), None);
        assert!(
            crate::lifecycle::find_route(hub.route_files(), query).is_none(),
            "{}: cross-vendor swap must refuse non-prompt find_route lookup",
            case.label
        );
        assert!(
            crate::lifecycle::rescan_route(hub.route_files(), query).is_none(),
            "{}: cross-vendor swap must refuse non-prompt rescan_route lookup",
            case.label
        );
        // Non-prompt HTTP interrupt also refuses cross-vendor swap between discovery and dispatch.
        save_route(&hub, (case.make_route)(&hub, ""), case.hosted_id);
        {
            let next = hub.clone();
            let make_wrong = case.make_wrong_vendor_route;
            let persona = case.persona;
            api::BEFORE_INTERRUPT_DISPATCH.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let path = next.route_files().primary();
                    let mut table = RouteTable::load(Some(&path));
                    table.upsert_explicit_with_meta(
                        persona,
                        make_wrong(&next),
                        stamp::now(),
                        None,
                        None,
                        false,
                    );
                    table.save(Some(&path)).unwrap();
                }));
            });
            let interrupt_resp = handle_http_request(
                &hub,
                &HttpRequest::new(
                    "POST",
                    format!("/api/v1/sessions/{}/interrupt", case.request_target),
                )
                .with_header("Authorization", format!("Bearer {OWNER}"))
                .with_json_body(&json!({})),
            );
            assert_eq!(
                interrupt_resp.status,
                404,
                "{}: cross-vendor interrupt must be fenced (got {} {:?})",
                case.label,
                interrupt_resp.status,
                interrupt_resp.json_value()
            );
        }
        save_route(&hub, (case.make_route)(&hub, ""), case.hosted_id);

        // 2. Direct dispatch succeeds while the route still has an empty session_id.
        api::reset_direct_delivery_calls();
        let direct = post(&hub, case.request_target, false, false);
        assert_eq!(direct["delivered"], true, "{}: {direct}", case.label);
        assert_eq!(api::direct_delivery_calls(), 1, "{}", case.label);

        // 3. Direct dispatch succeeds when the first transcript ID appears between
        //    discovery and dispatch.
        hub.clear_session_in_flight(case.placeholder_id);
        api::reset_direct_delivery_calls();
        let next = hub.clone();
        let make_route = case.make_route;
        let persona = case.persona;
        let hosted_id = case.hosted_id;
        api::before_next_prompt_dispatch(move || {
            let path = next.route_files().primary();
            let mut table = RouteTable::load(Some(&path));
            table.upsert_explicit_with_meta(
                persona,
                make_route(&next, "first-transcript-1"),
                stamp::now(),
                hosted_id.map(str::to_owned),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
        });
        let upgraded_direct = post(&hub, case.request_target, false, false);
        assert_eq!(
            upgraded_direct["delivered"], true,
            "{}: {upgraded_direct}",
            case.label
        );
        assert_eq!(api::direct_delivery_calls(), 1, "{}", case.label);

        // 4. Queued Send Now succeeds on live empty-id route AND when first transcript arrives
        //    between enqueue and Send Now.
        save_route(&hub, (case.make_route)(&hub, ""), case.hosted_id);
        hub.mark_session_in_flight_from_turns(case.placeholder_id, &[]);
        let queued = post(&hub, case.request_target, false, false);
        assert_eq!(queued["queued"], true, "{}: {queued}", case.label);
        assert_eq!(
            hub.session_queue(case.placeholder_id).len(),
            1,
            "{}",
            case.label
        );
        let item_id = queued["queue"][0]["id"].as_str().unwrap().to_owned();
        api::reset_queued_delivery_calls();
        let send_now = handle_http_request(
            &hub,
            &HttpRequest::new(
                "POST",
                format!(
                    "/api/v1/sessions/{}/queue/{item_id}/send-now",
                    case.request_target
                ),
            )
            .with_header("Authorization", format!("Bearer {OWNER}"))
            .with_json_body(&json!({})),
        )
        .json_value()
        .unwrap();
        assert_eq!(send_now["delivered"], true, "{}: {send_now}", case.label);
        assert_eq!(api::queued_delivery_calls(), 1, "{}", case.label);

        hub.mark_session_in_flight_from_turns(case.placeholder_id, &[]);
        let queued_upgrade = post(&hub, case.request_target, false, false);
        assert_eq!(
            queued_upgrade["queued"], true,
            "{}: {queued_upgrade}",
            case.label
        );
        let upgrade_item_id = queued_upgrade["queue"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        api::reset_queued_delivery_calls();
        let next = hub.clone();
        api::before_next_prompt_dispatch(move || {
            let path = next.route_files().primary();
            let mut table = RouteTable::load(Some(&path));
            table.upsert_explicit_with_meta(
                persona,
                make_route(&next, "first-transcript-send-now"),
                stamp::now(),
                hosted_id.map(str::to_owned),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
        });
        let send_now_upgraded = handle_http_request(
            &hub,
            &HttpRequest::new(
                "POST",
                format!(
                    "/api/v1/sessions/{}/queue/{upgrade_item_id}/send-now",
                    case.request_target
                ),
            )
            .with_header("Authorization", format!("Bearer {OWNER}"))
            .with_json_body(&json!({})),
        )
        .json_value()
        .unwrap();
        assert_eq!(
            send_now_upgraded["delivered"], true,
            "{}: {send_now_upgraded}",
            case.label
        );
        assert_eq!(api::queued_delivery_calls(), 1, "{}", case.label);

        // 5. Automatic drain_ready_session_queues succeeds when first transcript arrives
        //    between enqueue and drain.
        save_route(&hub, (case.make_route)(&hub, ""), case.hosted_id);
        hub.mark_session_in_flight_from_turns(case.placeholder_id, &[]);
        let queued_for_drain = post(&hub, case.request_target, false, false);
        assert_eq!(
            queued_for_drain["queued"], true,
            "{}: {queued_for_drain}",
            case.label
        );
        save_route(
            &hub,
            (case.make_route)(&hub, "first-transcript-2"),
            case.hosted_id,
        );
        hub.clear_session_in_flight(case.placeholder_id);
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1, "{}", case.label);
        assert!(
            hub.session_queue(case.placeholder_id).is_empty(),
            "{}: drained item should complete",
            case.label
        );

        // 6. Cross-vendor replacement between discovery and dispatch is STILL refused
        //    with VendorMismatch (0 delivery calls), on both direct and queued drain.
        save_route(&hub, (case.make_route)(&hub, ""), case.hosted_id);
        hub.clear_session_in_flight(case.placeholder_id);
        api::reset_direct_delivery_calls();
        let next = hub.clone();
        let make_wrong = case.make_wrong_vendor_route;
        api::before_next_prompt_dispatch(move || {
            let path = next.route_files().primary();
            let mut table = RouteTable::load(Some(&path));
            table.upsert_explicit_with_meta(
                persona,
                make_wrong(&next),
                stamp::now(),
                None,
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
        });
        let wrong_direct = post(&hub, case.request_target, false, false);
        assert_eq!(api::direct_delivery_calls(), 0, "{}", case.label);
        assert_eq!(
            wrong_direct["delivery_stage"], "refused",
            "{}: {wrong_direct}",
            case.label
        );
        assert_eq!(
            wrong_direct["delivery_error"], "resolved route does not match the requested vendor",
            "{}: {wrong_direct}",
            case.label
        );

        save_route(&hub, (case.make_route)(&hub, ""), case.hosted_id);
        hub.mark_session_in_flight_from_turns(case.placeholder_id, &[]);
        let queued_cross = post(&hub, case.request_target, false, false);
        assert_eq!(
            queued_cross["queued"], true,
            "{}: {queued_cross}",
            case.label
        );
        save_route(&hub, (case.make_wrong_vendor_route)(&hub), None);
        hub.clear_session_in_flight(case.placeholder_id);
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 0, "{}", case.label);
        let after_cross = hub.session_queue(case.placeholder_id);
        assert_eq!(after_cross.len(), 1, "{}", case.label);
        assert_eq!(
            after_cross[0].delivery_state,
            crate::QueuedDeliveryState::Refused,
            "{}",
            case.label
        );
        assert_eq!(
            after_cross[0].delivery_error.as_deref(),
            Some("resolved route does not match the requested vendor"),
            "{}",
            case.label
        );

        // 7. Same-vendor concrete native-session replacement (native-first -> native-second)
        //    is STILL strictly refused with SessionReplaced (0 delivery calls).
        save_route(
            &hub,
            (case.make_route)(&hub, "native-first"),
            case.hosted_id,
        );
        let concrete_target = case.hosted_id.unwrap_or("native-first");
        hub.mark_session_in_flight_from_turns("native-first", &[]);
        let queued_concrete = post(&hub, concrete_target, false, false);
        assert_eq!(
            queued_concrete["queued"], true,
            "{}: {queued_concrete}",
            case.label
        );
        let concrete_item = queued_concrete["queue"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        api::reset_queued_delivery_calls();
        let next = hub.clone();
        api::before_next_prompt_dispatch(move || {
            let path = next.route_files().primary();
            let mut table = RouteTable::load(Some(&path));
            table.upsert_explicit_with_meta(
                persona,
                make_route(&next, "native-second"),
                stamp::now(),
                hosted_id.map(str::to_owned),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
        });
        let replaced = handle_http_request(
            &hub,
            &HttpRequest::new(
                "POST",
                format!("/api/v1/sessions/{concrete_target}/queue/{concrete_item}/send-now"),
            )
            .with_header("Authorization", format!("Bearer {OWNER}"))
            .with_json_body(&json!({})),
        )
        .json_value()
        .unwrap();
        assert_eq!(api::queued_delivery_calls(), 0, "{}", case.label);
        assert_eq!(
            replaced["delivery_stage"], "refused",
            "{}: {replaced}",
            case.label
        );
        assert_eq!(
            replaced["refusal_reason"], "session_replaced",
            "{}: {replaced}",
            case.label
        );
        assert_eq!(
            hub.session_queue("native-first")[0].delivery_state,
            crate::QueuedDeliveryState::Refused,
            "{}",
            case.label
        );
    }
}

#[test]
fn review_766_slug_persona_concrete_native_ids_enforce_session_replaced() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _direct_stub = api::stub_direct_delivery_success();
    let _queued_stub = api::stub_queued_delivery_success();

    struct NativeCase {
        label: &'static str,
        persona: &'static str,
        initial_id: &'static str,
        replacement_id: &'static str,
        request_target: &'static str,
        hosted_id: Option<&'static str>,
        token: &'static str,
        make_route: fn(&HubState, &str) -> VendorRoute,
    }

    const PEER: &str = "peer-tok-secret";

    let cases = [
        NativeCase {
            label: "grok session-spark via native id",
            persona: "spark",
            initial_id: "session-spark",
            replacement_id: "grok-native-2",
            request_target: "session-spark",
            hosted_id: Some("grok:spark"),
            token: OWNER,
            make_route: |h, id| VendorRoute::Grok {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
        },
        NativeCase {
            label: "grok session-spark via hosted id",
            persona: "spark",
            initial_id: "session-spark",
            replacement_id: "grok-native-2",
            request_target: "grok:spark",
            hosted_id: Some("grok:spark"),
            token: OWNER,
            make_route: |h, id| VendorRoute::Grok {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
        },
        NativeCase {
            label: "muse thread-ada via native id",
            persona: "ada",
            initial_id: "thread-ada",
            replacement_id: "muse-native-2",
            request_target: "thread-ada",
            hosted_id: Some("muse:ada"),
            token: OWNER,
            make_route: |h, id| VendorRoute::Muse {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
        },
        NativeCase {
            label: "claude claude-ada via peer prompt",
            persona: "ada",
            initial_id: "claude-ada",
            replacement_id: "claude-native-2",
            request_target: "claude-ada",
            hosted_id: Some("claude:ada"),
            token: PEER,
            make_route: |h, id| VendorRoute::Claude {
                pid: 1,
                session_id: id.into(),
                socket_path: h.config.repo_root.join("never-connect.sock"),
                key_path: None,
            },
        },
    ];

    for case in cases {
        let tmp = private_dir();
        let hub = state(&tmp);
        let save_route = |h: &HubState, id: &str| {
            let path = h.route_files().primary();
            let mut table = RouteTable::load(Some(&path));
            table.upsert_explicit_with_meta(
                case.persona,
                (case.make_route)(h, id),
                stamp::now(),
                case.hosted_id.map(str::to_owned),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
        };

        assert!(
            api::concrete_non_alias_session_id(Some(case.persona), case.initial_id),
            "{}: must stay concrete",
            case.label
        );
        let query = api::session_route_query(Some(case.persona), case.initial_id);
        assert_eq!(query.session_id, Some(case.initial_id), "{}", case.label);

        save_route(&hub, case.initial_id);
        assert!(
            crate::lifecycle::find_route(hub.route_files(), query).is_some(),
            "{}: initial native route must resolve",
            case.label
        );

        // Direct dispatch refuses with SessionReplaced (0 delivery calls) when replaced by
        // a different same-vendor native ID between discovery and dispatch.
        api::reset_direct_delivery_calls();
        let next = hub.clone();
        let make_route = case.make_route;
        let persona = case.persona;
        let hosted_id = case.hosted_id;
        let replacement_id = case.replacement_id;
        api::before_next_prompt_dispatch(move || {
            let path = next.route_files().primary();
            let mut table = RouteTable::load(Some(&path));
            table.upsert_explicit_with_meta(
                persona,
                make_route(&next, replacement_id),
                stamp::now(),
                hosted_id.map(str::to_owned),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
        });
        let direct = handle_http_request(
            &hub,
            &HttpRequest::new(
                "POST",
                format!("/api/v1/sessions/{}/prompt", case.request_target),
            )
            .with_header("Authorization", format!("Bearer {}", case.token))
            .with_json_body(&json!({"prompt": PROMPT, "send_now": false})),
        )
        .json_value()
        .unwrap();
        assert_eq!(api::direct_delivery_calls(), 0, "{}", case.label);
        assert_eq!(
            direct["delivery_stage"], "refused",
            "{}: {direct}",
            case.label
        );
        assert_eq!(
            direct["refusal_reason"], "session_replaced",
            "{}: {direct}",
            case.label
        );

        // Non-prompt lookup also refuses once replaced by a different same-vendor native ID.
        assert!(
            crate::lifecycle::find_route(hub.route_files(), query).is_none(),
            "{}: replaced native route must not match old session_id",
            case.label
        );
        assert!(
            crate::lifecycle::rescan_route(hub.route_files(), query).is_none(),
            "{}: replaced native route must not match on rescan",
            case.label
        );

        // Queued Send Now & automatic drain also refuse with SessionReplaced (0 delivery calls)
        // when replaced by a different same-vendor native ID.
        if case.token == OWNER {
            save_route(&hub, case.initial_id);
            hub.mark_session_in_flight_from_turns(case.initial_id, &[]);
            let queued = post(&hub, case.request_target, false, false);
            assert_eq!(queued["queued"], true, "{}: {queued}", case.label);
            let item_id = queued["queue"][0]["id"].as_str().unwrap().to_owned();
            api::reset_queued_delivery_calls();
            let next = hub.clone();
            api::before_next_prompt_dispatch(move || {
                let path = next.route_files().primary();
                let mut table = RouteTable::load(Some(&path));
                table.upsert_explicit_with_meta(
                    persona,
                    make_route(&next, replacement_id),
                    stamp::now(),
                    hosted_id.map(str::to_owned),
                    None,
                    false,
                );
                table.save(Some(&path)).unwrap();
            });
            let send_now = handle_http_request(
                &hub,
                &HttpRequest::new(
                    "POST",
                    format!(
                        "/api/v1/sessions/{}/queue/{item_id}/send-now",
                        case.request_target
                    ),
                )
                .with_header("Authorization", format!("Bearer {OWNER}"))
                .with_json_body(&json!({})),
            )
            .json_value()
            .unwrap();
            assert_eq!(api::queued_delivery_calls(), 0, "{}", case.label);
            assert_eq!(
                send_now["delivery_stage"], "refused",
                "{}: {send_now}",
                case.label
            );
            assert_eq!(
                send_now["refusal_reason"], "session_replaced",
                "{}: {send_now}",
                case.label
            );
        }
    }
}

#[test]
fn review_766_concurrent_unresolved_alias() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let mut frames = hub.subscribe();
    let dispatch_entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let barrier = Arc::new(std::sync::Barrier::new(2));

    let spawn_post = |hub: HubState,
                      barrier: Arc<std::sync::Barrier>,
                      dispatch_entered: Arc<std::sync::atomic::AtomicUsize>| {
        std::thread::spawn(move || {
            let counter = Arc::clone(&dispatch_entered);
            api::before_next_prompt_dispatch(move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            });
            barrier.wait();
            post(&hub, "grok:absent", false, true)
        })
    };

    let t1 = spawn_post(
        hub.clone(),
        Arc::clone(&barrier),
        Arc::clone(&dispatch_entered),
    );
    let t2 = spawn_post(
        hub.clone(),
        Arc::clone(&barrier),
        Arc::clone(&dispatch_entered),
    );
    let first = t1.join().unwrap();
    let second = t2.join().unwrap();

    for response in [&first, &second] {
        assert_eq!(response["status"], "delivery_failed", "{response}");
        assert_eq!(response["delivery_stage"], "not_connected", "{response}");
        assert_eq!(response["queued"], false, "{response}");
    }
    assert_eq!(
        dispatch_entered.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "unresolved hosted aliases must reject pre-admission before dispatch"
    );
    assert!(hub.session_queue("grok:absent").is_empty());

    // Attachment files from both concurrent requests must have been cleaned up.
    let attachments_dir = hub.config.store_path.parent().unwrap().join("attachments");
    if attachments_dir.exists() {
        let remaining: Vec<_> = fs::read_dir(&attachments_dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            remaining.is_empty(),
            "undelivered attachments must be deleted: {remaining:?}"
        );
    }

    // No prompt_sent or queue_updated frame may be broadcast for rejected unresolved aliases.
    while let Ok(frame) = frames.try_recv() {
        assert_ne!(frame.event, "prompt_sent", "{frame:?}");
        assert_ne!(frame.event, "queue_updated", "{frame:?}");
    }
}

#[test]
fn review_766_transcript_matching() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let codex_home = tmp.path().join(".codex");
    let _codex_home = RestoreEnv::set("CODEX_HOME", &codex_home);
    install_route(&hub, THREAD, Uuid::now_v7());

    // Foreign Claude transcript sharing the same UUID must never leak into Codex.
    let claude_dir = tmp.path().join(".claude/projects/fixture");
    fs::create_dir_all(&claude_dir).unwrap();
    let foreign_msg =
        json!({"type":"user", "message":{"role":"user", "content":"fixture_in_other_adapter"}});
    fs::write(
        claude_dir.join(format!("{THREAD}.jsonl")),
        format!("{foreign_msg}\n"),
    )
    .unwrap();

    // Without a Codex rollout, codex:seat must report transcript_unavailable (not Claude's turns).
    let missing = handle_http_request(
        &hub,
        &HttpRequest::new("GET", "/api/v1/sessions/codex:seat/transcript")
            .with_header("Authorization", format!("Bearer {OWNER}")),
    );
    assert_eq!(missing.status, 503, "{:?}", missing.json_value());
    let missing_body = missing.json_value().unwrap();
    assert_eq!(missing_body["code"], "transcript_unavailable");
    assert_eq!(missing_body["reason"], "source_not_available");
    assert!(
        !missing_body
            .to_string()
            .contains("fixture_in_other_adapter")
    );
    assert_eq!(missing_body["is_busy"], false, "{missing_body}");

    // Now also add a passive Claude route for the same UUID AND a real Codex rollout file.
    let path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert(
        "other-claude",
        VendorRoute::Claude {
            pid: 0,
            session_id: THREAD.into(),
            socket_path: tmp.path().join("other-claude.sock"),
            key_path: None,
        },
        stamp::now(),
    );
    table.save(Some(&path)).unwrap();

    let codex_sessions = codex_home.join("sessions/2026/12/07");
    fs::create_dir_all(&codex_sessions).unwrap();
    let rollout = codex_sessions.join(format!("rollout-2026-12-07T01-00-00-{THREAD}.jsonl"));
    let meta = json!({"type":"session_meta","payload":{"id":THREAD,"cwd":tmp.path()}});
    let turn =
        crate::prompt_completion::test_turn(&stamp::now().to_string(), "done", "fixture_in_codex");
    let transcript = std::iter::once(&meta)
        .chain(turn.iter())
        .map(|row| format!("{row}\n"))
        .collect::<String>();
    fs::write(&rollout, transcript).unwrap();

    let response = handle_http_request(
        &hub,
        &HttpRequest::new("GET", "/api/v1/sessions/codex:seat/transcript")
            .with_header("Authorization", format!("Bearer {OWNER}")),
    );
    assert_eq!(response.status, 200, "{:?}", response.json_value());
    let body = response.json_value().unwrap().to_string();
    assert!(body.contains("fixture_in_codex"), "{body}");
    assert!(!body.contains("fixture_in_other_adapter"), "{body}");
}

#[test]
fn review_766_raw_alias_fifo() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let (raw, _) = hub.enqueue_session_prompt(
        "codex:seat",
        Some("seat".into()),
        "older".into(),
        "older".into(),
        "owner".into(),
        vec![],
    );
    assert!(raw.codex_registration.is_some());
    let result = post(&hub, "codex:seat", false, false);
    assert_eq!(result["queued"], true, "{result}");
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 1);
    assert!(hub.session_queue("codex:seat").is_empty());
    assert_eq!(hub.session_queue(THREAD).len(), 1);
}

#[test]
fn review_766_raw_alias_patch_and_delete_preserve_queue_scope() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    hub.mark_session_in_flight_from_turns(THREAD, &[]);

    let (raw1, _) = hub.enqueue_session_prompt(
        "codex:seat",
        Some("seat".into()),
        "raw one".into(),
        "raw one".into(),
        "owner".into(),
        vec![],
    );
    let (raw2, _) = hub.enqueue_session_prompt(
        "codex:seat",
        Some("seat".into()),
        "raw two".into(),
        "raw two".into(),
        "owner".into(),
        vec![],
    );
    let nat1 = post(&hub, THREAD, false, false)["prompt_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let nat2 = post(&hub, THREAD, false, false)["prompt_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let owner_req = |method: &str, path: &str| {
        HttpRequest::new(method, path).with_header("Authorization", format!("Bearer {OWNER}"))
    };
    let mut frames = hub.subscribe();

    // PATCH on a raw `codex:seat` item returns and broadcasts the remaining rows of `codex:seat`.
    let patch_raw = handle_http_request(
        &hub,
        &owner_req(
            "PATCH",
            &format!("/api/v1/sessions/codex:seat/queue/{}", raw1.id),
        )
        .with_json_body(&json!({"prompt": "raw one edited"})),
    );
    assert_eq!(patch_raw.status, 200);
    let patch_raw_body = patch_raw.json_value().unwrap();
    assert_eq!(
        patch_raw_body["session_id"], "codex:seat",
        "{patch_raw_body}"
    );
    let raw_ids: Vec<&str> = patch_raw_body["queue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(raw_ids, vec![raw1.id.as_str(), raw2.id.as_str()]);
    assert_eq!(patch_raw_body["queue"][0]["prompt"], "raw one edited");
    let frame = frames.try_recv().unwrap();
    assert_eq!(frame.event, "queue_updated");
    assert_eq!(frame.data["session_id"], "codex:seat");

    // DELETE on a raw `codex:seat` item returns and broadcasts the remaining rows of `codex:seat`.
    let delete_raw = handle_http_request(
        &hub,
        &owner_req(
            "DELETE",
            &format!("/api/v1/sessions/codex:seat/queue/{}", raw1.id),
        ),
    );
    assert_eq!(delete_raw.status, 200);
    let delete_raw_body = delete_raw.json_value().unwrap();
    assert_eq!(
        delete_raw_body["session_id"], "codex:seat",
        "{delete_raw_body}"
    );
    let raw_ids_after: Vec<&str> = delete_raw_body["queue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(raw_ids_after, vec![raw2.id.as_str()]);
    let frame = frames.try_recv().unwrap();
    assert_eq!(frame.event, "queue_updated");
    assert_eq!(frame.data["session_id"], "codex:seat");

    // PATCH and DELETE on native `THREAD` items still return `THREAD`'s remaining rows.
    let patch_nat = handle_http_request(
        &hub,
        &owner_req("PATCH", &format!("/api/v1/sessions/{THREAD}/queue/{nat1}"))
            .with_json_body(&json!({"prompt": "native one edited"})),
    );
    assert_eq!(patch_nat.status, 200);
    let patch_nat_body = patch_nat.json_value().unwrap();
    assert_eq!(patch_nat_body["session_id"], THREAD, "{patch_nat_body}");
    let nat_ids: Vec<&str> = patch_nat_body["queue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(nat_ids, vec![nat1.as_str(), nat2.as_str()]);
    let frame = frames.try_recv().unwrap();
    assert_eq!(frame.event, "queue_updated");
    assert_eq!(frame.data["session_id"], THREAD);

    let delete_nat = handle_http_request(
        &hub,
        &owner_req("DELETE", &format!("/api/v1/sessions/{THREAD}/queue/{nat1}")),
    );
    assert_eq!(delete_nat.status, 200);
    let delete_nat_body = delete_nat.json_value().unwrap();
    assert_eq!(delete_nat_body["session_id"], THREAD, "{delete_nat_body}");
    let nat_ids_after: Vec<&str> = delete_nat_body["queue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(nat_ids_after, vec![nat2.as_str()]);
    let frame = frames.try_recv().unwrap();
    assert_eq!(frame.event, "queue_updated");
    assert_eq!(frame.data["session_id"], THREAD);
}

#[test]
fn review_766_held_update_count() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    hub.mark_session_in_flight_from_turns(THREAD, &[]);
    let item = post(&hub, THREAD, false, false)["queue"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    hub.clear_session_in_flight(THREAD);
    let mut env = api::lifecycle_env(&hub);
    env.runtime = &lifecycle::TmuxRuntime;
    lifecycle::with_lifecycle_fence(&env, "seat", "prepare", |_| {
        let res = send_queued_now(&hub, &item);
        assert_eq!(res["delivery_stage"], "held", "{res}");
        let mut frames = hub.subscribe();
        for _ in 0..3 {
            api::drain_ready_session_queues(&hub);
        }
        let mut n = 0;
        while let Ok(f) = frames.try_recv() {
            if f.event == "queue_updated" {
                n += 1;
            }
        }
        assert_eq!(n, 0, "unchanged holds must not re-broadcast queue_updated");

        // Paced auto-drain skips repeated attempts while inside the backoff window.
        assert!(hub.is_transient_busy_auto_retry_deferred(&item));
        let dispatches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&dispatches);
        api::before_next_prompt_dispatch(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            dispatches.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "paced auto-drain must skip while backed off"
        );

        // Explicit Send Now bypasses automatic backoff immediately and emits no extra
        // queue_updated frame when the transient hold is unchanged.
        let explicit = send_queued_now(&hub, &item);
        assert_eq!(explicit["delivery_stage"], "held", "{explicit}");
        assert_eq!(
            dispatches.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "explicit Send Now must retry immediately despite auto-drain backoff"
        );
        while let Ok(f) = frames.try_recv() {
            assert_ne!(f.event, "queue_updated", "{f:?}");
        }
        Ok(())
    })
    .unwrap();

    // Once the lifecycle fence releases, the held prompt recovers immediately on drain.
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 1);
    assert!(hub.session_queue(THREAD).is_empty());
}

#[test]
fn extra_766_concrete_name() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let set_route = |h: &HubState, id: &str| {
        let path = h.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            "spark",
            VendorRoute::Grok {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("grok:spark".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
    };
    set_route(&hub, "grok-spark");
    hub.mark_session_in_flight_from_turns("grok-spark", &[]);
    let result = post(&hub, "grok:spark", false, false);
    assert_eq!(result["queued"], true, "{result}");
    assert_eq!(hub.session_queue("grok-spark").len(), 1);
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    let next = hub.clone();
    api::before_next_prompt_dispatch(move || set_route(&next, "native-second"));
    let item = result["queue"][0]["id"].as_str().unwrap();
    let response = handle_http_request(
        &hub,
        &HttpRequest::new(
            "POST",
            format!("/api/v1/sessions/grok:spark/queue/{item}/send-now"),
        )
        .with_header("Authorization", format!("Bearer {OWNER}"))
        .with_json_body(&json!({})),
    )
    .json_value()
    .unwrap();
    assert_eq!(response["delivery_stage"], "refused", "{response}");
    assert_eq!(response["refusal_reason"], "session_replaced", "{response}");
    assert_eq!(api::queued_delivery_calls(), 0);
}

#[test]
fn extra_766_bare_name() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let set_route = |h: &HubState, id: &str| {
        let path = h.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            "spark",
            VendorRoute::Grok {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("grok:spark".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
    };
    set_route(&hub, "spark");
    hub.mark_session_in_flight_from_turns("spark", &[]);
    let result = post(&hub, "grok:spark", false, false);
    assert_eq!(result["queued"], true, "{result}");
    assert_eq!(hub.session_queue("spark").len(), 1);
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    let next = hub.clone();
    api::before_next_prompt_dispatch(move || set_route(&next, "native-second"));
    let item = result["queue"][0]["id"].as_str().unwrap();
    let response = handle_http_request(
        &hub,
        &HttpRequest::new(
            "POST",
            format!("/api/v1/sessions/grok:spark/queue/{item}/send-now"),
        )
        .with_header("Authorization", format!("Bearer {OWNER}"))
        .with_json_body(&json!({})),
    )
    .json_value()
    .unwrap();
    assert_eq!(response["delivery_stage"], "refused", "{response}");
    assert_eq!(response["refusal_reason"], "session_replaced", "{response}");
    assert_eq!(api::queued_delivery_calls(), 0);
}

#[test]
fn extra_766_collision() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&path)).unwrap();
    hub.mark_session_in_flight_from_turns(THREAD, &[]);
    let result = post(&hub, "grok:spark", false, false);
    assert_eq!(result["queued"], true, "{result}");
    let item = result["queue"][0]["id"].as_str().unwrap().to_owned();

    // Foreign adapter GET /queue and GET /transcript must not expose Grok's row.
    let response = handle_http_request(
        &hub,
        &HttpRequest::new("GET", "/api/v1/sessions/muse:lyra/queue")
            .with_header("Authorization", format!("Bearer {OWNER}")),
    )
    .json_value()
    .unwrap();
    assert_ne!(response["queue"][0]["id"], item);
    assert!(
        response["queue"].as_array().unwrap().is_empty(),
        "{response}"
    );

    let transcript = handle_http_request(
        &hub,
        &HttpRequest::new("GET", "/api/v1/sessions/muse:lyra/transcript")
            .with_header("Authorization", format!("Bearer {OWNER}")),
    )
    .json_value()
    .unwrap();
    assert!(
        transcript["queue"].as_array().unwrap().is_empty(),
        "{transcript}"
    );

    // Foreign adapter PATCH, Send Now, and DELETE must fail with 404 and leave Grok's row intact.
    let patch = handle_http_request(
        &hub,
        &HttpRequest::new("PATCH", format!("/api/v1/sessions/muse:lyra/queue/{item}"))
            .with_header("Authorization", format!("Bearer {OWNER}"))
            .with_json_body(&json!({"prompt": "foreign edit"})),
    );
    assert_eq!(patch.status, 404, "{:?}", patch.json_value());

    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    let send_now = handle_http_request(
        &hub,
        &HttpRequest::new(
            "POST",
            format!("/api/v1/sessions/muse:lyra/queue/{item}/send-now"),
        )
        .with_header("Authorization", format!("Bearer {OWNER}"))
        .with_json_body(&json!({})),
    );
    assert_eq!(send_now.status, 404, "{:?}", send_now.json_value());
    assert_eq!(api::queued_delivery_calls(), 0);

    let delete = handle_http_request(
        &hub,
        &HttpRequest::new("DELETE", format!("/api/v1/sessions/muse:lyra/queue/{item}"))
            .with_header("Authorization", format!("Bearer {OWNER}")),
    );
    assert_eq!(delete.status, 404, "{:?}", delete.json_value());

    // Grok's row is still untouched, and grok:spark can read, edit, and delete its own row.
    let grok_queue = handle_http_request(
        &hub,
        &HttpRequest::new("GET", "/api/v1/sessions/grok:spark/queue")
            .with_header("Authorization", format!("Bearer {OWNER}")),
    )
    .json_value()
    .unwrap();
    assert_eq!(grok_queue["queue"].as_array().unwrap().len(), 1);
    assert_eq!(grok_queue["queue"][0]["id"], item);
    assert_ne!(grok_queue["queue"][0]["prompt"], "foreign edit");

    let grok_patch = handle_http_request(
        &hub,
        &HttpRequest::new("PATCH", format!("/api/v1/sessions/grok:spark/queue/{item}"))
            .with_header("Authorization", format!("Bearer {OWNER}"))
            .with_json_body(&json!({"prompt": "grok edit"})),
    );
    assert_eq!(grok_patch.status, 200, "{:?}", grok_patch.json_value());
    assert_eq!(
        grok_patch.json_value().unwrap()["queued_prompt"]["prompt"],
        "grok edit"
    );

    let grok_delete = handle_http_request(
        &hub,
        &HttpRequest::new(
            "DELETE",
            format!("/api/v1/sessions/grok:spark/queue/{item}"),
        )
        .with_header("Authorization", format!("Bearer {OWNER}")),
    );
    assert_eq!(grok_delete.status, 200, "{:?}", grok_delete.json_value());
    assert!(hub.session_queue(THREAD).is_empty());
}

#[test]
fn extra_766_existing_raw() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    hub.enqueue_session_prompt(
        "grok:absent",
        Some("absent".into()),
        "older".into(),
        "older".into(),
        "owner".into(),
        vec![],
    );
    let result = post(&hub, "grok:absent", false, true);
    assert_eq!(result["queued"], false, "{result}");
    assert_eq!(result["status"], "delivery_failed", "{result}");
    assert_eq!(result["delivery_stage"], "not_connected", "{result}");

    // Rejected request's attachment must be cleaned up from disk.
    let attachments_dir = hub.config.store_path.parent().unwrap().join("attachments");
    if attachments_dir.exists() {
        let remaining: Vec<_> = fs::read_dir(&attachments_dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            remaining.is_empty(),
            "rejected request attachment must be deleted: {remaining:?}"
        );
    }

    // Existing raw row must remain untouched.
    let existing = hub.session_queue("grok:absent");
    assert_eq!(existing.len(), 1);
    assert_eq!(existing[0].prompt, "older");
}

#[test]
fn extra_766_native_fifo() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let (raw, _) = hub.enqueue_session_prompt(
        "codex:seat",
        Some("seat".into()),
        "older".into(),
        "older".into(),
        "owner".into(),
        vec![],
    );
    assert!(raw.codex_registration.is_some());
    let (_socket, listener) = queue_listener(&tmp);
    let server = std::thread::spawn(move || {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            if let Ok((stream, _)) = listener.accept() {
                serve_queue_add_stream(stream, THREAD, |params| {
                    Some(crate::tests::codex_queue_add_ack(params))
                });
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    });
    let result = post(&hub, THREAD, false, false);
    let delivered = server.join().unwrap();
    assert!(!delivered);
    assert_eq!(result["queued"], true, "{result}");
    assert_eq!(hub.session_queue("codex:seat").len(), 1);
    assert_eq!(hub.session_queue(THREAD).len(), 1);

    // Draining delivers the older `codex:seat` row first, keeping the newer `THREAD` row queued.
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 1);
    assert!(hub.session_queue("codex:seat").is_empty());
    assert_eq!(hub.session_queue(THREAD).len(), 1);
}

fn extra_install_grok(hub: &HubState) {
    let path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.save(Some(&path)).unwrap();
}

#[test]
fn extra_766_native_vendor_swap() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    extra_install_grok(&hub);
    let _stub = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    let next = hub.clone();
    api::before_next_prompt_dispatch(move || {
        let path = next.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            "spark",
            VendorRoute::Muse {
                session_id: THREAD.into(),
                cwd: next.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("muse:spark".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
    });
    let result = post(&hub, THREAD, false, false);
    assert_eq!(result["delivery_stage"], "refused", "{result}");
    assert_eq!(result["refusal_reason"], "target_unverified", "{result}");
    assert!(
        result["delivery_error"]
            .as_str()
            .is_some_and(|e| e.contains("requested vendor")),
        "{result}"
    );
    assert_eq!(api::direct_delivery_calls(), 0);
}

#[test]
fn extra_766_foreign_completion() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    extra_install_grok(&hub);
    hub.mark_session_in_flight_from_turns(THREAD, &[]);
    assert!(hub.has_in_flight_session(THREAD));
    let claude_dir = tmp.path().join(".claude/projects/fixture");
    fs::create_dir_all(&claude_dir).unwrap();
    let foreign_msg =
        json!({"type":"assistant","message":{"role":"assistant","content":"unrelated answer"}});
    fs::write(
        claude_dir.join(format!("{THREAD}.jsonl")),
        format!("{foreign_msg}\n"),
    )
    .unwrap();
    let response = handle_http_request(
        &hub,
        &HttpRequest::new("GET", "/api/v1/sessions/grok:spark/queue")
            .with_header("Authorization", format!("Bearer {OWNER}")),
    );
    assert_eq!(response.status, 200);
    let body = response.json_value().unwrap();
    assert_eq!(body["is_busy"], true, "{body}");
    assert!(hub.has_in_flight_session(THREAD));
}

#[test]
fn extra_766_false_claude() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    let (row, _) = hub.enqueue_session_prompt(
        THREAD,
        Some("seat".into()),
        "older".into(),
        "older".into(),
        "owner".into(),
        vec![],
    );
    assert!(row.codex_registration.is_some());
    let path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert(
        "other-claude",
        VendorRoute::Claude {
            pid: 0,
            session_id: THREAD.into(),
            socket_path: tmp.path().join("other-claude.sock"),
            key_path: None,
        },
        stamp::now(),
    );
    table.save(Some(&path)).unwrap();
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 1);
    assert!(hub.session_queue(THREAD).is_empty());
}

fn extra_install_grok_and_muse_collision(hub: &HubState) {
    let path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&path)).unwrap();
}

fn extra_write_idle_muse_transcript(home: &Path, session_id: &str) {
    let path = ferrohost_muse_route_evidence::default_transcript_path(home, session_id);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let lines = concat!(
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"muse question\"}}\n",
        "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"muse answer\"}}\n",
    );
    fs::write(path, lines).unwrap();
}

fn extra_owner_req(method: &str, path: &str) -> HttpRequest {
    HttpRequest::new(method, path).with_header("Authorization", format!("Bearer {OWNER}"))
}

#[test]
fn extra_766_replaced_concrete_spark_refuses_drain_and_send_now_without_sibling_coupling() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let set_route = |h: &HubState, id: &str| {
        let path = h.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            "spark",
            VendorRoute::Grok {
                session_id: id.into(),
                cwd: h.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("grok:spark".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
    };

    // 1. Concrete native ID "spark" is replaced by "native-second" BEFORE drain.
    set_route(&hub, "spark");
    hub.mark_session_in_flight_from_turns_for_adapter("spark", &[], Some("grok"));
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["queued"], true, "{first}");
    let first_id = first["queue"][0]["id"].as_str().unwrap().to_owned();
    assert!(hub.session_queue("spark")[0].pinned_native_session);

    set_route(&hub, "native-second");

    // "spark" must NOT be coupled as a sibling of "native-second": an idle direct POST to
    // grok:spark (now on native-second) must dispatch immediately instead of queueing behind spark.
    {
        let _direct = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let direct = post(&hub, "grok:spark", false, false);
        assert_eq!(direct["queued"], false, "{direct}");
        assert_eq!(direct["delivered"], true, "{direct}");
        assert_eq!(direct["session_id"], "native-second", "{direct}");
        assert_eq!(api::direct_delivery_calls(), 1);
    }

    // Draining "spark" must NOT re-resolve "spark" via persona match to "native-second".
    hub.clear_session_in_flight("spark");
    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 0);
    }
    let drained_rows = hub.session_queue("spark");
    assert_eq!(drained_rows.len(), 1);
    assert_eq!(drained_rows[0].id, first_id);
    assert_eq!(
        drained_rows[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        drained_rows[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
    hub.remove_queued_prompt("spark", &first_id).unwrap();

    // 2. Concrete native ID "spark" is replaced by "native-second" BEFORE Send Now on /sessions/spark.
    set_route(&hub, "spark");
    hub.mark_session_in_flight_from_turns_for_adapter("spark", &[], Some("grok"));
    let second = post(&hub, "grok:spark", false, false);
    assert_eq!(second["queued"], true, "{second}");
    let second_id = second["queue"][0]["id"].as_str().unwrap().to_owned();

    set_route(&hub, "native-second");
    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        let response = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/spark/queue/{second_id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(response.status, 200, "{:?}", response.json_value());
        let body = response.json_value().unwrap();
        assert_eq!(body["delivery_stage"], "refused", "{body}");
        assert_eq!(body["refusal_reason"], "session_replaced", "{body}");
        assert_eq!(body["session_id"], "spark", "{body}");
        assert_eq!(api::queued_delivery_calls(), 0);
    }
    let after_send_now = hub.session_queue("spark");
    assert_eq!(after_send_now.len(), 1);
    assert_eq!(
        after_send_now[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        after_send_now[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
}

#[test]
fn extra_766_co_resident_adapters_isolate_direct_drain_send_now_flight_and_broadcasts() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    extra_install_grok_and_muse_collision(&hub);

    // (a) + (d): Busy grok:spark queues a Grok row with adapter-scoped queue_updated broadcast;
    // idle muse:lyra POST dispatches directly without queueing behind Grok's row.
    let mut events = hub.subscribe();
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("grok"));
    let grok_queued = post(&hub, "grok:spark", false, false);
    assert_eq!(grok_queued["queued"], true, "{grok_queued}");
    let grok_id = grok_queued["queue"][0]["id"].as_str().unwrap().to_owned();

    let mut saw_grok_update = false;
    while let Ok(frame) = events.try_recv() {
        if frame.event == "queue_updated" {
            assert_eq!(frame.data["session_id"], "grok:spark", "{:?}", frame.data);
            saw_grok_update = true;
        }
    }
    assert!(
        saw_grok_update,
        "expected adapter-scoped queue_updated for grok:spark"
    );

    {
        let _direct = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let muse_direct = post(&hub, "muse:lyra", false, false);
        assert_eq!(muse_direct["queued"], false, "{muse_direct}");
        assert_eq!(muse_direct["delivered"], true, "{muse_direct}");
        assert_eq!(api::direct_delivery_calls(), 1);
    }
    assert_eq!(hub.session_queue(THREAD).len(), 1);
    assert_eq!(hub.session_queue(THREAD)[0].id, grok_id);

    // (b1) Busy Grok row at queue[0] must NOT starve Muse during drain_ready_session_queues,
    // and drain's queue_updated broadcast must carry muse:lyra (not bare THREAD).
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("muse"));
    let muse_q1 = post(&hub, "muse:lyra", false, false);
    assert_eq!(muse_q1["queued"], true, "{muse_q1}");
    let muse_id1 = muse_q1["queued_prompt"]["id"].as_str().unwrap().to_owned();
    assert_eq!(hub.session_queue(THREAD).len(), 2);
    assert_eq!(hub.session_queue(THREAD)[0].id, grok_id);
    assert_eq!(hub.session_queue(THREAD)[1].id, muse_id1);
    let mut saw_muse_enqueue = false;
    while let Ok(frame) = events.try_recv() {
        if frame.event == "queue_updated" {
            assert_eq!(frame.data["session_id"], "muse:lyra", "{:?}", frame.data);
            saw_muse_enqueue = true;
        }
    }
    assert!(saw_muse_enqueue);

    hub.clear_session_in_flight_for_adapter(THREAD, Some("muse"));
    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
    }
    let after_b1 = hub.session_queue(THREAD);
    assert_eq!(after_b1.len(), 1);
    assert_eq!(
        after_b1[0].id, grok_id,
        "Grok must remain queued while busy"
    );
    let mut saw_muse_drain = false;
    while let Ok(frame) = events.try_recv() {
        if frame.event == "queue_updated" {
            assert_eq!(frame.data["session_id"], "muse:lyra", "{:?}", frame.data);
            saw_muse_drain = true;
        }
    }
    assert!(saw_muse_drain);

    // (b2) Held Grok row at queue[0] must NOT starve Muse during drain.
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let grok_row = &mut guard.queues.get_mut(THREAD).unwrap()[0];
        grok_row.hold_reason = Some("composer_occupied".into());
        grok_row.delivery_error = Some(
            "composer_occupied_by_non_wire_input: composer holds non-wire input; holding delivery without sending keys"
                .into(),
        );
    }
    assert!(hub.is_composer_held_prompt(THREAD, &grok_id));
    hub.clear_session_in_flight_for_adapter(THREAD, Some("grok"));
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("muse"));
    let muse_q2 = post(&hub, "muse:lyra", false, false);
    assert_eq!(muse_q2["queued"], true, "{muse_q2}");
    hub.clear_session_in_flight_for_adapter(THREAD, Some("muse"));
    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
    }
    assert_eq!(hub.session_queue(THREAD).len(), 1);
    assert_eq!(hub.session_queue(THREAD)[0].id, grok_id);

    // (b3) Refused Grok row at queue[0] must NOT starve Muse drain or block Muse Send Now with 409.
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let grok_row = &mut guard.queues.get_mut(THREAD).unwrap()[0];
        grok_row.delivery_state = crate::QueuedDeliveryState::Refused;
        grok_row.hold_reason = None;
        grok_row.refusal_reason = Some("session_replaced".into());
    }
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("muse"));
    let muse_q3 = post(&hub, "muse:lyra", false, false);
    assert_eq!(muse_q3["queued"], true, "{muse_q3}");
    let muse_id3 = muse_q3["queued_prompt"]["id"].as_str().unwrap().to_owned();
    while events.try_recv().is_ok() {}
    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/muse:lyra/queue/{muse_id3}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
        assert_eq!(send_now.json_value().unwrap()["status"], "sent");
        assert_eq!(api::queued_delivery_calls(), 1);
    }
    let mut saw_send_now_update = false;
    while let Ok(frame) = events.try_recv() {
        if frame.event == "queue_updated" {
            assert_eq!(frame.data["session_id"], "muse:lyra", "{:?}", frame.data);
            saw_send_now_update = true;
        }
    }
    assert!(saw_send_now_update);

    // (b4) Recovered Grok row at queue[0] must NOT block Muse POST with queue_fenced,
    // must NOT block Muse Send Now with 409, and must NOT starve Muse drain.
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let grok_row = &mut guard.queues.get_mut(THREAD).unwrap()[0];
        grok_row.admitted_current = false;
        grok_row.delivery_state = crate::QueuedDeliveryState::Refused;
    }
    hub.clear_session_in_flight_for_adapter(THREAD, Some("muse"));
    {
        let _direct = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let direct_over_recovered = handle_http_request(
            &hub,
            &extra_owner_req("POST", "/api/v1/sessions/muse:lyra/prompt")
                .with_json_body(&json!({"prompt": "muse not fenced by recovered grok"})),
        );
        assert_eq!(
            direct_over_recovered.status,
            200,
            "{:?}",
            direct_over_recovered.json_value()
        );
        let body = direct_over_recovered.json_value().unwrap();
        assert_eq!(body["queued"], false, "{body}");
        assert_eq!(body["delivered"], true, "{body}");
        assert_eq!(api::direct_delivery_calls(), 1);
    }
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("muse"));
    let muse_q4 = post(&hub, "muse:lyra", false, false);
    assert_eq!(muse_q4["queued"], true, "{muse_q4}");
    let muse_id4 = muse_q4["queued_prompt"]["id"].as_str().unwrap().to_owned();
    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/muse:lyra/queue/{muse_id4}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
        assert_eq!(api::queued_delivery_calls(), 1);
    }
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("muse"));
    let muse_q5 = post(&hub, "muse:lyra", false, false);
    assert_eq!(muse_q5["queued"], true, "{muse_q5}");
    hub.clear_session_in_flight_for_adapter(THREAD, Some("muse"));
    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
    }
    assert_eq!(hub.session_queue(THREAD).len(), 1);
    assert_eq!(hub.session_queue(THREAD)[0].id, grok_id);

    // (c) GET /sessions/muse:lyra/queue (and /transcript) with an idle Muse transcript
    // must NEVER clear Grok's in_flight on THREAD (neither Grok-scoped nor unscoped).
    extra_write_idle_muse_transcript(tmp.path(), THREAD);
    hub.clear_session_in_flight(THREAD);
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("grok"));
    let muse_queue_resp = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(muse_queue_resp["is_busy"], false, "{muse_queue_resp}");
    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_for_adapter(THREAD, Some("grok"))
            .is_some(),
        "idle Muse queue read must not clear Grok's in_flight"
    );
    let muse_tx_resp = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/transcript"),
    )
    .json_value()
    .unwrap();
    assert_eq!(muse_tx_resp["is_busy"], false, "{muse_tx_resp}");
    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_for_adapter(THREAD, Some("grok"))
            .is_some(),
        "idle Muse transcript read must not clear Grok's in_flight"
    );
    let grok_queue_resp = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/grok:spark/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(grok_queue_resp["is_busy"], true, "{grok_queue_resp}");

    // Even an unscoped flight seeded via mark_session_in_flight_from_turns(THREAD, &[]) must not
    // be cleared by Muse's idle transcript while Grok and Muse collide on THREAD.
    hub.clear_session_in_flight(THREAD);
    hub.mark_session_in_flight_from_turns(THREAD, &[]);
    let muse_queue_unscoped = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(
        muse_queue_unscoped["is_busy"], true,
        "{muse_queue_unscoped}"
    );
    assert!(
        hub.has_in_flight_session(THREAD),
        "idle Muse transcript must not clear unscoped flight on colliding THREAD"
    );
}

#[test]
fn extra_766_send_now_flight_baseline_ignores_foreign_transcript() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    extra_install_grok(&hub);

    // Foreign Claude transcript on the same THREAD with 4 turns.
    let claude_dir = tmp.path().join(".claude/projects/fixture");
    fs::create_dir_all(&claude_dir).unwrap();
    let claude_turns = concat!(
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"q1\"}}\n",
        "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"a1\"}}\n",
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"q2\"}}\n",
        "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"a2\"}}\n",
    );
    fs::write(claude_dir.join(format!("{THREAD}.jsonl")), claude_turns).unwrap();

    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("grok"));
    let queued = post(&hub, "grok:spark", false, false);
    assert_eq!(queued["queued"], true, "{queued}");
    let item_id = queued["queued_prompt"]["id"].as_str().unwrap().to_owned();
    hub.clear_session_in_flight(THREAD);

    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    let response = handle_http_request(
        &hub,
        &extra_owner_req(
            "POST",
            &format!("/api/v1/sessions/grok:spark/queue/{item_id}/send-now"),
        )
        .with_json_body(&json!({})),
    );
    assert_eq!(response.status, 200, "{:?}", response.json_value());
    assert_eq!(response.json_value().unwrap()["status"], "sent");
    assert_eq!(api::queued_delivery_calls(), 1);

    let guard = hub.prompt_queues.lock().unwrap();
    let grok_flight = guard
        .in_flight
        .get_for_adapter(THREAD, Some("grok"))
        .expect("Grok Send Now must record a Grok-scoped in-flight entry");
    assert_eq!(
        grok_flight.baseline_turn_count,
        Some(0),
        "Grok Send Now must NOT adopt foreign Claude transcript's 4-turn baseline"
    );
}

#[test]
fn extra_766_ambiguous_bare_uuid_refuses_mutations_and_protects_reads() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    const PEER: &str = "peer-tok-secret";
    let tmp = private_dir();
    let mut hub = state(&tmp);
    hub.config.peer_token = Some(PEER.into());
    // Install BOTH Codex and Grok (and Muse with idle transcript) on the SAME bare UUID THREAD.
    install_route(&hub, THREAD, Uuid::now_v7());
    extra_install_grok_and_muse_collision(&hub);
    extra_write_idle_muse_transcript(tmp.path(), THREAD);

    // Queue a Grok row while Grok is in flight.
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("grok"));
    let grok_queued = post(&hub, "grok:spark", false, false);
    assert_eq!(grok_queued["queued"], true, "{grok_queued}");
    let grok_id = grok_queued["queued_prompt"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Bare-UUID POST /sessions/{THREAD}/prompt returns 409 ambiguous_session and cleans up
    // attachments for both Owner and Peer.
    let att_dir = hub.config.store_path.parent().unwrap().join("attachments");
    for token in [OWNER, PEER] {
        let _direct = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let resp = handle_http_request(
            &hub,
            &HttpRequest::new("POST", format!("/api/v1/sessions/{THREAD}/prompt"))
                .with_header("Authorization", format!("Bearer {token}"))
                .with_json_body(&json!({
                    "prompt": "ambiguous bare uuid",
                    "attachments": [{"name": "note.txt", "data_base64": "YQ=="}]
                })),
        );
        assert_eq!(resp.status, 409, "token={token}: {:?}", resp.json_value());
        let body = resp.json_value().unwrap();
        assert_eq!(body["refusal_reason"], "ambiguous_session", "{body}");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|e| e.contains("<vendor>:<persona>")),
            "{body}"
        );
        assert_eq!(api::direct_delivery_calls(), 0);
        if att_dir.exists() {
            assert_eq!(
                fs::read_dir(&att_dir).unwrap().count(),
                0,
                "ambiguous POST must clean up attachments for token={token}"
            );
        }
    }

    // 2. Bare-UUID PATCH, DELETE, and Send Now all refuse with 409 and leave Grok's row intact.
    let patch = handle_http_request(
        &hub,
        &extra_owner_req(
            "PATCH",
            &format!("/api/v1/sessions/{THREAD}/queue/{grok_id}"),
        )
        .with_json_body(&json!({"prompt": "edited"})),
    );
    assert_eq!(patch.status, 409, "{:?}", patch.json_value());
    assert!(
        patch.json_value().unwrap()["error"]
            .as_str()
            .is_some_and(|e| e.contains("<vendor>:<persona>"))
    );

    let delete = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/{THREAD}/queue/{grok_id}"),
        ),
    );
    assert_eq!(delete.status, 409, "{:?}", delete.json_value());
    assert!(
        delete.json_value().unwrap()["error"]
            .as_str()
            .is_some_and(|e| e.contains("<vendor>:<persona>"))
    );

    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/{THREAD}/queue/{grok_id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 409, "{:?}", send_now.json_value());
        assert!(
            send_now.json_value().unwrap()["error"]
                .as_str()
                .is_some_and(|e| e.contains("<vendor>:<persona>"))
        );
        assert_eq!(api::queued_delivery_calls(), 0);
    }
    assert_eq!(hub.session_queue(THREAD).len(), 1);
    assert_eq!(hub.session_queue(THREAD)[0].id, grok_id);
    assert_ne!(hub.session_queue(THREAD)[0].prompt, "edited");

    // 3. Bare-UUID GET /queue must NOT enter Codex-only branch (must not hide Grok's row)
    // and must NOT clear in_flight via foreign idle transcripts.
    let get_q = handle_http_request(
        &hub,
        &extra_owner_req("GET", &format!("/api/v1/sessions/{THREAD}/queue")),
    );
    assert_eq!(get_q.status, 200, "{:?}", get_q.json_value());
    let body = get_q.json_value().unwrap();
    let rows = body["queue"].as_array().unwrap();
    assert!(
        rows.iter().any(|row| row["id"] == grok_id),
        "bare-UUID GET /queue must not hide non-Codex rows: {body}"
    );
    assert_eq!(body["is_busy"], true, "{body}");
    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_for_adapter(THREAD, Some("grok"))
            .is_some(),
        "bare-UUID GET /queue must not clear Grok's in_flight"
    );

    // Same check with an unscoped flight + idle Muse transcript: bare-UUID GET /queue and
    // GET /transcript must not clear it.
    hub.clear_session_in_flight(THREAD);
    hub.mark_session_in_flight_from_turns(THREAD, &[]);
    let get_q2 = handle_http_request(
        &hub,
        &extra_owner_req("GET", &format!("/api/v1/sessions/{THREAD}/queue")),
    )
    .json_value()
    .unwrap();
    assert_eq!(get_q2["is_busy"], true, "{get_q2}");
    assert!(hub.has_in_flight_session(THREAD));
    let get_tx = handle_http_request(
        &hub,
        &extra_owner_req("GET", &format!("/api/v1/sessions/{THREAD}/transcript")),
    )
    .json_value()
    .unwrap();
    assert_eq!(get_tx["is_busy"], true, "{get_tx}");
    assert!(hub.has_in_flight_session(THREAD));
}

#[test]
fn extra_766_try_enqueue_pins_vendor_and_refused_claude_drafts_filter_adapter() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);

    // Part A: try_enqueue_session_prompt sets intended_vendor from observed Grok route so a
    // co-resident Claude route on the same THREAD does NOT falsely refuse it as unbound Claude.
    extra_install_grok(&hub);
    let (native_item, _) = hub
        .try_enqueue_session_prompt(
            THREAD,
            Some("spark".into()),
            "prepare handoff".into(),
            "prepare handoff".into(),
            "owner".into(),
            vec![],
        )
        .expect("enqueue native Grok prompt");
    assert_eq!(native_item.intended_vendor.as_deref(), Some("grok"));
    assert!(native_item.pinned_native_session);
    assert!(!native_item.empty_id_placeholder);

    let (hosted_item, _) = hub
        .try_enqueue_session_prompt(
            "grok:spark",
            Some("spark".into()),
            "hosted handoff".into(),
            "hosted handoff".into(),
            "owner".into(),
            vec![],
        )
        .expect("enqueue hosted Grok prompt");
    assert_eq!(hosted_item.intended_vendor.as_deref(), Some("grok"));
    assert!(!hosted_item.pinned_native_session);
    hub.remove_queued_prompt("grok:spark", &hosted_item.id)
        .unwrap();

    // Add a Claude route on the same THREAD; draining must still deliver the Grok item.
    let path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert(
        "other-claude",
        VendorRoute::Claude {
            pid: 0,
            session_id: THREAD.into(),
            socket_path: tmp.path().join("other-claude.sock"),
            key_path: None,
        },
        stamp::now(),
    );
    table.save(Some(&path)).unwrap();
    {
        let _stub = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
    }
    assert!(hub.session_queue(THREAD).is_empty());

    // Part B: Non-Claude hosted GET /queue and DELETE /queue/:id must NEVER see or dismiss
    // refused Claude drafts for the same persona or ID.
    let tmp_b = private_dir();
    let hub_b = state(&tmp_b);
    let primary_b = hub_b.route_files().primary();
    let pid = std::process::id();
    let claude_native = "dce797a0-d963-4c1b-a06b-7fa6bffda7fa";
    let mut table_b = RouteTable::default();
    table_b.entries.insert(
        "ada".into(),
        fl_wire::identity::RouteEntry {
            persona: "ada".into(),
            route: VendorRoute::Claude {
                pid,
                session_id: claude_native.into(),
                socket_path: tmp_b.path().join("claude.sock"),
                key_path: Some(tmp_b.path().join("claude.key")),
            },
            updated_at: stamp::now(),
            identity_at: None,
            explicit: true,
            hosted_id: Some("claude:ada".into()),
            hydration_generation: Some("one".into()),
            registered_hosted_native_id: None,
            external_rebind_from: None,
            pid_start_time: fl_wire::identity::proc_start_time_ticks(pid),
        },
    );
    table_b.save(Some(&primary_b)).unwrap();
    let binding = fl_wire::vendor_adapter::ClaudeRegistrationBinding::from_intent(
        primary_b.clone(),
        "claude:ada",
    )
    .unwrap()
    .expect("claude binding");
    let stream = fl_host_proto::StreamId {
        host: fl_host_proto::HostInstance::new([9; 16]),
        session: fl_host_proto::SessionId::new("claude-ada").unwrap(),
        epoch: fl_host_proto::SessionEpoch(1),
    };
    let input = crate::DirectPromptInput {
        queue_target: None,
        claude_terminal: true,
        claude_binding: Some(binding),
        intended_vendor: Some("claude".into()),
        empty_id_placeholder: false,
        pinned_native_session: true,
        intended_codex_thread_id: None,
        codex_registration: None,
        persona: Some("ada".into()),
        prompt: "claude refused draft".into(),
        effective_body: "claude refused draft".into(),
        by: "owner".into(),
        attachments: vec![],
    };
    let mut claim =
        match hub_b.admit_direct_prompt(claude_native, "claude:ada", false, false, input.clone()) {
            crate::DirectPromptDecision::Dispatch(claim) => *claim,
            _ => panic!("expected direct dispatch claim for bound Claude draft fixture"),
        };
    let (parked, _) = claim
        .park_claude_prompt(input, "session_busy: zero keys sent".into(), stream)
        .ok()
        .expect("park bound Claude prompt");
    claim.finish();
    let draft_id = parked.id.clone();
    hub_b.clear_session_prompt_queue(claude_native);

    // Replace/co-host persona "ada" on non-Claude vendors (Grok, then Codex).
    let mut grok_table = RouteTable::default();
    grok_table.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Grok {
            session_id: "grok-ada-native".into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:ada".into()),
        None,
        false,
    );
    grok_table.save(Some(&primary_b)).unwrap();

    let grok_q = handle_http_request(
        &hub_b,
        &extra_owner_req("GET", "/api/v1/sessions/grok:ada/queue"),
    )
    .json_value()
    .unwrap();
    assert!(
        grok_q["queue"].as_array().unwrap().is_empty(),
        "grok:ada GET /queue must not expose Claude refused drafts: {grok_q}"
    );
    let grok_del = handle_http_request(
        &hub_b,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/grok:ada/queue/{draft_id}"),
        ),
    );
    assert_eq!(grok_del.status, 404, "{:?}", grok_del.json_value());
    let grok_send_now = handle_http_request(
        &hub_b,
        &extra_owner_req(
            "POST",
            &format!("/api/v1/sessions/grok:ada/queue/{draft_id}/send-now"),
        )
        .with_json_body(&json!({})),
    );
    assert_eq!(
        grok_send_now.status,
        404,
        "{:?}",
        grok_send_now.json_value()
    );

    // Hosted codex:ada must also not see or dismiss Claude refused drafts.
    let mut codex_table = RouteTable::default();
    codex_table.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Codex {
            thread_id: THREAD.into(),
            cwd: hub_b.config.home_override.clone(),
        },
        stamp::now(),
        Some("codex:ada".into()),
        Some(Uuid::now_v7().to_string()),
        false,
    );
    codex_table.save(Some(&primary_b)).unwrap();

    let codex_q = handle_http_request(
        &hub_b,
        &extra_owner_req("GET", "/api/v1/sessions/codex:ada/queue"),
    )
    .json_value()
    .unwrap();
    assert!(
        codex_q["queue"].as_array().unwrap().is_empty(),
        "codex:ada GET /queue must not expose Claude refused drafts: {codex_q}"
    );
    let codex_del = handle_http_request(
        &hub_b,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/codex:ada/queue/{draft_id}"),
        ),
    );
    assert_eq!(codex_del.status, 404, "{:?}", codex_del.json_value());

    // Claude itself still sees and can dismiss its own refused draft.
    let claude_q = handle_http_request(
        &hub_b,
        &extra_owner_req("GET", "/api/v1/sessions/claude:ada/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(claude_q["queue"].as_array().unwrap().len(), 1, "{claude_q}");
    assert_eq!(claude_q["queue"][0]["id"], draft_id);
    assert_eq!(claude_q["queue"][0]["retained_as_draft"], true);
    let claude_del = handle_http_request(
        &hub_b,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/claude:ada/queue/{draft_id}"),
        ),
    );
    assert_eq!(claude_del.status, 200, "{:?}", claude_del.json_value());
    let claude_q_after = handle_http_request(
        &hub_b,
        &extra_owner_req("GET", "/api/v1/sessions/claude:ada/queue"),
    )
    .json_value()
    .unwrap();
    assert!(claude_q_after["queue"].as_array().unwrap().is_empty());
}

fn extra_install_bound_claude(
    hub: &HubState,
    tmp: &Path,
) -> fl_wire::vendor_adapter::ClaudeRegistrationBinding {
    let primary = hub.route_files().primary();
    let pid = std::process::id();
    let mut table = RouteTable::default();
    table.entries.insert(
        "ada".into(),
        fl_wire::identity::RouteEntry {
            persona: "ada".into(),
            route: VendorRoute::Claude {
                pid,
                session_id: THREAD.into(),
                socket_path: tmp.join("claude.sock"),
                key_path: Some(tmp.join("claude.key")),
            },
            updated_at: stamp::now(),
            identity_at: None,
            explicit: true,
            hosted_id: Some("claude:ada".into()),
            hydration_generation: Some("gen-claude".into()),
            registered_hosted_native_id: None,
            external_rebind_from: None,
            pid_start_time: fl_wire::identity::proc_start_time_ticks(pid),
        },
    );
    table.save(Some(&primary)).unwrap();
    fl_wire::vendor_adapter::ClaudeRegistrationBinding::from_intent(primary, "claude:ada")
        .unwrap()
        .expect("bound Claude registration")
}

fn extra_add_co_resident_grok(hub: &HubState) {
    let primary = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&primary));
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.save(Some(&primary)).unwrap();
}

#[test]
fn extra_766_co_resident_dispatch_guard_drop_preserves_claude_park_and_clear() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let binding = extra_install_bound_claude(&hub, tmp.path());
    extra_add_co_resident_grok(&hub);

    let claude_input = crate::DirectPromptInput {
        queue_target: None,
        claude_terminal: true,
        claude_binding: Some(binding),
        intended_vendor: Some("claude".into()),
        empty_id_placeholder: false,
        pinned_native_session: true,
        intended_codex_thread_id: None,
        codex_registration: None,
        persona: Some("ada".into()),
        prompt: "claude prompt".into(),
        effective_body: "claude prompt".into(),
        by: "owner".into(),
        attachments: vec![],
    };
    let grok_input = crate::DirectPromptInput {
        queue_target: None,
        claude_terminal: false,
        claude_binding: None,
        intended_vendor: Some("grok".into()),
        empty_id_placeholder: false,
        pinned_native_session: true,
        intended_codex_thread_id: None,
        codex_registration: None,
        persona: Some("spark".into()),
        prompt: "grok prompt".into(),
        effective_body: "grok prompt".into(),
        by: "owner".into(),
        attachments: vec![],
    };

    // Part A: Co-resident non-Claude SessionDispatchGuard acquiring and dropping on THREAD
    // must NOT remove Claude's direct_park_reservations entry, so park_claude_prompt succeeds.
    let mut claude_claim =
        match hub.admit_direct_prompt(THREAD, "claude:ada", false, false, claude_input.clone()) {
            crate::DirectPromptDecision::Dispatch(claim) => *claim,
            _ => panic!("expected direct dispatch claim for bound Claude"),
        };
    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .direct_park_reservations
            .contains_key(THREAD)
    );

    let grok_claim =
        match hub.admit_direct_prompt(THREAD, "grok:spark", false, false, grok_input.clone()) {
            crate::DirectPromptDecision::Dispatch(claim) => *claim,
            _ => panic!("expected concurrent direct dispatch claim for co-resident Grok"),
        };
    grok_claim.finish();

    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .direct_park_reservations
            .contains_key(THREAD),
        "dropping co-resident Grok guard must not remove Claude's direct park reservation"
    );

    let stream = fl_host_proto::StreamId {
        host: fl_host_proto::HostInstance::new([7; 16]),
        session: fl_host_proto::SessionId::new("claude-ada").unwrap(),
        epoch: fl_host_proto::SessionEpoch(1),
    };
    let (parked, _) = claude_claim
        .park_claude_prompt(
            claude_input.clone(),
            "session_busy: zero keys sent".into(),
            stream,
        )
        .ok()
        .expect("park_claude_prompt must succeed after co-resident guard drop");
    claude_claim.finish();
    assert!(
        !hub.prompt_queues
            .lock()
            .unwrap()
            .direct_park_reservations
            .contains_key(THREAD)
    );
    assert_eq!(hub.session_queue(THREAD).len(), 1);
    assert_eq!(hub.session_queue(THREAD)[0].id, parked.id);
    hub.remove_queued_prompt(THREAD, &parked.id).unwrap();

    // Claude's own owning guard still cleans up its reservation on drop when not parked.
    {
        let owned_claim =
            match hub.admit_direct_prompt(THREAD, "claude:ada", false, false, claude_input.clone())
            {
                crate::DirectPromptDecision::Dispatch(claim) => *claim,
                _ => panic!("expected second direct dispatch claim for bound Claude"),
            };
        assert!(
            hub.prompt_queues
                .lock()
                .unwrap()
                .direct_park_reservations
                .contains_key(THREAD)
        );
        owned_claim.finish();
    }
    assert!(
        !hub.prompt_queues
            .lock()
            .unwrap()
            .direct_park_reservations
            .contains_key(THREAD)
    );

    // Part B: Co-resident non-Claude SessionDispatchGuard acquiring and dropping on THREAD
    // must NOT remove Claude's active_claude_clears fence.
    let claude_clear = hub
        .claim_claude_clear(THREAD, "claude:ada")
        .expect("claim Claude clear");
    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .active_claude_clears
            .contains(THREAD)
    );

    let grok_claim_during_clear =
        match hub.admit_direct_prompt(THREAD, "grok:spark", false, false, grok_input) {
            crate::DirectPromptDecision::Dispatch(claim) => *claim,
            _ => panic!("expected co-resident Grok dispatch claim during Claude clear"),
        };
    grok_claim_during_clear.finish();

    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .active_claude_clears
            .contains(THREAD),
        "dropping co-resident Grok guard must not clear Claude's active_claude_clears fence"
    );
    assert!(
        matches!(
            hub.admit_direct_prompt(THREAD, "claude:ada", false, false, claude_input),
            crate::DirectPromptDecision::DispatchBusy
        ),
        "Claude clear fence must continue blocking Claude direct admission"
    );

    claude_clear.finish();
    assert!(
        !hub.prompt_queues
            .lock()
            .unwrap()
            .active_claude_clears
            .contains(THREAD),
        "Claude clear guard drop must release its own active_claude_clears fence"
    );
}

#[test]
fn extra_766_ambiguous_unscoped_queue_item_does_not_auto_drain() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    extra_install_grok_and_muse_collision(&hub);

    // Insert an unscoped (item_adapter() == None) queued item on colliding bare UUID THREAD
    // with no active send and no in-flight marker.
    let unscoped_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let seq = guard.next_admission_seq();
        let input = crate::DirectPromptInput {
            queue_target: None,
            claude_terminal: false,
            claude_binding: None,
            intended_vendor: None,
            empty_id_placeholder: false,
            pinned_native_session: false,
            intended_codex_thread_id: None,
            codex_registration: None,
            persona: None,
            prompt: "ambiguous unscoped item".into(),
            effective_body: "ambiguous unscoped item".into(),
            by: "peer-agent".into(),
            attachments: vec![],
        };
        let item = guard.make_item(THREAD, input, seq);
        assert!(item.item_adapter().is_none());
        let id = item.id.clone();
        guard.queues.entry(THREAD.into()).or_default().push(item);
        id
    };

    assert!(!hub.has_any_in_flight_or_active_send(THREAD));
    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "ambiguous unscoped queued item must never auto-drain to an arbitrary route"
        );
    }
    let remaining = hub.session_queue(THREAD);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, unscoped_id);
    assert_eq!(
        remaining[0].delivery_state,
        crate::QueuedDeliveryState::Pending
    );
}

#[test]
fn extra_766_antigravity_send_now_enforces_bare_uuid_409_and_scoped_broadcast() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let primary = hub.route_files().primary();

    // Co-locate hosted Antigravity ("ada") and Grok ("spark") on the SAME bare UUID THREAD.
    let mut table = RouteTable::default();
    table.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Agy {
            conversation_id: THREAD.into(),
            ls_pid: None,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: Some(tmp.path().join(".local/bin/agy")),
        },
        stamp::now(),
        Some("antigravity:ada".into()),
        Some("gen-agy".into()),
        false,
    );
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.save(Some(&primary)).unwrap();

    let hosted_agy: crate::lifecycle::HostedSessionRecord = serde_json::from_value(json!({
        "session_id": "antigravity:ada",
        "persona": "ada",
        "project": "one",
        "role": "assistant",
        "vendor": "antigravity",
        "node_id": "fixture",
        "hosted": true,
        "status": crate::lifecycle::STATUS_RUNNING,
        "restart_policy": "manual",
        "restart_count": 0,
        "hydration_dispatched": true,
        "created_at_ms": 1,
        "updated_at_ms": 1,
        "hydration_generation": "gen-agy",
        "vendor_session_id": THREAD,
    }))
    .unwrap();
    crate::lifecycle::persist_hosted_session(&*hub.open_store().unwrap(), &hosted_agy, "test")
        .unwrap();

    // Queue an Antigravity prompt on THREAD (Grok has NO queued rows), populating prompt_queue_target.
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("antigravity"));
    let queued = post(&hub, "antigravity:ada", false, false);
    assert_eq!(queued["queued"], true, "{queued}");
    let agy_id = queued["queued_prompt"]["id"].as_str().unwrap().to_owned();
    assert!(
        matches!(hub.prompt_queue_target(THREAD), Ok(Some(_))),
        "Antigravity queue admission must retain prompt_queue_target for bare THREAD"
    );
    assert!(
        matches!(hub.prompt_queue_target("ada"), Ok(Some(_))),
        "Antigravity queue admission must retain prompt_queue_target for persona alias"
    );
    assert!(
        matches!(hub.prompt_queue_target("antigravity:ada"), Ok(Some(_))),
        "Antigravity queue admission must retain prompt_queue_target for antigravity:ada"
    );

    // Bare-UUID send-now hits prompt_queue_target Ok(Some(target)) and must refuse with 409.
    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        let bare = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/{THREAD}/queue/{agy_id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(bare.status, 409, "{:?}", bare.json_value());
        assert!(
            bare.json_value().unwrap()["error"]
                .as_str()
                .is_some_and(|e| e.contains("<vendor>:<persona>")),
            "{:?}",
            bare.json_value()
        );
        assert_eq!(api::queued_delivery_calls(), 0);
    }
    assert_eq!(hub.session_queue(THREAD).len(), 1);

    // Unique-persona send-now ("ada") hits prompt_queue_target Ok(Some(target)), succeeds,
    // and broadcasts scoped session_id ("antigravity:ada") rather than bare THREAD even though
    // completed_queue is empty and Grok has no queued rows.
    let mut events = hub.subscribe();
    {
        let _queued = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        let persona_send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/ada/queue/{agy_id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(
            persona_send_now.status,
            200,
            "{:?}",
            persona_send_now.json_value()
        );
        assert_eq!(persona_send_now.json_value().unwrap()["status"], "sent");
        assert_eq!(api::queued_delivery_calls(), 1);
    }
    let mut saw_scoped_update = false;
    while let Ok(frame) = events.try_recv() {
        if frame.event == "queue_updated" {
            assert_eq!(
                frame.data["session_id"], "antigravity:ada",
                "Antigravity send-now must broadcast scoped session_id: {:?}",
                frame.data
            );
            assert_eq!(frame.data["queue"], json!([]), "{:?}", frame.data);
            saw_scoped_update = true;
        }
    }
    assert!(
        saw_scoped_update,
        "expected queue_updated broadcast after Antigravity send-now"
    );
}

#[test]
fn extra_766_bound_claude_route_collision_protects_unscoped_flight_and_scopes_broadcasts() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let _binding = extra_install_bound_claude(&hub, tmp.path());

    // Idle Claude transcript on THREAD; Grok has NO queued rows.
    let claude_dir = tmp.path().join(".claude/projects/fixture");
    fs::create_dir_all(&claude_dir).unwrap();
    let idle_turns = concat!(
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"q1\"}}\n",
        "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"a1\"}}\n",
    );
    fs::write(claude_dir.join(format!("{THREAD}.jsonl")), idle_turns).unwrap();

    // Seed an unscoped in-flight marker on THREAD.
    hub.mark_session_in_flight_from_turns(THREAD, &[]);

    // 1. Co-resident Grok joins saved routes on THREAD after Claude binds; bound Claude POST
    // must still detect the route-level collision (zero host scan), NOT clear unscoped flight
    // via Claude's idle transcript, queue, and broadcast scoped "claude:ada".
    let hub_for_hook = hub.clone();
    api::before_next_prompt_codex_capture(move || {
        extra_add_co_resident_grok(&hub_for_hook);
    });
    let mut events = hub.subscribe();
    let queued = {
        let _direct = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let body = post(&hub, "claude:ada", false, false);
        assert_eq!(api::direct_delivery_calls(), 0, "{body}");
        body
    };
    assert_eq!(queued["queued"], true, "{queued}");
    assert!(
        hub.has_in_flight_session(THREAD),
        "bound Claude POST must not clear unscoped in_flight on route-colliding THREAD"
    );
    let mut saw_post_queue_update = false;
    while let Ok(frame) = events.try_recv() {
        if frame.event == "queue_updated" {
            assert_eq!(
                frame.data["session_id"], "claude:ada",
                "bound Claude POST queue_updated must use scoped session_id: {:?}",
                frame.data
            );
            saw_post_queue_update = true;
        }
    }
    assert!(saw_post_queue_update);

    // 2. Bound Claude drain_ready_session_queues must NOT clear unscoped flight via
    // Claude's idle transcript while Grok shares THREAD in saved routes (even with no Grok rows).
    api::drain_ready_session_queues(&hub);
    assert!(
        hub.has_in_flight_session(THREAD),
        "bound Claude drain must preserve unscoped in_flight on route-colliding THREAD"
    );
    let pending_after_blocked_drain = hub.session_queue(THREAD);
    assert_eq!(pending_after_blocked_drain.len(), 1);
    assert_eq!(
        pending_after_blocked_drain[0].delivery_state,
        crate::QueuedDeliveryState::Pending,
        "bound Claude item must stay pending while unscoped flight is protected"
    );

    // 3. Once unscoped flight is cleared, bound Claude drain processes the item (refusing on
    // route revalidation and archiving the draft, leaving live queue empty) and broadcasts
    // scoped "claude:ada" even though live queue is [] and Grok has no queued rows.
    hub.clear_session_in_flight(THREAD);
    while events.try_recv().is_ok() {}
    api::drain_ready_session_queues(&hub);
    assert!(hub.session_queue(THREAD).is_empty());
    let mut saw_drain_queue_update = false;
    while let Ok(frame) = events.try_recv() {
        if frame.event == "queue_updated" {
            assert_eq!(
                frame.data["session_id"], "claude:ada",
                "bound Claude drain queue_updated must use scoped session_id: {:?}",
                frame.data
            );
            assert_eq!(frame.data["queue"], json!([]), "{:?}", frame.data);
            saw_drain_queue_update = true;
        }
    }
    assert!(saw_drain_queue_update);
}

fn r3_grok(h: &HubState, id: &str) {
    let path = h.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: id.into(),
            cwd: h.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.save(Some(&path)).unwrap();
}

#[test]
fn r3_766_placeholder_fifo() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let _stub = api::stub_direct_delivery_success();
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["queued"], true, "{first}");
    assert!(hub.session_queue("grok-spark")[0].empty_id_placeholder);
    hub.clear_session_in_flight("grok-spark");
    r3_grok(&hub, THREAD);
    let second = post(&hub, THREAD, false, false);
    assert_eq!(api::direct_delivery_calls(), 0);
    assert_eq!(second["queued"], true);
    let _qstub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 1);
    assert!(
        hub.session_queue("grok-spark").is_empty(),
        "placeholder item must drain first"
    );
    assert_eq!(
        hub.session_queue(THREAD).len(),
        1,
        "later native item must wait behind placeholder in FIFO order"
    );
}

#[test]
fn r3_766_hosted_like_concrete() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "grok:spark");
    hub.mark_session_in_flight_from_turns_for_adapter("grok:spark", &[], Some("grok"));
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["queued"], true, "{first}");
    assert!(hub.session_queue("grok:spark")[0].pinned_native_session);
    hub.clear_session_in_flight("grok:spark");
    r3_grok(&hub, "native-second");
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 0);
    assert_eq!(
        hub.session_queue("grok:spark")[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
}

#[test]
fn r3_766_prepare_collision() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    extra_install_grok_and_muse_collision(&hub);
    let results = [("spark", "grok"), ("lyra", "muse")].map(|(name, expected)| {
        let actual = hub
            .try_enqueue_session_prompt(
                THREAD,
                Some(name.into()),
                "handoff".into(),
                "handoff".into(),
                "owner".into(),
                vec![],
            )
            .map(|(item, _)| item.intended_vendor);
        (expected, actual)
    });
    for (expected, actual) in results {
        let vendor = actual.expect("persona-disambiguated prepare handoff should enqueue");
        assert_eq!(vendor.as_deref(), Some(expected));
    }
    assert!(
        hub.try_enqueue_session_prompt(
            THREAD,
            None,
            "ambiguous".into(),
            "ambiguous".into(),
            "owner".into(),
            vec![],
        )
        .is_none(),
        "try_enqueue_session_prompt without persona must refuse colliding bare session_key"
    );
}

#[test]
fn r3_766_route_gone_foreign_completion() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    extra_install_grok(&hub);
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("grok"));
    let path = hub.route_files().primary();
    let mut routes = RouteTable::load(Some(&path));
    routes.entries.remove("spark");
    routes.save(Some(&path)).unwrap();
    let claude_dir = tmp.path().join(".claude/projects/fixture");
    fs::create_dir_all(&claude_dir).unwrap();
    let msg =
        json!({"type":"assistant","message":{"role":"assistant","content":"unrelated answer"}});
    fs::write(
        claude_dir.join(format!("{THREAD}.jsonl")),
        format!("{msg}\n"),
    )
    .unwrap();
    assert!(hub.has_in_flight_session(THREAD));
    let response = handle_http_request(
        &hub,
        &extra_owner_req("GET", &format!("/api/v1/sessions/{THREAD}/queue")),
    );
    assert_eq!(response.status, 200);
    assert!(hub.has_in_flight_session(THREAD));
}

#[test]
fn r3_766_antigravity_reset_scope() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);

    r3_install_agy_grok(&hub, &tmp);
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("grok"));
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["queued"], true);
    let second = post(&hub, "grok:spark", false, false);
    assert_eq!(second["queued"], true);
    assert_eq!(hub.session_queue(THREAD).len(), 2);
    assert!(
        hub.session_queue(THREAD)
            .iter()
            .all(|item| item.item_adapter() == Some("grok"))
    );
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        guard.queues.get_mut(THREAD).unwrap()[0].delivery_state =
            crate::QueuedDeliveryState::Unconfirmed;
    }
    let keys = std::collections::BTreeSet::from([THREAD, "ada"]);
    let Ok(reset) = hub.claim_antigravity_reset(THREAD, ["ada"]) else {
        panic!("antigravity reset claim should succeed while only Grok is active");
    };
    assert!(hub.preflight_queue_clear(&keys));
    assert!(hub.clear_session_prompt_queue_entries(&keys, true));
    reset.finish(None);
    assert_eq!(hub.session_queue(THREAD).len(), 2);
    assert!(hub.has_in_flight_session(THREAD));
}

fn r3_install_agy_grok(hub: &HubState, tmp: &TempDir) {
    let primary = hub.route_files().primary();

    // Co-locate hosted Antigravity ("ada") and Grok ("spark") on the SAME bare UUID THREAD.
    let mut table = RouteTable::default();
    table.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Agy {
            conversation_id: THREAD.into(),
            ls_pid: None,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: Some(tmp.path().join(".local/bin/agy")),
        },
        stamp::now(),
        Some("antigravity:ada".into()),
        Some("gen-agy".into()),
        false,
    );
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.save(Some(&primary)).unwrap();

    let hosted_agy: crate::lifecycle::HostedSessionRecord = serde_json::from_value(json!({
        "session_id": "antigravity:ada",
        "persona": "ada",
        "project": "one",
        "role": "assistant",
        "vendor": "antigravity",
        "node_id": "fixture",
        "hosted": true,
        "status": crate::lifecycle::STATUS_RUNNING,
        "restart_policy": "manual",
        "restart_count": 0,
        "hydration_dispatched": true,
        "created_at_ms": 1,
        "updated_at_ms": 1,
        "hydration_generation": "gen-agy",
        "vendor_session_id": THREAD,
    }))
    .unwrap();
    crate::lifecycle::persist_hosted_session(&*hub.open_store().unwrap(), &hosted_agy, "test")
        .unwrap();
}

#[test]
fn r3_766_antigravity_queue_view() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_install_agy_grok(&hub, &tmp);
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("grok"));
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["queued"], true);
    let response = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/antigravity:ada/queue"),
    );
    assert_eq!(response.status, 200);
    let body = response.json_value().unwrap();
    assert_ne!(body["queue"][0]["id"], first["queued_prompt"]["id"]);
    assert_eq!(body["queue"], json!([]));
    assert_eq!(body["in_flight_unconfirmed"], false);
}

#[test]
fn r3_766_ambiguous_unscoped_delete() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    extra_install_grok_and_muse_collision(&hub);

    // Insert an unscoped (item_adapter() == None) queued item on colliding bare UUID THREAD
    // with no active send and no in-flight marker.
    let unscoped_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let seq = guard.next_admission_seq();
        let input = crate::DirectPromptInput {
            queue_target: None,
            claude_terminal: false,
            claude_binding: None,
            intended_vendor: None,
            empty_id_placeholder: false,
            pinned_native_session: false,
            intended_codex_thread_id: None,
            codex_registration: None,
            persona: None,
            prompt: "ambiguous unscoped item".into(),
            effective_body: "ambiguous unscoped item".into(),
            by: "peer-agent".into(),
            attachments: vec![],
        };
        let item = guard.make_item(THREAD, input, seq);
        assert!(item.item_adapter().is_none());
        let id = item.id.clone();
        guard.queues.entry(THREAD.into()).or_default().push(item);
        id
    };

    let a = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/grok:spark/queue"),
    )
    .json_value()
    .unwrap();
    let b = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(a["queue"], json!([]));
    assert_eq!(b["queue"], json!([]));
    let delete = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/muse:lyra/queue/{unscoped_id}"),
        ),
    );
    assert_ne!(delete.status, 200);
    let patch = handle_http_request(
        &hub,
        &extra_owner_req(
            "PATCH",
            &format!("/api/v1/sessions/grok:spark/queue/{unscoped_id}"),
        )
        .with_json_body(&json!({"prompt": "edited"})),
    );
    assert_ne!(patch.status, 200);
    let send_now = handle_http_request(
        &hub,
        &extra_owner_req(
            "POST",
            &format!("/api/v1/sessions/muse:lyra/queue/{unscoped_id}/send-now"),
        )
        .with_json_body(&json!({})),
    );
    assert_ne!(send_now.status, 200);
    assert_eq!(hub.session_queue(THREAD).len(), 1);
}

#[test]
fn r3_766_bare_lyra() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: "lyra".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "lyra".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&path)).unwrap();
    hub.mark_session_in_flight_from_turns_for_adapter("lyra", &[], Some("grok"));
    let result = post(&hub, "grok:spark", false, false);
    assert_eq!(result["queued"], true, "{result}");
    let item = result["queue"][0]["id"].as_str().unwrap();
    let response = handle_http_request(
        &hub,
        &HttpRequest::new("GET", "/api/v1/sessions/lyra/queue")
            .with_header("Authorization", format!("Bearer {OWNER}")),
    )
    .json_value()
    .unwrap();
    let delete = handle_http_request(
        &hub,
        &HttpRequest::new("DELETE", format!("/api/v1/sessions/lyra/queue/{item}"))
            .with_header("Authorization", format!("Bearer {OWNER}")),
    );
    assert_ne!(response["queue"][0]["id"], item);
    assert_ne!(delete.status, 200);
}

#[test]
fn r3_766_retained_claude_draft_hidden_from_bare_non_claude_and_ambiguous() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let primary = hub.route_files().primary();
    let pid = std::process::id();

    // Park and archive retained Claude drafts for both "spark" and "lyra".
    let mut table = RouteTable::default();
    for (persona, native) in [
        ("spark", "11111111-1111-4111-8111-111111111111"),
        ("lyra", "22222222-2222-4222-8222-222222222222"),
    ] {
        table.entries.insert(
            persona.into(),
            fl_wire::identity::RouteEntry {
                persona: persona.into(),
                route: VendorRoute::Claude {
                    pid,
                    session_id: native.into(),
                    socket_path: tmp.path().join(format!("{persona}.sock")),
                    key_path: Some(tmp.path().join(format!("{persona}.key"))),
                },
                updated_at: stamp::now(),
                identity_at: None,
                explicit: true,
                hosted_id: Some(format!("claude:{persona}")),
                hydration_generation: Some("gen-1".into()),
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: fl_wire::identity::proc_start_time_ticks(pid),
            },
        );
    }
    table.save(Some(&primary)).unwrap();

    let mut draft_ids = std::collections::BTreeMap::new();
    for (persona, native) in [
        ("spark", "11111111-1111-4111-8111-111111111111"),
        ("lyra", "22222222-2222-4222-8222-222222222222"),
    ] {
        let binding = fl_wire::vendor_adapter::ClaudeRegistrationBinding::from_intent(
            primary.clone(),
            &format!("claude:{persona}"),
        )
        .unwrap()
        .expect("claude binding");
        let stream = fl_host_proto::StreamId {
            host: fl_host_proto::HostInstance::new([7; 16]),
            session: fl_host_proto::SessionId::new(&format!("claude-{persona}")).unwrap(),
            epoch: fl_host_proto::SessionEpoch(1),
        };
        let input = crate::DirectPromptInput {
            queue_target: None,
            claude_terminal: true,
            claude_binding: Some(binding),
            intended_vendor: Some("claude".into()),
            empty_id_placeholder: false,
            pinned_native_session: true,
            intended_codex_thread_id: None,
            codex_registration: None,
            persona: Some(persona.into()),
            prompt: format!("retained {persona} draft"),
            effective_body: format!("retained {persona} draft"),
            by: "owner".into(),
            attachments: vec![],
        };
        let mut claim = match hub.admit_direct_prompt(
            native,
            &format!("claude:{persona}"),
            false,
            false,
            input.clone(),
        ) {
            crate::DirectPromptDecision::Dispatch(claim) => *claim,
            _ => panic!("expected direct dispatch claim for {persona}"),
        };
        let (parked, _) = claim
            .park_claude_prompt(input, "session_busy: zero keys sent".into(), stream)
            .ok()
            .expect("park bound Claude prompt");
        claim.finish();
        hub.clear_session_prompt_queue(native);
        draft_ids.insert(persona, parked.id);
    }

    // Install Grok ("spark", id="lyra") and Muse ("lyra", id="lyra"):
    // - bare "spark" resolves to Grok (non-Claude)
    // - bare "lyra" is Ambiguous (Grok id="lyra" + Muse persona/id="lyra")
    let mut non_claude = RouteTable::default();
    non_claude.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: "lyra".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    non_claude.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "lyra".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    non_claude.save(Some(&primary)).unwrap();

    // 1. Bare persona "spark" resolved to Grok must NOT see or dismiss Claude's retained draft.
    let spark_q = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/spark/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(
        spark_q["queue"],
        json!([]),
        "bare Grok persona 'spark' must not show Claude retained draft: {spark_q}"
    );
    let spark_del = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/spark/queue/{}", draft_ids["spark"]),
        ),
    );
    assert_eq!(spark_del.status, 404, "{:?}", spark_del.json_value());

    // 2. Ambiguous bare "lyra" must NOT see or dismiss Claude's retained draft.
    let lyra_q = handle_http_request(&hub, &extra_owner_req("GET", "/api/v1/sessions/lyra/queue"))
        .json_value()
        .unwrap();
    assert_eq!(
        lyra_q["queue"],
        json!([]),
        "ambiguous bare 'lyra' must not show Claude retained draft: {lyra_q}"
    );
    let lyra_del = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/lyra/queue/{}", draft_ids["lyra"]),
        ),
    );
    assert_eq!(lyra_del.status, 409, "{:?}", lyra_del.json_value());

    // 3. Qualified Claude still sees both retained drafts.
    let claude_spark_q = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/claude:spark/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(claude_spark_q["queue"][0]["id"], draft_ids["spark"]);
    let claude_lyra_q = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/claude:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(claude_lyra_q["queue"][0]["id"], draft_ids["lyra"]);
}

#[test]
fn r3_766_placeholder_pins_first_native_on_not_connected_rescan() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["queued"], true, "{first}");
    assert!(hub.session_queue("grok-spark")[0].empty_id_placeholder);
    hub.clear_session_in_flight("grok-spark");

    // First concrete native session arrives and saved routes are marked fresh so
    // Attempt 1 runs against the saved "native-first" route (from_saved = true).
    r3_grok(&hub, "native-first");
    crate::discovery::note_route_file_scan(hub.route_files(), std::time::Instant::now());

    // Attempt 1 hits NotConnected while the route table swaps to "native-second".
    // Rescan sees "native-second", which must be refused immediately with SessionReplaced
    // and 0 writes because Attempt 1 already pinned "native-first".
    let hub_hook = hub.clone();
    api::refuse_next_prompt_push(move || {
        r3_grok(&hub_hook, "native-second");
    });
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(
        api::queued_delivery_calls(),
        0,
        "rescan after NotConnected on native-first must NOT deliver to native-second"
    );
    let remaining = hub.session_queue("grok-spark");
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        remaining[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        remaining[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
}

#[test]
fn r3_766_concurrent_non_agy_clear_preserves_agy_during_reset() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_install_agy_grok(&hub, &tmp);

    // Insert pending Antigravity, Claude, and Grok rows on colliding bare UUID THREAD
    // along with separate in-flight markers for Antigravity and Claude.
    let (agy_id, claude_id, grok_id) = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let mut push_vendor = |vendor: &str, persona: &str, body: &str| {
            let seq = guard.next_admission_seq();
            let input = crate::DirectPromptInput {
                queue_target: None,
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: Some(vendor.into()),
                empty_id_placeholder: false,
                pinned_native_session: false,
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: Some(persona.into()),
                prompt: body.into(),
                effective_body: body.into(),
                by: "owner".into(),
                attachments: vec![],
            };
            let item = guard.make_item(THREAD, input, seq);
            let id = item.id.clone();
            guard.queues.entry(THREAD.into()).or_default().push(item);
            id
        };
        (
            push_vendor("antigravity", "ada", "pre-commit agy prompt"),
            push_vendor("claude", "spark", "claude prompt"),
            push_vendor("grok", "spark", "grok prompt"),
        )
    };
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("antigravity"));
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("claude"));

    // Start an Antigravity reset RPC (pre-commit: active_antigravity_resets owns THREAD).
    let Ok(reset) = hub.claim_antigravity_reset(THREAD, ["ada"]) else {
        panic!("antigravity reset claim should succeed");
    };

    // A concurrent Claude clear on THREAD must clear ONLY Claude's row and flight,
    // leaving Antigravity's pre-commit pending row/flight and Grok's row intact.
    let claude_keys = std::collections::BTreeSet::from([THREAD, "spark"]);
    assert!(
        hub.clear_session_prompt_queue_entries_for_adapter(&claude_keys, true, Some("claude"),)
    );
    let remaining_ids: Vec<_> = hub
        .session_queue(THREAD)
        .into_iter()
        .map(|item| item.id)
        .collect();
    assert!(
        remaining_ids.contains(&agy_id),
        "Claude clear must not delete Antigravity's pre-commit pending row: {remaining_ids:?}"
    );
    assert!(
        remaining_ids.contains(&grok_id),
        "Claude clear must not delete Grok's pending row: {remaining_ids:?}"
    );
    assert!(
        !remaining_ids.contains(&claude_id),
        "Claude clear must delete Claude's own pending row: {remaining_ids:?}"
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_exact(&(THREAD.to_owned(), Some("antigravity".to_owned())))
                .is_some(),
            "Claude clear must not remove Antigravity's in-flight marker"
        );
        assert!(
            guard
                .in_flight
                .get_exact(&(THREAD.to_owned(), Some("claude".to_owned())))
                .is_none(),
            "Claude clear must remove Claude's own in-flight marker"
        );
    }

    // Even an unscoped clear (scoped_adapter = None) while an Antigravity reset is active
    // must NOT delete Antigravity's pre-commit pending row or flight.
    assert!(hub.clear_session_prompt_queue_entries_for_adapter(&claude_keys, true, None));
    let after_unscoped: Vec<_> = hub
        .session_queue(THREAD)
        .into_iter()
        .map(|item| item.id)
        .collect();
    assert_eq!(after_unscoped, vec![agy_id.clone()]);
    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_exact(&(THREAD.to_owned(), Some("antigravity".to_owned())))
            .is_some()
    );

    // Committing Antigravity's own clear with Some("antigravity") clears Antigravity's row/flight.
    let agy_keys = std::collections::BTreeSet::from([THREAD, "ada"]);
    assert!(hub.clear_session_prompt_queue_entries_for_adapter(
        &agy_keys,
        true,
        Some("antigravity"),
    ));
    reset.finish(None);
    assert!(hub.session_queue(THREAD).is_empty());
    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_exact(&(THREAD.to_owned(), Some("antigravity".to_owned())))
            .is_none()
    );
}

#[test]
fn r3_766_unscoped_delete_recovery_on_colliding_uuid() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    const PEER: &str = "peer-tok-secret";
    let tmp = private_dir();
    let hub = state(&tmp);
    extra_install_grok_and_muse_collision(&hub);

    // Put an unscoped row at index 0 of THREAD, followed by a scoped Grok row.
    let unscoped_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let seq = guard.next_admission_seq();
        let input = crate::DirectPromptInput {
            queue_target: None,
            claude_terminal: false,
            claude_binding: None,
            intended_vendor: None,
            empty_id_placeholder: false,
            pinned_native_session: false,
            intended_codex_thread_id: None,
            codex_registration: None,
            persona: None,
            prompt: "stuck unscoped row".into(),
            effective_body: "stuck unscoped row".into(),
            by: "owner".into(),
            attachments: vec![],
        };
        let item = guard.make_item(THREAD, input, seq);
        assert!(item.item_adapter().is_none());
        let id = item.id.clone();
        guard.queues.entry(THREAD.into()).or_default().push(item);
        id
    };
    hub.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("grok"));
    let grok_queued = post(&hub, "grok:spark", false, false);
    assert_eq!(grok_queued["queued"], true, "{grok_queued}");
    let grok_id = grok_queued["queued_prompt"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Qualified aliases and scoped bare-UUID deletes MUST still refuse with 409.
    for path in [
        format!("/api/v1/sessions/muse:lyra/queue/{unscoped_id}"),
        format!("/api/v1/sessions/grok:spark/queue/{unscoped_id}"),
        format!("/api/v1/sessions/{THREAD}/queue/{grok_id}"),
    ] {
        let resp = handle_http_request(&hub, &extra_owner_req("DELETE", &path));
        assert_eq!(resp.status, 409, "path={path}: {:?}", resp.json_value());
    }

    // Non-owner peer cannot delete an owner-queued unscoped row on the bare UUID (403).
    let peer_del = handle_http_request(
        &hub,
        &HttpRequest::new(
            "DELETE",
            format!("/api/v1/sessions/{THREAD}/queue/{unscoped_id}"),
        )
        .with_header("Authorization", format!("Bearer {PEER}")),
    );
    assert_eq!(peer_del.status, 403, "{:?}", peer_del.json_value());

    // Owner DELETE on the bare colliding UUID succeeds (200) for the exact unscoped row,
    // leaving Grok's scoped row intact and unsticking both co-resident adapters.
    let ok_del = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/{THREAD}/queue/{unscoped_id}"),
        ),
    );
    assert_eq!(ok_del.status, 200, "{:?}", ok_del.json_value());
    let remaining = hub.session_queue(THREAD);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, grok_id);

    // Grok's flight was preserved by the ambiguous delete; clearing it lets Grok drain cleanly
    // and Muse deliver directly (both co-resident adapters are unstuck).
    assert!(hub.has_in_flight_session(THREAD));
    hub.clear_session_in_flight(THREAD);
    {
        let _qstub = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        assert!(hub.session_queue(THREAD).is_empty());
    }
    {
        let _dstub = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let muse_post = post(&hub, "muse:lyra", false, false);
        assert_eq!(muse_post["delivered"], true, "{muse_post}");
        assert_eq!(api::direct_delivery_calls(), 1);
    }

    // Colliding bare persona ("lyra") still refuses DELETE with 409 for scoped rows.
    let path = hub.route_files().primary();
    let mut table = RouteTable::default();
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: "lyra".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "lyra".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&path)).unwrap();
    hub.mark_session_in_flight_from_turns_for_adapter("lyra", &[], Some("grok"));
    let lyra_grok = post(&hub, "grok:spark", false, false);
    assert_eq!(lyra_grok["queued"], true, "{lyra_grok}");
    let lyra_grok_id = lyra_grok["queued_prompt"]["id"].as_str().unwrap();
    let lyra_del = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/lyra/queue/{lyra_grok_id}"),
        ),
    );
    assert_eq!(lyra_del.status, 409, "{:?}", lyra_del.json_value());
}

#[test]
fn r3_766_placeholder_pins_first_native_across_drains_after_undeliverable_rescan() {
    struct EnvRestore(Option<std::ffi::OsString>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            // SAFETY: serialized by TMUX_ENV_LOCK in this test.
            unsafe {
                match self.0.as_ref() {
                    Some(val) => std::env::set_var("FL_WIRE_TMUX_BIN", val),
                    None => std::env::remove_var("FL_WIRE_TMUX_BIN"),
                }
            }
        }
    }

    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestore(std::env::var_os("FL_WIRE_TMUX_BIN"));
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["queued"], true, "{first}");
    assert!(hub.session_queue("grok-spark")[0].empty_id_placeholder);
    hub.clear_session_in_flight("grok-spark");

    // Part A: Saved "native-first" route has a dead tmux pane (undeliverable(&saved) is Some)
    // and rescan returns no replacement (empty rescan), falling back to send(&saved) which
    // returns NotConnected. The placeholder item must durably pin "native-first" so a later
    // drain after "native-second" arrives refuses with SessionReplaced and 0 writes.
    let failing_tmux = tmp.path().join("failing-tmux.sh");
    fs::write(&failing_tmux, "#!/bin/sh\nexit 1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&failing_tmux, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // SAFETY: serialized by TMUX_ENV_LOCK in this test.
    unsafe {
        std::env::set_var("FL_WIRE_TMUX_BIN", &failing_tmux);
    }
    let dead_first = VendorRoute::Grok {
        session_id: "native-first".into(),
        cwd: hub.config.home_override.clone(),
        tmux_target: Some("fl-missing-pane-r3-766".into()),
        tmux_pane: None,
    };
    assert!(
        crate::lifecycle::undeliverable(&dead_first).is_some(),
        "fixture route must exercise undeliverable(&saved)"
    );
    let route_path = hub.route_files().primary();
    let mut table = RouteTable::default();
    table.upsert_explicit_with_meta(
        "spark",
        dead_first,
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.save(Some(&route_path)).unwrap();
    crate::discovery::note_route_file_scan(hub.route_files(), std::time::Instant::now());

    api::refuse_next_prompt_push(|| {});
    {
        let _stub = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 0);
    }
    let after_first_drain = hub.session_queue("grok-spark");
    assert_eq!(after_first_drain.len(), 1);
    assert_eq!(
        after_first_drain[0].delivery_state,
        crate::QueuedDeliveryState::Pending
    );
    assert!(
        !after_first_drain[0].empty_id_placeholder,
        "placeholder flag must clear once native-first is durably pinned"
    );
    assert!(after_first_drain[0].pinned_native_session);
    assert_eq!(
        after_first_drain[0].pinned_native_id.as_deref(),
        Some("native-first")
    );

    // Now "native-second" arrives for spark. Subsequent drain on the live hub MUST refuse with
    // SessionReplaced and deliver 0 writes to "native-second".
    r3_grok(&hub, "native-second");
    crate::discovery::note_route_file_scan(hub.route_files(), std::time::Instant::now());
    {
        let _stub = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "second drain must NOT deliver pinned native-first prompt to native-second"
        );
    }
    let after_second_drain = hub.session_queue("grok-spark");
    assert_eq!(after_second_drain.len(), 1);
    assert_eq!(
        after_second_drain[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        after_second_drain[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );

    // Durability check across restart from the queue journal.
    drop(hub);
    let restarted = state(&tmp);
    let persisted = restarted.session_queue("grok-spark");
    assert_eq!(persisted.len(), 1);
    assert!(!persisted[0].empty_id_placeholder);
    assert!(persisted[0].pinned_native_session);
    assert_eq!(
        persisted[0].pinned_native_id.as_deref(),
        Some("native-first")
    );

    // Part B: When undeliverable(&saved) triggers a rescan that immediately finds
    // "native-second" replacing "native-first", refuse immediately with SessionReplaced (0 writes).
    let tmp_b = private_dir();
    let hub_b = state(&tmp_b);
    r3_grok(&hub_b, "");
    hub_b.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let second = post(&hub_b, "grok:spark", false, false);
    assert_eq!(second["queued"], true, "{second}");
    hub_b.clear_session_in_flight("grok-spark");

    let route_path_b = hub_b.route_files().primary();
    let dead_first_b = VendorRoute::Grok {
        session_id: "native-first".into(),
        cwd: hub_b.config.home_override.clone(),
        tmux_target: Some("fl-missing-pane-b".into()),
        tmux_pane: None,
    };
    let mut table_b = RouteTable::default();
    table_b.upsert_explicit_with_meta(
        "spark",
        dead_first_b,
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table_b.save(Some(&route_path_b)).unwrap();
    let mut replaced_table = RouteTable::default();
    replaced_table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: "native-second".into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    let replaced_path = tmp_b.path().join("replaced-routes.json");
    replaced_table.save(Some(&replaced_path)).unwrap();

    // Fake tmux binary that swaps routes.json to native-second and exits 1 (pane gone),
    // so undeliverable(&saved) is Some(PaneGone) and the ensuing rescan immediately sees
    // native-second.
    let fake_tmux = tmp_b.path().join("fake-tmux.sh");
    fs::write(
        &fake_tmux,
        format!(
            "#!/bin/sh\ncp '{}' '{}'\nexit 1\n",
            replaced_path.display(),
            route_path_b.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_tmux, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // SAFETY: serialized by TMUX_ENV_LOCK in this test.
    unsafe {
        std::env::set_var("FL_WIRE_TMUX_BIN", &fake_tmux);
    }
    crate::discovery::note_route_file_scan(hub_b.route_files(), std::time::Instant::now());
    {
        let _stub = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub_b);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "undeliverable rescan seeing native-second must refuse with 0 writes"
        );
    }
    let remaining_b = hub_b.session_queue("grok-spark");
    assert_eq!(remaining_b.len(), 1);
    assert_eq!(
        remaining_b[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        remaining_b[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
}

#[test]
fn r3_766_codex_collision_hides_unscoped_row() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    install_route(&hub, THREAD, Uuid::now_v7());
    extra_install_grok(&hub);

    // Write a valid Codex rollout so GET /codex:seat/transcript returns 200.
    let codex_sessions = tmp.path().join(".codex/sessions/2026/12/07");
    fs::create_dir_all(&codex_sessions).unwrap();
    let rollout = codex_sessions.join(format!("rollout-2026-12-07T01-00-00-{THREAD}.jsonl"));
    let meta = json!({"type":"session_meta","payload":{"id":THREAD,"cwd":tmp.path()}});
    let turn =
        crate::prompt_completion::test_turn(&stamp::now().to_string(), "done", "codex_answer");
    let transcript = std::iter::once(&meta)
        .chain(turn.iter())
        .map(|row| format!("{row}\n"))
        .collect::<String>();
    fs::write(&rollout, transcript).unwrap();

    // Insert an ambiguous unscoped row on the colliding Codex + Grok UUID.
    let unscoped_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let seq = guard.next_admission_seq();
        let input = crate::DirectPromptInput {
            queue_target: None,
            claude_terminal: false,
            claude_binding: None,
            intended_vendor: None,
            empty_id_placeholder: false,
            pinned_native_session: false,
            intended_codex_thread_id: None,
            codex_registration: None,
            persona: None,
            prompt: "ambiguous unscoped codex/grok row".into(),
            effective_body: "ambiguous unscoped codex/grok row".into(),
            by: "owner".into(),
            attachments: vec![],
        };
        let item = guard.make_item(THREAD, input, seq);
        assert!(item.item_adapter().is_none());
        let id = item.id.clone();
        guard.queues.entry(THREAD.into()).or_default().push(item);
        id
    };

    // GET /codex:seat/queue and GET /codex:seat/transcript must hide the unscoped row.
    let queue_resp = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/codex:seat/queue"),
    );
    assert_eq!(queue_resp.status, 200, "{:?}", queue_resp.json_value());
    assert_eq!(
        queue_resp.json_value().unwrap()["queue"],
        json!([]),
        "GET /codex:seat/queue must hide ambiguous unscoped row on colliding UUID"
    );

    let transcript_resp = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/codex:seat/transcript"),
    );
    assert_eq!(
        transcript_resp.status,
        200,
        "{:?}",
        transcript_resp.json_value()
    );
    assert_eq!(
        transcript_resp.json_value().unwrap()["queue"],
        json!([]),
        "GET /codex:seat/transcript must hide ambiguous unscoped row on colliding UUID"
    );

    // Qualified DELETE /codex:seat/queue/{unscoped_id} refuses with 409,
    // while bare UUID DELETE /{THREAD}/queue/{unscoped_id} succeeds (200) to recover.
    let qual_del = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/codex:seat/queue/{unscoped_id}"),
        ),
    );
    assert_eq!(qual_del.status, 409, "{:?}", qual_del.json_value());

    let recover_del = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/{THREAD}/queue/{unscoped_id}"),
        ),
    );
    assert_eq!(recover_del.status, 200, "{:?}", recover_del.json_value());
    assert!(hub.session_queue(THREAD).is_empty());
}

#[test]
fn r3_766_teardown_clears_bare_persona_webhook_while_scoping_colliding_uuid() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Part A: tearing down a hosted session whose bare persona has a webhook-queued row
    // clears both the hosted queue and the bare persona queue.
    let tmp_a = private_dir();
    let hub_a = state(&tmp_a);
    let spin_a = handle_http_request(
        &hub_a,
        &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
            "persona": "felicity",
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "claude",
        })),
    );
    assert_eq!(
        spin_a.status,
        200,
        "{}",
        String::from_utf8_lossy(&spin_a.body)
    );
    let route_path_a = hub_a.route_files().primary();
    let mut table_a = RouteTable::load(Some(&route_path_a));
    table_a.upsert(
        "felicity",
        VendorRoute::Webhook {
            socket_path: tmp_a.path().join("felicity.sock"),
        },
        stamp::now(),
    );
    table_a.save(Some(&route_path_a)).unwrap();
    hub_a.enqueue_session_prompt(
        "claude:felicity",
        Some("felicity".into()),
        "hosted stale".into(),
        "hosted stale".into(),
        "owner".into(),
        Vec::new(),
    );
    hub_a.enqueue_session_prompt(
        "felicity",
        Some("felicity".into()),
        "webhook stale".into(),
        "webhook stale".into(),
        "owner".into(),
        Vec::new(),
    );
    assert_eq!(
        hub_a.session_queue("felicity")[0]
            .intended_vendor
            .as_deref(),
        Some("webhook")
    );
    let torn_a = handle_http_request(
        &hub_a,
        &extra_owner_req("POST", "/api/v1/sessions/claude:felicity/decommission")
            .with_json_body(&json!({ "mode": "teardown" })),
    );
    assert_eq!(
        torn_a.status,
        200,
        "{}",
        String::from_utf8_lossy(&torn_a.body)
    );
    assert!(hub_a.session_queue("claude:felicity").is_empty());
    assert!(hub_a.session_queue("felicity").is_empty());

    // Part B: tearing down a hosted session whose native UUID collides with a co-resident
    // foreign adapter clears ONLY the torn-down vendor's rows on that colliding UUID while
    // preserving the foreign adapter's queue and in-flight marker.
    let tmp_b = private_dir();
    let hub_b = state(&tmp_b);
    let spin_b = handle_http_request(
        &hub_b,
        &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
            "persona": "ada",
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "grok",
        })),
    );
    assert_eq!(
        spin_b.status,
        200,
        "{}",
        String::from_utf8_lossy(&spin_b.body)
    );
    let route_path_b = hub_b.route_files().primary();
    let mut table_b = RouteTable::load(Some(&route_path_b));
    table_b.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Grok {
            session_id: THREAD.into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:ada".into()),
        None,
        false,
    );
    table_b.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: THREAD.into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table_b.save(Some(&route_path_b)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    hub_b.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("grok"));
    hub_b.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("muse"));
    let grok_q = post(&hub_b, "grok:ada", false, false);
    assert_eq!(grok_q["queued"], true, "{grok_q}");
    let muse_q = post(&hub_b, "muse:lyra", false, false);
    assert_eq!(muse_q["queued"], true, "{muse_q}");
    let muse_id = muse_q["queued_prompt"]["id"].as_str().unwrap().to_owned();
    assert_eq!(hub_b.session_queue(THREAD).len(), 2);

    let torn_b = handle_http_request(
        &hub_b,
        &extra_owner_req("POST", &format!("/api/v1/sessions/{THREAD}/decommission"))
            .with_json_body(&json!({ "mode": "teardown" })),
    );
    assert_eq!(
        torn_b.status,
        200,
        "{}",
        String::from_utf8_lossy(&torn_b.body)
    );
    let out_b = torn_b.json_value().unwrap();
    assert_eq!(out_b["session_id"], "grok:ada");
    assert_eq!(out_b["persona"], "ada");

    let remaining_b = hub_b.session_queue(THREAD);
    assert_eq!(
        remaining_b.len(),
        1,
        "only the foreign adapter's queued row must remain on colliding UUID: {remaining_b:?}"
    );
    assert_eq!(remaining_b[0].id, muse_id);
    assert_eq!(remaining_b[0].intended_vendor.as_deref(), Some("muse"));
    {
        let guard = hub_b.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_exact(&(THREAD.to_owned(), Some("grok".to_owned())))
                .is_none(),
            "teardown must clear torn-down vendor's in-flight marker on colliding UUID"
        );
        assert!(
            guard
                .in_flight
                .get_exact(&(THREAD.to_owned(), Some("muse".to_owned())))
                .is_some(),
            "teardown must preserve co-resident foreign adapter's in-flight marker on colliding UUID"
        );
    }
}

#[test]
fn r3_766_remodel_execute_respects_teardown_persona_ownership() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let push_scoped_row = |hub: &HubState, key: &str, vendor: &str, persona: &str, body: &str| {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let seq = guard.next_admission_seq();
        let input = crate::DirectPromptInput {
            queue_target: None,
            claude_terminal: false,
            claude_binding: None,
            intended_vendor: Some(vendor.into()),
            empty_id_placeholder: false,
            pinned_native_session: false,
            intended_codex_thread_id: None,
            codex_registration: None,
            persona: Some(persona.into()),
            prompt: body.into(),
            effective_body: body.into(),
            by: "owner".into(),
            attachments: vec![],
        };
        let item = guard.make_item(key, input, seq);
        let id = item.id.clone();
        guard.queues.entry(key.into()).or_default().push(item);
        id
    };

    // Part A: single-session RemodelMode::Execute owns the bare persona key, so it clears
    // bare-persona webhook-queued rows (plus in-flight marker and model override) and clears
    // `out.session_id` scoped strictly to `out.vendor`.
    let tmp_a = private_dir();
    let hub_a = state(&tmp_a);
    let spin_a = handle_http_request(
        &hub_a,
        &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
            "persona": "felicity",
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "claude",
        })),
    );
    assert_eq!(
        spin_a.status,
        200,
        "{}",
        String::from_utf8_lossy(&spin_a.body)
    );
    let route_path_a = hub_a.route_files().primary();
    let mut table_a = RouteTable::load(Some(&route_path_a));
    table_a.upsert(
        "felicity",
        VendorRoute::Webhook {
            socket_path: tmp_a.path().join("felicity.sock"),
        },
        stamp::now(),
    );
    table_a.save(Some(&route_path_a)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    hub_a.enqueue_session_prompt(
        "claude:felicity",
        Some("felicity".into()),
        "old hosted stale".into(),
        "old hosted stale".into(),
        "owner".into(),
        Vec::new(),
    );
    hub_a.enqueue_session_prompt(
        "felicity",
        Some("felicity".into()),
        "webhook stale".into(),
        "webhook stale".into(),
        "owner".into(),
        Vec::new(),
    );
    assert_eq!(
        hub_a.session_queue("felicity")[0]
            .intended_vendor
            .as_deref(),
        Some("webhook")
    );
    hub_a.mark_session_in_flight_from_turns_for_adapter("felicity", &[], Some("webhook"));
    hub_a.set_session_model_override(
        "felicity",
        crate::session_actions::ModelOverride::new("old-persona-model".into(), None),
    );
    hub_a.set_session_model_override(
        "muse:felicity",
        crate::session_actions::ModelOverride::new("old-target-model".into(), None),
    );

    let _muse_stale_id = push_scoped_row(
        &hub_a,
        "muse:felicity",
        "muse",
        "felicity",
        "stale muse row",
    );
    let foreign_id = push_scoped_row(
        &hub_a,
        "muse:felicity",
        "grok",
        "felicity",
        "foreign row on target id",
    );
    hub_a.mark_session_in_flight_from_turns_for_adapter("muse:felicity", &[], Some("muse"));
    hub_a.mark_session_in_flight_from_turns_for_adapter("muse:felicity", &[], Some("grok"));

    let remodel_a = handle_http_request(
        &hub_a,
        &extra_owner_req("POST", "/api/v1/sessions/claude%3Afelicity/remodel")
            .with_json_body(&json!({ "vendor": "muse" })),
    );
    assert_eq!(
        remodel_a.status,
        200,
        "{}",
        String::from_utf8_lossy(&remodel_a.body)
    );
    let out_a = remodel_a.json_value().unwrap();
    assert_eq!(out_a["mode"], "execute");
    assert_eq!(out_a["previous_session_id"], "claude:felicity");
    assert_eq!(out_a["session_id"], "muse:felicity");
    assert_eq!(out_a["vendor"], "muse");

    assert!(hub_a.session_queue("claude:felicity").is_empty());
    assert!(hub_a.session_queue("felicity").is_empty());
    assert!(hub_a.session_model_override("felicity").is_none());
    assert!(hub_a.session_model_override("muse:felicity").is_none());
    let remaining_target = hub_a.session_queue("muse:felicity");
    assert_eq!(
        remaining_target.len(),
        1,
        "out.session_id must be cleared scoped to out.vendor (muse): {remaining_target:?}"
    );
    assert_eq!(remaining_target[0].id, foreign_id);
    assert_eq!(remaining_target[0].intended_vendor.as_deref(), Some("grok"));
    {
        let guard = hub_a.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_exact(&("felicity".to_owned(), Some("webhook".to_owned())))
                .is_none(),
            "single-session remodel must clear bare persona webhook in-flight marker"
        );
        assert!(
            guard
                .in_flight
                .get_exact(&("muse:felicity".to_owned(), Some("muse".to_owned())))
                .is_none(),
            "single-session remodel must clear out.vendor in-flight marker on out.session_id"
        );
        assert!(
            guard
                .in_flight
                .get_exact(&("muse:felicity".to_owned(), Some("grok".to_owned())))
                .is_some(),
            "single-session remodel must scope out.session_id clearing to out.vendor"
        );
    }

    // Part B: co-resident `persona_still_running` RemodelMode::Execute (remodeling
    // `claude:ada` -> `muse:ada` while co-resident `grok:ada` is still running) must
    // preserve the co-resident vendor's bare-persona queue, in-flight marker, and model override.
    let tmp_b = private_dir();
    let hub_b = state(&tmp_b);
    for vendor in ["claude", "grok"] {
        let spin = handle_http_request(
            &hub_b,
            &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
                "persona": "ada",
                "project": "FerroLoop",
                "role": "assistant",
                "vendor": vendor,
            })),
        );
        assert_eq!(spin.status, 200, "{}", String::from_utf8_lossy(&spin.body));
    }
    let route_path_b = hub_b.route_files().primary();
    let mut table_b = RouteTable::load(Some(&route_path_b));
    table_b.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Grok {
            session_id: THREAD.into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:ada".into()),
        None,
        false,
    );
    table_b.save(Some(&route_path_b)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    hub_b.enqueue_session_prompt(
        "claude:ada",
        Some("ada".into()),
        "stale claude hosted".into(),
        "stale claude hosted".into(),
        "owner".into(),
        Vec::new(),
    );
    let _muse_ada_stale = push_scoped_row(&hub_b, "muse:ada", "muse", "ada", "stale muse hosted");
    let (co_resident_item, _) = hub_b.enqueue_session_prompt(
        "ada",
        Some("ada".into()),
        "co-resident grok prompt".into(),
        "co-resident grok prompt".into(),
        "owner".into(),
        Vec::new(),
    );
    assert_eq!(co_resident_item.intended_vendor.as_deref(), Some("grok"));
    hub_b.mark_session_in_flight_from_turns_for_adapter("ada", &[], Some("grok"));
    hub_b.set_session_model_override(
        "claude:ada",
        crate::session_actions::ModelOverride::new("old-claude-model".into(), None),
    );
    hub_b.set_session_model_override(
        "muse:ada",
        crate::session_actions::ModelOverride::new("old-muse-model".into(), None),
    );
    hub_b.set_session_model_override(
        "ada",
        crate::session_actions::ModelOverride::new("co-resident-grok-model".into(), None),
    );

    let remodel_b = handle_http_request(
        &hub_b,
        &extra_owner_req("POST", "/api/v1/sessions/claude%3Aada/remodel")
            .with_json_body(&json!({ "vendor": "muse" })),
    );
    assert_eq!(
        remodel_b.status,
        200,
        "{}",
        String::from_utf8_lossy(&remodel_b.body)
    );
    let out_b = remodel_b.json_value().unwrap();
    assert_eq!(out_b["mode"], "execute");
    assert_eq!(out_b["previous_session_id"], "claude:ada");
    assert_eq!(out_b["session_id"], "muse:ada");
    assert_eq!(out_b["persona"], "ada");
    assert_eq!(out_b["vendor"], "muse");

    assert!(hub_b.session_queue("claude:ada").is_empty());
    assert!(hub_b.session_queue("muse:ada").is_empty());
    assert!(hub_b.session_model_override("claude:ada").is_none());
    assert!(hub_b.session_model_override("muse:ada").is_none());

    let remaining_ada = hub_b.session_queue("ada");
    assert_eq!(
        remaining_ada.len(),
        1,
        "co-resident bare-persona queue must be preserved when persona_still_running: {remaining_ada:?}"
    );
    assert_eq!(remaining_ada[0].id, co_resident_item.id);
    assert_eq!(remaining_ada[0].intended_vendor.as_deref(), Some("grok"));
    assert_eq!(
        hub_b
            .session_model_override("ada")
            .map(|override_val| override_val.model)
            .as_deref(),
        Some("co-resident-grok-model"),
        "co-resident bare-persona model override must be preserved when persona_still_running"
    );
    {
        let guard = hub_b.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_exact(&("ada".to_owned(), Some("grok".to_owned())))
                .is_some(),
            "co-resident bare-persona in-flight marker must be preserved when persona_still_running"
        );
    }
}

#[test]
fn scope_766_admission_must_not_move_older_prompt_to_second_native() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["queued"], true);
    hub.clear_session_in_flight("grok-spark");
    r3_grok(&hub, THREAD);
    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();
    api::reset_direct_delivery_calls();
    api::reset_queued_delivery_calls();
    let next = post(&hub, THREAD, false, false);
    assert_eq!(next["queued"], true);
    assert_eq!(api::direct_delivery_calls(), 0);
    assert_eq!(hub.session_queue(THREAD).len(), 1);
    let older = hub.session_queue("grok-spark");
    assert_eq!(older.len(), 1);
    assert!(!older[0].empty_id_placeholder);
    assert!(older[0].pinned_native_session);
    assert_eq!(older[0].pinned_native_id.as_deref(), Some(THREAD));
    r3_grok(&hub, OTHER);
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 0);
    assert!(!hub.has_in_flight_session(OTHER));
}

#[test]
fn scope_766_prepare_empty_route_to_registered() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    let (item, _) = hub
        .try_enqueue_session_prompt(
            "grok:spark",
            Some("spark".into()),
            "handoff".into(),
            "handoff".into(),
            "owner".into(),
            vec![],
        )
        .unwrap();
    assert!(item.empty_id_placeholder);
    r3_grok(&hub, THREAD);
    let _q = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 1);
    assert!(hub.session_queue("grok:spark").is_empty());
}

#[test]
fn scope_766_completion_of_first_placeholder_does_not_stall_next() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let route = |id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            "lyra",
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("muse:lyra".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
    };
    route("");
    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();
    api::reset_direct_delivery_calls();
    api::reset_queued_delivery_calls();
    let first = post(&hub, "muse:lyra", false, false);
    assert_eq!(first["delivered"], true, "{first}");
    assert!(hub.has_in_flight_session("muse-lyra"));
    let second = post(&hub, "muse:lyra", false, false);
    assert_eq!(second["queued"], true, "{second}");
    route(THREAD);
    extra_write_idle_muse_transcript(tmp.path(), THREAD);
    for _ in 0..3 {
        api::drain_ready_session_queues(&hub);
    }
    let response = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(api::queued_delivery_calls(), 1);
    assert!(!hub.has_in_flight_session("muse-lyra"));
    assert!(hub.session_queue("muse-lyra").is_empty());
    assert_eq!(response["queue"], json!([]));
}

#[test]
fn scope_766_teardown_persona_is_also_foreign_native() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp_b = private_dir();
    let hub_b = state(&tmp_b);
    let spin_b = handle_http_request(
        &hub_b,
        &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
            "persona": "ada",
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "grok",
        })),
    );
    assert_eq!(
        spin_b.status,
        200,
        "{}",
        String::from_utf8_lossy(&spin_b.body)
    );
    let route_path_b = hub_b.route_files().primary();
    let mut table_b = RouteTable::load(Some(&route_path_b));
    table_b.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Grok {
            session_id: THREAD.into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:ada".into()),
        None,
        false,
    );
    table_b.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "ada".into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table_b.save(Some(&route_path_b)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    hub_b.set_session_model_override(
        "ada",
        crate::session_actions::ModelOverride::new("muse-lyra-model".into(), None),
    );
    hub_b.mark_session_in_flight_from_turns_for_adapter("ada", &[], Some("muse"));
    hub_b.mark_session_in_flight_from_turns_for_adapter("ada", &[], Some("grok"));
    let muse_q = post(&hub_b, "muse:lyra", false, false);
    assert_eq!(muse_q["queued"], true, "{muse_q}");
    let original = hub_b.session_queue("ada");
    assert_eq!(original.len(), 1);
    assert_eq!(original[0].item_adapter(), Some("muse"));
    assert!(original[0].pinned_native_session);
    let resp = handle_http_request(
        &hub_b,
        &extra_owner_req("POST", "/api/v1/sessions/grok:ada/decommission")
            .with_json_body(&json!({"mode":"teardown"})),
    );
    assert_eq!(resp.status, 200, "{:?}", resp.json_value());
    assert_eq!(resp.json_value().unwrap()["session_id"], "grok:ada");
    assert_eq!(hub_b.session_queue("ada").len(), 1);
    assert!(hub_b.has_in_flight_session("ada"));
    assert_eq!(
        hub_b
            .session_model_override("ada")
            .map(|o| o.model)
            .as_deref(),
        Some("muse-lyra-model"),
        "teardown of grok:ada must preserve muse:lyra's model override on native id `ada`"
    );
    let guard = hub_b.prompt_queues.lock().unwrap();
    assert!(
        guard
            .in_flight
            .get_exact(&("ada".to_owned(), Some("muse".to_owned())))
            .is_some(),
        "teardown of grok:ada must preserve muse:lyra's in-flight marker on `ada`"
    );
    assert!(
        guard
            .in_flight
            .get_exact(&("ada".to_owned(), Some("grok".to_owned())))
            .is_none(),
        "teardown of grok:ada must still clear grok's own in-flight marker on `ada`"
    );
}

#[test]
fn scope_766_persona_native_unscoped_recovery() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: "lyra".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "lyra".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&path)).unwrap();
    // Insert an unscoped (item_adapter() == None) queued item on colliding bare key "lyra"
    // with no active send and no in-flight marker.
    let unscoped_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let seq = guard.next_admission_seq();
        let input = crate::DirectPromptInput {
            queue_target: None,
            claude_terminal: false,
            claude_binding: None,
            intended_vendor: None,
            empty_id_placeholder: false,
            pinned_native_session: false,
            intended_codex_thread_id: None,
            codex_registration: None,
            persona: None,
            prompt: "ambiguous unscoped item".into(),
            effective_body: "ambiguous unscoped item".into(),
            by: "peer-agent".into(),
            attachments: vec![],
        };
        let item = guard.make_item("lyra", input, seq);
        assert!(item.item_adapter().is_none());
        let id = item.id.clone();
        guard.queues.entry("lyra".into()).or_default().push(item);
        id
    };
    let result = post(&hub, "grok:spark", false, false);
    assert_eq!(result["queued"], true);
    let _q = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    for (raw, expected_status) in [("muse:lyra", 409), ("grok:spark", 409), ("lyra", 200)] {
        let resp = handle_http_request(
            &hub,
            &extra_owner_req(
                "DELETE",
                &format!("/api/v1/sessions/{raw}/queue/{unscoped_id}"),
            ),
        );
        assert_eq!(
            resp.status,
            expected_status,
            "DELETE {raw}: {:?}",
            resp.json_value()
        );
    }
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 1);
    assert!(hub.session_queue("lyra").is_empty());
}

#[test]
fn scope_766_refused_pin_does_not_block_replacement() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["queued"], true, "{first}");
    assert!(hub.session_queue("grok-spark")[0].empty_id_placeholder);
    hub.clear_session_in_flight("grok-spark");

    // First concrete native session arrives and saved routes are marked fresh so
    // Attempt 1 runs against the saved "native-first" route (from_saved = true).
    r3_grok(&hub, "native-first");
    crate::discovery::note_route_file_scan(hub.route_files(), std::time::Instant::now());

    // Attempt 1 hits NotConnected while the route table swaps to "native-second".
    // Rescan sees "native-second", which must be refused immediately with SessionReplaced
    // and 0 writes because Attempt 1 already pinned "native-first".
    let hub_hook = hub.clone();
    api::refuse_next_prompt_push(move || {
        r3_grok(&hub_hook, "native-second");
    });
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(
        api::queued_delivery_calls(),
        0,
        "rescan after NotConnected on native-first must NOT deliver to native-second"
    );
    let remaining = hub.session_queue("grok-spark");
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        remaining[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        remaining[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
    assert!(!remaining[0].empty_id_placeholder);
    assert!(remaining[0].pinned_native_session);
    assert_eq!(
        remaining[0].pinned_native_id.as_deref(),
        Some("native-first")
    );
    let _direct = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    let newer = post(&hub, "native-second", false, false);
    assert_eq!(newer["queued"], false, "{newer}");
    assert_eq!(api::direct_delivery_calls(), 1);
}

#[test]
fn scope_766_placeholder_flight_pinned_to_first_native_ignores_replacement_transcript() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let set_route = |id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            "lyra",
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("muse:lyra".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
    };
    set_route("");
    let _d = api::stub_direct_delivery_success();
    let first = post(&hub, "muse:lyra", false, false);
    assert_eq!(first["delivered"], true, "{first}");
    assert!(hub.has_in_flight_session("muse-lyra"));

    // First concrete native session THREAD appears with a busy (in-progress) Muse transcript.
    set_route(THREAD);
    let thread_path = ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), THREAD);
    fs::create_dir_all(thread_path.parent().unwrap()).unwrap();
    fs::write(
        &thread_path,
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"still running\"}}\n",
    )
    .unwrap();
    let busy_q = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(busy_q["is_busy"], true, "{busy_q}");
    assert!(hub.has_in_flight_session("muse-lyra"));

    // Foreign adapter completion on THREAD must NOT clear Muse's placeholder flight.
    let idle_turns = vec![
        crate::TranscriptTurn {
            index: 0,
            role: "user".into(),
            content: "q".into(),
            thinking: None,
            tool_calls: vec![],
            created_at: None,
        },
        crate::TranscriptTurn {
            index: 1,
            role: "assistant".into(),
            content: "a".into(),
            thinking: None,
            tool_calls: vec![],
            created_at: None,
        },
    ];
    assert!(!hub.reconcile_placeholder_flight_for_adapter(
        "muse-lyra",
        THREAD,
        Some(&idle_turns),
        Some("claude"),
    ));
    assert!(hub.has_in_flight_session("muse-lyra"));

    // Replacement session OTHER arrives with a completed idle Muse transcript.
    // Because "muse-lyra"'s flight was already pinned to THREAD, OTHER must NOT clear it.
    set_route(OTHER);
    extra_write_idle_muse_transcript(tmp.path(), OTHER);
    let other_q = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(other_q["is_busy"], false, "{other_q}");
    assert!(
        hub.has_in_flight_session("muse-lyra"),
        "replacement native session OTHER must NOT clear a placeholder flight pinned to THREAD"
    );

    // Completing THREAD's own Muse transcript clears the pinned placeholder flight cleanly.
    extra_write_idle_muse_transcript(tmp.path(), THREAD);
    assert!(!hub.reconcile_placeholder_flight_for_adapter(
        "muse-lyra",
        THREAD,
        Some(&idle_turns),
        Some("muse"),
    ));
    assert!(!hub.has_in_flight_session("muse-lyra"));
}

#[test]
fn scope_766_teardown_same_vendor_foreign_persona_native_id_preserved() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let spin = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
            "persona": "ada",
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "muse",
        })),
    );
    assert_eq!(spin.status, 200, "{}", String::from_utf8_lossy(&spin.body));
    let route_path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&route_path));
    table.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Muse {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:ada".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "ada".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&route_path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    hub.set_session_model_override(
        "ada",
        crate::session_actions::ModelOverride::new("muse-lyra-native-model".into(), None),
    );
    hub.mark_session_in_flight_from_turns_for_adapter("ada", &[], Some("muse"));
    let lyra_q = post(&hub, "muse:lyra", false, false);
    assert_eq!(lyra_q["queued"], true, "{lyra_q}");
    let queued = hub.session_queue("ada");
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].persona.as_deref(), Some("lyra"));
    assert_eq!(queued[0].item_adapter(), Some("muse"));
    assert!(queued[0].pinned_native_session);

    let resp = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse:ada/decommission")
            .with_json_body(&json!({"mode": "teardown"})),
    );
    assert_eq!(resp.status, 200, "{:?}", resp.json_value());
    assert_eq!(resp.json_value().unwrap()["session_id"], "muse:ada");

    let remaining = hub.session_queue("ada");
    assert_eq!(
        remaining.len(),
        1,
        "teardown of muse:ada must preserve muse:lyra's pinned row on native id `ada`"
    );
    assert_eq!(remaining[0].persona.as_deref(), Some("lyra"));
    assert_eq!(remaining[0].item_adapter(), Some("muse"));
    assert!(
        hub.prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_exact(&("ada".to_owned(), Some("muse".to_owned())))
            .is_some(),
        "teardown of muse:ada must preserve muse:lyra's same-vendor in-flight marker on `ada`"
    );
    assert_eq!(
        hub.session_model_override("ada")
            .map(|o| o.model)
            .as_deref(),
        Some("muse-lyra-native-model"),
        "teardown of muse:ada must preserve muse:lyra's model override on native id `ada`"
    );
}

#[test]
fn scope_766_multi_placeholder_queue_pins_all_and_blocks_swap_before_push() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Part A: Two placeholders P1 ("grok-spark") and P2 ("grok:spark").
    // Once native-first registers, pre-pinning before claim pins BOTH P1 and P2 to
    // native-first so an A -> B swap before push refuses P1 and P2 with 0 writes to B.
    let tmp_a = private_dir();
    let hub_a = state(&tmp_a);
    r3_grok(&hub_a, "");
    hub_a.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let p1 = post(&hub_a, "grok:spark", false, false);
    assert_eq!(p1["queued"], true, "{p1}");
    let (p2, _) = hub_a
        .try_enqueue_session_prompt(
            "grok:spark",
            Some("spark".into()),
            "handoff p2".into(),
            "handoff p2".into(),
            "owner".into(),
            vec![],
        )
        .unwrap();
    assert!(hub_a.session_queue("grok-spark")[0].empty_id_placeholder);
    assert!(p2.empty_id_placeholder);
    hub_a.clear_session_in_flight("grok-spark");

    r3_grok(&hub_a, "native-first");
    crate::discovery::note_route_file_scan(hub_a.route_files(), std::time::Instant::now());
    let hub_swap = hub_a.clone();
    api::before_next_prompt_dispatch(move || {
        r3_grok(&hub_swap, "native-second");
        crate::discovery::note_route_file_scan(hub_swap.route_files(), std::time::Instant::now());
    });
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub_a);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "swap native-first -> native-second before push must deliver 0 writes"
        );
    }
    let q_p1 = hub_a.session_queue("grok-spark");
    let q_p2 = hub_a.session_queue("grok:spark");
    assert_eq!(q_p1.len(), 1);
    assert_eq!(q_p2.len(), 1);
    assert!(!q_p1[0].empty_id_placeholder);
    assert!(q_p1[0].pinned_native_session);
    assert_eq!(q_p1[0].pinned_native_id.as_deref(), Some("native-first"));
    assert_eq!(q_p1[0].delivery_state, crate::QueuedDeliveryState::Refused);
    assert_eq!(q_p1[0].refusal_reason.as_deref(), Some("session_replaced"));
    assert!(
        !q_p2[0].empty_id_placeholder,
        "trailing placeholder P2 on grok:spark must also be pinned when P1 pre-pins"
    );
    assert!(q_p2[0].pinned_native_session);
    assert_eq!(q_p2[0].pinned_native_id.as_deref(), Some("native-first"));

    // Subsequent drain while route is native-second must never deliver P2 to native-second.
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub_a);
        assert_eq!(api::queued_delivery_calls(), 0);
    }

    // Part B: P1 drains and succeeds on native-first; P2 on grok:spark was pinned to
    // native-first too, so after A -> B swap P2 refuses with 0 writes to B.
    let tmp_b = private_dir();
    let hub_b = state(&tmp_b);
    r3_grok(&hub_b, "");
    hub_b.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let first_b = post(&hub_b, "grok:spark", false, false);
    assert_eq!(first_b["queued"], true, "{first_b}");
    let (second_b, _) = hub_b
        .try_enqueue_session_prompt(
            "grok:spark",
            Some("spark".into()),
            "handoff p2".into(),
            "handoff p2".into(),
            "owner".into(),
            vec![],
        )
        .unwrap();
    assert!(second_b.empty_id_placeholder);
    hub_b.clear_session_in_flight("grok-spark");
    r3_grok(&hub_b, "native-first");
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub_b);
        assert_eq!(api::queued_delivery_calls(), 1);
    }
    assert!(hub_b.session_queue("grok-spark").is_empty());
    let p2_after_p1 = hub_b.session_queue("grok:spark");
    assert_eq!(p2_after_p1.len(), 1);
    assert!(!p2_after_p1[0].empty_id_placeholder);
    assert!(p2_after_p1[0].pinned_native_session);
    assert_eq!(
        p2_after_p1[0].pinned_native_id.as_deref(),
        Some("native-first")
    );
    hub_b.clear_session_in_flight("native-first");
    r3_grok(&hub_b, "native-second");
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub_b);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "P2 pinned to native-first must NOT deliver to native-second"
        );
    }
    let p2_refused = hub_b.session_queue("grok:spark");
    assert_eq!(
        p2_refused[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        p2_refused[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );

    // Part C: Send Now on placeholder P1 pre-pins both P1 and P2 before claim so an
    // A -> B swap before push refuses with 0 writes to B.
    let tmp_c = private_dir();
    let hub_c = state(&tmp_c);
    r3_grok(&hub_c, "");
    hub_c.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let first_c = post(&hub_c, "grok:spark", false, false);
    assert_eq!(first_c["queued"], true, "{first_c}");
    let p1_id = first_c["prompt_id"].as_str().unwrap().to_owned();
    hub_c
        .try_enqueue_session_prompt(
            "grok:spark",
            Some("spark".into()),
            "handoff p2".into(),
            "handoff p2".into(),
            "owner".into(),
            vec![],
        )
        .unwrap();
    r3_grok(&hub_c, "native-first");
    crate::discovery::note_route_file_scan(hub_c.route_files(), std::time::Instant::now());
    let hub_c_swap = hub_c.clone();
    api::before_next_prompt_dispatch(move || {
        r3_grok(&hub_c_swap, "native-second");
        crate::discovery::note_route_file_scan(hub_c_swap.route_files(), std::time::Instant::now());
    });
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        let resp = handle_http_request(
            &hub_c,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/grok-spark/queue/{p1_id}/send-now"),
            ),
        );
        assert_eq!(resp.status, 200, "{:?}", resp.json_value());
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "Send Now after native-first -> native-second swap must deliver 0 writes"
        );
    }
    let p1_c = hub_c.session_queue("grok-spark");
    let p2_c = hub_c.session_queue("grok:spark");
    assert!(!p1_c[0].empty_id_placeholder);
    assert_eq!(p1_c[0].pinned_native_id.as_deref(), Some("native-first"));
    assert_eq!(p1_c[0].delivery_state, crate::QueuedDeliveryState::Refused);
    assert_eq!(p1_c[0].refusal_reason.as_deref(), Some("session_replaced"));
    assert!(!p2_c[0].empty_id_placeholder);
    assert_eq!(p2_c[0].pinned_native_id.as_deref(), Some("native-first"));
}

#[test]
fn scope_766_reset_and_native_id_teardown_preserve_same_vendor_foreign_persona() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Part A1: Resetting muse:ada when muse:lyra has native ID "ada" must preserve
    // muse:lyra's queue, flight, and model override on "ada" while clearing muse:ada on THREAD.
    let tmp_a = private_dir();
    let hub_a = state(&tmp_a);
    let route_path_a = hub_a.route_files().primary();
    let mut table_a = RouteTable::default();
    table_a.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Muse {
            session_id: THREAD.into(),
            cwd: hub_a.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:ada".into()),
        None,
        false,
    );
    table_a.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "ada".into(),
            cwd: hub_a.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table_a.save(Some(&route_path_a)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    hub_a.set_session_model_override(
        THREAD,
        crate::session_actions::ModelOverride::new("muse-ada-model".into(), None),
    );
    hub_a.set_session_model_override(
        "ada",
        crate::session_actions::ModelOverride::new("muse-lyra-model".into(), None),
    );
    hub_a.mark_session_in_flight_from_turns_for_adapter(THREAD, &[], Some("muse"));
    hub_a.mark_session_in_flight_from_turns_for_adapter("ada", &[], Some("muse"));
    let ada_q = post(&hub_a, "muse:ada", false, false);
    assert_eq!(ada_q["queued"], true, "{ada_q}");
    let lyra_q = post(&hub_a, "muse:lyra", false, false);
    assert_eq!(lyra_q["queued"], true, "{lyra_q}");
    assert_eq!(
        hub_a.session_queue("ada")[0].persona.as_deref(),
        Some("lyra")
    );

    let keys = std::collections::BTreeSet::from([THREAD, "muse:ada", "ada"]);
    api::clear_reset_queue_state_for_test(&hub_a, &keys, Some("muse"), Some("ada")).unwrap();

    assert!(hub_a.session_queue(THREAD).is_empty());
    assert!(hub_a.session_model_override(THREAD).is_none());
    assert!(!hub_a.has_in_flight_session(THREAD));
    assert_eq!(
        hub_a.session_queue("ada").len(),
        1,
        "resetting muse:ada must preserve muse:lyra's queue on native id `ada`"
    );
    assert_eq!(
        hub_a.session_queue("ada")[0].persona.as_deref(),
        Some("lyra")
    );
    assert!(
        hub_a
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_exact(&("ada".to_owned(), Some("muse".to_owned())))
            .is_some(),
        "resetting muse:ada must preserve muse:lyra's same-vendor flight on `ada`"
    );
    assert_eq!(
        hub_a
            .session_model_override("ada")
            .map(|o| o.model)
            .as_deref(),
        Some("muse-lyra-model"),
        "resetting muse:ada must preserve muse:lyra's model override on `ada`"
    );

    // Part A2: Full HTTP POST /api/v1/sessions/<THREAD>/clear on claude:ada when claude:lyra
    // has native ID "ada" preserves claude:lyra's queue, flight, and model override on "ada".
    let tmp_c = private_dir();
    let hub_c = state(&tmp_c);
    let route_path_c = hub_c.route_files().primary();
    let mut table_c = RouteTable::default();
    table_c.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Claude {
            pid: std::process::id(),
            session_id: THREAD.into(),
            socket_path: tmp_c.path().join("ada.sock"),
            key_path: None,
        },
        stamp::now(),
        Some("claude:ada".into()),
        None,
        false,
    );
    table_c.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Claude {
            pid: std::process::id(),
            session_id: "ada".into(),
            socket_path: tmp_c.path().join("lyra.sock"),
            key_path: None,
        },
        stamp::now(),
        Some("claude:lyra".into()),
        None,
        false,
    );
    table_c.save(Some(&route_path_c)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();
    hub_c.set_session_model_override(
        "ada",
        crate::session_actions::ModelOverride::new("claude-lyra-model".into(), None),
    );
    hub_c.mark_session_in_flight_from_turns_for_adapter("ada", &[], Some("claude"));
    {
        let mut guard = hub_c.prompt_queues.lock().unwrap();
        let seq = guard.next_admission_seq();
        let item = guard.make_item(
            "ada",
            crate::DirectPromptInput {
                queue_target: None,
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: Some("claude".into()),
                empty_id_placeholder: false,
                pinned_native_session: true,
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: Some("lyra".into()),
                prompt: "lyra claude prompt".into(),
                effective_body: "lyra claude prompt".into(),
                by: "peer-agent".into(),
                attachments: vec![],
            },
            seq,
        );
        guard.queues.entry("ada".into()).or_default().push(item);
        assert!(guard.checkpoint());
    }
    api::stub_next_reset_dispatch_ok();
    let clear_resp = handle_http_request(
        &hub_c,
        &extra_owner_req("POST", &format!("/api/v1/sessions/{THREAD}/clear"))
            .with_json_body(&json!({"mode": "clear"})),
    );
    assert_eq!(clear_resp.status, 200, "{:?}", clear_resp.json_value());
    assert_eq!(hub_c.session_queue("ada").len(), 1);
    assert_eq!(
        hub_c
            .session_model_override("ada")
            .map(|o| o.model)
            .as_deref(),
        Some("claude-lyra-model")
    );
    assert!(
        hub_c
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_exact(&("ada".to_owned(), Some("claude".to_owned())))
            .is_some()
    );

    // Part B: Tearing down muse:ada when its native ID is literally "lyra" must preserve
    // muse:lyra's queue, flight, and model override on "lyra" while clearing muse:ada's own row.
    let tmp_b = private_dir();
    let hub_b = state(&tmp_b);
    let spin = handle_http_request(
        &hub_b,
        &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
            "persona": "ada",
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "muse",
        })),
    );
    assert_eq!(spin.status, 200, "{}", String::from_utf8_lossy(&spin.body));
    let route_path_b = hub_b.route_files().primary();
    let mut table_b = RouteTable::load(Some(&route_path_b));
    table_b.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Muse {
            session_id: "lyra".into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:ada".into()),
        None,
        false,
    );
    table_b.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: OTHER.into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table_b.save(Some(&route_path_b)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    hub_b.set_session_model_override(
        "lyra",
        crate::session_actions::ModelOverride::new("muse-lyra-model".into(), None),
    );
    hub_b.mark_session_in_flight_from_turns_for_adapter("lyra", &[], Some("muse"));
    {
        let mut guard = hub_b.prompt_queues.lock().unwrap();
        for (persona, body) in [
            ("lyra", "lyra prompt"),
            ("ada", "ada prompt on native lyra"),
        ] {
            let seq = guard.next_admission_seq();
            let item = guard.make_item(
                "lyra",
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("muse".into()),
                    empty_id_placeholder: false,
                    pinned_native_session: true,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some(persona.into()),
                    prompt: body.into(),
                    effective_body: body.into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
                seq,
            );
            guard.queues.entry("lyra".into()).or_default().push(item);
        }
        assert!(guard.checkpoint());
    }
    let teardown = handle_http_request(
        &hub_b,
        &extra_owner_req("POST", "/api/v1/sessions/lyra/decommission")
            .with_json_body(&json!({"mode": "teardown"})),
    );
    assert_eq!(teardown.status, 200, "{:?}", teardown.json_value());
    assert_eq!(teardown.json_value().unwrap()["session_id"], "muse:ada");
    let remaining_lyra = hub_b.session_queue("lyra");
    assert_eq!(
        remaining_lyra.len(),
        1,
        "teardown of muse:ada (native id `lyra`) must clear ada's row and preserve lyra's row"
    );
    assert_eq!(remaining_lyra[0].persona.as_deref(), Some("lyra"));
    assert!(
        hub_b
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_exact(&("lyra".to_owned(), Some("muse".to_owned())))
            .is_some(),
        "teardown of muse:ada (native id `lyra`) must preserve muse:lyra's flight on `lyra`"
    );
    assert_eq!(
        hub_b
            .session_model_override("lyra")
            .map(|o| o.model)
            .as_deref(),
        Some("muse-lyra-model"),
        "teardown of muse:ada (native id `lyra`) must preserve muse:lyra's model override"
    );
}

#[test]
fn scope_766_teardown_clears_placeholder_flight_and_respin_does_not_deadlock() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let set_route = |id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            "lyra",
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("muse:lyra".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let spin_up = || {
        let spin = handle_http_request(
            &hub,
            &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
                "persona": "lyra",
                "project": "FerroLoop",
                "role": "assistant",
                "vendor": "muse",
            })),
        );
        assert_eq!(spin.status, 200, "{}", String::from_utf8_lossy(&spin.body));
    };

    spin_up();
    set_route("");
    {
        let _d = api::stub_direct_delivery_success();
        let sent = post(&hub, "muse:lyra", false, false);
        assert_eq!(sent["delivered"], true, "{sent}");
    }
    assert!(hub.has_in_flight_session("muse-lyra"));

    // Pin the "muse-lyra" flight to THREAD via a busy Muse transcript observation.
    set_route(THREAD);
    let thread_path = ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), THREAD);
    fs::create_dir_all(thread_path.parent().unwrap()).unwrap();
    fs::write(
        &thread_path,
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"still running\"}}\n",
    )
    .unwrap();
    let busy_q = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(busy_q["is_busy"], true, "{busy_q}");

    // Tear down muse:lyra: must clear the "muse-lyra" placeholder flight.
    let teardown = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse:lyra/decommission")
            .with_json_body(&json!({"mode": "teardown"})),
    );
    assert_eq!(teardown.status, 200, "{:?}", teardown.json_value());
    assert!(
        !hub.has_in_flight_session("muse-lyra"),
        "teardown of muse:lyra must clear its placeholder in-flight marker"
    );

    // Spin up a new muse:lyra -> OTHER with an idle Muse transcript.
    spin_up();
    set_route(OTHER);
    extra_write_idle_muse_transcript(tmp.path(), OTHER);
    {
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let direct = post(&hub, "muse:lyra", false, false);
        assert_eq!(direct["delivered"], true, "{direct}");
        assert_eq!(direct["queued"], false, "{direct}");
        assert_eq!(api::direct_delivery_calls(), 1);
    }
    hub.clear_session_in_flight(OTHER);

    // Also verify that even if a pinned placeholder flight on "muse-lyra" (pinned to THREAD)
    // survives without teardown, it never deadlocks admission or queue drain for OTHER.
    hub.mark_session_in_flight_from_turns_for_adapter("muse-lyra", &[], Some("muse"));
    assert!(hub.reconcile_placeholder_flight_for_adapter("muse-lyra", THREAD, None, Some("muse")));
    {
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let direct = post(&hub, "muse:lyra", false, false);
        assert_eq!(direct["delivered"], true, "{direct}");
        assert_eq!(direct["queued"], false, "{direct}");
        assert_eq!(api::direct_delivery_calls(), 1);
    }
    hub.clear_session_in_flight(OTHER);
    hub.mark_session_in_flight_from_observation_for_adapter(OTHER, None, Some("muse"));
    let queued = post(&hub, "muse:lyra", false, false);
    assert_eq!(queued["queued"], true, "{queued}");
    hub.clear_session_in_flight(OTHER);
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        assert!(hub.session_queue(OTHER).is_empty());
    }
}

#[test]
fn scope_766_unscoped_unconfirmed_delete_preserves_named_adapter_unwind_flight() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&path));
    table.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: "lyra".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "lyra".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    // Sub-case A: (Some("grok"), None) — a grok named-adapter unwind flight on colliding bare
    // key "lyra" with unwind_queue_keys ACTUALLY populated and no remaining grok
    // Sending|Unconfirmed item (so unresolved == false and remove_queued_prompt genuinely hits
    // the adapter_matches guard).
    hub.mark_session_in_flight_from_observation_for_adapter("lyra", None, Some("grok"));
    let (grok_temp_id, unscoped_id) = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let seq1 = guard.next_admission_seq();
        let mut grok_item = guard.make_item(
            "lyra",
            crate::DirectPromptInput {
                queue_target: None,
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: Some("grok".into()),
                empty_id_placeholder: false,
                pinned_native_session: true,
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: Some("spark".into()),
                prompt: "grok unconfirmed".into(),
                effective_body: "grok unconfirmed".into(),
                by: "owner".into(),
                attachments: vec![],
            },
            seq1,
        );
        grok_item.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        let grok_id = grok_item.id.clone();

        let seq2 = guard.next_admission_seq();
        let mut unscoped_item = guard.make_item(
            "lyra",
            crate::DirectPromptInput {
                queue_target: None,
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: None,
                empty_id_placeholder: false,
                pinned_native_session: false,
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: None,
                prompt: "unscoped unconfirmed".into(),
                effective_body: "unscoped unconfirmed".into(),
                by: "peer-agent".into(),
                attachments: vec![],
            },
            seq2,
        );
        assert!(unscoped_item.item_adapter().is_none());
        unscoped_item.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        let unscoped_id = unscoped_item.id.clone();

        let queue = guard.queues.entry("lyra".into()).or_default();
        queue.push(grok_item);
        queue.push(unscoped_item);
        assert!(guard.checkpoint());
        (grok_id, unscoped_id)
    };
    hub.associate_unconfirmed_queue_for_adapter("lyra", "lyra", &grok_temp_id, Some("grok"));
    // Remove the temporary grok Unconfirmed item directly so no grok Sending|Unconfirmed row
    // remains (unresolved == false) while unwind_queue_keys remains Some(("lyra", "lyra")).
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        guard
            .queues
            .get_mut("lyra")
            .unwrap()
            .retain(|item| item.id != grok_temp_id);
        assert!(guard.checkpoint());
        let flight = guard
            .in_flight
            .get_exact(&("lyra".to_owned(), Some("grok".to_owned())))
            .expect("grok unwind flight must exist before DELETE");
        assert!(flight.require_observed_completion);
        assert_eq!(
            flight.unwind_queue_keys,
            Some(("lyra".to_owned(), "lyra".to_owned())),
            "grok flight must carry real unwind_queue_keys before DELETE"
        );
        assert!(
            !guard.queues["lyra"].iter().any(|item| {
                item.item_adapter()
                    .is_some_and(|adapter| adapter.eq_ignore_ascii_case("grok"))
                    && matches!(
                        item.delivery_state,
                        crate::QueuedDeliveryState::Sending
                            | crate::QueuedDeliveryState::Unconfirmed
                    )
            }),
            "no grok Sending|Unconfirmed item may remain before DELETE"
        );
    }

    // Deleting the unscoped Unconfirmed row via bare colliding key "lyra" must NEVER
    // clear grok:spark's named-adapter unwind flight on "lyra".
    let del = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/lyra/queue/{unscoped_id}"),
        ),
    );
    assert_eq!(del.status, 200, "{:?}", del.json_value());
    assert!(
        hub.session_queue("lyra").is_empty(),
        "deleting the unscoped row leaves queue empty (unresolved == false)"
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_exact(&("lyra".to_owned(), Some("grok".to_owned())))
            .expect(
                "deleting an unscoped Unconfirmed row must NEVER clear a named-adapter unwind flight",
            );
        assert!(flight.unwind_queue_keys.is_some());
    }

    // Sub-case B: (None, Some("grok")) multi-adapter exclusivity — deleting a Grok Unconfirmed
    // item on a colliding multi-adapter queue (with a Muse Pending item so unresolved == false
    // after the Grok row is deleted) must NOT clear an unscoped None unwind flight.
    let tmp_b = private_dir();
    let hub_b = state(&tmp_b);
    let path_b = hub_b.route_files().primary();
    let mut table_b = RouteTable::load(Some(&path_b));
    table_b.upsert_explicit_with_meta(
        "spark",
        VendorRoute::Grok {
            session_id: "lyra".into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("grok:spark".into()),
        None,
        false,
    );
    table_b.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "lyra".into(),
            cwd: hub_b.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table_b.save(Some(&path_b)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    hub_b.mark_session_in_flight_from_observation_for_adapter("lyra", None, None);
    let grok_unconfirmed_id = {
        let mut guard = hub_b.prompt_queues.lock().unwrap();
        let seq1 = guard.next_admission_seq();
        let mut grok_item = guard.make_item(
            "lyra",
            crate::DirectPromptInput {
                queue_target: None,
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: Some("grok".into()),
                empty_id_placeholder: false,
                pinned_native_session: true,
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: Some("spark".into()),
                prompt: "grok unconfirmed on colliding queue".into(),
                effective_body: "grok unconfirmed on colliding queue".into(),
                by: "owner".into(),
                attachments: vec![],
            },
            seq1,
        );
        grok_item.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        let grok_id = grok_item.id.clone();

        let seq2 = guard.next_admission_seq();
        let muse_item = guard.make_item(
            "lyra",
            crate::DirectPromptInput {
                queue_target: None,
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: Some("muse".into()),
                empty_id_placeholder: false,
                pinned_native_session: true,
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: Some("lyra".into()),
                prompt: "muse pending sibling".into(),
                effective_body: "muse pending sibling".into(),
                by: "owner".into(),
                attachments: vec![],
            },
            seq2,
        );
        assert_eq!(
            muse_item.delivery_state,
            crate::QueuedDeliveryState::Pending
        );

        let queue = guard.queues.entry("lyra".into()).or_default();
        queue.push(grok_item);
        queue.push(muse_item);
        assert!(guard.checkpoint());
        grok_id
    };
    hub_b.associate_unconfirmed_queue_for_adapter("lyra", "lyra", &grok_unconfirmed_id, None);
    {
        let guard = hub_b.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_exact(&("lyra".to_owned(), None))
            .expect("unscoped unwind flight must exist before DELETE");
        assert!(flight.require_observed_completion);
        assert_eq!(
            flight.unwind_queue_keys,
            Some(("lyra".to_owned(), "lyra".to_owned())),
            "unscoped flight must carry real unwind_queue_keys before DELETE"
        );
    }

    let del_grok = handle_http_request(
        &hub_b,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/grok:spark/queue/{grok_unconfirmed_id}"),
        ),
    );
    assert_eq!(del_grok.status, 200, "{:?}", del_grok.json_value());
    let remaining_b = hub_b.session_queue("lyra");
    assert_eq!(remaining_b.len(), 1);
    assert_eq!(remaining_b[0].item_adapter(), Some("muse"));
    assert_eq!(
        remaining_b[0].delivery_state,
        crate::QueuedDeliveryState::Pending
    );
    {
        let guard = hub_b.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_exact(&("lyra".to_owned(), None))
            .expect(
                "deleting a Grok Unconfirmed row on a multi-adapter queue must NOT clear an unscoped unwind flight",
            );
        assert!(flight.unwind_queue_keys.is_some());
    }
}

#[test]
fn scope_766_hosted_alias_post_to_replacement_bypasses_refused_prepare_row() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    let (prepare_item, _) = hub
        .try_enqueue_session_prompt(
            "grok:spark",
            Some("spark".into()),
            "prepare handoff".into(),
            "prepare handoff".into(),
            "owner".into(),
            vec![],
        )
        .unwrap();
    assert!(prepare_item.empty_id_placeholder);

    // Pin to native-first and swap to native-second so the prepare row on "grok:spark"
    // becomes Refused with pinned_native_id = Some("native-first").
    r3_grok(&hub, "native-first");
    crate::discovery::note_route_file_scan(hub.route_files(), std::time::Instant::now());
    let hub_hook = hub.clone();
    api::refuse_next_prompt_push(move || {
        r3_grok(&hub_hook, "native-second");
        crate::discovery::note_route_file_scan(hub_hook.route_files(), std::time::Instant::now());
    });
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 0);
    }
    let refused_prepare = hub.session_queue("grok:spark");
    assert_eq!(refused_prepare.len(), 1);
    assert_eq!(
        refused_prepare[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        refused_prepare[0].pinned_native_id.as_deref(),
        Some("native-first")
    );

    // POST to hosted alias "grok:spark" while route is idle on "native-second" must deliver
    // directly instead of falsely queuing behind the refused prepare row pinned to native-first.
    {
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let direct = post(&hub, "grok:spark", false, false);
        assert_eq!(direct["delivered"], true, "{direct}");
        assert_eq!(direct["queued"], false, "{direct}");
        assert_eq!(api::direct_delivery_calls(), 1);
    }

    // Even when queued while native-second is busy, drain on native-second must not stall
    // behind the refused prepare row on "grok:spark".
    hub.mark_session_in_flight_from_turns_for_adapter("native-second", &[], Some("grok"));
    let queued = post(&hub, "grok:spark", false, false);
    assert_eq!(queued["queued"], true, "{queued}");
    hub.clear_session_in_flight("native-second");
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        assert!(hub.session_queue("native-second").is_empty());
    }
}

#[test]
fn scope_766_mixed_case_persona_placeholder_flight_reconciles_on_first_native() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let set_route = |persona_key: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            persona_key,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some(format!("muse:{persona_key}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    // Part A: Mixed-case persona "Lyra" -> "muse-Lyra" placeholder flight reconciles cleanly
    // when queried with lowercase "lyra".
    set_route("Lyra", "");
    hub.mark_session_in_flight_from_turns_for_adapter("muse-Lyra", &[], Some("muse"));
    assert!(hub.has_in_flight_session("muse-Lyra"));
    assert!(hub.has_persona_placeholder_flight_for_adapter(Some("lyra"), Some("muse")));

    set_route("Lyra", THREAD);
    extra_write_idle_muse_transcript(tmp.path(), THREAD);
    let q_resp = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(q_resp["is_busy"], false, "{q_resp}");
    assert!(
        !hub.has_in_flight_session("muse-Lyra"),
        "mixed-case placeholder flight `muse-Lyra` must reconcile when queried with lowercase `lyra`"
    );

    // Part B: Concrete route whose native session_id literally equals persona ("lyra")
    // reconciles placeholder flight and pins placeholders, while unconfirmed bare persona
    // fallback (no concrete route) is still rejected.
    assert!(!crate::is_concrete_native_target_with_route_proof(
        Some("muse"),
        Some("lyra"),
        "lyra",
        false,
    ));
    assert!(crate::is_concrete_native_target_with_route_proof(
        Some("muse"),
        Some("lyra"),
        "lyra",
        true,
    ));
    let tmp_b = private_dir();
    let hub_b = state(&tmp_b);
    let set_route_b = |id: &str| {
        let path = hub_b.route_files().primary();
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "lyra",
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub_b.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("muse:lyra".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    set_route_b("");
    {
        let _d = api::stub_direct_delivery_success();
        let sent = post(&hub_b, "muse:lyra", false, false);
        assert_eq!(sent["delivered"], true, "{sent}");
    }
    assert!(hub_b.has_in_flight_session("muse-lyra"));

    // Without a concrete route, bare persona "lyra" must NOT reconcile the flight.
    let idle_turns = vec![
        crate::TranscriptTurn {
            index: 0,
            role: "user".into(),
            content: "q".into(),
            thinking: None,
            tool_calls: vec![],
            created_at: None,
        },
        crate::TranscriptTurn {
            index: 1,
            role: "assistant".into(),
            content: "a".into(),
            thinking: None,
            tool_calls: vec![],
            created_at: None,
        },
    ];
    assert!(!hub_b.reconcile_persona_placeholder_flights_for_adapter(
        Some("lyra"),
        "lyra",
        Some(&idle_turns),
        Some("muse"),
        false,
    ));
    assert!(hub_b.has_in_flight_session("muse-lyra"));

    // With concrete route session_id == "lyra", GET /queue proves concrete route and reconciles.
    set_route_b("lyra");
    extra_write_idle_muse_transcript(tmp_b.path(), "lyra");
    let concrete_q = handle_http_request(
        &hub_b,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(concrete_q["is_busy"], false, "{concrete_q}");
    assert!(
        !hub_b.has_in_flight_session("muse-lyra"),
        "confirmed concrete route with native session_id == persona (`lyra`) must reconcile placeholder flight"
    );
}

#[test]
fn scope_766_direct_send_now_pins_queued_placeholders_before_replacement() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Part A: P1 queued on "grok-spark" (empty-ID placeholder). Once native-first registers,
    // a direct POST /api/v1/sessions/native-first/prompt with send_now: true dispatches to
    // native-first and durably pins P1 to "native-first" before returning Dispatch, so
    // swapping to "native-second" before drain refuses P1 (SessionReplaced, 0 writes to B).
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let queued = post(&hub, "grok:spark", false, false);
    assert_eq!(queued["queued"], true, "{queued}");
    let before = hub.session_queue("grok-spark");
    assert_eq!(before.len(), 1);
    assert!(before[0].empty_id_placeholder);
    assert_eq!(before[0].pinned_native_id, None);
    hub.clear_session_in_flight("grok-spark");

    r3_grok(&hub, "native-first");
    crate::discovery::invalidate_route_discovery_cache();
    {
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let sent = post(&hub, "native-first", true, false);
        assert_eq!(sent["delivered"], true, "{sent}");
        assert_eq!(sent["queued"], false, "{sent}");
        assert_eq!(api::direct_delivery_calls(), 1);
    }

    let after_send_now = hub.session_queue("grok-spark");
    assert_eq!(after_send_now.len(), 1);
    assert!(
        !after_send_now[0].empty_id_placeholder,
        "direct send_now to native-first must clear empty_id_placeholder on queued P1"
    );
    assert!(after_send_now[0].pinned_native_session);
    assert_eq!(
        after_send_now[0].pinned_native_id.as_deref(),
        Some("native-first"),
        "direct send_now to native-first must pin queued P1 to native-first"
    );
    // Verify the pin was durably checkpointed to queue.json on disk.
    let store_slot = Workspace::logical_path(&fl_store::physical_path(
        &hub.config.store_path,
        fl_store::BackendKind::Ferro,
    ))
    .unwrap();
    let persisted =
        fs::read_to_string(append_suffix(&store_slot, ".operator-queue").join("queue.json"))
            .unwrap();
    assert!(
        persisted.contains("\"pinned_native_id\":\"native-first\""),
        "queue checkpoint must durably record pinned_native_id = native-first: {persisted}"
    );

    hub.clear_session_in_flight("native-first");
    r3_grok(&hub, "native-second");
    crate::discovery::invalidate_route_discovery_cache();
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "P1 pinned by direct send_now to native-first must deliver 0 writes to native-second"
        );
    }
    let refused = hub.session_queue("grok-spark");
    assert_eq!(refused.len(), 1);
    assert_eq!(
        refused[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        refused[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
    assert_eq!(refused[0].pinned_native_id.as_deref(), Some("native-first"));

    // Part B: Direct send_now to hosted alias "grok:spark" while route is still empty-ID at
    // admission time, then registers native-first right before dispatch (so admission saw
    // empty_id_placeholder == true and could not pre-pin, and dispatch sets
    // codex_evidence.observed_first_native = Some("native-first")). Post-dispatch pinning in
    // handle_post_session_prompt must pin queued P1 to "native-first" and block native-second.
    let tmp_b = private_dir();
    let hub_b = state(&tmp_b);
    r3_grok(&hub_b, "");
    hub_b.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let queued_b = post(&hub_b, "grok:spark", false, false);
    assert_eq!(queued_b["queued"], true, "{queued_b}");
    assert!(hub_b.session_queue("grok-spark")[0].empty_id_placeholder);
    hub_b.clear_session_in_flight("grok-spark");

    let hub_b_reg = hub_b.clone();
    api::before_next_prompt_dispatch(move || {
        // Confirm admission did NOT pre-pin P1 while route was still empty-ID.
        let mid = hub_b_reg.session_queue("grok-spark");
        assert_eq!(mid.len(), 1);
        assert!(mid[0].empty_id_placeholder && mid[0].pinned_native_id.is_none());
        r3_grok(&hub_b_reg, "native-first");
        crate::discovery::note_route_file_scan(hub_b_reg.route_files(), std::time::Instant::now());
    });
    {
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let sent_b = post(&hub_b, "grok:spark", true, false);
        assert_eq!(sent_b["delivered"], true, "{sent_b}");
        assert_eq!(sent_b["queued"], false, "{sent_b}");
        assert_eq!(api::direct_delivery_calls(), 1);
    }
    let after_b = hub_b.session_queue("grok-spark");
    assert_eq!(after_b.len(), 1);
    assert!(!after_b[0].empty_id_placeholder);
    assert!(after_b[0].pinned_native_session);
    assert_eq!(
        after_b[0].pinned_native_id.as_deref(),
        Some("native-first"),
        "post-dispatch observed_first_native in handle_post_session_prompt must pin queued P1"
    );

    hub_b.clear_session_in_flight("grok-spark");
    hub_b.clear_session_in_flight("native-first");
    r3_grok(&hub_b, "native-second");
    crate::discovery::invalidate_route_discovery_cache();
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub_b);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "P1 pinned via observed_first_native must deliver 0 writes to native-second"
        );
    }
    let refused_b = hub_b.session_queue("grok-spark");
    assert_eq!(
        refused_b[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        refused_b[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
}

#[test]
fn scope_766_post_dispatch_observed_first_native_pins_trailing_placeholder() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let p1 = post(&hub, "grok:spark", false, false);
    let p2 = post(&hub, "grok:spark", false, false);
    assert_eq!(p1["queued"], true, "{p1}");
    assert_eq!(p2["queued"], true, "{p2}");
    let initial = hub.session_queue("grok-spark");
    assert_eq!(initial.len(), 2);
    assert!(initial[0].empty_id_placeholder && initial[0].pinned_native_id.is_none());
    assert!(initial[1].empty_id_placeholder && initial[1].pinned_native_id.is_none());
    hub.clear_session_in_flight("grok-spark");

    // Leave saved_routes empty-ID when drain_ready_session_queues starts so pre-claim pinning
    // cannot run. Register native-first right after P1 is claimed so P1 dispatches as an
    // empty-ID placeholder, observes native-first (observed_first_native), succeeds, and is
    // removed from the queue while post-dispatch pinning pins trailing P2 to native-first.
    let hub_reg = hub.clone();
    api::before_next_prompt_dispatch(move || {
        // Confirm pre-claim pinning did NOT pin P2 while saved_routes was still empty-ID.
        let mid = hub_reg.session_queue("grok-spark");
        assert_eq!(mid.len(), 2);
        assert!(mid[1].empty_id_placeholder && mid[1].pinned_native_id.is_none());
        r3_grok(&hub_reg, "native-first");
        crate::discovery::note_route_file_scan(hub_reg.route_files(), std::time::Instant::now());
    });
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "P1 must succeed on the newly registered native-first session"
        );
    }
    let after_p1 = hub.session_queue("grok-spark");
    assert_eq!(
        after_p1.len(),
        1,
        "P1 must be removed after succeeding, leaving P2"
    );
    assert_eq!(after_p1[0].id, p2["prompt_id"].as_str().unwrap());
    assert!(
        !after_p1[0].empty_id_placeholder,
        "post-dispatch observed_first_native must clear empty_id_placeholder on P2"
    );
    assert!(after_p1[0].pinned_native_session);
    assert_eq!(
        after_p1[0].pinned_native_id.as_deref(),
        Some("native-first"),
        "post-dispatch observed_first_native must pin trailing P2 to native-first"
    );

    hub.clear_session_in_flight("grok-spark");
    hub.clear_session_in_flight("native-first");
    r3_grok(&hub, "native-second");
    crate::discovery::invalidate_route_discovery_cache();
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "P2 pinned via post-dispatch observed_first_native must deliver 0 writes to native-second"
        );
    }
    let refused_p2 = hub.session_queue("grok-spark");
    assert_eq!(refused_p2.len(), 1);
    assert_eq!(
        refused_p2[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        refused_p2[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
    assert_eq!(
        refused_p2[0].pinned_native_id.as_deref(),
        Some("native-first")
    );
}

#[test]
fn scope_766_direct_admission_refusal_rolls_back_placeholder_pin() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let p1 = post(&hub, "grok:spark", false, false);
    assert_eq!(p1["queued"], true, "{p1}");
    let assert_p1_unpinned = |context: &str| {
        let q = hub.session_queue("grok-spark");
        assert_eq!(q.len(), 1, "{context}");
        assert!(
            q[0].empty_id_placeholder,
            "{context}: P1 must remain empty_id_placeholder == true after admission refusal"
        );
        assert!(
            !q[0].pinned_native_session,
            "{context}: P1 must remain pinned_native_session == false after admission refusal"
        );
        assert_eq!(
            q[0].pinned_native_id, None,
            "{context}: P1 must remain pinned_native_id == None after admission refusal"
        );
    };
    assert_p1_unpinned("initial");

    // Register native-first while grok-spark remains busy/queued so non-force POST to
    // native-first enters the queue-admission pinning path in try_admit_direct_prompt.
    r3_grok(&hub, "native-first");
    crate::discovery::invalidate_route_discovery_cache();

    // Case A: Oversized prompt fails enqueue_direct_prompt with PromptTooLarge (413) and
    // rolls back the in-memory placeholder pin on P1.
    let oversized = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/native-first/prompt").with_json_body(&json!({
            "prompt": "x".repeat(crate::MAX_QUEUED_PROMPT_BYTES + 1),
            "send_now": false,
        })),
    );
    assert_eq!(oversized.status, 413, "{:?}", oversized.json_value());
    assert_eq!(
        oversized.json_value().unwrap()["refusal_reason"],
        "queued_prompt_too_large"
    );
    assert_p1_unpinned("after oversized prompt refusal");

    // Case B: Full native-first queue fails enqueue_direct_prompt with Full (409) and
    // rolls back the in-memory placeholder pin on P1.
    let filler_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let mut first_filler = String::new();
        for idx in 0..crate::MAX_SESSION_QUEUED_PROMPTS {
            let seq = guard.next_admission_seq();
            let item = guard.make_item(
                "native-first",
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("grok".into()),
                    empty_id_placeholder: false,
                    pinned_native_session: true,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("spark".into()),
                    prompt: format!("filler {idx}"),
                    effective_body: format!("filler {idx}"),
                    by: "owner".into(),
                    attachments: vec![],
                },
                seq,
            );
            if idx == 0 {
                first_filler = item.id.clone();
            }
            guard
                .queues
                .entry("native-first".into())
                .or_default()
                .push(item);
        }
        assert!(guard.checkpoint());
        first_filler
    };
    let full = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/native-first/prompt").with_json_body(&json!({
            "prompt": "blocked by full queue",
            "send_now": false,
        })),
    );
    assert_eq!(full.status, 409, "{:?}", full.json_value());
    assert_eq!(full.json_value().unwrap()["refusal_reason"], "queue_full");
    assert_p1_unpinned("after queue_full refusal");

    // Non-vacuous control: removing one filler lets the exact same POST succeed and pin P1.
    hub.remove_queued_prompt("native-first", &filler_id)
        .unwrap();
    let accepted = post(&hub, "native-first", false, false);
    assert_eq!(accepted["queued"], true, "{accepted}");
    let after_ok = hub.session_queue("grok-spark");
    assert_eq!(after_ok.len(), 1);
    assert!(!after_ok[0].empty_id_placeholder);
    assert!(after_ok[0].pinned_native_session);
    assert_eq!(
        after_ok[0].pinned_native_id.as_deref(),
        Some("native-first")
    );
}

#[test]
fn timing_766_replacement_after_placeholder_dispatch() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let p1 = post(&hub, "grok:spark", false, false);
    let p2 = post(&hub, "grok:spark", false, false);
    assert_eq!(p1["queued"], true, "{p1}");
    assert_eq!(p2["queued"], true, "{p2}");
    let initial = hub.session_queue("grok-spark");
    assert_eq!(initial.len(), 2);
    assert!(initial[0].empty_id_placeholder && initial[0].pinned_native_id.is_none());
    assert!(initial[1].empty_id_placeholder && initial[1].pinned_native_id.is_none());
    hub.clear_session_in_flight("grok-spark");

    // Leave saved_routes empty-ID when drain_ready_session_queues starts so pre-claim pinning
    // cannot run. Register native-first right after P1 is claimed so P1 dispatches as an
    // empty-ID placeholder, observes native-first (observed_first_native), succeeds, and is
    // removed from the queue while post-dispatch pinning pins trailing P2 to native-first.
    let hub_reg = hub.clone();
    api::before_next_prompt_dispatch(move || {
        // Confirm pre-claim pinning did NOT pin P2 while saved_routes was still empty-ID.
        let mid = hub_reg.session_queue("grok-spark");
        assert_eq!(mid.len(), 2);
        assert!(mid[1].empty_id_placeholder && mid[1].pinned_native_id.is_none());
        r3_grok(&hub_reg, "native-first");
        crate::discovery::note_route_file_scan(hub_reg.route_files(), std::time::Instant::now());
    });
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "P1 must succeed on the newly registered native-first session"
        );
    }
    let after_p1 = hub.session_queue("grok-spark");
    assert_eq!(
        after_p1.len(),
        1,
        "P1 must be removed after succeeding, leaving P2"
    );
    assert_eq!(after_p1[0].id, p2["prompt_id"].as_str().unwrap());
    assert!(
        !after_p1[0].empty_id_placeholder,
        "post-dispatch observed_first_native must clear empty_id_placeholder on P2"
    );
    assert!(after_p1[0].pinned_native_session);
    assert_eq!(
        after_p1[0].pinned_native_id.as_deref(),
        Some("native-first"),
        "post-dispatch observed_first_native must pin trailing P2 to native-first"
    );

    assert!(hub.has_in_flight_session("grok-spark") || hub.has_in_flight_session("native-first"));
    r3_grok(&hub, OTHER);
    crate::discovery::invalidate_route_discovery_cache();
    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    let next = post(&hub, OTHER, false, false);
    assert_eq!(next["queued"], false, "{next}");
    assert_eq!(api::direct_delivery_calls(), 1);
}

#[test]
fn timing_766_replacement_after_direct_send_now() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["delivered"], true, "{first}");
    assert!(hub.has_in_flight_session("grok-spark"));
    r3_grok(&hub, THREAD);
    let force = post(&hub, THREAD, true, false);
    assert_eq!(force["delivered"], true, "{force}");
    assert_eq!(api::direct_delivery_calls(), 2);
    r3_grok(&hub, OTHER);
    let b = post(&hub, OTHER, false, false);
    assert_eq!(b["queued"], false, "{b}");
    assert_eq!(api::direct_delivery_calls(), 3);
}

#[test]
fn timing_766_reused_placeholder_fifo() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["queued"], true, "{first}");
    assert!(hub.session_queue("grok-spark")[0].empty_id_placeholder);
    hub.clear_session_in_flight("grok-spark");

    // First concrete native session arrives and saved routes are marked fresh so
    // Attempt 1 runs against the saved "native-first" route (from_saved = true).
    r3_grok(&hub, "native-first");
    crate::discovery::note_route_file_scan(hub.route_files(), std::time::Instant::now());

    // Attempt 1 hits NotConnected while the route table swaps to "native-second".
    // Rescan sees "native-second", which must be refused immediately with SessionReplaced
    // and 0 writes because Attempt 1 already pinned "native-first".
    let hub_hook = hub.clone();
    api::refuse_next_prompt_push(move || {
        r3_grok(&hub_hook, "native-second");
    });
    let _stub = api::stub_queued_delivery_success();
    api::reset_queued_delivery_calls();
    api::drain_ready_session_queues(&hub);
    assert_eq!(
        api::queued_delivery_calls(),
        0,
        "rescan after NotConnected on native-first must NOT deliver to native-second"
    );
    let remaining = hub.session_queue("grok-spark");
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        remaining[0].delivery_state,
        crate::QueuedDeliveryState::Refused
    );
    assert_eq!(
        remaining[0].refusal_reason.as_deref(),
        Some("session_replaced")
    );
    assert!(!remaining[0].empty_id_placeholder);
    assert!(remaining[0].pinned_native_session);
    assert_eq!(
        remaining[0].pinned_native_id.as_deref(),
        Some("native-first")
    );
    let _direct = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();

    r3_grok(&hub, "");
    let old = post(&hub, "grok:spark", false, false);
    assert_eq!(old["queued"], true, "{old}");
    assert!(hub.session_queue("grok-spark")[1].empty_id_placeholder);
    r3_grok(&hub, OTHER);
    let newer = post(&hub, OTHER, false, false);
    assert_eq!(newer["queued"], true, "{newer}");
    assert_eq!(api::direct_delivery_calls(), 0);
    assert_eq!(
        hub.session_queue("grok-spark")[1]
            .pinned_native_id
            .as_deref(),
        Some(OTHER)
    );
    api::drain_ready_session_queues(&hub);
    assert_eq!(api::queued_delivery_calls(), 1);
}

#[test]
fn timing_766_teardown_does_not_drop_other_inflight_with_absent_route() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let spin = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
            "persona": "ada",
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "muse",
        })),
    );
    assert_eq!(spin.status, 200, "{}", String::from_utf8_lossy(&spin.body));
    let route_path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&route_path));
    table.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Muse {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:ada".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "muse-ada".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&route_path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    let first = post(&hub, "muse:lyra", false, false);
    assert_eq!(first["delivered"], true, "{first}");
    assert!(hub.has_in_flight_session("muse-ada"));
    assert!(hub.session_queue("muse-ada").is_empty());
    let mut absent = RouteTable::load(Some(&route_path));
    let lyra = absent.entries.remove("lyra").unwrap();
    absent.save(Some(&route_path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();
    assert!(hub.has_in_flight_session("muse-ada"));
    let torn = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse:ada/decommission")
            .with_json_body(&json!({"mode":"teardown"})),
    );
    assert_eq!(torn.status, 200, "{:?}", torn.json_value());
    let preserved = hub.has_in_flight_session("muse-ada");
    let mut after = RouteTable::load(Some(&route_path));
    after.entries.insert("lyra".into(), lyra);
    after.save(Some(&route_path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();
    let second = post(&hub, "muse:lyra", false, false);
    assert!(preserved);
    assert_eq!(second["queued"], true, "{second}");
    assert_eq!(api::direct_delivery_calls(), 1);
}

#[test]
fn timing_766_replacement_transcript_cannot_clear_pinned_placeholder_flight_after_send_now() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let write_idle_grok_transcript = |session_id: &str| {
        let dir = tmp
            .path()
            .join(".grok")
            .join("sessions")
            .join("workspace")
            .join(session_id);
        fs::create_dir_all(&dir).unwrap();
        let jsonl = [
            json!({
                "type": "user",
                "prompt_index": 0,
                "content": [{"type": "text", "text": "<user_query>\nquestion\n</user_query>"}]
            })
            .to_string(),
            json!({
                "type": "assistant",
                "content": "answer"
            })
            .to_string(),
        ]
        .join("\n");
        fs::write(dir.join("chat_history.jsonl"), jsonl).unwrap();
    };

    r3_grok(&hub, "");
    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    let first = post(&hub, "grok:spark", false, false);
    assert_eq!(first["delivered"], true, "{first}");
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter("grok-spark", Some("grok"))
            .expect("placeholder flight recorded on grok-spark");
        assert!(flight.origin.is_placeholder());
        assert_eq!(flight.origin.placeholder_first_native(), None);
    }

    // Direct send_now to THREAD must pin the placeholder flight to THREAD.
    r3_grok(&hub, THREAD);
    crate::discovery::invalidate_route_discovery_cache();
    let force = post(&hub, THREAD, true, false);
    assert_eq!(force["delivered"], true, "{force}");
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter("grok-spark", Some("grok"))
            .expect("placeholder flight preserved after send_now on THREAD");
        assert_eq!(flight.origin.placeholder_first_native(), Some(THREAD));
    }

    // Replacement session OTHER arrives with a real idle Grok transcript.
    r3_grok(&hub, OTHER);
    write_idle_grok_transcript(OTHER);
    crate::discovery::invalidate_route_discovery_cache();
    let observed_other =
        crate::discovery::read_session_transcript_observation_for_adapter_from_snapshot(
            OTHER,
            Some("grok"),
            &crate::discovery::DiscoveryStoreSnapshot::default(),
            hub.route_files(),
        );
    assert!(
        observed_other
            .as_deref()
            .is_some_and(|turns| !turns.is_empty() && !crate::is_transcript_busy(turns)),
        "fixture must observe a non-empty idle Grok transcript for OTHER: {observed_other:?}"
    );

    // Queue a prompt on OTHER (using OTHER's current transcript turns as the flight baseline so
    // POST queues rather than immediately clearing OTHER's flight) and then clear OTHER's flight
    // so drain_ready_session_queues runs full placeholder reconciliation against OTHER's idle
    // transcript, and also hit GET /queue for both grok:spark and OTHER.
    let observed_other_turns = observed_other.expect("idle Grok transcript for OTHER");
    hub.mark_session_in_flight_from_turns_for_adapter(OTHER, &observed_other_turns, Some("grok"));
    let queued_other = post(&hub, OTHER, false, false);
    assert_eq!(queued_other["queued"], true, "{queued_other}");
    hub.clear_session_in_flight(OTHER);
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
    }
    hub.clear_session_in_flight(OTHER);

    for path in [
        "/api/v1/sessions/grok:spark/queue".to_owned(),
        format!("/api/v1/sessions/{OTHER}/queue"),
    ] {
        let resp = handle_http_request(&hub, &extra_owner_req("GET", &path));
        assert_eq!(resp.status, 200, "{path}: {:?}", resp.json_value());
        assert_eq!(resp.json_value().unwrap()["is_busy"], false, "{path}");
    }

    // OTHER's idle transcript must NEVER clear the grok-spark flight pinned to THREAD.
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter("grok-spark", Some("grok"))
            .expect("OTHER's idle transcript must not clear grok-spark flight pinned to THREAD");
        assert_eq!(flight.origin.placeholder_first_native(), Some(THREAD));
    }

    // Non-vacuous control: THREAD's own completed idle transcript clears the pinned flight.
    write_idle_grok_transcript(THREAD);
    let observed_thread =
        crate::discovery::read_session_transcript_observation_for_adapter_from_snapshot(
            THREAD,
            Some("grok"),
            &crate::discovery::DiscoveryStoreSnapshot::default(),
            hub.route_files(),
        )
        .expect("idle Grok transcript for THREAD");
    assert!(!hub.reconcile_placeholder_flight_for_adapter(
        "grok-spark",
        THREAD,
        Some(&observed_thread),
        Some("grok"),
    ));
    assert!(!hub.has_in_flight_session("grok-spark"));
}

#[test]
fn timing_766_remodel_and_reset_preserve_foreign_concrete_flight_with_absent_route() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let spin = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
            "persona": "ada",
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "muse",
        })),
    );
    assert_eq!(spin.status, 200, "{}", String::from_utf8_lossy(&spin.body));
    let route_path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&route_path));
    table.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Muse {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:ada".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "muse-ada".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&route_path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    let first = post(&hub, "muse:lyra", false, false);
    assert_eq!(first["delivered"], true, "{first}");
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter("muse-ada", Some("muse"))
            .expect("concrete flight recorded for muse:lyra on muse-ada");
        assert!(flight.origin.is_concrete());
        assert_eq!(flight.origin.owner_persona(), Some("lyra"));
    }
    assert!(hub.session_queue("muse-ada").is_empty());

    // Remove lyra's route completely while leaving lyra's concrete flight on "muse-ada".
    let mut absent = RouteTable::load(Some(&route_path));
    let lyra = absent.entries.remove("lyra").unwrap();
    absent.save(Some(&route_path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    // Reset queue-clear for muse:ada (even when "muse-ada" is explicitly in the reset key set)
    // must preserve lyra's concrete flight on "muse-ada" with lyra's route absent.
    let reset_keys = std::collections::BTreeSet::from([THREAD, "muse:ada", "ada", "muse-ada"]);
    api::clear_reset_queue_state_for_test(&hub, &reset_keys, Some("muse"), Some("ada")).unwrap();
    assert!(
        hub.has_in_flight_session("muse-ada"),
        "reset queue clear for muse:ada must preserve lyra's concrete flight on muse-ada even with absent route"
    );

    // Remodel execute of muse:ada -> grok invokes clear_placeholder_prompt_queues_for_owner
    // and must also preserve lyra's concrete flight on "muse-ada" with lyra's route absent.
    let remodel_resp = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse%3Aada/remodel")
            .with_json_body(&json!({"vendor": "grok"})),
    );
    assert_eq!(
        remodel_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&remodel_resp.body)
    );
    let remodel_body = remodel_resp.json_value().unwrap();
    assert_eq!(remodel_body["mode"], "execute", "{remodel_body}");
    assert_eq!(remodel_body["vendor"], "grok", "{remodel_body}");
    assert!(
        hub.has_in_flight_session("muse-ada"),
        "remodel of muse:ada must preserve lyra's concrete flight on muse-ada with absent route"
    );

    // Restoring lyra's route and posting again with unchanged transcript must still queue.
    let mut after = RouteTable::load(Some(&route_path));
    after.entries.insert("lyra".into(), lyra);
    after.save(Some(&route_path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();
    let second = post(&hub, "muse:lyra", false, false);
    assert_eq!(second["queued"], true, "{second}");
    assert_eq!(api::direct_delivery_calls(), 1);

    // Part B: Full HTTP POST /api/v1/sessions/{THREAD}/clear on claude:ada when claude:lyra has
    // a concrete flight on bare-persona-spelled native ID "ada" and lyra's route is absent must
    // preserve lyra's concrete flight on "ada".
    let tmp_c = private_dir();
    let hub_c = state(&tmp_c);
    let route_path_c = hub_c.route_files().primary();
    let mut table_c = RouteTable::default();
    table_c.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Claude {
            pid: std::process::id(),
            session_id: THREAD.into(),
            socket_path: tmp_c.path().join("ada.sock"),
            key_path: None,
        },
        stamp::now(),
        Some("claude:ada".into()),
        None,
        false,
    );
    table_c.save(Some(&route_path_c)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();
    hub_c.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "ada",
        Some(&[]),
        Some("claude"),
        crate::FlightOrigin::concrete(Some("lyra".into())),
    );
    assert!(hub_c.session_queue("ada").is_empty());

    api::stub_next_reset_dispatch_ok();
    let clear_resp = handle_http_request(
        &hub_c,
        &extra_owner_req("POST", &format!("/api/v1/sessions/{THREAD}/clear"))
            .with_json_body(&json!({"mode": "clear"})),
    );
    assert_eq!(clear_resp.status, 200, "{:?}", clear_resp.json_value());
    assert!(
        hub_c
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .get_for_adapter("ada", Some("claude"))
            .is_some(),
        "HTTP /clear of claude:ada must preserve claude:lyra's concrete flight on `ada` even with absent route"
    );
}

#[test]
fn timing_766_concrete_pinned_row_and_recovered_row_do_not_deadlock_other_destination() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let route_path = hub.route_files().primary();

    // Register grok:lyra with a concrete native ID literally named "grok-spark", while grok:spark
    // starts on an empty-ID placeholder route.
    let set_routes = |spark_id: &str, include_lyra: bool| {
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "spark",
            VendorRoute::Grok {
                session_id: spark_id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("grok:spark".into()),
            None,
            false,
        );
        if include_lyra {
            table.upsert_explicit_with_meta(
                "lyra",
                VendorRoute::Grok {
                    session_id: "grok-spark".into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: None,
                    tmux_pane: None,
                },
                stamp::now(),
                Some("grok:lyra".into()),
                None,
                false,
            );
        }
        table.save(Some(&route_path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    // 1) grok:lyra is live on a concrete native ID literally named "grok-spark", is busy, and
    //    queues a concrete row directly on "grok-spark" (pinned_native_session=true,
    //    pinned_native_id=None).
    {
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "lyra",
            VendorRoute::Grok {
                session_id: "grok-spark".into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("grok:lyra".into()),
            None,
            false,
        );
        table.save(Some(&route_path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    }
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "grok-spark",
        Some(&[]),
        Some("grok"),
        crate::FlightOrigin::concrete(Some("lyra".into())),
    );
    let lyra_queued = post(&hub, "grok:lyra", false, false);
    assert_eq!(lyra_queued["queued"], true, "{lyra_queued}");
    let lyra_id = lyra_queued["prompt_id"].as_str().unwrap().to_owned();

    // 2) While lyra's route is temporarily absent, grok:spark runs on an empty-ID placeholder
    //    route ("grok-spark") and queues two rows before the earlier row becomes a recovered
    //    refused row pinned to "native-first" and the newer row pins to OTHER.
    set_routes("", false);
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "grok-spark",
        Some(&[]),
        Some("grok"),
        crate::FlightOrigin::placeholder(Some("spark".into())),
    );
    let spark_recovered = post(&hub, "grok:spark", false, false);
    assert_eq!(spark_recovered["queued"], true, "{spark_recovered}");
    let recovered_id = spark_recovered["prompt_id"].as_str().unwrap().to_owned();

    let spark_other = post(&hub, "grok:spark", false, false);
    assert_eq!(spark_other["queued"], true, "{spark_other}");
    let other_id = spark_other["prompt_id"].as_str().unwrap().to_owned();
    hub.clear_session_in_flight_for_adapter_in_lane(
        "grok-spark",
        Some("grok"),
        crate::FlightLane::Placeholder,
        Some("spark"),
        false,
    );
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let row = guard
            .queues
            .get_mut("grok-spark")
            .unwrap()
            .iter_mut()
            .find(|r| r.id == recovered_id)
            .unwrap();
        row.empty_id_placeholder = false;
        row.pinned_native_session = true;
        row.pinned_native_id = Some("native-first".into());
        row.delivery_state = crate::QueuedDeliveryState::Refused;
        row.refusal_reason = Some("session_replaced".into());
        row.admitted_current = false;
        assert!(guard.checkpoint());
    }

    // 3) Now grok:spark has concrete native ID OTHER and grok:lyra is live on "grok-spark".
    set_routes(OTHER, true);
    assert!(hub.pin_matching_placeholders_to_native_session(Some("grok"), Some("spark"), OTHER));

    let before = hub.session_queue("grok-spark");
    assert_eq!(before.len(), 3);
    assert_eq!(before[0].id, lyra_id);
    assert!(before[0].pinned_native_session && before[0].pinned_native_id.is_none());
    assert_eq!(before[1].id, recovered_id);
    assert!(before[1].is_recovered());
    assert_eq!(before[1].pinned_native_id.as_deref(), Some("native-first"));
    assert_eq!(before[2].id, other_id);
    assert_eq!(before[2].pinned_native_id.as_deref(), Some(OTHER));

    // Draining must deliver grok:spark's OTHER row despite grok:lyra's busy concrete row at [0]
    // and the recovered "native-first" row at [1] on the same physical key "grok-spark".
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "grok:spark's OTHER row must drain past grok:lyra's concrete row and recovered native-first row"
        );
    }
    let after_other = hub.session_queue("grok-spark");
    assert_eq!(after_other.len(), 2);
    assert_eq!(after_other[0].id, lyra_id);
    assert_eq!(after_other[1].id, recovered_id);

    // Same-key concrete test: move the recovered "native-first" row ahead of grok:lyra's pending
    // concrete row on "grok-spark", clear grok:lyra's flight, and verify grok:lyra STILL drains
    // on key == canonical == "grok-spark" and is NOT deadlocked or fenced by the recovered row.
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let queue = guard.queues.get_mut("grok-spark").unwrap();
        queue.swap(0, 1);
        assert!(guard.checkpoint());
    }
    hub.clear_session_in_flight("grok-spark");
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "grok:lyra's concrete row on same-key `grok-spark` must drain past recovered native-first row"
        );
    }
    let after_lyra = hub.session_queue("grok-spark");
    assert_eq!(after_lyra.len(), 1);
    assert_eq!(after_lyra[0].id, recovered_id);

    // With only the recovered "native-first" row left on "grok-spark", direct POST to grok:lyra
    // (confirmed concrete native ID "grok-spark") dispatches immediately without being fenced or
    // queued behind "native-first".
    hub.clear_session_in_flight("grok-spark");
    {
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let direct = post(&hub, "grok:lyra", false, false);
        assert_eq!(direct["queued"], false, "{direct}");
        assert_eq!(direct["delivered"], true, "{direct}");
        assert_eq!(api::direct_delivery_calls(), 1);
    }
}

#[test]
fn timing_766_concrete_flight_on_non_canonical_key_does_not_deadlock_replacement() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    r3_grok(&hub, "");

    // Queue a grok:spark placeholder on "grok-spark", then move spark to concrete replacement OTHER
    // and pin the row to OTHER.
    hub.mark_session_in_flight_from_turns_for_adapter("grok-spark", &[], Some("grok"));
    let queued = post(&hub, "grok:spark", false, false);
    assert_eq!(queued["queued"], true, "{queued}");
    let prompt_id = queued["prompt_id"].as_str().unwrap().to_owned();
    hub.clear_session_in_flight("grok-spark");

    r3_grok(&hub, OTHER);
    crate::discovery::invalidate_route_discovery_cache();
    assert!(hub.pin_matching_placeholders_to_native_session(Some("grok"), Some("spark"), OTHER));

    // Seed a Concrete flight on non-canonical key "grok-spark" (even with matching owner_persona
    // "spark"!). Because FlightOrigin::Concrete.placeholder_first_native() is None, non-canonical
    // checks must NOT treat it as an unpinned placeholder flight for OTHER.
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "grok-spark",
        Some(&[]),
        Some("grok"),
        crate::FlightOrigin::concrete(Some("spark".into())),
    );

    // 1) Drain/claim for OTHER's row stored on "grok-spark" must NOT be blocked by the Concrete
    //    flight on "grok-spark".
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "Concrete flight on non-canonical `grok-spark` must not block claiming OTHER's row `{prompt_id}`"
        );
    }
    assert!(hub.session_queue("grok-spark").is_empty());
    hub.clear_session_in_flight(OTHER);

    // 2) Direct admission to OTHER with "grok-spark" passed as raw/sibling key must Dispatch
    //    immediately (not Queue behind the Concrete flight on "grok-spark").
    let decision = hub.admit_direct_prompt_with_codex_alias(
        OTHER,
        "grok-spark",
        None,
        &["grok-spark"],
        Some("grok"),
        false,
        true,
        false,
        crate::DirectPromptActivity::Idle,
        crate::DirectPromptInput {
            queue_target: None,
            claude_terminal: false,
            claude_binding: None,
            intended_vendor: Some("grok".into()),
            empty_id_placeholder: false,
            pinned_native_session: true,
            intended_codex_thread_id: None,
            codex_registration: None,
            persona: Some("spark".into()),
            prompt: "direct replacement".into(),
            effective_body: "direct replacement".into(),
            by: "owner".into(),
            attachments: vec![],
        },
    );
    match decision {
        crate::DirectPromptDecision::Dispatch(claim) => claim.finish(),
        _ => panic!(
            "Concrete flight on non-canonical `grok-spark` must not block direct admission to OTHER"
        ),
    }

    // 3) Non-vacuous control: a Concrete flight on codex_legacy (`codex-thread-{THREAD}`) STILL
    //    blocks direct admission for Codex THREAD.
    install_route(&hub, THREAD, Uuid::now_v7());
    let legacy = format!("codex-thread-{THREAD}");
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        &legacy,
        Some(&[]),
        Some("codex"),
        crate::FlightOrigin::concrete(Some("seat".into())),
    );
    let codex_reg = capture(hub.route_files(), Some(THREAD))
        .unwrap()
        .map(Arc::new);
    let codex_decision = hub.admit_direct_prompt_with_codex_alias(
        THREAD,
        THREAD,
        Some(&legacy),
        &[],
        Some("codex"),
        false,
        true,
        false,
        crate::DirectPromptActivity::Idle,
        crate::DirectPromptInput {
            queue_target: None,
            claude_terminal: false,
            claude_binding: None,
            intended_vendor: Some("codex".into()),
            empty_id_placeholder: false,
            pinned_native_session: true,
            intended_codex_thread_id: Some(THREAD.into()),
            codex_registration: codex_reg,
            persona: Some("seat".into()),
            prompt: "must queue behind codex legacy concrete flight".into(),
            effective_body: "must queue behind codex legacy concrete flight".into(),
            by: "owner".into(),
            attachments: vec![],
        },
    );
    assert!(
        matches!(codex_decision, crate::DirectPromptDecision::Queued(..)),
        "Concrete flight on codex_legacy must still block admission for THREAD"
    );
}

#[test]
fn timing_766_overlapping_dispatch_preserves_concrete_origin_and_first_native_pin() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);

    // 1) mark_observed_prompt_dispatch fallthrough + early-return branches:
    //    Concrete(lyra) must never be downgraded to Placeholder(spark) or stolen by Concrete(spark).
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "muse-ada",
        Some(&[]),
        Some("muse"),
        crate::FlightOrigin::concrete(Some("lyra".into())),
    );
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "muse-ada",
        Some(&[]),
        Some("muse"),
        crate::FlightOrigin::placeholder(Some("spark".into())),
    );
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "muse-ada",
        Some(&[]),
        Some("muse"),
        crate::FlightOrigin::concrete(Some("ada".into())),
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter("muse-ada", Some("muse"))
            .unwrap();
        assert!(flight.origin.is_concrete());
        assert_eq!(flight.origin.owner_persona(), Some("lyra"));
    }

    // 2) Placeholder with first_native pin overlapped by Unspecified or an unwind must preserve
    //    its existing first_native pin on "grok-spark", whereas a fresh unpinned Placeholder
    //    dispatch promotes THREAD to `(THREAD, Some("grok"))` as Concrete and tracks the fresh
    //    unpinned Placeholder on "grok-spark". Overlapping with Concrete must still upgrade.
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "grok-spark",
        Some(&[]),
        Some("grok"),
        crate::FlightOrigin::placeholder(Some("spark".into())),
    );
    assert!(hub.pin_matching_placeholders_to_native_session(Some("grok"), Some("spark"), THREAD));
    // Overlapping Unspecified dispatch preserves first_native == Some(THREAD) on "grok-spark":
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "grok-spark",
        Some(&[]),
        Some("grok"),
        crate::FlightOrigin::unspecified(),
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter("grok-spark", Some("grok"))
            .unwrap();
        assert!(flight.origin.is_placeholder());
        assert_eq!(flight.origin.owner_persona(), Some("spark"));
        assert_eq!(flight.origin.placeholder_first_native(), Some(THREAD));
        assert!(
            guard
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .is_none()
        );
    }
    // Overlapping SessionDispatchGuard::drop unwind with an unpinned Placeholder guard must also
    // preserve first_native == Some(THREAD):
    {
        let decision = hub.admit_direct_prompt_with_codex_alias(
            "grok-spark",
            "grok:spark",
            None,
            &[],
            Some("grok"),
            false,
            false,
            true,
            crate::DirectPromptActivity::Idle,
            crate::DirectPromptInput {
                queue_target: None,
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: Some("grok".into()),
                empty_id_placeholder: true,
                pinned_native_session: false,
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: Some("spark".into()),
                prompt: "unwind placeholder".into(),
                effective_body: "unwind placeholder".into(),
                by: "owner".into(),
                attachments: vec![],
            },
        );
        let crate::DirectPromptDecision::Dispatch(claim) = decision else {
            panic!("force send_now must dispatch");
        };
        drop(claim);
    }
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter("grok-spark", Some("grok"))
            .unwrap();
        assert!(flight.origin.is_placeholder());
        assert_eq!(flight.origin.placeholder_first_native(), Some(THREAD));
        assert!(
            guard
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .is_none()
        );
    }
    // Fresh unpinned Placeholder dispatch promotes THREAD to `(THREAD, Some("grok"))` as Concrete
    // (preserving uncertainty from the unwound flight) while tracking the fresh unpinned
    // Placeholder on "grok-spark":
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "grok-spark",
        Some(&[]),
        Some("grok"),
        crate::FlightOrigin::placeholder(Some("spark".into())),
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let promoted = guard
            .in_flight
            .get_for_adapter(THREAD, Some("grok"))
            .expect("pinned placeholder flight must be promoted onto THREAD");
        assert!(promoted.origin.is_concrete());
        assert_eq!(promoted.origin.owner_persona(), Some("spark"));
        assert!(promoted.require_observed_completion);
        assert!(promoted.direct_unconfirmed.is_some());
        let fresh = guard
            .in_flight
            .get_for_adapter("grok-spark", Some("grok"))
            .expect("fresh placeholder flight must remain on grok-spark");
        assert!(fresh.origin.is_placeholder());
        assert_eq!(fresh.origin.owner_persona(), Some("spark"));
        assert_eq!(fresh.origin.placeholder_first_native(), None);
        assert!(!fresh.require_observed_completion);
        assert!(fresh.direct_unconfirmed.is_none());
    }
    hub.clear_session_in_flight(THREAD);
    // Overlapping Concrete dispatch upgrades Placeholder -> Concrete(lyra), and a subsequent
    // Placeholder unwind cannot downgrade Concrete(lyra):
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "grok-spark",
        Some(&[]),
        Some("grok"),
        crate::FlightOrigin::concrete(Some("lyra".into())),
    );
    {
        let decision = hub.admit_direct_prompt_with_codex_alias(
            "grok-spark",
            "grok:spark",
            None,
            &[],
            Some("grok"),
            false,
            false,
            true,
            crate::DirectPromptActivity::Idle,
            crate::DirectPromptInput {
                queue_target: None,
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: Some("grok".into()),
                empty_id_placeholder: true,
                pinned_native_session: false,
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: Some("spark".into()),
                prompt: "unwind cannot downgrade concrete".into(),
                effective_body: "unwind cannot downgrade concrete".into(),
                by: "owner".into(),
                attachments: vec![],
            },
        );
        let crate::DirectPromptDecision::Dispatch(claim) = decision else {
            panic!("force send_now must dispatch");
        };
        drop(claim);
    }
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter("grok-spark", Some("grok"))
            .unwrap();
        assert!(flight.origin.is_concrete());
        assert_eq!(flight.origin.owner_persona(), Some("lyra"));
    }

    // 3) CodexUnconfirmed + mark_codex_prompt_in_flight_with_origin (both early-return and
    //    insert_exact paths) must preserve Concrete and existing owner persona:
    hub.mark_codex_dispatch_unconfirmed_with_origin(
        THREAD,
        crate::UnconfirmedOrigin::Direct,
        crate::FlightOrigin::placeholder(Some("seat".into())),
    );
    hub.mark_codex_prompt_in_flight_with_origin(
        THREAD,
        crate::prompt_completion::Completion::queued(None, "concrete override", None),
        crate::FlightOrigin::concrete(Some("lyra".into())),
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter(THREAD, Some("codex"))
            .unwrap();
        assert!(flight.origin.is_concrete());
        assert_eq!(flight.origin.owner_persona(), Some("lyra"));
    }
    // Overlapping Codex queued completion followed by steer (early return) and queued (insert_exact)
    // with None persona must preserve Concrete(lyra):
    hub.clear_session_in_flight(THREAD);
    hub.mark_codex_prompt_in_flight_with_origin(
        THREAD,
        crate::prompt_completion::Completion::queued(None, "first", None),
        crate::FlightOrigin::concrete(Some("lyra".into())),
    );
    hub.mark_codex_prompt_in_flight_with_origin(
        THREAD,
        crate::prompt_completion::Completion::steered(None, "turn-1".into()),
        crate::FlightOrigin::concrete(Some("other".into())),
    );
    hub.mark_codex_prompt_in_flight_with_origin(
        THREAD,
        crate::prompt_completion::Completion::queued(None, "second", None),
        crate::FlightOrigin::placeholder(Some("other".into())),
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter(THREAD, Some("codex"))
            .unwrap();
        assert!(flight.origin.is_concrete());
        assert_eq!(flight.origin.owner_persona(), Some("lyra"));
    }
}

#[test]
fn timing_766_absent_route_teardown_and_reset_preserve_foreign_concrete_flight_model_override() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let spin = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
            "persona": "ada",
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "muse",
        })),
    );
    assert_eq!(spin.status, 200, "{}", String::from_utf8_lossy(&spin.body));

    // Start muse:ada on THREAD and muse:lyra on concrete native ID "muse-ada", dispatch to
    // muse:lyra so a Concrete flight exists on "muse-ada" with an empty queue, set Lyra's model
    // override on "muse-ada", then remove Lyra's route and switch muse:ada to empty-ID so Ada's
    // teardown/remodel key sets explicitly include "muse-ada".
    let route_path = hub.route_files().primary();
    let mut table = RouteTable::load(Some(&route_path));
    table.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Muse {
            session_id: THREAD.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:ada".into()),
        None,
        false,
    );
    table.upsert_explicit_with_meta(
        "lyra",
        VendorRoute::Muse {
            session_id: "muse-ada".into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:lyra".into()),
        None,
        false,
    );
    table.save(Some(&route_path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    // Record a Concrete flight for muse:lyra on "muse-ada" with an empty queue, set a model
    // override on "muse-ada", remove Lyra's route, and give muse:ada an empty-ID route.
    extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
    {
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        let first = post(&hub, "muse:lyra", false, false);
        assert_eq!(first["delivered"], true, "{first}");
    }
    assert!(hub.session_queue("muse-ada").is_empty());
    hub.set_session_model_override(
        "muse-ada",
        crate::session_actions::ModelOverride::new("lyra-pinned-model".into(), None),
    );
    let mut absent = RouteTable::load(Some(&route_path));
    absent.entries.remove("lyra").unwrap();
    absent.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Muse {
            session_id: String::new(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:ada".into()),
        None,
        false,
    );
    absent.save(Some(&route_path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    // 1) Reset queue clear for muse:ada including "muse-ada" must preserve Lyra's model override.
    let reset_keys = std::collections::BTreeSet::from(["muse:ada", "ada", "muse-ada"]);
    api::clear_reset_queue_state_for_test(&hub, &reset_keys, Some("muse"), Some("ada")).unwrap();
    assert_eq!(
        hub.session_model_override("muse-ada").map(|o| o.model),
        Some("lyra-pinned-model".to_owned()),
        "reset for muse:ada must preserve Lyra's model override when Lyra's concrete flight exists"
    );

    // 2) Teardown of muse:ada (whose teardown key set includes "muse-ada") must preserve Lyra's
    //    model override and concrete flight on "muse-ada".
    let torn = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse:ada/decommission")
            .with_json_body(&json!({"mode": "teardown"})),
    );
    assert_eq!(torn.status, 200, "{:?}", torn.json_value());
    assert!(hub.has_in_flight_session("muse-ada"));
    assert_eq!(
        hub.session_model_override("muse-ada").map(|o| o.model),
        Some("lyra-pinned-model".to_owned()),
        "teardown for muse:ada must preserve Lyra's model override when Lyra's concrete flight exists"
    );

    // 3) Re-spin muse:ada (empty-ID) and remodel execute muse:ada -> grok: must ALSO preserve
    //    Lyra's model override on "muse-ada".
    let respin = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/spin-up").with_json_body(&json!({
            "persona": "ada",
            "project": "FerroLoop",
            "role": "assistant",
            "vendor": "muse",
        })),
    );
    assert_eq!(
        respin.status,
        200,
        "{}",
        String::from_utf8_lossy(&respin.body)
    );
    let mut table2 = RouteTable::load(Some(&route_path));
    table2.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Muse {
            session_id: String::new(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:ada".into()),
        None,
        false,
    );
    table2.save(Some(&route_path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();
    let remodel = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse%3Aada/remodel")
            .with_json_body(&json!({"vendor": "grok"})),
    );
    assert_eq!(
        remodel.status,
        200,
        "{}",
        String::from_utf8_lossy(&remodel.body)
    );
    assert_eq!(
        hub.session_model_override("muse-ada").map(|o| o.model),
        Some("lyra-pinned-model".to_owned()),
        "remodel for muse:ada must preserve Lyra's model override when Lyra's concrete flight exists"
    );

    // 4) Non-vacuous control: once Lyra's concrete flight is gone, Ada's reset clears "muse-ada".
    hub.clear_session_in_flight("muse-ada");
    api::clear_reset_queue_state_for_test(&hub, &reset_keys, Some("muse"), Some("ada")).unwrap();
    assert!(
        hub.session_model_override("muse-ada").is_none(),
        "without foreign flight/queue/route, reset must clear the model override"
    );
}

#[test]
fn timing_766_compact_on_empty_id_route_records_placeholder_flight() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);

    // Fake tmux binary that cleanly accepts display-message / list-panes / buffer / send-keys
    // / capture-pane so bulk compact dispatches `/compact` to the empty-ID Grok route.
    let tmux_pasted_flag = tmp.path().join("tmux.pasted");
    let tmux_bin = tmp.path().join("fake-tmux.sh");
    fs::write(
        &tmux_bin,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"display-message\" ] || [ \"$1\" = \"list-panes\" ]; then\n  echo \"%9\"\nelif [ \"$1\" = \"load-buffer\" ]; then\n  cat > /dev/null\nelif [ \"$1\" = \"paste-buffer\" ]; then\n  touch \"{}\"\nelif [ \"$1\" = \"send-keys\" ]; then\n  rm -f \"{}\"\nelif [ \"$1\" = \"capture-pane\" ]; then\n  if [ -f \"{}\" ]; then echo \"[Pasted Content 8 chars]\"; fi\nfi\n",
            tmux_pasted_flag.display(),
            tmux_pasted_flag.display(),
            tmux_pasted_flag.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&tmux_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let _tmux = RestoreEnv::set("FL_WIRE_TMUX_BIN", &tmux_bin);

    let set_grok_tmux_route = |session_id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "spark",
            VendorRoute::Grok {
                session_id: session_id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some("spark:grok".into()),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some("grok:spark".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    // 1) Compact on an empty-ID route records a Placeholder flight on "grok-spark".
    set_grok_tmux_route("");
    let compact_empty = CompactEntry::Bulk.call(&hub);
    assert_eq!(compact_empty["succeeded"], 1, "{compact_empty}");
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let flight = guard
            .in_flight
            .get_for_adapter("grok-spark", Some("grok"))
            .expect("compact on empty-ID route must record flight on grok-spark");
        assert!(
            flight.origin.is_placeholder(),
            "compact on empty-ID route must record FlightOrigin::Placeholder, got {:?}",
            flight.origin
        );
        assert_eq!(flight.origin.owner_persona(), Some("spark"));
        assert_eq!(flight.origin.placeholder_first_native(), None);
    }

    // 2) First concrete native ID arrives with an idle Grok transcript -> reconciles & clears
    //    the placeholder flight cleanly.
    set_grok_tmux_route(THREAD);
    let grok_dir = tmp
        .path()
        .join(".grok")
        .join("sessions")
        .join("workspace")
        .join(THREAD);
    fs::create_dir_all(&grok_dir).unwrap();
    let jsonl = [
        json!({
            "type": "user",
            "prompt_index": 0,
            "content": [{"type": "text", "text": "<user_query>\ncompact\n</user_query>"}]
        })
        .to_string(),
        json!({"type": "assistant", "content": "compacted"}).to_string(),
    ]
    .join("\n");
    fs::write(grok_dir.join("chat_history.jsonl"), jsonl).unwrap();
    let queue_resp = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/grok:spark/queue"),
    );
    assert_eq!(queue_resp.status, 200, "{:?}", queue_resp.json_value());
    assert_eq!(
        queue_resp.json_value().unwrap()["is_busy"],
        false,
        "placeholder compact flight must reconcile and clear when first concrete native ID completes"
    );
    assert!(!hub.has_in_flight_session("grok-spark"));

    // 3) Re-run compact on empty-ID route -> teardown's placeholder sweep clears it.
    set_grok_tmux_route("");
    let compact_again = CompactEntry::Bulk.call(&hub);
    assert_eq!(compact_again["succeeded"], 1, "{compact_again}");
    assert!(hub.has_in_flight_session("grok-spark"));
    hub.clear_placeholder_prompt_queues_for_owner("grok", "spark", true);
    assert!(
        !hub.has_in_flight_session("grok-spark"),
        "placeholder flight from empty-ID compact must clear on teardown sweep"
    );

    // 4) Non-vacuous control: compacting on a concrete route records a Concrete flight on the
    //    observed concrete native ID (THREAD), not on "grok-spark".
    set_grok_tmux_route(THREAD);
    let compact_concrete = CompactEntry::Bulk.call(&hub);
    assert_eq!(compact_concrete["succeeded"], 1, "{compact_concrete}");
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_for_adapter("grok-spark", Some("grok"))
                .is_none()
        );
        let flight = guard
            .in_flight
            .get_for_adapter(THREAD, Some("grok"))
            .expect("compact on concrete route must record flight on THREAD");
        assert!(flight.origin.is_concrete());
        assert_eq!(flight.origin.owner_persona(), Some("spark"));
    }
}

#[test]
fn reuse_766_overlap_after_new_empty_registration() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for (prior, send_now) in [(false, true), (true, false), (true, true)] {
        let tmp = private_dir();
        let hub = state(&tmp);
        let register = |id: &str| {
            r3_grok(&hub, id);
            crate::discovery::invalidate_route_discovery_cache();
        };
        let show_pin = || {
            let guard = hub.prompt_queues.lock().unwrap();
            let flight = guard.in_flight.get_for_adapter("grok-spark", Some("grok"));
            eprintln!(
                "placeholder pin={:?}",
                flight.map(|x| x.origin.placeholder_first_native())
            );
        };
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        register("");
        eprintln!("prior={prior}, send_now={send_now}");
        if prior {
            let first = post(&hub, "grok:spark", false, false);
            assert_eq!(first["delivered"], true, "{first}");
            register(THREAD);
            let a = handle_http_request(
                &hub,
                &extra_owner_req("GET", "/api/v1/sessions/grok:spark/queue"),
            );
            assert_eq!(a.status, 200);
            eprintln!("A {} {:?}", THREAD, a.json_value());
            assert_eq!(a.json_value().unwrap()["is_busy"], true);
            show_pin();
        }
        register("");
        let second = post(&hub, "grok:spark", send_now, false);
        eprintln!("new empty send_now={send_now} {second}");
        show_pin();
        if second["delivered"] != true {
            assert!(!send_now && second["queued"] == true);
            continue;
        }
        let expected = if prior { 2 } else { 1 };
        assert_eq!(api::direct_delivery_calls(), expected);
        register(OTHER);
        let third = post(&hub, OTHER, false, false);
        eprintln!("B {} ordinary {third}", OTHER);
        show_pin();
        assert_eq!(
            api::direct_delivery_calls(),
            expected,
            "no further writes until B completes"
        );
        assert_eq!(third["queued"], true);
    }
}

#[test]
fn reuse_766_promoted_a_and_fresh_b_transcripts_stay_independent() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let write_idle_grok_transcript = |home: &Path, session_id: &str| {
        let dir = home
            .join(".grok")
            .join("sessions")
            .join("workspace")
            .join(session_id);
        fs::create_dir_all(&dir).unwrap();
        let jsonl = [
            json!({
                "type": "user",
                "prompt_index": 0,
                "content": [{"type": "text", "text": "<user_query>\nquestion\n</user_query>"}]
            })
            .to_string(),
            json!({
                "type": "assistant",
                "content": "answer"
            })
            .to_string(),
        ]
        .join("\n");
        fs::write(dir.join("chat_history.jsonl"), jsonl).unwrap();
    };
    let setup_promoted_a_and_queued_b = |tmp: &TempDir| -> HubState {
        let hub = state(tmp);
        let register = |id: &str| {
            r3_grok(&hub, id);
            crate::discovery::invalidate_route_discovery_cache();
        };
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();

        register("");
        let first = post(&hub, "grok:spark", false, false);
        assert_eq!(first["delivered"], true, "{first}");

        register(THREAD);
        let a_get = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/grok:spark/queue"),
        );
        assert_eq!(a_get.status, 200);
        assert_eq!(a_get.json_value().unwrap()["is_busy"], true);

        register("");
        let second = post(&hub, "grok:spark", true, false);
        assert_eq!(second["delivered"], true, "{second}");
        assert_eq!(api::direct_delivery_calls(), 2);

        // (a) A's flight is preserved at (THREAD, Some("grok")) as Concrete while
        //     ("grok-spark", Some("grok")) holds a fresh unpinned Placeholder.
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let promoted = guard
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .expect("A's flight must be promoted to (THREAD, Some(\"grok\"))");
            assert!(promoted.origin.is_concrete());
            assert_eq!(promoted.origin.owner_persona(), Some("spark"));

            let fresh = guard
                .in_flight
                .get_for_adapter("grok-spark", Some("grok"))
                .expect("fresh placeholder flight must stay on grok-spark");
            assert!(fresh.origin.is_placeholder());
            assert_eq!(fresh.origin.owner_persona(), Some("spark"));
            assert_eq!(fresh.origin.placeholder_first_native(), None);
        }

        // Register B (OTHER) and verify ordinary POST /B queues behind B's fresh placeholder.
        register(OTHER);
        let third = post(&hub, OTHER, false, false);
        assert_eq!(api::direct_delivery_calls(), 2);
        assert_eq!(third["queued"], true, "{third}");
        {
            let guard = hub.prompt_queues.lock().unwrap();
            assert!(
                guard
                    .in_flight
                    .get_for_adapter(THREAD, Some("grok"))
                    .is_some_and(|flight| flight.origin.is_concrete())
            );
            assert_eq!(
                guard
                    .in_flight
                    .get_for_adapter("grok-spark", Some("grok"))
                    .and_then(|flight| flight.origin.placeholder_first_native()),
                Some(OTHER)
            );
        }
        hub
    };

    // (b) B's idle transcript clears ONLY B's flight and drains B's queued prompt while
    //     A's flight on THREAD remains in flight.
    {
        let tmp = private_dir();
        let hub = setup_promoted_a_and_queued_b(&tmp);
        write_idle_grok_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();
        {
            let _q = api::stub_queued_delivery_success();
            api::reset_queued_delivery_calls();
            api::drain_ready_session_queues(&hub);
            assert_eq!(
                api::queued_delivery_calls(),
                1,
                "idle transcript for B must clear B's flight and drain B's queued prompt"
            );
        }
        assert!(hub.session_queue(OTHER).is_empty());
        {
            let guard = hub.prompt_queues.lock().unwrap();
            assert!(
                guard
                    .in_flight
                    .get_for_adapter("grok-spark", Some("grok"))
                    .is_none(),
                "B's placeholder flight must be cleared by B's idle transcript"
            );
            let a_flight = guard
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .expect("A's promoted flight must remain in flight after B completes");
            assert!(a_flight.origin.is_concrete());
            assert_eq!(a_flight.origin.owner_persona(), Some("spark"));
        }
        assert!(
            hub.is_session_busy_released_for_adapter(THREAD, Some("grok")),
            "A must remain busy on its promoted flight after B completes"
        );
    }

    // (c) Conversely, in a fresh fixture, an idle transcript for A (THREAD) clears ONLY A's
    //     flight while B's flight remains in flight and B stays busy.
    {
        let tmp = private_dir();
        let hub = setup_promoted_a_and_queued_b(&tmp);
        assert!(
            hub.is_session_busy_released_for_adapter(THREAD, Some("grok")),
            "A must be busy on its promoted flight before A's transcript completes"
        );
        write_idle_grok_transcript(tmp.path(), THREAD);
        crate::discovery::invalidate_route_discovery_cache();

        assert!(
            !hub.is_session_busy_released_for_adapter(THREAD, Some("grok")),
            "idle transcript for A must clear A's promoted flight"
        );
        {
            let guard = hub.prompt_queues.lock().unwrap();
            assert!(
                guard
                    .in_flight
                    .get_for_adapter(THREAD, Some("grok"))
                    .is_none(),
                "A's flight must be cleared by A's idle transcript"
            );
            let b_flight = guard
                .in_flight
                .get_for_adapter("grok-spark", Some("grok"))
                .expect("B's placeholder flight must remain in flight after A completes");
            assert!(b_flight.origin.is_placeholder());
            assert_eq!(b_flight.origin.placeholder_first_native(), Some(OTHER));
        }

        let b_queue = handle_http_request(
            &hub,
            &extra_owner_req("GET", &format!("/api/v1/sessions/{OTHER}/queue")),
        );
        assert_eq!(b_queue.status, 200);
        assert_eq!(
            b_queue.json_value().unwrap()["is_busy"],
            true,
            "B must stay busy after A's idle transcript clears A"
        );
        {
            let _q = api::stub_queued_delivery_success();
            api::reset_queued_delivery_calls();
            api::drain_ready_session_queues(&hub);
            assert_eq!(
                api::queued_delivery_calls(),
                0,
                "B's queued prompt must not drain while B's placeholder flight is still active"
            );
        }
        assert_eq!(hub.session_queue(OTHER).len(), 1);
    }

    // (d) When A's earlier placeholder flight had dispatch uncertainty (require_observed_completion
    //     / direct_unconfirmed), empty-ID Send Now still promotes A's unconfirmed flight to
    //     (THREAD, Some("grok")) with uncertainty intact while tracking the fresh placeholder
    //     send independently.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        let register = |id: &str| {
            r3_grok(&hub, id);
            crate::discovery::invalidate_route_discovery_cache();
        };

        register("");
        // Unwind an empty-ID direct dispatch so A's placeholder flight carries dispatch
        // uncertainty (`require_observed_completion = true`, `direct_unconfirmed = Some(...)`).
        {
            let decision = hub.admit_direct_prompt_with_codex_alias(
                "grok-spark",
                "grok:spark",
                None,
                &[],
                Some("grok"),
                false,
                false,
                false,
                crate::DirectPromptActivity::Idle,
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("grok".into()),
                    empty_id_placeholder: true,
                    pinned_native_session: false,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("spark".into()),
                    prompt: "uncertain A".into(),
                    effective_body: "uncertain A".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
            );
            let crate::DirectPromptDecision::Dispatch(claim) = decision else {
                panic!("initial empty-ID direct dispatch must be admitted");
            };
            drop(claim);
        }
        register(THREAD);
        let a_get = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/grok:spark/queue"),
        );
        assert_eq!(a_get.status, 200);
        assert_eq!(a_get.json_value().unwrap()["is_busy"], true);
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let flight = guard
                .in_flight
                .get_for_adapter("grok-spark", Some("grok"))
                .unwrap();
            assert_eq!(flight.origin.placeholder_first_native(), Some(THREAD));
            assert!(flight.require_observed_completion);
            assert!(flight.direct_unconfirmed.is_some());
        }

        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        register("");
        let send_now = post(&hub, "grok:spark", true, false);
        assert_eq!(send_now["delivered"], true, "{send_now}");
        assert_eq!(api::direct_delivery_calls(), 1);
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let promoted = guard
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .expect("uncertain pinned placeholder must promote to (THREAD, Some(\"grok\"))");
            assert!(promoted.origin.is_concrete());
            assert_eq!(promoted.origin.owner_persona(), Some("spark"));
            assert!(promoted.require_observed_completion);
            assert!(promoted.direct_unconfirmed.is_some());

            let fresh = guard
                .in_flight
                .get_for_adapter("grok-spark", Some("grok"))
                .expect("fresh Send Now placeholder must be tracked independently");
            assert!(fresh.origin.is_placeholder());
            assert_eq!(fresh.origin.owner_persona(), Some("spark"));
            assert_eq!(fresh.origin.placeholder_first_native(), None);
            assert!(!fresh.require_observed_completion);
            assert!(fresh.direct_unconfirmed.is_none());
        }
        assert!(hub.session_in_flight_unconfirmed_for_adapter(THREAD, Some("grok")));

        register(OTHER);
        let b_post = post(&hub, OTHER, false, false);
        assert_eq!(api::direct_delivery_calls(), 1);
        assert_eq!(b_post["queued"], true, "{b_post}");

        write_idle_grok_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();
        {
            let _q = api::stub_queued_delivery_success();
            api::reset_queued_delivery_calls();
            api::drain_ready_session_queues(&hub);
            assert_eq!(api::queued_delivery_calls(), 1);
        }
        assert!(hub.session_queue(OTHER).is_empty());
        {
            let guard = hub.prompt_queues.lock().unwrap();
            assert!(
                guard
                    .in_flight
                    .get_for_adapter("grok-spark", Some("grok"))
                    .is_none()
            );
            let promoted = guard
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .expect("A's unconfirmed promoted flight must remain intact after B completes");
            assert!(promoted.origin.is_concrete());
            assert!(promoted.require_observed_completion);
            assert!(promoted.direct_unconfirmed.is_some());
        }
        assert!(hub.session_in_flight_unconfirmed_for_adapter(THREAD, Some("grok")));
    }
}

#[test]
fn reuse_766_promotion_onto_existing_native_flight_preserves_baselines_and_uncertainty() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let idle_turns = |count: usize| -> Vec<crate::TranscriptTurn> {
        (0..count)
            .map(|index| crate::TranscriptTurn {
                index,
                role: if index + 1 == count {
                    "assistant".into()
                } else {
                    "user".into()
                },
                content: format!("turn-{index}"),
                thinking: None,
                tool_calls: vec![],
                created_at: None,
            })
            .collect()
    };
    let two_idle = idle_turns(2);
    let three_idle = idle_turns(3);

    // 1) Baseline preservation: concrete (THREAD, Some("grok")) has baseline 2 (idle), while
    //    pinned placeholder ("grok-spark", Some("grok")) has baseline 0 (busy) pinned to THREAD.
    //    Empty-ID Send Now promotes "grok-spark" onto (THREAD, Some("grok")) without lowering
    //    the baseline or OR-ing baseline_busy.
    for (placeholder_baseline, placeholder_busy) in [(0usize, true), (2usize, true)] {
        let tmp = private_dir();
        let hub = state(&tmp);
        hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
            THREAD,
            Some(&two_idle),
            Some("grok"),
            crate::FlightOrigin::concrete(Some("spark".into())),
        );
        hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
            "grok-spark",
            Some(&[]),
            Some("grok"),
            crate::FlightOrigin::placeholder(Some("spark".into())),
        );
        {
            let mut guard = hub.prompt_queues.lock().unwrap();
            let placeholder = guard
                .in_flight
                .get_exact_mut(&("grok-spark".into(), Some("grok".into())))
                .unwrap();
            placeholder.origin.pin_first_native(THREAD);
            placeholder.baseline_turn_count = Some(placeholder_baseline);
            placeholder.baseline_busy = placeholder_busy;
        }

        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        r3_grok(&hub, "");
        crate::discovery::invalidate_route_discovery_cache();
        let send_now = post(&hub, "grok:spark", true, false);
        assert_eq!(send_now["delivered"], true, "{send_now}");
        assert_eq!(api::direct_delivery_calls(), 1);

        {
            let guard = hub.prompt_queues.lock().unwrap();
            let dest = guard
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .expect("existing concrete flight must remain on (THREAD, Some(\"grok\"))");
            assert!(dest.origin.is_concrete());
            assert_eq!(dest.origin.owner_persona(), Some("spark"));
            assert_eq!(dest.baseline_turn_count, Some(2));
            assert!(!dest.baseline_busy);
            assert!(!dest.unknown_overridden);
            assert!(!dest.require_observed_completion);

            let fresh = guard
                .in_flight
                .get_for_adapter("grok-spark", Some("grok"))
                .expect("fresh empty-ID Send Now must be tracked on grok-spark");
            assert!(fresh.origin.is_placeholder());
            assert_eq!(fresh.origin.placeholder_first_native(), None);
        }

        assert!(
            hub.is_session_busy_for_prompt_for_adapter(
                THREAD,
                Some(&two_idle),
                None,
                None,
                Some("grok"),
                true,
            ),
            "existing 2 idle turns must not clear merged concrete flight (placeholder_baseline={placeholder_baseline})"
        );
        {
            let guard = hub.prompt_queues.lock().unwrap();
            assert!(
                guard
                    .in_flight
                    .get_for_adapter(THREAD, Some("grok"))
                    .is_some(),
                "2 idle turns must leave (THREAD, Some(\"grok\")) in flight"
            );
        }

        assert!(
            !hub.is_session_busy_for_prompt_for_adapter(
                THREAD,
                Some(&three_idle),
                None,
                None,
                Some("grok"),
                true,
            ),
            "a 3-turn idle transcript must clear merged concrete flight"
        );
        {
            let guard = hub.prompt_queues.lock().unwrap();
            assert!(
                guard
                    .in_flight
                    .get_for_adapter(THREAD, Some("grok"))
                    .is_none(),
                "3 idle turns must clear (THREAD, Some(\"grok\"))"
            );
        }
    }

    // 2a) Uncertainty overlap: existing concrete (THREAD, Some("grok")) flight is unconfirmed
    //     (None baseline / direct_unconfirmed), while pinned placeholder ("grok-spark", Some("grok"))
    //     has baseline_turn_count = Some(0) pinned to THREAD.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        {
            let decision = hub.admit_direct_prompt_with_codex_alias(
                THREAD,
                THREAD,
                None,
                &[],
                Some("grok"),
                false,
                false,
                false,
                crate::DirectPromptActivity::Idle,
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("grok".into()),
                    empty_id_placeholder: false,
                    pinned_native_session: true,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("spark".into()),
                    prompt: "uncertain concrete".into(),
                    effective_body: "uncertain concrete".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
            );
            let crate::DirectPromptDecision::Dispatch(claim) = decision else {
                panic!("concrete direct dispatch must be admitted");
            };
            drop(claim);
        }
        hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
            "grok-spark",
            Some(&[]),
            Some("grok"),
            crate::FlightOrigin::placeholder(Some("spark".into())),
        );
        {
            let mut guard = hub.prompt_queues.lock().unwrap();
            let placeholder = guard
                .in_flight
                .get_exact_mut(&("grok-spark".into(), Some("grok".into())))
                .unwrap();
            placeholder.origin.pin_first_native(THREAD);
            assert_eq!(placeholder.baseline_turn_count, Some(0));
        }

        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        r3_grok(&hub, "");
        crate::discovery::invalidate_route_discovery_cache();
        let send_now = post(&hub, "grok:spark", true, false);
        assert_eq!(send_now["delivered"], true, "{send_now}");
        assert_eq!(api::direct_delivery_calls(), 1);

        {
            let guard = hub.prompt_queues.lock().unwrap();
            let dest = guard
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .expect("merged concrete flight must remain on (THREAD, Some(\"grok\"))");
            assert!(dest.origin.is_concrete());
            assert!(dest.unknown_overridden);
            assert!(dest.require_observed_completion);
            assert_eq!(dest.baseline_turn_count, None);
            assert!(!dest.baseline_busy);
            assert!(dest.direct_unconfirmed.is_some());
        }
        assert!(hub.is_session_busy_for_prompt_for_adapter(
            THREAD,
            Some(&three_idle),
            None,
            None,
            Some("grok"),
            true,
        ));
        assert!(
            hub.prompt_queues
                .lock()
                .unwrap()
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .is_some(),
            "idle transcript observation must not clear uncertain merged flight"
        );
    }

    // 2b) Vice versa: existing concrete (THREAD, Some("grok")) flight has baseline_turn_count =
    //     Some(0), while pinned placeholder ("grok-spark", Some("grok")) is unconfirmed (None
    //     baseline / direct_unconfirmed) pinned to THREAD.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
            THREAD,
            Some(&[]),
            Some("grok"),
            crate::FlightOrigin::concrete(Some("spark".into())),
        );
        {
            let decision = hub.admit_direct_prompt_with_codex_alias(
                "grok-spark",
                "grok:spark",
                None,
                &[],
                Some("grok"),
                false,
                false,
                false,
                crate::DirectPromptActivity::Idle,
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("grok".into()),
                    empty_id_placeholder: true,
                    pinned_native_session: false,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("spark".into()),
                    prompt: "uncertain placeholder".into(),
                    effective_body: "uncertain placeholder".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
            );
            let crate::DirectPromptDecision::Dispatch(claim) = decision else {
                panic!("placeholder direct dispatch must be admitted");
            };
            drop(claim);
        }
        {
            let mut guard = hub.prompt_queues.lock().unwrap();
            let placeholder = guard
                .in_flight
                .get_exact_mut(&("grok-spark".into(), Some("grok".into())))
                .unwrap();
            placeholder.origin.pin_first_native(THREAD);
            assert_eq!(placeholder.baseline_turn_count, None);
            assert!(placeholder.direct_unconfirmed.is_some());
        }

        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        r3_grok(&hub, "");
        crate::discovery::invalidate_route_discovery_cache();
        let send_now = post(&hub, "grok:spark", true, false);
        assert_eq!(send_now["delivered"], true, "{send_now}");
        assert_eq!(api::direct_delivery_calls(), 1);

        {
            let guard = hub.prompt_queues.lock().unwrap();
            let dest = guard
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .expect("merged concrete flight must remain on (THREAD, Some(\"grok\"))");
            assert!(dest.origin.is_concrete());
            assert!(dest.unknown_overridden);
            assert!(dest.require_observed_completion);
            assert_eq!(dest.baseline_turn_count, None);
            assert!(!dest.baseline_busy);
            assert!(dest.direct_unconfirmed.is_some());
        }
        assert!(hub.is_session_busy_for_prompt_for_adapter(
            THREAD,
            Some(&three_idle),
            None,
            None,
            Some("grok"),
            true,
        ));
        assert!(
            hub.prompt_queues
                .lock()
                .unwrap()
                .in_flight
                .get_for_adapter(THREAD, Some("grok"))
                .is_some(),
            "idle transcript observation must not clear vice-versa uncertain merged flight"
        );
    }

    // 2c) CodexUnconfirmed (even without direct_unconfirmed) and codex_completion vs
    //     require_observed_completion overlap both trip unknown_overridden and clear
    //     codex_completion so completion cursors cannot bypass the fence.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        hub.mark_codex_dispatch_unconfirmed_with_origin(
            THREAD,
            crate::UnconfirmedOrigin::Queued,
            crate::FlightOrigin::concrete(Some("spark".into())),
        );
        hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
            "codex-spark",
            Some(&[]),
            Some("codex"),
            crate::FlightOrigin::placeholder(Some("spark".into())),
        );
        {
            let mut guard = hub.prompt_queues.lock().unwrap();
            guard
                .in_flight
                .get_exact_mut(&("codex-spark".into(), Some("codex".into())))
                .unwrap()
                .origin
                .pin_first_native(THREAD);
        }
        hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
            "codex-spark",
            Some(&[]),
            Some("codex"),
            crate::FlightOrigin::placeholder(Some("spark".into())),
        );
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let dest = guard
                .in_flight
                .get_for_adapter(THREAD, Some("codex"))
                .expect("CodexUnconfirmed flight must remain on (THREAD, Some(\"codex\"))");
            assert!(dest.unknown_overridden);
            assert!(dest.require_observed_completion);
            assert_eq!(dest.baseline_turn_count, None);
            assert_eq!(
                dest.dispatch,
                crate::ObservedPromptDispatch::CodexUnconfirmed
            );
            assert!(dest.codex_completion.is_none());
        }
        assert!(hub.is_session_busy_for_prompt_for_adapter(
            THREAD,
            Some(&three_idle),
            None,
            None,
            Some("codex"),
            true,
        ));
    }
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        hub.mark_codex_prompt_in_flight_with_origin(
            THREAD,
            crate::prompt_completion::Completion::queued(None, "concrete", None),
            crate::FlightOrigin::concrete(Some("spark".into())),
        );
        hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
            "codex-spark",
            None,
            Some("codex"),
            crate::FlightOrigin::placeholder(Some("spark".into())),
        );
        {
            let mut guard = hub.prompt_queues.lock().unwrap();
            guard
                .in_flight
                .get_exact_mut(&("codex-spark".into(), Some("codex".into())))
                .unwrap()
                .origin
                .pin_first_native(THREAD);
        }
        hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
            "codex-spark",
            Some(&[]),
            Some("codex"),
            crate::FlightOrigin::placeholder(Some("spark".into())),
        );
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let dest = guard
                .in_flight
                .get_for_adapter(THREAD, Some("codex"))
                .expect("codex_completion overlap must remain on (THREAD, Some(\"codex\"))");
            assert!(dest.unknown_overridden);
            assert!(dest.require_observed_completion);
            assert_eq!(dest.baseline_turn_count, None);
            assert!(dest.codex_completion.is_none());
        }
        assert!(hub.is_session_busy_for_prompt_for_adapter(
            THREAD,
            Some(&three_idle),
            None,
            None,
            Some("codex"),
            true,
        ));
    }
}

#[test]
fn jarvis_766_promote_into_other_placeholder() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for promote in [false, true] {
        let tmp = private_dir();
        let hub = state(&tmp);
        let register = |name: &str, id: &str| {
            let path = hub.route_files().primary();
            let mut table = RouteTable::load(Some(&path));
            table.upsert_explicit_with_meta(
                name,
                VendorRoute::Muse {
                    session_id: id.into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: None,
                    tmux_pane: None,
                },
                stamp::now(),
                Some(format!("muse:{name}")),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
            crate::discovery::invalidate_route_discovery_cache();
        };
        let check_busy = |name: &str, expected_id: &str| {
            let r = handle_http_request(
                &hub,
                &extra_owner_req("GET", &format!("/api/v1/sessions/muse:{name}/queue")),
            );
            assert_eq!(r.status, 200, "{name} {:?}", r.json_value());
            let json = r.json_value().unwrap();
            eprintln!("GET {name} {json}");
            assert_eq!(json["session_id"], expected_id);
            assert_eq!(json["is_busy"], true);
        };
        let show = || {
            let guard = hub.prompt_queues.lock().unwrap();
            for ((key, adapter), f) in guard.in_flight.iter() {
                eprintln!(
                    "{key} {adapter:?} owner={:?} pin={:?} concrete={}",
                    f.origin.owner_persona(),
                    f.origin.placeholder_first_native(),
                    f.origin.is_concrete()
                );
            }
        };
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();
        register("lyra", "");
        let first = post(&hub, "muse:lyra", false, false);
        assert_eq!(first["delivered"], true, "{first}");
        register("lyra", "muse-ada");
        check_busy("lyra", "muse-ada");
        register("lyra", "");
        register("ada", "");
        let second = post(&hub, "muse:ada", false, false);
        assert_eq!(second["delivered"], true, "{second}");
        register("ada", OTHER);
        check_busy("ada", OTHER);
        show();
        if promote {
            let now = post(&hub, "muse:lyra", true, false);
            assert_eq!(now["delivered"], true, "{now}");
            show();
        }
        let n = api::direct_delivery_calls();
        assert_eq!(n, if promote { 3 } else { 2 });
        let next = post(&hub, OTHER, false, false);
        eprintln!(
            "promote={promote} queued={} calls {} -> {}",
            next["queued"],
            n,
            api::direct_delivery_calls()
        );
        assert_eq!(api::direct_delivery_calls(), n);
        assert_eq!(next["queued"], true);
    }
}

#[test]
fn jarvis_766_promote_into_occupied_placeholder_before_ada_gets_native_id_and_independent_completion()
 {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    const NEW_LYRA: &str = "00000000-0000-0000-0000-000000000333";
    let tmp = private_dir();
    let hub = state(&tmp);
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let check_busy = |name: &str, expected_id: &str| {
        let r = handle_http_request(
            &hub,
            &extra_owner_req("GET", &format!("/api/v1/sessions/muse:{name}/queue")),
        );
        assert_eq!(r.status, 200, "{name} {:?}", r.json_value());
        let json = r.json_value().unwrap();
        assert_eq!(json["session_id"], expected_id);
        assert_eq!(json["is_busy"], true, "{name} {json}");
    };

    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();

    // Lyra sends on "", gets native ID "muse-ada", GET pins Lyra's placeholder to "muse-ada",
    // then Lyra registers "" again.
    register("lyra", "");
    let lyra_first = post(&hub, "muse:lyra", false, false);
    assert_eq!(lyra_first["delivered"], true, "{lyra_first}");
    register("lyra", "muse-ada");
    check_busy("lyra", "muse-ada");
    register("lyra", "");

    // Ada registers "" and sends on muse:ada BEFORE getting her native ID.
    register("ada", "");
    let ada_first = post(&hub, "muse:ada", false, false);
    assert_eq!(ada_first["delivered"], true, "{ada_first}");

    // Lyra runs Send Now on muse:lyra while Ada's unpinned placeholder occupies
    // placeholders[("muse-ada", Some("muse"))].
    let lyra_now = post(&hub, "muse:lyra", true, false);
    assert_eq!(lyra_now["delivered"], true, "{lyra_now}");
    assert_eq!(api::direct_delivery_calls(), 3);

    // All three flights must coexist independently across Concrete and Placeholder lanes.
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert_eq!(guard.in_flight.len(), 3);

        let lyra_promoted = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
            .expect("Lyra's promoted flight must occupy Concrete lane on muse-ada");
        assert!(lyra_promoted.origin.is_concrete());
        assert_eq!(lyra_promoted.origin.owner_persona(), Some("lyra"));

        let ada_placeholder = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
            .expect("Ada's unpinned placeholder must remain in Placeholder lane on muse-ada");
        assert!(ada_placeholder.origin.is_placeholder());
        assert_eq!(ada_placeholder.origin.owner_persona(), Some("ada"));
        assert_eq!(ada_placeholder.origin.placeholder_first_native(), None);

        let lyra_fresh = guard
            .in_flight
            .get_in_lane("muse-lyra", Some("muse"), crate::FlightLane::Placeholder)
            .expect("Lyra's fresh Send Now must occupy Placeholder lane on muse-lyra");
        assert!(lyra_fresh.origin.is_placeholder());
        assert_eq!(lyra_fresh.origin.owner_persona(), Some("lyra"));
        assert_eq!(lyra_fresh.origin.placeholder_first_native(), None);
    }

    // While Ada is still empty-ID, GET /muse:ada/queue reads Ada's Placeholder lane.
    check_busy("ada", "muse-ada");

    // Register Ada's concrete OTHER -> ordinary POST /OTHER queues and pins Ada's placeholder.
    register("ada", OTHER);
    let ada_queued = post(&hub, OTHER, false, false);
    assert_eq!(ada_queued["queued"], true, "{ada_queued}");
    assert_eq!(api::direct_delivery_calls(), 3);
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert_eq!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .and_then(|f| f.origin.placeholder_first_native()),
            Some(OTHER)
        );
    }

    // Register Lyra's concrete NEW_LYRA -> ordinary POST /NEW_LYRA queues and pins Lyra's fresh placeholder.
    register("lyra", NEW_LYRA);
    let lyra_queued = post(&hub, NEW_LYRA, false, false);
    assert_eq!(lyra_queued["queued"], true, "{lyra_queued}");
    assert_eq!(api::direct_delivery_calls(), 3);
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert_eq!(
            guard
                .in_flight
                .get_in_lane("muse-lyra", Some("muse"), crate::FlightLane::Placeholder)
                .and_then(|f| f.origin.placeholder_first_native()),
            Some(NEW_LYRA)
        );
    }

    // 1) Idle Muse transcript for "muse-ada" (Lyra's original concrete session) clears ONLY
    //    Lyra's Concrete flight, leaving BOTH Ada's OTHER and Lyra's NEW_LYRA in flight & busy.
    assert!(hub.is_session_busy_released_for_adapter("muse-ada", Some("muse")));
    extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
    crate::discovery::invalidate_route_discovery_cache();
    assert!(
        !hub.is_session_busy_released_for_adapter("muse-ada", Some("muse")),
        "idle transcript for muse-ada must clear Lyra's Concrete flight"
    );
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "completing Lyra's concrete muse-ada must not drain Ada's OTHER or Lyra's NEW_LYRA"
        );
    }
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .is_none(),
            "Lyra's concrete muse-ada flight must be cleared"
        );
        let ada_placeholder = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
            .expect("Ada's placeholder flight must remain in flight after muse-ada completes");
        assert_eq!(ada_placeholder.origin.owner_persona(), Some("ada"));
        assert_eq!(
            ada_placeholder.origin.placeholder_first_native(),
            Some(OTHER)
        );

        let lyra_fresh = guard
            .in_flight
            .get_in_lane("muse-lyra", Some("muse"), crate::FlightLane::Placeholder)
            .expect("Lyra's NEW_LYRA placeholder flight must remain in flight");
        assert_eq!(lyra_fresh.origin.owner_persona(), Some("lyra"));
        assert_eq!(lyra_fresh.origin.placeholder_first_native(), Some(NEW_LYRA));
    }
    check_busy("ada", OTHER);
    check_busy("lyra", NEW_LYRA);

    // 2) Idle Muse transcript for OTHER (Ada) clears ONLY Ada's placeholder flight and drains
    //    Ada's queued prompt, leaving Lyra's NEW_LYRA flight still in flight & busy.
    extra_write_idle_muse_transcript(tmp.path(), OTHER);
    crate::discovery::invalidate_route_discovery_cache();
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "idle transcript for OTHER must drain ONLY Ada's queued prompt"
        );
    }
    assert!(hub.session_queue(OTHER).is_empty());
    assert_eq!(hub.session_queue(NEW_LYRA).len(), 1);
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_none(),
            "Ada's placeholder flight must be cleared by OTHER's idle transcript"
        );
        let lyra_fresh = guard
            .in_flight
            .get_in_lane("muse-lyra", Some("muse"), crate::FlightLane::Placeholder)
            .expect("Lyra's NEW_LYRA placeholder flight must stay in flight after Ada completes");
        assert_eq!(lyra_fresh.origin.owner_persona(), Some("lyra"));
        assert_eq!(lyra_fresh.origin.placeholder_first_native(), Some(NEW_LYRA));
    }
    check_busy("lyra", NEW_LYRA);

    // 3) Idle Muse transcript for NEW_LYRA clears Lyra's fresh placeholder flight and drains
    //    Lyra's queued prompt.
    extra_write_idle_muse_transcript(tmp.path(), NEW_LYRA);
    crate::discovery::invalidate_route_discovery_cache();
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "idle transcript for NEW_LYRA must drain Lyra's queued prompt"
        );
    }
    assert!(hub.session_queue(NEW_LYRA).is_empty());
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-lyra", Some("muse"), crate::FlightLane::Placeholder)
                .is_none(),
            "Lyra's fresh placeholder flight must be cleared by NEW_LYRA's idle transcript"
        );
    }
}

#[test]
fn jarvis_766_empty_id_transition_to_same_spelled_concrete_native_id_keeps_busy_and_clears() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let register = |id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            "ada",
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("muse:ada".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let get_queue = || {
        let r = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        );
        assert_eq!(r.status, 200, "{:?}", r.json_value());
        r.json_value().unwrap()
    };

    // 1) Ada registers empty-ID "" and delivers a direct prompt (Placeholder on "muse-ada").
    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    register("");
    let first = post(&hub, "muse:ada", false, false);
    assert_eq!(first["delivered"], true, "{first}");
    assert_eq!(api::direct_delivery_calls(), 1);

    // 2) Ada transitions to a concrete native ID literally spelled "muse-ada".
    //    GET /muse:ada/queue must stay busy and pin the placeholder to "muse-ada".
    register("muse-ada");
    let q_busy = get_queue();
    assert_eq!(q_busy["session_id"], "muse-ada", "{q_busy}");
    assert_eq!(q_busy["is_busy"], true, "{q_busy}");
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let ph = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
            .expect("Ada's placeholder flight must remain active until muse-ada completes");
        assert_eq!(ph.origin.owner_persona(), Some("ada"));
        assert_eq!(ph.origin.placeholder_first_native(), Some("muse-ada"));
    }

    // 3) Ordinary POST /muse:ada and POST /muse-ada must BOTH queue (zero concurrent writes).
    let q1 = post(&hub, "muse:ada", false, false);
    assert_eq!(q1["queued"], true, "{q1}");
    let q2 = post(&hub, "muse-ada", false, false);
    assert_eq!(q2["queued"], true, "{q2}");
    assert_eq!(api::direct_delivery_calls(), 1);

    // 4) Drain must stay held until "muse-ada" writes an idle transcript.
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "drain must stay held while same-spelled concrete muse-ada is still busy"
        );
    }

    // 5) Write idle transcript for "muse-ada" -> placeholder clears and q1 drains.
    extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
    crate::discovery::invalidate_route_discovery_cache();
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "idle transcript for muse-ada must clear placeholder and drain q1"
        );
    }
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_none(),
            "placeholders[(\"muse-ada\", Some(\"muse\"))] must be cleared after completion"
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .is_some(),
            "drained q1 must record Concrete flight on muse-ada"
        );
    }

    // 6) Complete q1's flight (delete q2, advance transcript to 4 idle turns), then re-register "".
    //    Cleared placeholder must NOT resurrect.
    let q2_id = q2["prompt_id"].as_str().unwrap();
    let del = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/muse:ada/queue/{q2_id}"),
        ),
    );
    assert_eq!(del.status, 200, "{:?}", del.json_value());
    let tpath = ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), "muse-ada");
    fs::write(
        &tpath,
        concat!(
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"q1\"}}\n",
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"a1\"}}\n",
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"q2\"}}\n",
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"a2\"}}\n",
        ),
    )
    .unwrap();
    crate::discovery::invalidate_route_discovery_cache();
    let q_done = get_queue();
    assert_eq!(q_done["is_busy"], false, "{q_done}");
    register("");
    let q_reempty = get_queue();
    assert_eq!(
        q_reempty["is_busy"], false,
        "re-registering empty-ID must not resurrect cleared placeholder: {q_reempty}"
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(guard.in_flight.is_empty());
    }

    // 7) Concrete Send Now while same-persona Placeholder exists on ("muse-ada", Some("muse"))
    //    promotes/merges the placeholder cleanly into Concrete with no orphaned placeholder left.
    let send1 = post(&hub, "muse:ada", false, false);
    assert_eq!(send1["delivered"], true, "{send1}");
    register("muse-ada");
    let send_now = post(&hub, "muse:ada", true, false);
    assert_eq!(send_now["delivered"], true, "{send_now}");
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_none(),
            "concrete dispatch on same-spelled muse-ada must promote/merge same-persona placeholder"
        );
        let concrete = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
            .expect("Concrete lane must hold the merged flight");
        assert_eq!(concrete.origin.owner_persona(), Some("ada"));
    }

    // 8) Placeholder-reuse promotion when first_native literally equals the placeholder key
    //    ("muse-ada"): Ada sends on "", registers "muse-ada" (pins first_native = Some("muse-ada")),
    //    re-registers "", and runs Send Now on muse:ada -> earlier pinned flight promotes into
    //    Concrete("muse-ada") while the fresh Send Now occupies Placeholder("muse-ada").
    hub.clear_session_in_flight("muse-ada");
    fs::remove_file(&tpath).unwrap();
    register("");
    let p_first = post(&hub, "muse:ada", false, false);
    assert_eq!(p_first["delivered"], true, "{p_first}");
    register("muse-ada");
    let q_pin = get_queue();
    assert_eq!(q_pin["is_busy"], true, "{q_pin}");
    register("");
    let p_reuse = post(&hub, "muse:ada", true, false);
    assert_eq!(p_reuse["delivered"], true, "{p_reuse}");
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let promoted = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
            .expect("pinned same-spelled placeholder must promote into Concrete lane on reuse");
        assert!(promoted.origin.is_concrete());
        assert_eq!(promoted.origin.owner_persona(), Some("ada"));
        let fresh = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
            .expect("fresh empty-ID Send Now must occupy Placeholder lane");
        assert!(fresh.origin.is_placeholder());
        assert_eq!(fresh.origin.owner_persona(), Some("ada"));
        assert_eq!(fresh.origin.placeholder_first_native(), None);
    }
}

#[test]
fn jarvis_766_unconfirmed_association_and_delete_stay_isolated_across_lanes_on_colliding_key() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    register("lyra", "muse-ada");
    register("ada", "");

    // 1) Lyra has a direct unconfirmed Concrete flight on ("muse-ada", Some("muse")) while Ada's
    //    Placeholder lane is empty; Ada has an Unconfirmed queued placeholder item on "muse-ada".
    hub.mark_observed_prompt_dispatch(
        "muse-ada",
        Some("muse"),
        None,
        crate::ObservedPromptDispatch::Generic,
        Some(crate::UnconfirmedOrigin::Direct),
        crate::FlightOrigin::concrete(Some("lyra".into())),
    );
    let ada_prompt_id = {
        hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
            "muse-ada",
            Some(&[]),
            Some("muse"),
            crate::FlightOrigin::placeholder(Some("ada".into())),
        );
        let q = post(&hub, "muse:ada", false, false);
        assert_eq!(q["queued"], true, "{q}");
        let id = q["prompt_id"].as_str().unwrap().to_owned();
        let mut guard = hub.prompt_queues.lock().unwrap();
        guard.in_flight.remove_exact_key(&(
            "muse-ada".into(),
            Some("muse".into()),
            crate::FlightLane::Placeholder,
        ));
        let row = guard
            .queues
            .get_mut("muse-ada")
            .unwrap()
            .iter_mut()
            .find(|r| r.id == id)
            .unwrap();
        row.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        assert!(guard.checkpoint());
        id
    };

    // Associating Ada's unconfirmed item must NEVER fall back across lanes to stamp Lyra's
    // Concrete flight (neither via in_lane nor via the 4-arg wrapper).
    hub.associate_unconfirmed_queue_for_adapter_in_lane(
        "muse-ada",
        "muse-ada",
        &ada_prompt_id,
        Some("muse"),
        crate::FlightLane::Placeholder,
        Some("ada"),
    );
    hub.associate_unconfirmed_queue_for_adapter(
        "muse-ada",
        "muse-ada",
        &ada_prompt_id,
        Some("muse"),
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let lyra_flight = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
            .expect("Lyra's direct unconfirmed concrete flight must exist");
        assert!(
            lyra_flight.unwind_queue_keys.is_none(),
            "Ada's placeholder item must NEVER stamp unwind_queue_keys onto Lyra's concrete flight"
        );
    }

    // Deleting Ada's unconfirmed item must preserve Lyra's Concrete flight.
    let del_ada = hub.remove_queued_prompt("muse-ada", &ada_prompt_id);
    assert!(del_ada.is_some());
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .is_some(),
            "deleting Ada's item must preserve Lyra's concrete flight"
        );
    }

    // Even in the SAME lane, a direct_unconfirmed Concrete flight for Lyra must NEVER be stamped
    // by Lyra's queued Unconfirmed item.
    let lyra_q = post(&hub, "muse:lyra", false, false);
    assert_eq!(lyra_q["queued"], true, "{lyra_q}");
    let lyra_prompt_id = lyra_q["prompt_id"].as_str().unwrap().to_owned();
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let row = guard
            .queues
            .get_mut("muse-ada")
            .unwrap()
            .iter_mut()
            .find(|r| r.id == lyra_prompt_id)
            .unwrap();
        row.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        assert!(guard.checkpoint());
    }
    hub.associate_unconfirmed_queue_for_adapter_in_lane(
        "muse-ada",
        "muse-ada",
        &lyra_prompt_id,
        Some("muse"),
        crate::FlightLane::Concrete,
        Some("lyra"),
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let lyra_flight = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
            .unwrap();
        assert!(
            lyra_flight.unwind_queue_keys.is_none(),
            "direct_unconfirmed flight must never be hijacked by queued association"
        );
    }

    // 2) Coexisting queued-unconfirmed unwind fences on BOTH lanes on "muse-ada":
    //    deleting Ada's item clears ONLY Ada's Placeholder fence (not stalled by Lyra's
    //    still-unconfirmed concrete item, and never clearing Lyra's Concrete fence).
    hub.clear_session_in_flight("muse-ada");
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "muse-ada",
        None,
        Some("muse"),
        crate::FlightOrigin::concrete(Some("lyra".into())),
    );
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "muse-ada",
        None,
        Some("muse"),
        crate::FlightOrigin::placeholder(Some("ada".into())),
    );
    let ada_q2 = post(&hub, "muse:ada", false, false);
    assert_eq!(ada_q2["queued"], true, "{ada_q2}");
    let ada_id2 = ada_q2["prompt_id"].as_str().unwrap().to_owned();
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let row = guard
            .queues
            .get_mut("muse-ada")
            .unwrap()
            .iter_mut()
            .find(|r| r.id == ada_id2)
            .unwrap();
        row.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        assert!(guard.checkpoint());
    }
    hub.associate_unconfirmed_queue_for_adapter_in_lane(
        "muse-ada",
        "muse-ada",
        &lyra_prompt_id,
        Some("muse"),
        crate::FlightLane::Concrete,
        Some("lyra"),
    );
    hub.associate_unconfirmed_queue_for_adapter_in_lane(
        "muse-ada",
        "muse-ada",
        &ada_id2,
        Some("muse"),
        crate::FlightLane::Placeholder,
        Some("ada"),
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .unwrap()
                .unwind_queue_keys
                .is_some()
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .unwrap()
                .unwind_queue_keys
                .is_some()
        );
    }

    assert!(hub.remove_queued_prompt("muse-ada", &ada_id2).is_some());
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_none(),
            "deleting Ada's unconfirmed item must clear Ada's placeholder unwind fence despite Lyra's unconfirmed concrete row"
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .is_some(),
            "deleting Ada's unconfirmed item must NEVER clear Lyra's concrete unwind fence"
        );
    }

    assert!(
        hub.remove_queued_prompt("muse-ada", &lyra_prompt_id)
            .is_some()
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .is_none(),
            "deleting Lyra's unconfirmed item must clear Lyra's concrete unwind fence"
        );
    }
}

#[test]
fn jarvis_766_persona_less_concrete_item_on_colliding_placeholder_key_drains_without_deadlock() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let path = hub.route_files().primary();
    let mut table = RouteTable::default();
    table.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Muse {
            session_id: String::new(),
            cwd: hub.config.home_override.clone(),
            tmux_target: None,
            tmux_pane: None,
        },
        stamp::now(),
        Some("muse:ada".into()),
        None,
        false,
    );
    table.save(Some(&path)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    // Ada holds a busy empty-ID placeholder flight + queued placeholder row on "muse-ada".
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "muse-ada",
        Some(&[]),
        Some("muse"),
        crate::FlightOrigin::placeholder(Some("ada".into())),
    );
    let ada_queued = post(&hub, "muse:ada", false, false);
    assert_eq!(ada_queued["queued"], true, "{ada_queued}");

    // Concrete "muse-ada" is idle on disk, with two persona-less pinned concrete items queued
    // directly on "muse-ada" (behind Ada's placeholder item on the same physical queue key).
    extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
    let enqueue_persona_less_concrete = |body: &str| {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let (item, _) = guard
            .enqueue_direct_prompt(
                "muse-ada",
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("muse".into()),
                    empty_id_placeholder: false,
                    pinned_native_session: true,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: None,
                    prompt: body.into(),
                    effective_body: body.into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
                None,
                None,
            )
            .ok()
            .expect("enqueue persona-less concrete item");
        item.id
    };
    let concrete_id1 = enqueue_persona_less_concrete("concrete payload 1");
    let concrete_id2 = enqueue_persona_less_concrete("concrete payload 2");

    // 1) PATCH on the persona-less pinned concrete item must check Concrete lane (is_busy == false),
    //    NOT misclassify it as Ada's busy Placeholder lane.
    let patch_resp = handle_http_request(
        &hub,
        &extra_owner_req(
            "PATCH",
            &format!("/api/v1/sessions/muse-ada/queue/{concrete_id1}"),
        )
        .with_json_body(&json!({"prompt": "concrete payload 1 edited"})),
    );
    assert_eq!(patch_resp.status, 200, "{:?}", patch_resp.json_value());
    let patch_json = patch_resp.json_value().unwrap();
    assert_eq!(
        patch_json["is_busy"], false,
        "PATCH on persona-less pinned concrete item must observe idle Concrete lane: {patch_json}"
    );

    // 2) DELETE on the second persona-less pinned concrete item must ALSO check Concrete lane
    //    (is_busy == false), not Ada's busy Placeholder lane.
    let del_resp = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/muse-ada/queue/{concrete_id2}"),
        ),
    );
    assert_eq!(del_resp.status, 200, "{:?}", del_resp.json_value());
    let del_json = del_resp.json_value().unwrap();
    assert_eq!(
        del_json["is_busy"], false,
        "DELETE on persona-less pinned concrete item must observe idle Concrete lane: {del_json}"
    );

    // 3) Drain must NOT misclassify concrete_id1 as Ada's busy empty-ID placeholder even when
    //    only Ada's empty-ID route exists during drain's busy check (bringing the concrete
    //    "muse-ada" route online once claimed proves claim succeeded without deadlock and delivers).
    let hub_reg = hub.clone();
    api::before_next_prompt_dispatch(move || {
        let route_path = hub_reg.route_files().primary();
        let mut table = RouteTable::load(Some(&route_path));
        table.upsert_explicit_with_meta(
            "lyra",
            VendorRoute::Muse {
                session_id: "muse-ada".into(),
                cwd: hub_reg.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some("muse:lyra".into()),
            None,
            false,
        );
        table.save(Some(&route_path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    });
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "persona-less pinned concrete item on muse-ada must drain while Ada holds empty-ID"
        );
    }
    let remaining = hub.session_queue("muse-ada");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, ada_queued["prompt_id"].as_str().unwrap());
    assert!(remaining[0].empty_id_placeholder);
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_some(),
            "Ada's placeholder flight must remain active"
        );
    }
}

#[test]
fn jarvis_766_empty_id_transcript_endpoint_never_returns_colliding_concrete_disk_transcript() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    register("lyra", "muse-ada");
    register("ada", "");

    // Write Lyra's concrete "muse-ada" disk transcript with both turns (trailing user -> busy)
    // and model_completed context_usage.
    let tpath = ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), "muse-ada");
    fs::create_dir_all(tpath.parent().unwrap()).unwrap();
    fs::write(
        &tpath,
        concat!(
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"lyra secret turn\"}}\n",
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"lyra reply\"}}\n",
            "{\"payload\":{\"event\":{\"kind\":\"model_completed\",\"usage\":{\"input_tokens\":70,\"output_tokens\":5}}}}\n",
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"lyra active turn\"}}\n",
        ),
    )
    .unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    // 1) Empty-ID GET /muse:ada/transcript must NOT return Lyra's colliding disk transcript,
    //    context_usage, or busy state.
    let ada_resp = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:ada/transcript"),
    );
    assert_eq!(ada_resp.status, 503, "{:?}", ada_resp.json_value());
    let ada_json = ada_resp.json_value().unwrap();
    assert_eq!(ada_json["code"], "transcript_unavailable", "{ada_json}");
    assert_eq!(ada_json["reason"], "source_not_available", "{ada_json}");
    assert!(
        ada_json.get("turns").is_none(),
        "empty-ID transcript must not leak colliding concrete turns: {ada_json}"
    );
    assert!(
        ada_json.get("context_usage").is_none(),
        "empty-ID transcript must not leak colliding concrete context_usage: {ada_json}"
    );
    assert_eq!(
        ada_json["is_busy"], false,
        "empty-ID transcript must not inherit colliding concrete disk busy state: {ada_json}"
    );

    // 2) Non-vacuous control: concrete GET /muse:lyra/transcript returns Lyra's turns,
    //    context_usage (75 tokens), and busy state.
    let lyra_resp = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/transcript"),
    );
    assert_eq!(lyra_resp.status, 200, "{:?}", lyra_resp.json_value());
    let lyra_json = lyra_resp.json_value().unwrap();
    assert_eq!(lyra_json["total_turns"], 3, "{lyra_json}");
    assert_eq!(lyra_json["context_usage"]["used_tokens"], 75, "{lyra_json}");
    assert_eq!(lyra_json["is_busy"], true, "{lyra_json}");

    // 3) Recovered Unconfirmed items stay isolated across lanes in in_flight_unconfirmed.
    let lyra_q = post(&hub, "muse:lyra", false, false);
    assert_eq!(lyra_q["queued"], true, "{lyra_q}");
    let lyra_id = lyra_q["prompt_id"].as_str().unwrap().to_owned();
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let row = guard
            .queues
            .get_mut("muse-ada")
            .unwrap()
            .iter_mut()
            .find(|r| r.id == lyra_id)
            .unwrap();
        row.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        row.admitted_current = false;
        assert!(guard.checkpoint());
    }
    assert!(
        !hub.session_in_flight_unconfirmed_for_adapter_in_lane(
            "muse-ada",
            Some("muse"),
            crate::FlightLane::Placeholder,
            Some("ada"),
        ),
        "Lyra's recovered concrete Unconfirmed row must not poison Ada's Placeholder in_flight_unconfirmed"
    );
    assert!(
        hub.session_in_flight_unconfirmed_for_adapter_in_lane(
            "muse-ada",
            Some("muse"),
            crate::FlightLane::Concrete,
            Some("lyra"),
        ),
        "Lyra's recovered concrete Unconfirmed row must remain visible in Concrete lane"
    );
}

#[test]
fn jarvis_766_colliding_key_queue_isolation_interrupt_and_empty_reset_preserve_other_lane() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    register("lyra", "muse-ada");
    register("ada", "");
    extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();

    // 1) Ada has a busy placeholder flight + placeholder row in queues["muse-ada"].
    //    Idle concrete POST /muse:lyra must dispatch immediately (NOT queue behind Ada's row).
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "muse-ada",
        Some(&[]),
        Some("muse"),
        crate::FlightOrigin::placeholder(Some("ada".into())),
    );
    let ada_queued = post(&hub, "muse:ada", false, false);
    assert_eq!(ada_queued["queued"], true, "{ada_queued}");
    let lyra_direct = post(&hub, "muse:lyra", false, false);
    assert_eq!(lyra_direct["queued"], false, "{lyra_direct}");
    assert_eq!(lyra_direct["delivered"], true, "{lyra_direct}");
    assert_eq!(api::direct_delivery_calls(), 1);

    // 2) Reverse: clear Ada's placeholder row & flight so Ada is idle while Lyra has a busy
    //    Concrete flight + concrete row in queues["muse-ada"]. Idle empty-ID POST /muse:ada
    //    must dispatch immediately (NOT queue behind Lyra's row).
    assert!(
        hub.remove_queued_prompt("muse-ada", ada_queued["prompt_id"].as_str().unwrap())
            .is_some()
    );
    hub.clear_session_in_flight_for_adapter_in_lane(
        "muse-ada",
        Some("muse"),
        crate::FlightLane::Placeholder,
        Some("ada"),
        false,
    );
    let lyra_queued = post(&hub, "muse:lyra", false, false);
    assert_eq!(lyra_queued["queued"], true, "{lyra_queued}");
    let ada_direct = post(&hub, "muse:ada", false, false);
    assert_eq!(ada_direct["queued"], false, "{ada_direct}");
    assert_eq!(ada_direct["delivered"], true, "{ada_direct}");
    assert_eq!(api::direct_delivery_calls(), 2);

    // 3) Interrupt isolation: interrupting Ada's empty-ID muse:ada clears ONLY Ada's Placeholder
    //    flight and preserves Lyra's Concrete flight; interrupting Lyra's concrete muse:lyra
    //    clears ONLY Lyra's Concrete flight and preserves Ada's Placeholder flight.
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .is_some()
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_some()
        );
    }
    let int_ada = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse:ada/interrupt").with_json_body(&json!({})),
    );
    assert_eq!(int_ada.status, 200, "{:?}", int_ada.json_value());
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_none(),
            "interrupting Ada's empty-ID route must clear Ada's Placeholder flight"
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .is_some(),
            "interrupting Ada's empty-ID route must preserve Lyra's Concrete flight on muse-ada"
        );
    }

    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "muse-ada",
        Some(&[]),
        Some("muse"),
        crate::FlightOrigin::placeholder(Some("ada".into())),
    );
    let int_lyra = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse:lyra/interrupt").with_json_body(&json!({})),
    );
    assert_eq!(int_lyra.status, 200, "{:?}", int_lyra.json_value());
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .is_none(),
            "interrupting Lyra's concrete route must clear Lyra's Concrete flight"
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_some(),
            "interrupting Lyra's concrete route must preserve Ada's Placeholder flight on muse-ada"
        );
    }

    // 4) Empty-ID reset isolation: with Lyra's route absent and an UNOWNED Concrete flight
    //    (owner_persona: None) on ("muse-ada", Some("muse")), resetting Ada's empty-ID route
    //    (placeholder_sweep_only = allow_empty_id_placeholder = true) must clear ONLY Ada's
    //    Placeholder flight and preserve the unowned Concrete flight.
    {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.entries.remove("lyra");
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    }
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "muse-ada",
        Some(&[]),
        Some("muse"),
        crate::FlightOrigin::concrete(None),
    );
    let reset_keys = std::collections::BTreeSet::from(["muse-ada", "muse:ada", "ada"]);
    api::clear_reset_queue_state_with_scope_for_test(
        &hub,
        &reset_keys,
        Some("muse"),
        Some("ada"),
        true,
    )
    .unwrap();
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_none(),
            "resetting Ada's empty-ID route must clear Ada's Placeholder flight"
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .is_some(),
            "resetting Ada's empty-ID route must preserve an unowned Concrete flight on muse-ada"
        );
    }
}

#[test]
fn jarvis_766_concrete_persona_change_preserves_fifo_and_fences_on_post_and_drain() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let native_id = "muse-concrete-rename-1";

    let set_single_route = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    // 1) Queue a concrete row under persona "alpha" on `native_id`, then clear in-flight,
    //    write an idle transcript, and re-register the same concrete native session under "beta".
    set_single_route("alpha", native_id);
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        native_id,
        Some(&[]),
        Some("muse"),
        crate::FlightOrigin::concrete(Some("alpha".into())),
    );
    let p_alpha = post(&hub, "muse:alpha", false, false);
    assert_eq!(p_alpha["queued"], true, "{p_alpha}");
    let alpha_id = p_alpha["prompt_id"].as_str().unwrap().to_owned();

    hub.clear_session_in_flight(native_id);
    extra_write_idle_muse_transcript(tmp.path(), native_id);
    set_single_route("beta", native_id);

    // Ordinary POST on "muse:beta" must preserve same-session FIFO and queue behind "alpha"'s
    // concrete row rather than dispatching directly on the idle session.
    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    let p_beta = post(&hub, "muse:beta", false, false);
    assert_eq!(p_beta["queued"], true, "{p_beta}");
    assert_eq!(
        api::direct_delivery_calls(),
        0,
        "concrete POST after persona rename must not bypass queued row under previous persona"
    );
    let beta_id = p_beta["prompt_id"].as_str().unwrap().to_owned();

    // 2) Refused head under "alpha" must fence "beta"'s row during drain (`seen_destinations`
    //    must keep one concrete head slot per `(adapter, canonical)` regardless of persona).
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let row = guard
            .queues
            .get_mut(native_id)
            .unwrap()
            .iter_mut()
            .find(|r| r.id == alpha_id)
            .unwrap();
        row.delivery_state = crate::QueuedDeliveryState::Refused;
        row.delivery_error = Some("refused head".into());
        assert!(guard.checkpoint());
    }
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "beta's concrete row must not bypass alpha's refused head on the same concrete session"
        );
    }
    let q_after_refused = hub.session_queue(native_id);
    assert_eq!(q_after_refused.len(), 2);
    assert_eq!(q_after_refused[0].id, alpha_id);
    assert_eq!(q_after_refused[1].id, beta_id);

    // Non-vacuous drain control: restoring alpha's row to Pending drains alpha FIRST (1 call),
    // keeping beta queued until alpha completes.
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let row = guard
            .queues
            .get_mut(native_id)
            .unwrap()
            .iter_mut()
            .find(|r| r.id == alpha_id)
            .unwrap();
        row.delivery_state = crate::QueuedDeliveryState::Pending;
        row.delivery_error = None;
        assert!(guard.checkpoint());
    }
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "only FIFO head (alpha) may drain while both concrete rows share one head slot"
        );
    }
    let q_after_first = hub.session_queue(native_id);
    assert_eq!(q_after_first.len(), 1);
    assert_eq!(q_after_first[0].id, beta_id);

    // 3) Recovered Unconfirmed row queued under bare native ID persona (`Some(native_id)` as
    //    produced before route registration) must fence both ordinary POST and drain for "beta".
    hub.clear_session_in_flight(native_id);
    assert!(hub.remove_queued_prompt(native_id, &beta_id).is_some());
    let bare_recovered_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let (item, _) = guard
            .enqueue_direct_prompt(
                native_id,
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("muse".into()),
                    empty_id_placeholder: false,
                    pinned_native_session: true,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some(native_id.into()),
                    prompt: "pre-registration bare-id prompt".into(),
                    effective_body: "pre-registration bare-id prompt".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
                None,
                None,
            )
            .ok()
            .expect("enqueue bare-id concrete item");
        let row = guard
            .queues
            .get_mut(native_id)
            .unwrap()
            .iter_mut()
            .find(|r| r.id == item.id)
            .unwrap();
        row.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        row.admitted_current = false;
        assert!(guard.checkpoint());
        item.id
    };

    let fenced_resp = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse:beta/prompt")
            .with_json_body(&json!({"prompt": "post after bare-id recovery", "send_now": false})),
    );
    assert_eq!(
        fenced_resp.status,
        409,
        "recovered bare-id concrete row must fence ordinary POST after persona registration: {:?}",
        fenced_resp.json_value()
    );
    assert_eq!(
        fenced_resp.json_value().unwrap()["refusal_reason"],
        "queue_fenced",
        "{:?}",
        fenced_resp.json_value()
    );

    // Enqueue a pending row for "beta" behind the recovered bare-id row and verify drain refuses
    // to claim or deliver it.
    let pending_beta_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let (item, _) = guard
            .enqueue_direct_prompt(
                native_id,
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("muse".into()),
                    empty_id_placeholder: false,
                    pinned_native_session: true,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("beta".into()),
                    prompt: "pending beta behind recovered bare-id".into(),
                    effective_body: "pending beta behind recovered bare-id".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
                None,
                None,
            )
            .ok()
            .expect("enqueue pending beta item");
        item.id
    };
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            0,
            "drain must not claim beta's concrete item behind recovered bare-id concrete row"
        );
    }
    let remaining = hub.session_queue(native_id);
    assert_eq!(remaining.len(), 2);
    assert_eq!(remaining[0].id, bare_recovered_id);
    assert_eq!(remaining[1].id, pending_beta_id);

    // Non-vacuous control: removing the recovered bare-id row lets beta drain immediately.
    assert!(
        hub.remove_queued_prompt(native_id, &bare_recovered_id)
            .is_some()
    );
    {
        let _q = api::stub_queued_delivery_success();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
    }
    assert!(hub.session_queue(native_id).is_empty());
}

#[test]
fn jarvis_766_recovered_unconfirmed_lane_checks_concrete_destination_not_persona() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);

    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: None,
                tmux_pane: None,
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    // Half (a): Concrete session recovered Unconfirmed row owned by "alpha" still reports
    // `in_flight_unconfirmed = true` for FlightLane::Concrete when queried under persona "beta".
    let native_concrete = "muse-concrete-unconfirmed-1";
    let alpha_recovered_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let (item, _) = guard
            .enqueue_direct_prompt(
                native_concrete,
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("muse".into()),
                    empty_id_placeholder: false,
                    pinned_native_session: true,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("alpha".into()),
                    prompt: "recovered concrete unconfirmed under alpha".into(),
                    effective_body: "recovered concrete unconfirmed under alpha".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
                None,
                None,
            )
            .ok()
            .expect("enqueue alpha recovered concrete row");
        let row = guard
            .queues
            .get_mut(native_concrete)
            .unwrap()
            .iter_mut()
            .find(|r| r.id == item.id)
            .unwrap();
        row.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        row.admitted_current = false;
        assert!(guard.checkpoint());
        item.id
    };
    assert!(
        hub.session_in_flight_unconfirmed_for_adapter_in_lane(
            native_concrete,
            Some("muse"),
            crate::FlightLane::Concrete,
            Some("beta"),
        ),
        "concrete recovered Unconfirmed row owned by alpha must remain visible when queried with persona beta"
    );
    register("beta", native_concrete);
    let beta_queue = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:beta/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(
        beta_queue["in_flight_unconfirmed"], true,
        "GET /muse:beta/queue must surface recovered concrete Unconfirmed state after persona rename: {beta_queue}"
    );
    assert!(
        hub.remove_queued_prompt(native_concrete, &alpha_recovered_id)
            .is_some()
    );

    // Half (b): Recovered Unconfirmed row pinned to "native-first" sitting under physical key
    // "muse-ada" owned by "ada" must report `false` for FlightLane::Concrete on "muse-ada"
    // with owner_persona = Some("ada") (and false for Placeholder since it is pinned).
    let pinned_first_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let (item, _) = guard
            .enqueue_direct_prompt(
                "muse-ada",
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("muse".into()),
                    empty_id_placeholder: false,
                    pinned_native_session: true,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("ada".into()),
                    prompt: "recovered row pinned to native-first".into(),
                    effective_body: "recovered row pinned to native-first".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
                None,
                None,
            )
            .ok()
            .expect("enqueue row under muse-ada");
        let row = guard
            .queues
            .get_mut("muse-ada")
            .unwrap()
            .iter_mut()
            .find(|r| r.id == item.id)
            .unwrap();
        row.pinned_native_id = Some("native-first".into());
        row.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        row.admitted_current = false;
        assert!(guard.checkpoint());
        item.id
    };
    assert!(
        !hub.session_in_flight_unconfirmed_for_adapter_in_lane(
            "muse-ada",
            Some("muse"),
            crate::FlightLane::Concrete,
            Some("ada"),
        ),
        "recovered Unconfirmed row pinned to native-first under muse-ada must NOT leak in_flight_unconfirmed onto concrete muse-ada"
    );
    assert!(
        !hub.session_in_flight_unconfirmed_for_adapter_in_lane(
            "muse-ada",
            Some("muse"),
            crate::FlightLane::Placeholder,
            Some("ada"),
        ),
        "pinned recovered row must NOT leak into Placeholder lane either"
    );
    register("ada", "muse-ada");
    let ada_concrete_queue = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(
        ada_concrete_queue["in_flight_unconfirmed"], false,
        "GET /muse:ada/queue on concrete muse-ada must not leak native-first's recovered unconfirmed state: {ada_concrete_queue}"
    );
    assert!(
        hub.remove_queued_prompt("muse-ada", &pinned_first_id)
            .is_some()
    );

    // Non-vacuous Codex legacy-prefix control: recovered row under `codex-<uuid>` with
    // `intended_codex_thread_id = Some(<uuid>)` owned by "alpha" still reports `true` for
    // FlightLane::Concrete when queried on `codex-<uuid>` with persona "beta".
    let legacy_key = format!("{}{THREAD}", crate::codex_route::LEGACY_SESSION_ID_PREFIX);
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let (item, _) = guard
            .enqueue_direct_prompt(
                &legacy_key,
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("codex".into()),
                    empty_id_placeholder: false,
                    pinned_native_session: true,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("alpha".into()),
                    prompt: "codex legacy recovered unconfirmed".into(),
                    effective_body: "codex legacy recovered unconfirmed".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
                None,
                None,
            )
            .ok()
            .expect("enqueue codex legacy row");
        let row = guard
            .queues
            .get_mut(&legacy_key)
            .unwrap()
            .iter_mut()
            .find(|r| r.id == item.id)
            .unwrap();
        row.intended_codex_thread_id = Some(THREAD.into());
        row.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        row.admitted_current = false;
        assert!(guard.checkpoint());
    }
    assert!(
        hub.session_in_flight_unconfirmed_for_adapter_in_lane(
            &legacy_key,
            Some("codex"),
            crate::FlightLane::Concrete,
            Some("beta"),
        ),
        "codex legacy-prefixed recovered row must still match its legacy queue key across persona rename"
    );

    // Non-vacuous Placeholder lane control: legacy non-pinned recovered row under "muse-ada"
    // owned by "ada" matches (Placeholder, Some("ada")) and does NOT match (Placeholder, Some("lyra")).
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let (item, _) = guard
            .enqueue_direct_prompt(
                "muse-ada",
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("muse".into()),
                    empty_id_placeholder: false,
                    pinned_native_session: false,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("ada".into()),
                    prompt: "legacy non-pinned recovered row".into(),
                    effective_body: "legacy non-pinned recovered row".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
                None,
                None,
            )
            .ok()
            .expect("enqueue legacy non-pinned row");
        let row = guard
            .queues
            .get_mut("muse-ada")
            .unwrap()
            .iter_mut()
            .find(|r| r.id == item.id)
            .unwrap();
        row.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
        row.admitted_current = false;
        assert!(guard.checkpoint());
    }
    assert!(
        hub.session_in_flight_unconfirmed_for_adapter_in_lane(
            "muse-ada",
            Some("muse"),
            crate::FlightLane::Placeholder,
            Some("ada"),
        ),
        "legacy non-pinned recovered row must match its owner in Placeholder lane"
    );
    assert!(
        !hub.session_in_flight_unconfirmed_for_adapter_in_lane(
            "muse-ada",
            Some("muse"),
            crate::FlightLane::Placeholder,
            Some("lyra"),
        ),
        "legacy non-pinned recovered row must not match a different persona in Placeholder lane"
    );
}

#[test]
fn check_766_pinned_rename() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    register("ada", "");
    assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
    register("ada", "muse-ada");
    let get = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
    );
    assert_eq!(get.json_value().unwrap()["is_busy"], true);
    register("beta", "muse-ada");
    let next = post(&hub, "muse:beta", false, false);
    eprintln!(
        "ordinary beta POST after pin and rename queued={} calls={}",
        next["queued"],
        api::direct_delivery_calls()
    );
    assert_eq!(next["queued"], true);
}

#[test]
fn check_766_concrete_interrupt() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    register("alpha", OTHER);
    extra_write_idle_muse_transcript(tmp.path(), OTHER);
    assert_eq!(post(&hub, "muse:alpha", false, false)["delivered"], true);
    register("beta", OTHER);
    let interrupt = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse:beta/interrupt").with_json_body(&json!({})),
    );
    eprintln!(
        "interrupt status={} {:?}",
        interrupt.status,
        interrupt.json_value()
    );
    assert_eq!(interrupt.status, 200);
    let next = post(&hub, "muse:beta", false, false);
    eprintln!(
        "beta POST after interrupt queued={} calls={}",
        next["queued"],
        api::direct_delivery_calls()
    );
    assert_eq!(next["delivered"], true);
}

#[test]
fn resolution_766_view() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let mut hub = state(&tmp);
    hub.config.peer_token = Some("peer-tok-secret".into());
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    register("ada", "");
    std::thread::sleep(std::time::Duration::from_millis(5));
    register("lyra", "muse-ada");
    extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();
    assert_eq!(post(&hub, "muse:lyra", false, false)["delivered"], true);
    let q = post(&hub, "muse:lyra", false, false);
    assert_eq!(q["queued"], true, "{q}");
    let pid = q["prompt_id"].as_str().unwrap();
    let get = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
    );
    let r = get.json_value().unwrap();
    let del = handle_http_request(
        &hub,
        &extra_owner_req("DELETE", &format!("/api/v1/sessions/muse:ada/queue/{pid}")),
    );
    eprintln!(
        "ada GET={} contains Lyra={} delete status={} lyra rows left={}",
        get.status,
        r.to_string().contains(pid),
        del.status,
        hub.session_queue("muse-ada").len()
    );
    assert_eq!(get.status, 200);
    assert!(!r.to_string().contains(pid));
    assert_ne!(del.status, 200);
    assert_eq!(hub.session_queue("muse-ada").len(), 1);
}

#[test]
fn resolution_766_parity() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let mut hub = state(&tmp);
    hub.config.peer_token = Some("peer-tok-secret".into());
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    register("lyra", "muse-ada");
    std::thread::sleep(std::time::Duration::from_millis(5));
    register("beth", "lyra");
    std::thread::sleep(std::time::Duration::from_millis(5));
    register("ada", "");
    for id in ["lyra", "muse-ada"] {
        let path = ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), id);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            path,
            json!({"type":"user","message":{"role":"user","content":format!("turn for {id}")}})
                .to_string(),
        )
        .unwrap();
    }
    crate::discovery::invalidate_route_discovery_cache();
    let _d = api::stub_direct_delivery_success();
    let get = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/lyra/transcript"),
    );
    let read = get.json_value().unwrap();
    eprintln!(
        "GET={} target={:?} resolved={:?} turns={:?}",
        get.status, read["session_id"], read["resolved_session_id"], read["turns"]
    );
    let send = handle_http_request(
        &hub,
        &HttpRequest::new("POST", "/api/v1/sessions/lyra/prompt")
            .with_header("Authorization", "Bearer peer-tok-secret")
            .with_json_body(&json!({"prompt":"test","send_now":false})),
    );
    let outcome = send.json_value().unwrap();
    eprintln!(
        "POST={} target={:?} persona={:?} queued={:?}",
        send.status, outcome["session_id"], outcome["persona"], outcome["queued"]
    );
    assert_eq!(get.status, 200);
    assert_eq!(outcome["queued"], true);
    let expected_id = read["resolved_session_id"]
        .as_str()
        .unwrap_or_else(|| read["session_id"].as_str().unwrap());
    assert_eq!(outcome["session_id"], expected_id);
}

#[test]
fn resolution_766_view_mutations_and_reverse_lane_isolation() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    register("ada", "");
    std::thread::sleep(std::time::Duration::from_millis(5));
    register("lyra", "muse-ada");
    extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();
    api::reset_direct_delivery_calls();
    api::reset_queued_delivery_calls();

    // Part A: Lyra queues a concrete row on "muse-ada"; Ada's placeholder target must get 404 on
    // PATCH and Send Now, and must not see Lyra's row in GET /transcript.
    assert_eq!(post(&hub, "muse:lyra", false, false)["delivered"], true);
    let lyra_q = post(&hub, "muse:lyra", false, false);
    assert_eq!(lyra_q["queued"], true, "{lyra_q}");
    let lyra_pid = lyra_q["prompt_id"].as_str().unwrap().to_owned();

    let patch_by_ada = handle_http_request(
        &hub,
        &extra_owner_req(
            "PATCH",
            &format!("/api/v1/sessions/muse:ada/queue/{lyra_pid}"),
        )
        .with_json_body(&json!({ "prompt": "tampered" })),
    );
    assert_eq!(
        patch_by_ada.status,
        404,
        "Ada PATCH on Lyra concrete row must return 404: {:?}",
        patch_by_ada.json_value()
    );
    let send_now_by_ada = handle_http_request(
        &hub,
        &extra_owner_req(
            "POST",
            &format!("/api/v1/sessions/muse:ada/queue/{lyra_pid}/send-now"),
        )
        .with_json_body(&json!({})),
    );
    assert_eq!(
        send_now_by_ada.status,
        404,
        "Ada Send Now on Lyra concrete row must return 404: {:?}",
        send_now_by_ada.json_value()
    );
    assert_eq!(api::queued_delivery_calls(), 0);
    let ada_transcript = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:ada/transcript"),
    );
    assert_eq!(ada_transcript.status, 503);
    assert!(
        !ada_transcript
            .json_value()
            .unwrap()
            .to_string()
            .contains(&lyra_pid),
        "Ada GET /transcript must not leak Lyra's concrete queue row"
    );

    // Part B (reverse): Ada delivers on placeholder and queues a placeholder row on "muse-ada";
    // Lyra's concrete target must not see or mutate Ada's row via GET/PATCH/DELETE/Send Now.
    assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
    let ada_q = post(&hub, "muse:ada", false, false);
    assert_eq!(ada_q["queued"], true, "{ada_q}");
    let ada_pid = ada_q["prompt_id"].as_str().unwrap().to_owned();

    let lyra_get_q = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    );
    let lyra_get_q_body = lyra_get_q.json_value().unwrap();
    assert_eq!(lyra_get_q.status, 200);
    assert!(lyra_get_q_body.to_string().contains(&lyra_pid));
    assert!(
        !lyra_get_q_body.to_string().contains(&ada_pid),
        "Lyra GET /queue must not leak Ada's placeholder row: {lyra_get_q_body}"
    );

    let lyra_get_t = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/transcript"),
    );
    let lyra_get_t_body = lyra_get_t.json_value().unwrap();
    assert_eq!(lyra_get_t.status, 200);
    assert!(lyra_get_t_body.to_string().contains(&lyra_pid));
    assert!(
        !lyra_get_t_body.to_string().contains(&ada_pid),
        "Lyra GET /transcript must not leak Ada's placeholder row: {lyra_get_t_body}"
    );

    let patch_by_lyra = handle_http_request(
        &hub,
        &extra_owner_req(
            "PATCH",
            &format!("/api/v1/sessions/muse:lyra/queue/{ada_pid}"),
        )
        .with_json_body(&json!({ "prompt": "tampered" })),
    );
    assert_eq!(patch_by_lyra.status, 404);
    let delete_by_lyra = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/muse:lyra/queue/{ada_pid}"),
        ),
    );
    assert_eq!(delete_by_lyra.status, 404);
    let send_now_by_lyra = handle_http_request(
        &hub,
        &extra_owner_req(
            "POST",
            &format!("/api/v1/sessions/muse:lyra/queue/{ada_pid}/send-now"),
        )
        .with_json_body(&json!({})),
    );
    assert_eq!(send_now_by_lyra.status, 404);
    assert_eq!(api::queued_delivery_calls(), 0);
    assert_eq!(hub.session_queue("muse-ada").len(), 2);

    // Control: Ada can PATCH and DELETE her own placeholder row without affecting Lyra's row.
    let patch_own = handle_http_request(
        &hub,
        &extra_owner_req(
            "PATCH",
            &format!("/api/v1/sessions/muse:ada/queue/{ada_pid}"),
        )
        .with_json_body(&json!({ "prompt": "updated by ada" })),
    );
    assert_eq!(patch_own.status, 200, "{:?}", patch_own.json_value());
    let patch_own_body = patch_own.json_value().unwrap();
    assert!(!patch_own_body.to_string().contains(&lyra_pid));
    let delete_own = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/muse:ada/queue/{ada_pid}"),
        ),
    );
    assert_eq!(delete_own.status, 200, "{:?}", delete_own.json_value());
    let remaining = hub.session_queue("muse-ada");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, lyra_pid);

    // Part C: Absent-route bare-key DELETE still succeeds cleanly.
    let orphan_id = {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let (item, _) = guard
            .enqueue_direct_prompt(
                "orphaned-bare-key",
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("muse".into()),
                    empty_id_placeholder: true,
                    pinned_native_session: false,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("ghost".into()),
                    prompt: "orphan row".into(),
                    effective_body: "orphan row".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
                None,
                None,
            )
            .ok()
            .expect("enqueue orphan row");
        item.id
    };
    let delete_orphan = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/orphaned-bare-key/queue/{orphan_id}"),
        ),
    );
    assert_eq!(
        delete_orphan.status,
        200,
        "absent-route bare-key DELETE must succeed: {:?}",
        delete_orphan.json_value()
    );
    assert!(hub.session_queue("orphaned-bare-key").is_empty());
}

#[test]
fn check_766_pinned_rename_queue_busy_and_drain_delivery() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for native_id in ["muse-ada", OTHER] {
        let tmp = private_dir();
        let hub = state(&tmp);
        let register = |name: &str, id: &str| {
            let path = hub.route_files().primary();
            let mut table = RouteTable::default();
            table.upsert_explicit_with_meta(
                name,
                VendorRoute::Muse {
                    session_id: id.into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some(format!("{name}:muse")),
                    tmux_pane: Some("%9".into()),
                },
                stamp::now(),
                Some(format!("muse:{name}")),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
            crate::discovery::invalidate_route_discovery_cache();
        };

        let _d = api::stub_direct_delivery_success();
        let _q = api::stub_queued_delivery_success();
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();

        register("ada", "");
        assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
        register("ada", native_id);
        let pin_get = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(pin_get["is_busy"], true, "{native_id}: {pin_get}");

        register("beta", native_id);
        let beta_post = post(&hub, "muse:beta", false, false);
        assert_eq!(beta_post["queued"], true, "{native_id}: {beta_post}");
        let beta_pid = beta_post["prompt_id"].as_str().unwrap().to_owned();

        // Before transcript growth, GET /sessions/muse:beta/queue must report is_busy == true
        // and keep beta's queued prompt waiting behind the pinned placeholder flight.
        let busy_get = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:beta/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(busy_get["is_busy"], true, "{native_id}: {busy_get}");
        assert!(busy_get.to_string().contains(&beta_pid));
        assert_eq!(api::queued_delivery_calls(), 0, "{native_id}");

        // Once the transcript grows idle, GET /sessions/muse:beta/queue drains ready queues,
        // clears the pinned placeholder flight, and delivers beta's queued prompt exactly once.
        extra_write_idle_muse_transcript(tmp.path(), native_id);
        let after_growth = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:beta/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "{native_id}: beta's prompt must deliver once after idle growth: {after_growth}"
        );
        assert!(
            hub.session_queue(native_id).is_empty(),
            "{native_id}: queue must be empty after drain"
        );
        {
            let guard = hub.prompt_queues.lock().unwrap();
            assert!(
                guard
                    .in_flight
                    .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                    .is_none(),
                "{native_id}: pinned placeholder flight must be cleared after idle growth"
            );
        }
    }
}

#[test]
fn check_766_concrete_interrupt_preserves_unrelated_placeholder_concrete_id_and_native_turn_guard()
{
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    let _d = api::stub_direct_delivery_success();
    api::reset_direct_delivery_calls();

    // Part A: alpha pins "" -> OTHER, then renames to beta -> OTHER (with both a pinned
    // placeholder flight on "muse-alpha" and a concrete flight on OTHER). Meanwhile:
    // - ada has an unpinned empty-ID placeholder flight on "muse-ada"
    // - gamma has an unrelated concrete session whose native session ID is literally "beta"
    register("alpha", "");
    assert_eq!(post(&hub, "muse:alpha", false, false)["delivered"], true);
    register("alpha", OTHER);
    let pin_q = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:alpha/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(pin_q["is_busy"], true, "{pin_q}");

    // Replace alpha with beta on OTHER and add a concrete flight owned by alpha as well.
    // Register gamma ("beta") and ada ("") BEFORE beta (OTHER) so bare "beta" resolves to
    // persona beta -> OTHER while gamma's concrete session with native ID "beta" coexists.
    {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        table.upsert_explicit_with_meta(
            "gamma",
            VendorRoute::Muse {
                session_id: "beta".into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some("gamma:muse".into()),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some("muse:gamma".into()),
            None,
            false,
        );
        table.upsert_explicit_with_meta(
            "ada",
            VendorRoute::Muse {
                session_id: String::new(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some("ada:muse".into()),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some("muse:ada".into()),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    }
    std::thread::sleep(std::time::Duration::from_millis(5));
    register("beta", OTHER);
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        OTHER,
        Some(&[]),
        Some("muse"),
        crate::FlightOrigin::concrete(Some("alpha".into())),
    );
    assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
    extra_write_idle_muse_transcript(tmp.path(), "beta");
    assert_eq!(post(&hub, "muse:gamma", false, false)["delivered"], true);

    // Interrupt via bare persona "beta" (canonical_id = OTHER): must clear BOTH OTHER's
    // concrete flight AND alpha's pinned placeholder flight on "muse-alpha", while preserving
    // ada's placeholder on "muse-ada" AND gamma's concrete flight on native ID "beta".
    let int_beta = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/beta/interrupt").with_json_body(&json!({})),
    );
    assert_eq!(int_beta.status, 200, "{:?}", int_beta.json_value());
    assert_eq!(int_beta.json_value().unwrap()["session_id"], OTHER);
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane(OTHER, Some("muse"), crate::FlightLane::Concrete)
                .is_none(),
            "interrupting renamed beta must clear alpha's concrete flight on OTHER"
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-alpha", Some("muse"), crate::FlightLane::Placeholder)
                .is_none(),
            "interrupting renamed beta must clear alpha's pinned placeholder flight for OTHER"
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_some(),
            "interrupting beta must preserve ada's unrelated placeholder flight"
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("beta", Some("muse"), crate::FlightLane::Concrete)
                .is_some(),
            "interrupting bare persona beta (canonical OTHER) must NOT clear gamma's concrete flight whose native ID is 'beta'"
        );
    }
    extra_write_idle_muse_transcript(tmp.path(), OTHER);
    let beta_next = post(&hub, "muse:beta", false, false);
    assert_eq!(beta_next["delivered"], true, "{beta_next}");

    // Part B: Colliding same-key placeholder: interrupting renamed concrete delta on "muse-ada"
    // clears delta/lyra's concrete flight while preserving ada's colliding placeholder on "muse-ada".
    register("delta", "muse-ada");
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        "muse-ada",
        Some(&[]),
        Some("muse"),
        crate::FlightOrigin::concrete(Some("lyra".into())),
    );
    let int_delta = handle_http_request(
        &hub,
        &extra_owner_req("POST", "/api/v1/sessions/muse:delta/interrupt")
            .with_json_body(&json!({})),
    );
    assert_eq!(int_delta.status, 200, "{:?}", int_delta.json_value());
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .is_none(),
            "interrupting renamed delta must clear lyra's concrete flight on muse-ada"
        );
        assert!(
            guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .is_some(),
            "interrupting concrete delta on muse-ada must preserve ada's colliding placeholder flight"
        );
    }

    // Part C: INTERRUPT_METHOD_NATIVE_TURN guard keeps the concrete flight fenced until
    // normal completion proves idle.
    hub.mark_session_in_flight_from_observation_for_adapter_with_origin(
        THREAD,
        Some(&[]),
        Some("codex"),
        crate::FlightOrigin::concrete(Some("alpha".into())),
    );
    api::clear_in_flight_after_interrupt(
        &hub,
        &[],
        "codex:beta",
        THREAD,
        Some("beta"),
        "codex",
        fl_wire::dispatcher::INTERRUPT_METHOD_NATIVE_TURN,
        false,
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane(THREAD, Some("codex"), crate::FlightLane::Concrete)
                .is_some(),
            "INTERRUPT_METHOD_NATIVE_TURN must leave Codex concrete flight fenced"
        );
    }
    api::clear_in_flight_after_interrupt(
        &hub,
        &[],
        "codex:beta",
        THREAD,
        Some("beta"),
        "codex",
        fl_wire::dispatcher::INTERRUPT_METHOD_TMUX,
        false,
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        assert!(
            guard
                .in_flight
                .get_in_lane(THREAD, Some("codex"), crate::FlightLane::Concrete)
                .is_none(),
            "non-native-turn interrupt must clear renamed concrete flight"
        );
    }
}

#[test]
fn check_766_pinned_rename_fresh_placeholder_isolation_and_send_now_merge() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let write_routes = |hub: &HubState, entries: &[(&str, &str)]| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        for (name, id) in entries {
            table.upsert_explicit_with_meta(
                name,
                VendorRoute::Muse {
                    session_id: (*id).into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some(format!("{name}:muse")),
                    tmux_pane: Some("%9".into()),
                },
                stamp::now(),
                Some(format!("muse:{name}")),
                None,
                false,
            );
        }
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    // Part A: `ada` pins `"" -> native_id` (both OTHER and colliding `"muse-ada"`), renames to
    // `beta`, and fresh `ada` registers `""`. Fresh `ada` interrupt, queue read, unconfirmed row
    // delete, and ordinary POST must neither drop nor block on `beta`'s pinned flight; `beta`
    // stays busy until `native_id` grows idle.
    for native_id in [OTHER, "muse-ada"] {
        let tmp = private_dir();
        let hub = state(&tmp);
        let _d = api::stub_direct_delivery_success();
        let _q = api::stub_queued_delivery_success();
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();

        write_routes(&hub, &[("ada", "")]);
        assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);

        write_routes(&hub, &[("ada", native_id)]);
        let pin_q = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(pin_q["is_busy"], true, "{native_id}: {pin_q}");

        write_routes(&hub, &[("beta", native_id), ("ada", "")]);

        // 1) POST /muse:ada/interrupt must NOT drop beta's pinned placeholder flight.
        let int_ada = handle_http_request(
            &hub,
            &extra_owner_req("POST", "/api/v1/sessions/muse:ada/interrupt")
                .with_json_body(&json!({})),
        );
        assert_eq!(
            int_ada.status,
            200,
            "{native_id}: {:?}",
            int_ada.json_value()
        );
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let pinned = guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .expect("fresh ada interrupt must preserve beta's pinned placeholder flight");
            assert_eq!(pinned.origin.placeholder_first_native(), Some(native_id));
        }

        // 2) GET /muse:ada/queue must report fresh ada as NOT busy behind beta's pinned flight.
        let ada_q = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(
            ada_q["is_busy"], false,
            "{native_id}: fresh ada must not appear busy behind beta's pinned flight: {ada_q}"
        );

        // 3) Deleting an unconfirmed placeholder row for fresh ada must NOT unwind beta's pinned
        //    placeholder flight.
        let unconfirmed_id = {
            let mut guard = hub.prompt_queues.lock().unwrap();
            let (mut item, _) = guard
                .enqueue_direct_prompt(
                    "muse-ada",
                    crate::DirectPromptInput {
                        queue_target: None,
                        claude_terminal: false,
                        claude_binding: None,
                        intended_vendor: Some("muse".into()),
                        empty_id_placeholder: true,
                        pinned_native_session: false,
                        intended_codex_thread_id: None,
                        codex_registration: None,
                        persona: Some("ada".into()),
                        prompt: "fresh ada unconfirmed".into(),
                        effective_body: "fresh ada unconfirmed".into(),
                        by: "owner".into(),
                        attachments: vec![],
                    },
                    None,
                    None,
                )
                .ok()
                .expect("enqueue fresh ada placeholder row");
            item.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
            let row = guard
                .queues
                .get_mut("muse-ada")
                .unwrap()
                .iter_mut()
                .find(|r| r.id == item.id)
                .unwrap();
            row.delivery_state = crate::QueuedDeliveryState::Unconfirmed;
            assert!(guard.checkpoint());
            if let Some(flight) = guard.in_flight.get_exact_key_mut(&(
                "muse-ada".into(),
                Some("muse".into()),
                crate::FlightLane::Placeholder,
            )) {
                flight.require_observed_completion = true;
                flight.unwind_queue_keys = Some(("muse-ada".into(), "muse-ada".into()));
            }
            item.id
        };
        let del = handle_http_request(
            &hub,
            &extra_owner_req(
                "DELETE",
                &format!("/api/v1/sessions/muse:ada/queue/{unconfirmed_id}"),
            ),
        );
        assert_eq!(del.status, 200, "{native_id}: {:?}", del.json_value());
        {
            let mut guard = hub.prompt_queues.lock().unwrap();
            let flight = guard
                .in_flight
                .get_exact_key_mut(&(
                    "muse-ada".into(),
                    Some("muse".into()),
                    crate::FlightLane::Placeholder,
                ))
                .expect("deleting fresh ada unconfirmed row must NOT unwind beta's pinned flight");
            assert_eq!(flight.origin.placeholder_first_native(), Some(native_id));
            // Restore clean completion flags for step 4's idle-growth control check.
            flight.require_observed_completion = false;
            flight.unwind_queue_keys = None;
        }

        // 4) Ordinary POST /muse:ada/prompt must deliver directly (not block behind beta's pinned
        //    flight), promoting beta's flight to Concrete on `native_id` while beta stays busy
        //    until `native_id` grows idle.
        let ada_send = post(&hub, "muse:ada", false, false);
        assert_eq!(
            ada_send["delivered"], true,
            "{native_id}: fresh ada ordinary POST must deliver: {ada_send}"
        );
        assert_eq!(ada_send["queued"], false, "{native_id}: {ada_send}");
        assert_eq!(api::direct_delivery_calls(), 2, "{native_id}");
        {
            let guard = hub.prompt_queues.lock().unwrap();
            assert!(
                guard
                    .in_flight
                    .get_in_lane(native_id, Some("muse"), crate::FlightLane::Concrete)
                    .is_some(),
                "{native_id}: beta's pinned flight must promote to Concrete on {native_id}"
            );
            let fresh_flight = guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .expect("fresh ada must hold its own unpinned placeholder flight");
            assert_eq!(fresh_flight.origin.placeholder_first_native(), None);
        }

        let beta_q = post(&hub, "muse:beta", false, false);
        assert_eq!(
            beta_q["queued"], true,
            "{native_id}: beta must remain busy until {native_id} grows idle: {beta_q}"
        );
        extra_write_idle_muse_transcript(tmp.path(), native_id);
        let beta_after_idle = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:beta/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "{native_id}: beta's queued prompt must drain once {native_id} grows idle: {beta_after_idle}"
        );
        {
            let guard = hub.prompt_queues.lock().unwrap();
            assert!(
                guard
                    .in_flight
                    .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                    .is_some(),
                "{native_id}: beta's idle growth must preserve fresh ada's placeholder flight"
            );
        }
    }

    // Part B (Finding #4): `ada` pins `"" -> OTHER` with dispatch uncertainty, renames to `beta`,
    // and `beta` dispatches `send_now` on `OTHER`. `("muse-ada", Placeholder)` must be removed
    // and merged into `(OTHER, Concrete)` via `merge_promoted_flight_into`, preserving uncertainty.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();

        write_routes(&hub, &[("ada", "")]);
        {
            let decision = hub.admit_direct_prompt_with_codex_alias(
                "muse-ada",
                "muse:ada",
                None,
                &[],
                Some("muse"),
                false,
                false,
                false,
                crate::DirectPromptActivity::Idle,
                crate::DirectPromptInput {
                    queue_target: None,
                    claude_terminal: false,
                    claude_binding: None,
                    intended_vendor: Some("muse".into()),
                    empty_id_placeholder: true,
                    pinned_native_session: false,
                    intended_codex_thread_id: None,
                    codex_registration: None,
                    persona: Some("ada".into()),
                    prompt: "unwound placeholder".into(),
                    effective_body: "unwound placeholder".into(),
                    by: "owner".into(),
                    attachments: vec![],
                },
            );
            let crate::DirectPromptDecision::Dispatch(claim) = decision else {
                panic!("empty-id ada admission must dispatch");
            };
            drop(claim);
        }
        write_routes(&hub, &[("ada", OTHER)]);
        let pin_q = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(pin_q["is_busy"], true, "{pin_q}");
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let pinned = guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .expect("pinned placeholder must exist before rename");
            assert_eq!(pinned.origin.placeholder_first_native(), Some(OTHER));
            assert!(pinned.require_observed_completion);
        }

        write_routes(&hub, &[("beta", OTHER), ("ada", "")]);
        let beta_send_now = post(&hub, "muse:beta", true, false);
        assert_eq!(beta_send_now["delivered"], true, "{beta_send_now}");
        {
            let guard = hub.prompt_queues.lock().unwrap();
            assert!(
                guard
                    .in_flight
                    .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                    .is_none(),
                "beta send_now on OTHER must promote and remove pinned (muse-ada, Placeholder)"
            );
            let concrete = guard
                .in_flight
                .get_in_lane(OTHER, Some("muse"), crate::FlightLane::Concrete)
                .expect("beta send_now must merge pinned flight into (OTHER, Concrete)");
            assert!(concrete.origin.is_concrete());
            assert!(
                concrete.require_observed_completion && concrete.unknown_overridden,
                "merged flight must preserve uncertainty (require_observed_completion={}, unknown_overridden={})",
                concrete.require_observed_completion,
                concrete.unknown_overridden
            );
        }
        // Non-vacuous control: idle growth on OTHER cannot clear the merged uncertain flight.
        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        let after_idle = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:beta/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(after_idle["is_busy"], true, "{after_idle}");
        assert_eq!(after_idle["in_flight_unconfirmed"], true, "{after_idle}");
    }
}

#[test]
fn check_766_concrete_drain_after_rename_preserves_fresh_placeholder_flight() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let write_routes = |entries: &[(&str, &str)]| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        for (name, id) in entries {
            table.upsert_explicit_with_meta(
                name,
                VendorRoute::Muse {
                    session_id: (*id).into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some(format!("{name}:muse")),
                    tmux_pane: Some("%9".into()),
                },
                stamp::now(),
                Some(format!("muse:{name}")),
                None,
                false,
            );
        }
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();
    api::reset_direct_delivery_calls();
    api::reset_queued_delivery_calls();

    // Concrete `ada` on OTHER delivers p1 and queues p2 (`!empty_id_placeholder`, `persona = ada`).
    write_routes(&[("ada", OTHER)]);
    extra_write_idle_muse_transcript(tmp.path(), OTHER);
    assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
    let p2 = post(&hub, "muse:ada", false, false);
    assert_eq!(p2["queued"], true, "{p2}");
    assert_eq!(hub.session_queue(OTHER).len(), 1);
    assert!(!hub.session_queue(OTHER)[0].empty_id_placeholder);
    assert_eq!(hub.session_queue(OTHER)[0].persona.as_deref(), Some("ada"));

    // `ada` renames to `beta` (OTHER), and fresh `ada` ("") starts an active placeholder flight on
    // `"muse-ada"`.
    write_routes(&[("beta", OTHER), ("ada", "")]);
    let fresh_ada = post(&hub, "muse:ada", false, false);
    assert_eq!(fresh_ada["delivered"], true, "{fresh_ada}");
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let ph = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
            .expect("fresh ada must have an active placeholder flight");
        assert_eq!(ph.origin.owner_persona(), Some("ada"));
        assert_eq!(ph.origin.placeholder_first_native(), None);
    }

    // OTHER grows idle (new user+assistant turn beyond p1's baseline). Draining p2 must deliver p2
    // on OTHER WITHOUT pinning or deleting fresh `ada`'s active placeholder flight!
    let other_path = ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), OTHER);
    let grown = concat!(
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"muse question\"}}\n",
        "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"muse answer\"}}\n",
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"follow-up\"}}\n",
        "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"done\"}}\n",
    );
    fs::write(&other_path, grown).unwrap();
    api::drain_ready_session_queues(&hub);

    assert_eq!(
        api::queued_delivery_calls(),
        1,
        "p2 must drain on OTHER without blocking on fresh ada's placeholder flight"
    );
    assert!(
        hub.session_queue(OTHER).is_empty(),
        "OTHER queue must be drained"
    );
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let ph = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
            .expect("draining renamed concrete p2 must NOT delete fresh ada's placeholder flight");
        assert_eq!(ph.origin.owner_persona(), Some("ada"));
        assert_eq!(
            ph.origin.placeholder_first_native(),
            None,
            "draining renamed concrete p2 must NOT pin fresh ada's placeholder flight to OTHER"
        );
    }
    let ada_queue = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(
        ada_queue["is_busy"], true,
        "fresh ada must remain busy on its untouched placeholder flight: {ada_queue}"
    );
}

#[test]
fn resolution_766_queue_isolation_broadcasts_and_renamed_concrete_placeholder() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let write_routes = |hub: &HubState, entries: &[(&str, &str)]| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        for (name, id) in entries {
            table.upsert_explicit_with_meta(
                name,
                VendorRoute::Muse {
                    session_id: (*id).into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some(format!("{name}:muse")),
                    tmux_pane: Some("%9".into()),
                },
                stamp::now(),
                Some(format!("muse:{name}")),
                None,
                false,
            );
        }
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let drain_frames =
        |rx: &mut tokio::sync::broadcast::Receiver<crate::HubWsFrame>| -> Vec<crate::HubWsFrame> {
            let mut out = Vec::new();
            while let Ok(frame) = rx.try_recv() {
                out.push(frame);
            }
            out
        };

    // Part A: `ada` ("") + `lyra` ("muse-ada") — direct POST, queued POST, and drain broadcasts
    // must never leak the other lane's queued rows in either HTTP responses or WebSocket events.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        let _d = api::stub_direct_delivery_success();
        let _q = api::stub_queued_delivery_success();
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();

        write_routes(&hub, &[("ada", ""), ("lyra", "muse-ada")]);
        extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
        assert_eq!(post(&hub, "muse:lyra", false, false)["delivered"], true);
        let lyra_q1 = post(&hub, "muse:lyra", false, false);
        assert_eq!(lyra_q1["queued"], true, "{lyra_q1}");
        let lyra_pid1 = lyra_q1["prompt_id"].as_str().unwrap().to_owned();

        let mut frames = hub.subscribe();
        // Direct POST /muse:ada/prompt must not leak lyra_pid1 in response or WS broadcast.
        let ada_direct = post(&hub, "muse:ada", false, false);
        assert_eq!(ada_direct["delivered"], true, "{ada_direct}");
        assert!(
            !ada_direct["queue"].to_string().contains(&lyra_pid1),
            "direct POST /muse:ada/prompt response leaked lyra row: {ada_direct}"
        );
        let direct_frames = drain_frames(&mut frames);
        assert!(
            direct_frames.iter().any(|f| f.event == "prompt_sent"),
            "expected prompt_sent frame for direct ada dispatch"
        );
        for frame in &direct_frames {
            assert!(
                !frame.data.to_string().contains(&lyra_pid1),
                "direct POST /muse:ada/prompt WS frame leaked lyra row: {frame:?}"
            );
        }

        // Queued POST /muse:ada/prompt must include ada_pid and exclude lyra_pid1 in response & WS.
        let ada_queued = post(&hub, "muse:ada", false, false);
        assert_eq!(ada_queued["queued"], true, "{ada_queued}");
        let ada_pid = ada_queued["prompt_id"].as_str().unwrap().to_owned();
        assert!(ada_queued["queue"].to_string().contains(&ada_pid));
        assert!(
            !ada_queued["queue"].to_string().contains(&lyra_pid1),
            "queued POST /muse:ada/prompt response leaked lyra row: {ada_queued}"
        );
        let ada_q_frames = drain_frames(&mut frames);
        assert!(ada_q_frames.iter().any(|f| f.event == "queue_updated"));
        for frame in &ada_q_frames {
            assert!(
                !frame.data.to_string().contains(&lyra_pid1),
                "queued POST /muse:ada/prompt WS frame leaked lyra row: {frame:?}"
            );
        }

        // Reverse: queued POST /muse:lyra/prompt must exclude ada_pid in response & WS.
        let lyra_q2 = post(&hub, "muse:lyra", false, false);
        assert_eq!(lyra_q2["queued"], true, "{lyra_q2}");
        let lyra_pid2 = lyra_q2["prompt_id"].as_str().unwrap().to_owned();
        assert!(lyra_q2["queue"].to_string().contains(&lyra_pid1));
        assert!(lyra_q2["queue"].to_string().contains(&lyra_pid2));
        assert!(
            !lyra_q2["queue"].to_string().contains(&ada_pid),
            "queued POST /muse:lyra/prompt response leaked ada row: {lyra_q2}"
        );
        let lyra_q_frames = drain_frames(&mut frames);
        assert!(lyra_q_frames.iter().any(|f| f.event == "queue_updated"));
        for frame in &lyra_q_frames {
            assert!(
                !frame.data.to_string().contains(&ada_pid),
                "queued POST /muse:lyra/prompt WS frame leaked ada row: {frame:?}"
            );
        }

        // Drain broadcast for lyra must include remaining lyra_pid2 and exclude ada_pid.
        let muse_ada_path =
            ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), "muse-ada");
        let grown = concat!(
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"muse question\"}}\n",
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"muse answer\"}}\n",
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"turn 2\"}}\n",
            "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"done 2\"}}\n",
        );
        fs::write(&muse_ada_path, grown).unwrap();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        let drain_ws = drain_frames(&mut frames);
        assert!(drain_ws.iter().any(|f| f.event == "prompt_sent"));
        assert!(drain_ws.iter().any(|f| f.event == "queue_updated"));
        for frame in &drain_ws {
            assert!(
                !frame.data.to_string().contains(&ada_pid),
                "lyra drain WS frame leaked ada placeholder row: {frame:?}"
            );
        }

        // Direct POST /muse:lyra/prompt (after clearing lyra's remaining queue & concrete flight
        // while ada_pid stays queued) must not leak ada_pid in response or prompt_sent WS frame.
        assert!(hub.remove_queued_prompt("muse-ada", &lyra_pid2).is_some());
        hub.clear_session_in_flight_for_adapter_in_lane(
            "muse-ada",
            Some("muse"),
            crate::FlightLane::Concrete,
            Some("lyra"),
            false,
        );
        let _ = drain_frames(&mut frames);
        let lyra_direct = post(&hub, "muse:lyra", false, false);
        assert_eq!(lyra_direct["delivered"], true, "{lyra_direct}");
        assert!(
            !lyra_direct["queue"].to_string().contains(&ada_pid),
            "direct POST /muse:lyra/prompt response leaked ada row: {lyra_direct}"
        );
        for frame in &drain_frames(&mut frames) {
            assert!(
                !frame.data.to_string().contains(&ada_pid),
                "direct POST /muse:lyra/prompt WS frame leaked ada row: {frame:?}"
            );
        }
    }

    // Part B: Concrete `ada` ("muse-ada") queues a direct concrete row -> renames to `beta`
    // ("muse-ada") + fresh `ada` (""). Even though the concrete row has historical `persona = ada`,
    // fresh `ada` must NOT see, PATCH, DELETE, Send Now, block behind, or receive it in POST/WS.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        let _d = api::stub_direct_delivery_success();
        let _q = api::stub_queued_delivery_success();
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();

        write_routes(&hub, &[("ada", "muse-ada")]);
        extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
        assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
        let concrete_q = post(&hub, "muse:ada", false, false);
        assert_eq!(concrete_q["queued"], true, "{concrete_q}");
        let concrete_pid = concrete_q["prompt_id"].as_str().unwrap().to_owned();

        write_routes(&hub, &[("beta", "muse-ada"), ("ada", "")]);

        let ada_get = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(ada_get["is_busy"], false, "{ada_get}");
        assert!(
            !ada_get.to_string().contains(&concrete_pid),
            "fresh ada GET /queue must not see beta's renamed concrete row: {ada_get}"
        );
        assert_eq!(
            handle_http_request(
                &hub,
                &extra_owner_req(
                    "PATCH",
                    &format!("/api/v1/sessions/muse:ada/queue/{concrete_pid}"),
                )
                .with_json_body(&json!({ "prompt": "tamper" })),
            )
            .status,
            404
        );
        assert_eq!(
            handle_http_request(
                &hub,
                &extra_owner_req(
                    "DELETE",
                    &format!("/api/v1/sessions/muse:ada/queue/{concrete_pid}"),
                ),
            )
            .status,
            404
        );
        assert_eq!(
            handle_http_request(
                &hub,
                &extra_owner_req(
                    "POST",
                    &format!("/api/v1/sessions/muse:ada/queue/{concrete_pid}/send-now"),
                )
                .with_json_body(&json!({})),
            )
            .status,
            404
        );
        assert_eq!(api::queued_delivery_calls(), 0);

        let mut frames = hub.subscribe();
        let ada_post = post(&hub, "muse:ada", false, false);
        assert_eq!(
            ada_post["delivered"], true,
            "fresh ada must not block behind beta's renamed concrete row: {ada_post}"
        );
        assert!(!ada_post["queue"].to_string().contains(&concrete_pid));
        for frame in &drain_frames(&mut frames) {
            assert!(
                !frame.data.to_string().contains(&concrete_pid),
                "fresh ada direct POST WS frame leaked beta's concrete row: {frame:?}"
            );
        }

        let ada_q = post(&hub, "muse:ada", false, false);
        assert_eq!(ada_q["queued"], true, "{ada_q}");
        let ada_pid = ada_q["prompt_id"].as_str().unwrap().to_owned();
        assert!(ada_q["queue"].to_string().contains(&ada_pid));
        assert!(!ada_q["queue"].to_string().contains(&concrete_pid));
        for frame in &drain_frames(&mut frames) {
            assert!(
                !frame.data.to_string().contains(&concrete_pid),
                "fresh ada queued POST WS frame leaked beta's concrete row: {frame:?}"
            );
        }

        let beta_get = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:beta/queue"),
        )
        .json_value()
        .unwrap();
        assert!(beta_get.to_string().contains(&concrete_pid));
        assert!(!beta_get.to_string().contains(&ada_pid));
    }

    // Part C: Former empty-ID placeholder row pinned to `OTHER` (keyed under `"muse-ada"` with
    // `persona = ada`) now owned by live concrete `beta` (`OTHER`). Fresh `ada` (`""`) must NOT
    // see, mutate, or block behind `beta`'s pinned-to-OTHER row.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        let _d = api::stub_direct_delivery_success();
        api::reset_direct_delivery_calls();

        write_routes(&hub, &[("ada", "")]);
        assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
        let pinned_row = post(&hub, "muse:ada", false, false);
        assert_eq!(pinned_row["queued"], true, "{pinned_row}");
        let pinned_pid = pinned_row["prompt_id"].as_str().unwrap().to_owned();

        // Transition ada to OTHER so GET /queue drains and pins the placeholder row to OTHER.
        write_routes(&hub, &[("ada", OTHER)]);
        let _ = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        );
        assert_eq!(
            hub.session_queue("muse-ada")[0].pinned_native_id.as_deref(),
            Some(OTHER)
        );

        write_routes(&hub, &[("beta", OTHER), ("ada", "")]);
        let ada_get = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert!(
            !ada_get.to_string().contains(&pinned_pid),
            "fresh ada must not see beta's live-owned pinned_native_id row: {ada_get}"
        );
        assert_eq!(
            handle_http_request(
                &hub,
                &extra_owner_req(
                    "DELETE",
                    &format!("/api/v1/sessions/muse:ada/queue/{pinned_pid}"),
                ),
            )
            .status,
            404
        );
        let ada_send = post(&hub, "muse:ada", false, false);
        assert_eq!(
            ada_send["delivered"], true,
            "fresh ada must not block on beta's live-owned pinned_native_id row: {ada_send}"
        );
        assert!(!ada_send["queue"].to_string().contains(&pinned_pid));
    }
}

#[test]
fn resolution_766_transcript_isolation_and_case_insensitive_parity() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let register = |hub: &HubState, name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };

    // Part A & B: `beth` ("lyra") selected over `lyra` ("muse-ada"). Only "muse-ada" has turns.
    // Neither missing nor empty transcript for "lyra" may return "muse-ada"'s turns under "lyra".
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        register(&hub, "lyra", "muse-ada");
        std::thread::sleep(std::time::Duration::from_millis(5));
        register(&hub, "beth", "lyra");

        let muse_ada_path =
            ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), "muse-ada");
        fs::create_dir_all(muse_ada_path.parent().unwrap()).unwrap();
        fs::write(
            &muse_ada_path,
            json!({"type":"user","message":{"role":"user","content":"turn for muse-ada"}})
                .to_string(),
        )
        .unwrap();
        crate::discovery::invalidate_route_discovery_cache();

        // A: beth ("lyra") has NO transcript file -> must return 503, not lyra's turns.
        let missing = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/lyra/transcript"),
        );
        let missing_body = missing.json_value().unwrap();
        assert_eq!(
            missing.status, 503,
            "missing transcript for beth (lyra) must return 503, not lyra's turns: {missing_body}"
        );
        assert!(!missing_body.to_string().contains("turn for muse-ada"));

        // B: beth ("lyra") has an EMPTY transcript file -> must NOT return lyra's turns.
        let lyra_path = ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), "lyra");
        fs::create_dir_all(lyra_path.parent().unwrap()).unwrap();
        fs::write(&lyra_path, "").unwrap();
        crate::discovery::invalidate_route_discovery_cache();
        let empty = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/lyra/transcript"),
        );
        let empty_body = empty.json_value().unwrap();
        assert!(
            !empty_body.to_string().contains("turn for muse-ada"),
            "empty transcript for beth (lyra) must NOT return lyra's turns: {empty_body}"
        );
        if empty.status == 200 {
            assert_eq!(empty_body["resolved_session_id"], "lyra");
            assert_eq!(empty_body["turns"], json!([]));
        }
    }

    // Part C: Reverse order (`beth` registered first, `lyra` registered second) -> bare "lyra"
    // resolves to canonical "muse-ada". Must observe "muse-ada" (not "lyra"), and case-insensitive
    // bare "LYRA" must resolve identically in both HTTP and `lookup_one_route_session_with_routes`.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        register(&hub, "beth", "lyra");
        std::thread::sleep(std::time::Duration::from_millis(5));
        register(&hub, "lyra", "muse-ada");

        let lyra_path = ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), "lyra");
        fs::create_dir_all(lyra_path.parent().unwrap()).unwrap();
        fs::write(
            &lyra_path,
            json!({"type":"user","message":{"role":"user","content":"turn for lyra"}}).to_string(),
        )
        .unwrap();
        crate::discovery::invalidate_route_discovery_cache();

        let missing = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/lyra/transcript"),
        );
        let missing_body = missing.json_value().unwrap();
        assert_eq!(
            missing.status, 503,
            "bare lyra resolving to muse-ada with no transcript must return 503, not beth's turns: {missing_body}"
        );
        assert!(!missing_body.to_string().contains("turn for lyra"));

        let muse_ada_path =
            ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), "muse-ada");
        fs::create_dir_all(muse_ada_path.parent().unwrap()).unwrap();
        fs::write(
            &muse_ada_path,
            json!({"type":"user","message":{"role":"user","content":"turn for muse-ada"}})
                .to_string(),
        )
        .unwrap();
        crate::discovery::invalidate_route_discovery_cache();

        for req_id in ["lyra", "LYRA"] {
            let resp = handle_http_request(
                &hub,
                &extra_owner_req("GET", &format!("/api/v1/sessions/{req_id}/transcript")),
            );
            assert_eq!(resp.status, 200, "{req_id}: {:?}", resp.json_value());
            let body = resp.json_value().unwrap();
            assert_eq!(body["resolved_session_id"], "muse-ada", "{req_id}: {body}");
            assert!(
                body["turns"].to_string().contains("turn for muse-ada"),
                "{req_id}: {body}"
            );
            assert!(
                !body["turns"].to_string().contains("turn for lyra"),
                "{req_id}: {body}"
            );
        }

        let snap = crate::discovery::DiscoveryStoreSnapshot::default();
        let (one_upper, _) = crate::discovery::lookup_one_route_session_with_routes(
            &snap,
            hub.route_files(),
            "LYRA",
        )
        .expect("case-insensitive bare lookup must find lyra");
        assert_eq!(one_upper.id, "muse-ada");
        assert_eq!(one_upper.persona.as_deref(), Some("lyra"));
    }

    // Part D (Finding #6 & #7): Hosted `<vendor>:<persona>` lookup in `discovered_session_target`
    // prefers a concrete route over a colliding placeholder on the same `(adapter, id)`, and
    // `context_usage_for_adapter_from_sessions` skips `empty_id_placeholder` entries and prefers
    // `s.id == trimmed` over `s.persona == trimmed`.
    {
        let make_summary = |id: &str,
                            persona: &str,
                            empty_id_placeholder: bool,
                            transcript_path: Option<String>| {
            crate::discovery::DiscoveredSessionSummary {
                id: id.into(),
                source: "route".into(),
                adapter: "muse".into(),
                persona: Some(persona.into()),
                hosted_launch: None,
                status: "active".into(),
                updated_at: None,
                cwd: None,
                record_id: None,
                transcript_path,
                quota_usage: None,
                model: None,
                thinking_level: None,
                available_models: Vec::new(),
                context_usage: None,
                execution_mode: None,
                model_is_default: false,
                empty_id_placeholder,
            }
        };
        let sessions = vec![
            make_summary("muse-ada", "ada", true, None),
            make_summary("muse-ada", "Ada", false, None),
        ];
        let selected = api::discovered_session_target(&sessions, "muse:ada")
            .expect("hosted lookup must select colliding concrete route over placeholder");
        assert!(!selected.empty_id_placeholder);
        assert_eq!(selected.persona.as_deref(), Some("Ada"));

        // Verify `context_usage_for_adapter_from_sessions` skips `empty_id_placeholder` entries
        // and does not fall back from an `s.id == trimmed` concrete match to `s.persona == trimmed`.
        let tmp_ctx = private_dir();
        let grok_dir = tmp_ctx
            .path()
            .join(".grok")
            .join("sessions")
            .join("workspace")
            .join("grok-other");
        fs::create_dir_all(&grok_dir).unwrap();
        let chat = grok_dir.join("chat_history.jsonl");
        fs::write(&chat, "").unwrap();
        fs::write(
            grok_dir.join("signals.json"),
            json!({ "contextTokensUsed": 42, "contextWindowTokens": 128_000 }).to_string(),
        )
        .unwrap();
        let mut ph_entry = make_summary("grok-ada", "ada", true, Some(chat.display().to_string()));
        ph_entry.adapter = "grok".into();
        let mut beth_entry = make_summary("lyra", "beth", false, None);
        beth_entry.adapter = "grok".into();
        let mut lyra_entry = make_summary(
            "grok-other",
            "lyra",
            false,
            Some(chat.display().to_string()),
        );
        lyra_entry.adapter = "grok".into();

        let mut reads = crate::discovery::TranscriptReads::default();
        assert!(
            crate::discovery::context_usage_for_adapter_from_sessions(
                "grok-ada",
                Some("grok"),
                std::slice::from_ref(&ph_entry),
                Some(tmp_ctx.path()),
                &mut reads,
            )
            .is_none(),
            "context_usage must skip empty_id_placeholder entries"
        );
        let colliding_ctx = vec![beth_entry, lyra_entry.clone()];
        assert!(
            crate::discovery::context_usage_for_adapter_from_sessions(
                "lyra",
                Some("grok"),
                &colliding_ctx,
                Some(tmp_ctx.path()),
                &mut reads,
            )
            .is_none(),
            "context_usage must not fall back to persona match when concrete s.id == trimmed exists"
        );
        let concrete_usage = crate::discovery::context_usage_for_adapter_from_sessions(
            "grok-other",
            Some("grok"),
            &colliding_ctx,
            Some(tmp_ctx.path()),
            &mut reads,
        )
        .expect("non-vacuous control: concrete session context usage must be read");
        assert_eq!(concrete_usage.used_tokens, 42);
    }
}

#[test]
fn check_766_renamed_concrete_drain_and_send_now_preserve_colliding_and_uncertain_placeholder_flight()
 {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let write_routes = |hub: &HubState, entries: &[(&str, &str)]| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        for (name, id) in entries {
            table.upsert_explicit_with_meta(
                name,
                VendorRoute::Muse {
                    session_id: (*id).into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some(format!("{name}:muse")),
                    tmux_pane: Some("%9".into()),
                },
                stamp::now(),
                Some(format!("muse:{name}")),
                None,
                false,
            );
        }
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let grown_transcript = concat!(
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"muse question\"}}\n",
        "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"muse answer\"}}\n",
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"follow-up\"}}\n",
        "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"done\"}}\n",
    );

    // Part A: Colliding `"muse-ada"` — concrete `ada` queues `p2` and `p3`, renames to `beta`
    // (`"muse-ada"`), while fresh `ada` (`""`) holds an active unpinned placeholder flight with
    // dispatch uncertainty. Both drain (`p2`) and Send Now (`p3`) must leave fresh `ada`'s
    // placeholder flight intact (neither deleted nor merged into `beta`'s Concrete flight).
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        let _d = api::stub_direct_delivery_success();
        let _q = api::stub_queued_delivery_success();
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();

        write_routes(&hub, &[("ada", "muse-ada")]);
        extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
        assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
        let p2 = post(&hub, "muse:ada", false, false);
        let p3 = post(&hub, "muse:ada", false, false);
        assert_eq!(p2["queued"], true, "{p2}");
        assert_eq!(p3["queued"], true, "{p3}");
        let p3_id = p3["prompt_id"].as_str().unwrap().to_owned();
        assert_eq!(hub.session_queue("muse-ada").len(), 2);
        assert!(!hub.session_queue("muse-ada")[0].empty_id_placeholder);
        assert_eq!(
            hub.session_queue("muse-ada")[0].persona.as_deref(),
            Some("ada")
        );

        write_routes(&hub, &[("beta", "muse-ada"), ("ada", "")]);
        hub.mark_observed_prompt_dispatch(
            "muse-ada",
            Some("muse"),
            None,
            crate::ObservedPromptDispatch::Generic,
            Some(crate::UnconfirmedOrigin::Direct),
            crate::FlightOrigin::placeholder(Some("ada".into())),
        );

        let muse_ada_path =
            ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), "muse-ada");
        fs::write(&muse_ada_path, grown_transcript).unwrap();
        api::drain_ready_session_queues(&hub);
        assert_eq!(
            api::queued_delivery_calls(),
            1,
            "p2 must drain on colliding muse-ada"
        );
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let ph = guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .expect(
                    "draining beta's concrete row must NOT delete fresh ada's placeholder flight",
                );
            assert_eq!(ph.origin.owner_persona(), Some("ada"));
            assert_eq!(ph.origin.placeholder_first_native(), None);
            assert!(
                ph.direct_unconfirmed.is_some(),
                "fresh ada's uncertain placeholder flight must stay intact after drain"
            );
            let concrete = guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .expect("beta must have its own Concrete flight after drain");
            assert_eq!(concrete.origin.owner_persona(), Some("beta"));
            assert!(
                concrete.direct_unconfirmed.is_none(),
                "beta's Concrete flight must NOT merge fresh ada's dispatch uncertainty on drain"
            );
        }

        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/muse:beta/queue/{p3_id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
        assert_eq!(api::queued_delivery_calls(), 2);
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let ph = guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .expect("Send Now on beta's concrete row must NOT delete fresh ada's placeholder flight");
            assert_eq!(ph.origin.owner_persona(), Some("ada"));
            assert_eq!(ph.origin.placeholder_first_native(), None);
            assert!(
                ph.direct_unconfirmed.is_some(),
                "fresh ada's uncertain placeholder flight must stay intact after Send Now"
            );
            let concrete = guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
                .expect("beta must have its own Concrete flight after Send Now");
            assert_eq!(concrete.origin.owner_persona(), Some("beta"));
            assert!(
                concrete.direct_unconfirmed.is_none(),
                "beta's Concrete flight must NOT merge fresh ada's dispatch uncertainty on Send Now"
            );
        }
        let ada_queue = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(ada_queue["is_busy"], true, "{ada_queue}");
    }

    // Part B: Non-colliding `OTHER` with dispatch uncertainty on fresh `ada` (`""`) — guard
    // unwind, drain (`p2`), and Send Now (`p3`) on `beta` (`OTHER`) must all keep `owner_persona`
    // as `beta` and leave fresh `ada`'s unpinned uncertain placeholder flight on `"muse-ada"` intact.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        let _d = api::stub_direct_delivery_success();
        let _q = api::stub_queued_delivery_success();
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();

        write_routes(&hub, &[("ada", OTHER)]);
        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
        let p2 = post(&hub, "muse:ada", false, false);
        let p3 = post(&hub, "muse:ada", false, false);
        assert_eq!(p2["queued"], true, "{p2}");
        assert_eq!(p3["queued"], true, "{p3}");
        let p2_id = p2["prompt_id"].as_str().unwrap().to_owned();
        let p3_id = p3["prompt_id"].as_str().unwrap().to_owned();

        write_routes(&hub, &[("beta", OTHER), ("ada", "")]);
        hub.mark_observed_prompt_dispatch(
            "muse-ada",
            Some("muse"),
            None,
            crate::ObservedPromptDispatch::Generic,
            Some(crate::UnconfirmedOrigin::Direct),
            crate::FlightOrigin::placeholder(Some("ada".into())),
        );

        // Unfinished SessionDispatchGuard must record beta's live concrete persona, never historical ada.
        hub.clear_session_in_flight_for_adapter_in_lane(
            OTHER,
            Some("muse"),
            crate::FlightLane::Concrete,
            Some("beta"),
            false,
        );
        {
            let (_item, guard_claim) = hub
                .claim_queued_for_dispatch_with_siblings_for_persona(
                    OTHER,
                    OTHER,
                    None,
                    &[],
                    Some("muse"),
                    &p2_id,
                    false,
                    crate::ClaimConcretePersona::Resolved(Some("beta")),
                    None,
                )
                .expect("claim must succeed on OTHER");
            drop(guard_claim);
        }
        {
            let mut guard = hub.prompt_queues.lock().unwrap();
            let concrete = guard
                .in_flight
                .get_in_lane(OTHER, Some("muse"), crate::FlightLane::Concrete)
                .expect("dropped guard must record Concrete flight on OTHER");
            assert_eq!(concrete.origin.owner_persona(), Some("beta"));
            let ph = guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .expect("guard unwind must leave fresh ada's placeholder flight intact");
            assert_eq!(ph.origin.owner_persona(), Some("ada"));
            assert!(ph.direct_unconfirmed.is_some());
            // Reset p2 to Pending and restore concrete baseline for drain check.
            let row = guard
                .queues
                .get_mut(OTHER)
                .unwrap()
                .iter_mut()
                .find(|item| item.id == p2_id)
                .unwrap();
            row.delivery_state = crate::QueuedDeliveryState::Pending;
            row.delivery_error = None;
            assert!(guard.checkpoint());
        }
        hub.clear_session_in_flight_for_adapter_in_lane(
            OTHER,
            Some("muse"),
            crate::FlightLane::Concrete,
            Some("beta"),
            false,
        );

        let other_path = ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), OTHER);
        fs::write(&other_path, grown_transcript).unwrap();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let ph = guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .expect("drain on OTHER must NOT delete fresh ada's uncertain placeholder flight");
            assert_eq!(ph.origin.owner_persona(), Some("ada"));
            assert_eq!(ph.origin.placeholder_first_native(), None);
            assert!(ph.direct_unconfirmed.is_some());
            let concrete = guard
                .in_flight
                .get_in_lane(OTHER, Some("muse"), crate::FlightLane::Concrete)
                .expect("beta must have its Concrete flight on OTHER");
            assert_eq!(concrete.origin.owner_persona(), Some("beta"));
            assert!(concrete.direct_unconfirmed.is_none());
        }

        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/muse:beta/queue/{p3_id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
        assert_eq!(api::queued_delivery_calls(), 2);
        {
            let guard = hub.prompt_queues.lock().unwrap();
            let ph = guard
                .in_flight
                .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
                .expect(
                    "Send Now on OTHER must NOT delete fresh ada's uncertain placeholder flight",
                );
            assert_eq!(ph.origin.owner_persona(), Some("ada"));
            assert_eq!(ph.origin.placeholder_first_native(), None);
            assert!(ph.direct_unconfirmed.is_some());
            let concrete = guard
                .in_flight
                .get_in_lane(OTHER, Some("muse"), crate::FlightLane::Concrete)
                .expect("beta must have its Concrete flight on OTHER after Send Now");
            assert_eq!(concrete.origin.owner_persona(), Some("beta"));
            assert!(concrete.direct_unconfirmed.is_none());
        }
    }
}

#[test]
fn resolution_766_absent_concrete_route_drain_and_send_now_do_not_leak_placeholder_queue() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let write_routes = |entries: &[(&str, &str)]| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        for (name, id) in entries {
            table.upsert_explicit_with_meta(
                name,
                VendorRoute::Muse {
                    session_id: (*id).into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some(format!("{name}:muse")),
                    tmux_pane: Some("%9".into()),
                },
                stamp::now(),
                Some(format!("muse:{name}")),
                None,
                false,
            );
        }
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let drain_frames =
        |rx: &mut tokio::sync::broadcast::Receiver<crate::HubWsFrame>| -> Vec<crate::HubWsFrame> {
            let mut out = Vec::new();
            while let Ok(frame) = rx.try_recv() {
                out.push(frame);
            }
            out
        };

    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();
    api::reset_direct_delivery_calls();
    api::reset_queued_delivery_calls();

    // Concrete `ada` on colliding `"muse-ada"` delivers p1 and queues concrete p2, p3, p4.
    write_routes(&[("ada", "muse-ada")]);
    extra_write_idle_muse_transcript(tmp.path(), "muse-ada");
    assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
    let p2 = post(&hub, "muse:ada", false, false);
    let p3 = post(&hub, "muse:ada", false, false);
    let p4 = post(&hub, "muse:ada", false, false);
    assert_eq!(p2["queued"], true, "{p2}");
    assert_eq!(p3["queued"], true, "{p3}");
    assert_eq!(p4["queued"], true, "{p4}");
    let p2_id = p2["prompt_id"].as_str().unwrap().to_owned();
    let p3_id = p3["prompt_id"].as_str().unwrap().to_owned();
    let p4_id = p4["prompt_id"].as_str().unwrap().to_owned();

    // Concrete route on `"muse-ada"` is now absent; fresh `ada` (`""`) owns the placeholder route,
    // has an active unpinned placeholder flight, and queues a placeholder row `ada_ph` on `"muse-ada"`.
    write_routes(&[("ada", "")]);
    assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
    let ada_ph = post(&hub, "muse:ada", false, false);
    assert_eq!(ada_ph["queued"], true, "{ada_ph}");
    let ada_ph_id = ada_ph["prompt_id"].as_str().unwrap().to_owned();

    let mut frames = hub.subscribe();
    let muse_ada_path =
        ferrohost_muse_route_evidence::default_transcript_path(tmp.path(), "muse-ada");
    let grown = concat!(
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"muse question\"}}\n",
        "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"muse answer\"}}\n",
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"turn 2\"}}\n",
        "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"done 2\"}}\n",
    );
    fs::write(&muse_ada_path, grown).unwrap();
    api::drain_ready_session_queues(&hub);

    let drain_ws = drain_frames(&mut frames);
    assert!(
        drain_ws.iter().any(|f| f.event == "queue_updated"),
        "expected queue_updated WS frame for concrete p2 drain: {drain_ws:?}"
    );
    for frame in &drain_ws {
        assert!(
            frame.data["queue"].to_string().contains(&p2_id)
                && frame.data["queue"].to_string().contains(&p3_id),
            "concrete drain WS frame must include concrete rows p2/p3: {frame:?}"
        );
        assert!(
            !frame.data.to_string().contains(&ada_ph_id),
            "absent concrete route drain WS frame must NOT leak fresh ada's placeholder row: {frame:?}"
        );
    }
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let ph = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
            .expect("absent concrete route drain must NOT delete fresh ada's placeholder flight");
        assert_eq!(ph.origin.owner_persona(), Some("ada"));
        assert_eq!(ph.origin.placeholder_first_native(), None);
    }

    // Bare concrete Send Now on `"muse-ada"` with absent concrete route must also exclude `ada_ph`
    // from HTTP response and WS broadcasts while preserving fresh `ada`'s placeholder flight.
    let send_now = handle_http_request(
        &hub,
        &extra_owner_req(
            "POST",
            &format!("/api/v1/sessions/muse-ada/queue/{p3_id}/send-now"),
        )
        .with_json_body(&json!({})),
    );
    assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
    let send_now_body = send_now.json_value().unwrap();
    assert!(
        send_now_body["queue"].to_string().contains(&p4_id),
        "Send Now response must include remaining concrete row p4: {send_now_body}"
    );
    assert!(
        !send_now_body["queue"].to_string().contains(&ada_ph_id),
        "absent concrete route Send Now response must NOT leak fresh ada's placeholder row: {send_now_body}"
    );
    let send_now_ws = drain_frames(&mut frames);
    assert!(
        send_now_ws.iter().any(|f| f.event == "queue_updated"),
        "expected queue_updated WS frame for concrete p3 Send Now: {send_now_ws:?}"
    );
    for frame in &send_now_ws {
        assert!(
            frame.data["queue"].to_string().contains(&p4_id),
            "Send Now WS frame must include remaining concrete row p4: {frame:?}"
        );
        assert!(
            !frame.data.to_string().contains(&ada_ph_id),
            "absent concrete route Send Now WS frame must NOT leak fresh ada's placeholder row: {frame:?}"
        );
    }

    // Even when a concrete drain/Send Now records an unconfirmed Concrete flight and emits both
    // `prompt_sent` and `queue_updated` while the concrete route is absent, its flight origin
    // must stay `owner_persona = None` (never historical `ada`), exclude `ada_ph` from all
    // payloads, and leave fresh `ada`'s unpinned placeholder flight intact.
    let _err = api::stub_queued_delivery_error("transport failed");
    api::drain_ready_session_queues(&hub);
    let drain_err_ws = drain_frames(&mut frames);
    assert!(
        drain_err_ws
            .iter()
            .any(|f| f.event == "prompt_sent" && f.data["prompt_id"] == p2_id),
        "expected prompt_sent WS frame for concrete p2 unconfirmed drain: {drain_err_ws:?}"
    );
    assert!(
        drain_err_ws.iter().any(|f| f.event == "queue_updated"),
        "expected queue_updated WS frame for concrete p2 unconfirmed drain: {drain_err_ws:?}"
    );
    for frame in &drain_err_ws {
        assert!(
            frame.data["queue"].to_string().contains(&p3_id),
            "unconfirmed concrete drain WS frame must include concrete row p3: {frame:?}"
        );
        assert!(
            !frame.data.to_string().contains(&ada_ph_id),
            "absent concrete route unconfirmed drain WS frame must NOT leak fresh ada's placeholder row: {frame:?}"
        );
    }
    let send_now_err = handle_http_request(
        &hub,
        &extra_owner_req(
            "POST",
            &format!("/api/v1/sessions/muse-ada/queue/{p4_id}/send-now"),
        )
        .with_json_body(&json!({})),
    );
    assert_eq!(send_now_err.status, 200, "{:?}", send_now_err.json_value());
    let send_now_err_body = send_now_err.json_value().unwrap();
    assert!(
        send_now_err_body["queue"].to_string().contains(&p3_id),
        "absent concrete route unconfirmed Send Now response must include concrete row p3: {send_now_err_body}"
    );
    assert!(
        !send_now_err_body["queue"].to_string().contains(&ada_ph_id),
        "absent concrete route unconfirmed Send Now response must NOT leak fresh ada's placeholder row: {send_now_err_body}"
    );
    let send_now_err_ws = drain_frames(&mut frames);
    assert!(
        send_now_err_ws
            .iter()
            .any(|f| f.event == "prompt_sent" && f.data["prompt_id"] == p4_id),
        "expected prompt_sent WS frame for concrete p4 Send Now: {send_now_err_ws:?}"
    );
    assert!(
        send_now_err_ws.iter().any(|f| f.event == "queue_updated"),
        "expected queue_updated WS frame for concrete p4 Send Now: {send_now_err_ws:?}"
    );
    for frame in &send_now_err_ws {
        assert!(
            frame.data["queue"].to_string().contains(&p3_id),
            "absent concrete route unconfirmed Send Now WS frame must include concrete row p3: {frame:?}"
        );
        assert!(
            !frame.data.to_string().contains(&ada_ph_id),
            "absent concrete route unconfirmed Send Now WS frame must NOT leak fresh ada's placeholder row: {frame:?}"
        );
    }
    {
        let guard = hub.prompt_queues.lock().unwrap();
        let ph = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Placeholder)
            .expect(
                "absent concrete route Send Now must NOT delete fresh ada's placeholder flight",
            );
        assert_eq!(ph.origin.owner_persona(), Some("ada"));
        assert_eq!(ph.origin.placeholder_first_native(), None);
        let concrete = guard
            .in_flight
            .get_in_lane("muse-ada", Some("muse"), crate::FlightLane::Concrete)
            .expect("unconfirmed Send Now must record Concrete flight on muse-ada");
        assert_eq!(concrete.origin.owner_persona(), None);
    }
}

#[test]
fn retained_766_cancel_after_pin() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut lost = vec![];
    for collide in [false, true] {
        let tmp = private_dir();
        let hub = state(&tmp);
        let register = |name: &str, id: &str| {
            let path = hub.route_files().primary();
            let mut table = RouteTable::load(Some(&path));
            table.upsert_explicit_with_meta(
                name,
                VendorRoute::Muse {
                    session_id: id.into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some(format!("{name}:muse")),
                    tmux_pane: Some("%9".into()),
                },
                stamp::now(),
                Some(format!("muse:{name}")),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
            crate::discovery::invalidate_route_discovery_cache();
        };

        register("ada", "");
        if collide {
            std::thread::sleep(std::time::Duration::from_millis(5));
            register("lyra", "muse-ada");
        }
        let _d = api::stub_direct_delivery_success();
        let _q = api::stub_queued_delivery_success();
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();
        assert_eq!(post(&hub, "muse:ada", false, false)["delivered"], true);
        let second = post(&hub, "muse:ada", false, false);
        assert_eq!(second["queued"], true, "{second}");
        let id = second["prompt_id"].as_str().unwrap();
        let before = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        );
        eprintln!(
            "collide={collide} originally visible={}",
            before.json_value().unwrap().to_string().contains(id)
        );
        register("ada", OTHER);
        let third = post(&hub, OTHER, false, false);
        assert_eq!(third["queued"], true, "{third}");
        let raw = hub.session_queue("muse-ada");
        let row = raw.iter().find(|x| x.id == id).unwrap();
        eprintln!(
            "pinned={:?} state={:?}",
            row.pinned_native_id, row.delivery_state
        );
        assert_eq!(row.pinned_native_id.as_deref(), Some(OTHER));
        assert_eq!(api::queued_delivery_calls(), 0);
        let mut cancelled = false;
        for key in ["muse:ada", OTHER, "ada", "muse-ada"] {
            let path = format!("/api/v1/sessions/{key}/queue");
            let view = handle_http_request(&hub, &extra_owner_req("GET", &path));
            let deletion =
                handle_http_request(&hub, &extra_owner_req("DELETE", &format!("{path}/{id}")));
            eprintln!(
                "key={key} status={} visible={} delete={}",
                view.status,
                view.json_value().unwrap().to_string().contains(id),
                deletion.status
            );
            if deletion.status == 200 {
                cancelled = true;
                break;
            }
        }
        if !cancelled {
            lost.push(collide);
        }
        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();
        api::drain_ready_session_queues(&hub);
        eprintln!(
            "cancelled={cancelled} writes={} remaining native={} remaining physical={}",
            api::queued_delivery_calls(),
            hub.session_queue(OTHER).len(),
            hub.session_queue("muse-ada").len()
        );
    }
    assert!(
        lost.is_empty(),
        "cannot cancel after pin, collision cases {lost:?}"
    );
}

#[test]
fn retained_766_cancel_patch_send_now_after_pin_isolates_colliding_route() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();

    let post_text = |hub: &HubState, target: &str, text: &str| -> Value {
        handle_http_request(
            hub,
            &extra_owner_req("POST", &format!("/api/v1/sessions/{target}/prompt"))
                .with_json_body(&json!({ "prompt": text, "send_now": false })),
        )
        .json_value()
        .unwrap()
    };
    let register = |hub: &HubState, name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let replace_routes = |hub: &HubState, entries: &[(&str, &str)]| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        for (name, id) in entries {
            table.upsert_explicit_with_meta(
                name,
                VendorRoute::Muse {
                    session_id: (*id).into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some(format!("{name}:muse")),
                    tmux_pane: Some("%9".into()),
                },
                stamp::now(),
                Some(format!("muse:{name}")),
                None,
                false,
            );
        }
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let write_busy_muse_transcript = |home: &Path, session_id: &str| {
        let path = ferrohost_muse_route_evidence::default_transcript_path(home, session_id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(
            path,
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"muse still working\"}}\n",
        )
        .unwrap();
    };
    let queue_ids = |val: &Value| -> Vec<String> {
        val["queue"]
            .as_array()
            .unwrap_or_else(|| panic!("expected queue array in {val}"))
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let drain_frames = |rx: &mut tokio::sync::broadcast::Receiver<crate::HubWsFrame>| {
        let mut out = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            out.push(frame);
        }
        out
    };
    let setup_colliding_fixture = || {
        let tmp = private_dir();
        let hub = state(&tmp);
        register(&hub, "ada", "");
        std::thread::sleep(std::time::Duration::from_millis(5));
        register(&hub, "lyra", "muse-ada");
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();
        let first = post_text(&hub, "muse:ada", "ada-first-direct");
        assert_eq!(first["delivered"], true, "{first}");
        let second = post_text(&hub, "muse:ada", "ada-second-pinned");
        assert_eq!(second["queued"], true, "{second}");
        let id = second["prompt_id"].as_str().unwrap().to_owned();
        register(&hub, "ada", OTHER);
        write_busy_muse_transcript(tmp.path(), OTHER);
        let third = post_text(&hub, OTHER, "ada-third-native");
        assert_eq!(third["queued"], true, "{third}");
        let third_id = third["prompt_id"].as_str().unwrap().to_owned();
        let raw_row = hub
            .session_queue("muse-ada")
            .into_iter()
            .find(|item| item.id == id)
            .expect("pinned placeholder row must remain physically under muse-ada");
        assert_eq!(raw_row.pinned_native_id.as_deref(), Some(OTHER));
        assert_eq!(api::queued_delivery_calls(), 0);
        (tmp, hub, id, third_id)
    };

    // 1. Views, colliding route isolation, PATCH, DELETE via muse:ada, and idle drain.
    {
        let (tmp, hub, id, third_id) = setup_colliding_fixture();
        for path in [
            "/api/v1/sessions/muse:ada/queue".to_owned(),
            "/api/v1/sessions/ada/queue".to_owned(),
            format!("/api/v1/sessions/{OTHER}/queue"),
            "/api/v1/sessions/muse:ada/transcript".to_owned(),
        ] {
            let resp = handle_http_request(&hub, &extra_owner_req("GET", &path));
            assert_eq!(resp.status, 200, "GET {path}: {:?}", resp.json_value());
            let body = resp.json_value().unwrap();
            assert_eq!(
                queue_ids(&body),
                vec![id.clone(), third_id.clone()],
                "GET {path} must expose [id, third] in FIFO order: {body}"
            );
        }

        for blocked_key in ["muse:lyra", "muse-ada"] {
            let view = handle_http_request(
                &hub,
                &extra_owner_req("GET", &format!("/api/v1/sessions/{blocked_key}/queue")),
            );
            assert_eq!(view.status, 200, "{blocked_key}: {:?}", view.json_value());
            let view_body = view.json_value().unwrap();
            assert!(
                queue_ids(&view_body).is_empty(),
                "GET {blocked_key} must NOT expose Ada's pinned or native rows: {view_body}"
            );

            let del = handle_http_request(
                &hub,
                &extra_owner_req(
                    "DELETE",
                    &format!("/api/v1/sessions/{blocked_key}/queue/{id}"),
                ),
            );
            assert_eq!(
                del.status,
                404,
                "DELETE {blocked_key}: {:?}",
                del.json_value()
            );

            let patch = handle_http_request(
                &hub,
                &extra_owner_req(
                    "PATCH",
                    &format!("/api/v1/sessions/{blocked_key}/queue/{id}"),
                )
                .with_json_body(&json!({ "prompt": "lyra-hijack" })),
            );
            assert_eq!(
                patch.status,
                404,
                "PATCH {blocked_key}: {:?}",
                patch.json_value()
            );

            let send_now = handle_http_request(
                &hub,
                &extra_owner_req(
                    "POST",
                    &format!("/api/v1/sessions/{blocked_key}/queue/{id}/send-now"),
                )
                .with_json_body(&json!({})),
            );
            assert_eq!(
                send_now.status,
                404,
                "send-now {blocked_key}: {:?}",
                send_now.json_value()
            );
        }
        assert_eq!(api::queued_delivery_calls(), 0);
        let untouched = hub
            .session_queue("muse-ada")
            .into_iter()
            .find(|item| item.id == id)
            .expect("colliding route mutations must leave Ada's pinned row intact");
        assert_eq!(untouched.prompt, "ada-second-pinned");

        let mut frames = hub.subscribe();
        let patch = handle_http_request(
            &hub,
            &extra_owner_req("PATCH", &format!("/api/v1/sessions/muse:ada/queue/{id}"))
                .with_json_body(&json!({ "prompt": "ada-second-edited" })),
        );
        assert_eq!(patch.status, 200, "{:?}", patch.json_value());
        let patch_body = patch.json_value().unwrap();
        assert_eq!(patch_body["session_id"], OTHER, "{patch_body}");
        assert_eq!(
            patch_body["queued_prompt"]["prompt"], "ada-second-edited",
            "{patch_body}"
        );
        assert_eq!(
            queue_ids(&patch_body),
            vec![id.clone(), third_id.clone()],
            "{patch_body}"
        );
        assert_eq!(
            patch_body["queue"][0]["prompt"], "ada-second-edited",
            "{patch_body}"
        );
        let patch_ws = drain_frames(&mut frames);
        assert!(
            patch_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && queue_ids(&f.data) == vec![id.clone(), third_id.clone()]
            }),
            "PATCH must broadcast queue_updated on OTHER with [id, third]: {patch_ws:?}"
        );
        assert!(
            patch_ws.iter().all(|f| f.data["session_id"] != "muse-ada"),
            "PATCH must never broadcast on colliding muse-ada: {patch_ws:?}"
        );

        let del = handle_http_request(
            &hub,
            &extra_owner_req("DELETE", &format!("/api/v1/sessions/muse:ada/queue/{id}")),
        );
        assert_eq!(del.status, 200, "{:?}", del.json_value());
        let del_body = del.json_value().unwrap();
        assert_eq!(del_body["session_id"], OTHER, "{del_body}");
        assert_eq!(queue_ids(&del_body), vec![third_id.clone()], "{del_body}");
        let del_ws = drain_frames(&mut frames);
        assert!(
            del_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && queue_ids(&f.data) == vec![third_id.clone()]
            }),
            "DELETE must broadcast queue_updated on OTHER with [third]: {del_ws:?}"
        );
        assert!(
            del_ws.iter().all(|f| f.data["session_id"] != "muse-ada"),
            "DELETE must never broadcast on colliding muse-ada: {del_ws:?}"
        );

        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();
        api::reset_queued_delivery_calls();
        let _ = drain_frames(&mut frames);
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        let drain_ws = drain_frames(&mut frames);
        let sent_frames: Vec<_> = drain_ws
            .iter()
            .filter(|f| f.event == "prompt_sent")
            .collect();
        assert_eq!(sent_frames.len(), 1, "{sent_frames:?}");
        assert_eq!(sent_frames[0].data["prompt_id"], third_id);
        assert_eq!(sent_frames[0].data["prompt"], "ada-third-native");
        assert!(
            sent_frames[0].data["effective_body"]
                .as_str()
                .unwrap()
                .contains("ada-third-native"),
            "{:?}",
            sent_frames[0].data
        );
        assert!(
            !drain_ws.iter().any(|f| {
                f.event == "prompt_sent"
                    && (f.data["prompt_id"] == id
                        || f.data["prompt"] == "ada-second-edited"
                        || f.data["prompt"] == "ada-second-pinned")
            }),
            "canceled pinned row must never dispatch: {drain_ws:?}"
        );
        assert!(hub.session_queue(OTHER).is_empty());
        assert!(hub.session_queue("muse-ada").is_empty());
    }

    // 2. Separate cancellation sub-cases via {OTHER} and bare persona `ada`.
    for cancel_key in [OTHER, "ada"] {
        let (tmp, hub, id, third_id) = setup_colliding_fixture();
        let mut frames = hub.subscribe();
        let del = handle_http_request(
            &hub,
            &extra_owner_req(
                "DELETE",
                &format!("/api/v1/sessions/{cancel_key}/queue/{id}"),
            ),
        );
        assert_eq!(
            del.status,
            200,
            "DELETE {cancel_key}: {:?}",
            del.json_value()
        );
        let del_body = del.json_value().unwrap();
        assert_eq!(del_body["session_id"], OTHER, "{del_body}");
        assert_eq!(queue_ids(&del_body), vec![third_id.clone()], "{del_body}");
        let del_ws = drain_frames(&mut frames);
        assert!(
            del_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && queue_ids(&f.data) == vec![third_id.clone()]
            }),
            "DELETE {cancel_key} must broadcast queue_updated on OTHER: {del_ws:?}"
        );

        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();
        api::reset_queued_delivery_calls();
        let _ = drain_frames(&mut frames);
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        let drain_ws = drain_frames(&mut frames);
        let sent_frames: Vec<_> = drain_ws
            .iter()
            .filter(|f| f.event == "prompt_sent")
            .collect();
        assert_eq!(
            sent_frames.len(),
            1,
            "cancel_key={cancel_key}: {sent_frames:?}"
        );
        assert_eq!(sent_frames[0].data["prompt_id"], third_id);
        assert_eq!(sent_frames[0].data["prompt"], "ada-third-native");
        assert!(hub.session_queue(OTHER).is_empty());
        assert!(hub.session_queue("muse-ada").is_empty());
    }

    // 3. Cross-bucket Send Now via muse:ada returns OTHER + [third] and leaves Lyra untouched.
    {
        let (_tmp, hub, id, third_id) = setup_colliding_fixture();
        let lyra_first = post_text(&hub, "muse:lyra", "lyra-direct");
        assert_eq!(lyra_first["delivered"], true, "{lyra_first}");
        let lyra_second = post_text(&hub, "muse:lyra", "lyra-queued");
        assert_eq!(lyra_second["queued"], true, "{lyra_second}");
        let lyra_id = lyra_second["prompt_id"].as_str().unwrap().to_owned();

        let mut frames = hub.subscribe();
        api::reset_queued_delivery_calls();
        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/muse:ada/queue/{id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
        let body = send_now.json_value().unwrap();
        assert_eq!(body["status"], "sent", "{body}");
        assert_eq!(body["session_id"], OTHER, "{body}");
        assert_eq!(body["prompt_id"], id, "{body}");
        assert_eq!(body["prompt"], "ada-second-pinned", "{body}");
        assert_eq!(queue_ids(&body), vec![third_id.clone()], "{body}");
        assert_eq!(api::queued_delivery_calls(), 1);
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "prompt_sent"
                    && f.data["session_id"] == OTHER
                    && f.data["prompt_id"] == id
                    && queue_ids(&f.data) == vec![third_id.clone()]
            }),
            "Send Now must broadcast prompt_sent on OTHER with [third]: {ws:?}"
        );
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && queue_ids(&f.data) == vec![third_id.clone()]
            }),
            "Send Now must broadcast queue_updated on OTHER with [third]: {ws:?}"
        );
        assert!(
            ws.iter()
                .all(|f| f.data["session_id"] != "muse-ada"
                    && !f.data.to_string().contains(&lyra_id)),
            "Send Now must never overwrite or leak Lyra's muse-ada queue: {ws:?}"
        );

        let lyra_view = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(queue_ids(&lyra_view), vec![lyra_id], "{lyra_view}");
    }

    // 4. Cross-bucket idle drain broadcasts on OTHER with [third], never overwriting Lyra's muse-ada.
    {
        let (tmp, hub, id, third_id) = setup_colliding_fixture();
        let lyra_first = post_text(&hub, "muse:lyra", "lyra-direct");
        assert_eq!(lyra_first["delivered"], true, "{lyra_first}");
        let lyra_second = post_text(&hub, "muse:lyra", "lyra-queued");
        assert_eq!(lyra_second["queued"], true, "{lyra_second}");
        let lyra_id = lyra_second["prompt_id"].as_str().unwrap().to_owned();

        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();
        let mut frames = hub.subscribe();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "prompt_sent"
                    && f.data["session_id"] == OTHER
                    && f.data["prompt_id"] == id
                    && queue_ids(&f.data) == vec![third_id.clone()]
            }),
            "drain must broadcast prompt_sent on OTHER with [third]: {ws:?}"
        );
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && queue_ids(&f.data) == vec![third_id.clone()]
            }),
            "drain must broadcast queue_updated on OTHER with [third]: {ws:?}"
        );
        assert!(
            ws.iter()
                .all(|f| f.data["session_id"] != "muse-ada"
                    && !f.data.to_string().contains(&lyra_id)),
            "drain must never overwrite or leak Lyra's muse-ada queue: {ws:?}"
        );
        let lyra_view = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(queue_ids(&lyra_view), vec![lyra_id], "{lyra_view}");
    }

    // 5. Renaming OTHER to beta while fresh empty-ID ada registers on muse-ada:
    //    muse:beta sees & cancels `id`; fresh muse:ada sees nothing and gets 404.
    {
        let (tmp, hub, id, third_id) = setup_colliding_fixture();
        replace_routes(&hub, &[("beta", OTHER), ("ada", "")]);

        let beta_view = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:beta/queue"),
        );
        assert_eq!(beta_view.status, 200, "{:?}", beta_view.json_value());
        assert_eq!(
            queue_ids(&beta_view.json_value().unwrap()),
            vec![id.clone(), third_id.clone()]
        );

        let fresh_ada_view = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        );
        assert_eq!(
            fresh_ada_view.status,
            200,
            "{:?}",
            fresh_ada_view.json_value()
        );
        assert!(
            queue_ids(&fresh_ada_view.json_value().unwrap()).is_empty(),
            "fresh empty-ID ada must see nothing: {:?}",
            fresh_ada_view.json_value()
        );

        let fresh_del = handle_http_request(
            &hub,
            &extra_owner_req("DELETE", &format!("/api/v1/sessions/muse:ada/queue/{id}")),
        );
        assert_eq!(fresh_del.status, 404, "{:?}", fresh_del.json_value());
        let fresh_patch = handle_http_request(
            &hub,
            &extra_owner_req("PATCH", &format!("/api/v1/sessions/muse:ada/queue/{id}"))
                .with_json_body(&json!({ "prompt": "fresh-ada-hijack" })),
        );
        assert_eq!(fresh_patch.status, 404, "{:?}", fresh_patch.json_value());
        let fresh_send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/muse:ada/queue/{id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(
            fresh_send_now.status,
            404,
            "{:?}",
            fresh_send_now.json_value()
        );

        let beta_del = handle_http_request(
            &hub,
            &extra_owner_req("DELETE", &format!("/api/v1/sessions/muse:beta/queue/{id}")),
        );
        assert_eq!(beta_del.status, 200, "{:?}", beta_del.json_value());
        let beta_del_body = beta_del.json_value().unwrap();
        assert_eq!(beta_del_body["session_id"], OTHER, "{beta_del_body}");
        assert_eq!(
            queue_ids(&beta_del_body),
            vec![third_id.clone()],
            "{beta_del_body}"
        );

        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();
        let mut frames = hub.subscribe();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        let ws = drain_frames(&mut frames);
        let sent_frames: Vec<_> = ws.iter().filter(|f| f.event == "prompt_sent").collect();
        assert_eq!(sent_frames.len(), 1, "{sent_frames:?}");
        assert_eq!(sent_frames[0].data["prompt_id"], third_id);
        assert_eq!(sent_frames[0].data["prompt"], "ada-third-native");
    }
}

#[test]
fn retained_766_native_bucket_actions_merge_pinned_and_report_placeholder_busy() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();

    let post_text = |hub: &HubState, target: &str, text: &str| -> Value {
        handle_http_request(
            hub,
            &extra_owner_req("POST", &format!("/api/v1/sessions/{target}/prompt"))
                .with_json_body(&json!({ "prompt": text, "send_now": false })),
        )
        .json_value()
        .unwrap()
    };
    let register = |hub: &HubState, name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let queue_ids = |val: &Value| -> Vec<String> {
        val["queue"]
            .as_array()
            .unwrap_or_else(|| panic!("expected queue array in {val}"))
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let drain_frames = |rx: &mut tokio::sync::broadcast::Receiver<crate::HubWsFrame>| {
        let mut out = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            out.push(frame);
        }
        out
    };
    // Sets up Ada with turn #1 still in flight in Placeholder("muse-ada") and NO disk
    // transcript on OTHER yet, `id` pinned to OTHER under "muse-ada", and `third` in OTHER.
    let setup_no_transcript_fixture = || {
        let tmp = private_dir();
        let hub = state(&tmp);
        register(&hub, "ada", "");
        std::thread::sleep(std::time::Duration::from_millis(5));
        register(&hub, "lyra", "muse-ada");
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();

        let first = post_text(&hub, "muse:ada", "ada-turn-1");
        assert_eq!(first["delivered"], true, "{first}");
        let second = post_text(&hub, "muse:ada", "ada-second-pinned");
        assert_eq!(second["queued"], true, "{second}");
        let id = second["prompt_id"].as_str().unwrap().to_owned();

        // Register OTHER WITHOUT writing any disk transcript on OTHER.
        register(&hub, "ada", OTHER);
        let mut frames = hub.subscribe();
        let third = post_text(&hub, OTHER, "ada-third-native");
        assert_eq!(third["queued"], true, "{third}");
        let third_id = third["prompt_id"].as_str().unwrap().to_owned();
        assert_eq!(
            queue_ids(&third),
            vec![id.clone(), third_id.clone()],
            "POST /sessions/{{OTHER}}/prompt must merge cross-bucket pinned [id, third]: {third}"
        );
        let post_ws = drain_frames(&mut frames);
        assert!(
            post_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && f.data["is_busy"] == true
                    && queue_ids(&f.data) == vec![id.clone(), third_id.clone()]
            }),
            "POST /sessions/{{OTHER}}/prompt WS queue_updated must include [id, third]: {post_ws:?}"
        );
        assert!(
            post_ws.iter().all(|f| f.data["session_id"] != "muse-ada"),
            "POST on OTHER must not broadcast on colliding muse-ada: {post_ws:?}"
        );

        let raw_pinned = hub
            .session_queue("muse-ada")
            .into_iter()
            .find(|item| item.id == id)
            .expect("pinned placeholder row must remain physically under muse-ada");
        assert_eq!(raw_pinned.pinned_native_id.as_deref(), Some(OTHER));
        assert!(
            hub.session_queue(OTHER)
                .iter()
                .any(|item| item.id == third_id),
            "third must live physically in OTHER"
        );
        (tmp, hub, id, third_id, frames)
    };

    // 1. PATCH third and DELETE third (and DELETE id) while OTHER has NO disk transcript yet:
    //    is_busy stays true (from Placeholder("muse-ada")) AND HTTP + WS keep [id] consistent.
    {
        let (_tmp, hub, id, third_id, mut frames) = setup_no_transcript_fixture();

        let patch = handle_http_request(
            &hub,
            &extra_owner_req(
                "PATCH",
                &format!("/api/v1/sessions/{OTHER}/queue/{third_id}"),
            )
            .with_json_body(&json!({ "prompt": "ada-third-edited" })),
        );
        assert_eq!(patch.status, 200, "{:?}", patch.json_value());
        let patch_body = patch.json_value().unwrap();
        assert_eq!(patch_body["session_id"], OTHER, "{patch_body}");
        assert_eq!(
            patch_body["is_busy"], true,
            "PATCH third must reflect placeholder flight before OTHER transcript exists: {patch_body}"
        );
        assert_eq!(
            queue_ids(&patch_body),
            vec![id.clone(), third_id.clone()],
            "PATCH third must retain pinned id alongside third: {patch_body}"
        );
        assert_eq!(patch_body["queue"][1]["prompt"], "ada-third-edited");
        let patch_ws = drain_frames(&mut frames);
        assert!(
            patch_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && f.data["is_busy"] == true
                    && queue_ids(&f.data) == vec![id.clone(), third_id.clone()]
            }),
            "PATCH third WS queue_updated must have is_busy=true and [id, third]: {patch_ws:?}"
        );

        let del = handle_http_request(
            &hub,
            &extra_owner_req(
                "DELETE",
                &format!("/api/v1/sessions/{OTHER}/queue/{third_id}"),
            ),
        );
        assert_eq!(del.status, 200, "{:?}", del.json_value());
        let del_body = del.json_value().unwrap();
        assert_eq!(del_body["session_id"], OTHER, "{del_body}");
        assert_eq!(
            del_body["is_busy"], true,
            "DELETE third must reflect placeholder flight before OTHER transcript exists: {del_body}"
        );
        assert_eq!(
            queue_ids(&del_body),
            vec![id.clone()],
            "DELETE third HTTP queue must retain pinned [id]: {del_body}"
        );
        let del_ws = drain_frames(&mut frames);
        assert!(
            del_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && f.data["is_busy"] == true
                    && queue_ids(&f.data) == vec![id.clone()]
            }),
            "DELETE third WS queue_updated must match HTTP with is_busy=true and [id] (not []): {del_ws:?}"
        );

        // Deleting cross-bucket `id` before OTHER has a transcript must also keep is_busy=true.
        let del_pinned = handle_http_request(
            &hub,
            &extra_owner_req("DELETE", &format!("/api/v1/sessions/muse:ada/queue/{id}")),
        );
        assert_eq!(del_pinned.status, 200, "{:?}", del_pinned.json_value());
        let del_pinned_body = del_pinned.json_value().unwrap();
        assert_eq!(del_pinned_body["is_busy"], true, "{del_pinned_body}");
        assert!(queue_ids(&del_pinned_body).is_empty(), "{del_pinned_body}");
        let del_pinned_ws = drain_frames(&mut frames);
        assert!(
            del_pinned_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && f.data["is_busy"] == true
                    && queue_ids(&f.data).is_empty()
            }),
            "DELETE pinned id WS must keep is_busy=true: {del_pinned_ws:?}"
        );
    }

    // 2. Send Now on native-bucket `third` while `id` sits pinned under "muse-ada":
    //    HTTP, WS prompt_sent, and WS queue_updated all retain [id].
    {
        let (_tmp, hub, id, third_id, mut frames) = setup_no_transcript_fixture();
        api::reset_queued_delivery_calls();
        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/{OTHER}/queue/{third_id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
        let body = send_now.json_value().unwrap();
        assert_eq!(body["status"], "sent", "{body}");
        assert_eq!(body["session_id"], OTHER, "{body}");
        assert_eq!(body["prompt_id"], third_id, "{body}");
        assert_eq!(
            queue_ids(&body),
            vec![id.clone()],
            "Send Now third HTTP response must keep pinned [id]: {body}"
        );
        assert_eq!(api::queued_delivery_calls(), 1);
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "prompt_sent"
                    && f.data["session_id"] == OTHER
                    && f.data["prompt_id"] == third_id
                    && queue_ids(&f.data) == vec![id.clone()]
            }),
            "Send Now third WS prompt_sent must retain pinned [id]: {ws:?}"
        );
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && queue_ids(&f.data) == vec![id.clone()]
            }),
            "Send Now third WS queue_updated must retain pinned [id]: {ws:?}"
        );
        assert!(
            ws.iter().all(|f| f.data["session_id"] != "muse-ada"),
            "Send Now third must never broadcast on muse-ada: {ws:?}"
        );
    }

    // 3. Draining native-bucket `first_native` (seq 1 in OTHER) while `id` (seq 2) sits pinned
    //    to OTHER under "muse-ada": WS prompt_sent and queue_updated both include pinned [id].
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        register(&hub, "ada", OTHER);
        let first_direct = post_text(&hub, OTHER, "ada-turn-1");
        assert_eq!(first_direct["delivered"], true, "{first_direct}");
        let native_row = post_text(&hub, OTHER, "ada-first-native");
        assert_eq!(native_row["queued"], true, "{native_row}");
        let native_row_id = native_row["prompt_id"].as_str().unwrap().to_owned();

        // Queue a later placeholder row under "muse-ada", then re-register OTHER and pin it.
        register(&hub, "ada", "");
        hub.mark_session_in_flight_from_turns_for_adapter("muse-ada", &[], Some("muse"));
        let later_pinned = post_text(&hub, "muse:ada", "ada-later-pinned");
        assert_eq!(later_pinned["queued"], true, "{later_pinned}");
        let later_pinned_id = later_pinned["prompt_id"].as_str().unwrap().to_owned();

        register(&hub, "ada", OTHER);
        hub.clear_session_in_flight_for_adapter("muse-ada", Some("muse"));
        assert!(hub.pin_matching_placeholders_to_native_session(Some("muse"), Some("ada"), OTHER));
        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();

        let mut frames = hub.subscribe();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "prompt_sent"
                    && f.data["session_id"] == OTHER
                    && f.data["prompt_id"] == native_row_id
                    && queue_ids(&f.data) == vec![later_pinned_id.clone()]
            }),
            "drain native row WS prompt_sent must include pinned [later_pinned_id]: {ws:?}"
        );
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && queue_ids(&f.data) == vec![later_pinned_id.clone()]
            }),
            "drain native row WS queue_updated must include pinned [later_pinned_id]: {ws:?}"
        );
    }
}

#[test]
fn retained_766_renamed_multi_adapter_broadcasts_live_persona_not_stale() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();

    let post_text = |hub: &HubState, target: &str, text: &str| -> Value {
        handle_http_request(
            hub,
            &extra_owner_req("POST", &format!("/api/v1/sessions/{target}/prompt"))
                .with_json_body(&json!({ "prompt": text, "send_now": false })),
        )
        .json_value()
        .unwrap()
    };
    let write_busy_muse_transcript = |home: &Path, session_id: &str| {
        let path = ferrohost_muse_route_evidence::default_transcript_path(home, session_id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(
            path,
            "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"muse still working\"}}\n",
        )
        .unwrap();
    };
    let queue_ids = |val: &Value| -> Vec<String> {
        val["queue"]
            .as_array()
            .unwrap_or_else(|| panic!("expected queue array in {val}"))
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let drain_frames = |rx: &mut tokio::sync::broadcast::Receiver<crate::HubWsFrame>| {
        let mut out = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            out.push(frame);
        }
        out
    };
    let setup_renamed_collision = || {
        let tmp = private_dir();
        let hub = state(&tmp);
        let save_muse = |name: &str, id: &str| {
            let path = hub.route_files().primary();
            let mut table = RouteTable::load(Some(&path));
            table.upsert_explicit_with_meta(
                name,
                VendorRoute::Muse {
                    session_id: id.into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some(format!("{name}:muse")),
                    tmux_pane: Some("%9".into()),
                },
                stamp::now(),
                Some(format!("muse:{name}")),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
            crate::discovery::invalidate_route_discovery_cache();
        };

        save_muse("ada", "");
        assert_eq!(post_text(&hub, "muse:ada", "ada-turn-1")["delivered"], true);
        let second = post_text(&hub, "muse:ada", "ada-second-pinned");
        assert_eq!(second["queued"], true, "{second}");
        let id = second["prompt_id"].as_str().unwrap().to_owned();

        save_muse("ada", OTHER);
        write_busy_muse_transcript(tmp.path(), OTHER);
        let third = post_text(&hub, OTHER, "ada-third-native");
        assert_eq!(third["queued"], true, "{third}");
        let third_id = third["prompt_id"].as_str().unwrap().to_owned();

        // Rename OTHER from `ada` -> `beta`, add colliding Grok route on OTHER, and
        // register a fresh empty-ID `muse:ada` on "muse-ada".
        {
            let path = hub.route_files().primary();
            let mut table = RouteTable::default();
            table.upsert_explicit_with_meta(
                "beta",
                VendorRoute::Muse {
                    session_id: OTHER.into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some("beta:muse".into()),
                    tmux_pane: Some("%9".into()),
                },
                stamp::now(),
                Some("muse:beta".into()),
                None,
                false,
            );
            table.upsert_explicit_with_meta(
                "g1",
                VendorRoute::Grok {
                    session_id: OTHER.into(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some("g1:grok".into()),
                    tmux_pane: Some("%8".into()),
                },
                stamp::now(),
                Some("grok:g1".into()),
                None,
                false,
            );
            table.upsert_explicit_with_meta(
                "ada",
                VendorRoute::Muse {
                    session_id: String::new(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some("ada:muse".into()),
                    tmux_pane: Some("%7".into()),
                },
                stamp::now(),
                Some("muse:ada".into()),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
            crate::discovery::invalidate_route_discovery_cache();
        }
        (tmp, hub, id, third_id)
    };

    // 1. PATCH and DELETE `id` via muse:beta must broadcast on "muse:beta", never "muse:ada".
    {
        let (_tmp, hub, id, third_id) = setup_renamed_collision();
        let mut frames = hub.subscribe();

        let patch = handle_http_request(
            &hub,
            &extra_owner_req("PATCH", &format!("/api/v1/sessions/muse:beta/queue/{id}"))
                .with_json_body(&json!({ "prompt": "beta-edited-id" })),
        );
        assert_eq!(patch.status, 200, "{:?}", patch.json_value());
        let patch_ws = drain_frames(&mut frames);
        assert!(
            patch_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "muse:beta"
                    && queue_ids(&f.data) == vec![id.clone(), third_id.clone()]
            }),
            "PATCH via muse:beta must broadcast on muse:beta: {patch_ws:?}"
        );
        assert!(
            patch_ws
                .iter()
                .all(|f| f.data["session_id"] != "muse:ada" && f.data["session_id"] != OTHER),
            "PATCH under collision must never broadcast on stale muse:ada or bare OTHER: {patch_ws:?}"
        );

        let del = handle_http_request(
            &hub,
            &extra_owner_req("DELETE", &format!("/api/v1/sessions/muse:beta/queue/{id}")),
        );
        assert_eq!(del.status, 200, "{:?}", del.json_value());
        let del_ws = drain_frames(&mut frames);
        assert!(
            del_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "muse:beta"
                    && queue_ids(&f.data) == vec![third_id.clone()]
            }),
            "DELETE via muse:beta must broadcast on muse:beta: {del_ws:?}"
        );
        assert!(
            del_ws
                .iter()
                .all(|f| f.data["session_id"] != "muse:ada" && f.data["session_id"] != OTHER),
            "DELETE under collision must never broadcast on stale muse:ada or bare OTHER: {del_ws:?}"
        );
    }

    // 2. Send Now `id` via muse:beta must broadcast queue_updated on "muse:beta", never "muse:ada".
    {
        let (_tmp, hub, id, third_id) = setup_renamed_collision();
        let mut frames = hub.subscribe();
        api::reset_queued_delivery_calls();
        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/muse:beta/queue/{id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
        assert_eq!(api::queued_delivery_calls(), 1);
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "muse:beta"
                    && queue_ids(&f.data) == vec![third_id.clone()]
            }),
            "Send Now via muse:beta must broadcast queue_updated on muse:beta: {ws:?}"
        );
        assert!(
            ws.iter()
                .filter(|f| f.event == "queue_updated")
                .all(|f| f.data["session_id"] != "muse:ada" && f.data["session_id"] != OTHER),
            "Send Now queue_updated must never broadcast on stale muse:ada or bare OTHER: {ws:?}"
        );
    }

    // 3. Draining `id` after OTHER becomes idle must broadcast queue_updated on "muse:beta".
    {
        let (tmp, hub, id, third_id) = setup_renamed_collision();
        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();
        let mut frames = hub.subscribe();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "prompt_sent"
                    && f.data["prompt_id"] == id
                    && queue_ids(&f.data) == vec![third_id.clone()]
            }),
            "drain must dispatch id with [third] remaining: {ws:?}"
        );
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "muse:beta"
                    && queue_ids(&f.data) == vec![third_id.clone()]
            }),
            "drain queue_updated must broadcast on live muse:beta: {ws:?}"
        );
        assert!(
            ws.iter()
                .filter(|f| f.event == "queue_updated")
                .all(|f| f.data["session_id"] != "muse:ada" && f.data["session_id"] != OTHER),
            "drain queue_updated must never broadcast on stale muse:ada or bare OTHER: {ws:?}"
        );
    }

    // 4. When OTHER has no live muse route and fresh empty-ID `muse:ada` owns "ada",
    //    mutating `id` must never fall back to historical persona "muse:ada".
    {
        let (_tmp, hub, id, _third_id) = setup_renamed_collision();
        // Queue an absent-route grok row on OTHER, then remove beta & g1 leaving only fresh muse:ada.
        hub.mark_session_in_flight_from_turns_for_adapter(OTHER, &[], Some("grok"));
        let grok_q = post_text(&hub, "grok:g1", "grok-other");
        assert_eq!(grok_q["queued"], true, "{grok_q}");
        {
            let path = hub.route_files().primary();
            let mut table = RouteTable::default();
            table.upsert_explicit_with_meta(
                "ada",
                VendorRoute::Muse {
                    session_id: String::new(),
                    cwd: hub.config.home_override.clone(),
                    tmux_target: Some("ada:muse".into()),
                    tmux_pane: Some("%7".into()),
                },
                stamp::now(),
                Some("muse:ada".into()),
                None,
                false,
            );
            table.save(Some(&path)).unwrap();
            crate::discovery::invalidate_route_discovery_cache();
        }
        let mut frames = hub.subscribe();
        let del = handle_http_request(
            &hub,
            &extra_owner_req("DELETE", &format!("/api/v1/sessions/{OTHER}/queue/{id}")),
        );
        assert_eq!(del.status, 200, "{:?}", del.json_value());
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter()
                .filter(|f| f.event == "queue_updated")
                .all(|f| f.data["session_id"] != "muse:ada"),
            "DELETE with absent concrete route must not broadcast on fresh muse:ada: {ws:?}"
        );
    }
}

#[test]
fn retained_766_absent_route_multi_adapter_and_physical_bucket_isolation() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();

    let post_text = |hub: &HubState, target: &str, text: &str| -> Value {
        handle_http_request(
            hub,
            &extra_owner_req("POST", &format!("/api/v1/sessions/{target}/prompt"))
                .with_json_body(&json!({ "prompt": text, "send_now": false })),
        )
        .json_value()
        .unwrap()
    };
    let save_routes = |hub: &HubState, entries: &[(&str, VendorRoute, &str)]| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        for (name, route, hosted) in entries {
            table.upsert_explicit_with_meta(
                name,
                route.clone(),
                stamp::now(),
                Some((*hosted).into()),
                None,
                false,
            );
        }
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let muse_route = |hub: &HubState, name: &str, id: &str| VendorRoute::Muse {
        session_id: id.into(),
        cwd: hub.config.home_override.clone(),
        tmux_target: Some(format!("{name}:muse")),
        tmux_pane: Some("%9".into()),
    };
    let grok_route = |hub: &HubState, name: &str, id: &str| VendorRoute::Grok {
        session_id: id.into(),
        cwd: hub.config.home_override.clone(),
        tmux_target: Some(format!("{name}:grok")),
        tmux_pane: Some("%8".into()),
    };
    let queue_ids = |val: &Value| -> Vec<String> {
        val["queue"]
            .as_array()
            .unwrap_or_else(|| panic!("expected queue array in {val}"))
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let drain_frames = |rx: &mut tokio::sync::broadcast::Receiver<crate::HubWsFrame>| {
        let mut out = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            out.push(frame);
        }
        out
    };
    // Sets up: `id` (last muse row) pinned to OTHER in "muse-ada", and `grok_id` sitting
    // in bucket OTHER with NO active Grok route registered.
    let setup_absent_grok_on_other = || {
        let tmp = private_dir();
        let hub = state(&tmp);
        save_routes(
            &hub,
            &[
                ("ada", muse_route(&hub, "ada", ""), "muse:ada"),
                ("g1", grok_route(&hub, "g1", OTHER), "grok:g1"),
            ],
        );
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();

        assert_eq!(post_text(&hub, "muse:ada", "ada-turn-1")["delivered"], true);
        let second = post_text(&hub, "muse:ada", "ada-pinned-last-muse");
        assert_eq!(second["queued"], true, "{second}");
        let id = second["prompt_id"].as_str().unwrap().to_owned();

        hub.mark_session_in_flight_from_turns_for_adapter(OTHER, &[], Some("grok"));
        let grok_q = post_text(&hub, "grok:g1", "grok-absent-route-row");
        assert_eq!(grok_q["queued"], true, "{grok_q}");
        let grok_id = grok_q["prompt_id"].as_str().unwrap().to_owned();

        // Remove the Grok route so Grok is absent-route while Muse owns OTHER.
        save_routes(&hub, &[("ada", muse_route(&hub, "ada", OTHER), "muse:ada")]);
        assert!(hub.pin_matching_placeholders_to_native_session(Some("muse"), Some("ada"), OTHER));
        assert_eq!(
            hub.session_queue(OTHER)
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec![grok_id.as_str()]
        );
        assert_eq!(
            hub.session_queue("muse-ada")[0].pinned_native_id.as_deref(),
            Some(OTHER)
        );
        (tmp, hub, id, grok_id)
    };

    // 1. DELETE last muse pinned row (via muse:ada AND via bare OTHER) must NOT broadcast
    //    bare OTHER with queue: [] wiping absent-route grok_id.
    for target in ["muse:ada", OTHER] {
        let (_tmp, hub, id, grok_id) = setup_absent_grok_on_other();
        let mut frames = hub.subscribe();
        let del = handle_http_request(
            &hub,
            &extra_owner_req("DELETE", &format!("/api/v1/sessions/{target}/queue/{id}")),
        );
        assert_eq!(del.status, 200, "target={target}: {:?}", del.json_value());
        let body = del.json_value().unwrap();
        assert!(
            queue_ids(&body).is_empty(),
            "target={target} HTTP queue must be empty (not leak grok): {body}"
        );
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "muse:ada"
                    && queue_ids(&f.data).is_empty()
            }),
            "target={target} DELETE must broadcast on muse:ada: {ws:?}"
        );
        assert!(
            ws.iter()
                .filter(|f| f.event == "queue_updated")
                .all(|f| f.data["session_id"] != OTHER),
            "target={target} DELETE must never broadcast bare OTHER wiping grok: {ws:?}"
        );
        assert_eq!(
            hub.session_queue(OTHER)
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec![grok_id.as_str()]
        );
    }

    // 2. Send Now last muse pinned row must broadcast queue_updated on muse:ada, never bare OTHER.
    {
        let (_tmp, hub, id, grok_id) = setup_absent_grok_on_other();
        let mut frames = hub.subscribe();
        api::reset_queued_delivery_calls();
        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/muse:ada/queue/{id}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
        assert_eq!(api::queued_delivery_calls(), 1);
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "muse:ada"
                    && queue_ids(&f.data).is_empty()
            }),
            "Send Now last muse pinned row must broadcast queue_updated on muse:ada: {ws:?}"
        );
        assert!(
            ws.iter()
                .filter(|f| f.event == "queue_updated")
                .all(|f| f.data["session_id"] != OTHER),
            "Send Now must never broadcast bare OTHER wiping grok: {ws:?}"
        );
        assert_eq!(hub.session_queue(OTHER)[0].id, grok_id);
    }

    // 3. Drain last muse pinned row must broadcast queue_updated on muse:ada, never bare OTHER.
    {
        let (tmp, hub, id, grok_id) = setup_absent_grok_on_other();
        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();
        let mut frames = hub.subscribe();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "prompt_sent"
                    && f.data["prompt_id"] == id
                    && queue_ids(&f.data).is_empty()
            }),
            "drain must dispatch id with empty muse queue: {ws:?}"
        );
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "muse:ada"
                    && queue_ids(&f.data).is_empty()
            }),
            "drain last muse pinned row must broadcast queue_updated on muse:ada: {ws:?}"
        );
        assert!(
            ws.iter()
                .filter(|f| f.event == "queue_updated")
                .all(|f| f.data["session_id"] != OTHER),
            "drain must never broadcast bare OTHER wiping grok: {ws:?}"
        );
        assert_eq!(hub.session_queue(OTHER)[0].id, grok_id);
    }

    // 4. Converse (api.rs:9258): a foreign Grok row in physical "muse-ada" must NOT taint
    //    OTHER's has_collision when draining Ada's pinned row onto single-adapter OTHER.
    {
        let tmp = private_dir();
        let hub = state(&tmp);
        save_routes(
            &hub,
            &[
                ("ada", muse_route(&hub, "ada", ""), "muse:ada"),
                ("g2", grok_route(&hub, "g2", "muse-ada"), "grok:g2"),
            ],
        );
        assert_eq!(post_text(&hub, "muse:ada", "ada-turn-1")["delivered"], true);
        let second = post_text(&hub, "muse:ada", "ada-pinned-row");
        assert_eq!(second["queued"], true, "{second}");
        let id = second["prompt_id"].as_str().unwrap().to_owned();

        hub.mark_session_in_flight_from_turns_for_adapter("muse-ada", &[], Some("grok"));
        let grok_phys = post_text(&hub, "grok:g2", "grok-on-physical-muse-ada");
        assert_eq!(grok_phys["queued"], true, "{grok_phys}");
        let grok_phys_id = grok_phys["prompt_id"].as_str().unwrap().to_owned();

        save_routes(
            &hub,
            &[
                ("ada", muse_route(&hub, "ada", OTHER), "muse:ada"),
                ("g2", grok_route(&hub, "g2", "muse-ada"), "grok:g2"),
            ],
        );
        assert!(hub.pin_matching_placeholders_to_native_session(Some("muse"), Some("ada"), OTHER));
        extra_write_idle_muse_transcript(tmp.path(), OTHER);
        crate::discovery::invalidate_route_discovery_cache();

        let mut frames = hub.subscribe();
        api::reset_queued_delivery_calls();
        api::drain_ready_session_queues(&hub);
        assert_eq!(api::queued_delivery_calls(), 1);
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "prompt_sent"
                    && f.data["session_id"] == OTHER
                    && f.data["prompt_id"] == id
                    && queue_ids(&f.data).is_empty()
            }),
            "drain on single-adapter OTHER must dispatch id on OTHER: {ws:?}"
        );
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == OTHER
                    && queue_ids(&f.data).is_empty()
            }),
            "drain on single-adapter OTHER must broadcast bare OTHER (not tainted by physical muse-ada): {ws:?}"
        );
        assert_eq!(
            hub.session_queue("muse-ada")
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec![grok_phys_id.as_str()]
        );
    }
}

#[test]
fn retained_766_composer_hold_exhausted_pinned_broadcasts_on_destination() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();

    let tmp = private_dir();
    let hub = state(&tmp);
    let register = |name: &str, id: &str| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::load(Some(&path));
        table.upsert_explicit_with_meta(
            name,
            VendorRoute::Muse {
                session_id: id.into(),
                cwd: hub.config.home_override.clone(),
                tmux_target: Some(format!("{name}:muse")),
                tmux_pane: Some("%9".into()),
            },
            stamp::now(),
            Some(format!("muse:{name}")),
            None,
            false,
        );
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let post_text = |target: &str, text: &str| -> Value {
        handle_http_request(
            &hub,
            &extra_owner_req("POST", &format!("/api/v1/sessions/{target}/prompt"))
                .with_json_body(&json!({ "prompt": text, "send_now": false })),
        )
        .json_value()
        .unwrap()
    };
    let queue_ids = |val: &Value| -> Vec<String> {
        val["queue"]
            .as_array()
            .unwrap_or_else(|| panic!("expected queue array in {val}"))
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned())
            .collect()
    };

    register("ada", "");
    std::thread::sleep(std::time::Duration::from_millis(5));
    register("lyra", "muse-ada");
    assert_eq!(post_text("muse:ada", "ada-turn-1")["delivered"], true);
    let second = post_text("muse:ada", "ada-held-pinned");
    assert_eq!(second["queued"], true, "{second}");
    let id = second["prompt_id"].as_str().unwrap().to_owned();

    register("ada", OTHER);
    let third = post_text(OTHER, "ada-third-native");
    assert_eq!(third["queued"], true, "{third}");
    let third_id = third["prompt_id"].as_str().unwrap().to_owned();

    assert_eq!(post_text("muse:lyra", "lyra-turn-1")["delivered"], true);
    let lyra_q = post_text("muse:lyra", "lyra-queued");
    assert_eq!(lyra_q["queued"], true, "{lyra_q}");
    let lyra_id = lyra_q["prompt_id"].as_str().unwrap().to_owned();

    // Mark Ada's cross-bucket pinned row as composer-held and advance probes to final retry.
    {
        let mut guard = hub.prompt_queues.lock().unwrap();
        let row = guard
            .queues
            .get_mut("muse-ada")
            .unwrap()
            .iter_mut()
            .find(|entry| entry.id == id)
            .unwrap();
        row.hold_reason = Some("composer_occupied".into());
        row.delivery_error = Some(
            "composer_occupied_by_non_wire_input: composer holds non-wire input; holding delivery without sending keys"
                .into(),
        );
    }
    assert!(hub.is_composer_held_prompt("muse-ada", &id));
    for index in 0..(crate::COMPOSER_HELD_MAX_PROBES - 1) {
        assert_eq!(
            hub.note_composer_hold_probe(&id, i64::from(index) * 120_000),
            Some(index + 1)
        );
    }

    let mut frames = hub.subscribe();
    api::drain_ready_session_queues(&hub);
    let mut ws = Vec::new();
    while let Ok(frame) = frames.try_recv() {
        ws.push(frame);
    }
    assert!(
        ws.iter().any(|f| {
            f.event == "queue_updated"
                && f.data["session_id"] == OTHER
                && queue_ids(&f.data) == vec![id.clone(), third_id.clone()]
        }),
        "composer-hold exhaustion on pinned row must broadcast on OTHER with [id, third]: {ws:?}"
    );
    assert!(
        ws.iter()
            .all(|f| f.data["session_id"] != "muse-ada" && !f.data.to_string().contains(&lyra_id)),
        "composer-hold exhaustion must never broadcast on colliding muse-ada or leak Lyra: {ws:?}"
    );
    let lyra_view = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/muse:lyra/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(queue_ids(&lyra_view), vec![lyra_id], "{lyra_view}");
}

#[test]
fn retained_766_absent_route_cross_adapter_bare_mutations_preserve_own_persona_and_queue() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();

    let post_text = |hub: &HubState, target: &str, text: &str| -> Value {
        handle_http_request(
            hub,
            &extra_owner_req("POST", &format!("/api/v1/sessions/{target}/prompt"))
                .with_json_body(&json!({ "prompt": text, "send_now": false })),
        )
        .json_value()
        .unwrap()
    };
    let save_routes = |hub: &HubState, entries: &[(&str, VendorRoute, &str)]| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        for (name, route, hosted) in entries {
            table.upsert_explicit_with_meta(
                name,
                route.clone(),
                stamp::now(),
                Some((*hosted).into()),
                None,
                false,
            );
        }
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let muse_route = |hub: &HubState, name: &str, id: &str| VendorRoute::Muse {
        session_id: id.into(),
        cwd: hub.config.home_override.clone(),
        tmux_target: Some(format!("{name}:muse")),
        tmux_pane: Some("%9".into()),
    };
    let grok_route = |hub: &HubState, name: &str, id: &str| VendorRoute::Grok {
        session_id: id.into(),
        cwd: hub.config.home_override.clone(),
        tmux_target: Some(format!("{name}:grok")),
        tmux_pane: Some("%8".into()),
    };
    let queue_ids = |val: &Value| -> Vec<String> {
        val["queue"]
            .as_array()
            .unwrap_or_else(|| panic!("expected queue array in {val}"))
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let drain_frames = |rx: &mut tokio::sync::broadcast::Receiver<crate::HubWsFrame>| {
        let mut out = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            out.push(frame);
        }
        out
    };
    let setup = || {
        let tmp = private_dir();
        let hub = state(&tmp);
        save_routes(
            &hub,
            &[
                ("ada", muse_route(&hub, "ada", OTHER), "muse:ada"),
                ("spark", grok_route(&hub, "spark", OTHER), "grok:spark"),
            ],
        );
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();

        hub.mark_session_in_flight_from_turns_for_adapter(OTHER, &[], Some("muse"));
        let muse_q = post_text(&hub, "muse:ada", "muse-row-on-other");
        assert_eq!(muse_q["queued"], true, "{muse_q}");
        let muse_id = muse_q["prompt_id"].as_str().unwrap().to_owned();

        hub.mark_session_in_flight_from_turns_for_adapter(OTHER, &[], Some("grok"));
        let g1 = post_text(&hub, "grok:spark", "grok-1-on-other");
        assert_eq!(g1["queued"], true, "{g1}");
        let grok_1 = g1["prompt_id"].as_str().unwrap().to_owned();
        let g2 = post_text(&hub, "grok:spark", "grok-2-on-other");
        assert_eq!(g2["queued"], true, "{g2}");
        let grok_2 = g2["prompt_id"].as_str().unwrap().to_owned();

        // Remove Grok's route so muse:ada is the only live route on OTHER while
        // muse_id, grok_1, and grok_2 all sit in OTHER.
        save_routes(&hub, &[("ada", muse_route(&hub, "ada", OTHER), "muse:ada")]);
        // Clear Grok's concrete flight on OTHER and add an unrelated placeholder flight on
        // "grok-ada" so PATCH/DELETE also prove placeholder busy checks do not bind Muse's
        // "ada" persona onto Grok.
        hub.clear_session_in_flight_for_adapter(OTHER, Some("grok"));
        hub.mark_session_in_flight_released_for_adapter_with_origin(
            "grok-ada",
            Some("grok"),
            crate::FlightOrigin::placeholder(Some("ada".into())),
        );
        (tmp, hub, muse_id, grok_1, grok_2)
    };

    // 1. PATCH and DELETE grok_1 via bare OTHER must broadcast on "grok:spark" (never "grok:ada"),
    //    keep Grok's remaining rows (never Muse's row or []), and ignore "grok-ada" busy state.
    {
        let (_tmp, hub, muse_id, grok_1, grok_2) = setup();
        let mut frames = hub.subscribe();

        let patch = handle_http_request(
            &hub,
            &extra_owner_req("PATCH", &format!("/api/v1/sessions/{OTHER}/queue/{grok_1}"))
                .with_json_body(&json!({ "prompt": "grok-1-edited" })),
        );
        assert_eq!(patch.status, 200, "{:?}", patch.json_value());
        let patch_body = patch.json_value().unwrap();
        assert_eq!(
            patch_body["is_busy"], false,
            "PATCH must not read grok-ada placeholder busy: {patch_body}"
        );
        assert_eq!(
            queue_ids(&patch_body),
            vec![grok_1.clone(), grok_2.clone()],
            "PATCH HTTP queue must contain Grok rows, not Muse: {patch_body}"
        );
        let patch_ws = drain_frames(&mut frames);
        assert!(
            patch_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "grok:spark"
                    && f.data["persona"] == "spark"
                    && f.data["is_busy"] == false
                    && queue_ids(&f.data) == vec![grok_1.clone(), grok_2.clone()]
            }),
            "PATCH must broadcast queue_updated on grok:spark with Grok rows: {patch_ws:?}"
        );
        assert!(
            patch_ws
                .iter()
                .filter(|f| f.event == "queue_updated")
                .all(|f| {
                    f.data["session_id"] != "grok:ada"
                        && f.data["session_id"] != "muse:ada"
                        && f.data["session_id"] != OTHER
                        && !f.data.to_string().contains(&muse_id)
                }),
            "PATCH must never fabricate grok:ada or leak Muse's row: {patch_ws:?}"
        );

        let del = handle_http_request(
            &hub,
            &extra_owner_req(
                "DELETE",
                &format!("/api/v1/sessions/{OTHER}/queue/{grok_1}"),
            ),
        );
        assert_eq!(del.status, 200, "{:?}", del.json_value());
        let del_body = del.json_value().unwrap();
        assert_eq!(
            del_body["is_busy"], false,
            "DELETE must not read grok-ada placeholder busy: {del_body}"
        );
        assert_eq!(
            queue_ids(&del_body),
            vec![grok_2.clone()],
            "DELETE HTTP queue must contain remaining grok_2, not Muse or []: {del_body}"
        );
        let del_ws = drain_frames(&mut frames);
        assert!(
            del_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "grok:spark"
                    && f.data["persona"] == "spark"
                    && f.data["is_busy"] == false
                    && queue_ids(&f.data) == vec![grok_2.clone()]
            }),
            "DELETE must broadcast queue_updated on grok:spark with [grok_2]: {del_ws:?}"
        );
        assert!(
            del_ws
                .iter()
                .filter(|f| f.event == "queue_updated")
                .all(|f| {
                    f.data["session_id"] != "grok:ada"
                        && f.data["session_id"] != "muse:ada"
                        && f.data["session_id"] != OTHER
                        && !f.data.to_string().contains(&muse_id)
                }),
            "DELETE must never fabricate grok:ada or leak Muse's row: {del_ws:?}"
        );
        let muse_view = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(queue_ids(&muse_view), vec![muse_id], "{muse_view}");
    }

    // 2. Separately, Send Now grok_1 via bare OTHER must broadcast queue_updated on "grok:spark"
    //    (never "grok:ada") and keep remaining grok_2 in HTTP response and WS queue_updated
    //    (never Muse's row and never []).
    {
        let (_tmp, hub, muse_id, grok_1, grok_2) = setup();
        let mut frames = hub.subscribe();
        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/{OTHER}/queue/{grok_1}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
        let body = send_now.json_value().unwrap();
        let http_ids = queue_ids(&body);
        assert!(
            http_ids.contains(&grok_2) && !http_ids.contains(&muse_id),
            "Send Now HTTP queue must contain grok_2 and never Muse's row: {body}"
        );
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "grok:spark"
                    && f.data["persona"] == "spark"
                    && queue_ids(&f.data).contains(&grok_2)
                    && !queue_ids(&f.data).contains(&muse_id)
            }),
            "Send Now must broadcast queue_updated on grok:spark with grok_2: {ws:?}"
        );
        assert!(
            ws.iter().filter(|f| f.event == "queue_updated").all(|f| {
                f.data["session_id"] != "grok:ada"
                    && f.data["session_id"] != "muse:ada"
                    && f.data["session_id"] != OTHER
                    && !f.data.to_string().contains(&muse_id)
            }),
            "Send Now must never fabricate grok:ada or leak Muse's row: {ws:?}"
        );
        let muse_view = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/muse:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(queue_ids(&muse_view), vec![muse_id], "{muse_view}");
    }
}

#[test]
fn retained_766_absent_route_grok_under_live_codex_does_not_pair_or_leak_codex_state() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _d = api::stub_direct_delivery_success();
    let _q = api::stub_queued_delivery_success();

    let post_text = |hub: &HubState, target: &str, text: &str| -> Value {
        handle_http_request(
            hub,
            &extra_owner_req("POST", &format!("/api/v1/sessions/{target}/prompt"))
                .with_json_body(&json!({ "prompt": text, "send_now": false })),
        )
        .json_value()
        .unwrap()
    };
    let save_routes = |hub: &HubState, entries: &[(&str, VendorRoute, &str, Option<String>)]| {
        let path = hub.route_files().primary();
        let mut table = RouteTable::default();
        for (name, route, hosted, hydration) in entries {
            table.upsert_explicit_with_meta(
                name,
                route.clone(),
                stamp::now(),
                Some((*hosted).into()),
                hydration.clone(),
                false,
            );
        }
        table.save(Some(&path)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
    };
    let codex_route = |hub: &HubState, thread_id: &str| VendorRoute::Codex {
        thread_id: thread_id.into(),
        cwd: hub.config.home_override.clone(),
    };
    let grok_route = |hub: &HubState, name: &str, id: &str| VendorRoute::Grok {
        session_id: id.into(),
        cwd: hub.config.home_override.clone(),
        tmux_target: Some(format!("{name}:grok")),
        tmux_pane: Some("%8".into()),
    };
    let queue_ids = |val: &Value| -> Vec<String> {
        val["queue"]
            .as_array()
            .unwrap_or_else(|| panic!("expected queue array in {val}"))
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let drain_frames = |rx: &mut tokio::sync::broadcast::Receiver<crate::HubWsFrame>| {
        let mut out = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            out.push(frame);
        }
        out
    };
    let setup = || {
        let tmp = private_dir();
        let hub = state(&tmp);
        let hydration = Some(Uuid::now_v7().to_string());
        save_routes(
            &hub,
            &[
                (
                    "ada",
                    codex_route(&hub, OTHER),
                    "codex:ada",
                    hydration.clone(),
                ),
                (
                    "spark",
                    grok_route(&hub, "spark", OTHER),
                    "grok:spark",
                    None,
                ),
            ],
        );
        api::reset_direct_delivery_calls();
        api::reset_queued_delivery_calls();

        hub.mark_session_in_flight_from_turns_for_adapter(OTHER, &[], Some("codex"));
        let codex_q = post_text(&hub, "codex:ada", "codex-row-on-other");
        assert_eq!(codex_q["queued"], true, "{codex_q}");
        let codex_id = codex_q["prompt_id"].as_str().unwrap().to_owned();
        hub.mark_codex_dispatch_unconfirmed_with_origin(
            OTHER,
            crate::UnconfirmedOrigin::Queued,
            crate::FlightOrigin::concrete(Some("ada".into())),
        );

        hub.mark_session_in_flight_from_turns_for_adapter(OTHER, &[], Some("grok"));
        let g1 = post_text(&hub, "grok:spark", "grok-1-on-other");
        assert_eq!(g1["queued"], true, "{g1}");
        let grok_1 = g1["prompt_id"].as_str().unwrap().to_owned();
        let g2 = post_text(&hub, "grok:spark", "grok-2-on-other");
        assert_eq!(g2["queued"], true, "{g2}");
        let grok_2 = g2["prompt_id"].as_str().unwrap().to_owned();

        // Remove Grok's route so codex:ada is the sole live route on UUID OTHER, causing
        // exact_codex_legacy_queue_key to yield Some("codex-<OTHER>"), while Codex has both
        // a queued row and unconfirmed in-flight state and Grok is idle.
        save_routes(
            &hub,
            &[("ada", codex_route(&hub, OTHER), "codex:ada", hydration)],
        );
        hub.clear_session_in_flight_for_adapter(OTHER, Some("grok"));
        let codex_view =
            hub.codex_queue_view_for_collision(OTHER, &format!("codex-{OTHER}"), false);
        assert_eq!(
            codex_view
                .queue
                .iter()
                .map(|entry| entry.id.as_str())
                .collect::<Vec<_>>(),
            vec![codex_id.as_str()]
        );
        assert!(codex_view.is_busy);
        assert!(codex_view.in_flight_unconfirmed);
        (tmp, hub, codex_id, grok_1, grok_2)
    };

    // 1. PATCH and DELETE grok_1 via bare OTHER must not construct Codex paired view,
    //    must preserve Grok's rows (never [] or Codex's queue), broadcast on "grok:spark"
    //    (never "grok:ada"), and never leak Codex is_busy / in_flight_unconfirmed.
    {
        let (_tmp, hub, codex_id, grok_1, grok_2) = setup();
        let mut frames = hub.subscribe();

        let patch = handle_http_request(
            &hub,
            &extra_owner_req("PATCH", &format!("/api/v1/sessions/{OTHER}/queue/{grok_1}"))
                .with_json_body(&json!({ "prompt": "grok-1-edited" })),
        );
        assert_eq!(patch.status, 200, "{:?}", patch.json_value());
        let patch_body = patch.json_value().unwrap();
        assert_eq!(
            patch_body["is_busy"], false,
            "PATCH must not leak Codex is_busy: {patch_body}"
        );
        assert_ne!(
            patch_body["in_flight_unconfirmed"],
            json!(true),
            "PATCH must not leak Codex in_flight_unconfirmed: {patch_body}"
        );
        assert_eq!(
            queue_ids(&patch_body),
            vec![grok_1.clone(), grok_2.clone()],
            "PATCH HTTP queue must keep Grok rows, not [] or Codex: {patch_body}"
        );
        let patch_ws = drain_frames(&mut frames);
        assert!(
            patch_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "grok:spark"
                    && f.data["persona"] == "spark"
                    && f.data["is_busy"] == false
                    && f.data["in_flight_unconfirmed"] != json!(true)
                    && queue_ids(&f.data) == vec![grok_1.clone(), grok_2.clone()]
            }),
            "PATCH must broadcast queue_updated on grok:spark with Grok rows and no Codex busy/unconfirmed: {patch_ws:?}"
        );
        assert!(
            patch_ws
                .iter()
                .filter(|f| f.event == "queue_updated")
                .all(|f| {
                    f.data["session_id"] != "grok:ada"
                        && f.data["session_id"] != "codex:ada"
                        && f.data["session_id"] != OTHER
                        && !f.data.to_string().contains(&codex_id)
                }),
            "PATCH must never broadcast grok:ada/codex:ada/OTHER or leak Codex queue: {patch_ws:?}"
        );

        let del = handle_http_request(
            &hub,
            &extra_owner_req(
                "DELETE",
                &format!("/api/v1/sessions/{OTHER}/queue/{grok_1}"),
            ),
        );
        assert_eq!(del.status, 200, "{:?}", del.json_value());
        let del_body = del.json_value().unwrap();
        assert_eq!(
            del_body["is_busy"], false,
            "DELETE must not leak Codex is_busy: {del_body}"
        );
        assert_ne!(
            del_body["in_flight_unconfirmed"],
            json!(true),
            "DELETE must not leak Codex in_flight_unconfirmed: {del_body}"
        );
        assert_eq!(
            queue_ids(&del_body),
            vec![grok_2.clone()],
            "DELETE HTTP queue must return [grok_2], not [] or Codex's queue: {del_body}"
        );
        let del_ws = drain_frames(&mut frames);
        assert!(
            del_ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "grok:spark"
                    && f.data["persona"] == "spark"
                    && f.data["is_busy"] == false
                    && f.data["in_flight_unconfirmed"] != json!(true)
                    && queue_ids(&f.data) == vec![grok_2.clone()]
            }),
            "DELETE must broadcast queue_updated on grok:spark with [grok_2] and no Codex busy/unconfirmed: {del_ws:?}"
        );
        assert!(
            del_ws
                .iter()
                .filter(|f| f.event == "queue_updated")
                .all(|f| {
                    f.data["session_id"] != "grok:ada"
                        && f.data["session_id"] != "codex:ada"
                        && f.data["session_id"] != OTHER
                        && !f.data.to_string().contains(&codex_id)
                }),
            "DELETE must never broadcast Codex's queue or grok:ada: {del_ws:?}"
        );
        let codex_after = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/codex:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(queue_ids(&codex_after), vec![codex_id], "{codex_after}");
    }

    // 2. Separately, Send Now grok_1 via bare OTHER must not pass codex_legacy into claim or
    //    construct a paired CodexQueueView: HTTP and WS preserve Grok's queue (keeping grok_2,
    //    not [] and not Codex's queue), broadcast on "grok:spark" (not "grok:ada"), and keep
    //    in_flight_unconfirmed == false (never leaking Codex's unconfirmed state).
    {
        let (_tmp, hub, codex_id, grok_1, grok_2) = setup();
        let mut frames = hub.subscribe();
        let send_now = handle_http_request(
            &hub,
            &extra_owner_req(
                "POST",
                &format!("/api/v1/sessions/{OTHER}/queue/{grok_1}/send-now"),
            )
            .with_json_body(&json!({})),
        );
        assert_eq!(send_now.status, 200, "{:?}", send_now.json_value());
        let body = send_now.json_value().unwrap();
        assert_eq!(
            body["in_flight_unconfirmed"], false,
            "Send Now must not leak Codex in_flight_unconfirmed: {body}"
        );
        assert_eq!(
            queue_ids(&body),
            vec![grok_1.clone(), grok_2.clone()],
            "Send Now HTTP queue must preserve Grok's queue with grok_2, not [] or Codex: {body}"
        );
        let ws = drain_frames(&mut frames);
        assert!(
            ws.iter().any(|f| {
                f.event == "queue_updated"
                    && f.data["session_id"] == "grok:spark"
                    && f.data["persona"] == "spark"
                    && f.data["in_flight_unconfirmed"] == false
                    && queue_ids(&f.data) == vec![grok_1.clone(), grok_2.clone()]
            }),
            "Send Now must broadcast queue_updated on grok:spark with Grok's queue and in_flight_unconfirmed=false: {ws:?}"
        );
        assert!(
            ws.iter().filter(|f| f.event == "queue_updated").all(|f| {
                f.data["session_id"] != "grok:ada"
                    && f.data["session_id"] != "codex:ada"
                    && f.data["session_id"] != OTHER
                    && !f.data.to_string().contains(&codex_id)
            }),
            "Send Now must never fabricate grok:ada or leak Codex's queue: {ws:?}"
        );
        let codex_after = handle_http_request(
            &hub,
            &extra_owner_req("GET", "/api/v1/sessions/codex:ada/queue"),
        )
        .json_value()
        .unwrap();
        assert_eq!(queue_ids(&codex_after), vec![codex_id], "{codex_after}");
    }
}

#[test]
fn retained_766_absent_route_claude_delete_under_live_muse_uses_item_persona_for_refused_drafts() {
    let _lock = TMUX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = private_dir();
    let hub = state(&tmp);
    let primary = hub.route_files().primary();
    let pid = std::process::id();

    let save_claude_route = |persona: &str, native_id: &str, generation: &str| {
        let mut table = RouteTable::default();
        table.entries.insert(
            persona.into(),
            fl_wire::identity::RouteEntry {
                persona: persona.into(),
                route: VendorRoute::Claude {
                    pid,
                    session_id: native_id.into(),
                    socket_path: tmp.path().join(format!("claude-{persona}.sock")),
                    key_path: Some(tmp.path().join(format!("claude-{persona}.key"))),
                },
                updated_at: stamp::now(),
                identity_at: None,
                explicit: true,
                hosted_id: Some(format!("claude:{persona}")),
                hydration_generation: Some(generation.into()),
                registered_hosted_native_id: None,
                external_rebind_from: None,
                pid_start_time: fl_wire::identity::proc_start_time_ticks(pid),
            },
        );
        table.save(Some(&primary)).unwrap();
        crate::discovery::invalidate_route_discovery_cache();
        fl_wire::vendor_adapter::ClaudeRegistrationBinding::from_intent(
            primary.clone(),
            &format!("claude:{persona}"),
        )
        .unwrap()
        .expect("claude binding")
    };
    let make_claude_input = |persona: &str,
                             binding: fl_wire::vendor_adapter::ClaudeRegistrationBinding,
                             prompt: &str| crate::DirectPromptInput {
        queue_target: None,
        claude_terminal: true,
        claude_binding: Some(binding),
        intended_vendor: Some("claude".into()),
        empty_id_placeholder: false,
        pinned_native_session: true,
        intended_codex_thread_id: None,
        codex_registration: None,
        persona: Some(persona.into()),
        prompt: prompt.into(),
        effective_body: prompt.into(),
        by: "owner".into(),
        attachments: vec![],
    };
    let archive_claude_draft = |persona: &str,
                                native_id: &str,
                                binding: fl_wire::vendor_adapter::ClaudeRegistrationBinding,
                                seed: u8,
                                text: &str|
     -> String {
        let input = make_claude_input(persona, binding, text);
        let stream = fl_host_proto::StreamId {
            host: fl_host_proto::HostInstance::new([seed; 16]),
            session: fl_host_proto::SessionId::new(&format!("claude-{persona}")).unwrap(),
            epoch: fl_host_proto::SessionEpoch(1),
        };
        let mut claim = match hub.admit_direct_prompt(
            native_id,
            &format!("claude:{persona}"),
            false,
            false,
            input.clone(),
        ) {
            crate::DirectPromptDecision::Dispatch(claim) => *claim,
            _ => panic!("expected direct dispatch claim for claude:{persona} draft fixture"),
        };
        let (parked, _) = claim
            .park_claude_prompt(input, "session_busy: zero keys sent".into(), stream)
            .ok()
            .expect("park bound Claude prompt");
        claim.finish();
        hub.clear_session_prompt_queue(native_id);
        parked.id
    };
    let queue_ids = |val: &Value| -> Vec<String> {
        val["queue"]
            .as_array()
            .unwrap_or_else(|| panic!("expected queue array in {val}"))
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned())
            .collect()
    };

    // 1. Archive an unrelated claude:ada refused draft on THREAD.
    let ada_binding = save_claude_route("ada", THREAD, "ada-gen");
    let ada_draft_id = archive_claude_draft("ada", THREAD, ada_binding, 11, "ada refused draft");

    // 2. Archive a claude:spark refused draft on OTHER, then enqueue a live claude:spark row on OTHER.
    let spark_binding = save_claude_route("spark", OTHER, "spark-gen");
    let spark_draft_id = archive_claude_draft(
        "spark",
        OTHER,
        spark_binding.clone(),
        12,
        "spark refused draft",
    );
    let claude_spark_id = match hub.admit_direct_prompt(
        OTHER,
        "claude:spark",
        false,
        true,
        make_claude_input("spark", spark_binding, "spark queued prompt"),
    ) {
        crate::DirectPromptDecision::Queued(item, _) => item.id,
        _ => panic!("expected queued decision for claude:spark on busy OTHER"),
    };

    // 3. Replace routes so muse:ada is the SOLE live route on OTHER (claude:spark is absent-route).
    let mut muse_table = RouteTable::default();
    muse_table.upsert_explicit_with_meta(
        "ada",
        VendorRoute::Muse {
            session_id: OTHER.into(),
            cwd: hub.config.home_override.clone(),
            tmux_target: Some("ada:muse".into()),
            tmux_pane: Some("%9".into()),
        },
        stamp::now(),
        Some("muse:ada".into()),
        None,
        false,
    );
    muse_table.save(Some(&primary)).unwrap();
    crate::discovery::invalidate_route_discovery_cache();

    // 4. DELETE /api/v1/sessions/{OTHER}/queue/{claude_spark_id} must return claude:spark's
    //    refused draft and must NOT leak claude:ada's refused draft.
    let del = handle_http_request(
        &hub,
        &extra_owner_req(
            "DELETE",
            &format!("/api/v1/sessions/{OTHER}/queue/{claude_spark_id}"),
        ),
    );
    assert_eq!(del.status, 200, "{:?}", del.json_value());
    let body = del.json_value().unwrap();
    assert_eq!(
        queue_ids(&body),
        vec![spark_draft_id.clone()],
        "DELETE on absent-route claude:spark must return spark's refused draft and never ada's: {body}"
    );
    assert_eq!(body["queue"][0]["retained_as_draft"], true, "{body}");
    assert!(
        !body.to_string().contains(&ada_draft_id),
        "DELETE must never leak unrelated claude:ada refused draft: {body}"
    );

    // Confirm claude:ada's refused draft remains intact under claude:ada.
    let ada_view = handle_http_request(
        &hub,
        &extra_owner_req("GET", "/api/v1/sessions/claude:ada/queue"),
    )
    .json_value()
    .unwrap();
    assert_eq!(queue_ids(&ada_view), vec![ada_draft_id], "{ada_view}");
}
