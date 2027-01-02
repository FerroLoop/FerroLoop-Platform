use fl_core::state::{
    MergeMode, RuntimeEntry, SensitivityPatch, StateConcern, StateEntry, StatePayload, StateScope,
    UpsertStateArgs,
};
use fl_core::store::StateStore;
use fl_wire::identity::RouteTable;

use super::*;

const PERSONA: &str = "acp-test";
const FOREIGN_ID: &str = "codex:acp-test";

fn hosted_value(id: &str) -> Value {
    let (vendor, persona) = id.split_once(':').unwrap();
    json!({
        "session_id": id, "vendor": vendor, "persona": persona, "project": "test-project",
        "role": "assistant", "node_id": "ai-lab-0", "hosted": true, "status": "stopped",
        "restart_policy": "on-failure", "restart_count": 0, "created_at_ms": 1,
        "updated_at_ms": 1, "hydration_dispatched": false
    })
}

fn put_row(store: &impl StateStore, slug: &str, value: Value) -> StateEntry {
    store
        .upsert_state(UpsertStateArgs {
            scope: StateScope::Workspace,
            slug: slug.into(),
            sensitivity: SensitivityPatch::Inherit,
            payload: StatePayload::Runtime(RuntimeEntry {
                value,
                merge_mode: MergeMode::LastWriter,
            }),
            at: fl_exec::stamp::now(),
            by: "protocol-fixture".into(),
        })
        .unwrap();
    store
        .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, slug)
        .unwrap()
        .unwrap()
}

fn unknown_row(fx: &Fixture, id: &str, protocol: Value, status: Option<Value>) -> StateEntry {
    let mut row = hosted_value(id);
    row["session_protocol"] = protocol;
    row["future_binding"] = json!({"must_survive":[1, 2, 3]});
    match status {
        Some(status) => row["status"] = status,
        None => {
            row.as_object_mut().unwrap().remove("status");
        }
    }
    let store = fx.state.open_store().unwrap();
    put_row(&*store, &lifecycle::hosted_session_slug(id), row)
}

fn assert_unchanged(fx: &Fixture, original: StateEntry, known_records: usize) {
    let store = fx.state.open_store().unwrap();
    let saved = store
        .get_state_by_key(
            &StateScope::Workspace,
            StateConcern::Runtime,
            &original.slug,
        )
        .unwrap();
    assert_eq!(saved, Some(original));
    assert_eq!(
        lifecycle::list_hosted_sessions(&*store).unwrap().len(),
        known_records
    );
}

fn assert_http_conflict(response: HttpResponse) {
    let status = response.status;
    let body = response.json_value().unwrap();
    assert_eq!(
        (status, body["code"].as_str()),
        (409, Some("unknown_session_protocol")),
        "{body}"
    );
}

fn assert_lifecycle_conflict<T: std::fmt::Debug>(result: Result<T, LifecycleError>) {
    assert!(
        matches!(
            result,
            Err(LifecycleError::ProtocolConflict {
                code: "unknown_session_protocol",
                ..
            })
        ),
        "{result:?}"
    );
}

#[test]
fn persisted_scan_does_not_publish_native_routes_for_reserved_future_protocol() {
    let fx = Fixture::new();
    let files = fx.state.route_files();
    let base = RouteTable::default();
    base.save(Some(&files.primary())).unwrap();
    let codex_home = fx.home.path().join(".codex");
    std::fs::create_dir(&codex_home).unwrap();
    std::fs::write(
        codex_home.join("session_index.jsonl"),
        concat!(
            r#"{"id":"reserved-thread","agentName":"acp-test"}"#,
            "\n",
            r#"{"id":"healthy-thread","agentName":"Bea"}"#,
            "\n",
        ),
    )
    .unwrap();

    let started = std::time::Instant::now();
    let mut pre_reservation_scan = base.clone();
    crate::discovery::discover_routes_into(&mut pre_reservation_scan, files.home_override);
    assert!(pre_reservation_scan.get(PERSONA).is_some());

    let reserved = unknown_row(&fx, FOREIGN_ID, json!("future_v2"), Some(json!("stopped")));
    let scanned = crate::discovery::scan_and_save_route_table(files);
    let saved = RouteTable::load_for_write(Some(&files.primary())).unwrap();
    for table in [&scanned, &saved] {
        assert!(table.get("bea").is_some(), "healthy discovery must survive");
        assert!(table.get(PERSONA).is_none(), "reserved route was published");
    }
    base.save(Some(&files.primary())).unwrap();
    crate::discovery::save_route_scan(files, &base, &pre_reservation_scan, started);
    let saved = RouteTable::load_for_write(Some(&files.primary())).unwrap();
    assert!(
        saved.get(PERSONA).is_none(),
        "stale scan published reserved route"
    );
    assert!(
        saved.get("bea").is_some(),
        "healthy stale-scan result was lost"
    );
    base.save(Some(&files.primary())).unwrap();
    {
        // Native lifecycle scans can already hold the store and exclusive
        // authority. Publishing healthy routes must not reacquire either.
        let store = fx.state.open_store().unwrap();
        let _authority =
            fl_store::registry_authority::RegistryAuthorityGuard::acquire(&store, true).unwrap();
        let scanned =
            crate::discovery::scan_and_save_route_table(files.with_guarded_store(&*store));
        let saved = RouteTable::load_for_write(Some(&files.primary())).unwrap();
        for table in [&scanned, &saved] {
            assert!(
                table.get("bea").is_some(),
                "guarded scan lost a healthy route"
            );
            assert!(
                table.get(PERSONA).is_none(),
                "guarded scan published reserved route"
            );
        }
    }
    assert_unchanged(&fx, reserved, 0);
}

#[test]
fn spin_up_fences_unknown_protocols_across_vendors_on_native_and_acp() {
    for (protocol, status) in [
        (json!("codex_app_server_v1"), Some(json!("running"))),
        (json!("future_v2"), Some(json!("stopped"))),
        (json!(""), Some(json!("running"))),
        (Value::Null, Some(json!("stopped"))),
        (json!(7), Some(json!("running"))),
        (json!(true), Some(json!("stopped"))),
        (json!([]), Some(json!("running"))),
        (json!({}), Some(json!("stopped"))),
        (json!(" acp_v1_stdio"), Some(json!("running"))),
        (json!("Native"), Some(json!("stopped"))),
        (json!("future_v2"), None),
        (json!("future_v2"), Some(Value::Null)),
        (json!("future_v2"), Some(json!("Decommissioned"))),
        (json!("future_v2"), Some(json!("future_status"))),
    ] {
        let fx = Fixture::new();
        fx.opt_in();
        let row = unknown_row(&fx, FOREIGN_ID, protocol, status);
        for requested in [SessionProtocolKind::Native, SessionProtocolKind::AcpV1Stdio] {
            let mut request = fx.request(VENDOR);
            request.session_protocol = requested;
            assert_http_conflict(spin_up_http(
                &fx.state,
                &serde_json::to_value(request).unwrap(),
            ));
            assert_unchanged(&fx, row.clone(), 0);
            assert!(
                fx.state
                    .open_store()
                    .unwrap()
                    .list_agents(None, true)
                    .unwrap()
                    .is_empty()
            );
            assert!(fx.state.route_files().load().entries.is_empty());
            assert_no_factory_attempts(&fx.factory);
        }
    }
}

#[test]
fn spin_up_fences_unknown_protocol_at_colliding_state_slug() {
    let fx = Fixture::new();
    fx.opt_in();
    let row = unknown_row(
        &fx,
        "claude-acp:test",
        json!("future_v2"),
        Some(json!("stopped")),
    );
    assert_eq!(row.slug, lifecycle::hosted_session_slug(HOSTED_ID));
    for requested in [SessionProtocolKind::Native, SessionProtocolKind::AcpV1Stdio] {
        let mut request = fx.request(VENDOR);
        request.session_protocol = requested;
        assert_http_conflict(spin_up_http(
            &fx.state,
            &serde_json::to_value(request).unwrap(),
        ));
        assert_unchanged(&fx, row.clone(), 0);
        assert_no_factory_attempts(&fx.factory);
    }
}

#[test]
fn decommissioned_unknown_protocol_does_not_reserve_another_vendor_slot() {
    let fx = Fixture::new();
    let row = unknown_row(
        &fx,
        FOREIGN_ID,
        json!("future_v2"),
        Some(json!("decommissioned")),
    );
    let mut request = fx.request(VENDOR);
    request.session_protocol = SessionProtocolKind::Native;
    let response = response_json(
        spin_up_http(&fx.state, &serde_json::to_value(request).unwrap()),
        200,
    );
    assert_eq!(response["session_id"], HOSTED_ID);
    assert_eq!(
        record(&fx.state).session_protocol,
        SessionProtocolKind::Native
    );
    assert_unchanged(&fx, row, 1);
    assert_no_factory_attempts(&fx.factory);
}

fn private_fixture() -> Fixture {
    let fx = Fixture::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(fx.home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    fx
}

fn assert_http_mutations(paths: &[(&str, Value)]) {
    for (path, body) in paths {
        let fx = private_fixture();
        fx.opt_in();
        fx.spin_up(VENDOR).unwrap();
        let mut raw = serde_json::to_value(record(&fx.state)).unwrap();
        raw["session_protocol"] = json!("future_v2");
        let row = {
            let store = fx.state.open_store().unwrap();
            put_row(&*store, &lifecycle::hosted_session_slug(HOSTED_ID), raw)
        };
        let route_path = fx.state.route_files().primary();
        let routes = std::fs::read(&route_path).unwrap();
        fx.state.enqueue_session_prompt(
            HOSTED_ID,
            Some(PERSONA.into()),
            "hold this".into(),
            "hold this".into(),
            "owner".into(),
            Vec::new(),
        );
        let response =
            handle_http_request(&fx.state, &owner_request("POST", path).with_json_body(body));
        assert_http_conflict(response);
        assert_unchanged(&fx, row, 0);
        assert_eq!(
            fx.state
                .open_store()
                .unwrap()
                .list_agents(None, true)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(std::fs::read(route_path).unwrap(), routes);
        assert_eq!(fx.state.queued_session_keys(), vec![HOSTED_ID]);
        assert_eq!(fx.factory.launches.lock().unwrap().len(), 1);
        assert!(fx.factory.resumes.lock().unwrap().is_empty());
        assert_eq!(fx.factory.closes.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn hosted_restart_http_refuses_unknown_protocol_exact_and_bare() {
    assert_http_mutations(&[
        (
            "/api/v1/hosted-sessions/claude%3Aacp-test/restart",
            json!({}),
        ),
        ("/api/v1/hosted-sessions/acp-test/restart", json!({})),
    ]);
}

#[test]
fn decommission_http_refuses_unknown_protocol_exact_and_bare() {
    assert_http_mutations(&[
        (
            "/api/v1/sessions/claude%3Aacp-test/decommission",
            json!({"mode":"prepare"}),
        ),
        (
            "/api/v1/sessions/acp-test/decommission",
            json!({"mode":"teardown"}),
        ),
    ]);
}

#[test]
fn remodel_http_refuses_unknown_protocol_exact_and_bare() {
    assert_http_mutations(&[
        (
            "/api/v1/sessions/claude%3Aacp-test/remodel",
            json!({"mode":"prepare","vendor":"codex"}),
        ),
        (
            "/api/v1/sessions/acp-test/remodel",
            json!({"mode":"execute","vendor":"codex"}),
        ),
    ]);
}

#[test]
fn hosted_and_discovered_readers_keep_unrelated_native_seat() {
    let fx = private_fixture();
    let row = unknown_row(&fx, FOREIGN_ID, json!("future_v2"), Some(json!("stopped")));
    let mut ready = fx.request(VENDOR);
    ready.persona = "bea".into();
    let mut request = serde_json::to_value(ready).unwrap();
    request.as_object_mut().unwrap().remove("session_protocol");
    response_json(spin_up_http(&fx.state, &request), 200);

    let mut routes = RouteTable::default();
    for (persona, id) in [
        (PERSONA, "stale-native-thread"),
        ("bea", "healthy-native-thread"),
    ] {
        routes.upsert_explicit(
            persona,
            VendorRoute::codex(id.into(), None),
            fl_exec::stamp::now(),
        );
    }
    routes
        .save(Some(&fx.state.route_files().primary()))
        .unwrap();

    fx.state.enqueue_session_prompt(
        HOSTED_ID,
        Some(PERSONA.into()),
        "hold this".into(),
        "hold this".into(),
        "owner".into(),
        Vec::new(),
    );
    let queue = serde_json::to_value(fx.state.session_queue(HOSTED_ID)).unwrap();

    let hosted = response_json(
        handle_http_request(&fx.state, &owner_request("GET", "/api/v1/hosted-sessions")),
        200,
    );
    assert_eq!(hosted["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(hosted["sessions"][0]["session_id"], "claude:bea");
    let discovered = response_json(
        handle_http_request(&fx.state, &owner_request("GET", "/api/v1/sessions")),
        200,
    );
    let sessions = discovered["sessions"].as_array().unwrap();
    assert!(
        sessions
            .iter()
            .any(|session| session["id"] == "healthy-native-thread"),
        "{discovered}"
    );
    assert!(
        !sessions.iter().any(|session| session["persona"] == PERSONA),
        "{discovered}"
    );
    assert_eq!(
        serde_json::to_value(fx.state.session_queue(HOSTED_ID)).unwrap(),
        queue
    );
    assert_unchanged(&fx, row, 1);
    assert_no_factory_attempts(&fx.factory);
}

#[test]
fn direct_mutations_recheck_a_target_after_its_saved_protocol_changes() {
    let fx = Fixture::new();
    let runtime = lifecycle::FakeRuntime::default();
    let env = runtime.env(fx.home.path());
    let store = fl_core::MemStore::default();
    let slug = lifecycle::hosted_session_slug(HOSTED_ID);
    let mut value = hosted_value(HOSTED_ID);
    put_row(&store, &slug, value.clone());
    let target = lifecycle::SessionTarget::resolve(&store, HOSTED_ID, None).unwrap();
    value["session_protocol"] = json!("future_v2");
    let row = put_row(&store, &slug, value);
    let request = serde_json::from_value(json!({"mode":"prepare","vendor":"codex"})).unwrap();

    assert_lifecycle_conflict(lifecycle::prepare_decommission(
        &store,
        &env,
        &target,
        "owner",
        Caller::Owner,
    ));
    assert_lifecycle_conflict(lifecycle::teardown_session(
        &store,
        &env,
        &target,
        "owner",
        Caller::Owner,
        |_| panic!("queue cleanup"),
    ));
    assert_lifecycle_conflict(lifecycle::remodel_auth_target(
        &store,
        &env,
        &target,
        &request,
        Caller::Owner,
    ));
    assert_lifecycle_conflict(lifecycle::restart_hosted_session(
        &store, &env, HOSTED_ID, "owner",
    ));
    assert_lifecycle_conflict(lifecycle::restart_agent_session(
        &store,
        &env,
        "acp-test",
        "owner",
        Caller::Owner,
    ));
    assert!(runtime.calls.borrow().is_empty());
    assert!(runtime.launches.borrow().is_empty());
    assert_eq!(
        store
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
            .unwrap(),
        Some(row)
    );
}

#[test]
fn cold_boot_does_not_resume_a_stale_selection_with_unknown_protocol() {
    let fx = Fixture::new();
    fx.opt_in();
    fx.spin_up(VENDOR).unwrap();
    let stale = record(&fx.state);
    let mut raw = serde_json::to_value(&stale).unwrap();
    raw["session_protocol"] = Value::Null;
    let row = {
        let store = fx.state.open_store().unwrap();
        put_row(&*store, &lifecycle::hosted_session_slug(HOSTED_ID), raw)
    };
    let cold = HubState::new(fx.state.config.clone());
    cold.set_acp_wire_socket(fx.state.acp_wire_socket());
    cold.acp_sessions
        .registry
        .register(InteractiveSessionProtocol::AcpV1Stdio, fx.factory.clone());
    let env = crate::api::lifecycle_env(&cold);
    assert_lifecycle_conflict(lifecycle::restart_acp_http(&cold, &env, &stale, "owner"));
    for mode in [
        lifecycle::DecommissionMode::Prepare,
        lifecycle::DecommissionMode::Teardown,
    ] {
        assert_lifecycle_conflict(lifecycle::decommission_acp_http(
            &cold,
            &env,
            &stale,
            mode,
            "owner",
            Caller::Owner,
        ));
    }
    lifecycle::reconcile_acp_sessions_at_boot(&cold, &[stale]);
    lifecycle::reconcile_acp_sessions_at_boot_in_hub(&cold);
    assert!(cold.acp_driver(HOSTED_ID).is_none());
    assert!(fx.factory.resumes.lock().unwrap().is_empty());
    assert_eq!(fx.factory.closes.load(Ordering::SeqCst), 0);
    assert_unchanged(&fx, row, 0);
}

#[test]
fn direct_native_spin_up_refuses_a_foreign_protocol_reservation() {
    let fx = Fixture::new();
    let runtime = lifecycle::FakeRuntime::default();
    let store = fl_core::MemStore::default();
    let slug = lifecycle::hosted_session_slug(FOREIGN_ID);
    let mut value = hosted_value(FOREIGN_ID);
    value["session_protocol"] = json!("future_v2");
    let row = put_row(&store, &slug, value);
    let mut request = fx.request(VENDOR);
    request.session_protocol = SessionProtocolKind::Native;

    assert_lifecycle_conflict(lifecycle::spin_up(
        &store,
        &runtime.env(fx.home.path()),
        &request,
        "owner",
        Caller::Owner,
    ));
    assert!(runtime.launches.borrow().is_empty());
    assert!(store.list_agents(None, true).unwrap().is_empty());
    assert_eq!(
        store
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
            .unwrap(),
        Some(row),
    );
}

#[test]
fn native_reconciliation_leaves_unknown_runtime_ownership_alone() {
    let fx = Fixture::new();
    let runtime = lifecycle::FakeRuntime::default();
    let env = runtime.env(fx.home.path());
    let store = fl_core::MemStore::default();
    let slug = lifecycle::hosted_session_slug(FOREIGN_ID);
    let mut unknown = hosted_value(FOREIGN_ID);
    unknown["session_protocol"] = json!("future_v2");
    unknown["status"] = json!("running");
    let row = put_row(&store, &slug, unknown);
    let native = [
        (HOSTED_ID, "Acp-test:claude".to_owned()),
        ("claude:bea", "Bea:claude".to_owned()),
    ];
    for (id, unit) in &native {
        let mut known = hosted_value(id);
        known["status"] = json!("running");
        known["tmux_target"] = json!(unit);
        let _ = put_row(&store, &lifecycle::hosted_session_slug(id), known);
    }
    assert_eq!(
        lifecycle::reconcile_running_session_pids_with_store(&env, &store).unwrap(),
        0
    );
    assert_eq!(&*runtime.presence_calls.borrow(), &[native[1].1.clone()]);
    lifecycle::reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    assert!(
        lifecycle::reconcile_and_respawn_hosted_sessions(&store, &env)
            .unwrap()
            .is_empty()
    );
    assert!(runtime.launches.borrow().is_empty());
    assert!(
        runtime
            .presence_calls
            .borrow()
            .iter()
            .all(|unit| unit == &native[1].1)
    );
    assert_eq!(
        store
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
            .unwrap(),
        Some(row),
    );
}

#[test]
fn boot_reconcile_does_not_treat_an_unknown_protocol_as_a_live_native_route() {
    struct NoPanes;
    impl crate::boot_reconcile::PaneSource for NoPanes {
        fn panes(&self) -> Option<Vec<crate::boot_reconcile::Pane>> {
            Some(Vec::new())
        }
    }

    let fx = Fixture::new();
    let mut request = fx.request(VENDOR);
    request.session_protocol = SessionProtocolKind::Native;
    for persona in [PERSONA, "bea"] {
        request.persona = persona.into();
        response_json(
            spin_up_http(&fx.state, &serde_json::to_value(&request).unwrap()),
            200,
        );
    }
    let row = unknown_row(&fx, FOREIGN_ID, json!("future_v2"), Some(json!("stopped")));
    let mut routes = RouteTable::default();
    for (persona, id) in [
        (PERSONA, "stale-native-thread"),
        ("bea", "healthy-native-thread"),
    ] {
        routes.upsert_explicit(
            persona,
            VendorRoute::codex(id.into(), None),
            fl_exec::stamp::now(),
        );
    }
    let route_path = fx.state.route_files().primary();
    routes.save(Some(&route_path)).unwrap();
    let route_bytes = std::fs::read(&route_path).unwrap();

    let report = crate::boot_reconcile::reconcile_pass(
        &fx.state,
        &crate::boot_reconcile::Host {
            boot_id: Some("protocol-compat-boot".into()),
            uptime: Some(Duration::from_secs(30)),
        },
        &NoPanes,
    )
    .unwrap();
    assert_eq!(report.notified, vec!["bea"]);
    assert!(!report.pending.iter().any(|name| name == PERSONA));
    assert_eq!(std::fs::read(route_path).unwrap(), route_bytes);
    assert_unchanged(&fx, row, 2);
    assert_no_factory_attempts(&fx.factory);
}

#[test]
fn decommissioned_known_acp_can_be_replaced_by_native() {
    let fx = Fixture::new();
    fx.opt_in();
    fx.spin_up(VENDOR).unwrap();
    response_json(
        handle_http_request(
            &fx.state,
            &owner_request("POST", "/api/v1/sessions/claude%3Aacp-test/decommission")
                .with_json_body(&json!({"mode":"teardown"})),
        ),
        200,
    );
    assert_eq!(record(&fx.state).status, lifecycle::STATUS_DECOMMISSIONED);

    let mut request = fx.request(VENDOR);
    request.session_protocol = SessionProtocolKind::Native;
    response_json(
        spin_up_http(&fx.state, &serde_json::to_value(request).unwrap()),
        200,
    );
    assert_eq!(
        record(&fx.state).session_protocol,
        SessionProtocolKind::Native
    );
    assert_eq!(fx.factory.launches.lock().unwrap().len(), 1);
    assert!(fx.factory.resumes.lock().unwrap().is_empty());
    assert_eq!(fx.factory.closes.load(Ordering::SeqCst), 1);
}

#[test]
fn exit_reconciliation_skips_observation_when_another_vendor_reserves_the_persona() {
    let fx = private_fixture();
    fx.opt_in();
    fx.spin_up(VENDOR).unwrap();
    lifecycle::reconcile_and_respawn_hosted_sessions_in_hub(&fx.state).unwrap();
    let observed = fx.factory.observations.load(Ordering::SeqCst);
    assert!(observed > 0, "an unreserved driver must be observed");
    let row = unknown_row(&fx, FOREIGN_ID, json!("future_v2"), Some(json!("stopped")));

    lifecycle::reconcile_and_respawn_hosted_sessions_in_hub(&fx.state).unwrap();

    let discovery = response_json(
        handle_http_request(&fx.state, &owner_request("GET", "/api/v1/sessions")),
        200,
    );
    assert!(
        !discovery["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["persona"] == PERSONA)
    );
    assert_eq!(fx.factory.observations.load(Ordering::SeqCst), observed);
    assert_eq!(record(&fx.state).status, STATUS_RUNNING);
    assert_eq!(fx.factory.closes.load(Ordering::SeqCst), 0);
    assert_unchanged(&fx, row, 1);
}

#[test]
fn warm_discovery_cache_rechecks_protocol_reservations_without_route_file_changes() {
    let fx = private_fixture();
    let route_path = fx.state.route_files().primary();
    let mut routes = RouteTable::default();
    for (persona, id) in [
        (PERSONA, "stale-native-thread"),
        ("bea", "healthy-native-thread"),
    ] {
        routes.upsert_explicit(
            persona,
            VendorRoute::codex(id.into(), None),
            fl_exec::stamp::now(),
        );
    }
    routes.save(Some(&route_path)).unwrap();
    let route_bytes = std::fs::read(&route_path).unwrap();
    let discover = || {
        response_json(
            handle_http_request(&fx.state, &owner_request("GET", "/api/v1/sessions")),
            200,
        )
    };
    let visible = |body: &Value, id: &str| {
        body["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == id)
    };
    let warm = discover();
    assert!(visible(&warm, "stale-native-thread"));
    assert!(visible(&warm, "healthy-native-thread"));

    let row = unknown_row(&fx, FOREIGN_ID, json!("future_v2"), Some(json!("stopped")));
    let current = discover();
    assert!(visible(&current, "healthy-native-thread"), "{current}");
    assert!(!visible(&current, "stale-native-thread"), "{current}");
    assert_eq!(std::fs::read(&route_path).unwrap(), route_bytes);
    assert_unchanged(&fx, row, 0);
}

#[cfg(unix)]
#[test]
fn operator_prompt_refuses_unknown_protocol_before_connecting_to_saved_native_route() {
    use std::os::unix::net::UnixListener;

    let fx = private_fixture();
    let socket_path = fx.home.path().join("prompt.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut routes = RouteTable::default();
    routes.upsert_explicit(
        PERSONA,
        VendorRoute::Webhook { socket_path },
        fl_exec::stamp::now(),
    );
    routes
        .save(Some(&fx.state.route_files().primary()))
        .unwrap();
    let row = unknown_row(&fx, FOREIGN_ID, json!("future_v2"), Some(json!("stopped")));
    let queue_before = fx.state.queued_session_keys();
    for id in [PERSONA, "codex%3Aacp-test"] {
        let response = handle_http_request(
            &fx.state,
            &owner_request("POST", &format!("/api/v1/sessions/{id}/prompt")).with_json_body(
                &json!({
                    "prompt": "this must not reach the saved route",
                    "send_now": true,
                    "attachments": [{"name": "notes.txt", "data_base64": "aGVsbG8="}],
                }),
            ),
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(!crate::attachments::attachments_dir(&fx.state).exists());
        assert_eq!(fx.state.queued_session_keys(), queue_before);
        assert_http_conflict(response);
    }
    assert_unchanged(&fx, row, 0);
}

#[cfg(unix)]
#[test]
fn operator_prompt_rechecks_reservation_at_dispatch_after_admission() {
    use std::os::unix::net::UnixListener;

    let fx = private_fixture();
    let socket_path = fx.home.path().join("late-prompt.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut routes = RouteTable::default();
    routes.upsert_explicit(
        PERSONA,
        VendorRoute::Webhook { socket_path },
        fl_exec::stamp::now(),
    );
    routes
        .save(Some(&fx.state.route_files().primary()))
        .unwrap();
    let state = fx.state.clone();
    crate::api::before_next_prompt_dispatch(move || {
        let mut raw = hosted_value(FOREIGN_ID);
        raw["session_protocol"] = json!("future_v2");
        let store = state.open_store().unwrap();
        put_row(&*store, &lifecycle::hosted_session_slug(FOREIGN_ID), raw);
    });
    let response = handle_http_request(
        &fx.state,
        &owner_request("POST", "/api/v1/sessions/acp-test/prompt").with_json_body(&json!({
            "prompt": "this must not reach the saved route",
            "send_now": true,
        })),
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(fx.state.queued_session_keys().is_empty());
    assert_http_conflict(response);
}

#[cfg(unix)]
#[test]
fn operator_prompt_rechecks_reservation_before_saved_route_liveness() {
    assert_prompt_protocol_blocks_host_preflight(true);
}

#[cfg(unix)]
#[test]
fn operator_prompt_rechecks_reservation_before_initial_rediscovery() {
    assert_prompt_protocol_blocks_host_preflight(false);
}

#[cfg(unix)]
fn assert_prompt_protocol_blocks_host_preflight(fresh: bool) {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::discovery::cost_counters::ROUTE_SCANS;

    let fx = private_fixture();
    let (listener, route_path) = saved_host_preflight_route(&fx);
    if fresh {
        crate::discovery::note_route_file_scan(fx.state.route_files(), std::time::Instant::now());
    }
    let route_bytes = std::fs::read(&route_path).unwrap();

    let scans_at_dispatch = Rc::new(Cell::new(None));
    let scans = scans_at_dispatch.clone();
    let state = fx.state.clone();
    crate::api::before_next_prompt_dispatch(move || {
        assert_eq!(
            crate::discovery::saved_routes_fresh(state.route_files(), std::time::Instant::now()),
            fresh,
        );
        scans.set(Some(ROUTE_SCANS.with(Cell::get)));
        let mut raw = hosted_value(FOREIGN_ID);
        raw["session_protocol"] = json!("future_v2");
        let store = state.open_store().unwrap();
        put_row(&*store, &lifecycle::hosted_session_slug(FOREIGN_ID), raw);
    });
    let env = lifecycle::LifecycleEnv::new(Some(fx.home.path()));
    let response =
        lifecycle::with_lifecycle_fences(&env, &[PERSONA.into()], "operator-prompt-test", |_| {
            Ok(handle_http_request(
                &fx.state,
                &owner_request("POST", "/api/v1/sessions/preflight-session/prompt").with_json_body(
                    &json!({
                        "prompt": "must not probe the saved route",
                        "send_now": true,
                    }),
                ),
            ))
        })
        .unwrap();

    assert!(
        scans_at_dispatch.get().is_some(),
        "must reach the dispatch hook"
    );
    assert_eq!(
        listener.accept().err().map(|e| e.kind()),
        Some(std::io::ErrorKind::WouldBlock),
        "the saved Native liveness check must not connect to Host"
    );
    assert_eq!(Some(ROUTE_SCANS.with(Cell::get)), scans_at_dispatch.get());
    assert_eq!(std::fs::read(route_path).unwrap(), route_bytes);
    assert!(fx.state.queued_session_keys().is_empty());
    assert_http_conflict(response);
}

#[cfg(unix)]
fn saved_host_preflight_route(
    fx: &Fixture,
) -> (std::os::unix::net::UnixListener, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let socket_path = fx.home.path().join("test-lifecycle-host.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let token_path = socket_path.with_extension("sock.token");
    std::fs::write(&token_path, [7_u8; 32]).unwrap();
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let route_path = fx.state.route_files().primary();
    let mut routes = RouteTable::default();
    routes.upsert_explicit(
        PERSONA,
        VendorRoute::Muse {
            session_id: "preflight-session".into(),
            cwd: None,
            tmux_target: Some("Preflight:muse".into()),
            tmux_pane: None,
        },
        fl_exec::stamp::now(),
    );
    routes.save(Some(&route_path)).unwrap();
    (listener, route_path)
}

#[cfg(unix)]
#[test]
fn inline_wire_send_skips_host_liveness_for_reserved_protocol() {
    assert_inline_wire_reservation_skips_probes(true);
}

#[cfg(unix)]
#[test]
fn r1_inline_wire_send_skips_scan_for_reserved_protocol() {
    assert_inline_wire_reservation_skips_probes(false);
}

#[cfg(unix)]
fn assert_inline_wire_reservation_skips_probes(fresh: bool) {
    use fl_core::agent::{AgentRole, RegisterAgentArgs};
    use fl_core::ferrowire::WireMessage;
    use fl_core::store::MessageStore;

    let fx = private_fixture();
    let (listener, route_path) = saved_host_preflight_route(&fx);
    let route_bytes = std::fs::read(&route_path).unwrap();
    if fresh {
        crate::discovery::note_route_file_scan(fx.state.route_files(), std::time::Instant::now());
    }

    fx.state
        .open_store()
        .unwrap()
        .register_agent(RegisterAgentArgs {
            display_name: PERSONA.into(),
            email: None,
            project: "test-project".into(),
            role: AgentRole::Assistant,
            extra_areas: Vec::new(),
            create_area: true,
            replace: false,
            at: fl_exec::stamp::now(),
            by: "test".into(),
        })
        .unwrap();
    let reserved = unknown_row(&fx, FOREIGN_ID, json!("future_v2"), Some(json!("stopped")));
    let env = lifecycle::LifecycleEnv::new(Some(fx.home.path()));
    let (response, costs) = crate::discovery::cost_counters::measure(|| {
        lifecycle::with_lifecycle_fences(&env, &[PERSONA.into()], "inline-wire-test", |_| {
            assert_eq!(
                crate::discovery::saved_routes_fresh(
                    fx.state.route_files(),
                    std::time::Instant::now(),
                ),
                fresh,
            );
            Ok(handle_http_request(
                &fx.state,
                &owner_request("POST", "/api/v1/wire/send").with_json_body(&json!({
                    "to": PERSONA,
                    "subject": "durable Wire fixture",
                    "body": "must remain pending"
                })),
            ))
        })
        .unwrap()
    });

    assert_eq!(
        listener.accept().err().map(|e| e.kind()),
        Some(std::io::ErrorKind::WouldBlock),
        "inline Wire liveness must not connect to Host for a reserved persona"
    );
    assert_eq!(costs.route_scans, 0);
    assert_eq!(std::fs::read(route_path).unwrap(), route_bytes);
    let body = response_json(response, 200);
    let message: WireMessage = serde_json::from_value(body["message"].clone()).unwrap();
    assert!(message.durable);
    {
        let store = fx.state.open_store().unwrap();
        let stored = store.list_wire_receipts(&message.id).unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(
            stored[0].status,
            fl_core::ferrowire::DeliveryStatus::Pending
        );
        assert_eq!(stored[0].attempts, 0);
    }
    assert_eq!(body["receipts"][0]["status"], "pending");
    assert_eq!(body["receipts"][0]["attempts"], 0);
    assert_unchanged(&fx, reserved, 0);
}

#[test]
fn r1_store_only_claude_prompt_conflict_precedes_registration_lookup() {
    let fx = private_fixture();
    let row = unknown_row(&fx, HOSTED_ID, json!("future_v2"), Some(json!("running")));
    let routes_path = fx.state.route_files().primary();
    assert!(!routes_path.exists());
    let response = handle_http_request(
        &fx.state,
        &owner_request("POST", "/api/v1/sessions/claude%3Aacp-test/prompt")
            .with_json_body(&json!({"prompt": "stay fenced"})),
    );
    assert_http_conflict(response);
    assert!(!routes_path.exists());
    assert!(fx.state.queued_session_keys().is_empty());
    assert_unchanged(&fx, row, 0);
}

#[test]
fn r1_session_controls_refuse_before_touching_unknown_protocol_records() {
    let fx = private_fixture();
    let row = unknown_row(&fx, FOREIGN_ID, json!("future_v2"), Some(json!("running")));
    let generation = lifecycle::next_hydration_generation();
    let endpoints = [
        (
            "POST",
            "/api/v1/sessions/claude%3Aacp-test/interrupt".into(),
            json!({}),
        ),
        (
            "POST",
            "/api/v1/sessions/acp-test/model".into(),
            json!({"model":"fixture-model"}),
        ),
        (
            "POST",
            "/api/v1/sessions/acp-test/context-window".into(),
            json!({"context_window":null}),
        ),
        (
            "POST",
            "/api/v1/sessions/acp-test/clear".into(),
            json!({"mode":"clear"}),
        ),
        (
            "GET",
            "/api/v1/sessions/acp-test/permissions".into(),
            json!({}),
        ),
        (
            "POST",
            "/api/v1/sessions/acp-test/permissions/fake/respond".into(),
            json!({"decision":"deny"}),
        ),
        (
            "GET",
            "/api/v1/sessions/codex%3Aacp-test/acp/config".into(),
            json!({}),
        ),
        (
            "POST",
            "/api/v1/sessions/acp-test/acp/model".into(),
            json!({"model":"fixture-model"}),
        ),
        (
            "POST",
            "/api/v1/sessions/acp-test/acp/mode".into(),
            json!({"mode":"default"}),
        ),
        (
            "GET",
            format!("/api/v1/hosted-sessions/codex%3Aacp-test/native-menu?generation={generation}"),
            json!({}),
        ),
    ];
    for (method, path, body) in endpoints {
        let response = handle_http_request(
            &fx.state,
            &owner_request(method, &path).with_json_body(&body),
        );
        let data = response.json_value().unwrap();
        assert_eq!(
            (response.status, data["code"].as_str()),
            (409, Some("unknown_session_protocol")),
            "{method} {path}: {data}",
        );
    }
    assert!(!fx.state.route_files().primary().exists());
    assert!(fx.state.queued_session_keys().is_empty());
    assert!(fx.state.session_model_override(PERSONA).is_none());
    assert_no_factory_attempts(&fx.factory);
    assert_unchanged(&fx, row, 0);
}

#[test]
fn r1_queue_send_now_authenticates_peer_before_reporting_protocol_conflict() {
    let fx = private_fixture();
    let mut config = fx.state.config.clone();
    config.peer_token = Some("protocol-peer-token".into());
    let state = HubState::new(config);
    let session = "native-queue-thread";
    let (item, _) = state.enqueue_session_prompt(
        session,
        Some(PERSONA.into()),
        "hold this".into(),
        "hold this".into(),
        "owner".into(),
        Vec::new(),
    );
    let row = unknown_row(&fx, FOREIGN_ID, json!("future_v2"), Some(json!("running")));
    let path = format!("/api/v1/sessions/{session}/queue/{}/send-now", item.id);
    let peer = HttpRequest::new("POST", &path)
        .with_header("Authorization", "Bearer protocol-peer-token")
        .with_header("X-Fl-Agent", "unrelated-peer");
    let response = handle_http_request(&state, &peer);
    assert_eq!(response.status, 403, "{:?}", response.json_value());
    assert_http_conflict(handle_http_request(&state, &owner_request("POST", &path)));
    assert_eq!(state.session_queue(session)[0].id, item.id);
    assert_unchanged(&fx, row, 0);
}

#[test]
fn r1_healthy_acp_prompt_accepts_unrelated_unsupported_saved_route() {
    let fx = private_fixture();
    fx.opt_in();
    fx.spin_up(VENDOR).unwrap();
    let path = fx.state.route_files().primary();
    let mut routes = RouteTable::read_writer_file(&path).unwrap().unwrap();
    routes.upsert_explicit(
        "ada",
        VendorRoute::Webhook {
            socket_path: fx.home.path().join("ada.sock"),
        },
        fl_exec::stamp::now(),
    );
    let mut raw = serde_json::to_value(routes).unwrap();
    raw["entries"]["ada"]["route"]["session_protocol"] = json!("future_v2");
    let route_bytes = serde_json::to_vec(&raw).unwrap();
    std::fs::write(&path, &route_bytes).unwrap();
    assert!(fx.state.route_files().load().is_protocol_blocked("ada"));
    let response = handle_http_request(
        &fx.state,
        &owner_request("POST", "/api/v1/sessions/claude%3Aacp-test/prompt")
            .with_json_body(&json!({"prompt": "healthy sibling"})),
    );
    assert_eq!(response.status, 200, "{:?}", response.json_value());
    assert_eq!(std::fs::read(path).unwrap(), route_bytes);
}

#[test]
fn r1_opaque_acp_control_conflicts_with_a_store_only_persona_reservation() {
    let fx = private_fixture();
    fx.opt_in();
    let mut healthy_request = fx.request(VENDOR);
    healthy_request.persona = "bea".into();
    let healthy = response_json(
        spin_up_http(&fx.state, &serde_json::to_value(healthy_request).unwrap()),
        200,
    );
    let opaque_id = "opaque-acp-session-without-a-route";
    let known = {
        let store = fx.state.open_store().unwrap();
        let mut row = hosted_value(HOSTED_ID);
        row["status"] = json!("running");
        row["session_protocol"] = json!("acp_v1_stdio");
        row["acp_session_id"] = json!(opaque_id);
        row["acp_generation"] = json!(2);
        put_row(&*store, &lifecycle::hosted_session_slug(HOSTED_ID), row)
    };
    let reserved = unknown_row(&fx, FOREIGN_ID, json!("future_v2"), Some(json!("stopped")));
    let files = fx.state.route_files();
    let route_bytes = std::fs::read(files.primary()).unwrap();
    assert!(files.load().get(PERSONA).is_none());

    for control in ["permissions", "acp/config"] {
        let path = format!("/api/v1/sessions/{opaque_id}/{control}");
        let (response, costs) = crate::discovery::cost_counters::measure(|| {
            handle_http_request(&fx.state, &owner_request("GET", &path))
        });
        assert_http_conflict(response);
        assert_eq!(costs.route_scans, 0, "{control}");
    }
    assert_eq!(fx.factory.launches.lock().unwrap().len(), 1);
    assert!(fx.factory.resumes.lock().unwrap().is_empty());
    assert_eq!(std::fs::read(files.primary()).unwrap(), route_bytes);
    assert_unchanged(&fx, known, 2);
    assert_unchanged(&fx, reserved, 2);

    let path = format!(
        "/api/v1/sessions/{}/permissions",
        healthy["session_id"].as_str().unwrap().replace(':', "%3A")
    );
    let response = response_json(
        handle_http_request(&fx.state, &owner_request("GET", &path)),
        200,
    );
    assert_eq!(response["session_id"], healthy["session_id"]);
}

#[test]
fn r1_opaque_native_controls_conflict_with_an_unsupported_route() {
    let fx = private_fixture();
    fx.opt_in();
    fx.spin_up(VENDOR).unwrap();
    let native_id = "48000000-0000-4000-8000-000000000007";
    let path = fx.state.route_files().primary();
    let mut routes = RouteTable::load_for_write(Some(&path)).unwrap();
    routes.upsert_explicit(
        "ada",
        VendorRoute::Claude {
            pid: std::process::id(),
            session_id: native_id.into(),
            socket_path: fx.home.path().join("blocked.sock"),
            key_path: None,
        },
        fl_exec::stamp::now(),
    );
    let mut raw = serde_json::to_value(routes).unwrap();
    raw["entries"]["ada"]["route"]["session_protocol"] = json!("future_v2");
    let baseline = serde_json::to_vec(&raw).unwrap();
    std::fs::write(&path, &baseline).unwrap();
    for (route, body) in [
        ("prompt", json!({"prompt": "blocked"})),
        ("interrupt", json!({})),
        ("clear", json!({"mode":"clear"})),
        ("model", json!({"model":"fixture"})),
        ("context-window", json!({"context_window":null})),
    ] {
        let endpoint = format!("/api/v1/sessions/{native_id}/{route}");
        let (response, costs) = crate::discovery::cost_counters::measure(|| {
            handle_http_request(
                &fx.state,
                &owner_request("POST", &endpoint).with_json_body(&body),
            )
        });
        assert_http_conflict(response);
        assert_eq!(costs.route_scans, 0, "{route}");
    }
    assert!(fx.state.queued_session_keys().is_empty());
    assert!(fx.state.session_model_override(native_id).is_none());
    let response = handle_http_request(
        &fx.state,
        &owner_request("POST", "/api/v1/sessions/claude%3Aacp-test/prompt")
            .with_json_body(&json!({"prompt":"unrelated healthy seat"})),
    );
    assert_eq!(response.status, 200, "{:?}", response.json_value());
    assert_eq!(std::fs::read(path).unwrap(), baseline);
}

#[cfg(unix)]
#[test]
fn r1_inline_wire_send_keeps_reserved_recipient_out_of_a_healthy_sibling_scan() {
    use fl_core::agent::{AgentRole, RegisterAgentArgs};
    use std::os::unix::net::UnixListener;

    let fx = private_fixture();
    let (host, route_path) = saved_host_preflight_route(&fx);
    let healthy_path = fx.home.path().join("bea.sock");
    let healthy = UnixListener::bind(&healthy_path).unwrap();
    healthy.set_nonblocking(true).unwrap();
    let mut routes = RouteTable::load_for_write(Some(&route_path)).unwrap();
    routes.upsert_explicit(
        "bea",
        VendorRoute::Webhook {
            socket_path: healthy_path,
        },
        fl_exec::stamp::now(),
    );
    routes.save(Some(&route_path)).unwrap();
    for persona in [PERSONA, "bea"] {
        fx.state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: persona.into(),
                email: None,
                project: "test-project".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: true,
                replace: false,
                at: fl_exec::stamp::now(),
                by: "test".into(),
            })
            .unwrap();
    }
    let row = unknown_row(&fx, FOREIGN_ID, json!(null), Some(json!("stopped")));
    crate::api::BEFORE_WIRE_DELIVERY_PUSH.with_borrow_mut(|hook| {
        *hook = Some(Box::new(|_, receipt| {
            assert_eq!(receipt.recipient_name, "bea")
        }));
    });
    let (response, costs) = crate::discovery::cost_counters::measure(|| {
        handle_http_request(
            &fx.state,
            &owner_request("POST", "/api/v1/wire/send").with_json_body(&json!({
                "to": "@area:test-project",
                "subject": "mixed recipients",
                "body": "only Bea may receive this push",
            })),
        )
    });
    assert_eq!(costs.route_scans, 1);
    assert_eq!(
        host.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let (stream, _) = healthy.accept().unwrap();
    let message: Value = serde_json::from_reader(stream).unwrap();
    assert_eq!(message["subject"], "mixed recipients");
    let body = response_json(response, 200);
    let receipts = body["receipts"].as_array().unwrap();
    assert_eq!(receipts.len(), 2);
    let reserved = receipts
        .iter()
        .find(|receipt| receipt["recipient_name"] == PERSONA)
        .unwrap();
    assert_eq!(reserved["status"], "pending");
    assert_eq!(reserved["attempts"], 0);
    assert_unchanged(&fx, row, 0);
}

#[cfg(unix)]
#[test]
fn r1_bulk_compact_rechecks_the_selected_route_before_dispatch() {
    use std::os::unix::net::UnixListener;

    let fx = private_fixture();
    let socket_path = fx.home.path().join("compact-target.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let path = fx.state.route_files().primary();
    let mut routes = RouteTable::default();
    routes.upsert_explicit(
        PERSONA,
        VendorRoute::Webhook { socket_path },
        fl_exec::stamp::now(),
    );
    routes.save(Some(&path)).unwrap();
    let mut raw = serde_json::to_value(routes).unwrap();
    raw["entries"][PERSONA]["route"]["session_protocol"] = json!("wrong_case");
    let raw = serde_json::to_vec(&raw).unwrap();
    let blocked_bytes = raw.clone();
    let blocked_path = path.clone();
    crate::api::after_next_bulk_compact_selection(move || {
        std::fs::write(blocked_path, blocked_bytes).unwrap();
    });
    let body = response_json(
        handle_http_request(
            &fx.state,
            &owner_request("POST", "/api/v1/sessions/bulk-action")
                .with_json_body(&json!({"action": "compact"})),
        ),
        200,
    );
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(body["succeeded"], 0, "{body}");
    assert_eq!(body["results"][0]["status"], 409);
    assert_eq!(body["results"][0]["code"], "unknown_session_protocol");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(std::fs::read(path).unwrap(), raw);
}

#[test]
fn r1_codex_capture_and_queue_lock_keep_healthy_registration_available() {
    use crate::api::prompt_delivery::{self, Refusal};

    let fx = private_fixture();
    let path = fx.state.route_files().primary();
    let thread = "48000000-0000-4000-8000-000000000008";
    let mut routes = RouteTable::default();
    routes.upsert_explicit(
        PERSONA,
        VendorRoute::codex(thread.into(), Some(fx.home.path().to_path_buf())),
        fl_exec::stamp::now(),
    );
    routes.upsert_explicit(
        "ada",
        VendorRoute::Webhook {
            socket_path: fx.home.path().join("ada.sock"),
        },
        fl_exec::stamp::now(),
    );
    routes.save(Some(&path)).unwrap();
    let mut raw = serde_json::to_value(routes).unwrap();
    raw["entries"]["ada"]["route"]["session_protocol"] = json!("future_v2");
    let first = serde_json::to_vec(&raw).unwrap();
    std::fs::write(&path, &first).unwrap();
    let files = fx.state.route_files();
    let registration = prompt_delivery::capture_for_persona(files, Some(thread), Some(PERSONA))
        .unwrap()
        .unwrap();
    drop(prompt_delivery::lock_queue_registration(files, thread, &registration).unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), first);

    let row = unknown_row(&fx, HOSTED_ID, json!("other_v1"), Some(json!("stopped")));
    let store = fx.state.open_store().unwrap();
    assert!(matches!(
        prompt_delivery::lifecycle_authorizes(&store, &registration, thread),
        Err(LifecycleError::ProtocolConflict {
            code: "unknown_session_protocol",
            ..
        })
    ));
    drop(store);
    assert_unchanged(&fx, row, 0);

    raw["entries"][PERSONA]["route"]["session_protocol"] = json!(null);
    let blocked = serde_json::to_vec(&raw).unwrap();
    std::fs::write(&path, &blocked).unwrap();
    assert!(matches!(
        prompt_delivery::lock_queue_registration(files, thread, &registration),
        Err(Refusal::ProtocolConflict(_))
    ));
    assert_eq!(std::fs::read(path).unwrap(), blocked);
}
