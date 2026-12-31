//! Model Host inventory independently of the saved Wire route. A successor can
//! occupy the same slot long before its first registration arrives.
use super::*;
use fl_host_proto::{HostInstance, SessionEpoch, SessionId, StreamId};
use std::cell::{Cell, RefCell};

#[derive(Debug)]
struct NativeRuntime {
    owner: String,
    host: HostInstance,
    current: RefCell<Option<StreamId>>,
    writable: Cell<bool>,
    fail_before_stop: Cell<bool>,
    vacancy_probe_fails_once: Cell<bool>,
    occupy_after_vacancy: RefCell<Option<StreamId>>,
    leader_checks_left: Cell<Option<usize>>,
    interrupt_after_stop: Cell<bool>,
    replace_after_stop: bool,
    stopped: RefCell<Vec<StreamId>>,
}

impl SessionRuntime for NativeRuntime {
    fn separate_vendor_units(&self) -> bool {
        true
    }
    fn unit<'a>(&self, target: &'a str) -> &'a str {
        target
    }
    fn native_host_instance(&self) -> Option<HostInstance> {
        Some(self.host.clone())
    }
    fn owns_writable_host_stream(&self, stream: &StreamId, id: &str) -> bool {
        id == self.owner && self.writable.get() && self.current.borrow().as_ref() == Some(stream)
    }
    fn resume_leader_pid(&self, _: &str, id: &str, stream: Option<&StreamId>) -> Option<u32> {
        if let Some(left) = self.leader_checks_left.get() {
            self.leader_checks_left.set(Some(left.checked_sub(1)?));
        }
        self.owns_writable_host_stream(stream?, id)
            .then(std::process::id)
    }
    fn stop_transfer_stream(
        &self,
        host: Option<&HostInstance>,
        stream: Option<&StreamId>,
        id: &str,
    ) -> Result<(), LifecycleError> {
        assert_eq!(id, self.owner);
        let pending = || LifecycleError::Conflict("slot busy".into());
        if host != Some(&self.host) {
            return Err(pending());
        }
        let Some(stream) = stream else {
            if self.current.borrow().is_some() || self.vacancy_probe_fails_once.replace(false) {
                return Err(pending());
            }
            if let Some(stream) = self.occupy_after_vacancy.take() {
                self.current.replace(Some(stream));
            }
            return Ok(());
        };
        assert!(self.owns_writable_host_stream(stream, id));
        if self.fail_before_stop.replace(false) {
            return Err(pending());
        }
        self.stopped.borrow_mut().push(stream.clone());
        self.current
            .replace(self.replace_after_stop.then(|| StreamId {
                epoch: SessionEpoch(stream.epoch.0 + 1),
                ..stream.clone()
            }));
        if self.interrupt_after_stop.replace(false) {
            return Err(pending());
        }
        Ok(())
    }
    fn spawn_with_launch_identity(
        &self,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: Option<&LaunchSpec>,
        hosted_id: &str,
    ) -> (bool, Option<StreamId>, Option<u32>) {
        assert_eq!(hosted_id, self.owner);
        (true, self.current.borrow().clone(), None)
    }
    fn spawn(&self, _: &str, _: &str, _: Option<&str>, _: Option<&LaunchSpec>, _: &str) -> bool {
        unreachable!()
    }
    fn exists(&self, _: &str) -> bool {
        self.current.borrow().is_some()
    }
    fn presence(&self, unit: &str) -> RuntimePresence {
        if self.exists(unit) {
            RuntimePresence::Alive
        } else {
            RuntimePresence::Gone
        }
    }
    fn owns(&self, _: &str, _: &str) -> bool {
        true
    }
    fn kill(&self, _: &str, _: &str) -> bool {
        panic!("never stop by reusable slot name")
    }
}

#[derive(Debug, Clone, Copy)]
enum Scenario {
    Replacement,
    ReplacedDuringStop,
    ReplacedRoute,
    UnresolvedRoute,
    ReplacedHost,
    Unwritable,
    MissingLaunch,
    Interrupted,
    Prepared,
    ReplacedRecord,
}

#[test]
fn teardown_preserves_authority_until_exact_host_cleanup() {
    for scenario in [
        Scenario::Replacement,
        Scenario::ReplacedDuringStop,
        Scenario::ReplacedRoute,
        Scenario::UnresolvedRoute,
        Scenario::ReplacedHost,
        Scenario::Unwritable,
        Scenario::MissingLaunch,
        Scenario::Interrupted,
        Scenario::Prepared,
        Scenario::ReplacedRecord,
    ] {
        run_teardown(scenario);
    }
}

fn run_teardown(scenario: Scenario) {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let stream = StreamId {
        host: HostInstance::new([1; 16]),
        session: SessionId::new("Ada.claude").unwrap(),
        epoch: SessionEpoch(7),
    };
    let host = if matches!(scenario, Scenario::ReplacedHost) {
        HostInstance::new([2; 16])
    } else {
        stream.host.clone()
    };
    let current = StreamId {
        host: host.clone(),
        epoch: if matches!(scenario, Scenario::Replacement) {
            SessionEpoch(8)
        } else {
            stream.epoch
        },
        ..stream.clone()
    };
    let runtime = NativeRuntime {
        owner: "claude:ada".into(),
        host,
        current: RefCell::new(Some(current.clone())),
        writable: Cell::new(!matches!(scenario, Scenario::Unwritable)),
        replace_after_stop: matches!(scenario, Scenario::ReplacedDuringStop),
        fail_before_stop: Cell::new(false),
        vacancy_probe_fails_once: Cell::new(false),
        occupy_after_vacancy: RefCell::new(None),
        leader_checks_left: Cell::new(None),
        interrupt_after_stop: Cell::new(matches!(scenario, Scenario::Interrupted)),
        stopped: RefCell::new(Vec::new()),
    };
    let fake = FakeRuntime::default();
    let env = LifecycleEnv {
        runtime: &runtime,
        ..fake.env(home.path())
    };
    let native_id = "native-ada";
    let mut record = hosted_record(
        ferrohost_claude_terminal::CLAUDE_BINARY,
        "ada",
        STATUS_RUNNING,
        true,
    );
    if !matches!(scenario, Scenario::UnresolvedRoute) {
        record.vendor_session_id = Some(native_id.into());
    }
    record.hydration_generation = Some("original".into());
    persist_hosted_session(&store, &record, "owner").unwrap();
    let save_launch = |generation: &str| {
        let state = HostedRespawnState {
            exit_evidence: serde_json::from_value(serde_json::json!({
                "launch": {"stream": stream, "generation": generation, "attempt": "Baseline"}
            }))
            .unwrap(),
            ..Default::default()
        };
        save_hosted_respawn_state(&store, &record.session_id, &state, "owner").unwrap();
    };
    if !matches!(scenario, Scenario::MissingLaunch) {
        save_launch("original");
    }
    let registered = if matches!(scenario, Scenario::ReplacedRoute) {
        "successor"
    } else {
        native_id
    };
    let rpath = save_claude_route(home.path(), "ada", registered);
    let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
    if matches!(scenario, Scenario::Prepared) {
        prepare_decommission(&store, &env, &target, "owner", Caller::Owner).unwrap();
    }
    if matches!(scenario, Scenario::ReplacedRecord) {
        let mut replacement = record.clone();
        replacement.hydration_generation = Some("replacement".into());
        persist_hosted_session(&store, &replacement, "owner").unwrap();
        save_launch("replacement");
    }
    let cleared = RefCell::new(Vec::new());
    let teardown = || {
        teardown_session(&store, &env, &target, "owner", Caller::Owner, |key| {
            cleared.borrow_mut().push(key.to_owned());
        })
    };
    if !matches!(scenario, Scenario::Prepared) {
        assert!(
            matches!(teardown(), Err(LifecycleError::Conflict(_))),
            "{scenario:?}"
        );
        assert!(cleared.borrow().is_empty());
        assert!(RouteTable::load(Some(&rpath)).get("ada").is_some());
        assert_eq!(
            get_hosted_session_by_id(&store, &record.session_id)
                .unwrap()
                .unwrap()
                .status,
            if matches!(
                scenario,
                Scenario::Interrupted | Scenario::ReplacedDuringStop
            ) {
                STATUS_DECOMMISSIONING
            } else {
                STATUS_RUNNING
            }
        );
        if matches!(scenario, Scenario::ReplacedDuringStop) {
            assert_eq!(*runtime.stopped.borrow(), [stream]);
            assert_eq!(
                runtime.current.borrow().as_ref().unwrap().epoch,
                SessionEpoch(8)
            );
            return;
        }
        if !matches!(scenario, Scenario::Interrupted) {
            assert!(runtime.stopped.borrow().is_empty());
            assert_eq!(runtime.current.borrow().as_ref(), Some(&current));
            return;
        }
    }
    let result = teardown().unwrap();
    assert_eq!(result.status, STATUS_DECOMMISSIONED);
    assert_eq!(
        result.runtime_stopped,
        matches!(scenario, Scenario::Prepared)
    );
    assert!(result.restore_source.is_none());
    assert_eq!(*runtime.stopped.borrow(), [stream]);
    assert!(RouteTable::load(Some(&rpath)).get("ada").is_none());
    assert!(!cleared.borrow().is_empty());
}

const NATIVE_ID: &str = "11111111-1111-4111-8111-111111111111";
const OTHER_ID: &str = "22222222-2222-4222-8222-222222222222";
const CLAUDE: &str = ferrohost_claude_route_evidence::VENDOR_ID;
const CODEX: &str = ferrohost_codex_route_evidence::VENDOR_ID;

fn save_stream(store: &MemStore, record: &HostedSessionRecord, stream: &StreamId) {
    let state = HostedRespawnState {
        exit_evidence: serde_json::from_value(serde_json::json!({
            "launch": {"stream": stream, "generation": record.hydration_generation, "attempt": "Baseline"}
        }))
        .unwrap(),
        ..Default::default()
    };
    save_hosted_respawn_state(store, &record.session_id, &state, "owner").unwrap();
}

fn native_fixture(
    store: &MemStore,
    vendor: &str,
    recorded: bool,
) -> (HostedSessionRecord, NativeRuntime) {
    let mut record = hosted_record(vendor, "ada", STATUS_RUNNING, true);
    record.vendor_session_id = recorded.then(|| NATIVE_ID.into());
    record.hydration_generation = Some("original".into());
    persist_hosted_session(store, &record, "owner").unwrap();
    let stream = StreamId {
        host: HostInstance::new([1; 16]),
        session: SessionId::new(&format!("Ada.{vendor}")).unwrap(),
        epoch: SessionEpoch(7),
    };
    save_stream(store, &record, &stream);
    let runtime = NativeRuntime {
        owner: record.session_id.clone(),
        host: stream.host.clone(),
        current: RefCell::new(Some(stream)),
        writable: Cell::new(true),
        replace_after_stop: false,
        fail_before_stop: Cell::new(false),
        vacancy_probe_fails_once: Cell::new(false),
        occupy_after_vacancy: RefCell::new(None),
        leader_checks_left: Cell::new(None),
        interrupt_after_stop: Cell::new(false),
        stopped: RefCell::new(Vec::new()),
    };
    (record, runtime)
}

#[test]
fn native_teardown_refuses_recast_assignments_even_after_the_slot_is_vacant() {
    for vendor in [CODEX, CLAUDE] {
        for (project, role) in [
            ("elsewhere", AgentRole::Assistant),
            ("ferroloop", AgentRole::Lead),
        ] {
            for prior in [
                STATUS_RUNNING,
                STATUS_DECOMMISSIONING,
                STATUS_DECOMMISSIONED,
            ] {
                let store = MemStore::default();
                let home = TempDir::new().unwrap();
                let (record, runtime) = native_fixture(&store, vendor, true);
                let fake = FakeRuntime::default();
                let env = LifecycleEnv {
                    runtime: &runtime,
                    ..fake.env(home.path())
                };
                let path = if vendor == CODEX {
                    let path = env.route_files().primary();
                    let mut table = RouteTable::default();
                    register_codex_usage_route(
                        &mut table,
                        home.path(),
                        "ada",
                        "original",
                        NATIVE_ID,
                    );
                    table.save(Some(&path)).unwrap();
                    path
                } else {
                    save_claude_route(home.path(), "ada", NATIVE_ID)
                };
                let teardown = || {
                    let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
                    teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {})
                };
                if prior != STATUS_RUNNING {
                    runtime
                        .interrupt_after_stop
                        .set(prior == STATUS_DECOMMISSIONING);
                    assert_eq!(teardown().is_ok(), prior == STATUS_DECOMMISSIONED);
                    assert!(runtime.current.borrow().is_none());
                }
                assert_eq!(hosted_status(&store, &record.session_id), prior);
                let stops = runtime.stopped.borrow().len();
                let routes = RouteTable::load(Some(&path));
                register(&store, "ada", project, role.clone());
                let before = store.agent_by_name("ada").unwrap().unwrap();
                let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
                let refused = authorize_teardown(&store, &env, &target, Caller::Owner);
                let result =
                    teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
                        panic!("cleared the successor queue for {vendor} ({prior})")
                    });
                assert!(
                    matches!(refused, Err(LifecycleError::Conflict(_))),
                    "{refused:?}"
                );
                assert!(
                    matches!(result, Err(LifecycleError::Conflict(_))),
                    "{result:?}"
                );
                assert_eq!(runtime.stopped.borrow().len(), stops);
                assert_eq!(store.agent_by_name("ada").unwrap().unwrap(), before);
                assert_eq!(hosted_status(&store, &record.session_id), prior);
                assert_eq!(RouteTable::load(Some(&path)).get("ada"), routes.get("ada"));
            }
        }
    }
}

fn save_agy_route(home: &Path, id: &str, pid: Option<u32>) -> PathBuf {
    let path = home.join(".cache/agent-bus/routes.json");
    let mut routes = RouteTable::default();
    routes.upsert(
        "ada",
        VendorRoute::Agy {
            conversation_id: id.into(),
            ls_pid: pid,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: None,
        },
        At::from_unix_millis(0),
    );
    routes.save(Some(&path)).unwrap();
    path
}

fn save_generic_agy_route(home: &Path) -> PathBuf {
    let path = home.join(".cache/agent-bus/routes.json");
    let mut routes = RouteTable::default();
    routes.upsert(
        "ada",
        VendorRoute::HostCli {
            vendor: ANTIGRAVITY_VENDOR_ID.into(),
            session_id: NATIVE_ID.into(),
            cwd: None,
            tmux_target: None,
            tmux_pane: None,
        },
        At::from_unix_millis(0),
    );
    routes.entries.get_mut("ada").unwrap().hydration_generation = Some("other".into());
    routes.save(Some(&path)).unwrap();
    let table = RouteTable::load_for_write(Some(&path)).unwrap();
    assert!(matches!(
        table.get("ada").map(|entry| &entry.route),
        Some(VendorRoute::HostCli { .. })
    ));
    path
}

#[test]
fn antigravity_trust_exit_watch_releases_a_vacant_provisional_route() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let (mut record, runtime) = native_fixture(&store, ANTIGRAVITY_VENDOR_ID, false);
    record.cwd = Some(home.path().display().to_string());
    persist_hosted_session(&store, &record, "owner").unwrap();
    let stream = runtime.current.take().unwrap();
    let path = save_agy_route(home.path(), stream.session.as_str(), None);
    let fake = FakeRuntime::default();
    let env = LifecycleEnv {
        runtime: &runtime,
        ..fake.env(home.path())
    };

    let (_, still_owned) =
        watch_antigravity_workspace_trust(&store, || Ok(&store), &env, &mut record, Some(&stream))
            .unwrap();
    assert!(!still_owned);
    assert!(RouteTable::load(Some(&path)).get("ada").is_none());
    assert!(runtime.stopped.borrow().is_empty());
}

#[test]
fn antigravity_trust_exit_reconcile_releases_the_provisional_route() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let (record, runtime) = native_fixture(&store, ANTIGRAVITY_VENDOR_ID, false);
    register(&store, "ada", "ferroloop", AgentRole::Assistant);
    let path = save_agy_route(home.path(), "Ada.antigravity", None);
    let fake = FakeRuntime::default();
    let env = LifecycleEnv {
        runtime: &runtime,
        ..fake.env(home.path())
    };

    reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    assert!(RouteTable::load(Some(&path)).get("ada").is_some());
    runtime.current.replace(None);
    reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    assert_eq!(hosted_status(&store, &record.session_id), STATUS_RUNNING);
    assert!(RouteTable::load(Some(&path)).get("ada").is_some());
    let original = std::fs::read(&path).unwrap();
    runtime.vacancy_probe_fails_once.set(true);
    reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    assert_eq!(hosted_status(&store, &record.session_id), STATUS_STOPPED);
    assert_eq!(std::fs::read(&path).unwrap(), original);

    TEST_FAIL_CHECKED_ROUTE_SAVE.with(|failure| failure.replace(Some(path.clone())));
    reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    assert_eq!(hosted_status(&store, &record.session_id), STATUS_STOPPED);
    assert_eq!(std::fs::read(&path).unwrap(), original);

    reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    assert_eq!(hosted_status(&store, &record.session_id), STATUS_STOPPED);
    assert!(RouteTable::load(Some(&path)).get("ada").is_none());
    assert!(runtime.stopped.borrow().is_empty());
    assert_eq!(
        store.agent_by_name("ada").unwrap().unwrap().status,
        AgentStatus::Active
    );
    assert!(fl_wire::identity::load_decommissioned_session_ids(Some(home.path())).is_empty());
}

#[test]
fn antigravity_trust_exit_reconcile_preserves_a_native_route() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let (record, runtime) = native_fixture(&store, ANTIGRAVITY_VENDOR_ID, false);
    runtime.current.replace(None);
    let path = save_agy_route(home.path(), NATIVE_ID, None);
    let original = std::fs::read(&path).unwrap();
    let fake = FakeRuntime::default();
    let env = LifecycleEnv {
        runtime: &runtime,
        ..fake.env(home.path())
    };

    reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    assert_eq!(hosted_status(&store, &record.session_id), STATUS_STOPPED);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(runtime.stopped.borrow().is_empty());
}

#[test]
fn antigravity_trust_exit_reconcile_preserves_a_generic_antigravity_route() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let (record, runtime) = native_fixture(&store, ANTIGRAVITY_VENDOR_ID, false);
    runtime.current.replace(None);
    let path = save_generic_agy_route(home.path());
    let original = std::fs::read(&path).unwrap();
    let fake = FakeRuntime::default();
    let env = LifecycleEnv {
        runtime: &runtime,
        ..fake.env(home.path())
    };

    reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    assert_eq!(hosted_status(&store, &record.session_id), STATUS_STOPPED);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(runtime.stopped.borrow().is_empty());
}

#[test]
fn antigravity_trust_exit_reconcile_stops_history_even_after_host_restart() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let (record, mut runtime) = native_fixture(&store, ANTIGRAVITY_VENDOR_ID, false);
    runtime.host = HostInstance::new([2; 16]);
    runtime.current.replace(None);
    let path = save_agy_route(home.path(), "Ada.antigravity", None);
    let original = std::fs::read(&path).unwrap();
    let fake = FakeRuntime::default();
    let env = LifecycleEnv {
        runtime: &runtime,
        ..fake.env(home.path())
    };

    for _ in 0..3 {
        reconcile_dead_hosted_sessions(&store, &env, "owner").unwrap();
    }
    assert_eq!(hosted_status(&store, &record.session_id), STATUS_STOPPED);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(runtime.stopped.borrow().is_empty());
}

#[test]
fn antigravity_trust_exit_history_does_not_retire_a_reactivated_assignment() {
    for already_decommissioned in [false, true] {
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        let (mut record, runtime) = native_fixture(&store, ANTIGRAVITY_VENDOR_ID, false);
        let assignment = |at, replace| {
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Ada".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: vec![],
                    create_area: true,
                    replace,
                    at: At::from_unix_millis(at),
                    by: "owner".into(),
                })
                .unwrap()
        };
        let previous = assignment(5, false);
        let fake = FakeRuntime::default();
        let env = LifecycleEnv {
            runtime: &runtime,
            ..fake.env(home.path())
        };
        record.hydration_generation = Some("00000000-000a-7000-8000-000000000000".into());
        if already_decommissioned {
            // This assignment change predates the new launch in the local journal,
            // even though the supplied retirement time is later than its generation.
            store
                .retire_agent(&previous.id, At::from_unix_millis(13), "owner")
                .unwrap();
            assert_eq!(assignment(14, true).id, previous.id);
            let (_, stream) = exit_evidence::spawn_and_remember_admitted(
                &store,
                &env,
                &mut HostedRespawnState::default(),
                &record,
                None,
                None,
                "owner",
                NativeSpawnAdmission::NativeVacant,
            )
            .unwrap();
            assert!(stream.is_some());
        } else {
            save_stream(&store, &record, runtime.current.borrow().as_ref().unwrap());
        }
        record.status = STATUS_STOPPED.into();
        record.updated_at_ms = 30;
        persist_hosted_session(&store, &record, "owner").unwrap();
        runtime.current.take();
        // A same-assignment registration refresh after launch is legitimate.
        assert_eq!(assignment(12, true).id, previous.id);
        if already_decommissioned {
            for _ in 0..2 {
                let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
                teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {}).unwrap();
            }
        } else {
            store
                .retire_agent(&previous.id, At::from_unix_millis(15), "owner")
                .unwrap();
        }
        let successor = assignment(20, true);
        assert_eq!(successor.id, previous.id);
        assert!(!env.route_files().primary().exists());

        let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
        let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
            panic!("cleared successor queue")
        });
        assert!(
            matches!(result, Err(LifecycleError::Conflict(_))),
            "{result:?}"
        );
        assert_eq!(store.agent_by_name("ada").unwrap().unwrap(), successor);
        let status = if already_decommissioned {
            STATUS_DECOMMISSIONED
        } else {
            STATUS_STOPPED
        };
        assert_eq!(hosted_status(&store, &record.session_id), status);
        assert!(!env.route_files().primary().exists());
        assert!(runtime.stopped.borrow().is_empty());
    }
}

#[test]
fn antigravity_trust_exit_does_not_retire_a_backdated_imported_assignment() {
    use fl_core::agent::{RegistryEvent, RegistryEventKind};

    for launch_recorded in [true, false] {
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        register(&store, "ada", "ferroloop", AgentRole::Assistant);
        let original = store.agent_by_name("ada").unwrap().unwrap();
        let (mut record, runtime) = native_fixture(&store, ANTIGRAVITY_VENDOR_ID, false);
        record.hydration_generation = Some(next_hydration_generation());
        let fake = FakeRuntime::default();
        let env = LifecycleEnv {
            runtime: &runtime,
            ..fake.env(home.path())
        };
        if launch_recorded {
            let (_, stream) = exit_evidence::spawn_and_remember_admitted(
                &store,
                &env,
                &mut HostedRespawnState::default(),
                &record,
                None,
                None,
                "owner",
                NativeSpawnAdmission::NativeVacant,
            )
            .unwrap();
            assert!(stream.is_some());
        } else {
            save_stream(&store, &record, runtime.current.borrow().as_ref().unwrap());
        }
        record.status = STATUS_STOPPED.into();
        persist_hosted_session(&store, &record, "owner").unwrap();
        runtime.current.take();

        // The local journal observes these after spawn, regardless of the peer's clock.
        let replacement = AgentRecord {
            updated_at: At::from_unix_millis(2),
            by: "peer".into(),
            ..original.clone()
        };
        store
            .import_registry_events(&[
                RegistryEvent {
                    event_id: fl_core::Iri::parse("urn:test:backdated-retirement").unwrap(),
                    at: At::from_unix_millis(1),
                    by: "peer".into(),
                    kind: RegistryEventKind::AgentRetire {
                        id: original.id.clone(),
                    },
                },
                RegistryEvent {
                    event_id: fl_core::Iri::parse("urn:test:backdated-registration").unwrap(),
                    at: replacement.updated_at.clone(),
                    by: "peer".into(),
                    kind: RegistryEventKind::AgentUpsert(replacement.clone()),
                },
            ])
            .unwrap();
        assert_eq!(store.agent_by_name("ada").unwrap().unwrap(), replacement);

        let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
        let mut cleared_queue = false;
        let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
            cleared_queue = true;
        });
        assert!(
            matches!(result, Err(LifecycleError::Conflict(_))),
            "{result:?}"
        );
        assert!(!cleared_queue);
        assert_eq!(store.agent_by_name("ada").unwrap().unwrap(), replacement);
        assert_eq!(hosted_status(&store, &record.session_id), STATUS_STOPPED);
    }
}

#[test]
fn antigravity_trust_exit_history_can_be_torn_down_without_a_conversation() {
    for (provisional, retired) in [
        (None, false),
        (None, true),
        (Some("Ada.antigravity"), false),
        (Some("antigravity:ada"), false),
        (Some(""), false),
    ] {
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        let (mut record, runtime) = native_fixture(&store, ANTIGRAVITY_VENDOR_ID, false);
        record.status = STATUS_STOPPED.into();
        if provisional == Some("") {
            record.hydration_status = HydrationStatus::Failed;
        }
        persist_hosted_session(&store, &record, "owner").unwrap();
        register(&store, "ada", "ferroloop", AgentRole::Assistant);
        if retired {
            let agent = store.agent_by_name("ada").unwrap().unwrap();
            store
                .retire_agent_with_policy(
                    &agent.id,
                    stamp::now(),
                    "owner",
                    AgentRegistrationPolicy::Trusted,
                )
                .unwrap();
        }
        runtime.current.replace(None);
        let path = provisional.map(|id| save_agy_route(home.path(), id, None));
        let fake = FakeRuntime::default();
        let env = LifecycleEnv {
            runtime: &runtime,
            ..fake.env(home.path())
        };
        let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
        let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {});
        let result = result.unwrap_or_else(|err| panic!("{provisional:?}: {err}"));
        assert_eq!(result.status, STATUS_DECOMMISSIONED);
        assert!(!result.runtime_stopped);
        assert!(runtime.stopped.borrow().is_empty());
        assert!(path.is_none_or(|path| RouteTable::load(Some(&path)).get("ada").is_none()));
        let saved = get_hosted_session_by_id(&store, &record.session_id)
            .unwrap()
            .unwrap();
        assert!(saved.vendor_session_id.is_none());
        assert!(saved.tombstone_ids.is_empty());
        assert_eq!(
            store.agent_by_name("ada").unwrap().unwrap().status,
            AgentStatus::Retired
        );
    }
}

#[test]
fn antigravity_trust_exit_history_preserves_teardown_refusals() {
    for case in [
        "confirmed",
        "confirmed by receipt",
        "occupied",
        "replacement",
        "reoccupied during teardown",
        "native conversation without proof",
        "foreign route metadata",
        "foreign vendor",
        "generic Antigravity route",
        "live route process",
        "live recorded process",
        "recast assignment",
    ] {
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        let (mut record, runtime) = native_fixture(&store, ANTIGRAVITY_VENDOR_ID, false);
        record.status = STATUS_STOPPED.into();
        if case == "confirmed" {
            record.hydration_status = HydrationStatus::Confirmed;
        }
        if case == "live recorded process" {
            record.pid = Some(std::process::id());
            record.pid_start_time = fl_wire::identity::proc_start_time_ticks(std::process::id());
        }
        if case == "confirmed by receipt" {
            let generation = next_hydration_generation();
            record.hydration_status = HydrationStatus::Failed;
            record.hydration_generation = Some(generation.clone());
            save_stream(&store, &record, runtime.current.borrow().as_ref().unwrap());
            let receipt = HydrationReceipt {
                session_id: record.session_id.clone(),
                persona: record.persona.clone(),
                generation: generation.clone(),
                accepted_at_ms: now_ms(),
            };
            store
                .upsert_state(UpsertStateArgs {
                    scope: StateScope::Workspace,
                    slug: hydration_ack_slug(&generation),
                    sensitivity: SensitivityPatch::Inherit,
                    payload: StatePayload::Runtime(RuntimeEntry {
                        value: serde_json::to_value(receipt).unwrap(),
                        merge_mode: MergeMode::LastWriter,
                    }),
                    at: stamp::now(),
                    by: "ada".into(),
                })
                .unwrap();
        }
        persist_hosted_session(&store, &record, "owner").unwrap();
        register(
            &store,
            "ada",
            if case == "recast assignment" {
                "elsewhere"
            } else {
                "ferroloop"
            },
            AgentRole::Assistant,
        );
        let route = if case == "native conversation without proof" {
            NATIVE_ID
        } else {
            "Ada.antigravity"
        };
        let path = save_agy_route(
            home.path(),
            route,
            (case == "live route process").then(std::process::id),
        );
        if case == "foreign route metadata" {
            let mut table = RouteTable::load(Some(&path));
            table.entries.get_mut("ada").unwrap().hydration_generation = Some("successor".into());
            table.save(Some(&path)).unwrap();
        }
        let path = match case {
            "foreign vendor" => save_claude_route(home.path(), "ada", NATIVE_ID),
            "generic Antigravity route" => save_generic_agy_route(home.path()),
            _ => path,
        };
        match case {
            "occupied" => (),
            "reoccupied during teardown" => {
                // An apparently vacant preflight slot can acquire a child
                // before the locked route change is published.
                runtime.occupy_after_vacancy.replace(runtime.current.take());
            }
            "replacement" => {
                runtime.current.borrow_mut().as_mut().unwrap().epoch = SessionEpoch(8);
            }
            _ => {
                runtime.current.replace(None);
            }
        }
        let before = std::fs::read(&path).unwrap();
        let agent = store.agent_by_name("ada").unwrap().unwrap();
        let fake = FakeRuntime::default();
        let env = LifecycleEnv {
            runtime: &runtime,
            ..fake.env(home.path())
        };
        let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
        let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
            panic!("cleared the queue for {case}")
        });
        assert!(
            matches!(result, Err(LifecycleError::Conflict(_))),
            "{case}: {result:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            get_hosted_session_by_id(&store, &record.session_id)
                .unwrap()
                .unwrap(),
            record
        );
        assert_eq!(store.agent_by_name("ada").unwrap().unwrap(), agent);
        assert!(runtime.stopped.borrow().is_empty());
    }
}

#[cfg(target_os = "linux")]
mod pending {
    use super::*;
    use ferrohost_antigravity_route_evidence::{VENDOR_ID, compact_transcript_path};

    const GENERATION: &str = "018c263a-cd8b-7890-8a64-000000000001";
    // These fixtures share a real PID and mutate the kernel lock inventory.
    static PRESENCE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn fixture(store: &MemStore, home: &Path) -> (HostedSessionRecord, NativeRuntime, PathBuf) {
        let (mut record, runtime) = native_fixture(store, VENDOR_ID, false);
        record.hydration_generation = Some(GENERATION.into());
        save_stream(store, &record, runtime.current.borrow().as_ref().unwrap());
        record.pid = Some(std::process::id());
        record.pid_start_time = fl_wire::identity::proc_start_time_ticks(std::process::id());
        persist_hosted_session(store, &record, "owner").unwrap();
        let path = home.join(".cache/agent-bus/routes.json");
        let mut table = RouteTable::default();
        table.upsert(
            "ada",
            VendorRoute::Agy {
                conversation_id: NATIVE_ID.into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            At::from_unix_millis(10),
        );
        table.save(Some(&path)).unwrap();
        (record, runtime, path)
    }

    #[test]
    fn teardown_pending_inference_pins_only_the_owned_conversation_across_retry() {
        let _fixture = PRESENCE.lock().unwrap_or_else(|err| err.into_inner());
        for interrupted in [false, true] {
            let store = MemStore::default();
            let home = TempDir::new().unwrap();
            let (record, runtime, path) = fixture(&store, home.path());
            let fake = FakeRuntime::default();
            let env = LifecycleEnv {
                runtime: &runtime,
                ..fake.env(home.path())
            };
            if !interrupted {
                register(&store, "ada", "ferroloop", AgentRole::Assistant);
            }
            let lock = hold_agy_teardown_test_presence(home.path(), NATIVE_ID);
            let history = compact_transcript_path(home.path(), NATIVE_ID);
            std::fs::create_dir_all(history.parent().unwrap()).unwrap();
            std::fs::write(&history, "preserve").unwrap();
            let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
            TEST_DECOMMISSIONED_SAVE_FAILURE.set(interrupted);
            let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {});
            drop(lock);
            if interrupted {
                assert!(
                    matches!(result, Err(LifecycleError::Store(_))),
                    "{result:?}"
                );
                assert!(RouteTable::load(Some(&path)).get("ada").is_none());
                let pending = get_hosted_session_by_id(&store, &record.session_id)
                    .unwrap()
                    .unwrap();
                assert_eq!(pending.status, STATUS_DECOMMISSIONING);
                assert_eq!(pending.vendor_session_id.as_deref(), Some(NATIVE_ID));
                let retry = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
                teardown_session(&store, &env, &retry, "owner", Caller::Owner, |_| {}).unwrap();
            } else {
                assert!(result.unwrap().runtime_stopped);
            }
            assert_eq!(runtime.stopped.borrow().len(), 1);
            assert!(RouteTable::load(Some(&path)).get("ada").is_none());
            assert_eq!(std::fs::read_to_string(history).unwrap(), "preserve");
            let retired = get_hosted_session_by_id(&store, &record.session_id)
                .unwrap()
                .unwrap();
            assert_eq!(retired.tombstone_ids, [NATIVE_ID]);
            assert_eq!(retired.status, STATUS_DECOMMISSIONED);
        }
    }

    #[test]
    fn teardown_pending_inference_rechecks_the_lock_before_persisting_or_stopping() {
        let _fixture = PRESENCE.lock().unwrap_or_else(|err| err.into_inner());
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        let (record, runtime, path) = fixture(&store, home.path());
        let fake = FakeRuntime::default();
        let env = LifecycleEnv {
            runtime: &runtime,
            ..fake.env(home.path())
        };
        let _original = hold_agy_teardown_test_presence(home.path(), NATIVE_ID);
        let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
        let plan = preflight_teardown_runtime(&store, &env, &target, Caller::Owner).unwrap();
        let native = plan.native.unwrap();
        let result = edit_saved_routes(env.route_files(), |files| {
            let presence = native
                .verify_routes(&env, &record, &plan.all_hosted, files, &[])?
                .unwrap();
            // Same PID, birth, UUID and stream, but a different lock inode.
            let original = ferrohost_antigravity_route_evidence::control::presence_lock_path(
                home.path(),
                NATIVE_ID,
            )
            .unwrap();
            std::fs::remove_file(original).unwrap();
            let _replacement = hold_agy_teardown_test_presence(home.path(), NATIVE_ID);
            native.stop(
                &runtime,
                &store,
                &record,
                Some(NATIVE_ID),
                Some(&presence),
                "owner",
            )
        });
        assert!(matches!(result, Err(LifecycleError::Conflict(_))));
        assert!(runtime.stopped.borrow().is_empty());
        assert!(RouteTable::load(Some(&path)).get("ada").is_some());
        assert_eq!(
            get_hosted_session_by_id(&store, &record.session_id)
                .unwrap()
                .unwrap(),
            record
        );
    }

    #[test]
    fn teardown_pending_inference_retries_only_the_original_live_lock() {
        let _fixture = PRESENCE.lock().unwrap_or_else(|err| err.into_inner());
        for case in [
            "unchanged",
            "vacant",
            "vacant after partial write",
            "lost",
            "replaced",
            "switched",
            "route removed",
            "recast",
        ] {
            let store = MemStore::default();
            let home = TempDir::new().unwrap();
            let (record, runtime, path) = fixture(&store, home.path());
            let fake = FakeRuntime::default();
            let env = LifecycleEnv {
                runtime: &runtime,
                ..fake.env(home.path())
            };
            let original = hold_agy_teardown_test_presence(home.path(), NATIVE_ID);
            let teardown = || {
                let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
                teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {})
            };
            runtime.fail_before_stop.set(true);
            assert!(matches!(teardown(), Err(LifecycleError::Conflict(_))));
            assert_eq!(
                hosted_status(&store, &record.session_id),
                STATUS_DECOMMISSIONING
            );
            assert!(runtime.stopped.borrow().is_empty());
            assert!(RouteTable::load(Some(&path)).get("ada").is_some());
            let _new_lock = match case {
                "lost" => {
                    drop(original);
                    None
                }
                "replaced" => {
                    let lock = ferrohost_antigravity_route_evidence::control::presence_lock_path(
                        home.path(),
                        NATIVE_ID,
                    )
                    .unwrap();
                    std::fs::remove_file(lock).unwrap();
                    Some(hold_agy_teardown_test_presence(home.path(), NATIVE_ID))
                }
                "switched" => {
                    drop(original);
                    Some(hold_agy_teardown_test_presence(home.path(), OTHER_ID))
                }
                "vacant" | "vacant after partial write" => {
                    // Recreate loss of the record update after saving the launch proof.
                    if case == "vacant after partial write" {
                        persist_hosted_session(&store, &record, "owner").unwrap();
                    }
                    drop(original);
                    runtime.current.replace(None);
                    None
                }
                "route removed" => {
                    std::fs::remove_file(&path).unwrap();
                    None
                }
                "recast" => {
                    register(&store, "ada", "elsewhere", AgentRole::Assistant);
                    None
                }
                _ => None,
            };
            let route_before = std::fs::read(&path).ok();
            let result = teardown();
            if matches!(case, "unchanged" | "vacant" | "vacant after partial write") {
                assert_eq!(result.unwrap().runtime_stopped, case == "unchanged");
                assert_eq!(
                    hosted_status(&store, &record.session_id),
                    STATUS_DECOMMISSIONED
                );
                continue;
            }
            assert!(
                matches!(result, Err(LifecycleError::Conflict(_))),
                "{case}: {result:?}"
            );
            assert!(runtime.stopped.borrow().is_empty());
            assert!(runtime.current.borrow().is_some());
            assert_eq!(std::fs::read(&path).ok(), route_before);
            assert_eq!(
                hosted_status(&store, &record.session_id),
                STATUS_DECOMMISSIONING
            );
        }
    }

    #[test]
    fn teardown_pending_inference_rechecks_after_durable_write() {
        let _fixture = PRESENCE.lock().unwrap_or_else(|err| err.into_inner());
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        let (record, runtime, path) = fixture(&store, home.path());
        let fake = FakeRuntime::default();
        let env = LifecycleEnv {
            runtime: &runtime,
            ..fake.env(home.path())
        };
        let _lock = hold_agy_teardown_test_presence(home.path(), NATIVE_ID);
        // The leader is present at capture and immediately before the durable write.
        runtime.leader_checks_left.set(Some(2));
        let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
        let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
            panic!("cleared a live queue")
        });
        assert!(
            matches!(result, Err(LifecycleError::Conflict(_))),
            "{result:?}"
        );
        assert_eq!(
            hosted_status(&store, &record.session_id),
            STATUS_DECOMMISSIONING
        );
        assert!(runtime.stopped.borrow().is_empty());
        assert!(RouteTable::load(Some(&path)).get("ada").is_some());
    }

    #[test]
    fn teardown_pending_inference_rejects_changed_assignment() {
        let _fixture = PRESENCE.lock().unwrap_or_else(|err| err.into_inner());
        for (project, role) in [
            ("elsewhere", AgentRole::Assistant),
            ("ferroloop", AgentRole::Lead),
        ] {
            let store = MemStore::default();
            let home = TempDir::new().unwrap();
            let (record, runtime, path) = fixture(&store, home.path());
            let fake = FakeRuntime::default();
            let env = LifecycleEnv {
                runtime: &runtime,
                ..fake.env(home.path())
            };
            let _lock = hold_agy_teardown_test_presence(home.path(), NATIVE_ID);
            register(&store, "ada", project, role);
            let before = store.agent_by_name("ada").unwrap().unwrap();
            let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
            let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
                panic!("cleared a recast queue")
            });
            assert!(
                matches!(result, Err(LifecycleError::Conflict(_))),
                "{result:?}"
            );
            assert!(runtime.stopped.borrow().is_empty());
            assert!(RouteTable::load(Some(&path)).get("ada").is_some());
            assert_eq!(store.agent_by_name("ada").unwrap().unwrap(), before);
            assert_eq!(hosted_status(&store, &record.session_id), STATUS_RUNNING);
        }
    }

    #[test]
    fn teardown_pending_inference_rejects_unproven_or_replaced_owners() {
        let _fixture = PRESENCE.lock().unwrap_or_else(|err| err.into_inner());
        for case in [
            "missing",
            "foreign",
            "ambiguous",
            "shared",
            "birth",
            "pid",
            "missing birth",
            "route pid",
            "generation",
            "malformed generation",
            "wrong UUID version",
            "explicit",
            "epoch",
            "unwritable",
            "other record",
        ] {
            let store = MemStore::default();
            let home = TempDir::new().unwrap();
            let (mut record, runtime, path) = fixture(&store, home.path());
            let fake = FakeRuntime::default();
            let env = LifecycleEnv {
                runtime: &runtime,
                ..fake.env(home.path())
            };
            let _presence = (case != "missing" && case != "foreign")
                .then(|| hold_agy_teardown_test_presence(home.path(), NATIVE_ID));
            let _other = matches!(case, "ambiguous" | "foreign")
                .then(|| hold_agy_teardown_test_presence(home.path(), OTHER_ID));
            let mut table = RouteTable::load(Some(&path));
            match case {
                "shared" => {
                    let mut entry = table.get("ada").unwrap().clone();
                    entry.persona = "bea".into();
                    table.entries.insert("bea".into(), entry);
                }
                "birth" => record.pid_start_time = Some(1),
                "pid" => record.pid = Some(std::process::id() + 1),
                "missing birth" => record.pid_start_time = None,
                "route pid" => {
                    let VendorRoute::Agy { ls_pid, .. } =
                        &mut table.entries.get_mut("ada").unwrap().route
                    else {
                        unreachable!()
                    };
                    *ls_pid = Some(std::process::id() + 1);
                }
                "malformed generation" | "wrong UUID version" => {
                    record.hydration_generation = Some(
                        if case == "malformed generation" {
                            "original"
                        } else {
                            NATIVE_ID
                        }
                        .into(),
                    );
                    save_stream(&store, &record, runtime.current.borrow().as_ref().unwrap());
                }
                "generation" => {
                    table.entries.get_mut("ada").unwrap().hydration_generation =
                        Some("other".into())
                }
                "explicit" => table.entries.get_mut("ada").unwrap().explicit = true,
                "epoch" => runtime.current.borrow_mut().as_mut().unwrap().epoch = SessionEpoch(8),
                "unwritable" => runtime.writable.set(false),
                "other record" => {
                    let mut other = hosted_record(VENDOR_ID, "bea", STATUS_RUNNING, true);
                    other.vendor_session_id = Some(NATIVE_ID.into());
                    persist_hosted_session(&store, &other, "owner").unwrap();
                }
                _ => {}
            }
            persist_hosted_session(&store, &record, "owner").unwrap();
            table.save(Some(&path)).unwrap();
            let before = std::fs::read(&path).unwrap();
            let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
            let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
                panic!("cleared queue for {case}")
            });
            assert!(
                matches!(result, Err(LifecycleError::Conflict(_))),
                "{case}: {result:?}"
            );
            assert!(runtime.stopped.borrow().is_empty());
            assert_eq!(std::fs::read(path).unwrap(), before);
            assert_eq!(
                get_hosted_session_by_id(&store, &record.session_id)
                    .unwrap()
                    .unwrap(),
                record
            );
        }
    }
}

#[test]
fn teardown_rejects_resumed_epoch_with_same_generation_and_conversation() {
    for prepare in [false, true] {
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        let (record, runtime) = native_fixture(&store, CLAUDE, true);
        let fake = FakeRuntime::default();
        let env = LifecycleEnv {
            runtime: &runtime,
            ..fake.env(home.path())
        };
        let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
        let mut successor = runtime.current.borrow().clone().unwrap();
        successor.epoch = SessionEpoch(8);
        save_stream(&store, &record, &successor);
        runtime.current.replace(Some(successor.clone()));
        if prepare {
            let current = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
            prepare_decommission(&store, &env, &current, "owner", Caller::Owner).unwrap();
        }
        let path = save_claude_route(home.path(), "ada", NATIVE_ID);
        let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
            panic!("cleared successor queue")
        });
        assert!(matches!(result, Err(LifecycleError::Conflict(_))));
        assert!(runtime.stopped.borrow().is_empty());
        assert_eq!(*runtime.current.borrow(), Some(successor));
        assert!(RouteTable::load(Some(&path)).get("ada").is_some());
    }
}

#[test]
fn teardown_preserves_other_persona_route_with_matching_native_id() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let (record, runtime) = native_fixture(&store, CLAUDE, true);
    let fake = FakeRuntime::default();
    let env = LifecycleEnv {
        runtime: &runtime,
        ..fake.env(home.path())
    };
    let path = save_claude_route(home.path(), "ada", NATIVE_ID);
    save_claude_route(home.path(), "bea", NATIVE_ID);
    let mut table = RouteTable::load(Some(&path));
    let alias = table.entries.get_mut("bea").unwrap();
    alias.hosted_id = Some(format!("{CLAUDE}:bea"));
    alias.hydration_generation = Some("other".into());
    table.save(Some(&path)).unwrap();
    let target = SessionTarget::resolve(
        &store,
        &record.session_id,
        Some((NATIVE_ID.into(), Some("ada".into()))),
    )
    .unwrap();
    let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
        panic!("ambiguous queue owner")
    });
    assert!(matches!(result, Err(LifecycleError::Conflict(_))));
    assert!(runtime.stopped.borrow().is_empty());
    let after = RouteTable::load(Some(&path));
    assert_eq!(after.get("ada"), table.get("ada"));
    assert_eq!(after.get("bea"), table.get("bea"));
    assert!(
        !fl_wire::identity::load_decommissioned_session_ids(Some(home.path())).contains(NATIVE_ID)
    );
    // Once the other persona moves to its own conversation, cleanup can proceed.
    save_claude_route(home.path(), "bea", OTHER_ID);
    teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {}).unwrap();
    let after = RouteTable::load(Some(&path));
    assert!(after.get("ada").is_none());
    assert_eq!(
        after
            .get("bea")
            .unwrap()
            .route
            .session_identity()
            .unwrap()
            .1,
        OTHER_ID
    );
}

#[test]
fn teardown_keeps_distinct_adopted_conversation_and_recovery_state() {
    for vendor in [CLAUDE, CODEX] {
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        let (record, runtime) = native_fixture(&store, vendor, true);
        let fake = FakeRuntime::default();
        let env = LifecycleEnv {
            runtime: &runtime,
            ..fake.env(home.path())
        };
        let mut adopted = hosted_record(vendor, "ada", STATUS_RUNNING, false);
        adopted.session_id = OTHER_ID.into();
        adopted.tmux_target = None;
        adopted.host_session_id = None;
        persist_hosted_session(&store, &adopted, "owner").unwrap();
        let state = HostedRespawnState {
            respawn_timestamps_ms: vec![55],
            ..Default::default()
        };
        save_hosted_respawn_state(&store, OTHER_ID, &state, "owner").unwrap();
        let resume = ClaudeResumeState {
            resume_failed: true,
            ..Default::default()
        };
        save_claude_resume_state(&store, OTHER_ID, &resume, "owner").unwrap();
        let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
        let mut cleared = Vec::new();
        teardown_session(&store, &env, &target, "owner", Caller::Owner, |key| {
            cleared.push(key.to_owned())
        })
        .unwrap();
        assert_eq!(
            get_hosted_session_by_id(&store, OTHER_ID).unwrap(),
            Some(adopted)
        );
        assert_eq!(load_hosted_respawn_state(&store, OTHER_ID).unwrap(), state);
        assert_eq!(load_claude_resume_state(&store, OTHER_ID), resume);
        assert!(!cleared.iter().any(|key| key == "ada" || key == OTHER_ID));
        assert_eq!(
            get_hosted_session_by_id(&store, &record.session_id)
                .unwrap()
                .unwrap()
                .tombstone_ids,
            [NATIVE_ID]
        );
    }
}

#[test]
fn teardown_retry_retains_route_only_conversation_after_route_save() {
    for (vendor, with_sibling) in [
        (CLAUDE, false),
        (CODEX, false),
        (CLAUDE, true),
        (CODEX, true),
    ] {
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        let (record, runtime) = native_fixture(&store, vendor, false);
        let sibling = with_sibling.then(|| {
            let mut adopted = hosted_record(vendor, "ada", STATUS_RUNNING, false);
            adopted.session_id = OTHER_ID.into();
            adopted.tmux_target = None;
            adopted.host_session_id = None;
            persist_hosted_session(&store, &adopted, "owner").unwrap();
            adopted
        });
        let fake = FakeRuntime::default();
        let env = LifecycleEnv {
            runtime: &runtime,
            ..fake.env(home.path())
        };
        let path = save_claude_route(home.path(), "ada", NATIVE_ID);
        let mut table = RouteTable::load(Some(&path));
        let route = table.entries.get_mut("ada").unwrap();
        if vendor == CODEX {
            route.route = VendorRoute::Codex {
                thread_id: NATIVE_ID.into(),
                cwd: None,
            };
        }
        route.explicit = true;
        route.hosted_id = Some(record.session_id.clone());
        route.hydration_generation = record.hydration_generation.clone();
        route.registered_hosted_native_id = Some(NATIVE_ID.into());
        let target = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
        if with_sibling {
            let mut successor = table.clone();
            successor
                .entries
                .get_mut("ada")
                .unwrap()
                .hydration_generation = Some("successor".into());
            successor.save(Some(&path)).unwrap();
            let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
                panic!("cleared a successor queue")
            });
            assert!(matches!(result, Err(LifecycleError::Conflict(_))));
            assert!(runtime.stopped.borrow().is_empty());
            assert_eq!(
                RouteTable::load(Some(&path)).get("ada"),
                successor.get("ada")
            );
        }
        table.save(Some(&path)).unwrap();
        TEST_DECOMMISSIONED_SAVE_FAILURE.set(true);
        let result = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {
            panic!("queue cleared before durable completion")
        });
        assert!(
            matches!(result, Err(LifecycleError::Store(_))),
            "{result:?}"
        );
        assert!(RouteTable::load(Some(&path)).get("ada").is_none());
        assert_eq!(runtime.stopped.borrow().len(), 1);
        let pending = get_hosted_session_by_id(&store, &record.session_id)
            .unwrap()
            .unwrap();
        assert_eq!(pending.status, STATUS_DECOMMISSIONING);
        assert_eq!(pending.vendor_session_id.as_deref(), Some(NATIVE_ID));
        assert_eq!(get_hosted_session_by_id(&store, OTHER_ID).unwrap(), sibling);
        let retry = SessionTarget::resolve(&store, &record.session_id, None).unwrap();
        teardown_session(&store, &env, &retry, "owner", Caller::Owner, |key| {
            assert!(!with_sibling || (key != "ada" && key != OTHER_ID));
        })
        .unwrap();
        assert_eq!(get_hosted_session_by_id(&store, OTHER_ID).unwrap(), sibling);
        assert_eq!(runtime.stopped.borrow().len(), 1);
        assert_eq!(
            get_hosted_session_by_id(&store, &record.session_id)
                .unwrap()
                .unwrap()
                .tombstone_ids,
            [NATIVE_ID],
            "{vendor}"
        );
    }
}

#[test]
fn teardown_of_matching_adopted_record_uses_canonical_stream_and_registration() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let (record, runtime) = native_fixture(&store, CODEX, true);
    let fake = FakeRuntime::default();
    let env = LifecycleEnv {
        runtime: &runtime,
        ..fake.env(home.path())
    };
    let mut adopted = hosted_record(CODEX, "ada", STATUS_DECOMMISSIONING, false);
    adopted.session_id = NATIVE_ID.into();
    adopted.tmux_target = None;
    adopted.host_session_id = None;
    persist_hosted_session(&store, &adopted, "owner").unwrap();
    let path = env.route_files().primary();
    let mut table = RouteTable::default();
    register_codex_usage_route(&mut table, home.path(), "ada", "original", NATIVE_ID);
    table.save(Some(&path)).unwrap();
    let target = SessionTarget::resolve(&store, NATIVE_ID, None).unwrap();
    teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {}).unwrap();
    assert_eq!(runtime.stopped.borrow().len(), 1);
    assert!(RouteTable::load(Some(&path)).get("ada").is_none());
    for id in [&record.session_id, &adopted.session_id] {
        assert_eq!(hosted_status(&store, id), STATUS_DECOMMISSIONED);
    }
}
