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
    fn stop_transfer_stream(
        &self,
        host: Option<&HostInstance>,
        stream: Option<&StreamId>,
        id: &str,
    ) -> Result<(), LifecycleError> {
        assert_eq!(id, self.owner);
        assert_eq!(host, Some(&self.host));
        let pending = || LifecycleError::Conflict("slot busy".into());
        let Some(stream) = stream else {
            return self
                .current
                .borrow()
                .is_none()
                .then_some(())
                .ok_or_else(pending);
        };
        assert!(self.owns_writable_host_stream(stream, id));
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
    fn spawn(&self, _: &str, _: &str, _: Option<&str>, _: Option<&LaunchSpec>, _: &str) -> bool {
        unreachable!()
    }
    fn exists(&self, _: &str) -> bool {
        self.current.borrow().is_some()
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
            "launch": {"stream": stream, "generation": "original", "attempt": "Baseline"}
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
        interrupt_after_stop: Cell::new(false),
        stopped: RefCell::new(Vec::new()),
    };
    (record, runtime)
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
