//! Model Host inventory independently of the saved Wire route. A successor can
//! occupy the same slot long before its first registration arrives.
use super::*;
use fl_host_proto::{HostInstance, SessionEpoch, SessionId, StreamId};
use std::cell::{Cell, RefCell};

#[derive(Debug)]
struct NativeRuntime {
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
        id == "claude:ada" && self.writable.get() && self.current.borrow().as_ref() == Some(stream)
    }
    fn stop_transfer_stream(
        &self,
        host: Option<&HostInstance>,
        stream: Option<&StreamId>,
        id: &str,
    ) -> Result<(), LifecycleError> {
        assert_eq!(id, "claude:ada");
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
