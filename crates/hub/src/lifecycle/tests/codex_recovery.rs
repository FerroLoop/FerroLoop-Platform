use super::*;
use fl_host_proto::{HostInstance, SessionEpoch, SessionId, StreamId};

const THREAD: &str = "11111111-1111-4111-8111-111111111111";
const SLOT: &str = "codex:ada";

#[derive(Debug)]
struct Host {
    inner: FakeRuntime,
    stream: StreamId,
    writable: std::cell::Cell<bool>,
}

impl SessionRuntime for Host {
    fn separate_vendor_units(&self) -> bool {
        true
    }

    fn spawn(
        &self,
        session: &str,
        window: &str,
        cwd: Option<&str>,
        launch: Option<&LaunchSpec>,
        id: &str,
    ) -> bool {
        self.inner.spawn(session, window, cwd, launch, id)
    }

    fn spawn_with_stream(
        &self,
        session: &str,
        window: &str,
        cwd: Option<&str>,
        launch: Option<&LaunchSpec>,
        id: &str,
    ) -> (bool, Option<StreamId>) {
        let spawned = self.spawn(session, window, cwd, launch, id);
        (spawned, spawned.then(|| self.stream.clone()))
    }

    fn owns_host_stream(&self, stream: &StreamId, id: &str) -> bool {
        id == SLOT && stream == &self.stream && self.owns("Ada", id)
    }
    fn owns_writable_host_stream(&self, stream: &StreamId, id: &str) -> bool {
        self.writable.get() && self.owns_host_stream(stream, id)
    }
    fn kill(&self, unit: &str, id: &str) -> bool {
        self.inner.kill(unit, id)
    }
    fn exists(&self, unit: &str) -> bool {
        self.inner.exists(unit)
    }
    fn owns(&self, unit: &str, id: &str) -> bool {
        self.inner.owns(unit, id)
    }
    fn settle_delay(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
}

fn launched(test: impl FnOnce(&MemStore, &Host, &LifecycleEnv<'_>, &SpinUpRequest, &str)) {
    let home = TempDir::new().unwrap();
    let cwd = std::env::current_dir().unwrap();
    let _trusted = trusted_codex_home(home.path(), &cwd);
    let store = MemStore::default();
    let host = Host {
        inner: FakeRuntime::default(),
        stream: StreamId {
            host: HostInstance::new([7; 16]),
            session: SessionId::new("Ada.codex").unwrap(),
            epoch: SessionEpoch(7),
        },
        writable: std::cell::Cell::new(true),
    };
    let env = LifecycleEnv {
        runtime: &host,
        ..host.inner.env(home.path())
    };
    let request = req("ada", "assistant", "codex");
    let first = spin_up(&store, &env, &request, "owner", Caller::Owner).unwrap();
    assert!(first.runtime_spawned);
    let generation = first.hydration_generation.unwrap();
    let mut table = RouteTable::default();
    register_codex_usage_route(&mut table, &cwd, "ada", &generation, THREAD);
    table.save(Some(&env.route_files().primary())).unwrap();
    assert!(record_hydration_ack(&store, "ada", true, Some(&generation), Some(SLOT)).unwrap());
    host.inner.calls.borrow_mut().clear();
    test(&store, &host, &env, &request, &generation);
}

#[test]
fn restart_and_spin_up_preserve_exact_launch_without_repeating_startup() {
    for restart in [true, false] {
        launched(|store, host, env, request, generation| {
            let receipt = || {
                store
                    .get_state_by_key(
                        &StateScope::Workspace,
                        StateConcern::Runtime,
                        &hydration_ack_slug(generation),
                    )
                    .unwrap()
                    .map(|row| row.head_revision)
            };
            let before = receipt().unwrap();
            let agent = store.agent_by_name("ada").unwrap().unwrap();
            store
                .send_wire(SendWireArgs {
                    id: None,
                    sender_id: None,
                    sender_name: "system".into(),
                    sender_host: None,
                    to: WireAddress::AgentId(agent.id),
                    kind: MessageKind::Mail,
                    urgency: MessageUrgency::Normal,
                    durable: true,
                    subject: "pending".into(),
                    body: "carry this work over".into(),
                    reply_to: None,
                    thread_id: None,
                    deadline_at: None,
                    at: stamp::now(),
                })
                .unwrap();
            let inbox = || store.list_wire_inbox(&Default::default()).unwrap();
            let pending = inbox();
            assert_eq!(pending.len(), 1);
            if restart {
                let result =
                    restart_agent_session(store, env, SLOT, "owner", Caller::Owner).unwrap();
                assert!(result.runtime_live);
                assert!(result.prompt.is_empty());
                assert_eq!(result.record.restart_count, 1);
            } else {
                let result = spin_up(store, env, request, "owner", Caller::Owner).unwrap();
                assert!(!result.runtime_spawned);
                assert!(result.prompt.is_none());
            }
            assert_eq!(receipt(), Some(before));
            assert_eq!(inbox(), pending);
            let current = get_hosted_session_by_id(store, SLOT).unwrap().unwrap();
            assert_eq!(current.hydration_status, HydrationStatus::Confirmed);
            assert_eq!(current.vendor_session_id.as_deref(), Some(THREAD));
            assert_eq!(current.hydration_generation.as_deref(), Some(generation));
            assert!(host.inner.calls.borrow().is_empty());
            let state = load_hosted_respawn_state(store, SLOT).unwrap();
            assert_eq!(
                state.exit_evidence.bound_stream(&current),
                Some(&host.stream)
            );
        });
    }
}

#[test]
fn missing_or_read_only_stream_does_not_replace_a_registered_thread() {
    for stopped in [true, false] {
        launched(|store, host, env, request, _| {
            if stopped {
                host.inner.clear();
            } else {
                host.writable.set(false);
            }
            let before = get_hosted_session_by_id(store, SLOT).unwrap().unwrap();
            assert!(restart_hosted_session(store, env, SLOT, "owner").is_err());
            assert!(spin_up(store, env, request, "owner", Caller::Owner).is_err());
            assert_eq!(get_hosted_session_by_id(store, SLOT).unwrap(), Some(before));
            assert!(host.inner.calls.borrow().is_empty());
        });
    }
}

#[test]
fn stale_or_incomplete_launch_identity_or_assignment_prevents_reuse() {
    for change in [
        "generation",
        "route",
        "thread",
        "stream",
        "retired",
        "assignment",
    ] {
        launched(|store, host, env, request, _| {
            let mut record = get_hosted_session_by_id(store, SLOT).unwrap().unwrap();
            match change {
                "generation" => {
                    let mut table = RouteTable::default();
                    register_codex_usage_route(
                        &mut table,
                        &std::env::current_dir().unwrap(),
                        "ada",
                        &next_hydration_generation(),
                        THREAD,
                    );
                    table.save(Some(&env.route_files().primary())).unwrap();
                }
                "route" => std::fs::remove_file(env.route_files().primary()).unwrap(),
                "thread" => {
                    record.vendor_session_id = Some("22222222-2222-4222-8222-222222222222".into());
                    persist_hosted_session(store, &record, "owner").unwrap();
                }
                "stream" => {
                    let mut state = load_hosted_respawn_state(store, SLOT).unwrap();
                    assert!(state.exit_evidence.clear_launch());
                    save_hosted_respawn_state(store, SLOT, &state, "owner").unwrap();
                }
                "retired" => {
                    let agent = store.agent_by_name("ada").unwrap().unwrap();
                    store
                        .retire_agent(&agent.id, stamp::now(), "owner")
                        .unwrap();
                }
                "assignment" => {
                    record.project = "stale".into();
                    persist_hosted_session(store, &record, "owner").unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                matches!(
                    restart_hosted_session(store, env, SLOT, "owner"),
                    Err(LifecycleError::Conflict(_))
                ),
                "{change}"
            );
            assert!(
                spin_up(store, env, request, "owner", Caller::Owner).is_err(),
                "{change}"
            );
            assert_eq!(get_hosted_session_by_id(store, SLOT).unwrap(), Some(record));
            assert!(host.inner.calls.borrow().is_empty());
        });
    }
}

#[test]
fn stopped_registered_launch_waits_for_recovery_without_spending_launch_budget() {
    launched(|store, host, env, request, generation| {
        host.inner.clear();
        let mut record = get_hosted_session_by_id(store, SLOT).unwrap().unwrap();
        record.status = STATUS_STOPPED.into();
        record.stop_reason = Some(STOP_REASON_RUNTIME_GONE.into());
        record.runtime_spawned = false;
        persist_hosted_session(store, &record, "owner").unwrap();
        assert!(restart_hosted_session(store, env, SLOT, "owner").is_err());
        assert!(spin_up(store, env, request, "owner", Caller::Owner).is_err());
        assert!(
            matches!(restart_hosted_session(store, env, SLOT, AUTO_RESPAWN_ACTOR),
            Err(LifecycleError::PrerequisiteUnavailable {code, ..}) if code == "assistant_recovery_required")
        );
        let current = get_hosted_session_by_id(store, SLOT).unwrap().unwrap();
        assert_eq!(current.status, STATUS_STOPPED);
        assert_eq!(current.hydration_generation.as_deref(), Some(generation));
        assert_eq!(current.hydration_status, HydrationStatus::Confirmed);
        let state = load_hosted_respawn_state(store, SLOT).unwrap();
        assert!(state.respawn_timestamps_ms.is_empty());
        assert!(state.next_allowed_at_ms.is_some());
        assert_eq!(
            state.exit_evidence.bound_stream(&current),
            Some(&host.stream)
        );
        assert!(host.inner.calls.borrow().is_empty());
    });
}

#[test]
fn explicit_recast_of_departed_assistant_starts_a_new_assignment_without_the_old_thread() {
    launched(|store, host, env, _, generation| {
        let reused = restart_hosted_session(store, env, SLOT, "owner").unwrap();
        assert_eq!(reused.record.vendor_session_id.as_deref(), Some(THREAD));
        host.inner.clear();
        let old = store.agent_by_name("ada").unwrap().unwrap();
        crate::agents::register_recast(
            store,
            &old,
            RegisterAgentArgs {
                display_name: old.display_name.clone(),
                email: Some(old.email.clone()),
                project: "new-project".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: true,
                at: stamp::now(),
                by: "owner".into(),
            },
        )
        .unwrap();
        let fresh = restart_hosted_session(store, env, SLOT, "owner").unwrap();
        assert!(fresh.runtime_live);
        assert_ne!(
            fresh.record.hydration_generation.as_deref(),
            Some(generation)
        );
        assert_eq!(fresh.record.project, "new-project");
        assert!(fresh.prompt.contains("--project new-project"));
        assert_eq!(fresh.record.vendor_session_id, None);
        assert_eq!(host.inner.launches.borrow().len(), 2);
    });
}
