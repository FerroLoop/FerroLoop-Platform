use super::*;
use fl_host_proto::{HostInstance, SessionEpoch, SessionId, StreamId};

const THREAD: &str = "11111111-1111-4111-8111-111111111111";
const SLOT: &str = "codex:ada";

#[derive(Debug)]
struct Host {
    inner: FakeRuntime,
    stream: StreamId,
    writable: std::cell::Cell<bool>,
    inventory_unavailable: std::cell::Cell<bool>,
}

impl SessionRuntime for Host {
    fn separate_vendor_units(&self) -> bool {
        true
    }

    fn preflight_implicit_spawn(
        &self,
        target: &str,
    ) -> Result<NativeSpawnAdmission, LifecycleError> {
        if self.inner.launches.borrow().is_empty() {
            return Ok(NativeSpawnAdmission::RuntimeDefault);
        }
        if self.inventory_unavailable.get() {
            return Err(LifecycleError::Conflict("inventory unavailable".into()));
        }
        Ok(if self.exists(self.unit(target)) {
            NativeSpawnAdmission::NativeOccupied
        } else {
            NativeSpawnAdmission::NativeVacant
        })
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
        inventory_unavailable: std::cell::Cell::new(false),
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
        stage_recast(store);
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

fn stage_recast(store: &MemStore) {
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
}

fn relaunch(
    store: &MemStore,
    env: &LifecycleEnv<'_>,
    req: &SpinUpRequest,
    restart: bool,
) -> Result<(), LifecycleError> {
    if restart {
        restart_hosted_session(store, env, SLOT, "owner").map(|response| {
            assert!(response.runtime_live);
        })
    } else {
        spin_up(store, env, req, "owner", Caller::Owner).map(|response| {
            assert!(response.runtime_spawned);
        })
    }
}

#[test]
fn recast_requires_verified_vacancy_and_a_new_host_launch() {
    for restart in [true, false] {
        for failure in ["occupied", "unknown", "refused", "read-only"] {
            launched(|store, host, env, request, generation| {
                let previous = restart_hosted_session(store, env, SLOT, "owner")
                    .unwrap()
                    .record;
                stage_recast(store);
                if failure != "occupied" {
                    host.inner.clear();
                }
                match failure {
                    "unknown" => host.inventory_unavailable.set(true),
                    "refused" => host.inner.fail_windows.borrow_mut().push("codex".into()),
                    "read-only" => host.writable.set(false),
                    _ => (),
                }
                let receipt = || {
                    store
                        .get_state_by_key(
                            &StateScope::Workspace,
                            StateConcern::Runtime,
                            &hydration_ack_slug(generation),
                        )
                        .unwrap()
                        .unwrap()
                        .head_revision
                };
                let before = receipt();
                assert!(
                    relaunch(store, env, request, restart).is_err(),
                    "{restart} {failure}"
                );
                let held = get_hosted_session_by_id(store, SLOT).unwrap().unwrap();
                if matches!(failure, "occupied" | "unknown") {
                    assert_eq!(held, previous);
                    assert_eq!(receipt(), before);
                    assert!(host.inner.calls.borrow().is_empty());
                } else {
                    // Persisting a new generation retires old receipts. Never
                    // restore the predecessor token or make its route eligible.
                    assert!(held.hydration_generation.as_deref().unwrap() > generation);
                    assert!(fence_hydration_register(store, "ada", Some(generation)).is_err());
                    assert_eq!(held.vendor_session_id, None);
                    assert_ne!(held.hydration_status, HydrationStatus::Confirmed);
                    if failure == "read-only" {
                        assert!(held.hydration_dispatched);
                        assert!(held.runtime_spawned);
                    } else {
                        assert!(!held.hydration_dispatched);
                        assert_eq!(held.status, STATUS_STOPPED);
                    }
                }
            });
        }
    }
}

#[test]
fn recast_child_exiting_before_registration_can_retry_past_the_predecessor_route() {
    for restart in [true, false] {
        launched(|store, host, env, request, generation| {
            restart_hosted_session(store, env, SLOT, "owner").unwrap();
            host.inner.clear();
            stage_recast(store);
            host.inner
                .vanish_once_windows
                .borrow_mut()
                .push("codex".into());
            assert!(relaunch(store, env, request, restart).is_err());
            let failed = get_hosted_session_by_id(store, SLOT).unwrap().unwrap();
            assert_eq!(failed.status, STATUS_STOPPED);
            assert_eq!(failed.vendor_session_id, None);
            assert!(!failed.hydration_dispatched);
            assert!(failed.hydration_generation.as_deref().unwrap() > generation);
            let routes = RouteTable::load_for_write(Some(&env.route_files().primary())).unwrap();
            assert_eq!(
                routes.get("ada").unwrap().registered_hosted_launch("ada"),
                Some((SLOT, generation))
            );
            relaunch(store, env, request, restart).unwrap();
            let fresh = get_hosted_session_by_id(store, SLOT).unwrap().unwrap();
            assert!(fresh.hydration_generation > failed.hydration_generation);
            assert_eq!(fresh.project, "new-project");
            assert_eq!(fresh.vendor_session_id, None);
            assert_eq!(host.inner.launches.borrow().len(), 3);
        });
    }
}

#[test]
fn only_a_verified_older_registration_permits_retry() {
    launched(|store, host, env, _, generation| {
        host.inner.clear();
        let mut failed = get_hosted_session_by_id(store, SLOT).unwrap().unwrap();
        failed.hydration_generation = Some(next_hydration_generation());
        failed.runtime_spawned = false;
        failed.hydration_dispatched = false;
        failed.hydration_status = HydrationStatus::Failed;
        failed.status = STATUS_STOPPED.into();
        let state = load_hosted_respawn_state(store, SLOT).unwrap();
        let retry_held = || assistant_reattach::needs_recovery(env, &failed, &state).unwrap();
        assert!(!retry_held());
        for (g, invalid_binding) in [
            (failed.hydration_generation.as_deref().unwrap(), false),
            (&next_hydration_generation(), false),
            ("bad", false),
            (generation, true),
        ] {
            let mut routes = RouteTable::default();
            register_codex_usage_route(
                &mut routes,
                &std::env::current_dir().unwrap(),
                "ada",
                g,
                THREAD,
            );
            if invalid_binding {
                routes
                    .entries
                    .get_mut("ada")
                    .unwrap()
                    .registered_hosted_native_id = None;
            }
            routes.save(Some(&env.route_files().primary())).unwrap();
            assert!(retry_held(), "{g}");
        }
    });
}
