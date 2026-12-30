//! Durable cleanup ownership for a native supervisor launch, independent of exit evidence.
use super::*;
use fl_wire::identity::RouteEntry;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorTransfer {
    pub(super) generation: String,
    pub(super) thread: String,
    pub(super) daemon: launch_versions::DaemonEvidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) stream: Option<fl_host_proto::StreamId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_instance: Option<fl_host_proto::HostInstance>,
    /// Positive evidence of a pre-spawn refusal. A missing stream alone can
    /// also mean that the process stopped before persisting a launch receipt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    spawn_not_sent: bool,
    #[serde(default)]
    cleanup: CleanupProgress,
    incumbent: Option<fl_core::AgentId>,
    pub(super) assignment: fl_core::AgentId,
    // Keep the pre-transfer destination in the sensitive recovery row.
    prior_routes: BTreeMap<PathBuf, RouteEntry>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CleanupProgress {
    #[default]
    Pending,
    RuntimeStopped,
    ThreadArchived,
}

impl SupervisorTransfer {
    pub(super) fn prior_route(&self, path: &Path) -> Option<&RouteEntry> {
        self.prior_routes.get(path)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn capture(
        env: &LifecycleEnv<'_>,
        persona: &str,
        generation: &str,
        thread: AllocatedSupervisorThread,
        config: Option<&CheckedVendorConfig>,
        incumbent: Option<&AgentRecord>,
        assignment: fl_core::AgentId,
        previous: Option<&Self>,
    ) -> Result<Self, LifecycleError> {
        let daemon = config
            .and_then(|config| config.daemon.clone())
            .ok_or_else(|| LifecycleError::Conflict("missing native daemon evidence".into()))?;
        let mut prior_routes = BTreeMap::new();
        for path in env.route_files().cleanup_paths() {
            let routes = RouteTable::load_for_write(Some(&path))
                .map_err(|e| LifecycleError::Store(e.to_string()))?;
            if let Some(entry) = routes.get(persona) {
                let prior = match previous {
                    Some(old)
                        if entry
                            .route
                            .session_identity()
                            .is_some_and(|(_, id)| id == old.thread) =>
                    {
                        old.prior_routes.get(&path)
                    }
                    _ => Some(entry),
                };
                if let Some(prior) = prior {
                    prior_routes.insert(path, prior.clone());
                }
            }
        }
        Ok(Self {
            generation: generation.into(),
            thread: thread.id,
            daemon,
            incumbent: match previous {
                Some(old) => old.incumbent.clone(),
                None => incumbent
                    .filter(|agent| agent.status == AgentStatus::Active)
                    .map(|agent| agent.id.clone()),
            },
            prior_routes,
            assignment,
            stream: None,
            host_instance: Some(thread.host),
            spawn_not_sent: false,
            cleanup: CleanupProgress::Pending,
        })
    }

    pub(super) fn matches(&self, record: &HostedSessionRecord) -> bool {
        record.hydration_generation.as_deref() == Some(self.generation.as_str())
            && record.vendor_session_id.as_deref() == Some(self.thread.as_str())
    }

    pub(super) fn handback_stream(
        &self,
        record: &HostedSessionRecord,
        generation: &str,
        assignment: &fl_core::AgentId,
    ) -> Option<&fl_host_proto::StreamId> {
        let stream = self.stream.as_ref()?;
        let target = hosted_tmux_target(&record.vendor, &record.persona);
        (self.generation == generation
            && record.vendor_session_id.as_deref() == Some(self.thread.as_str())
            && &self.assignment == assignment
            && self.cleanup == CleanupProgress::Pending
            && self.host_instance.as_ref() == Some(&stream.host)
            && exact_host_unit(&target, &record.session_id).as_ref() == Some(&stream.session))
        .then_some(stream)
    }

    pub(super) fn admitted_host(&self) -> Option<&fl_host_proto::HostInstance> {
        self.host_instance.as_ref()
    }

    pub(super) fn spawn_not_sent(&mut self) {
        self.spawn_not_sent = true;
        self.cleanup = CleanupProgress::RuntimeStopped;
    }

    pub(super) fn has_unbound_thread(&self) -> bool {
        self.stream.is_none() && self.cleanup != CleanupProgress::ThreadArchived
    }

    /// An interrupted or refused spawn still owns its provisioned thread. Finish that
    /// allocation before another launch can replace the only durable reference to it.
    pub(super) fn release_unbound_thread(
        &self,
        env: &LifecycleEnv<'_>,
        hosted_id: &str,
    ) -> Result<(), LifecycleError> {
        if self.cleanup == CleanupProgress::Pending {
            env.runtime
                .stop_transfer_stream(self.host_instance.as_ref(), None, hosted_id)?;
        }
        self.archive_thread(env)
    }

    fn archive_thread(&self, env: &LifecycleEnv<'_>) -> Result<(), LifecycleError> {
        let endpoint = self.daemon.current_endpoint().ok_or_else(|| LifecycleError::Conflict(
                "cannot archive the allocated supervisor thread: its daemon instance is unavailable".into(),
            ))?;
        let adapter =
            env.host_vendor_adapter(fl_core::permissions::Vendor::Codex.as_str())
                .ok_or_else(|| {
                    LifecycleError::Conflict(
                "cannot archive the allocated supervisor thread: native adapter unavailable".into(),
            )
                })?;
        if let fl_core::vendor_adapter::TeardownOutcome::Unsupported { reason } = adapter
            .archive_provisioned_thread(endpoint, &self.thread)
            .map_err(|err| LifecycleError::Conflict(err.to_string()))?
        {
            return Err(LifecycleError::Conflict(reason));
        }
        Ok(())
    }

    fn owns_route(&self, record: &HostedSessionRecord, entry: &RouteEntry) -> bool {
        entry.route.session_identity() == Some((record.vendor.as_str(), self.thread.as_str()))
            && entry.registered_hosted_launch(&record.persona)
                == Some((&record.session_id, self.generation.as_str()))
    }
}

/// Prepare all restart prerequisites before spending crash budget or replacing the prior binding.
pub(super) fn prepare_restart<S: AgentRegistry>(
    store: &S,
    env: &LifecycleEnv<'_>,
    record: &mut HostedSessionRecord,
    state: &mut HostedRespawnState,
    config: Option<&CheckedVendorConfig>,
    generation: &str,
    prompt: &str,
) -> Result<(NativeSpawnAdmission, Option<LaunchSpec>), LifecycleError> {
    let options = launch_options_for(env, &record.vendor, &record.launch_permission())?;
    let target = hosted_tmux_target(&record.vendor, &record.persona);
    let thread = provision_supervisor_thread(
        env,
        config,
        &target,
        record.cwd.as_deref(),
        &record.persona,
        (record.model.as_deref(), record.thinking_level.as_deref()),
        &options,
        state.transfer.as_ref().filter(|t| t.matches(record)),
    )?;
    if record.supervisor_transfer && thread.is_none() {
        return Err(LifecycleError::Conflict(
            "supervisor transfer requires verified native provisioning".into(),
        ));
    }
    let thread_id = thread.as_ref().map(|t| t.id.as_str());
    let launch = prepare_vendor_launch_spec(
        env,
        &record.vendor,
        &record.persona,
        record.model.as_deref(),
        record.thinking_level.as_deref(),
        || Ok(options),
        prompt,
        record.cwd.as_deref(),
        thread_id,
        Some(generation),
        thread_id,
    )?
    .map(|prepared| prepared.spec);
    let admission = if let Some(thread) = thread {
        let assigned = store
            .agent_by_name(&record.persona)?
            .ok_or_else(|| LifecycleError::Conflict("missing supervisor assignment".into()))?;
        let transfer = SupervisorTransfer::capture(
            env,
            &record.persona,
            generation,
            thread,
            config,
            Some(&assigned),
            assigned.id.clone(),
            state.transfer.as_ref(),
        )?;
        record.vendor_session_id = Some(transfer.thread.clone());
        state.transfer = Some(transfer);
        record.supervisor_transfer = true;
        NativeSpawnAdmission::NativeVacant
    } else {
        record.vendor_session_id = None;
        NativeSpawnAdmission::RuntimeDefault
    };
    Ok((admission, launch))
}

type LockedRoutes = Vec<(std::fs::File, PathBuf, RouteTable)>;

fn locked_routes(env: &LifecycleEnv<'_>) -> Result<LockedRoutes, LifecycleError> {
    // Default and legacy paths can coincide. Keep every writer locked through the
    // assignment decision and file updates so a replacement cannot be retired in between.
    env.route_files()
        .cleanup_paths()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|path| {
            let lock = RouteTable::lock_registration_file(&path)
                .map_err(|err| LifecycleError::Store(err.to_string()))?;
            let routes = RouteTable::load_for_write(Some(&path))
                .map_err(|err| LifecycleError::Store(err.to_string()))?;
            Ok((lock, path, routes))
        })
        .collect()
}

fn retirement<'a, S: StateStore>(
    store: &S,
    record: &HostedSessionRecord,
    transfer: &SupervisorTransfer,
    routes: &LockedRoutes,
    agent: Option<&'a AgentRecord>,
) -> Result<Option<&'a AgentRecord>, LifecycleError> {
    let matching = agent.filter(|a| {
        a.status == AgentStatus::Active
            && a.id == transfer.assignment
            && a.role == agent_role_from_label(&record.role)
            && a.project.eq_ignore_ascii_case(&record.project)
    });
    let pending_incumbent = record.hydration_status != HydrationStatus::Confirmed
        && matching.is_some_and(|a| Some(&a.id) == transfer.incumbent.as_ref());
    let external_route = routes.iter().any(|(_, _, table)| {
        table
            .get(&record.persona)
            .is_some_and(|entry| !transfer.owns_route(record, entry))
    });
    if matching.is_none() || pending_incumbent || external_route {
        return Ok(None);
    }
    let sibling = list_hosted_sessions(store)?.iter().any(|r| {
        r.session_id != record.session_id
            && r.persona.eq_ignore_ascii_case(&record.persona)
            && r.status.eq_ignore_ascii_case(STATUS_RUNNING)
    });
    Ok(if sibling { None } else { matching })
}

fn allocation<'a>(
    record: &HostedSessionRecord,
    state: &'a HostedRespawnState,
) -> Result<&'a SupervisorTransfer, LifecycleError> {
    // An earlier prepare cleared the generation but retained the allocation's native thread.
    let previously_prepared = record.supervisor_transfer
        && record.status == STATUS_DECOMMISSIONING
        && record.decommission_prepared_at_ms.is_some()
        && record.hydration_generation.is_none();
    state
        .transfer
        .as_ref()
        .filter(|t| {
            t.matches(record)
                || (previously_prepared
                    && record.vendor_session_id.as_deref() == Some(t.thread.as_str()))
        })
        .ok_or_else(|| {
            LifecycleError::Conflict(
                "supervisor transfer cleanup requires its matching allocation record".into(),
            )
        })
}

pub(super) fn authorize<S: AgentRegistry + StateStore>(
    store: &S,
    env: &LifecycleEnv<'_>,
    record: &HostedSessionRecord,
    caller: Caller,
) -> Result<(), LifecycleError> {
    if !is_decommissioned(record) {
        let state = load_hosted_respawn_state(store, &record.session_id)?;
        let transfer = allocation(record, &state)?;
        let routes = locked_routes(env)?;
        let agent = store.agent_by_name(&record.persona)?;
        if let Some(active) = retirement(store, record, transfer, &routes, agent.as_ref())? {
            caller.registry_policy().check_retirement(active)?;
        }
    }
    Ok(())
}

pub(super) fn prepare_handshake<S: StateStore>(
    store: &S,
    env: &LifecycleEnv<'_>,
    record: &HostedSessionRecord,
    by: &str,
    prompt: &str,
) -> Result<bool, LifecycleError> {
    let state = load_hosted_respawn_state(store, &record.session_id)?;
    let transfer = allocation(record, &state)?;
    let route = env
        .route_files()
        .cleanup_paths()
        .next()
        .and_then(|path| RouteTable::load(Some(&path)).get(&record.persona).cloned())
        .filter(|entry| transfer.owns_route(record, entry));
    Ok(route.is_some_and(|entry| {
        push_operator_prompt_with_intent(&entry.route, by, prompt, OperatorPromptIntent::Ordinary)
            .is_ok()
    }))
}

pub(super) fn reusable(
    env: &LifecycleEnv<'_>,
    state: &HostedRespawnState,
    record: &HostedSessionRecord,
) -> bool {
    let Ok(transfer) = allocation(record, state) else {
        return false;
    };
    state
        .exit_evidence
        .startup(record)
        .is_some_and(|(stream, binding)| {
            transfer.stream.as_ref() == Some(stream)
                && transfer.thread == binding.thread
                && transfer.daemon == binding.daemon
                && transfer.assignment == binding.agent_id
                && env
                    .runtime
                    .owns_writable_host_stream(stream, &record.session_id)
                && binding.daemon.current_endpoint().is_some()
        })
}

fn refresh_routes(env: &LifecycleEnv<'_>) -> Result<(), LifecycleError> {
    if env.home_override.is_none() {
        use fl_wire::daemon::{
            DEFAULT_LOCAL_RPC_TIMEOUT, LocalClient, LocalRequest, LocalResponse,
        };
        let socket = fl_wire::daemon::resolve_socket_path(None, None, None);
        if let Ok(mut client) = LocalClient::connect(&socket, DEFAULT_LOCAL_RPC_TIMEOUT) {
            match client
                .request(&LocalRequest::RefreshRoutes)
                .map_err(LifecycleError::Store)?
            {
                LocalResponse::RoutesRefreshed => (),
                other => {
                    return Err(LifecycleError::Store(format!(
                        "Wire route refresh failed: {other:?}"
                    )));
                }
            }
        }
    }
    Ok(())
}

pub(super) fn teardown<S: AgentRegistry + StateStore>(
    store: &S,
    env: &LifecycleEnv<'_>,
    mut record: HostedSessionRecord,
    by: &str,
    caller: Caller,
    mut cleanup: impl FnMut(TeardownQueueCleanup<'_>),
) -> Result<DecommissionResponse, LifecycleError> {
    let agent = store.agent_by_name(&record.persona)?;
    let mut runtime_stopped = false;
    let mut unregistered = agent
        .as_ref()
        .is_none_or(|a| a.status != AgentStatus::Active);
    if !is_decommissioned(&record) {
        let mut state = load_hosted_respawn_state(store, &record.session_id)?;
        let mut transfer = allocation(&record, &state)?.clone();
        let routes = locked_routes(env)?;
        let policy = caller.registry_policy();
        let to_retire = retirement(store, &record, &transfer, &routes, agent.as_ref())?;
        if let Some(active) = to_retire {
            policy.check_retirement(active)?;
        }
        session_history::preserve_recorded(store, &record)?;
        if record.status != STATUS_DECOMMISSIONING {
            record.status = STATUS_DECOMMISSIONING.into();
            record.updated_at_ms = now_ms();
            persist_hosted_session(store, &record, by)?;
        }
        if transfer.cleanup == CleanupProgress::Pending {
            if !env.spawn_runtime {
                return Err(LifecycleError::Conflict(
                    "supervisor cleanup requires native Host inventory".into(),
                ));
            }
            env.runtime.stop_transfer_stream(
                transfer.host_instance.as_ref(),
                transfer.stream.as_ref(),
                &record.session_id,
            )?;
            transfer.cleanup = CleanupProgress::RuntimeStopped;
            state.transfer = Some(transfer.clone());
            save_hosted_respawn_state(store, &record.session_id, &state, by)?;
        }
        // A saved stop receipt proves only that the allocated epoch is gone.
        // On retry the same slot may already have a successor.
        if env.spawn_runtime && env.runtime.separate_vendor_units() {
            // If the admitted Host disappeared before spawn, cleanup only owns
            // the reserved thread. Still require a vacant slot on the current Host.
            let host = if transfer.spawn_not_sent && transfer.stream.is_none() {
                env.runtime.native_host_instance()
            } else {
                transfer.host_instance.clone()
            };
            env.runtime
                .stop_transfer_stream(host.as_ref(), None, &record.session_id)?;
        }
        runtime_stopped = transfer.stream.is_some();
        if transfer.cleanup != CleanupProgress::ThreadArchived {
            transfer.archive_thread(env)?;
            transfer.cleanup = CleanupProgress::ThreadArchived;
            state.transfer = Some(transfer.clone());
            save_hosted_respawn_state(store, &record.session_id, &state, by)?;
        }
        // Complete retirement before removing its route evidence. Both operations are
        // repeatable, and a replacement assignment or route is rechecked on every retry.
        if let Some(active) = to_retire {
            store.retire_agent_with_policy(&active.id, stamp::now(), by, policy)?;
            unregistered = true;
        }
        let restore = record.hydration_status != HydrationStatus::Confirmed
            && agent.as_ref().is_some_and(|a| {
                a.status == AgentStatus::Active
                    && Some(&a.id) == transfer.incumbent.as_ref()
                    && a.role == agent_role_from_label(&record.role)
                    && a.project.eq_ignore_ascii_case(&record.project)
            });
        for (_lock, path, mut table) in routes {
            if table
                .get(&record.persona)
                .is_some_and(|entry| transfer.owns_route(&record, entry))
            {
                if let Some(prior) = transfer.prior_routes.get(&path).filter(|_| restore) {
                    table.entries.insert(record.persona.clone(), prior.clone());
                } else {
                    table.entries.remove(&record.persona);
                }
                table
                    .save(Some(&path))
                    .map_err(|err| LifecycleError::Store(err.to_string()))?;
            }
        }
        refresh_routes(env)?;
        cleanup(TeardownQueueCleanup::Key(&transfer.thread));
        record.tombstone_ids = vec![transfer.thread];
        record.hydration_generation = None;
        record.runtime_spawned = false;
        record.status = STATUS_DECOMMISSIONED.into();
        record.stop_reason = None;
        record.launch_prerequisite_detail = None;
        record.updated_at_ms = now_ms();
        persist_hosted_session(store, &record, by)?;
    }
    delete_hosted_respawn_state(store, &record.session_id)?;
    refresh_decommission_tombstones(store, env.home_override);
    crate::discovery::invalidate_route_discovery_cache();
    Ok(DecommissionResponse {
        session_id: record.session_id,
        persona: Some(record.persona),
        mode: DecommissionMode::Teardown,
        status: STATUS_DECOMMISSIONED.into(),
        handshake_dispatched: false,
        unregistered,
        runtime_stopped,
        restore_source: None,
        prompt: None,
    })
}
