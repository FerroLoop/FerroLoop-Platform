//! Hosted lifecycle for opt-in ACP sessions. The caller never falls back to a native launch.

use std::sync::Arc;

use fl_core::vendor_adapter::{AdapterReadiness, InteractiveSessionDriver};

use super::*;

const ACP_LAUNCH_PENDING: &str = "acp_launch_pending";

/// Open the experimental Hub transport only on an explicit ACP request.
pub(crate) fn spin_up_acp_http(
    state: &crate::HubState,
    env: &LifecycleEnv<'_>,
    req: &SpinUpRequest,
    by: &str,
    caller: Caller,
) -> Result<SpinUpResponse, LifecycleError> {
    use crate::acp_sessions::{self, AcpActivation};

    let factory = || {
        acp_sessions::check_opt_in(
            req.session_protocol,
            crate::artifact_dirs::current_settings(state).acp_opt_in,
            None,
        )?;
        state
            .acp_factory(&req.vendor)
            .ok_or_else(acp_vendor_unsupported)
    };
    let (mut v, _) = req
        .validate_with_permission(env)
        .or_else(|error| factory().and(Err(error)))?;
    let persona = v.persona.clone();
    let session_id = format!("{}:{persona}", v.vendor);
    with_lifecycle_fence(env, &persona, "ACP spin-up", |env| {
        let (assignments, agent, mut record, factory, socket) = {
            let record_lock = state.acp_record_mutation_lock(&session_id);
            let _record_guard = record_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let store = state.open_store()?;
            let assignments = protect_hosted_launch(&store)?;
            ensure_known_hosted_protocol(&*store, &[&session_id], &persona)?;
            let factory = factory()?;
            if !v.hosted || v.node_id != DEFAULT_NODE_ID {
                return Err(acp_sessions::conflict(
                    "acp_local_host_required",
                    "ACP requires a hosted session on this Hub",
                ));
            }
            // The transport contract has no context-window control.
            if v.context_window.is_some() {
                return Err(acp_sessions::conflict(
                    "acp_context_window_unsupported",
                    "ACP cannot apply a context window override",
                ));
            }
            acp_sessions::sandbox_for(&v.permission)?;
            let socket = acp_wire_socket(state)?;
            external_rebind::reject_pending_handback(&*store, &persona)?;
            validate_catalog_role(&*store, &v.role)?;
            check_slug_free(&*store, &session_id)?;
            let previous = get_hosted_session_record(&*store, &session_id)?;
            require_owner_for_unmanaged(
                &*store,
                caller,
                &persona,
                previous.as_ref(),
                OwnerGate::SpinUp,
            )?;
            if list_hosted_sessions(&*store)?.iter().any(|record| {
                record.persona == persona && record.hosted && !is_decommissioned(record)
            }) {
                return Err(acp_sessions::conflict(
                    "acp_runtime_occupied",
                    "This persona already has a hosted session; restart or decommission the existing session",
                ));
            }
            if env.spawn_runtime
                && env
                    .runtime
                    .exists(env.runtime.unit(&hosted_tmux_target(&v.vendor, &persona)))
            {
                return Err(acp_sessions::conflict(
                    "acp_runtime_occupied",
                    "The persona's native runtime is occupied",
                ));
            }
            let cwd = match v.cwd.take() {
                Some(cwd) => PathBuf::from(cwd),
                None => resolve_spin_up_cwd(&*store, &v.project, env)?
                    .map(PathBuf::from)
                    .unwrap_or_else(|| state.config.repo_root.clone()),
            };
            let cwd = acp_workspace_dir(&cwd)?;
            check_acp_routes(env, &persona, &session_id, None, &socket)?;
            let policy = caller.registry_policy();
            let registration = check_registration(&*store, &v, OwnAgent::AsIs, policy)?;
            let agent = register_spun_up_agent(&*store, &v, by, policy, registration)?;
            let now = now_ms().max(1);
            let generation = match previous.as_ref().and_then(|r| r.acp_generation) {
                Some(old) => now.max(old.checked_add(1).ok_or_else(|| {
                    acp_sessions::conflict(
                        "acp_generation_exhausted",
                        "ACP generation is exhausted",
                    )
                })?),
                None => now,
            };
            let mut record = HostedSessionRecord {
                session_protocol: SessionProtocolKind::AcpV1Stdio,
                acp_session_id: None,
                acp_generation: Some(generation),
                acp_profile_fingerprint: None,
                acp_assignment: None,
                acp_uncertain_permission_fences: Vec::new(),
                session_id: session_id.clone(),
                persona: persona.clone(),
                project: v.project,
                role: v.role,
                vendor: v.vendor,
                model: v.model,
                thinking_level: v.thinking_level,
                node_id: v.node_id,
                hosted: true,
                status: STATUS_STOPPED.into(),
                block: None,
                stop_reason: Some(ACP_LAUNCH_PENDING.into()),
                launch_prerequisite_detail: None,
                restart_policy: "never".into(),
                restart_count: 0,
                tmux_target: None,
                host_session_id: None,
                cwd: Some(cwd),
                context_window: None,
                posture: v.posture,
                launch_permission: Some(v.permission),
                permission_preset: v.preset.as_ref().map(|preset| preset.id.clone()),
                permission_preset_confirmed: v
                    .preset
                    .as_ref()
                    .is_some_and(|preset| preset.confirmed),
                confirmed_permission: v.preset.and_then(|preset| preset.confirmed_permission),
                hydration_dispatched: false,
                hydration_status: HydrationStatus::Unconfirmed,
                hydration_generation: None,
                runtime_spawned: false,
                tombstone_ids: Vec::new(),
                vendor_session_id: None,
                pid: None,
                runtime_leader_pid: None,
                pid_start_time: None,
                created_at_ms: now,
                updated_at_ms: now,
                supervisor_transfer: false,
                decommission_prepared_at_ms: None,
            };
            record.acp_assignment = Some(HostedRegistryAssignment::capture(&*store, &record)?);
            // Publish the ACP intent before launch so all readers keep this persona off native
            // transports, including if the Hub exits before publishing its new route.
            persist_hosted_session(&*store, &record, by)?;
            (assignments, agent, record, factory, socket)
        };
        let activation = acp_sessions::activate(
            factory.as_ref(),
            &record,
            agent.id.as_str(),
            AcpActivation::Launch,
        );
        complete_acp_activation(
            state,
            env,
            &assignments,
            &socket,
            &mut record,
            activation,
            false,
            by,
        )?;
        Ok(SpinUpResponse {
            warnings: Vec::new(),
            session_id,
            persona: persona.clone(),
            project: record.project,
            role: record.role,
            vendor: record.vendor,
            model: record.model,
            thinking_level: record.thinking_level,
            node_id: record.node_id,
            hosted: true,
            status: record.status,
            tmux_target: None,
            host_session_id: None,
            hydration_dispatched: false,
            hydration_status: record.hydration_status,
            hydration_generation: None,
            prompt: None,
            context_window: None,
            runtime_spawned: false,
            posture: record.posture,
            permission_receipts: Vec::new(),
        })
    })
}

pub(super) fn acp_native_lifecycle_refusal() -> LifecycleError {
    crate::acp_sessions::conflict(
        "acp_managed_session",
        "Use the Hub ACP lifecycle for this session",
    )
}

fn acp_vendor_unsupported() -> LifecycleError {
    crate::acp_sessions::conflict(
        "acp_vendor_unsupported",
        "The Hub has no ACP driver factory for this vendor",
    )
}

fn acp_wire_socket(state: &crate::HubState) -> Result<PathBuf, LifecycleError> {
    state.acp_wire_socket().ok_or_else(|| {
        crate::acp_sessions::conflict(
            "acp_local_transport_unavailable",
            "The Hub's authenticated local ACP enqueue endpoint is unavailable",
        )
    })
}

fn acp_workspace_dir(cwd: &Path) -> Result<String, LifecycleError> {
    cwd.is_absolute()
        .then(|| cwd.canonicalize().ok())
        .flatten()
        .filter(|cwd| cwd.is_dir())
        .and_then(|cwd| cwd.into_os_string().into_string().ok())
        .ok_or_else(|| invalid_field("cwd", "ACP requires an accessible absolute UTF-8 directory"))
}

fn check_acp_routes(
    env: &LifecycleEnv<'_>,
    persona: &str,
    session_id: &str,
    record: Option<&HostedSessionRecord>,
    socket: &Path,
) -> Result<(), LifecycleError> {
    edit_saved_routes(env.route_files(), |files| {
        for file in files {
            if let (Some(record), Some(entry)) = (record, file.table.get(persona))
                && !matching_acp_route(&entry.route, record)
            {
                return Err(crate::acp_sessions::conflict(
                    "acp_route_occupied",
                    "The persona's Wire route belongs to another runtime",
                ));
            }
            file.table
                .check_hub_managed_attach(
                    persona,
                    session_id,
                    record.and_then(|record| record.acp_session_id.as_deref()),
                    socket,
                )
                .map_err(|_| {
                    crate::acp_sessions::conflict(
                        "acp_route_occupied",
                        "The persona's Wire route belongs to another runtime",
                    )
                })?;
        }
        Ok(())
    })
}

fn matching_acp_route(route: &VendorRoute, record: &HostedSessionRecord) -> bool {
    matches!(route,
        VendorRoute::HubManaged {
            vendor,
            hosted_id,
            session_protocol,
            native_session_id,
            generation,
            ..
        } if vendor == &record.vendor
            && hosted_id == &record.session_id
            && *session_protocol == record.session_protocol
            && Some(native_session_id) == record.acp_session_id.as_ref()
            && Some(*generation) == record.acp_generation)
}

fn record_acp_stop(
    state: &crate::HubState,
    assignments: &RegistryAuthorityGuard,
    record: &mut HostedSessionRecord,
    error: &LifecycleError,
    by: &str,
) -> Result<(), LifecycleError> {
    let record_lock = state.acp_record_mutation_lock(&record.session_id);
    let _record_guard = record_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let store = state.reopen_registry_store(assignments)?;
    let retained = get_hosted_session_record(&*store, &record.session_id)?.is_some_and(|current| {
        current.session_protocol == SessionProtocolKind::AcpV1Stdio
            && current.acp_generation == record.acp_generation
            && current.acp_assignment == record.acp_assignment
            && current.persona == record.persona
            && !is_decommissioned(&current)
            && (current.acp_session_id.is_none() || current.acp_session_id == record.acp_session_id)
    });
    if !retained {
        return Err(crate::acp_sessions::conflict(
            "acp_binding_changed",
            "The saved ACP session changed before its failure could be recorded",
        ));
    }
    record.status = STATUS_STOPPED.into();
    record.stop_reason = Some(
        match error {
            LifecycleError::ProtocolConflict { code, .. } => *code,
            _ => "acp_activation_failed",
        }
        .into(),
    );
    record.launch_prerequisite_detail = Some(error.to_string());
    record.acp_profile_fingerprint = None;
    record.updated_at_ms = now_ms();
    persist_hosted_session(&*store, record, by)
}

pub(crate) fn ensure_acp_assignment<S: AgentRegistry>(
    store: &S,
    record: &HostedSessionRecord,
) -> Result<AgentRecord, LifecycleError> {
    let changed = || {
        crate::acp_sessions::conflict(
            "acp_assignment_changed",
            "The ACP session's active assignment could not be verified",
        )
    };
    let anchor = record.acp_assignment.as_ref().ok_or_else(changed)?;
    let agent = store
        .agent_by_name(&record.persona)?
        .filter(|agent| agent.status == AgentStatus::Active && anchor.agent_id() == Some(&agent.id))
        .ok_or_else(changed)?;
    NativeTeardown::verify_anchored_assignment(store, record, Some(anchor), changed)?;
    Ok(agent)
}

#[allow(clippy::too_many_arguments)]
fn complete_acp_activation(
    state: &crate::HubState,
    env: &LifecycleEnv<'_>,
    assignments: &RegistryAuthorityGuard,
    socket: &Path,
    record: &mut HostedSessionRecord,
    activation: Result<Arc<dyn InteractiveSessionDriver>, LifecycleError>,
    clear_matching_permission_fences: bool,
    by: &str,
) -> Result<(), LifecycleError> {
    use crate::acp_sessions;
    let driver = match activation {
        Ok(driver) => driver,
        Err(error) => {
            record_acp_stop(state, assignments, record, &error, by)?;
            return Err(error);
        }
    };
    let before_activation = record.clone();
    let mut saved_fences = record.acp_uncertain_permission_fences.clone();
    let outcome = (|| {
        let native_id = driver.vendor_session_id();
        record.acp_session_id = Some(native_id.clone());
        record.vendor_session_id = Some(native_id.clone());
        {
            let record_lock = state.acp_record_mutation_lock(&record.session_id);
            let _record_guard = record_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let store = state.reopen_registry_store(assignments)?;
            let latest = reload_acp_record(&*store, &before_activation)?;
            record.acp_uncertain_permission_fences = latest.acp_uncertain_permission_fences;
            saved_fences = record.acp_uncertain_permission_fences.clone();
            verify_activation_binding(&*store, record, driver.as_ref())?;
            // The factory has returned an exact native identity. Record it while
            // still pending so a crash during profile changes can only load that
            // conversation. Keeping the store closed during the RPCs avoids
            // blocking unrelated workspace reads.
            if before_activation.acp_session_id.is_none() {
                record.updated_at_ms = now_ms();
                persist_hosted_session(&*store, record, by)?;
            }
        }
        if let Some(model) = record.model.as_deref() {
            let error = || {
                acp_sessions::conflict(
                    "acp_model_failed",
                    "ACP driver could not verify the chosen model",
                )
            };
            let config = driver
                .set_model(model, acp_sessions::DRIVER_TIMEOUT)
                .map_err(|_| error())?;
            if !config.model.is_some_and(|axis| axis.current_value == model) {
                return Err(error());
            }
        }
        if let Some(level) = record.thinking_level.as_deref() {
            let error = || {
                acp_sessions::conflict(
                    "acp_thinking_level_failed",
                    "ACP driver could not verify the chosen thought level",
                )
            };
            let config = driver
                .set_thought_level(level, acp_sessions::DRIVER_TIMEOUT)
                .map_err(|_| error())?;
            if !config
                .thought_level
                .is_some_and(|axis| axis.current_value == level)
            {
                return Err(error());
            }
        }
        {
            let record_lock = state.acp_record_mutation_lock(&record.session_id);
            let _record_guard = record_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let store = state.reopen_registry_store(assignments)?;
            let latest = reload_acp_record(&*store, record)?;
            record.acp_uncertain_permission_fences = latest.acp_uncertain_permission_fences;
            saved_fences = record.acp_uncertain_permission_fences.clone();
            verify_activation_binding(&*store, record, driver.as_ref())?;
            check_acp_routes(
                env,
                &record.persona,
                &record.session_id,
                Some(record),
                socket,
            )?;
            let route = VendorRoute::HubManaged {
                vendor: record.vendor.clone(),
                hosted_id: record.session_id.clone(),
                session_protocol: record.session_protocol,
                hub_socket_path: socket.to_path_buf(),
                native_session_id: native_id,
                generation: record.acp_generation.expect("activated generation"),
            };
            record.status = STATUS_RUNNING.into();
            record.stop_reason = None;
            record.launch_prerequisite_detail = None;
            record.acp_profile_fingerprint = None;
            record.updated_at_ms = now_ms();
            persist_hosted_session(&*store, record, by)?;
            edit_saved_routes(env.route_files(), |files| {
                let Some(file) = files.first_mut() else {
                    return Err(LifecycleError::Store(
                        "ACP route file is unavailable".into(),
                    ));
                };
                file.table
                    .install_hub_managed_route(&record.persona, route, stamp::now())
                    .map_err(|err| route_file_error("publish ACP", &file.path, err))?;
                file.changed = true;
                Ok(())
            })?;
            if clear_matching_permission_fences
                && record
                    .acp_uncertain_permission_fences
                    .iter()
                    .any(|fence| fence.key.matches_record_session(record))
            {
                let mut cleared = record.clone();
                cleared
                    .acp_uncertain_permission_fences
                    .retain(|fence| !fence.key.matches_record_session(record));
                cleared.updated_at_ms = now_ms();
                persist_hosted_session(&*store, &cleared, by)?;
                *record = cleared;
            }
            drop(store);
            state.publish_acp_driver(record, driver.clone())?;
        }
        crate::discovery::invalidate_route_discovery_cache();
        Ok(())
    })();
    if let Err(error) = outcome {
        record.acp_uncertain_permission_fences = saved_fences;
        let error = match state.abort_acp_activation(record, driver) {
            Ok(()) => error,
            Err(close_error) => close_error,
        };
        record_acp_stop(state, assignments, record, &error, by)?;
        return Err(error);
    }
    Ok(())
}

fn verify_activation_binding(
    store: &impl AgentRegistry,
    record: &HostedSessionRecord,
    driver: &dyn InteractiveSessionDriver,
) -> Result<(), LifecycleError> {
    ensure_acp_assignment(store, record)?;
    if crate::acp_sessions::record_matches_driver(record, driver) {
        Ok(())
    } else {
        Err(crate::acp_sessions::conflict(
            "acp_binding_changed",
            "ACP driver assignment changed",
        ))
    }
}

pub(crate) fn restart_acp_http(
    state: &crate::HubState,
    env: &LifecycleEnv<'_>,
    selected: &HostedSessionRecord,
    by: &str,
) -> Result<RestartResponse, LifecycleError> {
    with_lifecycle_fence(env, &selected.persona, "ACP restart", |env| {
        resume_acp_fenced(
            state,
            env,
            selected,
            by,
            fl_core::vendor_adapter::InteractiveResumeMode::Resume,
        )
    })
}

fn reload_acp_record<S: StateStore>(
    store: &S,
    selected: &HostedSessionRecord,
) -> Result<HostedSessionRecord, LifecycleError> {
    ensure_known_hosted_protocol(store, &[&selected.session_id], &selected.persona)?;
    get_hosted_session_record(store, &selected.session_id)?
        .filter(|record| {
            record.hosted
                && record.session_protocol == SessionProtocolKind::AcpV1Stdio
                && record.acp_generation == selected.acp_generation
                && record.acp_session_id == selected.acp_session_id
                && record.persona == selected.persona
                && record.vendor == selected.vendor
                && record.project == selected.project
                && record.role == selected.role
                && record.acp_assignment == selected.acp_assignment
                && record.status == selected.status
        })
        .ok_or_else(|| {
            crate::acp_sessions::conflict(
                "acp_binding_changed",
                "The selected ACP session changed during lifecycle acquisition",
            )
        })
}

fn resume_acp_fenced(
    state: &crate::HubState,
    env: &LifecycleEnv<'_>,
    selected: &HostedSessionRecord,
    by: &str,
    mode: fl_core::vendor_adapter::InteractiveResumeMode,
) -> Result<RestartResponse, LifecycleError> {
    use crate::acp_sessions::{self, AcpActivation};
    let (assignments, mut record, agent) = {
        let record_lock = state.acp_record_mutation_lock(&selected.session_id);
        let _record_guard = record_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let store = state.open_store()?;
        let assignments = protect_hosted_launch(&store)?;
        let record = reload_acp_record(&*store, selected)?;
        if !matches!(record.status.as_str(), STATUS_RUNNING | STATUS_STOPPED) {
            return Err(acp_sessions::conflict(
                "acp_restart_unavailable",
                "This ACP session is decommissioning or decommissioned",
            ));
        }
        state.preflight_acp_queue_idle(&record.session_id)?;
        external_rebind::reject_pending_handback(&*store, &record.persona)?;
        let agent = ensure_acp_assignment(&*store, &record);
        (assignments, record, agent)
    };
    let inputs = (|| {
        acp_sessions::check_opt_in(
            record.session_protocol,
            crate::artifact_dirs::current_settings(state).acp_opt_in,
            None,
        )?;
        let factory = state
            .acp_factory(&record.vendor)
            .ok_or_else(acp_vendor_unsupported)?;
        let socket = acp_wire_socket(state)?;
        check_acp_routes(
            env,
            &record.persona,
            &record.session_id,
            Some(&record),
            &socket,
        )?;
        Ok((factory, socket, agent?))
    })();
    let (factory, socket, agent) = match inputs {
        Ok(inputs) => inputs,
        Err(error) => {
            // A manual restart that cannot proceed leaves the currently installed driver
            // available. On boot there is no live driver, so make the blocked state explicit.
            if state.acp_driver(&record.session_id).is_none()
                && !matches!(
                    error,
                    LifecycleError::ProtocolConflict {
                        code: "acp_route_occupied",
                        ..
                    }
                )
            {
                record_acp_stop(state, &assignments, &mut record, &error, by)?;
            }
            return Err(error);
        }
    };
    if let Err(error) = state.close_acp_driver(&record) {
        record_acp_stop(state, &assignments, &mut record, &error, by)?;
        return Err(error);
    }
    if mode == fl_core::vendor_adapter::InteractiveResumeMode::Resume {
        record.restart_count = record.restart_count.saturating_add(1);
    }
    let activation = acp_sessions::activate(
        factory.as_ref(),
        &record,
        agent.id.as_str(),
        AcpActivation::Resume(mode),
    );
    complete_acp_activation(
        state,
        env,
        &assignments,
        &socket,
        &mut record,
        activation,
        mode == fl_core::vendor_adapter::InteractiveResumeMode::Resume,
        by,
    )?;
    Ok(RestartResponse {
        warnings: Vec::new(),
        record,
        prompt: String::new(),
        runtime_live: true,
    })
}

pub(crate) fn reconcile_acp_sessions_at_boot(
    state: &crate::HubState,
    records: &[HostedSessionRecord],
) {
    let env = crate::api::lifecycle_env(state);
    for record in records.iter().filter(|record| {
        record.session_protocol == SessionProtocolKind::AcpV1Stdio
            && record.hosted
            && (record.status == STATUS_RUNNING
                || (record.status == STATUS_STOPPED
                    && record.stop_reason.as_deref() == Some(ACP_LAUNCH_PENDING)
                    && record.acp_session_id.is_some()))
            && state.acp_driver(&record.session_id).is_none()
    }) {
        with_background_lifecycle_fence(&env, record, "ACP boot reconciliation", |env| {
            // A previous pass or a foreground operation may have attached while we waited.
            if state.acp_driver(&record.session_id).is_none() {
                resume_acp_fenced(
                    state,
                    env,
                    record,
                    "hub",
                    fl_core::vendor_adapter::InteractiveResumeMode::Load,
                )?;
            }
            Ok(())
        });
    }
}

pub(super) fn reconcile_exited_acp_drivers(
    state: &crate::HubState,
    env: &LifecycleEnv<'_>,
) -> Result<(), LifecycleError> {
    use crate::acp_sessions::{EXIT_OBSERVATION_TIMEOUT, record_matches_driver};

    for (id, driver) in state.active_acp_drivers() {
        let candidate = {
            let store = state.try_open_lifecycle_store()?;
            let record = get_hosted_session_record(&*store, &id)?;
            record.filter(|record| record.status == STATUS_RUNNING)
        };
        let Some(candidate) = candidate else {
            continue;
        };
        with_background_lifecycle_fence(env, &candidate, "ACP exit reconciliation", |_| {
            let binding = driver.binding();
            let record_lock = state.acp_record_mutation_lock(&id);
            let current_driver = || {
                state
                    .acp_driver(&id)
                    .is_some_and(|active| Arc::ptr_eq(&active, &driver))
            };
            {
                let _record_guard = record_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !current_driver() {
                    return Ok(());
                }
                let store = state.open_store()?;
                let _assignments = protect_hosted_launch(&store)?;
                let record = reload_acp_record(&*store, &candidate)?;
                verify_activation_binding(&*store, &record, driver.as_ref())?;
            }
            // This is a bounded observation, with the persona fence still held and
            // no workspace-wide lock held across the driver call.
            if !matches!(
                driver.observe(&binding, EXIT_OBSERVATION_TIMEOUT),
                Ok(AdapterReadiness::Exited)
            ) {
                return Ok(());
            }

            let (removed, _assignments) = {
                let _record_guard = record_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !current_driver() {
                    return Ok(());
                }
                let store = state.open_store()?;
                let assignments = protect_hosted_launch(&store)?;
                let mut record = reload_acp_record(&*store, &candidate)?;
                ensure_acp_assignment(&*store, &record)?;
                if driver.binding() != binding || !record_matches_driver(&record, driver.as_ref()) {
                    return Ok(());
                }

                // The driver may still be consuming buffered turn evidence after child exit.
                state.preflight_acp_queue_idle(&id)?;

                record.status = STATUS_STOPPED.into();
                record.stop_reason = Some("acp_driver_exited".into());
                record.launch_prerequisite_detail = None;
                record.acp_profile_fingerprint = None;
                record.updated_at_ms = now_ms();
                persist_hosted_session(&*store, &record, "hub")?;
                drop(store);
                let removed = state.remove_exited_acp_driver(&id, &driver);
                (removed, assignments)
            };
            if let Some(removed) = removed {
                let _ = crate::acp_sessions::close(removed.as_ref());
            }
            crate::discovery::invalidate_route_discovery_cache();
            Ok(())
        });
    }
    Ok(())
}

pub(crate) fn decommission_acp_http(
    state: &crate::HubState,
    env: &LifecycleEnv<'_>,
    selected: &HostedSessionRecord,
    mode: DecommissionMode,
    by: &str,
    caller: Caller,
) -> Result<DecommissionResponse, LifecycleError> {
    use crate::acp_sessions;
    with_lifecycle_fence(env, &selected.persona, "ACP decommission", |env| {
        let mut unregistered = false;
        let mut runtime_stopped = false;
        let (assignments, mut record, agent, needs_teardown) = {
            let record_lock = state.acp_record_mutation_lock(&selected.session_id);
            let _record_guard = record_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let store = state.open_store()?;
            let assignments = protect_hosted_launch(&store)?;
            let mut record = reload_acp_record(&*store, selected)?;
            require_owner_for_unmanaged(
                &*store,
                caller,
                &record.persona,
                Some(&record),
                OwnerGate::Decommission,
            )?;
            external_rebind::reject_pending_handback(&*store, &record.persona)?;
            if is_decommissioned(&record) {
                if mode == DecommissionMode::Prepare {
                    return Err(decommissioned_conflict(&record.session_id));
                }
                (assignments, record, None, false)
            } else {
                let agent = store.agent_by_name(&record.persona)?;
                if let Some(agent) = agent
                    .as_ref()
                    .filter(|agent| agent.status == AgentStatus::Active)
                {
                    ensure_acp_assignment(&*store, &record)?;
                    caller.registry_policy().check_retirement(agent)?;
                }
                state.preflight_acp_queue_idle(&record.session_id)?;
                state.preflight_acp_queue_retirement(&record)?;
                if mode == DecommissionMode::Prepare {
                    record.status = STATUS_DECOMMISSIONING.into();
                    record
                        .decommission_prepared_at_ms
                        .get_or_insert_with(now_ms);
                    record.updated_at_ms = now_ms();
                    persist_hosted_session(&*store, &record, by)?;
                    (assignments, record, agent, false)
                } else {
                    if env.spawn_runtime {
                        let unit = hosted_tmux_target(&record.vendor, &record.persona);
                        if env.runtime.exists(env.runtime.unit(&unit)) {
                            return Err(acp_sessions::conflict(
                                "acp_runtime_occupied",
                                "The persona's native runtime is occupied",
                            ));
                        }
                    }
                    // The endpoint may be absent in a Hub cleaning up a stopped session, but no
                    // foreign listener can own the old managed route.
                    let socket = state.acp_wire_socket().unwrap_or_default();
                    check_acp_routes(
                        env,
                        &record.persona,
                        &record.session_id,
                        Some(&record),
                        &socket,
                    )?;
                    record.status = STATUS_DECOMMISSIONING.into();
                    record
                        .decommission_prepared_at_ms
                        .get_or_insert_with(now_ms);
                    persist_hosted_session(&*store, &record, by)?;
                    (assignments, record, agent, true)
                }
            }
        };
        if needs_teardown {
            runtime_stopped = match state.close_acp_driver(&record) {
                Ok(stopped) => stopped,
                Err(error) => {
                    record_acp_stop(state, &assignments, &mut record, &error, by)?;
                    return Err(error);
                }
            };
            let record_lock = state.acp_record_mutation_lock(&record.session_id);
            let _record_guard = record_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let store = state.reopen_registry_store(&assignments)?;
            // Only routes which still name this exact hosted/native identity and
            // generation may be removed. Keep unrelated or newly installed routes.
            edit_saved_routes(env.route_files(), |files| {
                for file in files {
                    let Some(entry) = file.table.get(&record.persona) else {
                        continue;
                    };
                    if matching_acp_route(&entry.route, &record) {
                        let expected = entry.route.clone();
                        file.changed = file
                            .table
                            .remove_hub_managed_route(&record.persona, &expected);
                    } else {
                        return Err(acp_sessions::conflict(
                            "acp_route_occupied",
                            "The persona's Wire route changed during ACP teardown",
                        ));
                    }
                }
                Ok(())
            })?;
            if let Some(agent) = agent.filter(|agent| agent.status == AgentStatus::Active) {
                store.retire_agent_with_policy(
                    &agent.id,
                    stamp::now(),
                    by,
                    caller.registry_policy(),
                )?;
                unregistered = true;
            }
            state.retire_acp_queue(&record)?;
            if let Some(id) = record.acp_session_id.clone() {
                push_tombstone(&mut record.tombstone_ids, &id);
            }
            record.status = STATUS_DECOMMISSIONED.into();
            record.stop_reason = None;
            record.launch_prerequisite_detail = None;
            record.acp_uncertain_permission_fences.clear();
            record.updated_at_ms = now_ms();
            persist_hosted_session(&*store, &record, by)?;
            refresh_decommission_tombstones(&*store, env.home_override);
            drop(store);
            crate::discovery::invalidate_route_discovery_cache();
        }
        Ok(DecommissionResponse {
            session_id: record.session_id,
            persona: Some(record.persona),
            mode,
            status: record.status,
            handshake_dispatched: false,
            unregistered,
            runtime_stopped,
            restore_source: None,
            prompt: None,
        })
    })
}
