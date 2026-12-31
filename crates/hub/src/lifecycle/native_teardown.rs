//! Native teardown operates on a single recorded launch, including across Prepare and retries.
use super::exit_evidence::HostedRegistryAssignment;
use super::*;
use ferrohost_antigravity_route_evidence::control::TeardownPresence;
use fl_core::agent::RegistryEventKind;
use fl_host_proto::StreamId;
use fl_wire::identity::{RouteEntry, proc_alive_matching_start};

/// Capture the exact launch, including a canonical slot selected through a
/// matching adopted record. Prepared launches are never eligible for hydration.
pub(super) fn selected_stream<S: StateStore>(
    store: &S,
    record: &HostedSessionRecord,
) -> Result<Option<StreamId>, LifecycleError> {
    let slot = format!("{}:{}", record.vendor, record.persona);
    let alias_owner = if !record.runtime_spawned && slot != record.session_id {
        get_hosted_session_record(store, &slot)?.filter(|owner| {
            owner.runtime_spawned && is_live_hosted(owner) && is_same_vendor_sibling(record, owner)
        })
    } else {
        None
    };
    let owner = alias_owner.as_ref().unwrap_or(record);
    // Candidate selection also serves explicit cleanup of malformed recovery
    // state. Preflight still requires valid evidence before stopping any child.
    let state = load_hosted_respawn_state_policy(store, &owner.session_id, true)?;
    Ok(state.exit_evidence.teardown_stream(owner).cloned())
}

pub(crate) fn ensure_teardown_selection<S: StateStore>(
    store: &S,
    selected: &SessionTarget,
    current: &SessionTarget,
) -> Result<(), LifecycleError> {
    let changed = || LifecycleError::Conflict("the selected launch changed before teardown".into());
    if selected.session_id != current.session_id
        || selected.selected_stream != current.selected_stream
    {
        return Err(changed());
    }
    match (&selected.hosted, &current.hosted) {
        (None, None) => Ok(()),
        (Some(previous), Some(now))
            if previous.vendor == now.vendor
                && previous.vendor_session_id == now.vendor_session_id
                && previous.created_at_ms == now.created_at_ms =>
        {
            if is_decommissioned(now)
                || (previous.hydration_generation == now.hydration_generation
                    && previous.decommission_prepared_at_ms == now.decommission_prepared_at_ms)
            {
                return Ok(());
            }
            let state = load_hosted_respawn_state(store, &now.session_id)?;
            if previous.hydration_generation.is_some()
                && previous.hydration_generation.as_deref()
                    == state.exit_evidence.prepared_generation(now)
            {
                return Ok(());
            }
            Err(changed())
        }
        _ => Err(changed()),
    }
}

/// A reusable Host slot is not an identity. A previous stop might already have
/// succeeded, but a missing epoch alone cannot prove that the slot is vacant.
pub(super) struct NativeTeardown {
    host: fl_host_proto::HostInstance,
    hosted_id: String,
    stream: Option<StreamId>,
    generation: Option<String>,
    pinned: Option<TeardownPresence>,
    agy_registry_anchor: Option<HostedRegistryAssignment>,
}

impl NativeTeardown {
    pub(super) fn verify_assignment<S: AgentRegistry>(
        store: &S,
        record: &HostedSessionRecord,
    ) -> Result<(), LifecycleError> {
        // Completed cleanup clears runtime_spawned, but a retry of that
        // hosted record still cannot retire a new assignment.
        if (record.hosted || record.runtime_spawned)
            && let Some(agent) = store.agent_by_name(&record.persona)?
            && agent.status == AgentStatus::Active
            && !Self::matches_assignment(record, &agent)
        {
            return Err(LifecycleError::Conflict(
                "the active assignment changed before native teardown".into(),
            ));
        }
        Ok(())
    }

    fn matches_assignment(record: &HostedSessionRecord, agent: &AgentRecord) -> bool {
        agent.project.eq_ignore_ascii_case(&record.project)
            && agent.role == agent_role_from_label(&record.role)
    }

    fn verify_agy_history_assignment<S: AgentRegistry>(
        store: &S,
        record: &HostedSessionRecord,
        anchor: Option<&HostedRegistryAssignment>,
    ) -> Result<(), LifecycleError> {
        Self::verify_anchored_assignment(store, record, anchor, || {
            LifecycleError::Conflict(
                "the active assignment changed after the Antigravity launch".into(),
            )
        })
    }

    pub(super) fn verify_anchored_assignment<S: AgentRegistry>(
        store: &S,
        record: &HostedSessionRecord,
        anchor: Option<&HostedRegistryAssignment>,
        replaced: impl Fn() -> LifecycleError,
    ) -> Result<(), LifecycleError> {
        let Some(agent) = store
            .agent_by_name(&record.persona)?
            .filter(|agent| agent.status == AgentStatus::Active)
        else {
            return Ok(());
        };
        if is_decommissioned(record) || !Self::matches_assignment(record, &agent) {
            return Err(replaced());
        }

        // The registry reuses agent IDs after retirement. Only the local journal
        // orders an imported event relative to launch. For a legacy launch with
        // no anchor, any relevant transition makes active ownership ambiguous.
        let events = if let Some(anchor) = anchor {
            let (sequence, expected) = anchor
                .last_event
                .as_ref()
                .filter(|_| anchor.agent_id.as_ref() == Some(&agent.id))
                .ok_or_else(&replaced)?;
            let mut events = store
                .registry_events_after(sequence.saturating_sub(1))?
                .into_iter();
            if !events
                .next()
                .is_some_and(|(actual, event)| actual == *sequence && event.event_id == *expected)
            {
                return Err(replaced());
            }
            events
        } else {
            store.registry_events_after(0)?.into_iter()
        };
        for (_, event) in events {
            let boundary = match event.kind {
                RegistryEventKind::AgentRetire { id } => {
                    id == agent.id
                        || store
                            .get_agent(&id)?
                            .is_some_and(|target| target.id == agent.id)
                }
                RegistryEventKind::AgentUpsert(observed) => {
                    if observed.id == agent.id
                        || observed.name_key.eq_ignore_ascii_case(&record.persona)
                    {
                        observed.id != agent.id
                            || observed.status != AgentStatus::Active
                            || !Self::matches_assignment(record, &observed)
                    } else {
                        // An imported Lead can displace a same-project Lead
                        // without a separate retirement event.
                        agent.role == AgentRole::Lead
                            && observed.status == AgentStatus::Active
                            && Self::matches_assignment(record, &observed)
                    }
                }
                _ => false,
            };
            if boundary {
                return Err(replaced());
            }
        }
        Ok(())
    }

    pub(super) fn preflight<S: StateStore + AgentRegistry>(
        store: &S,
        env: &LifecycleEnv<'_>,
        record: &mut HostedSessionRecord,
        runtime_owner_id: &str,
        all_hosted: &[HostedSessionRecord],
        shared: bool,
        selected: Option<&StreamId>,
    ) -> Result<Self, LifecycleError> {
        let owner = all_hosted
            .iter()
            .find(|r| r.session_id == runtime_owner_id)
            .unwrap_or(record);
        Self::verify_assignment(store, owner)?;
        let mut binding = owner.clone();
        let state = load_hosted_respawn_state(store, runtime_owner_id)?;
        if let Some(generation) = state.exit_evidence.prepared_generation(owner) {
            binding.hydration_generation = Some(generation.into());
            if runtime_owner_id == record.session_id {
                // This local copy also selects the original Wire registration and startup binding.
                record.hydration_generation = binding.hydration_generation.clone();
            }
        }
        let stream = state.exit_evidence.bound_stream(&binding).cloned();
        let unrelated_alias = runtime_owner_id != record.session_id
            && binding.vendor_session_id.as_deref().is_none_or(|id| {
                id != record.session_id && record.vendor_session_id.as_deref() != Some(id)
            });
        if shared
            || unrelated_alias
            || stream.as_ref() != selected
            || (record.runtime_spawned && stream.is_none())
        {
            return Err(LifecycleError::Conflict(format!(
                "cannot identify a unique Host launch for `{runtime_owner_id}`; inspect the session before teardown"
            )));
        }
        // An unmanaged native conversation may be retired only with a vacant
        // vendor slot. Its conversation ID never authorizes stopping a child.
        let slot_owner = format!("{}:{}", record.vendor, record.persona);
        let target = hosted_tmux_target(&record.vendor, &record.persona);
        let slot = exact_host_unit(&target, &slot_owner);
        if slot.is_none()
            || binding
                .host_session_id
                .as_deref()
                .is_some_and(|id| slot.as_ref().map(|s| s.as_str()) != Some(id))
            || stream.as_ref().is_some_and(|s| {
                slot_owner != runtime_owner_id || Some(&s.session) != slot.as_ref()
            })
        {
            return Err(LifecycleError::Conflict(
                "the Host launch belongs to a different session".into(),
            ));
        }
        let host = env.runtime.native_host_instance().ok_or_else(|| {
            LifecycleError::Conflict("cannot confirm native Host inventory; retry teardown".into())
        })?;
        let plan = NativeTeardown {
            host,
            hosted_id: slot_owner,
            stream,
            pinned: state.exit_evidence.pending_teardown(&binding).cloned(),
            agy_registry_anchor: state.exit_evidence.agy_registry_anchor(&binding).cloned(),
            generation: binding.hydration_generation,
        };
        plan.check(env.runtime)?;
        Ok(plan)
    }

    // The native ID alone may also be registered by an unrelated persona.
    // Use this same scope for verification, history capture and removal.
    pub(super) fn route_for_persona(
        record: &HostedSessionRecord,
        key: &str,
        entry: &RouteEntry,
    ) -> bool {
        key.eq_ignore_ascii_case(&record.persona)
            && entry.persona.eq_ignore_ascii_case(&record.persona)
            && entry.route.matches_hosted_vendor(&record.vendor)
    }

    fn agy_launch_without_conversation(record: &HostedSessionRecord) -> bool {
        record.vendor == ANTIGRAVITY_VENDOR_ID
            && record.hosted
            && record.session_id == format!("{}:{}", record.vendor, record.persona)
            && record.hydration_status != HydrationStatus::Confirmed
            && record.vendor_session_id.is_none()
            && record.tombstone_ids.is_empty()
    }

    pub(super) fn stopped_agy_launch(record: &HostedSessionRecord) -> bool {
        record.status.eq_ignore_ascii_case(STATUS_STOPPED)
            && Self::agy_launch_without_conversation(record)
    }

    fn unconfirmed_antigravity_launch<S: StateStore>(
        store: &S,
        record: &HostedSessionRecord,
    ) -> Result<bool, LifecycleError> {
        Ok(Self::agy_launch_without_conversation(record)
            && load_hydration_receipt(store, record)?
                .is_none_or(|receipt| !receipt_matches_record(&receipt, record)))
    }

    fn agy_process_is_live(record: &HostedSessionRecord) -> bool {
        record
            .pid
            .is_some_and(|pid| proc_alive_matching_start(pid, record.pid_start_time))
            || record
                .runtime_leader_pid
                .filter(|pid| Some(*pid) != record.pid)
                .is_some_and(|pid| proc_alive_matching_start(pid, None))
    }

    fn provisional_agy_route(record: &HostedSessionRecord, slot: &str, entry: &RouteEntry) -> bool {
        let VendorRoute::Agy {
            conversation_id,
            ls_pid,
            ls_address: None,
            csrf_token: None,
            ..
        } = &entry.route
        else {
            return false;
        };
        let id = conversation_id.trim();
        let same_registration = entry.hosted_id.as_deref() == Some(record.session_id.as_str())
            && record.hydration_generation.is_some()
            && entry.hydration_generation == record.hydration_generation;
        // Wire's passive Host discovery uses the terminal slot as a placeholder.
        // Older snapshots can carry the hosted key or an empty ID.
        (id.is_empty() || id == slot || id == record.session_id)
            && (same_registration
                || (!entry.explicit
                    && entry.hosted_id.is_none()
                    && entry.hydration_generation.is_none()))
            && entry.registered_hosted_native_id.is_none()
            && entry.external_rebind_from.is_none()
            && ls_pid.is_none_or(|pid| {
                !proc_alive_matching_start(pid, entry.pid_start_time)
                    && (record.pid.is_none() && record.runtime_leader_pid.is_none()
                        || Some(pid) == record.pid
                        || Some(pid) == record.runtime_leader_pid)
                    && (Some(pid) != record.pid
                        || entry.pid_start_time.is_none()
                        || record.pid_start_time.is_none()
                        || entry.pid_start_time == record.pid_start_time)
            })
    }

    fn route_names_persona(record: &HostedSessionRecord, key: &str, entry: &RouteEntry) -> bool {
        key.eq_ignore_ascii_case(&record.persona)
            || entry.persona.eq_ignore_ascii_case(&record.persona)
    }

    pub(super) fn has_passive_agy_route(record: &HostedSessionRecord, table: &RouteTable) -> bool {
        table.get(&record.persona).is_some_and(|entry| {
            !entry.explicit
                && Self::route_for_persona(record, &record.persona, entry)
                && matches!(entry.route, VendorRoute::Agy { .. })
        })
    }

    fn unambiguous_provisional_agy_routes(
        record: &HostedSessionRecord,
        slot: &str,
        files: &[LockedRouteFile],
    ) -> bool {
        files
            .iter()
            .flat_map(|file| &file.table.entries)
            .filter(|(key, entry)| {
                Self::route_names_persona(record, key, entry)
                    && entry.route.matches_hosted_vendor(&record.vendor)
            })
            .all(|(key, entry)| {
                Self::route_for_persona(record, key, entry)
                    && Self::provisional_agy_route(record, slot, entry)
            })
    }

    pub(super) fn unconfirmed_agy_history<S: StateStore>(
        &self,
        store: &S,
        record: &HostedSessionRecord,
    ) -> Result<bool, LifecycleError> {
        let completed = is_decommissioned(record)
            && !record.runtime_spawned
            && record.hydration_generation.is_none()
            && self.stream.is_none();
        Ok(
            (record.status.eq_ignore_ascii_case(STATUS_STOPPED) || completed)
                && self.pinned.is_none()
                && Self::unconfirmed_antigravity_launch(store, record)?,
        )
    }

    pub(super) fn verify_agy_history_routes(
        &self,
        record: &HostedSessionRecord,
        files: &[LockedRouteFile],
        persona_still_running: bool,
    ) -> Result<(), LifecycleError> {
        let target = hosted_tmux_target(&record.vendor, &record.persona);
        let slot = exact_host_unit(&target, &self.hosted_id);
        let competing_vendor = !persona_still_running
            && files
                .iter()
                .flat_map(|file| &file.table.entries)
                .any(|(key, entry)| {
                    Self::route_names_persona(record, key, entry)
                        && !entry.route.matches_hosted_vendor(&record.vendor)
                });
        if competing_vendor
            || !slot.is_some_and(|slot| {
                Self::unambiguous_provisional_agy_routes(record, slot.as_str(), files)
            })
        {
            return Err(LifecycleError::Conflict(
                "cannot confirm the selected native conversation; keep its route and retry teardown".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn verify_agy_history_vacant<S: AgentRegistry>(
        &self,
        store: &S,
        runtime: &dyn SessionRuntime,
        record: &HostedSessionRecord,
    ) -> Result<(), LifecycleError> {
        if Self::agy_process_is_live(record) {
            return Err(LifecycleError::Conflict(
                "the selected native launch still has a live process; retry teardown".into(),
            ));
        }
        runtime.stop_transfer_stream(Some(&self.host), None, &self.hosted_id)?;
        Self::verify_agy_history_assignment(store, record, self.agy_registry_anchor.as_ref())
    }

    /// Remove a discovery placeholder only after the bound launch vacates
    /// the whole Host slot. The route files could already name a successor.
    pub(super) fn release_dead_agy_route<S: StateStore + AgentRegistry>(
        store: &S,
        env: &LifecycleEnv<'_>,
        record: &HostedSessionRecord,
        evidence: &HostedExitIncident,
    ) -> Result<(), LifecycleError> {
        if !env.runtime.separate_vendor_units()
            || !Self::unconfirmed_antigravity_launch(store, record)?
            || Self::agy_process_is_live(record)
            || evidence.pending_teardown(record).is_some()
        {
            return Ok(());
        }
        let target = hosted_tmux_target(&record.vendor, &record.persona);
        let Some(stream) = evidence.bound_stream(record).filter(|stream| {
            exact_host_unit(&target, &record.session_id).as_ref() == Some(&stream.session)
                && record
                    .host_session_id
                    .as_deref()
                    .is_none_or(|id| id == stream.session.as_str())
        }) else {
            return Ok(());
        };
        if !runtime_sharers(store, env.runtime, record)?.is_empty() {
            return Ok(());
        }
        edit_saved_routes(env.route_files(), |files| {
            if !files
                .iter()
                .any(|file| Self::has_passive_agy_route(record, &file.table))
                || !Self::unambiguous_provisional_agy_routes(record, stream.session.as_str(), files)
            {
                return Ok(());
            }
            env.runtime
                .stop_transfer_stream(Some(&stream.host), None, &record.session_id)?;
            Self::verify_agy_history_assignment(
                store,
                record,
                evidence.agy_registry_anchor(record),
            )?;
            for file in files {
                let before = file.table.entries.len();
                file.table.entries.retain(|key, entry| {
                    let owned_placeholder = !entry.explicit
                        && Self::route_for_persona(record, key, entry)
                        && Self::provisional_agy_route(record, stream.session.as_str(), entry);
                    !owned_placeholder
                });
                file.changed = before != file.table.entries.len();
            }
            Ok(())
        })
    }

    // While another conversation keeps the persona, only this exact registration
    // can identify a launch whose native ID has not yet reached the hosted record.
    pub(super) fn owns_registration(&self, persona: &str, entry: &RouteEntry) -> bool {
        self.stream.is_some()
            && entry
                .registered_hosted_launch(persona)
                .is_some_and(|(owner, generation)| {
                    owner == self.hosted_id && Some(generation) == self.generation.as_deref()
                })
    }

    fn leader(&self, runtime: &dyn SessionRuntime, record: &HostedSessionRecord) -> Option<u32> {
        let unit = runtime.unit(record.tmux_target.as_deref()?);
        runtime.resume_leader_pid(unit, &self.hosted_id, Some(self.stream.as_ref()?))
    }

    /// A passive route is only a candidate. The live, generation-bound Host
    /// leader must independently own this single conversation before cleanup.
    fn pending_presence(
        &self,
        env: &LifecycleEnv<'_>,
        record: &HostedSessionRecord,
        all_hosted: &[HostedSessionRecord],
        entry: &RouteEntry,
    ) -> Option<TeardownPresence> {
        let VendorRoute::Agy {
            conversation_id,
            ls_pid,
            ..
        } = &entry.route
        else {
            return None;
        };
        let (pid, birth) = record.pid.zip(record.pid_start_time)?;
        if !record.runtime_spawned
            || record.session_id != self.hosted_id
            || (record.vendor_session_id.is_some() && self.pinned.is_none())
            || !is_valid_hydration_generation(self.generation.as_deref()?)
            || entry.explicit
            || entry.registered_hosted_native_id.is_some()
            || entry.external_rebind_from.is_some()
            || !session_history::native_uuid(conversation_id)
            || ls_pid.is_some_and(|claimed| claimed != pid)
            || entry.pid_start_time.is_some_and(|claimed| claimed != birth)
            || record
                .runtime_leader_pid
                .is_some_and(|leader| leader != pid)
            || self.leader(env.runtime, record) != Some(pid)
            || all_hosted.iter().any(|other| {
                other.session_id != record.session_id
                    && !is_decommissioned(other)
                    && (record_native_id(other) == Some(conversation_id)
                        || other.pid.zip(other.pid_start_time) == Some((pid, birth)))
            })
        {
            return None;
        }
        let home = env
            .home_override
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))?;
        TeardownPresence::capture(&home, conversation_id, pid, birth)
    }

    /// The launch write can survive a crash before the pending record write.
    /// Its ID still identifies the archive when the slot is already empty.
    pub(super) fn pinned_id(&self) -> Option<&str> {
        self.pinned.as_ref().map(TeardownPresence::conversation_id)
    }

    pub(super) fn verify_routes(
        &self,
        env: &LifecycleEnv<'_>,
        record: &HostedSessionRecord,
        all_hosted: &[HostedSessionRecord],
        files: &[LockedRouteFile],
        route_ids: &[&str],
    ) -> Result<Option<TeardownPresence>, LifecycleError> {
        let entries = || files.iter().flat_map(|file| &file.table.entries);
        let mut conversation = record_native_id(record);
        let mut presence = None;
        let changed = || {
            LifecycleError::Conflict(
                "the saved route belongs to a different launch; keep it and retry teardown".into(),
            )
        };
        // The pending record can already carry the inferred ID even if Host
        // refused its stop. Only a vacant slot can dispense with the original lock.
        let retry_live = if let Some(saved) = &self.pinned {
            if conversation.is_some_and(|id| id != saved.conversation_id()) {
                return Err(changed());
            }
            conversation = Some(saved.conversation_id());
            self.check(env.runtime)?
        } else {
            false
        };
        for (key, entry) in entries() {
            if !Self::route_for_persona(record, key, entry) {
                continue;
            }
            let owner_changed = entry
                .hosted_id
                .as_deref()
                .is_some_and(|id| id != self.hosted_id)
                || entry
                    .hydration_generation
                    .as_deref()
                    .is_some_and(|generation| Some(generation) != self.generation.as_deref());
            let route_id = entry.route.session_identity().map(|(_, id)| id);
            let conversation_changed = conversation
                .zip(route_id)
                .is_some_and(|(expected, actual)| expected != actual);
            conversation = conversation.or(route_id);
            let unbound_route = self.stream.is_some()
                && record_native_id(record).is_none()
                && route_id.is_some()
                && !self.owns_registration(&record.persona, entry);
            if owner_changed || conversation_changed {
                return Err(changed());
            }
            if retry_live || (unbound_route && self.pinned.is_none()) {
                let proof = self
                    .pending_presence(env, record, all_hosted, entry)
                    .ok_or_else(changed)?;
                if presence.as_ref().is_some_and(|previous| previous != &proof) {
                    return Err(changed());
                }
                presence = Some(proof);
            }
        }
        if retry_live && presence != self.pinned {
            return Err(changed());
        }
        // Both Hub and Wire tombstones apply to a native ID across all personas.
        // Leaving a foreign row in the file would still hide it on the next scan.
        if entries().any(|(key, entry)| {
            !Self::route_for_persona(record, key, entry)
                && entry.route.session_identity().is_some_and(|(_, id)| {
                    is_native_session_id(id)
                        && (Some(id) == conversation
                            || route_ids
                                .iter()
                                .any(|alias| entry.route.matches_session_id(alias)))
                })
        }) {
            return Err(LifecycleError::Conflict(
                "another route shares the selected conversation; keep both routes and retry teardown".into()
            ));
        }
        Ok(presence)
    }

    fn check(&self, runtime: &dyn SessionRuntime) -> Result<bool, LifecycleError> {
        let refusal = || {
            LifecycleError::Conflict(format!(
                "cannot confirm the exact Host launch for `{}`; inspect the session and retry teardown",
                self.hosted_id
            ))
        };
        if self.stream.as_ref().is_some_and(|s| s.host != self.host) {
            return Err(refusal());
        }
        if runtime
            .stop_transfer_stream(Some(&self.host), None, &self.hosted_id)
            .is_ok()
        {
            return Ok(false);
        }
        let stream = self.stream.as_ref().ok_or_else(refusal)?;
        if !runtime.owns_writable_host_stream(stream, &self.hosted_id) {
            return Err(refusal());
        }
        Ok(true)
    }

    pub(super) fn stop<S: StateStore + AgentRegistry>(
        &self,
        runtime: &dyn SessionRuntime,
        store: &S,
        owner: &HostedSessionRecord,
        native_id: Option<&str>,
        presence: Option<&TeardownPresence>,
        by: &str,
    ) -> Result<bool, LifecycleError> {
        let running = self.check(runtime)?;
        let recheck = || {
            if (running && self.pinned.is_some() && self.pinned.as_ref() != presence)
                || presence.is_some_and(|proof| {
                    !running
                        || Some(proof.conversation_id()) != native_id
                        || !proof.is_current(self.leader(runtime, owner))
                })
            {
                return Err(LifecycleError::Conflict(
                    "the pending conversation changed before teardown; keep its route and retry"
                        .into(),
                ));
            }
            Ok(())
        };
        recheck()?;
        // Save the inference on the launch before copying the ID into the
        // decommissioning record. A partial write must never upgrade its authority.
        if let Some(proof) = presence
            && self.pinned.is_none()
        {
            let mut state = load_hosted_respawn_state(store, &owner.session_id)?;
            state.exit_evidence.pin_teardown(
                self.stream.as_ref().expect("verified writable stream"),
                self.generation.as_deref().expect("verified generation"),
                proof,
            )?;
            save_hosted_respawn_state(store, &owner.session_id, &state, by)?;
        }
        // A timeout can arrive after Host accepted the stop. Keep the exact binding
        // and inhibit automatic restart until an operator can retry cleanup.
        if !is_decommissioned(owner) {
            let mut pending = owner.clone();
            pending.status = STATUS_DECOMMISSIONING.into();
            if let Some(id) = native_id {
                pending.vendor_session_id = Some(id.into());
            }
            if pending.status != owner.status
                || pending.vendor_session_id != owner.vendor_session_id
            {
                pending.updated_at_ms = now_ms();
                persist_hosted_session(store, &pending, by)?;
            }
        }
        Self::verify_assignment(store, owner)?;
        if !running {
            // Revalidate after the durable write, while registration is still locked.
            runtime.stop_transfer_stream(Some(&self.host), None, &self.hosted_id)?;
            return Ok(false);
        }
        recheck()?;
        let stream = self.stream.as_ref().expect("verified writable stream");
        runtime.stop_transfer_stream(Some(&stream.host), Some(stream), &self.hosted_id)?;
        // An earlier epoch can disappear while its successor takes the slot.
        runtime.stop_transfer_stream(Some(&stream.host), None, &self.hosted_id)?;
        Self::verify_assignment(store, owner)?;
        Ok(true)
    }
}
