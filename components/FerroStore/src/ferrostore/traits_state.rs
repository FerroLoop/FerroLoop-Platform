//! Agent registry and state store.

use std::collections::{BTreeMap, BTreeSet};

use super::FerroStore;
use super::doc::{
    self, AGENT_BY_NAME, AGENT_EVENT_IDS, AGENT_EVENTS, AGENTS, AREAS, NEXT_AGENT_EVENT,
    NEXT_STATE_REV, STATE_CONFLICTS, STATE_ENTRIES, STATE_KEYS, STATE_REVISION_IDS,
    STATE_REVISIONS, STATE_SYNC_CURSORS,
};
use crate::state::{
    RegistryImportMode, StateAccess, StateImportChecks, canonical_entry, canonical_scope,
    check_live_key, check_memory_target, check_retained_key, checked_state_entry, find_state_key,
    registry_event_format, retire_memory_if_current, revision_key,
};
use crate::{FORMAT_WITH_AREA_DELETE, FORMAT_WITH_STATE, decode, mint};
use fl_core::agent::{
    AgentRecord, AgentRegistrationPolicy, AgentRole, AgentStatus, AreaRecord, RegisterAgentArgs,
    RegistryEvent, RegistryEventKind, validate_agent_identity,
};
use fl_core::at::At;
use fl_core::authority::{DIRECTOR_SETTING_SLUG, director_setting_from_entry};
use fl_core::ids::{AgentId, Kind, RevisionId, StateId};
use fl_core::iri::Iri;
use fl_core::state::{
    MemoryLifecycle, MergeMode, RuntimeEntry, SensitivityPatch, StateConcern, StateConflict,
    StateEntry, StatePayload, StateRevision, StateScope, StateSyncCursor, UpsertStateArgs,
    compute_append_merge, compute_last_writer_merge, is_ancestor_in_dag,
    lowest_common_ancestor_in_dag, sorted_parents, validate_slug,
};
use fl_core::store::{
    AgentRegistry, RegistryImportDeferrals, RegistryImportReport, StateStore, StoreError,
    check_state_revision_relocation_source,
};

fn append_registry_event(txn: &mut super::Txn, ev: &RegistryEvent) -> Result<u64, StoreError> {
    let seq = doc::bump_meta(txn, NEXT_AGENT_EVENT)?;
    doc::put_json(txn, AGENT_EVENTS, &doc::key_u64(seq), ev)?;
    doc::put_json(txn, AGENT_EVENT_IDS, ev.event_id.as_str(), &seq)?;
    Ok(seq)
}

fn append_state_revision(
    txn: &mut super::Txn,
    rev: &StateRevision,
    importing: bool,
) -> Result<u64, StoreError> {
    let seq = doc::bump_meta(txn, NEXT_STATE_REV)?;
    let key = doc::key_u64(seq);
    // The import's history filter can omit an unrelated row at this slot.
    // Reading the slot also detects a concurrent raw put at commit.
    if importing && txn.get(STATE_REVISIONS, &key).is_some() {
        return Err(StoreError::InvalidState(format!(
            "State revision sequence `{seq}` is already occupied"
        )));
    }
    doc::put_json(txn, STATE_REVISIONS, &key, rev)?;
    doc::put_json(txn, STATE_REVISION_IDS, rev.revision_id.as_str(), &seq)?;
    Ok(seq)
}

fn state_index(
    txn: &super::Txn,
    scope: &StateScope,
    concern: StateConcern,
    slug: &str,
    access: StateAccess<'_>,
) -> Result<Option<(String, Iri)>, StoreError> {
    let indexed = find_state_key(
        scope,
        concern,
        slug,
        access,
        |key| {
            let (wire, kind, name) = key.parts();
            doc::get_json::<String>(txn, STATE_KEYS, &doc::triple(wire, kind, name))?
                .map(|id| Iri::parse(&id).map_err(decode))
                .transpose()
        },
        |_, visit| {
            txn.visit(STATE_KEYS, |key, _| {
                if let Some((wire, rest)) = doc::split_pair(key)
                    && let Some((kind, name)) = doc::split_pair(rest)
                    && kind == concern.as_wire()
                {
                    visit(wire, name);
                }
            });
            Ok(())
        },
    )?;
    Ok(indexed.map(|(key, id)| {
        let (wire, kind, name) = key.parts();
        (doc::triple(wire, kind, name), id)
    }))
}

fn put_state_key(
    txn: &mut super::Txn,
    key: &str,
    previous: Option<&str>,
    id: &StateId,
) -> Result<(), StoreError> {
    if let Some(old) = previous.filter(|old| *old != key) {
        txn.delete(STATE_KEYS, old);
    }
    doc::put_json(txn, STATE_KEYS, key, &id.as_str())
}

// Include revisions logged before the live ID was relocated.
fn state_history_ids(txn: &super::Txn, entry_id: &StateId) -> BTreeSet<String> {
    let mut ids = BTreeSet::from([entry_id.as_str().to_owned()]);
    txn.visit(doc::ALIASES, |id, target| {
        if target.as_str() == Some(entry_id.as_str()) {
            ids.insert(id.to_owned());
        }
    });
    ids
}

fn state_import_history(
    txn: &super::Txn,
    entry_id: &StateId,
    through: u64,
) -> Result<Vec<StateRevision>, StoreError> {
    let ids = state_history_ids(txn, entry_id);
    Ok(doc::import_state_history(txn, ids, through)?
        .into_iter()
        .map(|(_, rev)| rev)
        .collect())
}

fn stored_revision(
    txn: &super::Txn,
    rev_id: &RevisionId,
) -> Result<Option<StateRevision>, StoreError> {
    let Some(seq) = doc::get_json::<u64>(txn, STATE_REVISION_IDS, rev_id.as_str())? else {
        return Ok(None);
    };
    let rev = doc::get_json(txn, STATE_REVISIONS, &doc::key_u64(seq))?
        .ok_or_else(|| decode("state_revision_ids points to missing sequence"))?;
    Ok(Some(rev))
}

fn revision_at(txn: &super::Txn, rev_id: &RevisionId) -> Result<StateRevision, StoreError> {
    stored_revision(txn, rev_id)?
        .ok_or_else(|| StoreError::InvalidState(format!("unknown revision `{rev_id}`")))
}

fn apply_imported_state_revision(
    txn: &mut super::Txn,
    label: &str,
    rev: StateRevision,
    merge_at: At,
    checks: &mut StateImportChecks,
) -> Result<(), StoreError> {
    rev.payload
        .validate(&rev.entry_id)
        .map_err(|err| StoreError::InvalidState(err.to_string()))?;

    for parent in &rev.parent_revisions {
        if doc::get_json::<u64>(txn, STATE_REVISION_IDS, parent.as_str())?.is_none() {
            return Err(StoreError::InvalidState(format!(
                "revision `{}` references unknown parent `{}`",
                rev.revision_id, parent
            )));
        }
    }

    let resolved_entry_id = StateId(doc::resolve_if_kind(
        txn,
        label,
        rev.entry_id.iri(),
        Kind::State,
    )?);
    let key_rev = revision_key(&rev)?;
    let mut existing_entry =
        doc::get_json::<StateEntry>(txn, STATE_ENTRIES, resolved_entry_id.as_str())?;
    if existing_entry.is_none() && txn.get(doc::IDS, resolved_entry_id.as_str()).is_some() {
        check_retained_key(
            &key_rev,
            &state_import_history(txn, &resolved_entry_id, u64::MAX)?,
        )?;
    }
    if let Some(existing) = &mut existing_entry
        && check_live_key(&key_rev, existing)?
    {
        doc::put_json(txn, STATE_ENTRIES, resolved_entry_id.as_str(), existing)?;
    }

    let scope_wire = rev.scope.as_wire();
    let concern_wire = rev.concern.as_wire();
    let slug = key_rev.slug.clone();
    let key = doc::triple(&scope_wire, concern_wire, &slug);

    if let Some((physical, indexed_id)) =
        state_index(txn, &rev.scope, rev.concern, &slug, StateAccess::Write)?
    {
        let existing_id = StateId(indexed_id);
        let primary = doc::resolve_if_kind(txn, label, existing_id.iri(), Kind::State)?;
        if &primary == resolved_entry_id.iri() {
            existing_entry = Some(checked_state_entry(
                existing_id.0.clone(),
                (primary, Kind::State),
                (&rev.scope, rev.concern, &slug),
                |_| Ok(existing_entry),
            )?);
        } else {
            let mut local_entry = check_state_revision_relocation_source(
                &key_rev,
                &existing_id,
                &primary,
                doc::get_json(txn, STATE_ENTRIES, existing_id.as_str())?.map(canonical_entry),
            )?;
            doc::alias_unpublished(txn, Kind::State, existing_id.iri(), resolved_entry_id.iri())?;
            txn.delete(STATE_ENTRIES, existing_id.as_str());
            local_entry.id = resolved_entry_id.clone();
            checks.resolve_pending_target(&local_entry, |id| doc::resolve_iri(txn, label, id))?;
            if let Some(mut conflict) =
                doc::take_json::<StateConflict>(txn, STATE_CONFLICTS, existing_id.as_str())?
            {
                conflict.entry_id = resolved_entry_id.clone();
                doc::put_json(txn, STATE_CONFLICTS, resolved_entry_id.as_str(), &conflict)?;
            }
            doc::put_json(txn, STATE_ENTRIES, resolved_entry_id.as_str(), &local_entry)?;
            existing_entry = Some(local_entry);
        }
        if physical != key || existing_id != resolved_entry_id {
            put_state_key(txn, &key, Some(&physical), &resolved_entry_id)?;
        }
    }

    check_memory_target(&resolved_entry_id, &rev.payload, Some(checks), |id| {
        let primary = doc::resolve_iri(txn, label, id)?;
        doc::get_json(txn, STATE_ENTRIES, primary.as_str())
    })?;
    doc::index_imported(txn, Kind::State, resolved_entry_id.iri())?;
    // Resolve aliases for the live state and keep the wire revision intact.
    append_state_revision(txn, &rev, true)?;

    let Some(existing) = existing_entry else {
        let entry = StateEntry {
            id: resolved_entry_id.clone(),
            scope: rev.scope,
            concern: rev.concern,
            slug,
            sensitive: rev.sensitive,
            ever_sensitive: rev.ever_sensitive || rev.sensitive,
            payload: rev.payload,
            head_revision: rev.revision_id,
            updated_at: rev.at,
            by: rev.by,
        };
        doc::put_json(txn, STATE_ENTRIES, resolved_entry_id.as_str(), &entry)?;
        put_state_key(txn, &key, None, &resolved_entry_id)?;
        return Ok(());
    };

    let dag: BTreeMap<_, _> = state_import_history(txn, &resolved_entry_id, u64::MAX)?
        .into_iter()
        .map(|r| (r.revision_id.clone(), r))
        .collect();
    let local_head = existing.head_revision.clone();
    let remote_head = rev.revision_id.clone();

    if is_ancestor_in_dag(&local_head, &remote_head, &dag) {
        let updated = StateEntry {
            id: resolved_entry_id.clone(),
            scope: existing.scope,
            concern: existing.concern,
            slug: existing.slug,
            sensitive: rev.sensitive,
            ever_sensitive: existing.ever_sensitive || rev.ever_sensitive || rev.sensitive,
            payload: rev.payload,
            head_revision: remote_head.clone(),
            updated_at: rev.at,
            by: rev.by,
        };
        doc::put_json(txn, STATE_ENTRIES, resolved_entry_id.as_str(), &updated)?;
        if let Some(conflict) =
            doc::get_json::<StateConflict>(txn, STATE_CONFLICTS, resolved_entry_id.as_str())?
            && is_ancestor_in_dag(&conflict.local_head, &remote_head, &dag)
            && is_ancestor_in_dag(&conflict.remote_head, &remote_head, &dag)
        {
            txn.delete(STATE_CONFLICTS, resolved_entry_id.as_str());
        }
        return Ok(());
    }

    if is_ancestor_in_dag(&remote_head, &local_head, &dag) {
        return Ok(());
    }

    let local_rev = dag.get(&local_head).cloned().ok_or_else(|| {
        StoreError::InvalidState(format!("missing local head revision `{local_head}`"))
    })?;
    let base_rev = lowest_common_ancestor_in_dag(&local_head, &remote_head, &dag)
        .and_then(|id| dag.get(&id).cloned());

    let auto_merged = match (&local_rev.payload, &rev.payload) {
        (StatePayload::Runtime(local_rt), StatePayload::Runtime(remote_rt))
            if local_rt.merge_mode == remote_rt.merge_mode =>
        {
            match local_rt.merge_mode {
                MergeMode::Conflict => None,
                MergeMode::Append => {
                    let base_arr = match base_rev.as_ref().map(|base| &base.payload) {
                        Some(StatePayload::Runtime(base_rt)) => base_rt.value.as_array().cloned(),
                        _ => Some(Vec::new()),
                    };
                    match (
                        base_arr,
                        local_rt.value.as_array(),
                        remote_rt.value.as_array(),
                    ) {
                        (Some(base), Some(local), Some(remote)) => {
                            Some(StatePayload::Runtime(RuntimeEntry {
                                value: serde_json::Value::Array(compute_append_merge(
                                    base, local, remote,
                                )),
                                merge_mode: MergeMode::Append,
                            }))
                        }
                        _ => None,
                    }
                }
                MergeMode::LastWriter => {
                    Some(compute_last_writer_merge(&local_rev, &rev).payload.clone())
                }
            }
        }
        _ => None,
    };

    if let Some(merged_payload) = auto_merged {
        let merge_rev_id = RevisionId(mint()?);
        let sensitive = local_rev.sensitive || rev.sensitive;
        let ever_sensitive =
            existing.ever_sensitive || local_rev.ever_sensitive || rev.ever_sensitive || sensitive;
        let merge_rev = StateRevision {
            revision_id: merge_rev_id.clone(),
            entry_id: resolved_entry_id.clone(),
            parent_revisions: sorted_parents(local_head, remote_head),
            scope: existing.scope.clone(),
            concern: existing.concern,
            slug: existing.slug.clone(),
            sensitive,
            ever_sensitive,
            payload: merged_payload.clone(),
            at: merge_at.clone(),
            by: "fl".to_string(),
        };
        append_state_revision(txn, &merge_rev, true)?;
        let updated = StateEntry {
            id: resolved_entry_id.clone(),
            scope: existing.scope,
            concern: existing.concern,
            slug: existing.slug,
            sensitive,
            ever_sensitive,
            payload: merged_payload,
            head_revision: merge_rev_id,
            updated_at: merge_at,
            by: "fl".to_string(),
        };
        doc::put_json(txn, STATE_ENTRIES, resolved_entry_id.as_str(), &updated)?;
        return Ok(());
    }

    let conflict = StateConflict {
        entry_id: resolved_entry_id.clone(),
        local_head,
        remote_head,
        detected_at: merge_at,
    };
    doc::put_json(txn, STATE_CONFLICTS, resolved_entry_id.as_str(), &conflict)?;
    Ok(())
}

impl AgentRegistry for FerroStore {
    fn upsert_area(&self, area: AreaRecord) -> Result<AreaRecord, StoreError> {
        let normalized = area
            .normalized()
            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
        self.with_write(|txn| {
            let ev = RegistryEvent {
                event_id: mint()?,
                at: normalized.updated_at.clone(),
                by: normalized.by.clone(),
                kind: RegistryEventKind::AreaUpsert(normalized.clone()),
            };
            doc::raise_format(txn, registry_event_format(&ev))?;
            doc::put_json(txn, AREAS, &normalized.area_key, &normalized)?;
            append_registry_event(txn, &ev)?;
            Ok(normalized.clone())
        })
    }

    fn get_area(&self, area_key: &str) -> Result<Option<AreaRecord>, StoreError> {
        let key =
            validate_slug(area_key).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        self.with_read(|txn| doc::get_json(txn, AREAS, &key))
    }

    fn list_areas(&self) -> Result<Vec<AreaRecord>, StoreError> {
        self.with_read(|txn| {
            let mut out: Vec<AreaRecord> = doc::scan_json(txn, AREAS)?;
            out.sort_by(|a, b| a.area_key.cmp(&b.area_key));
            Ok(out)
        })
    }

    fn delete_area(&self, area_key: &str, at: At, by: &str) -> Result<bool, StoreError> {
        let key =
            validate_slug(area_key).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        self.with_write(|txn| {
            if doc::get_json::<AreaRecord>(txn, AREAS, &key)?.is_none() {
                return Ok(false);
            }
            doc::raise_format(txn, FORMAT_WITH_AREA_DELETE)?;
            txn.delete(AREAS, &key);
            let ev = RegistryEvent {
                event_id: mint()?,
                at: at.clone(),
                by: by.to_owned(),
                kind: RegistryEventKind::AreaDelete {
                    area_key: key.clone(),
                },
            };
            append_registry_event(txn, &ev)?;
            Ok(true)
        })
    }

    fn register_agent(&self, args: RegisterAgentArgs) -> Result<AgentRecord, StoreError> {
        self.register_agent_with_policy(args, AgentRegistrationPolicy::Trusted)
    }

    fn register_agent_with_policy(
        &self,
        args: RegisterAgentArgs,
        policy: AgentRegistrationPolicy,
    ) -> Result<AgentRecord, StoreError> {
        let (name_key, display_name, email) =
            validate_agent_identity(&args.display_name, args.email.as_deref())
                .map_err(StoreError::InvalidState)?;
        let project = validate_slug(&args.project)
            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
        let mut extra_areas = Vec::with_capacity(args.extra_areas.len());
        for area in &args.extra_areas {
            extra_areas.push(
                validate_slug(area).map_err(|err| StoreError::InvalidState(err.to_string()))?,
            );
        }
        extra_areas.sort();
        extra_areas.dedup();

        self.with_write(|txn| {
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            let existing_by_name = match doc::get_json::<String>(txn, AGENT_BY_NAME, &name_key)? {
                Some(id_str) => doc::get_json::<AgentRecord>(txn, AGENTS, &id_str)?,
                None => None,
            };
            policy.check(&args, existing_by_name.as_ref())?;

            let mut pending_area_events = Vec::new();
            for area_key in std::iter::once(&project).chain(extra_areas.iter()) {
                if doc::get_json::<AreaRecord>(txn, AREAS, area_key)?.is_some() {
                    continue;
                }
                if !args.create_area {
                    return Err(StoreError::NoSuchArea(area_key.clone()));
                }
                let area = AreaRecord {
                    area_key: area_key.clone(),
                    name: area_key.clone(),
                    path: None,
                    parent: None,
                    purpose: format!("Registered area {area_key}"),
                    updated_at: args.at.clone(),
                    by: args.by.clone(),
                };
                doc::put_json(txn, AREAS, area_key, &area)?;
                pending_area_events.push(RegistryEvent {
                    event_id: mint()?,
                    at: args.at.clone(),
                    by: args.by.clone(),
                    kind: RegistryEventKind::AreaUpsert(area),
                });
            }
            for ev in &pending_area_events {
                append_registry_event(txn, ev)?;
            }

            if let Some(ref existing) = existing_by_name
                && !args.replace
            {
                return Err(StoreError::AgentCollision {
                    name_key: name_key.clone(),
                    existing_id: existing.id.clone(),
                    status: existing.status,
                });
            }

            if args.role == AgentRole::Lead {
                let conflicting = doc::scan_json::<AgentRecord>(txn, AGENTS)?
                    .into_iter()
                    .find(|agent| {
                        agent.status == AgentStatus::Active
                            && agent.project == project
                            && agent.role == AgentRole::Lead
                            && agent.name_key != name_key
                    });
                if let Some(mut lead) = conflicting {
                    if !args.replace {
                        return Err(StoreError::LeadTaken {
                            project: project.clone(),
                            lead_name: lead.display_name,
                            lead_id: lead.id,
                        });
                    }
                    lead.status = AgentStatus::Retired;
                    lead.updated_at = args.at.clone();
                    lead.by = args.by.clone();
                    doc::put_json(txn, AGENTS, lead.id.as_str(), &lead)?;
                    let retire_ev = RegistryEvent {
                        event_id: mint()?,
                        at: args.at.clone(),
                        by: args.by.clone(),
                        kind: RegistryEventKind::AgentRetire { id: lead.id },
                    };
                    append_registry_event(txn, &retire_ev)?;
                }
            }

            let agent_id = match existing_by_name {
                Some(existing) => existing.id,
                None => {
                    let iri = mint()?;
                    doc::index_new(txn, &iri, Kind::Agent)?;
                    AgentId(iri)
                }
            };
            let record = AgentRecord {
                id: agent_id.clone(),
                name_key: name_key.clone(),
                display_name: display_name.clone(),
                email: email.clone(),
                project: project.clone(),
                role: args.role.clone(),
                extra_areas: extra_areas.clone(),
                status: AgentStatus::Active,
                updated_at: args.at.clone(),
                by: args.by.clone(),
            };
            doc::put_json(txn, AGENT_BY_NAME, &name_key, &agent_id.as_str())?;
            doc::put_json(txn, AGENTS, agent_id.as_str(), &record)?;
            let ev = RegistryEvent {
                event_id: mint()?,
                at: args.at.clone(),
                by: args.by.clone(),
                kind: RegistryEventKind::AgentUpsert(record.clone()),
            };
            append_registry_event(txn, &ev)?;
            Ok(record)
        })
    }

    fn retire_agent(&self, id: &AgentId, at: At, by: &str) -> Result<AgentRecord, StoreError> {
        self.retire_agent_with_policy(id, at, by, AgentRegistrationPolicy::Trusted)
    }

    fn retire_agent_with_policy(
        &self,
        id: &AgentId,
        at: At,
        by: &str,
        policy: AgentRegistrationPolicy,
    ) -> Result<AgentRecord, StoreError> {
        let id = id.clone();
        let at = at.clone();
        let by = by.to_string();
        self.with_write(|txn| {
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            let (resolved_iri, kind) = doc::locate(txn, &self.label, id.iri())?;
            if kind != Kind::Agent {
                return Err(StoreError::WrongKind {
                    id: id.iri().clone(),
                    expected: Kind::Agent,
                    found: kind,
                });
            }
            let resolved = AgentId(resolved_iri);
            let Some(mut rec) = doc::get_json::<AgentRecord>(txn, AGENTS, resolved.as_str())?
            else {
                return Err(StoreError::NoSuchAgent(resolved.to_string()));
            };
            policy.check_retirement(&rec)?;
            rec.status = AgentStatus::Retired;
            rec.updated_at = at.clone();
            rec.by = by.trim().to_string();
            doc::put_json(txn, AGENTS, resolved.as_str(), &rec)?;
            let ev = RegistryEvent {
                event_id: mint()?,
                at: at.clone(),
                by: rec.by.clone(),
                kind: RegistryEventKind::AgentRetire { id: resolved },
            };
            append_registry_event(txn, &ev)?;
            Ok(rec)
        })
    }

    fn get_agent(&self, id: &AgentId) -> Result<Option<AgentRecord>, StoreError> {
        let id = id.clone();
        self.with_read(|txn| {
            let (target, kind) = doc::locate(txn, &self.label, id.iri())?;
            if kind != Kind::Agent {
                return Ok(None);
            }
            doc::get_json(txn, AGENTS, target.as_str())
        })
    }

    fn agent_by_name(&self, name: &str) -> Result<Option<AgentRecord>, StoreError> {
        let key = validate_slug(name).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        self.with_read(|txn| {
            let Some(id_str) = doc::get_json::<String>(txn, AGENT_BY_NAME, &key)? else {
                return Ok(None);
            };
            let id_iri = Iri::parse(&id_str).map_err(decode)?;
            let (target, kind) = doc::locate(txn, &self.label, &id_iri)?;
            if kind != Kind::Agent {
                return Ok(None);
            }
            doc::get_json(txn, AGENTS, target.as_str())
        })
    }

    fn list_agents(
        &self,
        project: Option<&str>,
        include_retired: bool,
    ) -> Result<Vec<AgentRecord>, StoreError> {
        let project_filter = match project {
            Some(project) => Some(
                validate_slug(project).map_err(|err| StoreError::InvalidState(err.to_string()))?,
            ),
            None => None,
        };
        self.with_read(|txn| {
            let mut out = Vec::new();
            for agent in doc::scan_json::<AgentRecord>(txn, AGENTS)? {
                if !include_retired && agent.status != AgentStatus::Active {
                    continue;
                }
                if let Some(ref project) = project_filter
                    && &agent.project != project
                    && !agent.extra_areas.contains(project)
                {
                    continue;
                }
                out.push(agent);
            }
            out.sort_by(|a, b| a.name_key.cmp(&b.name_key));
            Ok(out)
        })
    }

    fn registry_events_after(&self, seq: u64) -> Result<Vec<(u64, RegistryEvent)>, StoreError> {
        self.with_read(|txn| {
            Ok(doc::scan_u64::<RegistryEvent>(txn, AGENT_EVENTS)?
                .into_iter()
                .filter(|(row, _)| *row > seq)
                .collect())
        })
    }

    fn import_registry_events(&self, events: &[RegistryEvent]) -> Result<(), StoreError> {
        self.import_registry_events_in_transaction(events, RegistryImportMode::Trusted)
            .map(|_| ())
    }

    fn import_ordinary_registry_events(
        &self,
        events: &[RegistryEvent],
    ) -> Result<RegistryImportReport, StoreError> {
        self.import_registry_events_in_transaction(events, RegistryImportMode::Ordinary)
    }
}

impl FerroStore {
    pub(super) fn authority_state_in(
        &self,
        txn: &super::Txn,
        slug: &str,
    ) -> Result<Option<StateEntry>, StoreError> {
        self.state_by_key(
            txn,
            &StateScope::Workspace,
            StateConcern::Runtime,
            slug,
            StateAccess::Write,
        )
        .map(|found| found.map(|(_, entry)| entry))
    }

    fn registry_agent_id_by_name_in(
        txn: &super::Txn,
        name: &str,
    ) -> Result<Option<Iri>, StoreError> {
        let raw = doc::get_json::<String>(txn, AGENT_BY_NAME, name)?;
        raw.map(|raw| Iri::parse(&raw).map_err(decode)).transpose()
    }

    fn defer_registry_area_in(
        &self,
        txn: &super::Txn,
        deferrals: &mut RegistryImportDeferrals<'_>,
        event_id: &Iri,
        key: &str,
        next: Option<&AreaRecord>,
    ) -> Result<bool, StoreError> {
        let current: Option<AreaRecord> = doc::get_json(txn, AREAS, key)?;
        deferrals.defer_area(event_id, key, current.as_ref(), next, || {
            let setting =
                director_setting_from_entry(self.authority_state_in(txn, DIRECTOR_SETTING_SLUG)?)?;
            Ok(setting.workspace_node.as_deref() == Some(key)
                || doc::scan_json::<AreaRecord>(txn, AREAS)?
                    .iter()
                    .any(|area| area.parent.as_deref() == Some(key)))
        })
    }

    fn import_registry_events_in_transaction(
        &self,
        events: &[RegistryEvent],
        mode: RegistryImportMode,
    ) -> Result<RegistryImportReport, StoreError> {
        let ordinary = matches!(mode, RegistryImportMode::Ordinary);
        self.with_write(|txn| {
            let mut deferrals = RegistryImportDeferrals::default();
            let mut required = 0;
            for ev in events {
                if let Some(seq) = doc::get_json::<u64>(txn, AGENT_EVENT_IDS, ev.event_id.as_str())?
                {
                    let existing =
                        doc::get_json::<RegistryEvent>(txn, AGENT_EVENTS, &doc::key_u64(seq))?
                            .ok_or_else(|| decode("agent_event_ids points to missing sequence"))?;
                    if &existing != ev {
                        return Err(StoreError::Tampered {
                            id: ev.event_id.clone(),
                            detail: "registry event payload differs from stored copy".into(),
                        });
                    }
                    // Exact replay may repair a legacy marker without reapplying the event.
                    required = required.max(registry_event_format(ev));
                    continue;
                }
                if ordinary && deferrals.is_pending_replay(ev)? {
                    continue;
                }
                match &ev.kind {
                    RegistryEventKind::AreaUpsert(area) => {
                        let norm = area
                            .normalized()
                            .map_err(|err| StoreError::InvalidState(err.to_string()))?;
                        if ordinary
                            && self.defer_registry_area_in(
                                txn,
                                &mut deferrals,
                                &ev.event_id,
                                &norm.area_key,
                                Some(&norm),
                            )?
                        {
                            continue;
                        }
                        doc::put_json(txn, AREAS, &norm.area_key, &norm)?;
                    }
                    RegistryEventKind::AgentUpsert(rec) => {
                        if ordinary
                            && deferrals.defer_agent_upsert(
                                &ev.event_id,
                                rec,
                                |name| Self::registry_agent_id_by_name_in(txn, name),
                                |id| doc::resolve_iri(txn, &self.label, id),
                                |id| {
                                    Ok(doc::get_json::<AgentRecord>(txn, AGENTS, id.as_str())?
                                        .is_some_and(|rec| rec.role.requires_registry_authority()))
                                },
                            )?
                        {
                            continue;
                        }
                        if ordinary {
                            doc::resolve_if_kind(txn, &self.label, rec.id.iri(), Kind::Agent)?;
                        }
                        if let Some(existing_id) =
                            Self::registry_agent_id_by_name_in(txn, &rec.name_key)?.map(AgentId)
                            && existing_id != rec.id
                        {
                            if ordinary {
                                doc::resolve_if_kind(
                                    txn,
                                    &self.label,
                                    existing_id.iri(),
                                    Kind::Agent,
                                )?;
                            }
                            doc::alias_unpublished(
                                txn,
                                Kind::Agent,
                                existing_id.iri(),
                                rec.id.iri(),
                            )?;
                            txn.delete(AGENTS, existing_id.as_str());
                        }
                        if rec.role == AgentRole::Lead && rec.status == AgentStatus::Active {
                            let mut to_retire = Vec::new();
                            for agent in doc::scan_json::<AgentRecord>(txn, AGENTS)? {
                                if agent.project == rec.project
                                    && agent.role == AgentRole::Lead
                                    && agent.status == AgentStatus::Active
                                    && agent.id != rec.id
                                {
                                    let mut other = agent;
                                    other.status = AgentStatus::Retired;
                                    to_retire.push(other);
                                }
                            }
                            for other in to_retire {
                                doc::put_json(txn, AGENTS, other.id.as_str(), &other)?;
                            }
                        }
                        doc::index_imported(txn, Kind::Agent, rec.id.iri())?;
                        doc::put_json(txn, AGENT_BY_NAME, &rec.name_key, &rec.id.as_str())?;
                        doc::put_json(txn, AGENTS, rec.id.as_str(), rec)?;
                    }
                    RegistryEventKind::AreaDelete { area_key } => {
                        // Apply the canonical key, but keep the original event for exact replay.
                        let area_key = validate_slug(area_key.trim())
                            .map_err(|e| StoreError::InvalidState(e.to_string()))?;
                        let area_key = area_key.as_str();
                        if ordinary
                            && self.defer_registry_area_in(
                                txn,
                                &mut deferrals,
                                &ev.event_id,
                                area_key,
                                None,
                            )?
                        {
                            continue;
                        }
                        txn.delete(AREAS, area_key);
                    }
                    RegistryEventKind::AgentRetire { id } => {
                        let resolved = AgentId(doc::resolve_iri(txn, &self.label, id.iri())?);
                        let current = doc::get_json::<AgentRecord>(txn, AGENTS, resolved.as_str())?;
                        if ordinary
                            && deferrals.defer_agent_retirement(
                                &ev.event_id,
                                id,
                                &resolved,
                                current.as_ref(),
                            )
                        {
                            continue;
                        }
                        if let Some(mut rec) = current {
                            rec.status = AgentStatus::Retired;
                            rec.updated_at = ev.at.clone();
                            rec.by = ev.by.clone();
                            doc::put_json(txn, AGENTS, resolved.as_str(), &rec)?;
                        }
                    }
                }
                append_registry_event(txn, ev)?;
                required = required.max(registry_event_format(ev));
            }
            if required != 0 {
                doc::raise_format(txn, required)?;
            }
            Ok(deferrals.into_report())
        })
    }
}

impl FerroStore {
    fn state_by_key(
        &self,
        txn: &super::Txn,
        scope: &StateScope,
        concern: StateConcern,
        slug: &str,
        access: StateAccess<'_>,
    ) -> Result<Option<(String, StateEntry)>, StoreError> {
        let Some((key, id)) = state_index(txn, scope, concern, slug, access)? else {
            return Ok(None);
        };
        let target = doc::locate(txn, &self.label, &id)?;
        let entry = checked_state_entry(id, target, (scope, concern, slug), |primary| {
            doc::get_json(txn, STATE_ENTRIES, primary.as_str())
        })?;
        Ok(Some((key, entry)))
    }

    /// Delete a state key, when `expected` is set only while its head revision agrees.
    /// The check and the delete run in one write transaction.
    fn delete_state_when(
        &self,
        scope: &StateScope,
        concern: StateConcern,
        slug: &str,
        expected: Option<&RevisionId>,
    ) -> Result<bool, StoreError> {
        let slug = validate_slug(slug).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        let scope = canonical_scope(scope)?;
        self.with_write(|txn| {
            let Some((key, entry)) =
                self.state_by_key(txn, &scope, concern, &slug, StateAccess::Write)?
            else {
                return Ok(false);
            };
            if expected.is_some_and(|head| head != &entry.head_revision) {
                return Ok(false);
            }
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            txn.delete(STATE_KEYS, &key);
            txn.delete(STATE_ENTRIES, entry.id.as_str());
            txn.delete(STATE_CONFLICTS, entry.id.as_str());
            Ok(true)
        })
    }

    fn upsert_state_when(
        &self,
        mut args: UpsertStateArgs,
        expected: Option<Option<&RevisionId>>,
    ) -> Result<Option<StateEntry>, StoreError> {
        let slug =
            validate_slug(&args.slug).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        let concern = args.payload.concern();
        args.scope = canonical_scope(&args.scope)?;
        let scope_wire = args.scope.as_wire();
        let concern_wire = concern.as_wire();
        self.with_write(|txn| {
            let key = doc::triple(&scope_wire, concern_wire, &slug);
            let (physical, existing) = self
                .state_by_key(txn, &args.scope, concern, &slug, StateAccess::Write)?
                .unzip();
            if let Some(expected) = expected
                && existing.as_ref().map(|entry| &entry.head_revision) != expected
            {
                return Ok(None);
            }
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            if let Some(ref existing) = existing
                && let Some(conflict) =
                    doc::get_json::<StateConflict>(txn, STATE_CONFLICTS, existing.id.as_str())?
            {
                return Err(StoreError::StateConflict {
                    entry_id: existing.id.clone(),
                    local_head: conflict.local_head,
                    remote_head: conflict.remote_head,
                });
            }
            let entry_id = match existing {
                Some(ref existing) => existing.id.clone(),
                None => {
                    let iri = mint()?;
                    doc::index_new(txn, &iri, Kind::State)?;
                    StateId(iri)
                }
            };
            args.payload
                .validate(&entry_id)
                .map_err(|err| StoreError::InvalidState(err.to_string()))?;
            check_memory_target(&entry_id, &args.payload, None, |id| {
                let primary = doc::resolve_iri(txn, &self.label, id)?;
                doc::get_json(txn, STATE_ENTRIES, primary.as_str())
            })?;
            let (sensitive, ever_sensitive, parent_revisions) = match existing {
                Some(ref existing) => {
                    let sensitive = match args.sensitivity {
                        SensitivityPatch::Inherit => existing.sensitive,
                        SensitivityPatch::SetSensitive => true,
                        SensitivityPatch::ClearSensitive => false,
                    };
                    (
                        sensitive,
                        existing.ever_sensitive || sensitive,
                        vec![existing.head_revision.clone()],
                    )
                }
                None => {
                    let sensitive = matches!(args.sensitivity, SensitivityPatch::SetSensitive);
                    (sensitive, sensitive, Vec::new())
                }
            };
            let rev_id = RevisionId(mint()?);
            let rev = StateRevision {
                revision_id: rev_id.clone(),
                entry_id: entry_id.clone(),
                parent_revisions,
                scope: args.scope.clone(),
                concern,
                slug: slug.clone(),
                sensitive,
                ever_sensitive,
                payload: args.payload.clone(),
                at: args.at.clone(),
                by: args.by.trim().to_string(),
            };
            let entry = StateEntry {
                id: entry_id.clone(),
                scope: args.scope.clone(),
                concern,
                slug: slug.clone(),
                sensitive,
                ever_sensitive,
                payload: args.payload.clone(),
                head_revision: rev_id,
                updated_at: args.at.clone(),
                by: args.by.trim().to_string(),
            };
            append_state_revision(txn, &rev, false)?;
            doc::put_json(txn, STATE_ENTRIES, entry_id.as_str(), &entry)?;
            put_state_key(txn, &key, physical.as_deref(), &entry_id)?;
            Ok(Some(entry))
        })
    }
}

impl StateStore for FerroStore {
    fn upsert_state(&self, args: UpsertStateArgs) -> Result<StateEntry, StoreError> {
        self.upsert_state_when(args, None)
            .map(|entry| entry.expect("unconditional state upsert always writes"))
    }

    fn upsert_state_if_current(
        &self,
        args: UpsertStateArgs,
        expected: Option<&RevisionId>,
    ) -> Result<Option<StateEntry>, StoreError> {
        self.upsert_state_when(args, Some(expected))
    }

    fn retire_memory(
        &self,
        scope: &StateScope,
        slug: &str,
        lifecycle: MemoryLifecycle,
        superseded_by: Option<StateId>,
        at: At,
        by: &str,
    ) -> Result<StateEntry, StoreError> {
        retire_memory_if_current(self, scope, slug, lifecycle, superseded_by, at, by)
    }

    fn get_state(&self, id: &StateId) -> Result<Option<StateEntry>, StoreError> {
        let id = id.clone();
        self.with_read(|txn| {
            let (target, kind) = doc::locate(txn, &self.label, id.iri())?;
            if kind != Kind::State {
                return Ok(None);
            }
            doc::get_json(txn, STATE_ENTRIES, target.as_str())
        })
    }

    fn get_state_by_key(
        &self,
        scope: &StateScope,
        concern: StateConcern,
        slug: &str,
    ) -> Result<Option<StateEntry>, StoreError> {
        let requested = StateAccess::Read(scope, slug);
        let slug = validate_slug(slug).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        let canonical = canonical_scope(scope)?;
        self.with_read(|txn| {
            self.state_by_key(txn, &canonical, concern, &slug, requested)
                .map(|found| found.map(|(_, entry)| entry))
        })
    }

    fn delete_state_by_key(
        &self,
        scope: &StateScope,
        concern: StateConcern,
        slug: &str,
    ) -> Result<bool, StoreError> {
        self.delete_state_when(scope, concern, slug, None)
    }

    fn delete_state_if_current(
        &self,
        scope: &StateScope,
        concern: StateConcern,
        slug: &str,
        expected: &RevisionId,
    ) -> Result<bool, StoreError> {
        self.delete_state_when(scope, concern, slug, Some(expected))
    }

    fn list_state(
        &self,
        scope: Option<&StateScope>,
        concern: Option<StateConcern>,
    ) -> Result<Vec<StateEntry>, StoreError> {
        let scope = scope.map(canonical_scope).transpose()?;
        self.with_read(|txn| {
            let mut out = Vec::new();
            for entry in doc::scan_json::<StateEntry>(txn, STATE_ENTRIES)? {
                if scope.as_ref().is_some_and(|want| &entry.scope != want) {
                    continue;
                }
                if concern.is_some_and(|want| entry.concern != want) {
                    continue;
                }
                out.push(entry);
            }
            out.sort_by(|a, b| (&a.scope, a.concern, &a.slug).cmp(&(&b.scope, b.concern, &b.slug)));
            Ok(out)
        })
    }

    fn state_revisions(&self, id: &StateId) -> Result<Vec<StateRevision>, StoreError> {
        let id = id.clone();
        self.with_read(|txn| {
            let (primary, kind) = doc::locate(txn, &self.label, id.iri())?;
            if kind != Kind::State {
                return Err(StoreError::WrongKind {
                    id: id.iri().clone(),
                    expected: Kind::State,
                    found: kind,
                });
            }
            let filter = doc::RevisionFilter::EntryIds {
                ids: state_history_ids(txn, &StateId(primary)),
            };
            Ok(doc::read_state_revisions(txn, filter)?
                .into_iter()
                .map(|(_, revision)| revision)
                .collect())
        })
    }

    fn list_conflicts(&self) -> Result<Vec<StateConflict>, StoreError> {
        self.with_read(|txn| doc::scan_json(txn, STATE_CONFLICTS))
    }

    fn resolve_conflict(
        &self,
        id: &StateId,
        keep: &RevisionId,
        at: At,
        by: &str,
    ) -> Result<StateEntry, StoreError> {
        let id = id.clone();
        let keep = keep.clone();
        let at = at.clone();
        let by = by.to_string();
        self.with_write(|txn| {
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            let (resolved_iri, kind) = doc::locate(txn, &self.label, id.iri())?;
            if kind != Kind::State {
                return Err(StoreError::WrongKind {
                    id: id.iri().clone(),
                    expected: Kind::State,
                    found: kind,
                });
            }
            let resolved = StateId(resolved_iri);
            let Some(conflict) =
                doc::get_json::<StateConflict>(txn, STATE_CONFLICTS, resolved.as_str())?
            else {
                return Err(StoreError::InvalidState(format!(
                    "state entry `{resolved}` has no active conflict"
                )));
            };
            if keep != conflict.local_head && keep != conflict.remote_head {
                return Err(StoreError::InvalidState(format!(
                    "`--keep {keep}` must match either local head `{}` or remote head `{}`",
                    conflict.local_head, conflict.remote_head
                )));
            }
            let chosen = revision_at(txn, &keep)?;
            let local_rev = revision_at(txn, &conflict.local_head)?;
            let remote_rev = revision_at(txn, &conflict.remote_head)?;
            let slug = validate_slug(&chosen.slug)
                .map_err(|err| StoreError::InvalidState(err.to_string()))?;
            let (physical, existing) = self
                .state_by_key(
                    txn,
                    &chosen.scope,
                    chosen.concern,
                    &slug,
                    StateAccess::Write,
                )?
                .filter(|(_, entry)| entry.id == resolved)
                .ok_or_else(|| StoreError::NoSuchState(resolved.to_string()))?;
            let existing = canonical_entry(existing);
            let key = doc::triple(
                &existing.scope.as_wire(),
                existing.concern.as_wire(),
                &existing.slug,
            );
            if physical != key {
                put_state_key(txn, &key, Some(&physical), &resolved)?;
            }
            let merge_rev_id = RevisionId(mint()?);
            let sensitive = local_rev.sensitive || remote_rev.sensitive;
            let ever_sensitive = existing.ever_sensitive
                || local_rev.ever_sensitive
                || remote_rev.ever_sensitive
                || sensitive;
            let merge_rev = StateRevision {
                revision_id: merge_rev_id.clone(),
                entry_id: resolved.clone(),
                parent_revisions: sorted_parents(conflict.local_head, conflict.remote_head),
                scope: existing.scope.clone(),
                concern: existing.concern,
                slug: existing.slug.clone(),
                sensitive,
                ever_sensitive,
                payload: chosen.payload.clone(),
                at: at.clone(),
                by: by.trim().to_string(),
            };
            append_state_revision(txn, &merge_rev, false)?;
            let updated = StateEntry {
                id: resolved.clone(),
                scope: existing.scope,
                concern: existing.concern,
                slug: existing.slug,
                sensitive,
                ever_sensitive,
                payload: chosen.payload,
                head_revision: merge_rev_id,
                updated_at: at.clone(),
                by: by.trim().to_string(),
            };
            txn.delete(STATE_CONFLICTS, resolved.as_str());
            doc::put_json(txn, STATE_ENTRIES, resolved.as_str(), &updated)?;
            Ok(updated)
        })
    }

    fn state_revisions_after(&self, seq: u64) -> Result<Vec<(u64, StateRevision)>, StoreError> {
        self.with_read(|txn| doc::read_state_revisions(txn, doc::RevisionFilter::After { seq }))
    }

    fn import_state_revisions(
        &self,
        revs: &[StateRevision],
        merge_at: At,
    ) -> Result<(), StoreError> {
        self.with_write(|txn| {
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            let retained_through =
                doc::get_json::<u64>(txn, doc::META, NEXT_STATE_REV)?.unwrap_or(0);
            let mut checks = StateImportChecks::default();
            for mut rev in revs.iter().cloned() {
                rev.scope = canonical_scope(&rev.scope)?;
                if let Some(existing) = stored_revision(txn, &rev.revision_id)? {
                    checks.replay(existing, rev)?;
                    continue;
                }
                apply_imported_state_revision(
                    txn,
                    &self.label,
                    rev,
                    merge_at.clone(),
                    &mut checks,
                )?;
            }
            checks.finish(
                |id| doc::resolve_iri(txn, &self.label, id),
                |id| Ok(txn.get(STATE_ENTRIES, id.as_str()).is_some()),
                |id| state_import_history(txn, id, retained_through),
            )
        })
    }

    fn sync_cursor(&self, remote: &str) -> Result<Option<StateSyncCursor>, StoreError> {
        let remote = remote.to_string();
        self.with_read(|txn| doc::get_json(txn, STATE_SYNC_CURSORS, &remote))
    }

    fn set_sync_cursor(&self, cursor: StateSyncCursor) -> Result<(), StoreError> {
        self.with_write(|txn| {
            doc::raise_format(txn, FORMAT_WITH_STATE)?;
            doc::put_json(txn, STATE_SYNC_CURSORS, &cursor.remote, &cursor)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_registry_replay_repairs_only_the_format() {
        let store = FerroStore::in_memory();
        crate::state::tests::check_registry_repair(
            &store,
            || {
                store
                    .put_doc_unchecked(
                        doc::SCHEMA_COLLECTION,
                        doc::SCHEMA_KEY,
                        &serde_json::json!(FORMAT_WITH_STATE),
                        false,
                    )
                    .unwrap()
            },
            || store.format_version().unwrap(),
        );
        let seq = store.last_seq().unwrap();
        let events = store.registry_events_after(0).unwrap();
        store
            .import_registry_events(&[events[1].1.clone(), events[3].1.clone()])
            .unwrap();
        assert_eq!(store.last_seq().unwrap(), seq);
    }

    #[test]
    fn failed_event_append_rolls_back_area_deletion() {
        let store = FerroStore::in_memory();
        let at = At::from_unix_millis(1);
        let area = AreaRecord::new("kept", None, "purpose", at.clone(), "owner").unwrap();
        store.upsert_area(area.clone()).unwrap();
        let format = store.format_version().unwrap();
        let log = store.registry_events_after(0).unwrap();
        store
            .put_doc_unchecked(
                doc::META,
                NEXT_AGENT_EVENT,
                &serde_json::json!(u64::MAX),
                false,
            )
            .unwrap();

        assert!(matches!(
            store.delete_area("kept", at, "owner"),
            Err(StoreError::Backend(_))
        ));
        let mut child = area.clone();
        child.parent = Some("root".into());
        assert!(matches!(
            store.upsert_area(child),
            Err(StoreError::Backend(_))
        ));
        assert_eq!(store.format_version().unwrap(), format);
        assert_eq!(store.get_area("kept").unwrap(), Some(area));
        assert_eq!(store.registry_events_after(0).unwrap(), log);
    }

    #[test]
    fn state_writes_validate_stale_keys_and_resolve_aliases() {
        let store = FerroStore::in_memory();
        crate::state::tests::check_state_key_writes(&store, |scope, concern, slug, id| {
            store
                .put_doc_unchecked(
                    STATE_KEYS,
                    &doc::triple(&scope.as_wire(), concern.as_wire(), slug),
                    &serde_json::json!(id.as_str()),
                    false,
                )
                .unwrap();
        });
    }

    #[test]
    fn conditional_miss_leaves_pre_state_schema_unchanged() {
        let store = FerroStore::in_memory();
        let old = crate::FORMAT_VERSION;
        store
            .put_doc_unchecked("__meta", "schema_version", &serde_json::json!(old), false)
            .unwrap();
        let expected = RevisionId(mint().unwrap());
        let result = store
            .upsert_state_if_current(
                UpsertStateArgs {
                    scope: StateScope::Workspace,
                    slug: "absent-runtime".into(),
                    sensitivity: SensitivityPatch::Inherit,
                    payload: StatePayload::Runtime(RuntimeEntry {
                        value: serde_json::Value::Null,
                        merge_mode: MergeMode::LastWriter,
                    }),
                    at: At::from_unix_millis(1),
                    by: "fixture".into(),
                },
                Some(&expected),
            )
            .unwrap();
        assert!(result.is_none());
        assert!(
            !store
                .delete_state_by_key(
                    &StateScope::Workspace,
                    StateConcern::Runtime,
                    "absent-runtime"
                )
                .unwrap()
        );
        assert!(
            !store
                .delete_area("missing", At::from_unix_millis(2), "owner")
                .unwrap()
        );
        assert_eq!(store.format_version().unwrap(), Some(old));
    }
}
