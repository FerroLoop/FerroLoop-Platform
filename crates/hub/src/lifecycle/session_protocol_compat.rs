//! Preserve ownership represented by a hosted record this Hub cannot decode.

use super::*;

fn is_unknown_protocol(value: &serde_json::Value) -> bool {
    value
        .get("session_protocol")
        .is_some_and(|protocol| !matches!(protocol.as_str(), Some("native" | "acp_v1_stdio")))
}

fn protocol_conflict(slug: &str) -> LifecycleError {
    LifecycleError::ProtocolConflict {
        code: "unknown_session_protocol",
        detail: format!("Hosted slot `{slug}` uses an unsupported or invalid session protocol"),
    }
}

pub(super) fn reject_unknown_protocol(
    slug: &str,
    value: &serde_json::Value,
) -> Result<(), LifecycleError> {
    if is_unknown_protocol(value) {
        return Err(protocol_conflict(slug));
    }
    Ok(())
}

fn unknown_protocol_rows<S: StateStore + ?Sized>(
    store: &S,
) -> Result<Vec<(String, serde_json::Value)>, fl_core::store::StoreError> {
    Ok(store
        .list_state(Some(&StateScope::Workspace), Some(StateConcern::Runtime))?
        .into_iter()
        .filter_map(|entry| {
            let StatePayload::Runtime(runtime) = entry.payload else {
                return None;
            };
            (entry.slug.starts_with(HOSTED_SLUG_PREFIX) && is_unknown_protocol(&runtime.value))
                .then_some((entry.slug, runtime.value))
        })
        .collect())
}

fn occupied(value: &serde_json::Value) -> bool {
    value.get("status").and_then(serde_json::Value::as_str) != Some(STATUS_DECOMMISSIONED)
}

fn personas<'a>(slug: &'a str, value: &'a serde_json::Value) -> impl Iterator<Item = &'a str> {
    let persona = value["persona"].as_str().filter(|name| !name.is_empty());
    let id_persona = value["session_id"]
        .as_str()
        .and_then(|id| id.split_once(':'))
        .map(|(_, persona)| persona)
        .filter(|name| !name.is_empty());
    let slug_persona = if persona.is_none() && id_persona.is_none() {
        slug.strip_prefix(HOSTED_SLUG_PREFIX).and_then(|tail| {
            let vendor = vendor_of_session_id(tail)?;
            tail.strip_prefix(&vendor)?.strip_prefix('-')
        })
    } else {
        None
    };
    persona.into_iter().chain(id_persona).chain(slug_persona)
}

pub(crate) fn unknown_protocol_personas<S: StateStore + ?Sized>(
    store: &S,
) -> Result<BTreeSet<String>, fl_core::store::StoreError> {
    let mut names = BTreeSet::new();
    for (slug, value) in unknown_protocol_rows(store)? {
        if occupied(&value) {
            names.extend(personas(&slug, &value).map(str::to_ascii_lowercase));
        }
    }
    Ok(names)
}

pub(crate) fn ensure_known_hosted_protocol<S: StateStore>(
    store: &S,
    ids: &[&str],
    persona: &str,
) -> Result<(), LifecycleError> {
    for (slug, value) in unknown_protocol_rows(store)? {
        let exact = ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty())
            .any(|id| {
                slug == hosted_session_slug(id)
                    || ["session_id", "vendor_session_id", "acp_session_id"]
                        .iter()
                        .any(|field| {
                            value[*field]
                                .as_str()
                                .is_some_and(|saved| saved.eq_ignore_ascii_case(id))
                        })
            });
        // A clean retired row still owns its exact bytes. It no longer reserves a
        // persona's other slots.
        if exact
            || (occupied(&value)
                && personas(&slug, &value).any(|p| p.eq_ignore_ascii_case(persona)))
        {
            return Err(protocol_conflict(&slug));
        }
    }
    Ok(())
}

pub(crate) fn ensure_known_hosted_selector<S: StateStore>(
    store: &S,
    id: &str,
) -> Result<(), LifecycleError> {
    let id = id.trim();
    let persona = id.rsplit(':').next().unwrap_or(id);
    ensure_known_hosted_protocol(store, &[id], persona)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_startup_rechecks_the_raw_slot_before_observing_the_host() {
        let home = tempfile::tempdir().unwrap();
        let runtime = FakeRuntime::default();
        let env = runtime.env(home.path());
        let store = fl_core::MemStore::default();
        let agent = store
            .register_agent(RegisterAgentArgs {
                display_name: "Startup-proof".into(),
                email: None,
                project: "test-project".into(),
                role: AgentRole::Lead,
                extra_areas: vec![],
                create_area: true,
                replace: true,
                at: stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
        let record: HostedSessionRecord = serde_json::from_value(serde_json::json!({
            "session_id": "codex:startup-proof", "vendor": "codex", "persona": "startup-proof",
            "project": "test-project", "role": "lead", "node_id": "fixture",
            "hosted": true, "runtime_spawned": true, "status": "running",
            "restart_policy": "never", "restart_count": 0, "created_at_ms": 1, "updated_at_ms": 1,
            "hydration_dispatched": false, "hydration_status": "unconfirmed",
            "hydration_generation": "generation-1", "vendor_session_id": "thread-1",
            "cwd": home.path(),
        }))
        .unwrap();
        persist_hosted_session(&store, &record, "owner").unwrap();
        let stream = fl_host_proto::StreamId {
            host: fl_host_proto::HostInstance::new([1; 16]),
            session: fl_host_proto::SessionId::new("Startup-proof").unwrap(),
            epoch: fl_host_proto::SessionEpoch(1),
        };
        let evidence = launch_versions::DaemonEvidence::capture(
            fl_core::vendor_adapter::VendorDaemonLaunchEvidence {
                config_home: home.path().into(),
                socket: home.path().join("unused.sock"),
                socket_identity: None,
                peer_pid: None,
            },
        );
        let incident = serde_json::from_value(serde_json::json!({
            "launch": {
                "stream": stream, "generation": "generation-1", "attempt": "Baseline",
                "startup": {
                    "thread": "thread-1", "cwd": home.path(), "prompt_digest": "fixture",
                    "daemon": evidence, "agent_id": agent.id, "project": agent.project,
                    "role": agent.role,
                },
            },
        }))
        .unwrap();
        save_hosted_respawn_state(
            &store,
            &record.session_id,
            &HostedRespawnState {
                exit_evidence: incident,
                ..HostedRespawnState::default()
            },
            "owner",
        )
        .unwrap();

        confirm_codex_startup(&mut || Ok(&store), &env, &record, None);
        assert_eq!(runtime.writable_stream_checks.get(), 1);

        let slug = hosted_session_slug(&record.session_id);
        let mut raw = serde_json::to_value(&record).unwrap();
        raw["session_protocol"] = serde_json::json!("future_v2");
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: slug.clone(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: raw.clone(),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: stamp::now(),
                by: "owner".into(),
            })
            .unwrap();

        // The monitor still has the previously decoded record from its initial list.
        confirm_codex_startup(&mut || Ok(&store), &env, &record, None);
        assert_eq!(runtime.writable_stream_checks.get(), 1);
        let row = store
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
            .unwrap()
            .unwrap();
        let StatePayload::Runtime(runtime) = row.payload else {
            panic!("expected the original runtime row");
        };
        assert_eq!(runtime.value, raw);
    }
}
