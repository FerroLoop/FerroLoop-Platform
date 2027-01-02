//! Preserve ownership represented by a hosted record this Hub cannot decode.

use super::*;

pub(super) fn is_unknown_protocol(value: &serde_json::Value) -> bool {
    value
        .get("session_protocol")
        .is_some_and(|protocol| !matches!(protocol.as_str(), Some("native" | "acp_v1_stdio")))
}

pub(super) fn protocol_conflict(slug: &str) -> LifecycleError {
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

pub(super) fn ensure_known_saved_route_protocol(
    table: &RouteTable,
    persona: &str,
) -> Result<(), LifecycleError> {
    if table.is_protocol_blocked(persona) {
        return Err(LifecycleError::ProtocolConflict {
            code: "unknown_session_protocol",
            detail: format!(
                "Wire route for `{persona}` uses an unsupported or invalid session protocol"
            ),
        });
    }
    Ok(())
}

fn hosted_runtime_rows<S: StateStore + ?Sized>(
    store: &S,
) -> Result<impl Iterator<Item = (String, serde_json::Value)>, fl_core::store::StoreError> {
    Ok(store
        .list_state(Some(&StateScope::Workspace), Some(StateConcern::Runtime))?
        .into_iter()
        .filter_map(|entry| {
            let StatePayload::Runtime(runtime) = entry.payload else {
                return None;
            };
            entry
                .slug
                .starts_with(HOSTED_SLUG_PREFIX)
                .then_some((entry.slug, runtime.value))
        }))
}

fn occupied(value: &serde_json::Value) -> bool {
    value.get("status").and_then(serde_json::Value::as_str) != Some(STATUS_DECOMMISSIONED)
}

fn nonempty(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

pub(super) fn personas<'a>(
    slug: &'a str,
    value: &'a serde_json::Value,
) -> impl Iterator<Item = &'a str> {
    let persona = value["persona"].as_str().and_then(nonempty);
    let id_persona = value["session_id"]
        .as_str()
        .and_then(|id| id.rsplit_once(':'))
        .and_then(|(_, persona)| nonempty(persona));
    let slug_persona = if persona.is_none() && id_persona.is_none() {
        slug.strip_prefix(HOSTED_SLUG_PREFIX).and_then(|tail| {
            let strip_vendor = |vendor: &str| {
                let (prefix, suffix) = tail.split_at_checked(vendor.len())?;
                prefix.eq_ignore_ascii_case(vendor).then_some(())?;
                nonempty(suffix.strip_prefix('-')?)
            };
            value["vendor"]
                .as_str()
                .and_then(nonempty)
                .and_then(strip_vendor)
                .or_else(|| vendor_of_session_id(tail).as_deref().and_then(strip_vendor))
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
    for (slug, value) in hosted_runtime_rows(store)? {
        if is_unknown_protocol(&value) && occupied(&value) {
            names.extend(personas(&slug, &value).map(str::to_ascii_lowercase));
        }
    }
    Ok(names)
}

fn acp_personas_for_exact_ids(
    rows: &[(String, serde_json::Value)],
    ids: &[&str],
) -> BTreeSet<String> {
    rows.iter()
        .filter(|(_, value)| {
            value["acp_session_id"]
                .as_str()
                .filter(|saved| !saved.is_empty())
                .is_some_and(|saved| ids.iter().any(|id| id.trim() == saved))
        })
        .filter_map(|(_, value)| HostedSessionRecord::deserialize(value).ok())
        .filter(|record| {
            record.session_protocol == SessionProtocolKind::AcpV1Stdio && is_live_hosted(record)
        })
        .map(|record| record.persona.trim().to_ascii_lowercase())
        .collect()
}

pub(crate) fn ensure_known_hosted_protocol<S: StateStore>(
    store: &S,
    ids: &[&str],
    persona: &str,
) -> Result<(), LifecycleError> {
    let rows: Vec<_> = hosted_runtime_rows(store)?.collect();
    let unknown = rows.iter().filter(|(_, value)| is_unknown_protocol(value));
    let persona = persona.trim();
    // An exact ACP identifier can name a reserved persona even when the
    // corresponding seat was filtered out of discovery and has no saved route.
    let mut acp_personas = None;
    for (slug, value) in unknown {
        let exact = ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty())
            .any(|id| {
                slug.eq_ignore_ascii_case(&hosted_session_slug(id))
                    || ["session_id", "vendor_session_id", "acp_session_id"]
                        .iter()
                        .any(|field| {
                            value[*field]
                                .as_str()
                                .is_some_and(|saved| saved.trim().eq_ignore_ascii_case(id))
                        })
            });
        // A clean retired row still owns its exact bytes. It no longer reserves a
        // persona's other slots.
        if exact
            || (occupied(value)
                && personas(slug, value).any(|name| {
                    name.eq_ignore_ascii_case(persona)
                        || (!ids.is_empty()
                            && acp_personas
                                .get_or_insert_with(|| acp_personas_for_exact_ids(&rows, ids))
                                .contains(&name.to_ascii_lowercase()))
                }))
        {
            return Err(protocol_conflict(slug));
        }
    }
    Ok(())
}

pub(crate) fn ensure_known_hosted_selector<S: StateStore>(
    store: &S,
    id: &str,
) -> Result<(), LifecycleError> {
    let id = id.trim();
    let hosted_persona = fl_wire::identity::parse_hosted_identity(id)
        .ok()
        .map(|(_, persona)| persona);
    let persona = hosted_persona
        .as_deref()
        .unwrap_or_else(|| id.rsplit(':').next().unwrap_or(id));
    ensure_known_hosted_protocol(store, &[id], persona)
}

#[cfg(test)]
pub(crate) fn save_unknown_protocol_test_row(
    store: &impl StateStore,
    slug: &str,
    mut value: serde_json::Value,
) -> serde_json::Value {
    value["session_protocol"] = serde_json::json!("future_v2");
    store
        .upsert_state(UpsertStateArgs {
            scope: StateScope::Workspace,
            slug: slug.into(),
            sensitivity: SensitivityPatch::Inherit,
            payload: StatePayload::Runtime(RuntimeEntry {
                value: value.clone(),
                merge_mode: MergeMode::LastWriter,
            }),
            at: stamp::now(),
            by: "fixture".into(),
        })
        .unwrap();
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_one_protocol_hosted_mutations_do_not_change_a_known_sibling() {
        let store = fl_core::MemStore::default();
        let known: HostedSessionRecord = serde_json::from_value(serde_json::json!({
            "session_id": "claude:ada", "persona": "ada", "vendor": "claude",
            "project": "test-project", "role": "assistant", "node_id": "fixture",
            "hosted": true, "status": STATUS_RUNNING, "restart_policy": "never",
            "restart_count": 0, "created_at_ms": 1, "updated_at_ms": 1,
            "hydration_dispatched": false, "hydration_status": "unconfirmed",
        }))
        .unwrap();
        persist_hosted_session(&store, &known, "fixture").unwrap();
        save_unknown_protocol_test_row(
            &store,
            "hosted-session-codex-ada",
            serde_json::json!({"persona":" Ada ", "status":"stopped"}),
        );
        let before = store
            .get_state_by_key(
                &StateScope::Workspace,
                StateConcern::Runtime,
                &hosted_session_slug(&known.session_id),
            )
            .unwrap();
        let keys = ["claude:ada"];
        for result in [
            set_hosted_session_model(&store, &keys, "opus", None, "fixture"),
            set_hosted_session_context_window(&store, &keys, Some(100_000), "fixture"),
            set_hosted_session_posture(
                &store,
                &keys,
                fl_core::permissions::Posture::Auto,
                "fixture",
            ),
        ] {
            assert!(
                matches!(
                    result,
                    Err(LifecycleError::ProtocolConflict {
                        code: "unknown_session_protocol",
                        ..
                    })
                ),
                "{result:?}"
            );
        }
        assert_eq!(
            before,
            store
                .get_state_by_key(
                    &StateScope::Workspace,
                    StateConcern::Runtime,
                    &hosted_session_slug(&known.session_id),
                )
                .unwrap()
        );
    }

    #[test]
    fn round_one_protocol_hydration_refuses_reserved_persona_without_receipt() {
        let store = fl_core::MemStore::default();
        let generation = next_hydration_generation();
        save_unknown_protocol_test_row(
            &store,
            "hosted-session-custom-vendor-ada",
            serde_json::json!({"vendor":"custom-vendor", "status":"running"}),
        );
        assert_eq!(
            unknown_protocol_personas(&store).unwrap(),
            BTreeSet::from(["ada".into()])
        );
        assert!(
            fence_hydration_register(&store, " Ada ", Some(&generation))
                .unwrap_err()
                .contains("unsupported or invalid session protocol")
        );
        for hosted_id in [None, Some("codex:ada")] {
            assert!(matches!(
                record_hydration_ack(&store, " Ada ", true, Some(&generation), hosted_id),
                Err(LifecycleError::ProtocolConflict {
                    code: "unknown_session_protocol",
                    ..
                })
            ));
        }
        assert!(
            store
                .get_state_by_key(
                    &StateScope::Workspace,
                    StateConcern::Runtime,
                    &hydration_ack_slug(&generation),
                )
                .unwrap()
                .is_none()
        );
        assert!(record_hydration_ack(&store, "bea", true, Some(&generation), None).unwrap());
    }

    #[test]
    fn round_one_protocol_dispatch_rechecks_saved_route_at_delivery() {
        let home = tempfile::tempdir().unwrap();
        let files = crate::discovery::RouteFiles::for_home(Some(home.path()));
        let mut routes = RouteTable::default();
        routes.upsert_explicit(
            "ada",
            VendorRoute::codex("fixture".into(), None),
            stamp::now(),
        );
        routes.save(Some(&files.primary())).unwrap();
        crate::discovery::note_route_file_scan(files, Instant::now());
        let calls = std::cell::Cell::new(0);
        let result = dispatch_with_route_scan_checked::<(), _>(
            files,
            RouteQuery::persona("ada", ""),
            RouteScan::ReadOnly,
            |route| {
                assert!(route.is_some());
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    Ok(())
                } else {
                    Err(protocol_conflict("hosted-session-codex-ada"))
                }
            },
            |_| panic!("late protocol refusal must prevent delivery"),
        );
        assert!(matches!(
            result,
            Err(LifecycleError::ProtocolConflict {
                code: "unknown_session_protocol",
                ..
            })
        ));
        assert_eq!(calls.get(), 2);
    }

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
