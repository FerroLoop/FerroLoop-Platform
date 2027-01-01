//! Vendor-registry tests (Local Records 69/70): spin-up and remodel accept every registered
//! vendor, resolve hyphenated vendor ids, fit the state slug per vendor, open no tmux window for
//! an HTTP API vendor, and check an API vendor's key before any side effect.
//!
//! The vendor registry is process-global and tests run in parallel, so every custom vendor here
//! has an id of its own and is registered with `ensure_vendor_registered` (idempotent).

use super::*;
use fl_core::telemetry::RateCard;
use fl_core::{ApiDialect, MemStore, ensure_vendor_registered};
use tempfile::TempDir;

fn custom_http(id: &str, env_key: Option<&str>, vault_secret: Option<&str>) -> String {
    ensure_vendor_registered(VendorDescriptor {
        id: id.to_string(),
        display_name: format!("Custom {id}"),
        transport: VendorTransport::HttpApi {
            default_base_url: "https://example.org/v1".to_string(),
            api_dialect: ApiDialect::OpenAiChatCompletions,
            vault_secret_name: vault_secret.map(str::to_string),
            env_key_name: env_key.map(str::to_string),
        },
        default_model: "m".to_string(),
        default_context_window: 12_345,
        default_rate_card: RateCard::default(),
        mcp_config_rel_path: None,
        slice_bounds: Vec::new(),
    })
    .unwrap();
    id.to_string()
}

pub(super) fn custom_cli(id: &str) -> String {
    ensure_vendor_registered(VendorDescriptor {
        id: id.to_string(),
        display_name: format!("Custom {id}"),
        transport: VendorTransport::SubscriptionCli {
            default_binary: "custom-cli".to_string(),
        },
        default_model: String::new(),
        default_context_window: 0,
        default_rate_card: RateCard::default(),
        mcp_config_rel_path: None,
        slice_bounds: Vec::new(),
    })
    .unwrap();
    id.to_string()
}

fn req(persona: &str, vendor: &str) -> SpinUpRequest {
    SpinUpRequest {
        persona: persona.into(),
        project: "FerroLoop".into(),
        role: "assistant".into(),
        vendor: vendor.into(),
        ..SpinUpRequest::default()
    }
}

fn env_with<'a>(
    home: &'a TempDir,
    fake: &'a FakeRuntime,
    keys: &'a dyn ApiKeyProbe,
) -> LifecycleEnv<'a> {
    LifecycleEnv {
        key_probe: keys,
        ..fake.env(home.path())
    }
}

fn spin(
    store: &MemStore,
    env: &LifecycleEnv<'_>,
    persona: &str,
    vendor: &str,
) -> Result<SpinUpResponse, LifecycleError> {
    spin_up(store, env, &req(persona, vendor), "owner", Caller::Owner)
}

fn remodel(
    store: &MemStore,
    env: &LifecycleEnv<'_>,
    id: &str,
    to: &str,
) -> Result<RemodelResponse, LifecycleError> {
    let target = SessionTarget::resolve(store, id, None).unwrap();
    let req = RemodelRequest {
        vendor: to.into(),
        ..RemodelRequest::default()
    };
    remodel_session(store, env, &target, &req, "owner", Caller::Owner, |_| {})
}

fn record(store: &MemStore, id: &str) -> HostedSessionRecord {
    find_hosted_session(store, &[id])
        .unwrap()
        .filter(|r| r.session_id == id)
        .unwrap_or_else(|| panic!("no hosted record `{id}`"))
}

// ------------------------------------------------------------------- vendor ids

#[test]
fn spin_up_vendor_ids_are_the_registry_and_validate_accepts_each() {
    let custom = custom_http("hubreg-listed", None, None);
    let ids = spin_up_vendor_ids();
    for builtin in [
        "claude",
        "codex",
        "antigravity",
        "muse",
        "grok",
        "anthropic-api",
        "openai-api",
        "gemini-api",
        "xai-api",
        "openrouter-api",
        "kimi-api",
        "ollama",
        "lemonade",
    ] {
        assert!(ids.iter().any(|i| i == builtin), "{builtin} in {ids:?}");
    }
    assert!(ids.contains(&custom));
    for id in [
        "claude",
        "kimi-api",
        "openrouter-api",
        "ollama",
        custom.as_str(),
    ] {
        let v = req("ada", id).validate().unwrap();
        assert_eq!(v.vendor, id);
    }
    // The vendor is matched without case, like the registry.
    assert_eq!(
        req("ada", " Kimi-API ").validate().unwrap().vendor,
        "kimi-api"
    );
}

#[test]
fn an_unregistered_vendor_is_refused_with_the_registered_ids_listed() {
    custom_http("hubreg-named", None, None);
    for vendor in ["", "kimi", "gemini", "hubreg-missing", "claude2"] {
        let LifecycleError::Invalid(message) = req("ada", vendor).validate().unwrap_err() else {
            panic!("{vendor:?} must be Invalid");
        };
        assert!(message.starts_with("vendor must be one of: "), "{message}");
        for id in ["claude", "kimi-api", "openrouter-api", "hubreg-named"] {
            assert!(message.contains(id), "{id} in {message}");
        }
    }
}

#[test]
fn vendor_of_session_id_matches_the_longest_registered_id() {
    let short = custom_http("hubreg-pfx", None, None);
    let long = custom_http("hubreg-pfx-long", None, None);
    let uuid = "0b9a7a52-3f00-4a1c-9d1e-6f1d2c3b4a5d";
    let cases: Vec<(String, Option<&str>)> = vec![
        ("claude:ada".into(), Some("claude")),
        ("claude".into(), Some("claude")),
        (format!("muse-{uuid}"), Some("muse")),
        ("kimi-api:ada".into(), Some("kimi-api")),
        (format!("kimi-api-{uuid}"), Some("kimi-api")),
        ("openrouter-api:ada".into(), Some("openrouter-api")),
        (format!("{short}:ada"), Some(short.as_str())),
        (format!("{short}-{uuid}"), Some(short.as_str())),
        (format!("{long}:ada"), Some(long.as_str())),
        (format!("{long}-{uuid}"), Some(long.as_str())),
        (long.clone(), Some(long.as_str())),
        // `kimi` is not a registered vendor, and `claudex` is not `claude`.
        ("kimi-ada".into(), None),
        ("kimi:ada".into(), None),
        ("claudex:ada".into(), None),
        ("claude_ada".into(), None),
        ("".into(), None),
        ("ada".into(), None),
    ];
    for (id, want) in cases {
        assert_eq!(
            vendor_of_session_id(&id).as_deref(),
            want,
            "session id {id:?}"
        );
    }
    // The pure matcher, over a table with a prefix pair in either order.
    let table = |ids: &[&str]| ids.iter().map(ToString::to_string).collect::<Vec<_>>();
    for ids in [table(&["a", "a-b"]), table(&["a-b", "a"])] {
        assert_eq!(longest_vendor_prefix(&ids, "a-b:x").as_deref(), Some("a-b"));
        assert_eq!(longest_vendor_prefix(&ids, "a-c").as_deref(), Some("a"));
        assert_eq!(longest_vendor_prefix(&ids, "ab:x"), None);
    }
}

#[test]
fn split_vendor_id_reads_hyphenated_vendors_and_not_unregistered_ones() {
    assert_eq!(
        split_vendor_id("Kimi-API:ada"),
        Some(("kimi-api".to_string(), "ada"))
    );
    assert_eq!(split_vendor_id("kimi:ada"), None);
}

#[test]
fn a_session_without_a_record_resolves_its_hyphenated_vendor() {
    let store = MemStore::default();
    let target = SessionTarget::resolve(&store, "kimi-api:ada", None).unwrap();
    assert_eq!(target.persona, "ada");
    let rec = record_for_target(&store, &target).unwrap();
    assert_eq!(rec.vendor, "kimi-api");
    // A bare persona has no vendor.
    let target = SessionTarget::resolve(&store, "ada", None).unwrap();
    assert_eq!(
        record_for_target(&store, &target).unwrap().vendor,
        "unknown"
    );
}

// ------------------------------------------------------------------- state slug

#[test]
fn a_persona_that_does_not_fit_the_vendors_slug_is_refused() {
    let long = "a".repeat(MAX_PERSONA_LEN);
    // `hosted-session-openrouter-api-` is 30 characters: 34 remain.
    assert_eq!(max_persona_len("openrouter-api"), 34);
    assert_eq!(max_persona_len("claude"), MAX_PERSONA_LEN);
    let LifecycleError::Invalid(message) = req(&long, "openrouter-api").validate().unwrap_err()
    else {
        panic!("a 36-character persona must not fit openrouter-api");
    };
    assert!(
        message.starts_with("persona")
            && message.contains("34")
            && message.contains("openrouter-api"),
        "{message}"
    );
    // The same persona fits a short vendor.
    req(&long, "claude").validate().unwrap();
    req(&"a".repeat(34), "openrouter-api").validate().unwrap();
    req("ada", "openrouter-api").validate().unwrap();
    // A 64-character vendor id leaves no room at all.
    let huge = custom_http(&format!("hubreg-{}", "x".repeat(57)), None, None);
    assert_eq!(huge.len(), 64);
    let LifecycleError::Invalid(message) = req("a", &huge).validate().unwrap_err() else {
        panic!("a 64-character vendor id cannot host a session");
    };
    assert!(
        message.starts_with("vendor") && message.contains("too long"),
        "{message}"
    );
}

#[test]
fn a_vendor_id_a_state_slug_cannot_hold_cannot_host() {
    let LifecycleError::Invalid(message) = check_persona_fits_slug("my.vllm", "ada").unwrap_err()
    else {
        panic!("a `.` is not a slug character");
    };
    assert!(message.starts_with("vendor"), "{message}");
}

#[test]
fn every_registered_vendor_with_its_longest_persona_persists_a_valid_slug() {
    custom_http("hubreg-slug-api", None, None);
    custom_cli("hubreg-slug-cli");
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let _trusted = trusted_codex_home(home.path(), &std::env::current_dir().unwrap());
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    let mut hosted = 0;
    for vendor in spin_up_vendor_ids() {
        let max = max_persona_len(&vendor);
        if max == 0 || vendor.contains('.') {
            continue;
        }
        // A distinct persona per vendor, as long as the vendor allows.
        let persona = format!("p{}", "a".repeat(max - 1));
        let out = spin(&store, &env, &persona, &vendor).unwrap_or_else(|e| panic!("{vendor}: {e}"));
        let slug = hosted_session_slug(&out.session_id);
        assert!(slug.len() <= MAX_STATE_SLUG_LEN, "{slug}");
        assert_eq!(validate_slug(&slug).unwrap(), slug);
        // The record is in the store under exactly that slug.
        let entry = store
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)
            .unwrap()
            .unwrap_or_else(|| panic!("no entry `{slug}`"));
        assert_eq!(entry.slug, slug);
        assert_eq!(record(&store, &out.session_id).vendor, vendor);
        // One character more would not fit, unless the cap is what stops it.
        if max < MAX_PERSONA_LEN {
            assert!(req(&format!("{persona}a"), &vendor).validate().is_err());
        }
        hosted += 1;
    }
    assert!(hosted >= 15, "{hosted}");
    assert_eq!(list_hosted_sessions(&store).unwrap().len(), hosted);
}

// ------------------------------------------------------------------- no tmux for an API vendor

#[test]
fn spin_up_on_an_api_vendor_opens_no_tmux_window() {
    let custom = custom_http("hubreg-nowindow", None, None);
    for vendor in ["kimi-api", "openrouter-api", custom.as_str()] {
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        let fake = FakeRuntime::default();
        let env = env_with(&home, &fake, &ProvisionedKeys);
        let out = spin(&store, &env, "ada", vendor).unwrap();
        assert!(fake.calls.borrow().is_empty(), "{vendor}: {:?}", fake.calls);
        assert_eq!(out.session_id, format!("{vendor}:ada"));
        assert_eq!(out.tmux_target, None, "{vendor}");
        assert!(!out.runtime_spawned && out.hosted && out.status == "running");
        let rec = record(&store, &out.session_id);
        assert_eq!(rec.tmux_target, None);
        assert!(!rec.runtime_spawned && rec.hosted && rec.status == "running");
        // The agent is registered as for a CLI vendor.
        assert_eq!(
            store.agent_by_name("ada").unwrap().unwrap().status,
            AgentStatus::Active
        );
    }
}

#[test]
fn a_cli_vendor_still_opens_its_window() {
    let custom = custom_cli("hubreg-cli");
    for vendor in [
        "claude",
        "codex",
        "antigravity",
        "grok",
        "lemonade",
        "ollama",
        custom.as_str(),
    ] {
        let store = MemStore::default();
        let home = TempDir::new().unwrap();
        let _trusted = trusted_codex_home(home.path(), &std::env::current_dir().unwrap());
        let fake = FakeRuntime::default();
        let env = env_with(&home, &fake, &ProvisionedKeys);
        let out = spin(&store, &env, "ada", vendor).unwrap();
        assert_eq!(*fake.calls.borrow(), [format!("spawn Ada:{vendor}")]);
        assert!(out.runtime_spawned);
        assert_eq!(out.tmux_target, Some(format!("Ada:{vendor}")));
        assert!(record(&store, &out.session_id).runtime_spawned);
    }
}

#[test]
fn teardown_and_restart_of_an_api_session_touch_no_tmux_session() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    // Someone else's tmux session `Ada` runs: an API session must neither kill nor reopen it.
    let fake = FakeRuntime::running(&["Ada"]);
    let env = env_with(&home, &fake, &ProvisionedKeys);
    spin(&store, &env, "ada", "kimi-api").unwrap();

    let restarted = restart_hosted_session(&store, &env, "kimi-api:ada", "owner").unwrap();
    assert_eq!(restarted.record.restart_count, 1);
    assert!(!restarted.record.runtime_spawned && restarted.record.tmux_target.is_none());

    let target = SessionTarget::resolve(&store, "kimi-api:ada", None).unwrap();
    let out = teardown_session(&store, &env, &target, "owner", Caller::Owner, |_| {}).unwrap();
    assert_eq!(out.status, "decommissioned");
    assert!(!out.runtime_stopped);
    assert!(fake.calls.borrow().is_empty(), "{:?}", fake.calls);
    assert!(fake.is_live("Ada"));
    assert_eq!(
        store.agent_by_name("ada").unwrap().unwrap().status,
        AgentStatus::Retired
    );
}

#[test]
fn an_api_session_does_not_inherit_a_runtime_flag() {
    // A legacy record that claims a runtime (set by hand) is cleared by a fresh spin-up.
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    spin(&store, &env, "ada", "kimi-api").unwrap();
    let mut rec = record(&store, "kimi-api:ada");
    rec.runtime_spawned = true;
    persist_hosted_session(&store, &rec, "owner").unwrap();
    spin(&store, &env, "ada", "kimi-api").unwrap();
    assert!(!record(&store, "kimi-api:ada").runtime_spawned);
    assert!(fake.calls.borrow().is_empty());
}

#[test]
fn remodel_between_a_cli_and_an_api_vendor_in_both_directions() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let _trusted = trusted_codex_home(home.path(), &std::env::current_dir().unwrap());
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    spin(&store, &env, "ada", "claude").unwrap();
    assert!(fake.is_live("Ada"));

    // CLI -> API: the old window is stopped, no new one opens.
    let out = remodel(&store, &env, "claude:ada", "kimi-api").unwrap();
    assert_eq!(out.session_id, "kimi-api:ada");
    assert_eq!(out.from_vendor, "claude");
    assert!(out.runtime_stopped);
    assert_eq!(out.tmux_target, None);
    assert!(!fake.is_live("Ada"));
    assert_eq!(*fake.calls.borrow(), ["spawn Ada:claude", "kill Ada"]);
    let rec = record(&store, "kimi-api:ada");
    assert!(!rec.runtime_spawned && rec.tmux_target.is_none() && rec.status == "running");
    assert_eq!(record(&store, "claude:ada").status, "decommissioned");

    // API -> API, the source being a hyphenated id found from the session id alone.
    let out = remodel(&store, &env, "kimi-api:ada", "openrouter-api").unwrap();
    assert_eq!(out.from_vendor, "kimi-api");
    assert_eq!(out.session_id, "openrouter-api:ada");
    assert_eq!(fake.calls.borrow().len(), 2, "no tmux call for API vendors");

    // API -> CLI: nothing to stop, the new window opens.
    let out = remodel(&store, &env, "openrouter-api:ada", "codex").unwrap();
    assert_eq!(out.session_id, "codex:ada");
    assert!(!out.runtime_stopped);
    assert_eq!(out.tmux_target.as_deref(), Some("Ada:codex"));
    assert!(fake.is_live("Ada"));
    assert!(record(&store, "codex:ada").runtime_spawned);
}

#[test]
fn remodel_accepts_a_custom_vendor_as_target_and_as_source() {
    let custom = custom_http("hubreg-remodel", None, None);
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    spin(&store, &env, "ada", "claude").unwrap();
    let out = remodel(&store, &env, "claude:ada", &custom).unwrap();
    assert_eq!(out.session_id, format!("{custom}:ada"));
    assert!(
        out.warnings
            .iter()
            .any(|w| w.contains("project AGENTS.md unavailable"))
    );
    // The custom id, hyphenated, is read back as the source of the next remodel, and a failed
    // remodel can be restored onto it.
    let target = SessionTarget::resolve(&store, &format!("{custom}:ada"), None).unwrap();
    let plan = plan_remodel(
        &store,
        &env,
        &target,
        &RemodelRequest {
            vendor: "claude".into(),
            ..RemodelRequest::default()
        },
        Caller::Peer,
    )
    .unwrap();
    assert_eq!(plan.from_vendor, custom);
    assert_eq!(
        plan.restore.as_ref().map(|r| r.vendor.as_str()),
        Some(custom.as_str())
    );
    let out = remodel(&store, &env, &format!("{custom}:ada"), "claude").unwrap();
    assert_eq!(out.from_vendor, custom);

    let err = remodel(&store, &env, "claude:ada", "not-a-vendor").unwrap_err();
    assert!(matches!(err, LifecycleError::Invalid(m) if m.starts_with("vendor must be one of")));
}

// ------------------------------------------------------------------- API key check

#[test]
fn spin_up_on_an_api_vendor_without_its_key_is_refused_before_any_side_effect() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let keys = FakeKeys::default();
    let env = env_with(&home, &fake, &keys);
    let err = spin(&store, &env, "ada", "kimi-api").unwrap_err();
    assert!(matches!(err, LifecycleError::Conflict(_)), "{err:?}");
    assert_eq!(err.status(), 409);
    let message = err.to_string();
    for needle in [
        "kimi-api",
        "MOONSHOT_API_KEY",
        "environment variable",
        "Vault secret",
    ] {
        assert!(message.contains(needle), "{needle} in {message}");
    }
    assert!(store.agent_by_name("ada").unwrap().is_none());
    assert!(list_hosted_sessions(&store).unwrap().is_empty());
    assert!(fake.calls.borrow().is_empty());
    assert!(!keys.asked.borrow().is_empty());

    // With the key, the same request succeeds.
    let keys = FakeKeys {
        have: vec!["MOONSHOT_API_KEY".into()],
        ..FakeKeys::default()
    };
    let env = env_with(&home, &fake, &keys);
    spin(&store, &env, "ada", "kimi-api").unwrap();
    assert_eq!(record(&store, "kimi-api:ada").status, "running");
}

#[test]
fn a_local_engine_and_a_cli_vendor_need_no_key() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let keys = FakeKeys::default();
    let env = env_with(&home, &fake, &keys);
    spin(&store, &env, "ada", "ollama").unwrap();
    spin(&store, &env, "bob", "lemonade").unwrap();
    spin(&store, &env, "cy", "claude").unwrap();
    assert!(keys.asked.borrow().is_empty(), "{:?}", keys.asked);
}

#[test]
fn a_custom_vendor_key_is_found_under_either_of_its_names() {
    let custom = custom_http(
        "hubreg-keyed",
        Some("HUBREG_KEYED_ENV"),
        Some("HUBREG_KEYED_SECRET"),
    );
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    for (have, ok) in [
        (vec![], false),
        (vec!["HUBREG_KEYED_ENV"], true),
        (vec!["HUBREG_KEYED_SECRET"], true),
        (vec!["OTHER"], false),
    ] {
        let store = MemStore::default();
        let keys = FakeKeys {
            have: have.iter().map(ToString::to_string).collect(),
            ..FakeKeys::default()
        };
        let env = env_with(&home, &fake, &keys);
        let out = spin(&store, &env, "ada", &custom);
        assert_eq!(out.is_ok(), ok, "{have:?}: {out:?}");
        if let Err(e) = out {
            let message = e.to_string();
            assert!(
                message.contains(&custom)
                    && message.contains("HUBREG_KEYED_ENV")
                    && message.contains("HUBREG_KEYED_SECRET"),
                "{message}"
            );
        }
    }
}

#[test]
fn a_remodel_onto_an_api_vendor_without_its_key_changes_nothing() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    spin(&store, &env, "ada", "claude").unwrap();
    let before_calls = fake.calls.borrow().clone();

    let keys = FakeKeys::default();
    let env = env_with(&home, &fake, &keys);
    for mode in [None, Some("prepare")] {
        let target = SessionTarget::resolve(&store, "claude:ada", None).unwrap();
        let req = RemodelRequest {
            vendor: "kimi-api".into(),
            mode: mode.map(str::to_string),
            ..RemodelRequest::default()
        };
        let err = remodel_session(&store, &env, &target, &req, "owner", Caller::Owner, |_| {})
            .unwrap_err();
        assert!(matches!(err, LifecycleError::Conflict(_)), "{err:?}");
        assert!(err.to_string().contains("MOONSHOT_API_KEY"));
    }
    assert_eq!(*fake.calls.borrow(), before_calls);
    assert!(fake.is_live("Ada"));
    let rec = record(&store, "claude:ada");
    assert_eq!(rec.status, "running");
    assert!(rec.runtime_spawned);
    assert_eq!(
        store.agent_by_name("ada").unwrap().unwrap().status,
        AgentStatus::Active
    );
    assert!(
        list_hosted_sessions(&store)
            .unwrap()
            .iter()
            .all(|r| r.vendor == "claude")
    );
    // No handoff was written either.
    assert!(
        store
            .get_state_by_key(
                &StateScope::Workspace,
                StateConcern::Handoff,
                &remodel_handoff_slug("ada"),
            )
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_host_probe_reads_vault_metadata_and_a_missing_vault_is_not_a_key() {
    use fl_gate::{MASTER_KEY_LEN, SetSecretArgs, Vault};
    let home = TempDir::new().unwrap();
    let probe = HostKeyProbe;
    // An environment variable that is not set, and no vault file.
    let unset = "FL_HUBREG_NEVER_SET_API_KEY_9F3A";
    assert!(!probe.key_provisioned(Some(home.path()), Some(unset), Some("HUBREG_VAULT_KEY")));
    let vault_path = crate::runtime_matrix::vault_path_for_home(Some(home.path()));
    assert!(!vault_path.exists(), "probing creates no vault");

    let mut vault = Vault::open(vault_path, [7u8; MASTER_KEY_LEN]).unwrap();
    vault
        .set(SetSecretArgs {
            name: "HUBREG_VAULT_KEY".into(),
            value: "not-a-real-key".into(),
            description: None,
            allowed_hosts: Vec::new(),
            allowed_methods: Vec::new(),
            allowed_agents: Vec::new(),
            allow_private_network: false,
            lease_ttl_secs: None,
            ..Default::default()
        })
        .unwrap();
    assert!(probe.key_provisioned(Some(home.path()), Some(unset), Some("HUBREG_VAULT_KEY")));
    assert!(probe.key_provisioned(Some(home.path()), None, Some("hubreg_vault_key")));
    assert!(!probe.key_provisioned(Some(home.path()), Some(unset), Some("HUBREG_OTHER_KEY")));
    assert!(!probe.key_provisioned(Some(home.path()), None, None));
}

#[test]
fn env_values_count_as_a_key_only_when_not_blank() {
    assert!(env_value_present(Some("sk-abc")));
    assert!(env_value_present(Some(" sk-abc ")));
    for blank in [None, Some(""), Some("   "), Some("\t\n")] {
        assert!(!env_value_present(blank), "{blank:?}");
    }
}

#[test]
fn the_host_probe_does_not_count_an_expired_vault_secret() {
    use fl_gate::{MASTER_KEY_LEN, SetSecretArgs, Vault};
    let home = TempDir::new().unwrap();
    let vault_path = crate::runtime_matrix::vault_path_for_home(Some(home.path()));
    let mut vault = Vault::open(vault_path, [7u8; MASTER_KEY_LEN]).unwrap();
    for (name, ttl) in [
        ("HUBREG_EXPIRED_KEY", Some(0)),
        ("HUBREG_LEASED_KEY", Some(3_600)),
    ] {
        vault
            .set(SetSecretArgs {
                name: name.into(),
                value: "not-a-real-key".into(),
                description: None,
                allowed_hosts: Vec::new(),
                allowed_methods: Vec::new(),
                allowed_agents: Vec::new(),
                allow_private_network: false,
                lease_ttl_secs: ttl,
                ..Default::default()
            })
            .unwrap();
    }
    // A zero-second lease expires the moment the clock ticks past it.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let probe = HostKeyProbe;
    let unset = "FL_HUBREG_NEVER_SET_API_KEY_9F3B";
    assert!(!probe.key_provisioned(Some(home.path()), Some(unset), Some("HUBREG_EXPIRED_KEY")));
    // An unexpired lease, and a secret that never expires, still count.
    assert!(probe.key_provisioned(Some(home.path()), Some(unset), Some("HUBREG_LEASED_KEY")));
}

// --------------------------------------------------------- slug sharing (hyphenated ids)

fn stored_record(session_id: &str) -> HostedSessionRecord {
    let (vendor, persona) = session_id.split_once(':').unwrap();
    HostedSessionRecord {
        session_protocol: fl_core::SessionProtocolKind::Native,
        acp_session_id: None,
        acp_generation: None,
        acp_profile_fingerprint: None,
        acp_assignment: None,
        acp_uncertain_permission_fences: Vec::new(),
        session_id: session_id.into(),
        persona: persona.into(),
        project: "FerroLoop".into(),
        role: "assistant".into(),
        vendor: vendor.into(),
        model: None,
        thinking_level: None,
        posture: fl_core::permissions::Posture::Auto,
        launch_permission: None,
        permission_preset: None,
        permission_preset_confirmed: false,
        confirmed_permission: None,
        node_id: DEFAULT_NODE_ID.into(),
        hosted: true,
        status: STATUS_RUNNING.into(),
        block: None,
        stop_reason: None,
        launch_prerequisite_detail: None,
        restart_policy: "on-failure".into(),
        restart_count: 0,
        tmux_target: None,
        host_session_id: None,
        cwd: None,
        context_window: None,
        hydration_dispatched: false,
        hydration_status: crate::lifecycle::HydrationStatus::Unconfirmed,
        hydration_generation: None,
        runtime_spawned: false,
        tombstone_ids: Vec::new(),
        vendor_session_id: None,
        pid: None,
        runtime_leader_pid: None,
        pid_start_time: None,
        created_at_ms: 1,
        updated_at_ms: 1,
        supervisor_transfer: false,
        decommission_prepared_at_ms: None,
    }
}

#[test]
fn a_plugin_vendor_that_extends_a_built_in_id_disables_no_built_in() {
    // `claude-code` extends the built-in `claude`: the longer id is allowed every persona and the
    // shorter id loses only the personas that would collide with it.
    let plugin = custom_cli("claude-code");
    let validate = |vendor: &str, persona: &str| req(persona, vendor).validate();
    for persona in ["ada", "code-ada", "bob", "x-y"] {
        validate(&plugin, persona).unwrap_or_else(|e| panic!("{plugin}:{persona}: {e}"));
    }
    for vendor in spin_up_vendor_ids()
        .into_iter()
        .filter(|v| VendorRegistry::is_builtin(v))
    {
        validate(&vendor, "ada").unwrap_or_else(|e| panic!("{vendor}:ada: {e}"));
    }
    let LifecycleError::Invalid(message) = validate("claude", "code-ada").unwrap_err() else {
        panic!("claude:code-ada must be Invalid");
    };
    assert!(message.contains("`claude-code:ada`"), "{message}");
    // The remainder must itself be a persona: `claude:code-9` collides with nothing.
    validate("claude", "code-9").unwrap();
    validate("claude", "codex").unwrap();
}

#[test]
fn the_stored_slug_conflict_holds_in_both_orders() {
    let short = custom_cli("hubreg-order");
    let long = custom_cli("hubreg-order-y");
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    // A live session of the longer id first: the shorter id's colliding persona is refused by
    // validation (400), and its stored record would be refused by the store (409).
    let store = MemStore::default();
    spin(&store, &env, "ada", &long).unwrap();
    let err = spin(&store, &env, "y-ada", &short).unwrap_err();
    assert!(matches!(err, LifecycleError::Invalid(_)), "{err:?}");
    let err = persist_hosted_session(&store, &stored_record(&format!("{short}:y-ada")), "owner")
        .unwrap_err();
    assert!(matches!(err, LifecycleError::Conflict(_)), "{err:?}");
    assert!(err.to_string().contains(&format!("{long}:ada")), "{err}");
    // A live record of the shorter id first (written before the longer vendor existed): the
    // longer id's session is refused with a Conflict, and the record stays.
    let store = MemStore::default();
    persist_hosted_session(&store, &stored_record(&format!("{short}:y-bob")), "owner").unwrap();
    let err = spin(&store, &env, "bob", &long).unwrap_err();
    assert!(matches!(err, LifecycleError::Conflict(_)), "{err:?}");
    assert!(err.to_string().contains(&format!("{short}:y-bob")), "{err}");
    assert!(store.agent_by_name("bob").unwrap().is_none());
    assert_eq!(record(&store, &format!("{short}:y-bob")).status, "running");
}

#[test]
fn a_stored_record_of_another_session_id_on_the_same_slug_is_never_overwritten() {
    // `ghost` is not a registered vendor (a legacy record), so only the stored record can
    // reveal that `ghost-y:ada` shares the slug of `ghost:y-ada`.
    let ghost_y = custom_cli("hubreg-ghost-y");
    let legacy = "hubreg-ghost:y-ada";
    assert_eq!(
        hosted_session_slug(legacy),
        hosted_session_slug(&format!("{ghost_y}:ada"))
    );
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    persist_hosted_session(&store, &stored_record(legacy), "owner").unwrap();
    let before = list_hosted_sessions(&store).unwrap();

    // The persistence itself refuses.
    let err = persist_hosted_session(&store, &stored_record(&format!("{ghost_y}:ada")), "owner")
        .unwrap_err();
    assert!(matches!(err, LifecycleError::Conflict(_)), "{err:?}");
    assert!(err.to_string().contains(legacy), "{err}");

    // A spin-up refuses before it registers the agent or touches the runtime.
    let err = spin(&store, &env, "ada", &ghost_y).unwrap_err();
    assert!(matches!(err, LifecycleError::Conflict(_)), "{err:?}");
    assert!(err.to_string().contains(legacy), "{err}");
    assert!(store.agent_by_name("ada").unwrap().is_none());
    assert!(fake.calls.borrow().is_empty());
    assert_eq!(list_hosted_sessions(&store).unwrap(), before);

    // The same id updates its own record.
    let mut own = stored_record(legacy);
    own.restart_count = 3;
    persist_hosted_session(&store, &own, "owner").unwrap();
    assert_eq!(record(&store, legacy).restart_count, 3);
}

#[test]
fn a_remodel_onto_a_session_id_that_shares_a_stored_slug_changes_nothing() {
    let ghost_y = custom_cli("hubreg-ghost2-y");
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    spin(&store, &env, "ada", "claude").unwrap();
    persist_hosted_session(&store, &stored_record("hubreg-ghost2:y-ada"), "owner").unwrap();
    let before_calls = fake.calls.borrow().clone();

    let err = remodel(&store, &env, "claude:ada", &ghost_y).unwrap_err();
    assert!(matches!(err, LifecycleError::Conflict(_)), "{err:?}");
    assert_eq!(*fake.calls.borrow(), before_calls);
    assert!(fake.is_live("Ada"));
    assert_eq!(record(&store, "claude:ada").status, "running");
    assert_eq!(
        record(&store, "hubreg-ghost2:y-ada").vendor,
        "hubreg-ghost2"
    );
}

// ------------------------------------------------------------ restore skips the key check

#[test]
fn the_restore_after_a_failed_remodel_does_not_need_the_old_vendors_key() {
    let old = custom_http("hubreg-restore", Some("HUBREG_RESTORE_ENV"), None);
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let _trusted = trusted_codex_home(home.path(), &std::env::current_dir().unwrap());
    let fake = FakeRuntime::default();
    let with_key = FakeKeys {
        have: vec!["HUBREG_RESTORE_ENV".into()],
        ..FakeKeys::default()
    };
    spin(&store, &env_with(&home, &fake, &with_key), "ada", &old).unwrap();

    // The key has vanished by the time of the remodel; the target is a CLI that needs none, and
    // its spin-up fails.
    let no_key = FakeKeys::default();
    let env = env_with(&home, &fake, &no_key);
    FAIL_SPIN_UP_VENDORS.with_borrow_mut(|v| v.push("codex".into()));
    let out = remodel(&store, &env, &format!("{old}:ada"), "codex");
    FAIL_SPIN_UP_VENDORS.with_borrow_mut(Vec::clear);
    let LifecycleError::Partial {
        message,
        restored_session_id,
    } = out.unwrap_err()
    else {
        panic!("a failed spin-up is a partial remodel");
    };
    assert_eq!(restored_session_id, Some(format!("{old}:ada")), "{message}");
    assert!(!message.contains("DOWN"), "{message}");
    assert_eq!(record(&store, &format!("{old}:ada")).status, "running");
    assert_eq!(
        store.agent_by_name("ada").unwrap().unwrap().status,
        AgentStatus::Active
    );

    // A plain spin-up still checks the key.
    let err = spin(&store, &env, "bob", &old).unwrap_err();
    assert!(matches!(err, LifecycleError::Conflict(_)), "{err:?}");
}

// ------------------------------------------------------------------- thinking level

#[test]
fn thinking_level_is_validated_trimmed_and_must_be_a_plain_token() {
    let ok = SpinUpRequest {
        thinking_level: Some("  high ".into()),
        ..req("ada", "claude")
    };
    assert_eq!(
        ok.validate().unwrap().thinking_level.as_deref(),
        Some("high")
    );
    let blank = SpinUpRequest {
        thinking_level: Some("   ".into()),
        ..req("ada", "claude")
    };
    assert_eq!(blank.validate().unwrap().thinking_level, None);
    for bad in ["high; rm", "hi\"gh", "high\nlow", "--model", "a b"] {
        let r = SpinUpRequest {
            thinking_level: Some(bad.into()),
            ..req("ada", "claude")
        };
        assert!(
            matches!(r.validate(), Err(LifecycleError::Invalid(_))),
            "{bad:?}"
        );
    }
}

#[test]
fn spin_up_launches_records_and_reports_the_thinking_level() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    let request = SpinUpRequest {
        model: Some("opus".into()),
        thinking_level: Some("high".into()),
        ..req("ada", "claude")
    };
    let out = spin_up(&store, &env, &request, "owner", Caller::Owner).unwrap();
    assert_eq!(out.thinking_level.as_deref(), Some("high"));
    assert_eq!(
        record(&store, "claude:ada").thinking_level.as_deref(),
        Some("high")
    );
    let launches = fake.launches.borrow();
    let argv = &launches[0].1.as_ref().unwrap().argv;
    assert!(
        argv.windows(2).any(|w| w == ["--effort", "high"]),
        "{argv:?}"
    );
}

#[test]
fn a_hosted_record_without_thinking_level_still_deserializes() {
    let store = MemStore::default();
    let rec = record_after_spin(&store);
    let mut value = serde_json::to_value(&rec).unwrap();
    assert!(value.get("thinking_level").is_none(), "none is not written");
    value.as_object_mut().unwrap().remove("thinking_level");
    let back: HostedSessionRecord = serde_json::from_value(value).unwrap();
    assert_eq!(back.thinking_level, None);
}

fn record_after_spin(store: &MemStore) -> HostedSessionRecord {
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    let out = spin(store, &env, "ada", "claude").unwrap();
    record(store, &out.session_id)
}

#[test]
fn set_hosted_session_model_persists_a_given_level_and_clears_a_stale_one() {
    let store = MemStore::default();
    record_after_spin(&store);
    let rec = set_hosted_session_model(&store, &["claude:ada"], "opus", Some("max"), "owner")
        .unwrap()
        .unwrap();
    assert_eq!(rec.thinking_level.as_deref(), Some("max"));
    let rec = set_hosted_session_model(&store, &["claude:ada"], "sonnet", None, "owner")
        .unwrap()
        .unwrap();
    assert_eq!(rec.model.as_deref(), Some("sonnet"));
    assert_eq!(
        rec.thinking_level, None,
        "a model-only switch clears the stale level"
    );
}

#[test]
fn thinking_level_is_rejected_for_hostile_values_on_every_vendor() {
    for bad in [
        "high; rm",
        "hi\"gh",
        "high\nlow",
        "--model",
        "a b",
        "",
        "'x'",
    ] {
        for vendor in ["claude", "codex", "antigravity", "muse"] {
            let r = SpinUpRequest {
                model: Some("opus".into()),
                thinking_level: Some(bad.into()),
                ..req("ada", vendor)
            };
            // An empty level is "not given" (trimmed to None); the rest must be refused.
            if bad.is_empty() {
                assert_eq!(r.validate().unwrap().thinking_level, None);
            } else {
                assert!(
                    matches!(r.validate(), Err(LifecycleError::Invalid(_))),
                    "{vendor} {bad:?}"
                );
            }
        }
    }
}

#[test]
fn muse_accepts_its_eight_reasoning_effort_tiers_and_refuses_unknown_levels() {
    for level in [
        "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra", "HIGH", " Ultra ",
    ] {
        let r = SpinUpRequest {
            thinking_level: Some(level.into()),
            ..req("ada", "muse")
        };
        assert_eq!(
            r.validate().unwrap().thinking_level.as_deref(),
            Some(level.trim()),
            "{level}"
        );
    }
    let bad = SpinUpRequest {
        thinking_level: Some("extreme".into()),
        ..req("ada", "muse")
    };
    let err = bad.validate().unwrap_err().to_string();
    assert!(
        err.contains("none, minimal, low, medium, high, xhigh, max, ultra"),
        "{err}"
    );
}

#[test]
fn antigravity_accepts_only_low_medium_high_xhigh_and_needs_a_model() {
    for level in ["low", "medium", "HIGH", "xhigh", " XHigh "] {
        let r = SpinUpRequest {
            model: Some("gemini-helium".into()),
            thinking_level: Some(level.into()),
            ..req("ada", "antigravity")
        };
        assert!(r.validate().is_ok(), "{level}");
    }
    let max = SpinUpRequest {
        model: Some("gemini-helium".into()),
        thinking_level: Some("max".into()),
        ..req("ada", "antigravity")
    };
    let err = max.validate().unwrap_err().to_string();
    assert!(err.contains("low, medium, high or xhigh"), "{err}");
    let no_model = SpinUpRequest {
        thinking_level: Some("high".into()),
        ..req("ada", "antigravity")
    };
    let err = no_model.validate().unwrap_err().to_string();
    assert!(err.contains("pass a model"), "{err}");
    let orch_high = SpinUpRequest {
        model: Some("gemini-pro-orchestrator-neon".into()),
        thinking_level: Some("high".into()),
        ..req("ada", "antigravity")
    };
    assert!(orch_high.validate().is_err());
    let oss_high = SpinUpRequest {
        model: Some("gpt-oss-120b".into()),
        thinking_level: Some("high".into()),
        ..req("ada", "antigravity")
    };
    assert!(oss_high.validate().is_err());
    let oss_medium = SpinUpRequest {
        model: Some("gpt-oss-120b".into()),
        thinking_level: Some("medium".into()),
        ..req("ada", "antigravity")
    };
    assert!(oss_medium.validate().is_ok());
}

#[test]
fn vendors_that_ignore_the_level_reject_it() {
    for vendor in ["grok", "lemonade", "ollama"] {
        let r = SpinUpRequest {
            thinking_level: Some("high".into()),
            ..req("ada", vendor)
        };
        let err = r.validate().unwrap_err().to_string();
        assert!(
            err.contains("does not support thinking_level"),
            "{vendor}: {err}"
        );
    }
}

#[test]
fn claude_codex_and_muse_accept_a_level_without_a_model() {
    for vendor in ["claude", "codex", "muse"] {
        let r = SpinUpRequest {
            thinking_level: Some("high".into()),
            ..req("ada", vendor)
        };
        assert_eq!(
            r.validate().unwrap().thinking_level.as_deref(),
            Some("high")
        );
    }
}

#[test]
fn restart_after_a_model_only_switch_relaunches_without_the_stale_effort() {
    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);
    let request = SpinUpRequest {
        model: Some("opus".into()),
        thinking_level: Some("high".into()),
        ..req("ada", "claude")
    };
    spin_up(&store, &env, &request, "owner", Caller::Owner).unwrap();
    set_hosted_session_model(&store, &["claude:ada"], "sonnet", None, "owner").unwrap();
    // The first window died, so the restart opens a new one.
    fake.live.borrow_mut().clear();
    let before = fake.launches.borrow().len();
    super::tests::stage_fresh_assignment(&store, "claude:ada");
    restart_hosted_session(&store, &env, "claude:ada", "owner").unwrap();
    let launches = fake.launches.borrow();
    assert_eq!(launches.len(), before + 1, "restart relaunched");
    let argv = &launches.last().unwrap().1.as_ref().unwrap().argv;
    assert!(
        argv.windows(2).any(|w| w == ["--model", "sonnet"]),
        "{argv:?}"
    );
    assert!(!argv.iter().any(|a| a == "--effort"), "{argv:?}");
}

#[cfg(unix)]
#[test]
fn antigravity_hosted_spin_up_restart_and_remodel_preserve_xhigh_and_reject_bad_models() {
    use std::os::unix::fs::PermissionsExt;

    let store = MemStore::default();
    let home = TempDir::new().unwrap();
    let bin = home.path().join(".local/bin/agy");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(
        &bin,
        "#!/bin/sh\n\
         if [ \"$1\" = --version ]; then\n\
           echo 1.6.4\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = --no-server ] && [ \"$2\" = models ]; then\n\
           printf 'gemini-helium-xhigh\\tGemini Helium (XHigh)\\n'\n\
           printf 'gemini-helium-medium\\tGemini Helium (Medium)\\n'\n\
           printf 'gemini-4-carbon-high\\tGemini Carbon (High)\\n'\n\
           printf 'gemini-pro-orchestrator-neon\\tOrchestrator (Neon)\\n'\n\
           printf 'future-cli-unsuffixed\\tFuture CLI Model\\n'\n\
           exit 0\n\
         fi\n\
         exit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();

    struct RestoreHostAdapters(Option<fl_core::VendorHostAdapterRegistry>);
    impl Drop for RestoreHostAdapters {
        fn drop(&mut self) {
            TEST_HOST_ADAPTER_REGISTRY.replace(self.0.take());
        }
    }
    let _host_adapters = RestoreHostAdapters(TEST_HOST_ADAPTER_REGISTRY.replace(Some(
        fl_vendor_adapter_compat::default_vendor_host_adapter_registry(),
    )));
    let _remote = TestRemoteControl::set(true);
    let _agy_remote = TestAntigravityRemoteControl::set(None);
    let fake = FakeRuntime::default();
    let env = env_with(&home, &fake, &ProvisionedKeys);

    // 1. Reject malformed and unavailable model IDs visibly before spawning.
    for (bad_model, bad_effort) in [
        ("gemini-helium-xhigh-medium", None),
        ("gemini-4-carbon-xhigh", None),
        ("gemini-4-carbon", Some("xhigh")),
        ("nonexistent-model-high", None),
        ("future-cli-unsuffixed", Some("high")),
    ] {
        let bad_req = SpinUpRequest {
            model: Some(bad_model.into()),
            thinking_level: bad_effort.map(str::to_owned),
            ..req("keira", "antigravity")
        };
        let err = spin_up(&store, &env, &bad_req, "owner", Caller::Owner).unwrap_err();
        assert!(
            matches!(err, LifecycleError::Invalid(_)),
            "expected Invalid for ({bad_model}, {bad_effort:?}), got {err:?}"
        );
        assert!(
            fake.launches.borrow().is_empty(),
            "rejected model must not spawn: ({bad_model}, {bad_effort:?})"
        );
    }

    // 2. Spin-up with `gemini-helium-xhigh` preserves the native ID and omits `--remote-control`.
    let xhigh_req = SpinUpRequest {
        model: Some("gemini-helium-xhigh".into()),
        ..req("keira", "antigravity")
    };
    let spun = spin_up(&store, &env, &xhigh_req, "owner", Caller::Owner).unwrap();
    {
        let launches = fake.launches.borrow();
        let argv = &launches.last().unwrap().1.as_ref().unwrap().argv;
        assert!(
            argv.windows(2)
                .any(|w| w == ["--model", "gemini-helium-xhigh"]),
            "{argv:?}"
        );
        assert!(
            !argv.iter().any(|arg| arg == "--remote-control"),
            "{argv:?}"
        );
        assert!(
            argv.iter().any(|arg| arg == "--prompt-interactive"),
            "{argv:?}"
        );
    }

    // 3. Restart on a bound conversation preserves `gemini-helium-xhigh` intact.
    #[cfg(target_os = "linux")]
    {
        fake.live.borrow_mut().clear();
        interactive_resume::fixture::bind(&store, &spun.session_id);
        restart_hosted_session(&store, &env, &spun.session_id, "owner").unwrap();
        let launches = fake.launches.borrow();
        let argv = &launches.last().unwrap().1.as_ref().unwrap().argv;
        assert!(
            argv.windows(2)
                .any(|w| w == ["--model", "gemini-helium-xhigh"]),
            "{argv:?}"
        );
        assert!(
            argv.windows(2)
                .any(|w| w == ["--conversation", interactive_resume::fixture::NATIVE_ID]),
            "{argv:?}"
        );
        assert!(
            !argv.iter().any(|arg| arg == "--remote-control"),
            "{argv:?}"
        );
    }

    // 4. Remodel to a CLI-discovered unsuffixed model preserves it verbatim without `-medium`.
    let target = SessionTarget::resolve(&store, &spun.session_id, None).unwrap();
    let remodel_req = RemodelRequest {
        vendor: "antigravity".into(),
        model: Some("future-cli-unsuffixed".into()),
        mode: Some("execute".into()),
        ..RemodelRequest::default()
    };
    remodel_session(
        &store,
        &env,
        &target,
        &remodel_req,
        "owner",
        Caller::Owner,
        |_| {},
    )
    .unwrap();
    let launches = fake.launches.borrow();
    let argv = &launches.last().unwrap().1.as_ref().unwrap().argv;
    assert!(
        argv.windows(2)
            .any(|w| w == ["--model", "future-cli-unsuffixed"]),
        "{argv:?}"
    );
    assert!(
        !argv.iter().any(|arg| arg == "--remote-control"),
        "{argv:?}"
    );
}
