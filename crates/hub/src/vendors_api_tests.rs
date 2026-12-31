//! `GET /api/v1/vendors` and `GET /api/v1/vendors/{id}/catalog` with fake vendors: list order
//! and capabilities, errors, the per-vendor cache (wait, hit, expiry, cache-file re-reads, single
//! flight, back-off, validation) and Owner-only refresh.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};

use fl_core::VendorAdapterError;
use fl_core::permissions::{Posture, Preset, SandboxChoice, UnenforcedDefaults};
use fl_core::pr_policy::ReviewerApps;
use fl_core::vendor_adapter::{
    Adapter, AdapterDescriptor, Catalog, CatalogContext, CatalogRegistry, CatalogSource,
    ColourToken, EffortOption, ModelOption, PermissionModeOption, PermissionPreset, Provenance,
    VendorCatalog,
};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::*;
use crate::{HttpRequest, HubServerConfig, HubState, handle_http_request};

const OWNER: &str = "owner-tok-secret";
const PEER: &str = "peer-tok-secret";
const SECRET_PATH: &str = "/home/someone/.quillfast/models.json";

type Behaviour = Box<dyn Fn(usize, &CatalogContext<'_>) -> CatalogResult + Send + Sync>;
type CatalogResult = Result<VendorCatalog, VendorAdapterError>;

/// A made-up vendor. `behaviour` gets the 1-based call number.
struct FakeVendor {
    id: &'static str,
    label: &'static str,
    colour: ColourToken,
    built_in: VendorCatalog,
    behaviour: Behaviour,
    /// `descriptor()` panics.
    descriptor_panics: bool,
    /// `built_in()` panics.
    built_in_panics: bool,
    /// `reads_vendor_files()` answer.
    reads_files: bool,
    /// `reads_vendor_files()` panics.
    reads_files_panics: bool,
    calls: AtomicUsize,
    seen: Mutex<Option<(Option<PathBuf>, Option<OsString>)>>,
}

impl std::fmt::Debug for FakeVendor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeVendor").field("id", &self.id).finish()
    }
}

impl Adapter for FakeVendor {
    fn vendor_id(&self) -> &'static str {
        self.id
    }
}

impl Catalog for FakeVendor {
    fn descriptor(&self) -> AdapterDescriptor {
        assert!(!self.descriptor_panics, "fake descriptor panic");
        AdapterDescriptor {
            label: self.label.into(),
            colour: self.colour,
        }
    }

    fn built_in(&self) -> VendorCatalog {
        assert!(!self.built_in_panics, "fake built_in panic");
        self.built_in.clone()
    }

    fn catalog(&self, cx: &CatalogContext<'_>) -> CatalogResult {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        *self.seen.lock().unwrap() = Some((
            cx.home.map(PathBuf::from),
            cx.var("FL_TEST_CATALOG_SETTING"),
        ));
        (self.behaviour)(n, cx)
    }

    fn reads_vendor_files(&self) -> bool {
        assert!(!self.reads_files_panics, "fake reads_vendor_files panic");
        self.reads_files
    }
}

fn fake(
    id: &'static str,
    behaviour: impl Fn(usize, &CatalogContext<'_>) -> CatalogResult + Send + Sync + 'static,
) -> Arc<FakeVendor> {
    Arc::new(FakeVendor {
        id,
        label: "Fake Vendor",
        colour: ColourToken::Teal,
        built_in: catalog("built-in-model", Provenance::built_in()),
        behaviour: Box::new(behaviour),
        descriptor_panics: false,
        built_in_panics: false,
        reads_files: false,
        reads_files_panics: false,
        calls: AtomicUsize::new(0),
        seen: Mutex::new(None),
    })
}

/// A made-up vendor whose adapter reads files that the vendor CLI writes.
fn fake_reading_files(
    id: &'static str,
    behaviour: impl Fn(usize, &CatalogContext<'_>) -> CatalogResult + Send + Sync + 'static,
) -> Arc<FakeVendor> {
    let mut vendor = Arc::into_inner(fake(id, behaviour)).unwrap();
    vendor.reads_files = true;
    Arc::new(vendor)
}

fn calls(vendor: &FakeVendor) -> usize {
    vendor.calls.load(Ordering::SeqCst)
}

fn catalog(model: &str, models_source: Provenance) -> VendorCatalog {
    VendorCatalog {
        models: vec![ModelOption {
            id: model.into(),
            label: None,
            is_default: true,
            efforts: Vec::new(),
            default_effort: None,
            effort_required: false,
            context_window: None,
            selectable_windows: Vec::new(),
        }],
        models_source,
        permission_modes: vec![PermissionModeOption {
            posture: Posture::Auto,
            is_default: true,
        }],
        permission_presets: Vec::new(),
        permission_source: Provenance::built_in(),
    }
}

/// A catalog that `validate()` refuses: the same model twice.
fn invalid_catalog() -> VendorCatalog {
    let mut invalid = catalog("twice", Provenance::built_in());
    invalid.models.push(invalid.models[0].clone());
    invalid
}

fn cached(observed_at: SystemTime, max_age: Duration) -> Provenance {
    Provenance {
        source: CatalogSource::Cache,
        observed_at: Some(observed_at),
        max_age: Some(max_age),
    }
}

/// A live answer: the Hub re-reads it only when it expires.
fn live(observed_at: SystemTime, max_age: Duration) -> Provenance {
    Provenance {
        source: CatalogSource::Live,
        observed_at: Some(observed_at),
        max_age: Some(max_age),
    }
}

/// An answer from a vendor's cache file as the adapters give it: the file's write time and no
/// maximum age.
fn cache_file(written: SystemTime) -> Provenance {
    Provenance {
        source: CatalogSource::Cache,
        observed_at: Some(written),
        max_age: None,
    }
}

fn transport_error() -> VendorAdapterError {
    VendorAdapterError::Transport {
        vendor: "quillfast".into(),
        reason: format!("cannot read {SECRET_PATH}"),
    }
}

fn model_of(served: &Served) -> &str {
    &served.catalog.models[0].id
}

/// A fixed starting moment, and later moments from it.
struct Clock {
    wall: SystemTime,
    mono: Instant,
}

impl Clock {
    fn new() -> Self {
        Self {
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
            mono: Instant::now(),
        }
    }

    fn at(&self, secs: u64) -> At {
        At {
            wall: self.wall + Duration::from_secs(secs),
            mono: self.mono + Duration::from_secs(secs),
        }
    }
}

fn inputs() -> CatalogInputs {
    CatalogInputs {
        home: None,
        read_env: false,
    }
}

/// Puts `vendors` in this thread's catalog registry until dropped.
struct Installed;

fn install(vendors: &[Arc<FakeVendor>]) -> Installed {
    let mut registry = CatalogRegistry::default();
    for vendor in vendors {
        registry.register(Arc::clone(vendor) as Arc<dyn Catalog>);
    }
    TEST_CATALOG_REGISTRY.with(|slot| *slot.borrow_mut() = Some(registry));
    Installed
}

impl Drop for Installed {
    fn drop(&mut self) {
        TEST_CATALOG_REGISTRY.with(|slot| *slot.borrow_mut() = None);
    }
}

/// A Hub whose requests wait up to 5 s for an adapter call, so a test that expects the
/// adapter's answer does not depend on how fast the worker thread runs.
fn hub(tmp: &TempDir) -> HubState {
    let mut state = HubState::new(HubServerConfig {
        listen: "127.0.0.1:0".into(),
        store_path: tmp.path().join("store.redb"),
        repo_root: tmp.path().to_path_buf(),
        ui_dir: None,
        owner_login: "lmcfarlin".into(),
        reviewer_apps: ReviewerApps::default(),
        owner_token: Some(OWNER.into()),
        peer_token: Some(PEER.into()),
        trust_tailscale_headers: false,
        enable_terminal: false,
        session_ttl_secs: 3600,
        home_override: Some(tmp.path().to_path_buf()),
        isolate_lifecycle_runtime: false,
        github: crate::github_pr::HubGithub::default(),
    });
    state.vendor_catalogs = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    state
}

fn request(state: &HubState, method: &str, target: &str, token: Option<&str>) -> (u16, Value) {
    let mut req = HttpRequest::new(method, target);
    if let Some(t) = token {
        req = req.with_header("Authorization", format!("Bearer {t}"));
    }
    let resp = handle_http_request(state, &req);
    (resp.status, resp.json_value().unwrap_or(Value::Null))
}

fn get(state: &HubState, target: &str, token: &str) -> (u16, Value) {
    request(state, "GET", target, Some(token))
}

#[test]
fn list_orders_vendors_by_id_with_descriptor_and_catalog_capability() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let _installed = install(&[
        fake("zephyrine", |_, _| Err(transport_error())),
        fake("aurelith", |_, _| Err(transport_error())),
    ]);
    let (status, body) = get(&state, "/api/v1/vendors", PEER);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        json!({"vendors": [
            {
                "id": "aurelith",
                "label": "Fake Vendor",
                "colour": "teal",
                "capabilities": ["catalog"],
                "acp_supported": false,
                "acp_production_admitted": false,
                "acp_operation_support": null,
            },
            {
                "id": "zephyrine",
                "label": "Fake Vendor",
                "colour": "teal",
                "capabilities": ["catalog"],
                "acp_supported": false,
                "acp_production_admitted": false,
                "acp_operation_support": null,
            },
        ]})
    );
}

#[test]
fn list_exposes_acp_support_and_never_marks_unsupported_profile_production_admitted() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let _catalogs = install(&[
        fake(ANTIGRAVITY_VENDOR_ID, |_, _| Err(transport_error())),
        fake("aurelith", |_, _| Err(transport_error())),
    ]);
    let _interactive = crate::acp_controls_api::TestInteractiveSessionRegistry::install_defaults();
    let (status, body) = get(&state, "/api/v1/vendors", PEER);
    assert_eq!(status, 200, "{body}");
    let vendors = body["vendors"].as_array().unwrap();
    let acp = vendors.iter().find(|v| v["acp_supported"] == true).unwrap();
    assert_eq!(acp["acp_supported"], true);
    assert_eq!(acp["acp_production_admitted"], false);
    assert_eq!(acp["acp_operation_support"]["approvals"], "supported");
    assert_eq!(acp["acp_operation_support"]["interrupt"], "supported");
    assert_eq!(acp["acp_operation_support"]["reset"], "unsupported");
    assert_eq!(acp["acp_operation_support"]["compact"], "unsupported");
    assert_eq!(acp["acp_operation_support"]["thread_identity"], "supported");
    assert_eq!(acp["acp_operation_support"]["usage"], "unproven");

    let other = vendors.iter().find(|v| v["id"] == "aurelith").unwrap();
    assert_eq!(other["acp_supported"], false);
    assert_eq!(other["acp_production_admitted"], false);
    assert!(other["acp_operation_support"].is_null());
}

#[test]
fn list_is_empty_without_catalog_adapters() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let _installed = install(&[]);
    assert_eq!(
        get(&state, "/api/v1/vendors", OWNER),
        (200, json!({"vendors": []}))
    );
}

#[test]
fn list_reports_effective_antigravity_remote_control() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let _installed = install(&[
        fake("antigravity", |_, _| Err(transport_error())),
        fake("codex", |_, _| Err(transport_error())),
    ]);
    let _global = crate::lifecycle::TestRemoteControl::set(true);
    for enabled in [false, true] {
        let _antigravity = crate::lifecycle::TestAntigravityRemoteControl::set(Some(enabled));
        let (status, body) = get(&state, "/api/v1/vendors", OWNER);
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["vendors"][0]["id"], "antigravity");
        assert_eq!(body["vendors"][0]["google_remote_control"], enabled);
        assert_eq!(body["vendors"][1]["id"], "codex");
        assert!(body["vendors"][1].get("google_remote_control").is_none());
    }
}

#[test]
fn capabilities_come_from_the_registries_that_hold_the_id() {
    let mut registry = CatalogRegistry::default();
    for id in ["aurelith", "quillfast", "zephyrine"] {
        registry.register(fake(id, |_, _| Err(transport_error())) as Arc<dyn Catalog>);
    }
    let body = list_body(
        &registry,
        |id| matches!(id, "aurelith" | "zephyrine"),
        |id| matches!(id, "quillfast" | "zephyrine"),
    );
    let capabilities: Vec<&Value> = body["vendors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| &v["capabilities"])
        .collect();
    assert_eq!(
        capabilities,
        [
            &json!(["catalog", "launch"]),
            &json!(["catalog", "doctor"]),
            &json!(["catalog", "doctor", "launch"]),
        ]
    );
}

#[test]
fn unknown_vendor_bad_path_wrong_method_and_no_token_are_refused() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let _installed = install(&[fake("aurelith", |_, _| Err(transport_error()))]);
    let (status, body) = get(&state, "/api/v1/vendors/nonesuch/catalog", PEER);
    assert_eq!(status, 404);
    assert_eq!(body, json!({"error": "unknown vendor `nonesuch`"}));
    assert_eq!(get(&state, "/api/v1/vendors/aurelith", PEER).0, 404);
    assert_eq!(get(&state, "/api/v1/vendors//catalog", PEER).0, 404);
    assert_eq!(get(&state, "/api/v1/vendors/a/b/catalog", PEER).0, 404);
    assert_eq!(
        request(&state, "POST", "/api/v1/vendors", Some(OWNER)).0,
        405
    );
    assert_eq!(request(&state, "GET", "/api/v1/vendors", None).0, 401);
    let (status, _) = get(
        &state,
        "/api/v1/vendors/aurelith/catalog?refresh=yes",
        OWNER,
    );
    assert_eq!(status, 400);
}

#[test]
fn catalog_serves_the_adapter_answer_with_vendor_stale_and_error() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let vendor = fake("aurelith", |_, _| {
        Ok(catalog("live-model", Provenance::built_in()))
    });
    let _installed = install(std::slice::from_ref(&vendor));
    // Lookup is case-insensitive; the answer names the canonical id.
    let (status, body) = get(&state, "/api/v1/vendors/Aurelith/catalog", PEER);
    assert_eq!(status, 200, "{body}");
    let mut expected = serde_json::to_value(catalog("live-model", Provenance::built_in())).unwrap();
    let object = expected.as_object_mut().unwrap();
    object.insert("vendor".into(), json!("aurelith"));
    object.insert("stale".into(), json!(false));
    object.insert("error".into(), Value::Null);
    assert_eq!(body, expected);
    // The adapter read the Hub's home and, under a home override, no environment.
    assert_eq!(
        *vendor.seen.lock().unwrap(),
        Some((Some(tmp.path().to_path_buf()), None))
    );
}

#[test]
fn list_and_catalog_show_the_canonical_id_of_a_padded_mixed_case_vendor_id() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let _installed = install(&[fake(" QuillFast ", |_, _| {
        Ok(catalog("live-model", Provenance::built_in()))
    })]);
    let (status, body) = get(&state, "/api/v1/vendors", PEER);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["vendors"][0]["id"], "quillfast");
    let (status, body) = get(&state, "/api/v1/vendors/QUILLFAST/catalog", PEER);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["vendor"], "quillfast");
    assert_eq!(body["models"][0]["id"], "live-model");
    // The other registries are asked with the canonical id too.
    let mut registry = CatalogRegistry::default();
    registry.register(fake(" QuillFast ", |_, _| Err(transport_error())) as Arc<dyn Catalog>);
    let body = list_body(&registry, |id| id == "quillfast", |id| id == "quillfast");
    assert_eq!(
        body["vendors"][0]["capabilities"],
        json!(["catalog", "doctor", "launch"])
    );
}

#[test]
fn refresh_is_owner_only() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let vendor = fake("aurelith", |n, _| {
        Ok(catalog(&format!("model-{n}"), Provenance::built_in()))
    });
    let _installed = install(std::slice::from_ref(&vendor));
    assert_eq!(
        get(&state, "/api/v1/vendors/aurelith/catalog", PEER).1["models"][0]["id"],
        "model-1"
    );
    let (status, body) = get(&state, "/api/v1/vendors/aurelith/catalog?refresh=1", PEER);
    assert_eq!(status, 403);
    assert_eq!(body, json!({"error": "owner authority required"}));
    assert_eq!(calls(&vendor), 1);
    let (status, body) = get(&state, "/api/v1/vendors/aurelith/catalog?refresh=1", OWNER);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["models"][0]["id"], "model-2");
    assert_eq!(calls(&vendor), 2);
}

#[test]
fn adapter_error_falls_back_and_hides_the_message_from_peers() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let _installed = install(&[fake("quillfast", |_, _| Err(transport_error()))]);
    let (status, body) = get(&state, "/api/v1/vendors/quillfast/catalog", PEER);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["models"][0]["id"], "built-in-model");
    assert_eq!(body["stale"], true);
    assert_eq!(
        body["error"],
        json!({"kind": "transport", "message": PEER_ERROR_MESSAGE})
    );
    assert!(!body.to_string().contains(SECRET_PATH));
    let (_, body) = get(&state, "/api/v1/vendors/quillfast/catalog", OWNER);
    assert_eq!(body["error"]["kind"], "transport");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains(SECRET_PATH)
    );
}

#[test]
fn invalid_built_in_is_a_500_for_that_vendor_only() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let mut broken = Arc::into_inner(fake("brokenvale", |_, _| Err(transport_error()))).unwrap();
    broken.built_in = invalid_catalog();
    let _installed = install(&[
        Arc::new(broken),
        fake("aurelith", |_, _| Err(transport_error())),
    ]);
    let (status, body) = get(&state, "/api/v1/vendors/brokenvale/catalog", PEER);
    assert_eq!(status, 500);
    let message = body["error"].as_str().unwrap();
    assert!(
        message.starts_with("the built-in catalog of vendor `brokenvale` is invalid: "),
        "{message}"
    );
    assert_eq!(get(&state, "/api/v1/vendors/aurelith/catalog", PEER).0, 200);
}

#[test]
fn first_call_returns_built_in_while_a_slow_adapter_continues() {
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let vendor = fake("aurelith", move |_, _| {
        gate.lock().unwrap().recv().unwrap();
        Ok(catalog("live-model", Provenance::built_in()))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_millis(50)));
    let clock = Clock::new();
    let serve = || {
        cache
            .serve(vendor.clone(), inputs(), clock.at(0), false)
            .unwrap()
    };
    let first = serve();
    assert_eq!(model_of(&first), "built-in-model");
    assert!(first.stale);
    assert_eq!(first.failure, None);
    // A second request joins the running call and does not start another.
    let second = serve();
    assert_eq!(model_of(&second), "built-in-model");
    release.send(()).unwrap();
    assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
    assert_eq!(calls(&vendor), 1);
    let third = serve();
    assert_eq!(model_of(&third), "live-model");
    assert!(!third.stale);
    assert_eq!(calls(&vendor), 1);
}

#[test]
fn cached_answer_is_served_without_a_new_call() {
    let clock = Clock::new();
    let observed = clock.at(0).wall;
    let vendor = fake("aurelith", move |_, _| {
        Ok(catalog("model", live(observed, Duration::from_secs(60))))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    for secs in [0, 1, 30, 59] {
        let served = cache
            .serve(vendor.clone(), inputs(), clock.at(secs), false)
            .unwrap();
        assert!(!served.stale, "at {secs} s");
    }
    assert_eq!(calls(&vendor), 1);
}

#[test]
fn expiry_refreshes_in_the_background_with_one_call_at_a_time() {
    let clock = Clock::new();
    let wall = clock.wall;
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let vendor = fake("aurelith", move |n, _| {
        if n == 1 {
            return Ok(catalog("first", cached(wall, Duration::from_secs(60))));
        }
        gate.lock().unwrap().recv().unwrap();
        Ok(catalog(
            "second",
            cached(wall + Duration::from_secs(61), Duration::from_secs(60)),
        ))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    let serve = |secs| {
        cache
            .serve(vendor.clone(), inputs(), clock.at(secs), false)
            .unwrap()
    };
    assert_eq!(model_of(&serve(0)), "first");
    // Past the maximum age: the old answer comes back at once, marked stale, and one call runs.
    for secs in [61, 62, 63] {
        let served = serve(secs);
        assert_eq!(model_of(&served), "first");
        assert!(served.stale);
    }
    release.send(()).unwrap();
    assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
    assert_eq!(calls(&vendor), 2);
    let served = serve(64);
    assert_eq!(model_of(&served), "second");
    assert!(!served.stale);
    assert_eq!(calls(&vendor), 2);
}

#[test]
fn an_old_answer_is_not_fetched_again_within_the_minimum_interval() {
    let clock = Clock::new();
    // The vendor's own file is already past its age when the adapter reads it.
    let old = clock.wall - Duration::from_secs(3600);
    let vendor = fake("aurelith", move |_, _| {
        Ok(catalog("model", live(old, Duration::from_secs(60))))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    for secs in [0, 1, 29] {
        assert!(
            cache
                .serve(vendor.clone(), inputs(), clock.at(secs), false)
                .unwrap()
                .stale
        );
        // A background call that a request started has run before the count is read.
        assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
        assert_eq!(calls(&vendor), 1, "at {secs} s");
    }
    cache
        .serve(vendor.clone(), inputs(), clock.at(30), false)
        .unwrap();
    assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
    assert_eq!(calls(&vendor), 2);
}

#[test]
fn a_failed_call_is_not_retried_for_thirty_seconds() {
    let clock = Clock::new();
    let vendor = fake("quillfast", |_, _| Err(transport_error()));
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    let serve = |secs, force| {
        cache
            .serve(vendor.clone(), inputs(), clock.at(secs), force)
            .unwrap()
    };
    for secs in [0, 10, 29] {
        let served = serve(secs, false);
        assert_eq!(model_of(&served), "built-in-model");
        assert!(served.stale);
        assert_eq!(served.failure.unwrap().kind, "transport");
        assert_eq!(calls(&vendor), 1, "at {secs} s");
    }
    serve(ERROR_BACKOFF.as_secs(), false);
    assert_eq!(calls(&vendor), 2);
    // A forced refresh ignores the back-off.
    serve(ERROR_BACKOFF.as_secs() + 1, true);
    assert_eq!(calls(&vendor), 3);
}

#[test]
fn an_answer_that_fails_validation_falls_back() {
    let clock = Clock::new();
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    // To the last good answer.
    let vendor = fake("aurelith", |n, _| {
        if n == 1 {
            Ok(catalog("good", Provenance::built_in()))
        } else {
            Ok(invalid_catalog())
        }
    });
    assert_eq!(
        model_of(
            &cache
                .serve(vendor.clone(), inputs(), clock.at(0), false)
                .unwrap()
        ),
        "good"
    );
    let served = cache
        .serve(vendor.clone(), inputs(), clock.at(1), true)
        .unwrap();
    assert_eq!(model_of(&served), "good");
    assert!(served.stale);
    assert_eq!(served.failure.unwrap().kind, "invalid_catalog");
    // To the built-in catalog when there is no good answer.
    let never_valid = fake("zephyrine", |_, _| Ok(invalid_catalog()));
    let served = cache
        .serve(never_valid, inputs(), clock.at(0), false)
        .unwrap();
    assert_eq!(model_of(&served), "built-in-model");
    assert!(served.stale);
    assert_eq!(served.failure.unwrap().kind, "invalid_catalog");
}

#[test]
fn a_panicking_adapter_is_a_failure_and_frees_the_flight() {
    let clock = Clock::new();
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    let vendor = fake("aurelith", |_, _| panic!("fake adapter panic"));
    let served = cache
        .serve(vendor.clone(), inputs(), clock.at(0), false)
        .unwrap();
    assert_eq!(served.failure.unwrap().kind, "panic");
    assert!(cache.wait_idle("aurelith", Duration::ZERO));
    // No flight is left behind, and nothing counts as abandoned.
    let entries = cache.lock();
    assert!(entries["aurelith"].flight.is_none());
    assert_eq!(entries["aurelith"].abandoned, 0);
}

#[test]
fn context_deadline_is_the_call_deadline() {
    let clock = Clock::new();
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    let remaining = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&remaining);
    let vendor = fake("aurelith", move |_, cx| {
        *seen.lock().unwrap() = Some(cx.remaining());
        Ok(catalog("model", Provenance::built_in()))
    });
    cache.serve(vendor, inputs(), clock.at(0), false).unwrap();
    let remaining = remaining.lock().unwrap().unwrap();
    assert!(
        remaining > Duration::from_secs(5) && remaining <= CALL_DEADLINE,
        "expected remaining within (5s, CALL_DEADLINE={CALL_DEADLINE:?}], got {remaining:?}"
    );
}

#[test]
fn a_hung_call_is_abandoned_after_thirty_seconds_and_its_late_answer_is_discarded() {
    let clock = Clock::new();
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let vendor = fake("aurelith", move |n, _| {
        if n == 1 {
            // Hangs until the end of the test.
            gate.lock().unwrap().recv().unwrap();
            return Ok(catalog("late-model", Provenance::built_in()));
        }
        Ok(catalog("live-model", Provenance::built_in()))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_millis(50)));
    let serve = |secs, force| {
        cache
            .serve(vendor.clone(), inputs(), clock.at(secs), force)
            .unwrap()
    };
    let abandoned = || cache.lock()["aurelith"].abandoned;
    let first = serve(0, false);
    assert_eq!(model_of(&first), "built-in-model");
    assert_eq!(first.failure, None);
    let stuck = cache.lock()["aurelith"].flight.clone().unwrap();
    // Not yet abandoned just before the limit.
    assert_eq!(serve(29, false).failure, None);
    assert!(Arc::ptr_eq(
        cache.lock()["aurelith"].flight.as_ref().unwrap(),
        &stuck
    ));
    // At the limit: a timeout, the fallback marked stale, and the call forgotten.
    let served = serve(ERROR_BACKOFF.as_secs(), false);
    assert_eq!(model_of(&served), "built-in-model");
    assert!(served.stale);
    assert_eq!(served.failure.unwrap().kind, "timeout");
    assert!(cache.lock()["aurelith"].flight.is_none());
    assert_eq!(abandoned(), 1);
    // While the abandoned call has not returned, no new call starts: not after the timeout's
    // back-off, and not when forced.
    for (secs, force) in [(61, false), (62, true)] {
        let served = serve(secs, force);
        assert_eq!(served.failure.unwrap().kind, "timeout", "at {secs} s");
        assert!(cache.lock()["aurelith"].flight.is_none(), "at {secs} s");
    }
    assert_eq!(calls(&vendor), 1);
    // The stuck call returns: its answer is discarded and the count goes back to 0.
    release.send(()).unwrap();
    assert!(stuck.wait(Duration::from_secs(5)));
    assert_eq!(abandoned(), 0);
    assert!(cache.lock()["aurelith"].good.is_none());
    assert_eq!(calls(&vendor), 1);
    // The next request starts a new call, as the timeout's back-off is over.
    serve(63, false);
    assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
    assert_eq!(calls(&vendor), 2);
    let served = serve(64, false);
    assert_eq!(model_of(&served), "live-model");
    assert!(!served.stale);
    assert_eq!(served.failure, None);
}

#[test]
fn the_flight_completes_when_the_worker_unwinds_after_the_call() {
    // `finish` and anything else after the adapter call run under `CompleteOnDrop`: a panic
    // there still wakes every waiter.
    let flight = Arc::new(Flight::new(Instant::now(), false));
    let guarded = Arc::clone(&flight);
    let unwound = std::panic::catch_unwind(move || {
        let _complete = CompleteOnDrop(guarded);
        panic!("fake panic in finish");
    });
    assert!(unwound.is_err());
    assert!(flight.wait(Duration::ZERO));
}

static SPAWN_ATTEMPTS: AtomicUsize = AtomicUsize::new(0);

/// A [`SpawnFn`] whose thread never starts. Only one test uses it, as it counts in a static.
fn failing_spawn(_name: String, _work: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    SPAWN_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
    Err(std::io::Error::other("fake: no thread"))
}

#[test]
fn a_thread_that_does_not_start_is_a_failure_with_the_back_off() {
    let clock = Clock::new();
    let vendor = fake("aurelith", |_, _| {
        Ok(catalog("live-model", Provenance::built_in()))
    });
    let cache = Arc::new(CatalogCache::with_spawn(
        Duration::from_secs(5),
        failing_spawn,
    ));
    let serve = |secs| {
        cache
            .serve(vendor.clone(), inputs(), clock.at(secs), false)
            .unwrap()
    };
    let attempts = || SPAWN_ATTEMPTS.load(Ordering::SeqCst);
    // Each request in the back-off gets the fallback and the `spawn` failure, and does not try
    // to start a thread again.
    for secs in [0, 10, 29] {
        let served = serve(secs);
        assert_eq!(model_of(&served), "built-in-model");
        assert!(served.stale);
        assert_eq!(served.failure.unwrap().kind, "spawn");
        assert_eq!(attempts(), 1, "at {secs} s");
        assert!(cache.lock()["aurelith"].flight.is_none(), "at {secs} s");
    }
    // After the back-off, the next request tries once more.
    assert_eq!(
        serve(ERROR_BACKOFF.as_secs()).failure.unwrap().kind,
        "spawn"
    );
    assert_eq!(attempts(), 2);
    assert_eq!(calls(&vendor), 0);
}

#[test]
fn a_panicking_built_in_is_a_500_for_that_vendor_only() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let mut broken = Arc::into_inner(fake("brokenvale", |_, _| Err(transport_error()))).unwrap();
    broken.built_in_panics = true;
    let _installed = install(&[
        Arc::new(broken),
        fake("aurelith", |_, _| Err(transport_error())),
    ]);
    assert_eq!(
        get(&state, "/api/v1/vendors/brokenvale/catalog", PEER),
        (
            500,
            json!({"error": "the built-in catalog of vendor `brokenvale` panicked"})
        )
    );
    assert_eq!(get(&state, "/api/v1/vendors/aurelith/catalog", PEER).0, 200);
}

#[test]
fn a_panicking_descriptor_leaves_only_that_vendor_out_of_the_list() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let mut broken = Arc::into_inner(fake("brokenvale", |_, _| Err(transport_error()))).unwrap();
    broken.descriptor_panics = true;
    let _installed = install(&[
        fake("zephyrine", |_, _| Err(transport_error())),
        Arc::new(broken),
        fake("aurelith", |_, _| Err(transport_error())),
    ]);
    let (status, body) = get(&state, "/api/v1/vendors", PEER);
    assert_eq!(status, 200, "{body}");
    let ids: Vec<&str> = body["vendors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["aurelith", "zephyrine"]);
    // Its catalog does not need the descriptor.
    assert_eq!(
        get(&state, "/api/v1/vendors/brokenvale/catalog", PEER).0,
        200
    );
}

#[test]
fn an_observation_time_in_the_future_counts_as_expired() {
    let clock = Clock::new();
    let future = clock.wall + Duration::from_secs(3600);
    let vendor = fake("aurelith", move |_, _| {
        Ok(catalog("model", live(future, Duration::from_secs(86_400))))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    for secs in [0, 29] {
        let served = cache
            .serve(vendor.clone(), inputs(), clock.at(secs), false)
            .unwrap();
        assert!(served.stale, "at {secs} s");
        assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
        // The minimum interval still limits the calls.
        assert_eq!(calls(&vendor), 1, "at {secs} s");
    }
    cache
        .serve(vendor.clone(), inputs(), clock.at(30), false)
        .unwrap();
    assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
    assert_eq!(calls(&vendor), 2);
}

#[test]
fn a_404_shows_at_most_max_id_bytes_of_the_requested_id() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let _installed = install(&[fake("aurelith", |_, _| Err(transport_error()))]);
    // 201 bytes; byte 128 is inside a two-byte character.
    let long = format!("a{}", "\u{e9}".repeat(100));
    let encoded = format!("a{}", "%C3%A9".repeat(100));
    let (status, body) = get(&state, &format!("/api/v1/vendors/{encoded}/catalog"), PEER);
    assert_eq!(status, 404);
    let shown = &long[..MAX_ID_BYTES - 1];
    assert_eq!(
        body,
        json!({"error": format!("unknown vendor `{shown}...`")})
    );
    // An id at the limit is shown whole.
    let at_limit = "b".repeat(MAX_ID_BYTES);
    let (_, body) = get(&state, &format!("/api/v1/vendors/{at_limit}/catalog"), PEER);
    assert_eq!(
        body,
        json!({"error": format!("unknown vendor `{at_limit}`")})
    );
}

/// A catalog with every field set, for the golden test.
fn full_catalog() -> VendorCatalog {
    let observed = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_000);
    // A hundred years: the answer does not expire during the test.
    let max_age = Duration::from_millis(3_153_600_000_000);
    VendorCatalog {
        models: vec![ModelOption {
            id: "lumen-large".into(),
            label: Some("Lumen Large".into()),
            is_default: true,
            efforts: vec![
                EffortOption {
                    id: "low".into(),
                    label: Some("Low".into()),
                },
                EffortOption {
                    id: "high".into(),
                    label: Some("High".into()),
                },
            ],
            default_effort: Some("high".into()),
            effort_required: true,
            context_window: Some(200_000),
            selectable_windows: vec![200_000, 1_000_000],
        }],
        models_source: Provenance {
            source: CatalogSource::Cache,
            observed_at: Some(observed),
            max_age: Some(max_age),
        },
        permission_modes: vec![
            PermissionModeOption {
                posture: Posture::Ask,
                is_default: false,
            },
            PermissionModeOption {
                posture: Posture::Auto,
                is_default: true,
            },
        ],
        permission_presets: vec![
            PermissionPreset {
                id: "ask".into(),
                label: "Ask before changes".into(),
                description: Some("Asks before each change or command.".into()),
                posture: Posture::Ask,
                sandbox: SandboxChoice::VendorDefault,
                auto_approval: None,
                rules: None,
                unenforced_defaults: UnenforcedDefaults::Refuse,
                requires_confirmation: false,
                is_default: true,
            },
            // A sandbox-off preset asks for confirmation and is never the default
            // (`VendorCatalog::validate`).
            PermissionPreset {
                id: "open".into(),
                label: "Open".into(),
                description: None,
                posture: Posture::Auto,
                sandbox: SandboxChoice::Off,
                auto_approval: None,
                rules: Some(Preset::Custom),
                unenforced_defaults: UnenforcedDefaults::Acknowledge,
                requires_confirmation: true,
                is_default: false,
            },
        ],
        permission_source: Provenance {
            source: CatalogSource::Live,
            observed_at: Some(observed),
            max_age: Some(max_age),
        },
    }
}

fn raw_get(state: &HubState, target: &str, token: &str) -> (u16, String) {
    let req =
        HttpRequest::new("GET", target).with_header("Authorization", format!("Bearer {token}"));
    let resp = handle_http_request(state, &req);
    (resp.status, String::from_utf8(resp.body).unwrap())
}

/// The exact JSON of both endpoints, which FerroDeck reads.
#[test]
fn golden_json_of_both_endpoints() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let mut vendor = Arc::into_inner(fake("lumenfall", |n, _| {
        if n == 1 {
            Ok(full_catalog())
        } else {
            Err(transport_error())
        }
    }))
    .unwrap();
    vendor.label = "Lumenfall";
    vendor.colour = ColourToken::Violet;
    let _installed = install(&[Arc::new(vendor)]);

    assert_eq!(
        raw_get(&state, "/api/v1/vendors", PEER),
        (
            200,
            concat!(
                r#"{"vendors":[{"acp_operation_support":null,"acp_production_admitted":false,"#,
                r#""acp_supported":false,"capabilities":["catalog"],"colour":"violet","#,
                r#""id":"lumenfall","label":"Lumenfall"}]}"#,
            )
            .to_string()
        )
    );

    let models = concat!(
        r#""models":[{"context_window":200000,"default_effort":"high","#,
        r#""effort_required":true,"efforts":[{"id":"low","label":"Low"},"#,
        r#"{"id":"high","label":"High"}],"id":"lumen-large","is_default":true,"#,
        r#""label":"Lumen Large","selectable_windows":[200000,1000000]}],"#,
        r#""models_source":{"max_age_ms":3153600000000,"observed_at_ms":1700000000000,"#,
        r#""source":"cache"},"#,
        r#""permission_modes":[{"is_default":false,"posture":"ask"},"#,
        r#"{"is_default":true,"posture":"auto"}],"#,
        r#""permission_presets":[{"description":"Asks before each change or command.","#,
        r#""id":"ask","is_default":true,"label":"Ask before changes","posture":"ask","#,
        r#""requires_confirmation":false,"rules":null,"sandbox":"vendor-default","#,
        r#""unenforced_defaults":"refuse"},"#,
        r#"{"description":null,"id":"open","is_default":false,"label":"Open","#,
        r#""posture":"auto","requires_confirmation":true,"rules":"custom","sandbox":"off","#,
        r#""unenforced_defaults":"acknowledge"}],"#,
        r#""permission_source":{"max_age_ms":3153600000000,"#,
        r#""observed_at_ms":1700000000000,"source":"live"},"#,
    );
    assert_eq!(
        raw_get(&state, "/api/v1/vendors/lumenfall/catalog", PEER),
        (
            200,
            format!(r#"{{"error":null,{models}"stale":false,"vendor":"lumenfall"}}"#)
        )
    );

    // A forced call fails: the last good answer comes back stale, with the error.
    assert_eq!(
        get(&state, "/api/v1/vendors/lumenfall/catalog?refresh=1", OWNER).0,
        200
    );
    assert_eq!(
        raw_get(&state, "/api/v1/vendors/lumenfall/catalog", PEER),
        (
            200,
            format!(
                "{{\"error\":{{\"kind\":\"transport\",\"message\":\"the vendor catalog could \
                 not be read; the Owner can see why\"}},{models}\"stale\":true,\
                 \"vendor\":\"lumenfall\"}}"
            )
        )
    );
}

/// The exact JSON of a vendor list in which some vendors can launch and one cannot. FerroDeck's
/// spin-up dialog offers only the vendors with `launch` (ui/src/__tests__/fixtures/vendors.ts).
#[test]
fn golden_json_of_a_list_with_launchable_and_catalog_only_vendors() {
    let mut registry = CatalogRegistry::default();
    for (id, label, colour) in [
        ("zephyrine", "Zephyrine CLI", ColourToken::Blue),
        ("lumenfall", "Lumenfall", ColourToken::Violet),
        ("aurelith", "Aurelith Code", ColourToken::Amber),
    ] {
        let mut vendor = Arc::into_inner(fake(id, |_, _| Err(transport_error()))).unwrap();
        vendor.label = label;
        vendor.colour = colour;
        registry.register(Arc::new(vendor) as Arc<dyn Catalog>);
    }
    let body = list_body(
        &registry,
        |id| matches!(id, "aurelith" | "zephyrine"),
        |id| matches!(id, "lumenfall" | "zephyrine"),
    );
    assert_eq!(
        serde_json::to_string(&body).unwrap(),
        concat!(
            r#"{"vendors":[{"acp_operation_support":null,"acp_production_admitted":false,"#,
            r#""acp_supported":false,"capabilities":["catalog","launch"],"colour":"amber","#,
            r#""id":"aurelith","label":"Aurelith Code"},"#,
            r#"{"acp_operation_support":null,"acp_production_admitted":false,"#,
            r#""acp_supported":false,"capabilities":["catalog","doctor"],"colour":"violet","#,
            r#""id":"lumenfall","label":"Lumenfall"},"#,
            r#"{"acp_operation_support":null,"acp_production_admitted":false,"#,
            r#""acp_supported":false,"capabilities":["catalog","doctor","launch"],"colour":"blue","#,
            r#""id":"zephyrine","label":"Zephyrine CLI"}]}"#,
        )
    );
}

#[test]
fn a_cache_file_answer_is_read_again_after_the_minimum_interval_and_is_not_stale() {
    let clock = Clock::new();
    // The file is a day old and has no maximum age: it never expires.
    let written = clock.wall - Duration::from_secs(86_400);
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let vendor = fake("aurelith", move |n, _| {
        if n == 1 {
            return Ok(catalog("first", cache_file(written)));
        }
        gate.lock().unwrap().recv().unwrap();
        Ok(catalog(
            "second",
            cache_file(written + Duration::from_secs(30)),
        ))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    let serve = |secs| {
        cache
            .serve(vendor.clone(), inputs(), clock.at(secs), false)
            .unwrap()
    };
    let in_flight = || cache.lock()["aurelith"].flight.is_some();
    let first = serve(0);
    assert_eq!(model_of(&first), "first");
    assert!(!first.stale);
    // Before the interval: no call.
    let served = serve(29);
    assert_eq!(model_of(&served), "first");
    assert!(!served.stale);
    assert!(!in_flight());
    assert_eq!(calls(&vendor), 1);
    // At the interval: one background call starts, and the request gets the cached answer at
    // once, not stale.
    for _ in 0..3 {
        let served = serve(30);
        assert_eq!(model_of(&served), "first");
        assert!(!served.stale);
        assert_eq!(served.failure, None);
        assert!(in_flight());
    }
    release.send(()).unwrap();
    assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
    assert_eq!(calls(&vendor), 2);
    // The next request gets the new answer.
    let served = serve(31);
    assert_eq!(model_of(&served), "second");
    assert!(!served.stale);
    assert_eq!(served.failure, None);
    assert!(!in_flight());
    assert_eq!(calls(&vendor), 2);
}

#[test]
fn a_rewritten_cache_file_shows_after_the_minimum_interval() {
    let clock = Clock::new();
    let wall = clock.wall;
    // Each call reads a file that the vendor wrote again, with a different model.
    let vendor = fake("aurelith", move |n, _| {
        let written = wall + Duration::from_secs(n as u64);
        Ok(catalog(&format!("model-{n}"), cache_file(written)))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    let serve = |secs| {
        let served = cache
            .serve(vendor.clone(), inputs(), clock.at(secs), false)
            .unwrap();
        assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
        assert!(!served.stale, "at {secs} s");
        model_of(&served).to_string()
    };
    assert_eq!(serve(0), "model-1");
    assert_eq!(serve(29), "model-1");
    serve(30);
    assert_eq!(serve(31), "model-2");
    assert_eq!(serve(59), "model-2");
    serve(60);
    assert_eq!(serve(61), "model-3");
    assert_eq!(calls(&vendor), 3);
}

#[test]
fn a_built_in_answer_is_not_read_again() {
    let clock = Clock::new();
    let vendor = fake("aurelith", |n, _| {
        Ok(catalog(&format!("model-{n}"), Provenance::built_in()))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    for secs in [0, 30, 31, 300] {
        let served = cache
            .serve(vendor.clone(), inputs(), clock.at(secs), false)
            .unwrap();
        assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
        assert_eq!(model_of(&served), "model-1", "at {secs} s");
        assert!(!served.stale, "at {secs} s");
        assert_eq!(calls(&vendor), 1, "at {secs} s");
    }
}

#[test]
fn a_live_answer_is_read_again_only_when_it_expires() {
    let clock = Clock::new();
    let observed = clock.at(0).wall;
    let vendor = fake("aurelith", move |n, _| {
        Ok(catalog(
            &format!("model-{n}"),
            live(observed, Duration::from_secs(3600)),
        ))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    for secs in [0, 30, 31, 300] {
        let served = cache
            .serve(vendor.clone(), inputs(), clock.at(secs), false)
            .unwrap();
        assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
        assert_eq!(model_of(&served), "model-1", "at {secs} s");
        assert!(!served.stale, "at {secs} s");
        assert_eq!(calls(&vendor), 1, "at {secs} s");
    }
}

/// A vendor whose first call reads a good cache file and whose later calls follow `later`.
fn good_then(
    later: impl Fn(usize) -> CatalogResult + Send + Sync + 'static,
) -> (Arc<FakeVendor>, Arc<CatalogCache>) {
    let written = Clock::new().wall - Duration::from_secs(86_400);
    let vendor = fake("quillfast", move |n, _| {
        if n == 1 {
            Ok(catalog("good", cache_file(written)))
        } else {
            later(n)
        }
    });
    (
        vendor,
        Arc::new(CatalogCache::with_wait(Duration::from_secs(5))),
    )
}

fn serve_idle(cache: &Arc<CatalogCache>, vendor: &Arc<FakeVendor>, at: At) -> Served {
    let served = cache.serve(vendor.clone(), inputs(), at, false).unwrap();
    assert!(cache.wait_idle(&canonical_id(vendor.id), Duration::from_secs(5)));
    served
}

#[test]
fn one_failed_cache_file_re_read_is_not_shown_and_keeps_the_back_off() {
    let clock = Clock::new();
    let (vendor, cache) = good_then(|_| Err(transport_error()));
    assert!(!serve_idle(&cache, &vendor, clock.at(0)).stale);
    // The re-read at 30 s fails, for example during a non-atomic write of the file.
    serve_idle(&cache, &vendor, clock.at(30));
    assert_eq!(calls(&vendor), 2);
    for secs in [30, 31, 45, 59] {
        let served = serve_idle(&cache, &vendor, clock.at(secs));
        assert_eq!(model_of(&served), "good", "at {secs} s");
        assert!(!served.stale, "at {secs} s");
        assert_eq!(served.failure, None, "at {secs} s");
        // The back-off: no new call within 30 s of the failed one.
        assert_eq!(calls(&vendor), 2, "at {secs} s");
    }
    // After the back-off, the next request tries again.
    serve_idle(&cache, &vendor, clock.at(60));
    assert_eq!(calls(&vendor), 3);
}

#[test]
fn two_failed_cache_file_re_reads_in_sequence_show_the_error() {
    let clock = Clock::new();
    let (vendor, cache) = good_then(|_| Err(transport_error()));
    serve_idle(&cache, &vendor, clock.at(0));
    serve_idle(&cache, &vendor, clock.at(30));
    assert_eq!(serve_idle(&cache, &vendor, clock.at(31)).failure, None);
    // The second failure in sequence.
    serve_idle(&cache, &vendor, clock.at(60));
    assert_eq!(calls(&vendor), 3);
    for secs in [60, 61, 89] {
        let served = serve_idle(&cache, &vendor, clock.at(secs));
        assert_eq!(model_of(&served), "good", "at {secs} s");
        assert!(served.stale, "at {secs} s");
        assert_eq!(served.failure.unwrap().kind, "transport", "at {secs} s");
        assert_eq!(calls(&vendor), 3, "at {secs} s");
    }
}

#[test]
fn a_good_call_after_a_failed_re_read_clears_the_count() {
    let clock = Clock::new();
    let wall = clock.wall;
    // Calls 2 and 4 fail; calls 3 and 5 read the file again.
    let (vendor, cache) = good_then(move |n| {
        if n % 2 == 0 {
            Err(transport_error())
        } else {
            Ok(catalog(&format!("good-{n}"), cache_file(wall)))
        }
    });
    serve_idle(&cache, &vendor, clock.at(0));
    serve_idle(&cache, &vendor, clock.at(30));
    serve_idle(&cache, &vendor, clock.at(60));
    let served = serve_idle(&cache, &vendor, clock.at(61));
    assert_eq!(model_of(&served), "good-3");
    assert!(!served.stale);
    assert_eq!(served.failure, None);
    // The next failure is again the first in sequence: not shown.
    serve_idle(&cache, &vendor, clock.at(91));
    assert_eq!(calls(&vendor), 4);
    let served = serve_idle(&cache, &vendor, clock.at(92));
    assert_eq!(model_of(&served), "good-3");
    assert!(!served.stale);
    assert_eq!(served.failure, None);
    serve_idle(&cache, &vendor, clock.at(121));
    let served = serve_idle(&cache, &vendor, clock.at(122));
    assert_eq!(model_of(&served), "good-5");
    assert!(!served.stale);
    assert_eq!(served.failure, None);
}

#[test]
fn a_quiet_failure_shows_once_the_good_answer_expires() {
    let clock = Clock::new();
    let observed = clock.wall;
    let vendor = fake("quillfast", move |n, _| {
        if n == 1 {
            Ok(catalog("good", cached(observed, Duration::from_secs(45))))
        } else {
            Err(transport_error())
        }
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    serve_idle(&cache, &vendor, clock.at(0));
    serve_idle(&cache, &vendor, clock.at(30));
    assert_eq!(serve_idle(&cache, &vendor, clock.at(44)).failure, None);
    // Past the maximum age, within the back-off: stale, with the error.
    let served = serve_idle(&cache, &vendor, clock.at(45));
    assert!(served.stale);
    assert_eq!(served.failure.unwrap().kind, "transport");
    assert_eq!(calls(&vendor), 2);
}

#[test]
fn a_failed_re_read_of_a_live_answer_shows_at_once() {
    let clock = Clock::new();
    let observed = clock.wall;
    let vendor = fake("quillfast", move |n, _| {
        if n == 1 {
            Ok(catalog("good", live(observed, Duration::from_secs(30))))
        } else {
            Err(transport_error())
        }
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    serve_idle(&cache, &vendor, clock.at(0));
    serve_idle(&cache, &vendor, clock.at(30));
    assert_eq!(calls(&vendor), 2);
    let served = serve_idle(&cache, &vendor, clock.at(31));
    assert!(served.stale);
    assert_eq!(served.failure.unwrap().kind, "transport");
}

#[test]
fn a_failed_re_read_of_a_live_answer_shows_at_once_also_when_the_adapter_reads_files() {
    let clock = Clock::new();
    let observed = clock.wall;
    let vendor = fake_reading_files("quillfast", move |n, _| {
        if n == 1 {
            Ok(catalog("good", live(observed, Duration::from_secs(3600))))
        } else {
            Err(transport_error())
        }
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    serve_idle(&cache, &vendor, clock.at(0));
    serve_idle(&cache, &vendor, clock.at(30));
    assert_eq!(calls(&vendor), 2);
    let served = serve_idle(&cache, &vendor, clock.at(31));
    assert!(served.stale);
    assert_eq!(served.failure.unwrap().kind, "transport");
}

#[test]
fn an_adapter_that_reads_vendor_files_re_reads_a_built_in_answer() {
    let clock = Clock::new();
    let written = clock.wall;
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    // The vendor CLI has not written its file yet: the adapter returns its built-in catalog.
    // Then the file appears.
    let vendor = fake_reading_files("aurelith", move |n, _| {
        if n == 1 {
            return Ok(catalog("built-in-model", Provenance::built_in()));
        }
        gate.lock().unwrap().recv().unwrap();
        Ok(catalog("from-file", cache_file(written)))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    let serve = |secs| {
        cache
            .serve(vendor.clone(), inputs(), clock.at(secs), false)
            .unwrap()
    };
    let in_flight = || cache.lock()["aurelith"].flight.is_some();
    let first = serve(0);
    assert_eq!(model_of(&first), "built-in-model");
    assert_eq!(first.catalog.models_source.source, CatalogSource::BuiltIn);
    assert!(!first.stale);
    assert!(!serve(29).stale);
    assert!(!in_flight());
    assert_eq!(calls(&vendor), 1);
    // At 30 s a background call starts; the request gets the built-in answer at once.
    let served = serve(30);
    assert_eq!(model_of(&served), "built-in-model");
    assert!(!served.stale);
    assert_eq!(served.failure, None);
    assert!(in_flight());
    release.send(()).unwrap();
    assert!(cache.wait_idle("aurelith", Duration::from_secs(5)));
    assert_eq!(calls(&vendor), 2);
    // The next request shows the file.
    let served = serve(31);
    assert_eq!(model_of(&served), "from-file");
    assert_eq!(served.catalog.models_source.source, CatalogSource::Cache);
    assert!(!served.stale);
    assert_eq!(served.failure, None);
}

#[test]
fn a_cache_permission_source_alone_re_reads() {
    let clock = Clock::new();
    let written = clock.wall;
    let vendor = fake("aurelith", move |n, _| {
        let mut answer = catalog(&format!("model-{n}"), Provenance::built_in());
        answer.permission_source = cache_file(written);
        Ok(answer)
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    assert_eq!(
        model_of(&serve_idle(&cache, &vendor, clock.at(0))),
        "model-1"
    );
    assert_eq!(
        model_of(&serve_idle(&cache, &vendor, clock.at(29))),
        "model-1"
    );
    assert_eq!(calls(&vendor), 1);
    let served = serve_idle(&cache, &vendor, clock.at(30));
    assert!(!served.stale);
    assert_eq!(calls(&vendor), 2);
    let served = serve_idle(&cache, &vendor, clock.at(31));
    assert_eq!(model_of(&served), "model-2");
    assert!(!served.stale);
}

#[test]
fn a_forced_refresh_that_joins_a_quiet_re_read_shows_its_failure() {
    let clock = Clock::new();
    let written = clock.wall - Duration::from_secs(86_400);
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let (held_tx, held_rx) = mpsc::channel::<()>();
    let held_tx = Mutex::new(held_tx);
    let vendor = fake("quillfast", move |n, _| {
        if n == 1 {
            return Ok(catalog("good", cache_file(written)));
        }
        held_tx.lock().unwrap().send(()).unwrap();
        gate.lock().unwrap().recv().unwrap();
        Err(transport_error())
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    let serve = |force| {
        cache
            .serve(vendor.clone(), inputs(), clock.at(30), force)
            .unwrap()
    };
    let flight = || cache.lock()["quillfast"].flight.clone();
    assert!(!serve_idle(&cache, &vendor, clock.at(0)).stale);
    // At 30 s a quiet background re-read starts and is held.
    let served = serve(false);
    assert!(!served.stale);
    // The worker holds its references to the flight before it calls the adapter.
    held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let held = flight().expect("a background re-read in flight");
    let holders = Arc::strong_count(&held);
    std::thread::scope(|scope| {
        let forced = scope.spawn(|| serve(true));
        // The forced request joins the call in flight: it holds one more reference to it.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(&held) == holders
            && !forced.is_finished()
            && Instant::now() < deadline
        {
            std::thread::yield_now();
        }
        assert!(
            Arc::strong_count(&held) > holders,
            "the forced request did not join the re-read in flight within 5 s"
        );
        // A request at the same moment that is not forced is not held, and stays quiet.
        let served = serve(false);
        assert_eq!(model_of(&served), "good");
        assert!(!served.stale);
        assert_eq!(served.failure, None);
        release.send(()).unwrap();
        let forced = forced.join().unwrap();
        assert_eq!(model_of(&forced), "good");
        assert!(forced.stale);
        assert_eq!(forced.failure.unwrap().kind, "transport");
    });
    drop(held);
    assert!(cache.wait_idle("quillfast", Duration::from_secs(5)));
    // The forced request joined the flight and did not start a call of its own.
    assert_eq!(calls(&vendor), 2);
    // A request that is not forced still does not show the first failure.
    let served = serve(false);
    assert_eq!(model_of(&served), "good");
    assert!(!served.stale);
    assert_eq!(served.failure, None);
}

#[test]
fn a_hung_quiet_re_read_is_shown_as_a_timeout() {
    let clock = Clock::new();
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    // The re-read at 30 s hangs until the end of the test.
    let (vendor, cache) = good_then(move |_| {
        gate.lock().unwrap().recv().unwrap();
        Err(transport_error())
    });
    let serve = |secs| {
        cache
            .serve(vendor.clone(), inputs(), clock.at(secs), false)
            .unwrap()
    };
    assert!(!serve_idle(&cache, &vendor, clock.at(0)).stale);
    let served = serve(30);
    assert!(!served.stale);
    assert_eq!(served.failure, None);
    let stuck = cache.lock()["quillfast"]
        .flight
        .clone()
        .expect("a background re-read in flight");
    assert!(stuck.quiet_failure);
    // Before the limit, the call in flight is not a failure.
    let served = serve(59);
    assert!(!served.stale);
    assert_eq!(served.failure, None);
    // At the limit the call is abandoned. The timeout is never quiet: it shows at once, also
    // when the good answer has not expired.
    for secs in [60, 61, 89] {
        let served = serve(secs);
        assert_eq!(model_of(&served), "good", "at {secs} s");
        assert!(served.stale, "at {secs} s");
        assert_eq!(served.failure.unwrap().kind, "timeout", "at {secs} s");
    }
    release.send(()).unwrap();
    assert!(stuck.wait(Duration::from_secs(5)));
    assert_eq!(calls(&vendor), 2);
}

static RE_READ_SPAWNS: AtomicUsize = AtomicUsize::new(0);

/// A [`SpawnFn`] that starts only the first thread. Only one test uses it, as it counts in a
/// static.
fn spawn_only_the_first(
    name: String,
    work: Box<dyn FnOnce() + Send + 'static>,
) -> std::io::Result<()> {
    if RE_READ_SPAWNS.fetch_add(1, Ordering::SeqCst) == 0 {
        spawn_thread(name, work)
    } else {
        Err(std::io::Error::other("fake: no thread"))
    }
}

#[test]
fn a_thread_that_does_not_start_for_a_re_read_is_shown_at_once() {
    let clock = Clock::new();
    let (vendor, _) = good_then(|_| Ok(catalog("never-read", Provenance::built_in())));
    let cache = Arc::new(CatalogCache::with_spawn(
        Duration::from_secs(5),
        spawn_only_the_first,
    ));
    assert!(!serve_idle(&cache, &vendor, clock.at(0)).stale);
    // The background re-read at 30 s cannot start its thread. That failure is never quiet.
    for secs in [30, 31, 59] {
        let served = serve_idle(&cache, &vendor, clock.at(secs));
        assert_eq!(model_of(&served), "good", "at {secs} s");
        assert!(served.stale, "at {secs} s");
        assert_eq!(served.failure.unwrap().kind, "spawn", "at {secs} s");
    }
    assert_eq!(RE_READ_SPAWNS.load(Ordering::SeqCst), 2);
    assert_eq!(calls(&vendor), 1);
}

#[test]
fn a_panicking_reads_vendor_files_counts_as_false() {
    let clock = Clock::new();
    let mut vendor = Arc::into_inner(fake("aurelith", |n, _| {
        Ok(catalog(&format!("model-{n}"), Provenance::built_in()))
    }))
    .unwrap();
    vendor.reads_files_panics = true;
    let vendor = Arc::new(vendor);
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    // A built-in answer: only `reads_vendor_files() == true` would read it again.
    for secs in [0, 30, 31, 300] {
        let served = serve_idle(&cache, &vendor, clock.at(secs));
        assert_eq!(model_of(&served), "model-1", "at {secs} s");
        assert!(!served.stale, "at {secs} s");
        assert_eq!(served.failure, None, "at {secs} s");
        assert_eq!(calls(&vendor), 1, "at {secs} s");
    }
}

#[test]
fn a_failed_re_read_of_a_live_permission_list_shows_at_once() {
    let clock = Clock::new();
    let written = clock.wall - Duration::from_secs(86_400);
    let observed = clock.wall;
    // The models come from a cache file, so the answer re-reads; the permission modes are live.
    let vendor = fake("quillfast", move |n, _| {
        if n == 1 {
            let mut answer = catalog("good", cache_file(written));
            answer.permission_source = live(observed, Duration::from_secs(3600));
            Ok(answer)
        } else {
            Err(transport_error())
        }
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    assert!(!serve_idle(&cache, &vendor, clock.at(0)).stale);
    serve_idle(&cache, &vendor, clock.at(30));
    assert_eq!(calls(&vendor), 2);
    let served = serve_idle(&cache, &vendor, clock.at(31));
    assert_eq!(model_of(&served), "good");
    assert!(served.stale);
    assert_eq!(served.failure.unwrap().kind, "transport");
}

#[test]
fn background_call_deadline_exceeds_request_wait_for_live_cli_discovery() {
    let clock = Clock::new();
    let observed_budget = Arc::new(Mutex::new(None));
    let capture = Arc::clone(&observed_budget);
    let observed = clock.wall;
    let vendor = fake("antigravity", move |_, cx| {
        let remaining = cx.deadline.saturating_duration_since(Instant::now());
        *capture.lock().unwrap() = Some(remaining);
        std::thread::sleep(Duration::from_millis(60));
        Ok(catalog(
            "gemini-helium",
            live(observed, Duration::from_secs(900)),
        ))
    });
    let cache = Arc::new(CatalogCache::with_wait(Duration::from_millis(20)));
    let first = cache
        .serve(vendor.clone(), inputs(), clock.at(0), false)
        .unwrap();
    assert_eq!(model_of(&first), "built-in-model");
    assert!(first.stale);
    assert!(cache.wait_idle("antigravity", Duration::from_secs(5)));

    let budget = observed_budget.lock().unwrap().expect("adapter called");
    assert!(
        budget > REQUEST_WAIT,
        "background adapter deadline should exceed REQUEST_WAIT, got {budget:?}"
    );
    let second = cache
        .serve(vendor.clone(), inputs(), clock.at(1), false)
        .unwrap();
    assert_eq!(model_of(&second), "gemini-helium");
    assert!(!second.stale);
    assert_eq!(second.failure, None);
}

#[test]
fn cold_request_wait_covers_live_cli_discovery_and_warm_registered_shares_single_flight() {
    // Live `agy --no-server models` takes ~1.7 s; default cold wait must allow it to finish
    // within the initial request instead of falling back to a stale built-in catalog.
    assert!(
        REQUEST_WAIT >= Duration::from_secs(3),
        "REQUEST_WAIT ({REQUEST_WAIT:?}) must exceed ~1.7 s live CLI discovery latency"
    );

    let clock = Clock::new();
    let observed = clock.wall;
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let vendor = fake("antigravity", move |_, _| {
        let _ = release_rx
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5));
        Ok(catalog(
            "gemini-4-carbon",
            live(observed, Duration::from_secs(900)),
        ))
    });
    let mut registry = CatalogRegistry::default();
    registry.register(vendor.clone() as Arc<dyn Catalog>);
    let _installed = TestCatalogRegistry::install(registry);

    let cache = Arc::new(CatalogCache::with_wait(Duration::from_secs(5)));
    // Non-blocking startup warm begins the live discovery flight immediately.
    cache.warm_registered(inputs(), clock.at(0));
    assert!(
        cache.cached_model_ids("antigravity").is_empty(),
        "no models are cached before live discovery finishes"
    );

    // A cold request arriving while warm_registered is in flight joins the single flight.
    let release_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(40));
        let _ = release_tx.send(());
    });
    let served = cache
        .serve(vendor.clone(), inputs(), clock.at(0), false)
        .unwrap();
    release_thread.join().unwrap();

    assert_eq!(calls(&vendor), 1, "cold request should join in-flight warm");
    assert_eq!(model_of(&served), "gemini-4-carbon");
    assert!(!served.stale);
    assert_eq!(
        cache.cached_model_ids("antigravity"),
        vec!["gemini-4-carbon".to_string()]
    );

    // Built-in answers cached in CatalogCache are never exposed as live cached_model_ids.
    let built_in_only = CatalogCache::default();
    built_in_only.seed(
        "antigravity",
        catalog("obsolete-argon", Provenance::built_in()),
        clock.at(0),
    );
    assert!(built_in_only.cached_model_ids("antigravity").is_empty());
}
