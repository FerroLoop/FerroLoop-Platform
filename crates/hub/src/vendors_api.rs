//! `GET /api/v1/vendors` and `GET /api/v1/vendors/{id}/catalog`: what each vendor offers, from
//! the [`Catalog`] contract (#635, FerroHost phase 2).
//!
//! The vendors are the adapters in the [`CatalogRegistry`] that the composition root (`fl-cli`)
//! installs with [`set_global_catalog_adapters`]. Vendor model and permission choices come from
//! the adapter.
//!
//! # `GET /api/v1/vendors`
//!
//! `{"vendors":[{"id","label","colour","capabilities":[...]}]}`, ordered by id. The Hub
//! computes `capabilities` from the registries that hold the id, in this order: `catalog`
//! (always), `doctor` (the version registry) and `launch` (the host or CLI adapter registry).
//! When an adapter's `descriptor()` panics, the list leaves that vendor out and the Hub logs it.
//! The optional Antigravity `google_remote_control` boolean reports the Hub's setting for future
//! launches.
//!
//! # `GET /api/v1/vendors/{id}/catalog[?refresh=1]`
//!
//! The [`VendorCatalog`] JSON as the contract serializes it (`models`, `models_source`,
//! `permission_modes`, `permission_presets`, `permission_source`), plus three fields: `vendor`
//! (the canonical id), `stale` and `error` (`null`, or `{"kind","message"}` when the last
//! adapter call failed).
//!
//! Each vendor has one cache entry in [`CatalogCache`]:
//!
//! * A request gets the last good answer at once. When that answer is past its maximum age, a
//!   background refresh starts and the answer is `stale`.
//! * Some answers come from files that the vendor's own tools write, and they can write them
//!   again at any time: an answer with a [`CatalogSource::Cache`] source, or any answer of an
//!   adapter whose [`Catalog::reads_vendor_files`] is `true` (also a built-in answer, given while
//!   the file does not exist yet). The first request after [`MIN_REFRESH_INTERVAL`] starts a
//!   background re-read, also when the answer has not expired, and gets the old answer, not
//!   `stale`. See [`rereads`]. Other answers re-read only when they expire.
//! * The first failure of such a background re-read (for example, a read during a vendor's
//!   non-atomic write) is not shown while the last good answer has not expired: `stale` stays
//!   `false` and `error` stays `null`. The back-off applies. A second failure in sequence shows
//!   the error and `stale: true`. A good call clears the count.
//! * With no answer yet, a request waits at most [`REQUEST_WAIT`] for the adapter. After that it
//!   gets the adapter's built-in catalog with `stale: true`, and the refresh continues.
//! * One adapter call at a time for each vendor (single flight). Adapter calls run on their own
//!   thread, never on the request thread.
//! * After a failed call, no call for that vendor for [`ERROR_BACKOFF`]; then the next request
//!   starts one, also when a last good answer is still valid. After a good call, no
//!   call for [`MIN_REFRESH_INTERVAL`], so an answer that is already old does not cause a call
//!   on each request. A thread that does not start is a failed call (`spawn`), so each request
//!   does not try to start one again.
//! * An `observed_at` later than the Hub's wall clock (or a wall clock that went back) counts as
//!   expired. The monotonic [`MIN_REFRESH_INTERVAL`] still limits the calls.
//! * A call that runs for [`ERROR_BACKOFF`] or longer is abandoned: the entry records a
//!   `timeout` failure and forgets the call. No new call starts for that vendor until the
//!   abandoned call returns, and its answer is then discarded. So each vendor has at most one
//!   stuck thread. An adapter call that never returns keeps that thread until the Hub restarts,
//!   and the vendor gets no new answer until then: `?refresh=1` cannot clear it.
//! * Every adapter answer must pass [`VendorCatalog::validate`]. An answer that fails is an
//!   adapter error. A built-in catalog that fails, or a `built_in()` that panics, is a
//!   programming error: that vendor's endpoint returns 500.
//!
//! Any authenticated caller may read. `?refresh=1` forces an adapter call (still single flight)
//! and is Owner only. An adapter error message can name files, so a Peer gets only the error
//! kind and a fixed message. All other fields are the same for a Peer and the Owner: a Peer
//! also gets the model and effort ids and labels that the adapter returns, and an adapter can
//! read these from the vendor's cache files. Effort labels and permission presets are the
//! adapter's: the Hub serves them unchanged.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use ferrohost_antigravity_route_evidence::VENDOR_ID as ANTIGRAVITY_VENDOR_ID;
use fl_core::VendorAdapterError;
use fl_core::vendor_adapter::{
    Catalog, CatalogContext, CatalogError, CatalogRegistry, CatalogSource, MAX_ID_BYTES,
    ModelContextLookup, Provenance, VendorCatalog,
};
use serde_json::{Value, json};

use crate::auth::HubAuthority;
use crate::{HttpRequest, HttpResponse, HubState};

const ROUTE: &str = "/api/v1/vendors";

/// The longest a request waits for an adapter call before returning built-in or cached data.
/// Set above typical live CLI discovery latency (e.g. `agy --no-server models`, ~1.7 s) so cold
/// first fetches resolve live catalogs directly instead of falling back to built-in placeholders.
pub(crate) const REQUEST_WAIT: Duration = Duration::from_secs(3);

/// The deadline given to a background adapter call so slower live CLI probes can finish while
/// HTTP requests stay bounded by [`REQUEST_WAIT`].
pub(crate) const CALL_DEADLINE: Duration = Duration::from_secs(10);

/// After a failed adapter call, the Hub does not call that vendor's adapter again for this long.
pub(crate) const ERROR_BACKOFF: Duration = Duration::from_secs(30);

/// After a good adapter call, the Hub does not call that vendor's adapter again for this long,
/// even when the answer is past its maximum age. `?refresh=1` ignores this limit.
pub(crate) const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// What a Peer reads in place of an adapter error message, which can name files.
const PEER_ERROR_MESSAGE: &str = "the vendor catalog could not be read; the Owner can see why";

/// Process-wide [`CatalogRegistry`] slot injected at startup by `fl-cli`.
static CATALOG_REGISTRY: OnceLock<CatalogRegistry> = OnceLock::new();

#[cfg(test)]
thread_local! {
    /// A test's catalog adapters. When set, it replaces the global registry on this thread.
    pub(crate) static TEST_CATALOG_REGISTRY: std::cell::RefCell<Option<CatalogRegistry>> =
        const { std::cell::RefCell::new(None) };
}

/// The cache key and the id the endpoints show: trimmed, ASCII lowercase, as the
/// [`CatalogRegistry`] keys its adapters.
fn canonical_id(vendor_id: &str) -> String {
    vendor_id.trim().to_ascii_lowercase()
}

/// Install the [`CatalogRegistry`] composed at `fl-cli` into `fl-hub`. The first call wins.
pub fn set_global_catalog_adapters(registry: CatalogRegistry) -> &'static CatalogRegistry {
    CATALOG_REGISTRY.get_or_init(|| registry)
}

fn with_catalog_registry<T>(f: impl FnOnce(&CatalogRegistry) -> T) -> T {
    #[cfg(test)]
    if let Some(found) = TEST_CATALOG_REGISTRY.with(|slot| slot.borrow().clone()) {
        return f(&found);
    }
    match CATALOG_REGISTRY.get() {
        Some(registry) => f(registry),
        None => f(&CatalogRegistry::default()),
    }
}

/// The built-in catalog of the catalog adapter registered for `vendor` ([`Catalog::built_in`]:
/// pure, no I/O). `None` when no adapter is registered for `vendor`, when its `built_in()`
/// panics (logged), or when the answer fails [`VendorCatalog::validate`]. It never calls
/// [`Catalog::catalog`] and never touches the cache. The effort check
/// ([`crate::effort_check`]) uses this when the cache holds no good answer.
pub(crate) fn built_in_catalog(vendor: &str) -> Option<VendorCatalog> {
    let adapter = with_catalog_registry(|registry| registry.lookup(vendor))?;
    let Ok(catalog) = catch_unwind(AssertUnwindSafe(|| adapter.built_in())) else {
        eprintln!(
            "fl-hub: catalog of vendor `{}`: the adapter's built_in() panicked",
            canonical_id(vendor)
        );
        return None;
    };
    catalog.validate().ok()?;
    Some(catalog)
}

pub(crate) fn built_in_model_ids(vendor: &str) -> Vec<String> {
    built_in_catalog(vendor)
        .into_iter()
        .flat_map(|catalog| catalog.models.into_iter().map(|model| model.id))
        .collect()
}

pub(crate) fn lookup_model_context(
    vendor: &str,
    model_id: &str,
    read_cache: &dyn Fn(&str) -> Option<String>,
) -> ModelContextLookup {
    with_catalog_registry(|registry| registry.lookup(vendor))
        .map_or(ModelContextLookup::Unreadable, |adapter| {
            adapter.lookup_model_context(model_id, read_cache)
        })
}

#[cfg(test)]
pub(crate) struct TestCatalogRegistry(Option<CatalogRegistry>);

#[cfg(test)]
impl TestCatalogRegistry {
    pub(crate) fn install(registry: CatalogRegistry) -> Self {
        Self(TEST_CATALOG_REGISTRY.replace(Some(registry)))
    }

    pub(crate) fn install_defaults() -> Self {
        Self::install(fl_vendor_adapter_compat::default_catalog_registry())
    }
}

#[cfg(test)]
impl Drop for TestCatalogRegistry {
    fn drop(&mut self) {
        TEST_CATALOG_REGISTRY.set(self.0.take());
    }
}

pub(crate) fn route(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
) -> Option<HttpResponse> {
    let rest = match req.path.strip_prefix(ROUTE)? {
        "" => None,
        rest => Some(rest.strip_prefix('/')?),
    };
    if req.method != "GET" {
        return Some(
            HttpResponse::json(405, json!({"error": "vendors takes only GET"}))
                .with_header("Allow", "GET"),
        );
    }
    let Some(rest) = rest else {
        return Some(HttpResponse::json(
            200,
            with_catalog_registry(|registry| {
                list_body(registry, launch_registered, doctor_registered)
            }),
        ));
    };
    match rest.strip_suffix("/catalog") {
        Some(raw_id) if !raw_id.is_empty() && !raw_id.contains('/') => Some(handle_catalog(
            state,
            authority,
            req,
            &crate::api::percent_decode(raw_id),
        )),
        _ => Some(HttpResponse::json(404, json!({"error": "not found"}))),
    }
}

/// The list body. `has_launch` and `has_doctor` tell whether another registry holds an id. A
/// vendor whose `descriptor()` panics is left out, so one broken adapter does not fail the list.
fn list_body(
    registry: &CatalogRegistry,
    has_launch: impl Fn(&str) -> bool,
    has_doctor: impl Fn(&str) -> bool,
) -> Value {
    let vendors: Vec<Value> = registry
        .iter()
        .filter_map(|adapter| {
            let id = canonical_id(adapter.vendor_id());
            let Ok(descriptor) = catch_unwind(AssertUnwindSafe(|| adapter.descriptor())) else {
                eprintln!(
                    "fl-hub: vendor `{id}`: the catalog adapter's descriptor panicked; the \
                     vendor list leaves it out"
                );
                return None;
            };
            let mut capabilities = vec!["catalog"];
            if has_doctor(&id) {
                capabilities.push("doctor");
            }
            if has_launch(&id) {
                capabilities.push("launch");
            }
            let acp_operation_support = crate::acp_controls_api::interactive_operation_support(&id);
            let acp_supported = acp_operation_support.is_some();
            let acp_production_admitted = crate::acp_controls_api::acp_production_admitted(
                acp_operation_support.as_ref(),
                None,
            );
            let mut entry = json!({
                "id": id,
                "label": descriptor.label,
                "colour": descriptor.colour,
                "capabilities": capabilities,
                "acp_supported": acp_supported,
                "acp_production_admitted": acp_production_admitted,
                "acp_operation_support": acp_operation_support,
            });
            if id == ANTIGRAVITY_VENDOR_ID {
                entry["google_remote_control"] =
                    json!(crate::lifecycle::remote_control_for_vendor(&id));
            }
            Some(entry)
        })
        .collect();
    json!({ "vendors": vendors })
}

fn launch_registered(vendor: &str) -> bool {
    crate::lifecycle::lookup_host_vendor_adapter(vendor).is_some()
        || fl_wire::vendor_adapter::lookup_vendor_cli_adapter(vendor).is_some()
}

fn doctor_registered(vendor: &str) -> bool {
    crate::lifecycle::launch_versions::vendor_version_adapters()
        .is_some_and(|registry| registry.lookup(vendor).is_some())
}

fn handle_catalog(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
    vendor: &str,
) -> HttpResponse {
    let force = match req.query.get("refresh").map(String::as_str) {
        None | Some("0" | "false") => false,
        Some("1" | "true") => true,
        Some(_) => {
            return HttpResponse::json(400, json!({"error": "`refresh` must be 1 or 0"}));
        }
    };
    if force && !authority.is_owner() {
        return HttpResponse::json(403, json!({"error": "owner authority required"}));
    }
    let Some(adapter) = with_catalog_registry(|registry| registry.lookup(vendor)) else {
        let shown = echoed_id(vendor);
        return HttpResponse::json(404, json!({"error": format!("unknown vendor `{shown}`")}));
    };
    let id = canonical_id(adapter.vendor_id());
    let inputs = CatalogInputs::for_hub(state);
    let served = match state
        .vendor_catalogs
        .serve(adapter.clone(), inputs, At::now(), force)
    {
        Ok(served) => served,
        Err(err) => {
            return HttpResponse::json(
                500,
                json!({"error": format!("the built-in catalog of vendor `{id}` {err}")}),
            );
        }
    };
    let mut body = match serde_json::to_value(&served.catalog) {
        Ok(Value::Object(body)) => body,
        Ok(_) | Err(_) => {
            return HttpResponse::json(
                500,
                json!({"error": format!("the catalog of vendor `{id}` did not serialize")}),
            );
        }
    };
    let error = served.failure.map(|failure| {
        let message = if authority.is_owner() {
            failure.message
        } else {
            PEER_ERROR_MESSAGE.to_string()
        };
        json!({"kind": failure.kind, "message": message})
    });
    body.insert("vendor".into(), json!(id));
    body.insert("stale".into(), json!(served.stale));
    body.insert("error".into(), error.unwrap_or(Value::Null));
    HttpResponse::json(200, Value::Object(body))
}

/// The requested id as a 404 shows it: at most [`MAX_ID_BYTES`], cut on a character boundary,
/// with `...` when cut. Only the request-line limit bounds the id in the path.
fn echoed_id(vendor: &str) -> String {
    if vendor.len() <= MAX_ID_BYTES {
        return vendor.to_string();
    }
    format!("{}...", &vendor[..vendor.floor_char_boundary(MAX_ID_BYTES)])
}

/// Why a vendor's built-in catalog could not be served: a programming error in the adapter.
#[derive(Debug)]
pub(crate) enum BuiltInError {
    Invalid(CatalogError),
    Panicked,
}

impl std::fmt::Display for BuiltInError {
    /// Completes "the built-in catalog of vendor `{id}` ...".
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(err) => write!(f, "is invalid: {err}"),
            Self::Panicked => f.write_str("panicked"),
        }
    }
}

/// The home and environment a catalog call may read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogInputs {
    /// The Hub's home: its `home_override`, else `$HOME` (as session discovery uses).
    pub(crate) home: Option<PathBuf>,
    /// `false` for a Hub with a home override: like the Doctor, it then reads only that home
    /// and no ambient vendor settings.
    pub(crate) read_env: bool,
}

impl CatalogInputs {
    pub(crate) fn for_hub(state: &HubState) -> Self {
        let home_override = state.config.home_override.as_deref();
        Self {
            home: crate::commands::resolve_home(home_override),
            read_env: home_override.is_none(),
        }
    }
}

/// A moment on both clocks: wall time for [`Provenance`] ages, monotonic time for the Hub's own
/// intervals. Tests pass their own moments.
#[derive(Debug, Clone, Copy)]
pub(crate) struct At {
    pub(crate) wall: SystemTime,
    pub(crate) mono: Instant,
}

impl At {
    pub(crate) fn now() -> Self {
        Self {
            wall: SystemTime::now(),
            mono: Instant::now(),
        }
    }
}

/// Why the last adapter call for a vendor failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdapterFailure {
    /// A [`VendorAdapterError`] kind, `invalid_catalog`, `panic`, `spawn` or `timeout`.
    pub(crate) kind: &'static str,
    /// The full message. Only the Owner sees it.
    pub(crate) message: String,
}

impl AdapterFailure {
    fn from_adapter(err: &VendorAdapterError) -> Self {
        let kind = match err {
            VendorAdapterError::PermissionRefused { .. } => "permission_refused",
            VendorAdapterError::InvalidConfig { .. } => "invalid_config",
            VendorAdapterError::GenerationMismatch { .. } => "generation_mismatch",
            VendorAdapterError::MissingSessionIdentity { .. } => "missing_session_identity",
            VendorAdapterError::Transport { .. } => "transport",
            VendorAdapterError::Protocol { .. } => "protocol",
            VendorAdapterError::Unsupported { .. } => "unsupported",
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }

    fn invalid(err: &CatalogError) -> Self {
        Self {
            kind: "invalid_catalog",
            message: format!("the adapter returned an invalid catalog: {err}"),
        }
    }
}

/// What one request gets.
#[derive(Debug, Clone)]
pub(crate) struct Served {
    pub(crate) catalog: VendorCatalog,
    /// The catalog is a fallback (built in, or the last good answer after a failure) or past
    /// its maximum age.
    pub(crate) stale: bool,
    pub(crate) failure: Option<AdapterFailure>,
}

/// One running adapter call. Requests that must wait for it block on `cv`.
#[derive(Debug)]
struct Flight {
    /// When the call started, on the monotonic clock of the [`At`] that started it.
    started: Instant,
    /// A failure of this call is recorded as [`RecordedFailure::quiet`]: the call is a
    /// background re-read of a good answer, with no failure before it.
    quiet_failure: bool,
    done: Mutex<bool>,
    cv: Condvar,
}

impl Flight {
    fn new(started: Instant, quiet_failure: bool) -> Self {
        Self {
            started,
            quiet_failure,
            done: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn complete(&self) {
        *self.done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.cv.notify_all();
    }

    /// `true` when the call finished within `timeout`.
    fn wait(&self, timeout: Duration) -> bool {
        let done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        let (done, _) = self
            .cv
            .wait_timeout_while(done, timeout, |done| !*done)
            .unwrap_or_else(|e| e.into_inner());
        *done
    }
}

/// Completes its flight when dropped, also when the worker thread unwinds.
struct CompleteOnDrop(Arc<Flight>);

impl Drop for CompleteOnDrop {
    fn drop(&mut self) {
        self.0.complete();
    }
}

/// The last call failed.
#[derive(Debug)]
struct RecordedFailure {
    /// When the call started (or, for a `timeout`, when it was abandoned).
    at: Instant,
    failure: AdapterFailure,
    /// The first failure of a background re-read: a request does not show it while the last
    /// good answer has not expired. The back-off still applies.
    quiet: bool,
}

impl RecordedFailure {
    fn shown(at: Instant, failure: AdapterFailure) -> Self {
        Self {
            at,
            failure,
            quiet: false,
        }
    }
}

#[derive(Debug, Default)]
struct Entry {
    /// The last answer that passed validation, and when the call that made it started.
    good: Option<(VendorCatalog, At)>,
    /// The last call failed. A good call clears it.
    failure: Option<RecordedFailure>,
    flight: Option<Arc<Flight>>,
    /// Calls that ran too long and were forgotten but have not returned yet. While one is
    /// left, no new call starts.
    abandoned: usize,
}

impl Entry {
    /// Forget a call that has run for [`ERROR_BACKOFF`] or longer, and record a `timeout`.
    fn abandon_hung_flight(&mut self, key: &str, at: At) {
        let hung = self.flight.as_ref().is_some_and(|flight| {
            at.mono.saturating_duration_since(flight.started) >= ERROR_BACKOFF
        });
        if !hung {
            return;
        }
        let failure = AdapterFailure {
            kind: "timeout",
            message: format!(
                "the catalog adapter did not return within {} s; the Hub stopped waiting for it",
                ERROR_BACKOFF.as_secs()
            ),
        };
        eprintln!("fl-hub: catalog of vendor `{key}`: {}", failure.message);
        self.flight = None;
        self.abandoned += 1;
        // Never quiet: no new call starts until the hung call returns, so a quiet timeout could
        // hide the error for a long time.
        self.failure = Some(RecordedFailure::shown(at.mono, failure));
    }

    fn in_backoff(&self, at: At) -> bool {
        self.failure
            .as_ref()
            .is_some_and(|failed| at.mono.saturating_duration_since(failed.at) < ERROR_BACKOFF)
    }

    /// A failure of a call that starts now is quiet: it is a background re-read of a good answer
    /// that [`rereads`] and has no [`CatalogSource::Live`] list, and no failure is recorded yet.
    fn quiet_failure(&self, reads_files: bool, force: bool) -> bool {
        let live = |catalog: &VendorCatalog| {
            catalog.models_source.source == CatalogSource::Live
                || catalog.permission_source.source == CatalogSource::Live
        };
        !force
            && self.failure.is_none()
            && self
                .good
                .as_ref()
                .is_some_and(|(catalog, _)| rereads(reads_files, catalog) && !live(catalog))
    }

    fn wants_refresh(&self, reads_files: bool, at: At) -> bool {
        if self.in_backoff(at) {
            return false;
        }
        match &self.good {
            // No answer yet, or the last call failed and its back-off is over.
            None => true,
            Some(_) if self.failure.is_some() => true,
            Some((catalog, fetched)) => {
                (expired(catalog, *fetched, at) || rereads(reads_files, catalog))
                    && at.mono.saturating_duration_since(fetched.mono) >= MIN_REFRESH_INTERVAL
            }
        }
    }
}

/// The Hub reads this answer again each [`MIN_REFRESH_INTERVAL`], also before it expires: the
/// adapter reads files that the vendor's tools write (`reads_files`, from
/// [`Catalog::reads_vendor_files`]), or a list came from such a file ([`CatalogSource::Cache`]).
/// The vendor's tools can write or rewrite that file at any time, and the file's age does not
/// tell whether it is current, so an adapter cannot give it a useful `max_age`. With
/// `reads_files`, also a built-in answer re-reads: the file may not exist yet. The re-read does
/// not make the answer `stale`.
fn rereads(reads_files: bool, catalog: &VendorCatalog) -> bool {
    reads_files
        || catalog.models_source.source == CatalogSource::Cache
        || catalog.permission_source.source == CatalogSource::Cache
}

/// A list is past its maximum age. A list with no observation time ages from the call that
/// returned it. A list with no maximum age never expires. An observation time later than `at`
/// (a wrong vendor clock, or a wall clock that went back) counts as expired, so such an answer
/// cannot stay valid for ever; [`MIN_REFRESH_INTERVAL`] still limits the calls.
fn expired(catalog: &VendorCatalog, fetched: At, at: At) -> bool {
    let list_expired = |source: &Provenance| {
        let Some(max_age) = source.max_age else {
            return false;
        };
        let observed = source.observed_at.unwrap_or(fetched.wall);
        match at.wall.duration_since(observed) {
            Ok(age) => age >= max_age,
            Err(_) => true,
        }
    };
    list_expired(&catalog.models_source) || list_expired(&catalog.permission_source)
}

/// Runs one adapter call on a new thread with the given name. `Err` when the thread did not
/// start.
pub(crate) type SpawnFn = fn(String, Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>;

/// The [`SpawnFn`] outside tests: a named OS thread.
fn spawn_thread(name: String, work: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    std::thread::Builder::new().name(name).spawn(work).map(drop)
}

/// The per-vendor catalog cache. Held in [`HubState`]; see the module documentation.
#[derive(Debug)]
pub(crate) struct CatalogCache {
    entries: Mutex<BTreeMap<String, Entry>>,
    /// How long a request waits for an adapter call; [`REQUEST_WAIT`] outside tests.
    wait: Duration,
    /// The deadline each background adapter call receives; [`CALL_DEADLINE`] outside tests.
    call_deadline: Duration,
    /// Starts the thread of an adapter call; [`spawn_thread`] outside tests.
    spawn: SpawnFn,
}

impl Default for CatalogCache {
    fn default() -> Self {
        Self::with_wait(REQUEST_WAIT)
    }
}

impl CatalogCache {
    pub(crate) fn with_wait(wait: Duration) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            wait,
            call_deadline: wait.max(CALL_DEADLINE),
            spawn: spawn_thread,
        }
    }

    /// A cache that starts adapter-call threads with `spawn`, so a test can make it fail.
    #[cfg(test)]
    pub(crate) fn with_spawn(wait: Duration, spawn: SpawnFn) -> Self {
        Self {
            spawn,
            ..Self::with_wait(wait)
        }
    }

    /// The answer for `adapter`'s vendor at `at`. Starts an adapter call when one is due (or
    /// `force`), and waits for it when there is no answer yet or when `force` is set. `Err`
    /// means the built-in catalog was needed and failed validation or panicked.
    pub(crate) fn serve(
        self: &Arc<Self>,
        adapter: Arc<dyn Catalog>,
        inputs: CatalogInputs,
        at: At,
        force: bool,
    ) -> Result<Served, BuiltInError> {
        let key = canonical_id(adapter.vendor_id());
        let reads_files = reads_vendor_files(adapter.as_ref(), &key);
        let wait_for = {
            let mut entries = self.lock();
            let entry = entries.entry(key.clone()).or_default();
            entry.abandon_hung_flight(&key, at);
            if entry.flight.is_none()
                && entry.abandoned == 0
                && (force || entry.wants_refresh(reads_files, at))
            {
                let quiet = entry.quiet_failure(reads_files, force);
                entry.flight = self.start(&key, Arc::clone(&adapter), inputs, at, quiet);
                if entry.flight.is_none() {
                    let failure = AdapterFailure {
                        kind: "spawn",
                        message: "the Hub could not start a thread for the catalog call".into(),
                    };
                    eprintln!("fl-hub: catalog of vendor `{key}`: {}", failure.message);
                    entry.failure = Some(RecordedFailure::shown(at.mono, failure));
                }
            }
            if force || entry.good.is_none() {
                entry.flight.clone()
            } else {
                None
            }
        };
        if let Some(flight) = wait_for {
            flight.wait(self.wait);
        }
        let entries = self.lock();
        let entry = entries.get(&key);
        let recorded = entry.and_then(|e| e.failure.as_ref());
        match entry.and_then(|e| e.good.as_ref()) {
            Some((catalog, fetched)) => {
                let expired = expired(catalog, *fetched, at);
                // A quiet failure shows only when the good answer has expired, or to a forced
                // refresh, which may have joined the quiet call in flight.
                let failure = recorded
                    .filter(|failed| !failed.quiet || expired || force)
                    .map(|failed| failed.failure.clone());
                Ok(Served {
                    stale: failure.is_some() || expired,
                    catalog: catalog.clone(),
                    failure,
                })
            }
            None => {
                let failure = recorded.map(|failed| failed.failure.clone());
                drop(entries);
                let Ok(catalog) = catch_unwind(AssertUnwindSafe(|| adapter.built_in())) else {
                    eprintln!(
                        "fl-hub: catalog of vendor `{key}`: the adapter's built_in() panicked"
                    );
                    return Err(BuiltInError::Panicked);
                };
                catalog.validate().map_err(BuiltInError::Invalid)?;
                Ok(Served {
                    catalog,
                    stale: true,
                    failure,
                })
            }
        }
    }

    /// Read the last good answer for `vendor` with `read`, without blocking on an adapter:
    /// `None` when the cache holds no good answer. It starts no adapter call and no refresh, and
    /// it never waits for a call in flight; it only takes the entry lock, which no adapter call
    /// holds. An answer past its maximum age still counts, as the endpoint also serves it (as
    /// `stale`). The effort check ([`crate::effort_check`]) uses this.
    pub(crate) fn peek<T>(
        &self,
        vendor: &str,
        read: impl FnOnce(&VendorCatalog) -> T,
    ) -> Option<T> {
        let entries = self.lock();
        let (catalog, _) = entries.get(&canonical_id(vendor))?.good.as_ref()?;
        Some(read(catalog))
    }

    /// Cached non-built-in model IDs for `vendor` (live or vendor-cache truth only, never built-in
    /// fallbacks). Non-blocking; returns an empty list when no live/cached catalog is held yet.
    pub(crate) fn cached_model_ids(&self, vendor: &str) -> Vec<String> {
        self.peek(vendor, |catalog| {
            if catalog.models_source.source == CatalogSource::BuiltIn {
                Vec::new()
            } else {
                catalog
                    .models
                    .iter()
                    .map(|model| model.id.clone())
                    .collect()
            }
        })
        .unwrap_or_default()
    }

    /// Start non-blocking background discovery for every registered catalog adapter that has no
    /// cached answer or active call yet. Subsequent requests join the in-flight single flight.
    pub(crate) fn warm_registered(self: &Arc<Self>, inputs: CatalogInputs, at: At) {
        let adapters: Vec<Arc<dyn Catalog>> =
            with_catalog_registry(|registry| registry.iter().cloned().collect());
        for adapter in adapters {
            let key = canonical_id(adapter.vendor_id());
            let mut entries = self.lock();
            let entry = entries.entry(key.clone()).or_default();
            entry.abandon_hung_flight(&key, at);
            if entry.good.is_none()
                && entry.flight.is_none()
                && entry.abandoned == 0
                && !entry.in_backoff(at)
            {
                entry.flight = self.start(&key, adapter, inputs.clone(), at, false);
                if entry.flight.is_none() {
                    let failure = AdapterFailure {
                        kind: "spawn",
                        message: "the Hub could not start a thread for the catalog call".into(),
                    };
                    eprintln!("fl-hub: catalog of vendor `{key}`: {}", failure.message);
                    entry.failure = Some(RecordedFailure::shown(at.mono, failure));
                }
            }
        }
    }

    /// Put `catalog` in the cache as `vendor`'s last good answer, as if an adapter call that
    /// started at `at` returned it.
    #[cfg(test)]
    pub(crate) fn seed(&self, vendor: &str, catalog: VendorCatalog, at: At) {
        let mut entries = self.lock();
        entries.entry(canonical_id(vendor)).or_default().good = Some((catalog, at));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Entry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run one adapter call on its own thread. `None` when the thread did not start.
    fn start(
        self: &Arc<Self>,
        key: &str,
        adapter: Arc<dyn Catalog>,
        inputs: CatalogInputs,
        at: At,
        quiet_failure: bool,
    ) -> Option<Arc<Flight>> {
        let flight = Arc::new(Flight::new(at.mono, quiet_failure));
        let cache = Arc::clone(self);
        let mine = Arc::clone(&flight);
        let key = key.to_string();
        let deadline = self.call_deadline;
        let name = format!("catalog-{key}");
        (self.spawn)(
            name,
            Box::new(move || {
                // Declared first, so it drops last: waiters wake after `finish`, and also when
                // anything below unwinds.
                let _complete = CompleteOnDrop(Arc::clone(&mine));
                let outcome = call_adapter(adapter.as_ref(), &inputs, deadline);
                cache.finish(&key, &mine, at, outcome);
            }),
        )
        .ok()?;
        Some(flight)
    }

    /// Record the outcome of `flight`. An abandoned flight's outcome is discarded.
    fn finish(
        &self,
        key: &str,
        flight: &Arc<Flight>,
        at: At,
        outcome: Result<VendorCatalog, AdapterFailure>,
    ) {
        let log = {
            let mut entries = self.lock();
            let entry = entries.entry(key.to_string()).or_default();
            if entry
                .flight
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, flight))
            {
                entry.flight = None;
                match outcome {
                    Ok(catalog) => {
                        entry.good = Some((catalog, at));
                        entry.failure = None;
                        None
                    }
                    Err(failure) => {
                        let log = format!("{}: {}", failure.kind, failure.message);
                        entry.failure = Some(RecordedFailure {
                            at: at.mono,
                            failure,
                            quiet: flight.quiet_failure,
                        });
                        Some(log)
                    }
                }
            } else {
                entry.abandoned = entry.abandoned.saturating_sub(1);
                Some("an abandoned call returned; its answer is discarded".to_string())
            }
        };
        // Logged after the entry is updated and unlocked.
        if let Some(log) = log {
            eprintln!("fl-hub: catalog of vendor `{key}`: {log}");
        }
    }

    /// Wait until no adapter call runs for `vendor`. `true` when none runs.
    #[cfg(test)]
    pub(crate) fn wait_idle(&self, vendor: &str, timeout: Duration) -> bool {
        let flight = self.lock().get(vendor).and_then(|e| e.flight.clone());
        flight.is_none_or(|flight| flight.wait(timeout))
    }
}

/// [`Catalog::reads_vendor_files`] of `adapter`; `false` when it panics, so a broken adapter
/// does not fail the request.
fn reads_vendor_files(adapter: &dyn Catalog, key: &str) -> bool {
    catch_unwind(AssertUnwindSafe(|| adapter.reads_vendor_files())).unwrap_or_else(|_| {
        eprintln!("fl-hub: catalog of vendor `{key}`: the adapter's reads_vendor_files() panicked");
        false
    })
}

/// One adapter call, with its answer validated. A panic anywhere in the call or the
/// validation is a failure, so the cache entry never keeps a call that will not finish.
fn call_adapter(
    adapter: &dyn Catalog,
    inputs: &CatalogInputs,
    deadline: Duration,
) -> Result<VendorCatalog, AdapterFailure> {
    let call = || {
        let read_env = inputs.read_env;
        let env = move |key: &str| -> Option<OsString> {
            if read_env {
                std::env::var_os(key)
            } else {
                None
            }
        };
        let cx = CatalogContext::new(inputs.home.as_deref(), &env, Instant::now() + deadline);
        let catalog = adapter
            .catalog(&cx)
            .map_err(|err| AdapterFailure::from_adapter(&err))?;
        catalog
            .validate()
            .map_err(|err| AdapterFailure::invalid(&err))?;
        Ok(catalog)
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).unwrap_or_else(|_| {
        Err(AdapterFailure {
            kind: "panic",
            message: "the catalog adapter panicked".into(),
        })
    })
}

#[cfg(test)]
#[path = "vendors_api_tests.rs"]
mod tests;
