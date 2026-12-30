//! Live native model discovery via `agy --no-server models`.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use ferrohost_antigravity_model_evidence::{
    DEFAULT_EFFORT, EFFORTS, has_double_thinking_suffix, is_effort, split_agy_thinking_suffix,
};
use ferrohost_antigravity_route_evidence::{AGY_BINARY, VENDOR_ID};
use ferrohost_contracts::argv::is_plain_model_id;
use ferrohost_contracts::{
    CatalogContext, CatalogSource, EffortOption, MAX_ID_BYTES, MAX_LABEL_BYTES, MAX_MODELS,
    ModelOption, Provenance, VendorAdapterError, VendorCatalog,
};

const AUTO_UPDATE_ENV: (&str, &str) = ("AGY_CLI_DISABLE_AUTO_UPDATE", "true");
const BINARY_ENV_VAR: &str = "FL_WIRE_AGY_BIN";

/// How long a live `agy --no-server models` catalog stays fresh before background refresh.
pub(crate) const LIVE_MAX_AGE: Duration = Duration::from_secs(15 * 60);

/// Maximum stdout bytes read from `agy --no-server models`.
const MAX_CLI_OUTPUT_BYTES: usize = 256 * 1024;

/// Maximum time a launch-time `agy --no-server models` check may take.
const LAUNCH_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// How long launch-time CLI model discovery results remain cached per `(binary, home)`.
const LAUNCH_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

/// Short negative cache for timeouts during launch-time CLI model discovery.
const LAUNCH_TIMEOUT_BACKOFF: Duration = Duration::from_secs(30);

/// Maximum cached `(binary, home)` discovery entries held in memory.
const MAX_LAUNCH_CACHE_ENTRIES: usize = 16;

/// One exact model row returned by `agy --no-server models`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CliModelEntry {
    pub(crate) id: String,
    pub(crate) label: Option<String>,
}

/// Authoritative native model choices observed from an `agy --no-server models` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoveredCliModels {
    pub(crate) entries: Vec<CliModelEntry>,
    pub(crate) observed_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CliModelsError {
    Timeout,
    CommandFailed,
    Protocol(&'static str),
}

impl CliModelsError {
    pub(crate) fn into_catalog_error(self) -> VendorAdapterError {
        match self {
            Self::Timeout => VendorAdapterError::Transport {
                vendor: VENDOR_ID.to_owned(),
                reason: "antigravity CLI model discovery timed out".to_owned(),
            },
            Self::CommandFailed => VendorAdapterError::Transport {
                vendor: VENDOR_ID.to_owned(),
                reason: "antigravity CLI model discovery failed".to_owned(),
            },
            Self::Protocol(reason) => VendorAdapterError::Protocol {
                vendor: VENDOR_ID.to_owned(),
                reason: reason.to_owned(),
            },
        }
    }
}

impl DiscoveredCliModels {
    /// Convert exact native CLI rows into a grouped [`VendorCatalog`] preserving CLI display order.
    /// Effort-suffixed families collapse onto their base ID with their exact offered efforts;
    /// unsuffixed native IDs (such as `gemini-pro-orchestrator-neon`) stay exact with no efforts.
    pub(crate) fn to_vendor_catalog(&self) -> VendorCatalog {
        struct Group {
            id: String,
            label: Option<String>,
            efforts: Vec<String>,
        }

        let mut groups: Vec<Group> = Vec::new();
        let mut by_id: HashMap<String, usize> = HashMap::new();

        for entry in &self.entries {
            let (base, effort) = split_agy_thinking_suffix(&entry.id);
            let group_id = match effort {
                Some(_) => base,
                None => entry.id.clone(),
            };
            let group_label = match (&entry.label, effort.as_deref()) {
                (Some(label), Some(eff)) => Some(strip_effort_label_suffix(label, eff)),
                (Some(label), None) => Some(label.clone()),
                (None, _) => None,
            };

            if let Some(&idx) = by_id.get(&group_id) {
                let group = &mut groups[idx];
                if group.label.is_none() {
                    group.label = group_label;
                }
                if let Some(eff) = effort
                    && !group.efforts.contains(&eff)
                {
                    group.efforts.push(eff);
                }
            } else if groups.len() < MAX_MODELS {
                let idx = groups.len();
                by_id.insert(group_id.clone(), idx);
                groups.push(Group {
                    id: group_id,
                    label: group_label,
                    efforts: effort.into_iter().collect(),
                });
            }
        }

        let models = groups
            .into_iter()
            .map(|group| {
                // Present offered efforts in canonical ascending order while keeping ONLY the
                // efforts actually offered by `agy models` for this model.
                let efforts: Vec<EffortOption> = EFFORTS
                    .into_iter()
                    .filter(|(id, _)| group.efforts.iter().any(|offered| offered == id))
                    .map(|(id, label)| EffortOption {
                        id: id.to_owned(),
                        label: Some(label.to_owned()),
                    })
                    .collect();
                let default_effort = if efforts.iter().any(|e| e.id == DEFAULT_EFFORT) {
                    Some(DEFAULT_EFFORT.to_owned())
                } else {
                    efforts.first().map(|e| e.id.clone())
                };
                ModelOption {
                    id: group.id,
                    label: group.label,
                    is_default: false,
                    effort_required: efforts.len() > 1,
                    efforts,
                    default_effort,
                    context_window: None,
                    selectable_windows: Vec::new(),
                }
            })
            .collect();

        VendorCatalog {
            models,
            models_source: Provenance {
                source: CatalogSource::Live,
                observed_at: Some(self.observed_at),
                max_age: Some(LIVE_MAX_AGE),
            },
            permission_modes: Vec::new(),
            permission_presets: Vec::new(),
            permission_source: Provenance::built_in(),
        }
    }

    /// Resolve a requested `(model, thinking_effort)` strictly against the authoritative native
    /// CLI model IDs returned by `agy --no-server models`.
    ///
    /// Exact native CLI IDs (including `-xhigh` and unsuffixed models such as
    /// `gemini-pro-orchestrator-neon` or future CLI-discovered IDs) pass through unchanged.
    /// Malformed IDs, unavailable models, and unsupported model+effort combinations are rejected
    /// with an actionable error instead of silently mangling or falling back.
    pub(crate) fn resolve_launch_model(
        &self,
        model: &str,
        thinking_effort: Option<&str>,
    ) -> Result<String, String> {
        let raw = model.trim().to_ascii_lowercase();
        if raw.is_empty() || !is_plain_model_id(&raw) || raw.ends_with('-') {
            return Err("invalid model ID".to_owned());
        }
        if has_double_thinking_suffix(&raw) {
            return Err(format!(
                "malformed Antigravity model ID `{raw}` has repeated thinking-level suffixes"
            ));
        }
        let effort = match thinking_effort.map(|e| e.trim().to_ascii_lowercase()) {
            Some(level) if !level.is_empty() => {
                if !is_effort(&level) {
                    return Err(format!(
                        "antigravity supports thinking_level low, medium, high or xhigh, not `{level}`"
                    ));
                }
                Some(level)
            }
            _ => None,
        };

        let exact = |id: &str| {
            self.entries
                .iter()
                .find(|entry| entry.id.eq_ignore_ascii_case(id))
                .map(|entry| entry.id.clone())
        };

        let offered_efforts = |base: &str| -> Vec<&str> {
            EFFORTS
                .into_iter()
                .filter_map(|(eff, _)| {
                    let candidate = format!("{base}-{eff}");
                    self.entries
                        .iter()
                        .any(|entry| entry.id.eq_ignore_ascii_case(&candidate))
                        .then_some(eff)
                })
                .collect()
        };

        fn canonical_base(base: &str) -> &str {
            match base {
                "argon" | "argon-4" | "argon-4.0" | "gemini-4.0-argon" => "gemini-4-argon",
                other => other,
            }
        }

        if let Some(level) = effort.as_deref() {
            // Exact unsuffixed CLI model (e.g. `gemini-pro-orchestrator-neon` or a future
            // CLI-discovered unsuffixed model) that has no suffixed variant with `level`.
            let (base_raw, existing_effort) = split_agy_thinking_suffix(&raw);
            if existing_effort.is_none()
                && exact(&raw).is_some()
                && exact(&format!("{raw}-{level}")).is_none()
                && offered_efforts(&raw).is_empty()
            {
                return Err(format!(
                    "model `{raw}` does not accept thinking_level `{level}`; omit thinking_level"
                ));
            }
            let base = canonical_base(&base_raw);
            let candidate = format!("{base}-{level}");
            if let Some(matched) = exact(&candidate) {
                return Ok(matched);
            }
            let offered = offered_efforts(base);
            if !offered.is_empty() {
                return Err(format!(
                    "model `{base}` does not support thinking_level `{level}`; available efforts: {}",
                    offered.join(", ")
                ));
            }
            return Err(format!(
                "model `{raw}` is not available in the installed Antigravity CLI (`agy models`)"
            ));
        }

        // No explicit `thinking_effort`: exact native CLI ID wins verbatim (handles `-xhigh`,
        // `-low`/`-medium`/`-high`, `gemini-pro-orchestrator-neon`, and any future unsuffixed ID).
        if let Some(matched) = exact(&raw) {
            return Ok(matched);
        }

        let (base_raw, existing_effort) = split_agy_thinking_suffix(&raw);
        let base = canonical_base(&base_raw);
        if let Some(existing) = existing_effort.as_deref() {
            let candidate = format!("{base}-{existing}");
            if let Some(matched) = exact(&candidate) {
                return Ok(matched);
            }
            let offered = offered_efforts(base);
            if !offered.is_empty() {
                return Err(format!(
                    "model `{base}` does not support thinking_level `{existing}`; available efforts: {}",
                    offered.join(", ")
                ));
            }
            return Err(format!(
                "model `{raw}` is not available in the installed Antigravity CLI (`agy models`)"
            ));
        }

        // Bare base ID with no suffix and no explicit effort: resolve to `-medium` when offered,
        // or the sole offered effort when only one exists; otherwise reject visibly.
        if let Some(matched) = exact(&format!("{base}-{DEFAULT_EFFORT}")) {
            return Ok(matched);
        }
        let offered = offered_efforts(base);
        match offered.as_slice() {
            [sole] => {
                Ok(exact(&format!("{base}-{sole}")).unwrap_or_else(|| format!("{base}-{sole}")))
            }
            many if !many.is_empty() => Err(format!(
                "choose a thinking_level for model `{base}`; available efforts: {}",
                many.join(", ")
            )),
            _ => Err(format!(
                "model `{raw}` is not available in the installed Antigravity CLI (`agy models`)"
            )),
        }
    }
}

/// Resolve the `agy` executable strictly through [`CatalogContext`] (never reading ambient env).
pub(crate) fn resolve_binary_from_context(cx: &CatalogContext<'_>) -> Option<PathBuf> {
    if let Some(override_bin) = cx.var(BINARY_ENV_VAR).filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(&override_bin);
        if !is_native_agy_binary(&candidate) {
            return None;
        }
        if candidate.is_absolute() {
            return Some(candidate);
        }
        if candidate.components().count() > 1 {
            return None;
        }
        return cx
            .var("PATH")
            .and_then(|path| find_in_path(&override_bin.to_string_lossy(), &path));
    }

    if let Some(home) = cx.home
        && let Some(found) = find_in_dir(&home.join(".local/bin"), AGY_BINARY)
    {
        return Some(found);
    }

    cx.var("PATH")
        .and_then(|path| find_in_path(AGY_BINARY, &path))
}

/// Run `<binary> --no-server models` bounded by `deadline`, reading `HOME` from `home` if given.
pub(crate) fn query_cli_models(
    binary: &Path,
    home: Option<&Path>,
    deadline: Instant,
) -> Result<DiscoveredCliModels, CliModelsError> {
    if Instant::now() >= deadline {
        return Err(CliModelsError::Timeout);
    }

    let mut command = Command::new(binary);
    command
        .args(["--no-server", "models"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env(AUTO_UPDATE_ENV.0, AUTO_UPDATE_ENV.1);
    if let Some(home) = home {
        command.env("HOME", home);
        #[cfg(windows)]
        command.env("USERPROFILE", home);
        if home.is_dir() {
            command.current_dir(home);
        }
    }

    let mut child = command.spawn().map_err(|_| CliModelsError::CommandFailed)?;
    let stdout = child.stdout.take();

    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let bytes = read_bounded(stdout, MAX_CLI_OUTPUT_BYTES + 1);
        let _ = tx.send(bytes);
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Detach the stdout reader thread on timeout so a stuck grandchild holding
                    // the pipe descriptor cannot block the caller past its deadline.
                    return Err(CliModelsError::Timeout);
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(Duration::from_millis(15)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CliModelsError::CommandFailed);
            }
        }
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    let stdout_bytes = match rx.recv_timeout(remaining) {
        Ok(bytes) => bytes,
        Err(mpsc::RecvTimeoutError::Timeout) => return Err(CliModelsError::Timeout),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err(if Instant::now() >= deadline {
                CliModelsError::Timeout
            } else {
                CliModelsError::CommandFailed
            });
        }
    };

    // Check size overflow before exit status: dropping the bounded stdout pipe after
    // `MAX_CLI_OUTPUT_BYTES + 1` causes the child to exit with SIGPIPE/EPIPE.
    if stdout_bytes.len() > MAX_CLI_OUTPUT_BYTES {
        return Err(CliModelsError::Protocol(
            "antigravity CLI model list exceeded size limit",
        ));
    }
    if !status.success() {
        return Err(CliModelsError::CommandFailed);
    }

    let entries = parse_agy_models_output(&stdout_bytes).map_err(CliModelsError::Protocol)?;
    Ok(DiscoveredCliModels {
        entries,
        observed_at: SystemTime::now(),
    })
}

/// Resolve `binary` for launch-time model validation and return cached or freshly queried live
/// CLI models when the installed binary answers `agy --no-server models`.
///
/// Returns `None` when the binary does not exist on disk or cannot answer (such as offline or
/// stub binaries in unit tests), allowing the caller to fall back to structural validation.
pub(crate) fn discover_for_launch(
    binary: &str,
    home: Option<&Path>,
) -> Option<DiscoveredCliModels> {
    let resolved = resolve_launch_binary_path(binary)?;
    let key = LaunchCacheKey::capture(&resolved, home)?;

    let cache = launch_cache();
    let now = Instant::now();
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&key) {
            match entry {
                CachedLaunchDiscovery::Ok { models, fetched_at }
                    if now.saturating_duration_since(*fetched_at) < LAUNCH_CACHE_TTL =>
                {
                    return Some(models.clone());
                }
                CachedLaunchDiscovery::TimedOut { at }
                    if now.saturating_duration_since(*at) < LAUNCH_TIMEOUT_BACKOFF =>
                {
                    return None;
                }
                _ => {}
            }
        }
    }

    let deadline = Instant::now() + LAUNCH_DISCOVERY_TIMEOUT;
    match query_cli_models(&key.binary, home, deadline) {
        Ok(models) => {
            let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_LAUNCH_CACHE_ENTRIES && !guard.contains_key(&key) {
                guard.clear();
            }
            guard.insert(
                key,
                CachedLaunchDiscovery::Ok {
                    models: models.clone(),
                    fetched_at: Instant::now(),
                },
            );
            Some(models)
        }
        Err(CliModelsError::Timeout) => {
            let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_LAUNCH_CACHE_ENTRIES && !guard.contains_key(&key) {
                guard.clear();
            }
            guard.insert(key, CachedLaunchDiscovery::TimedOut { at: Instant::now() });
            None
        }
        Err(CliModelsError::CommandFailed | CliModelsError::Protocol(_)) => None,
    }
}

/// Parse stdout from `agy --no-server models` (tab- or multi-space-separated `<id> <label>` rows).
/// Rejects prose or malformed output rather than treating arbitrary lines as model IDs.
pub(crate) fn parse_agy_models_output(bytes: &[u8]) -> Result<Vec<CliModelEntry>, &'static str> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| "antigravity CLI model list is not valid UTF-8")?;
    let max_raw = MAX_MODELS * EFFORTS.len();
    let mut entries: Vec<CliModelEntry> = Vec::new();
    for raw_line in text.lines() {
        let stripped = strip_ansi_csi(raw_line);
        let line = stripped.trim();
        if line.is_empty() {
            continue;
        }
        let Some((id_part, label_part)) = line.split_once('\t').or_else(|| line.split_once("  "))
        else {
            return Err("antigravity CLI model list was empty or unreadable");
        };
        let id = id_part.trim();
        let label = label_part.trim();
        if id.is_empty()
            || id.len() > MAX_ID_BYTES
            || id.bytes().any(|b| b.is_ascii_uppercase())
            || !is_plain_model_id(id)
            || id.ends_with('-')
            || has_double_thinking_suffix(id)
            || id.chars().any(char::is_control)
            || label.is_empty()
            || label.chars().any(char::is_control)
        {
            return Err("antigravity CLI model list was empty or unreadable");
        }
        if entries.iter().any(|existing| existing.id == id) {
            continue;
        }
        entries.push(CliModelEntry {
            id: id.to_owned(),
            label: Some(truncate_label(label)),
        });
        if entries.len() >= max_raw {
            break;
        }
    }
    if entries.is_empty() {
        return Err("antigravity CLI model list was empty or unreadable");
    }
    Ok(entries)
}

fn strip_effort_label_suffix(label: &str, effort: &str) -> String {
    let trimmed = label.trim();
    if let Some((prefix, paren)) = trimmed.rsplit_once('(')
        && let Some(tag) = paren.strip_suffix(')')
    {
        let tag = tag.trim();
        let effort_display = EFFORTS
            .iter()
            .find_map(|&(id, display)| (id == effort).then_some(display));
        if tag.eq_ignore_ascii_case(effort)
            || effort_display.is_some_and(|display| tag.eq_ignore_ascii_case(display))
        {
            let base = prefix.trim_end();
            if !base.is_empty() {
                return base.to_owned();
            }
        }
    }
    trimmed.to_owned()
}

fn truncate_label(label: &str) -> String {
    if label.len() <= MAX_LABEL_BYTES {
        return label.to_owned();
    }
    let end = label.floor_char_boundary(MAX_LABEL_BYTES);
    label[..end].trim_end().to_owned()
}

fn strip_ansi_csi(input: &str) -> String {
    if !input.contains('\x1b') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for seq_ch in chars.by_ref() {
                if ('@'..='~').contains(&seq_ch) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn read_bounded<R: Read>(reader: Option<R>, limit: usize) -> Vec<u8> {
    let Some(reader) = reader else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    let _ = reader.take(limit as u64).read_to_end(&mut buf);
    buf
}

/// Match `AntigravityVersionAdapter::manual_cli_version_probe`: only probe an executable
/// named `agy`, never arbitrary wrapper scripts or custom launchers.
fn is_native_agy_binary(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    #[cfg(windows)]
    {
        name.eq_ignore_ascii_case(AGY_BINARY)
            || name
                .strip_suffix(".exe")
                .or_else(|| name.strip_suffix(".EXE"))
                .is_some_and(|stem| stem.eq_ignore_ascii_case(AGY_BINARY))
    }
    #[cfg(not(windows))]
    {
        name == AGY_BINARY
    }
}

fn resolve_launch_binary_path(binary: &str) -> Option<PathBuf> {
    let path = Path::new(binary);
    if !is_native_agy_binary(path) {
        return None;
    }
    if path.is_absolute() || path.components().count() > 1 {
        return is_executable_file(path).then(|| path.to_path_buf());
    }
    std::env::var_os("PATH").and_then(|env_path| find_in_path(binary, &env_path))
}

fn find_in_path(binary: &str, path_var: &std::ffi::OsStr) -> Option<PathBuf> {
    std::env::split_paths(path_var)
        .filter(|dir| dir.is_absolute())
        .find_map(|dir| find_in_dir(&dir, binary))
}

fn find_in_dir(dir: &Path, binary: &str) -> Option<PathBuf> {
    let direct = dir.join(binary);
    if is_executable_file(&direct) {
        return Some(direct);
    }
    #[cfg(windows)]
    {
        if !binary.to_ascii_lowercase().ends_with(".exe") {
            let exe = dir.join(format!("{binary}.exe"));
            if is_executable_file(&exe) {
                return Some(exe);
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct LaunchCacheKey {
    binary: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    unix_identity: Option<(u64, u64)>,
    home: Option<PathBuf>,
}

impl LaunchCacheKey {
    fn capture(binary: &Path, home: Option<&Path>) -> Option<Self> {
        let meta = std::fs::metadata(binary).ok()?;
        let canonical = match binary.canonicalize() {
            Ok(path) => path,
            Err(_) if binary.is_absolute() => binary.to_path_buf(),
            Err(_) => std::env::current_dir().ok().map(|d| d.join(binary))?,
        };
        #[cfg(unix)]
        let unix_identity = {
            use std::os::unix::fs::MetadataExt;
            Some((meta.dev(), meta.ino()))
        };
        #[cfg(not(unix))]
        let unix_identity = None;
        Some(Self {
            binary: canonical,
            len: meta.len(),
            modified: meta.modified().ok(),
            unix_identity,
            home: home.map(Path::to_path_buf),
        })
    }
}

enum CachedLaunchDiscovery {
    Ok {
        models: DiscoveredCliModels,
        fetched_at: Instant,
    },
    TimedOut {
        at: Instant,
    },
}

fn launch_cache() -> &'static Mutex<HashMap<LaunchCacheKey, CachedLaunchDiscovery>> {
    static CACHE: OnceLock<Mutex<HashMap<LaunchCacheKey, CachedLaunchDiscovery>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(all(test, unix))]
pub(crate) struct TestDir(PathBuf);

#[cfg(all(test, unix))]
impl TestDir {
    pub(crate) fn new(prefix: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferrohost-antigravity-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(all(test, unix))]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_AGY_MODELS: &[u8] = b"\
gemini-4-neon-high\tGemini Neon (High)\n\
gemini-4-neon-xhigh\tGemini Neon (XHigh)\n\
gemini-4-neon-medium\tGemini Neon (Medium)\n\
gemini-4-neon-low\tGemini Neon (Low)\n\
gemini-4-carbon-medium\tGemini Carbon (Medium)\n\
gemini-4-carbon-high\tGemini Carbon (High)\n\
gemini-4-carbon-low\tGemini Carbon (Low)\n\
gemini-helium-high\tGemini Helium (High)\n\
gemini-helium-xhigh\tGemini Helium (XHigh)\n\
gemini-helium-medium\tGemini Helium (Medium)\n\
gemini-helium-low\tGemini Helium (Low)\n\
gemini-pro-orchestrator-neon\tOrchestrator (Neon)\n\
gemini-pro-orchestrator\tOrchestrator (Carbon)\n\
claude-opus-5-5-low\tClaude Opus 5.5 (Low)\n\
claude-opus-5-5-medium\tClaude Opus 5.5 (Medium)\n\
claude-opus-5-5-high\tClaude Opus 5.5 (High)\n\
future-unsuffixed-model\tFuture Unsuffixed\n";

    fn sample_discovered() -> DiscoveredCliModels {
        DiscoveredCliModels {
            entries: parse_agy_models_output(SAMPLE_AGY_MODELS).unwrap(),
            observed_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        }
    }

    #[test]
    fn parses_tsv_and_space_padded_output_and_builds_valid_live_catalog() {
        let discovered = sample_discovered();
        assert_eq!(discovered.entries.len(), 17);

        let catalog = discovered.to_vendor_catalog();
        assert_eq!(catalog.validate(), Ok(()));
        assert_eq!(catalog.models_source.source, CatalogSource::Live);
        assert_eq!(catalog.models_source.max_age, Some(LIVE_MAX_AGE));

        let summary: Vec<_> = catalog
            .models
            .iter()
            .map(|m| {
                (
                    m.id.as_str(),
                    m.label.as_deref(),
                    m.efforts.iter().map(|e| e.id.as_str()).collect(),
                    m.effort_required,
                    m.default_effort.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                (
                    "gemini-4-neon",
                    Some("Gemini Neon"),
                    vec!["low", "medium", "high", "xhigh"],
                    true,
                    Some("medium"),
                ),
                (
                    "gemini-4-carbon",
                    Some("Gemini Carbon"),
                    vec!["low", "medium", "high"],
                    true,
                    Some("medium"),
                ),
                (
                    "gemini-helium",
                    Some("Gemini Helium"),
                    vec!["low", "medium", "high", "xhigh"],
                    true,
                    Some("medium"),
                ),
                (
                    "gemini-pro-orchestrator-neon",
                    Some("Orchestrator (Neon)"),
                    vec![],
                    false,
                    None,
                ),
                (
                    "gemini-pro-orchestrator",
                    Some("Orchestrator (Carbon)"),
                    vec![],
                    false,
                    None,
                ),
                (
                    "claude-opus-5-5",
                    Some("Claude Opus 5.5"),
                    vec!["low", "medium", "high"],
                    true,
                    Some("medium"),
                ),
                (
                    "future-unsuffixed-model",
                    Some("Future Unsuffixed"),
                    vec![],
                    false,
                    None,
                ),
            ]
        );

        let spaced = b"\x1b[0mgemini-helium-xhigh   Gemini Helium (XHigh)\r\ngemini-pro-orchestrator   Orchestrator (Carbon)\r\n";
        let parsed = parse_agy_models_output(spaced).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "gemini-helium-xhigh");
        assert_eq!(parsed[0].label.as_deref(), Some("Gemini Helium (XHigh)"));
        assert_eq!(parsed[1].id, "gemini-pro-orchestrator");
    }

    #[test]
    fn resolve_launch_model_keeps_native_ids_intact_and_rejects_unavailable_or_malformed() {
        let discovered = sample_discovered();
        assert_eq!(
            discovered
                .resolve_launch_model("gemini-helium-xhigh", None)
                .unwrap(),
            "gemini-helium-xhigh"
        );
        assert_eq!(
            discovered
                .resolve_launch_model("gemini-helium", Some("XHIGH"))
                .unwrap(),
            "gemini-helium-xhigh"
        );
        assert_eq!(
            discovered
                .resolve_launch_model("gemini-helium-low", Some("xhigh"))
                .unwrap(),
            "gemini-helium-xhigh"
        );
        assert_eq!(
            discovered
                .resolve_launch_model("gemini-pro-orchestrator-neon", None)
                .unwrap(),
            "gemini-pro-orchestrator-neon"
        );
        assert_eq!(
            discovered
                .resolve_launch_model("future-unsuffixed-model", None)
                .unwrap(),
            "future-unsuffixed-model"
        );
        assert_eq!(
            discovered
                .resolve_launch_model("claude-opus-5-5", None)
                .unwrap(),
            "claude-opus-5-5-medium"
        );

        // Reject malformed double-suffixed IDs, unavailable models, and unsupported efforts.
        let double = discovered
            .resolve_launch_model("gemini-helium-xhigh-medium", None)
            .unwrap_err();
        assert!(double.contains("repeated thinking-level"), "{double}");

        let bad_carbon = discovered
            .resolve_launch_model("gemini-4-carbon-xhigh", None)
            .unwrap_err();
        assert!(
            bad_carbon.contains("does not support thinking_level `xhigh`")
                && bad_carbon.contains("low, medium, high"),
            "{bad_carbon}"
        );

        let bad_carbon_effort = discovered
            .resolve_launch_model("gemini-4-carbon", Some("xhigh"))
            .unwrap_err();
        assert!(
            bad_carbon_effort.contains("does not support thinking_level `xhigh`"),
            "{bad_carbon_effort}"
        );

        let orch_effort = discovered
            .resolve_launch_model("gemini-pro-orchestrator-neon", Some("high"))
            .unwrap_err();
        assert!(
            orch_effort.contains("does not accept thinking_level `high`"),
            "{orch_effort}"
        );

        let future_effort = discovered
            .resolve_launch_model("future-unsuffixed-model", Some("medium"))
            .unwrap_err();
        assert!(
            future_effort.contains("does not accept thinking_level `medium`"),
            "{future_effort}"
        );

        let missing = discovered
            .resolve_launch_model("nonexistent-model-high", None)
            .unwrap_err();
        assert!(missing.contains("not available"), "{missing}");
    }

    #[test]
    fn parser_rejects_empty_garbage_prose_and_invalid_utf8() {
        assert!(parse_agy_models_output(b"").is_err());
        assert!(parse_agy_models_output(b"Error: Please sign in\n").is_err());
        assert!(parse_agy_models_output(b"Accessing workspace:\n/work\nDo you trust?\n").is_err());
        assert!(
            parse_agy_models_output(b"gemini-helium-xhigh\tGemini Helium (XHigh)\nNot a row\n")
                .is_err()
        );
        assert!(parse_agy_models_output(b"Gemini-Helium-XHigh\tUpper Case Id\n").is_err());
        assert!(parse_agy_models_output(&[0xff, 0xfe]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn discovery_refuses_to_probe_non_agy_executable_names() {
        use std::ffi::OsString;
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new("non-agy-name");
        let marker = dir.path().join("ran");
        let custom = dir.path().join("custom agy");
        std::fs::write(
            &custom,
            format!(
                "#!/bin/sh\necho ran > '{}'\nprintf 'gemini-helium-xhigh\\tGemini Helium (XHigh)\\n'\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&custom, std::fs::Permissions::from_mode(0o700)).unwrap();

        let env =
            |key: &str| (key == "FL_WIRE_AGY_BIN").then(|| OsString::from(custom.as_os_str()));
        let cx = CatalogContext::new(
            Some(dir.path()),
            &env,
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(resolve_binary_from_context(&cx), None);
        assert!(discover_for_launch(custom.to_str().unwrap(), Some(dir.path())).is_none());
        assert!(
            !marker.exists(),
            "custom wrapper executable must never be probed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn query_cli_models_reports_command_failure_timeout_and_oversized_output() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new("query-errors");

        let failing = dir.path().join("agy-fail");
        std::fs::write(&failing, "#!/bin/sh\necho 'Please sign in' >&2\nexit 1\n").unwrap();
        std::fs::set_permissions(&failing, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            query_cli_models(
                &failing,
                Some(dir.path()),
                Instant::now() + Duration::from_secs(5)
            ),
            Err(CliModelsError::CommandFailed)
        );

        let slow = dir.path().join("agy-slow");
        std::fs::write(&slow, "#!/bin/sh\nsleep 5\n").unwrap();
        std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            query_cli_models(
                &slow,
                Some(dir.path()),
                Instant::now() + Duration::from_millis(80)
            ),
            Err(CliModelsError::Timeout)
        );

        let huge = dir.path().join("agy-huge");
        std::fs::write(
            &huge,
            "#!/bin/sh\nawk 'BEGIN { for (i = 0; i < 10000; i++) print \"gemini-helium-xhigh\\tGemini Helium (XHigh)\" }'\n",
        )
        .unwrap();
        std::fs::set_permissions(&huge, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            query_cli_models(
                &huge,
                Some(dir.path()),
                Instant::now() + Duration::from_secs(5)
            ),
            Err(CliModelsError::Protocol(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn query_cli_models_times_out_when_grandchild_holds_stdout_open() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new("grandchild-stdout");
        let script = dir.path().join("agy");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             printf 'gemini-helium-xhigh\\tGemini Helium (XHigh)\\n'\n\
             sleep 5 &\n\
             exit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

        let started = Instant::now();
        let result = query_cli_models(
            &script,
            Some(dir.path()),
            started + Duration::from_millis(120),
        );
        let elapsed = started.elapsed();
        assert_eq!(result, Err(CliModelsError::Timeout));
        assert!(
            elapsed < Duration::from_secs(2),
            "probe hung waiting for grandchild stdout pipe: {elapsed:?}"
        );
    }

    #[test]
    fn resolve_binary_from_context_rejects_unresolved_bare_and_relative_overrides() {
        use std::ffi::OsString;

        let bare_env = |key: &str| (key == "FL_WIRE_AGY_BIN").then(|| OsString::from("agy"));
        let cx_bare = CatalogContext::new(None, &bare_env, Instant::now() + Duration::from_secs(5));
        assert_eq!(resolve_binary_from_context(&cx_bare), None);

        for relative in ["./bin/agy", "bin/agy", "./agy"] {
            let rel_env = |key: &str| (key == "FL_WIRE_AGY_BIN").then(|| OsString::from(relative));
            let cx_rel =
                CatalogContext::new(None, &rel_env, Instant::now() + Duration::from_secs(5));
            assert_eq!(resolve_binary_from_context(&cx_rel), None, "{relative}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn discover_for_launch_resolves_relative_binary_path_before_chdir_to_home() {
        use std::ffi::OsString;
        use std::os::unix::fs::PermissionsExt;
        use std::path::Component;

        let bin_dir = TestDir::new("rel-launch-bin");
        let bin = bin_dir.path().join("bin/agy");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(
            &bin,
            "#!/bin/sh\n\
             test \"$1\" = --no-server -a \"$2\" = models || exit 2\n\
             printf 'gemini-helium-xhigh\\tGemini Helium (XHigh)\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();

        let cwd = std::env::current_dir().unwrap();
        let canonical_bin = bin.canonicalize().unwrap();
        let cwd_comps: Vec<Component<'_>> = cwd.components().collect();
        let bin_comps: Vec<Component<'_>> = canonical_bin.components().collect();
        let common = cwd_comps
            .iter()
            .zip(bin_comps.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let mut rel = PathBuf::from(".");
        for _ in common..cwd_comps.len() {
            rel.push("..");
        }
        for comp in &bin_comps[common..] {
            rel.push(comp.as_os_str());
        }
        assert!(!rel.is_absolute(), "{rel:?}");
        assert!(rel.components().count() > 1, "{rel:?}");
        assert!(rel.exists(), "relative path {rel:?} must resolve from cwd");

        // Context binary resolution must refuse relative overrides even when they exist on disk,
        // and resolve bare `FL_WIRE_AGY_BIN=agy` strictly from `cx.var("PATH")`.
        let rel_env = |key: &str| (key == "FL_WIRE_AGY_BIN").then(|| OsString::from(&rel));
        let cx = CatalogContext::new(None, &rel_env, Instant::now() + Duration::from_secs(5));
        assert_eq!(resolve_binary_from_context(&cx), None);

        let bare_in_path_env = |key: &str| match key {
            "FL_WIRE_AGY_BIN" => Some(OsString::from("agy")),
            "PATH" => Some(OsString::from(bin.parent().unwrap().as_os_str())),
            _ => None,
        };
        let cx_found = CatalogContext::new(
            None,
            &bare_in_path_env,
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(resolve_binary_from_context(&cx_found), Some(bin.clone()));

        let bare_missing_env = |key: &str| match key {
            "FL_WIRE_AGY_BIN" => Some(OsString::from("agy")),
            "PATH" => Some(OsString::from(bin_dir.path().as_os_str())),
            _ => None,
        };
        let cx_missing = CatalogContext::new(
            None,
            &bare_missing_env,
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(resolve_binary_from_context(&cx_missing), None);

        // Build a home deeper than process CWD so walking `..` from `home` cannot reach `bin`.
        let home_dir = TestDir::new("rel-launch-home");
        let mut home = home_dir.path().to_path_buf();
        for i in 0..=cwd_comps.len() {
            home.push(format!("d{i}"));
        }
        std::fs::create_dir_all(&home).unwrap();
        assert!(
            !home.join(&rel).exists(),
            "relative path must not resolve from home {}",
            home.display()
        );

        let discovered = discover_for_launch(rel.to_str().unwrap(), Some(&home))
            .expect("discover_for_launch must probe canonicalized absolute path");
        assert_eq!(discovered.entries.len(), 1);
        assert_eq!(discovered.entries[0].id, "gemini-helium-xhigh");
    }
}
