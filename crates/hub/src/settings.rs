//! Unified `FerroDeck` settings (Record 4), persisted at `<home>/.config/fl/ferrodeck-settings.json`.
//!
//! Loading never fails: a missing file gives the defaults, and a partial or damaged one keeps
//! every field it can still read and takes the default for the rest.

use std::collections::BTreeMap;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::artifacts::write_file_atomic;
use crate::records::normalize_project;

pub(crate) const MIN_POLL_INTERVAL_SECS: u64 = 2;
pub(crate) const MAX_POLL_INTERVAL_SECS: u64 = 300;
/// How long `FerroDeck` chat attachments are kept when no setting says otherwise.
pub(crate) const DEFAULT_ATTACHMENT_RETENTION_DAYS: u64 = 7;
/// The longest attachment retention a patch may set.
pub(crate) const MAX_ATTACHMENT_RETENTION_DAYS: u64 = 365;

/// Serialises every settings read-modify-write.
static SETTINGS_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn settings_path(home: &Path) -> PathBuf {
    home.join(".config/fl/ferrodeck-settings.json")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Theme {
    Dark,
    Light,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Subsystems {
    pub ferrogate_enabled: bool,
    pub ferrostate_enabled: bool,
    pub fl_flow_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Notifications {
    pub notify_on_pr_review: bool,
    pub notify_on_session_error: bool,
    pub notify_on_wire_urgent: bool,
    pub sound_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct HubConnection {
    pub auto_reconnect_ws: bool,
    pub poll_interval_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Settings {
    pub theme_preference: Theme,
    pub timezone: String,
    pub subsystems: Subsystems,
    pub notifications: Notifications,
    pub hub_connection: HubConnection,
    /// Explicitly permits experimental ACP spin-up. Native remains the default protocol.
    #[serde(default)]
    pub acp_opt_in: bool,
    /// Days the hub keeps uploaded chat attachments (`0..=365`, default 7). The hub deletes an
    /// attachment older than this after an upload and on its periodic sweep. `0` turns automatic
    /// deletion off. Expiry does not check whether a message still refers to the file, so an
    /// expired attachment breaks its image link in old chat transcripts.
    pub attachment_retention_days: u64,
    /// Where the hub keeps its artifact registry and archived copies, instead of
    /// `<home>/artifacts`. `None` (serialized as `null`) means the default. Absolute, with no
    /// `..` component. Changed only through `POST /api/v1/settings/artifacts-dir`, never through
    /// `PUT /api/v1/settings`.
    pub artifacts_dir: Option<String>,
    /// Per-project overrides of `<system artifacts dir>/<project>`, keyed by project slug. Same
    /// rules as [`Settings::artifacts_dir`]; changed only through
    /// `POST /api/v1/projects/:id/artifacts-dir`.
    pub project_artifacts_dirs: BTreeMap<String, String>,
    /// The context window, in tokens, a spin-up of a vendor gets when it names none, keyed by
    /// vendor. Only vendors whose window is selectable (see [`crate::context_window`]) can
    /// appear. A default that does not suit the spun-up model is ignored, never an error.
    /// Omitted from the JSON when empty.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub context_window_defaults: BTreeMap<String, u64>,
    /// Per-vendor [`fl_core::permissions::AutoApproval`] overrides used when a session launches
    /// with `posture == Posture::Auto`, keyed by compiler vendor id (`claude`, `codex`, `muse`,
    /// `grok`, `antigravity`). Vendors not present in the stored map use their compiler default
    /// ([`fl_core::permissions::Vendor::default_auto_approval`]).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub auto_approval: BTreeMap<String, fl_core::permissions::AutoApproval>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme_preference: Theme::Dark,
            timezone: "UTC".to_string(),
            subsystems: Subsystems {
                ferrogate_enabled: true,
                ferrostate_enabled: true,
                fl_flow_enabled: true,
            },
            notifications: Notifications {
                notify_on_pr_review: true,
                notify_on_session_error: true,
                notify_on_wire_urgent: true,
                sound_enabled: false,
            },
            hub_connection: HubConnection {
                auto_reconnect_ws: true,
                poll_interval_secs: 10,
            },
            acp_opt_in: false,
            attachment_retention_days: DEFAULT_ATTACHMENT_RETENTION_DAYS,
            artifacts_dir: None,
            project_artifacts_dirs: BTreeMap::new(),
            context_window_defaults: BTreeMap::new(),
            auto_approval: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct VendorAutoApprovalCapability {
    pub supported: Vec<fl_core::permissions::AutoApproval>,
    pub default: fl_core::permissions::AutoApproval,
    pub configurable: bool,
}

/// Per-vendor [`fl_core::permissions::AutoApproval`] capability metadata built directly from
/// [`fl_core::permissions::Vendor::ALL`].
pub(crate) fn auto_approval_capabilities() -> BTreeMap<String, VendorAutoApprovalCapability> {
    let mut map = BTreeMap::new();
    for vendor in fl_core::permissions::Vendor::ALL {
        map.insert(
            vendor.as_str().to_string(),
            VendorAutoApprovalCapability {
                supported: vendor.supported_auto_approvals().to_vec(),
                default: vendor.default_auto_approval(),
                configurable: vendor.is_auto_approval_configurable(),
            },
        );
    }
    map
}

pub(crate) fn validate_auto_approval(
    vendor_raw: &str,
    choice_raw: &str,
) -> Result<
    (
        fl_core::permissions::Vendor,
        fl_core::permissions::AutoApproval,
    ),
    String,
> {
    let vendor = vendor_raw
        .trim()
        .parse::<fl_core::permissions::Vendor>()
        .map_err(|why| format!("auto_approval.{vendor_raw}: {why}"))?;
    let choice = choice_raw
        .trim()
        .parse::<fl_core::permissions::AutoApproval>()
        .map_err(|why| format!("auto_approval.{}: {why}", vendor.as_str()))?;
    if !vendor.supports_auto_approval(choice) {
        let supported = vendor
            .supported_auto_approvals()
            .iter()
            .map(|a| a.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "auto_approval.{}: vendor `{}` does not support auto_approval `{choice}` (supported: {supported})",
            vendor.as_str(),
            vendor.as_str()
        ));
    }
    Ok((vendor, choice))
}

/// Whether `raw` may be stored as an artifacts directory: an absolute path with no NUL byte and
/// no `..` component. Anything else in a stored file is dropped (the default applies).
pub(crate) fn is_valid_stored_dir(raw: &str) -> bool {
    let path = Path::new(raw);
    !raw.is_empty()
        && !raw.contains('\0')
        && path.is_absolute()
        && !path.components().any(|c| matches!(c, Component::ParentDir))
}

/// A `PUT /api/v1/settings` body: every field optional, merged field by field. Unknown fields
/// are rejected at every level.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SettingsPatch {
    pub theme_preference: Option<Theme>,
    pub timezone: Option<String>,
    pub subsystems: Option<SubsystemsPatch>,
    pub notifications: Option<NotificationsPatch>,
    pub hub_connection: Option<HubConnectionPatch>,
    pub acp_opt_in: Option<bool>,
    /// See [`Settings::attachment_retention_days`]. A value above 365 is refused.
    pub attachment_retention_days: Option<u64>,
    /// See [`Settings::context_window_defaults`]. Merged per vendor: a number sets that vendor's
    /// default and `null` removes it; vendors the patch does not name keep theirs.
    pub context_window_defaults: Option<BTreeMap<String, Option<u64>>>,
    /// See [`Settings::auto_approval`]. Merged per vendor: a valid [`fl_core::permissions::AutoApproval`]
    /// string sets that vendor's choice and `null` resets it to the compiler default; unsupported
    /// vendors or choices are refused with 400.
    pub auto_approval: Option<BTreeMap<String, Option<String>>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SubsystemsPatch {
    pub ferrogate_enabled: Option<bool>,
    pub ferrostate_enabled: Option<bool>,
    #[serde(alias = "ferrostep_enabled")]
    pub fl_flow_enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NotificationsPatch {
    pub notify_on_pr_review: Option<bool>,
    pub notify_on_session_error: Option<bool>,
    pub notify_on_wire_urgent: Option<bool>,
    pub sound_enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HubConnectionPatch {
    pub auto_reconnect_ws: Option<bool>,
    pub poll_interval_secs: Option<u64>,
}

fn poll_interval_in_range(secs: u64) -> bool {
    (MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&secs)
}

fn retention_in_range(days: u64) -> bool {
    days <= MAX_ATTACHMENT_RETENTION_DAYS
}

fn normalize_timezone(raw: &str) -> Option<String> {
    let tz = raw.trim();
    if tz.is_empty() || tz.len() > 64 {
        return None;
    }
    if tz.eq_ignore_ascii_case("utc") {
        return Some("UTC".to_string());
    }
    if tz.eq_ignore_ascii_case("local") {
        return Some("local".to_string());
    }
    if tz.starts_with('/') || tz.ends_with('/') || tz.contains("..") || tz.contains("//") {
        return None;
    }
    if !tz
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'/'))
    {
        return None;
    }
    Some(tz.to_string())
}

impl Settings {
    /// Apply `patch` on top of `self`. Fails, changing nothing, when the poll interval, timezone
    /// or attachment retention is invalid.
    pub(crate) fn merged(&self, patch: SettingsPatch) -> Result<Self, String> {
        let mut next = self.clone();
        set(&mut next.acp_opt_in, patch.acp_opt_in);
        if let Some(theme) = patch.theme_preference {
            next.theme_preference = theme;
        }
        if let Some(ref raw_tz) = patch.timezone {
            let Some(tz) = normalize_timezone(raw_tz) else {
                return Err(format!("invalid timezone: {raw_tz}"));
            };
            next.timezone = tz;
        }
        if let Some(p) = patch.subsystems {
            let s = &mut next.subsystems;
            set(&mut s.ferrogate_enabled, p.ferrogate_enabled);
            set(&mut s.ferrostate_enabled, p.ferrostate_enabled);
            set(&mut s.fl_flow_enabled, p.fl_flow_enabled);
        }
        if let Some(p) = patch.notifications {
            let n = &mut next.notifications;
            set(&mut n.notify_on_pr_review, p.notify_on_pr_review);
            set(&mut n.notify_on_session_error, p.notify_on_session_error);
            set(&mut n.notify_on_wire_urgent, p.notify_on_wire_urgent);
            set(&mut n.sound_enabled, p.sound_enabled);
        }
        if let Some(p) = patch.hub_connection {
            set(
                &mut next.hub_connection.auto_reconnect_ws,
                p.auto_reconnect_ws,
            );
            if let Some(secs) = p.poll_interval_secs {
                if !poll_interval_in_range(secs) {
                    return Err(format!(
                        "poll_interval_secs must be between {MIN_POLL_INTERVAL_SECS} and \
                         {MAX_POLL_INTERVAL_SECS}"
                    ));
                }
                next.hub_connection.poll_interval_secs = secs;
            }
        }
        if let Some(days) = patch.attachment_retention_days {
            if !retention_in_range(days) {
                return Err(format!(
                    "attachment_retention_days must be between 0 and \
                     {MAX_ATTACHMENT_RETENTION_DAYS}"
                ));
            }
            next.attachment_retention_days = days;
        }
        if let Some(defaults) = patch.context_window_defaults {
            for (vendor, tokens) in defaults {
                match tokens {
                    Some(tokens) => {
                        crate::context_window::validate_default(&vendor, tokens)
                            .map_err(|why| format!("context_window_defaults.{vendor}: {why}"))?;
                        next.context_window_defaults.insert(vendor, tokens);
                    }
                    None => {
                        next.context_window_defaults.remove(&vendor);
                    }
                }
            }
        }
        if let Some(approvals) = patch.auto_approval {
            for (vendor_raw, choice_opt) in approvals {
                let vendor = vendor_raw
                    .trim()
                    .parse::<fl_core::permissions::Vendor>()
                    .map_err(|why| format!("auto_approval.{vendor_raw}: {why}"))?;
                match choice_opt {
                    Some(raw_choice) => {
                        let (_, choice) = validate_auto_approval(&vendor_raw, &raw_choice)?;
                        if choice == vendor.default_auto_approval() {
                            next.auto_approval.remove(vendor.as_str());
                        } else {
                            next.auto_approval
                                .insert(vendor.as_str().to_string(), choice);
                        }
                    }
                    None => {
                        next.auto_approval.remove(vendor.as_str());
                    }
                }
            }
        }
        Ok(next)
    }

    /// Resolve the effective [`fl_core::permissions::AutoApproval`] for `vendor` (`None` for
    /// vendors outside the five-vendor permission compiler).
    pub(crate) fn effective_auto_approval_for(
        &self,
        vendor: &str,
    ) -> Option<fl_core::permissions::AutoApproval> {
        let cv = vendor.trim().parse::<fl_core::permissions::Vendor>().ok()?;
        let stored = self
            .auto_approval
            .get(cv.as_str())
            .copied()
            .filter(|&choice| cv.supports_auto_approval(choice));
        Some(stored.unwrap_or_else(|| cv.default_auto_approval()))
    }

    /// Effective [`fl_core::permissions::AutoApproval`] map for all five permission-compiler
    /// vendors, derived from `self.auto_approval` overlaid on [`fl_core::permissions::Vendor::ALL`].
    pub(crate) fn effective_auto_approval_map(
        &self,
    ) -> BTreeMap<String, fl_core::permissions::AutoApproval> {
        let mut out = BTreeMap::new();
        for vendor in fl_core::permissions::Vendor::ALL {
            let choice = self
                .auto_approval
                .get(vendor.as_str())
                .copied()
                .filter(|&c| vendor.supports_auto_approval(c))
                .unwrap_or_else(|| vendor.default_auto_approval());
            out.insert(vendor.as_str().to_string(), choice);
        }
        out
    }

    /// Read what a stored document still says: each readable, valid field overrides the default.
    fn from_stored(doc: &Value) -> Self {
        let mut s = Self::default();
        let Some(root) = doc.as_object() else {
            return s;
        };
        if let Some(theme) = root
            .get("theme_preference")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
        {
            s.theme_preference = theme;
        }
        if let Some(tz) = root
            .get("timezone")
            .and_then(Value::as_str)
            .and_then(normalize_timezone)
        {
            s.timezone = tz;
        }
        let flag = |group: &str, key: &str, slot: &mut bool| {
            if let Some(b) = root
                .get(group)
                .and_then(|g| g.get(key))
                .and_then(Value::as_bool)
            {
                *slot = b;
            }
        };
        set(
            &mut s.acp_opt_in,
            root.get("acp_opt_in").and_then(Value::as_bool),
        );
        flag(
            "subsystems",
            "ferrogate_enabled",
            &mut s.subsystems.ferrogate_enabled,
        );
        flag(
            "subsystems",
            "ferrostate_enabled",
            &mut s.subsystems.ferrostate_enabled,
        );
        if let Some(flow) = root.get("subsystems").and_then(|sub| {
            sub.get("fl_flow_enabled")
                .and_then(Value::as_bool)
                .or_else(|| sub.get("ferrostep_enabled").and_then(Value::as_bool))
        }) {
            s.subsystems.fl_flow_enabled = flow;
        }
        flag(
            "notifications",
            "notify_on_pr_review",
            &mut s.notifications.notify_on_pr_review,
        );
        flag(
            "notifications",
            "notify_on_session_error",
            &mut s.notifications.notify_on_session_error,
        );
        flag(
            "notifications",
            "notify_on_wire_urgent",
            &mut s.notifications.notify_on_wire_urgent,
        );
        flag(
            "notifications",
            "sound_enabled",
            &mut s.notifications.sound_enabled,
        );
        flag(
            "hub_connection",
            "auto_reconnect_ws",
            &mut s.hub_connection.auto_reconnect_ws,
        );
        if let Some(secs) = root
            .get("hub_connection")
            .and_then(|g| g.get("poll_interval_secs"))
            .and_then(Value::as_u64)
            .filter(|secs| poll_interval_in_range(*secs))
        {
            s.hub_connection.poll_interval_secs = secs;
        }
        if let Some(days) = root
            .get("attachment_retention_days")
            .and_then(Value::as_u64)
            .filter(|days| retention_in_range(*days))
        {
            s.attachment_retention_days = days;
        }
        if let Some(dir) = root
            .get("artifacts_dir")
            .and_then(Value::as_str)
            .filter(|dir| is_valid_stored_dir(dir))
        {
            s.artifacts_dir = Some(dir.to_string());
        }
        if let Some(map) = root
            .get("project_artifacts_dirs")
            .and_then(Value::as_object)
        {
            for (slug, dir) in map {
                // A key must already be a normalized slug, so it can never name a path.
                let slug_ok = normalize_project(Some(slug)).as_deref() == Ok(slug.as_str());
                if let Some(dir) = dir.as_str().filter(|d| slug_ok && is_valid_stored_dir(d)) {
                    s.project_artifacts_dirs
                        .insert(slug.clone(), dir.to_string());
                }
            }
        }
        if let Some(map) = root
            .get("context_window_defaults")
            .and_then(Value::as_object)
        {
            for (vendor, tokens) in map {
                // A stored entry that no longer passes is dropped, not an error.
                if let Some(tokens) = tokens
                    .as_u64()
                    .filter(|&t| crate::context_window::validate_default(vendor, t).is_ok())
                {
                    s.context_window_defaults.insert(vendor.clone(), tokens);
                }
            }
        }
        if let Some(map) = root.get("auto_approval").and_then(Value::as_object) {
            for (vendor_raw, choice_val) in map {
                if let Some(choice_str) = choice_val.as_str()
                    && let Ok((vendor, choice)) = validate_auto_approval(vendor_raw, choice_str)
                    && choice != vendor.default_auto_approval()
                {
                    s.auto_approval.insert(vendor.as_str().to_string(), choice);
                }
            }
        }
        s
    }
}

fn set<T>(slot: &mut T, value: Option<T>) {
    if let Some(v) = value {
        *slot = v;
    }
}

/// The saved settings, or the defaults for whatever is missing or unreadable. Never fails.
///
/// For display and merging only: never decide a deletion from it (see
/// [`load_attachment_retention_strict`]).
pub(crate) fn load(home: &Path) -> Settings {
    let Ok(bytes) = std::fs::read(settings_path(home)) else {
        return Settings::default();
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(doc) => Settings::from_stored(&doc),
        Err(_) => Settings::default(),
    }
}

/// The saved `attachment_retention_days`, read strictly, for deciding deletions.
///
/// Unlike [`load`], it never falls back to the default on damage, because a fallback toward
/// deletion could sweep files the Owner meant to keep (`0` = never delete).
///
/// - No settings file, or a file without the field: `Ok(7)`, the default.
/// - A file that cannot be read or parsed, a root that is not an object, or a field that is not
///   an integer in `0..=365`: `Err` with the reason. The caller must not delete on `Err`.
pub(crate) fn load_attachment_retention_strict(home: &Path) -> Result<u64, String> {
    let path = settings_path(home);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(DEFAULT_ATTACHMENT_RETENTION_DAYS);
        }
        Err(e) => return Err(format!("could not read {}: {e}", path.display())),
    };
    let doc: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("could not parse {}: {e}", path.display()))?;
    let Some(root) = doc.as_object() else {
        return Err(format!("{} is not a JSON object", path.display()));
    };
    match root.get("attachment_retention_days") {
        None => Ok(DEFAULT_ATTACHMENT_RETENTION_DAYS),
        Some(v) => v
            .as_u64()
            .filter(|d| retention_in_range(*d))
            .ok_or_else(|| {
                format!(
                    "attachment_retention_days in {} is {v}, not an integer between 0 and \
                 {MAX_ATTACHMENT_RETENTION_DAYS}",
                    path.display()
                )
            }),
    }
}

fn save(home: &Path, settings: &Settings) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(settings).map_err(io::Error::other)?;
    let path = settings_path(home);
    // `~/.config/fl` also holds the vault key and hub tokens: a new one is owner-only.
    if let Some(dir) = path.parent() {
        fl_store::private::create_private_dir_all(dir)?;
    }
    write_file_atomic(&path, &bytes)
}

/// Why `update` did not apply a patch.
#[derive(Debug)]
pub(crate) enum UpdateError {
    /// The patch itself is invalid (client error).
    Invalid(String),
    /// The merged settings could not be written.
    Io(io::Error),
    /// The stored file is unreadable or holds an invalid `attachment_retention_days`, and the
    /// patch does not set it. Writing would silently reset retention to the default and turn
    /// automatic deletion back on. Carries the reason; nothing was written.
    Damaged(String),
}

/// Merge `patch` into the saved settings and persist the result, under one lock.
///
/// Refuses with [`UpdateError::Damaged`] when the stored file is damaged (see
/// [`load_attachment_retention_strict`]) and the patch does not set `attachment_retention_days`:
/// the lenient [`load`] would otherwise rewrite the file with retention `7`. A patch that sets
/// it explicitly repairs the file; the other fields still come from the lenient load.
pub(crate) fn update(home: &Path, patch: SettingsPatch) -> Result<Settings, UpdateError> {
    let _guard = SETTINGS_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if patch.attachment_retention_days.is_none() {
        load_attachment_retention_strict(home).map_err(UpdateError::Damaged)?;
    }
    let next = load(home).merged(patch).map_err(UpdateError::Invalid)?;
    save(home, &next).map_err(UpdateError::Io)?;
    Ok(next)
}

/// Change the artifacts directory settings (and nothing else) under the settings lock.
///
/// Refuses a damaged settings file with [`UpdateError::Damaged`] and writes nothing: there is no
/// repair here, and the lenient [`load`] would otherwise rewrite the file with retention `7`.
pub(crate) fn update_artifact_dirs(
    home: &Path,
    f: impl FnOnce(&mut Settings),
) -> Result<Settings, UpdateError> {
    let _guard = SETTINGS_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    load_attachment_retention_strict(home).map_err(UpdateError::Damaged)?;
    let mut next = load(home);
    f(&mut next);
    save(home, &next).map_err(UpdateError::Io)?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn defaults_match_the_contract() {
        assert_eq!(
            serde_json::to_value(Settings::default()).unwrap(),
            json!({
                "theme_preference": "dark",
                "timezone": "UTC",
                "subsystems": {
                    "ferrogate_enabled": true,
                    "ferrostate_enabled": true,
                    "fl_flow_enabled": true,
                },
                "notifications": {
                    "notify_on_pr_review": true,
                    "notify_on_session_error": true,
                    "notify_on_wire_urgent": true,
                    "sound_enabled": false,
                },
                "hub_connection": { "auto_reconnect_ws": true, "poll_interval_secs": 10 },
                "attachment_retention_days": 7,
                "artifacts_dir": null,
                "project_artifacts_dirs": {},
                "acp_opt_in": false,
            })
        );
    }

    #[test]
    fn artifact_dirs_round_trip_and_leave_other_fields_alone() {
        let tmp = TempDir::new().unwrap();
        let out = update_artifact_dirs(tmp.path(), |s| {
            s.artifacts_dir = Some("/data/art".into());
            s.project_artifacts_dirs
                .insert("ferroloop".into(), "/data/fl".into());
        })
        .unwrap();
        assert_eq!(load(tmp.path()), out);
        assert_eq!(out.artifacts_dir.as_deref(), Some("/data/art"));
        let doc: Value =
            serde_json::from_slice(&std::fs::read(settings_path(tmp.path())).unwrap()).unwrap();
        assert_eq!(doc["artifacts_dir"], "/data/art");
        assert_eq!(
            doc["project_artifacts_dirs"],
            json!({ "ferroloop": "/data/fl" })
        );
        // A normal patch keeps them.
        let patch =
            serde_json::from_value::<SettingsPatch>(json!({ "timezone": "Asia/Tokyo" })).unwrap();
        let after = update(tmp.path(), patch).unwrap();
        assert_eq!(after.artifacts_dir.as_deref(), Some("/data/art"));
        assert_eq!(after.project_artifacts_dirs.len(), 1);
        // And a later artifact-dirs change keeps the other settings.
        let again = update_artifact_dirs(tmp.path(), |s| s.artifacts_dir = None).unwrap();
        assert_eq!(again.timezone, "Asia/Tokyo");
        assert_eq!(again.artifacts_dir, None);
    }

    #[test]
    fn context_window_defaults_merge_per_vendor_and_drop_stored_invalid_entries() {
        let tmp = TempDir::new().unwrap();
        let patch = |v: Value| serde_json::from_value::<SettingsPatch>(v).unwrap();
        let set = update(
            tmp.path(),
            patch(json!({ "context_window_defaults": { "grok": 500_000 } })),
        )
        .unwrap();
        assert_eq!(set.context_window_defaults.get("grok"), Some(&500_000));
        assert_eq!(load(tmp.path()), set);
        // Refused: nothing changes.
        for bad in [
            json!({ "claude": 1_000_000 }),
            json!({ "codex": 1 }),
            json!({ "grok": 0 }),
        ] {
            let res = update(tmp.path(), patch(json!({ "context_window_defaults": bad })));
            assert!(matches!(res, Err(UpdateError::Invalid(_))), "{bad}");
        }
        assert_eq!(load(tmp.path()), set);
        // Stored entries that no longer pass are dropped on load, the rest is kept.
        let doc = json!({
            "timezone": "Asia/Tokyo",
            "context_window_defaults": { "grok": 256_000, "claude": 200_000, "codex": 1, "x": "y" },
        });
        std::fs::write(settings_path(tmp.path()), doc.to_string()).unwrap();
        let loaded = load(tmp.path());
        assert_eq!(
            loaded.context_window_defaults,
            BTreeMap::from([("grok".to_string(), 256_000)])
        );
        assert_eq!(loaded.timezone, "Asia/Tokyo");
        // Empty: the key is not written.
        let cleared = update(
            tmp.path(),
            patch(json!({ "context_window_defaults": { "grok": null } })),
        )
        .unwrap();
        assert!(cleared.context_window_defaults.is_empty());
        let doc: Value =
            serde_json::from_slice(&std::fs::read(settings_path(tmp.path())).unwrap()).unwrap();
        assert!(doc.get("context_window_defaults").is_none());
    }

    #[test]
    fn artifact_dirs_are_not_patchable_through_the_settings_patch() {
        for body in [
            json!({ "artifacts_dir": "/x" }),
            json!({ "project_artifacts_dirs": {} }),
        ] {
            assert!(
                serde_json::from_value::<SettingsPatch>(body.clone()).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn stored_artifact_dirs_that_are_not_safe_absolute_paths_are_dropped_per_field() {
        let tmp = TempDir::new().unwrap();
        let path = settings_path(tmp.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for bad in [
            json!("relative/dir"),
            json!(""),
            json!("/a/../b"),
            json!("/a/\u{0}b"),
            json!(7),
            json!(null),
        ] {
            let doc = json!({ "artifacts_dir": bad, "timezone": "Asia/Tokyo" });
            std::fs::write(&path, doc.to_string()).unwrap();
            let loaded = load(tmp.path());
            assert_eq!(loaded.artifacts_dir, None, "{bad}");
            assert_eq!(loaded.timezone, "Asia/Tokyo", "{bad}");
        }
        let doc = json!({
            "artifacts_dir": "/ok/dir",
            "project_artifacts_dirs": {
                "good": "/p/good",
                "Upper": "/p/upper",
                "bad slug": "/p/slug",
                "../x": "/p/x",
                "": "/p/empty",
                "rel": "p/rel",
                "dots": "/p/../etc",
                "num": 3,
            },
        });
        std::fs::write(&path, doc.to_string()).unwrap();
        let loaded = load(tmp.path());
        assert_eq!(loaded.artifacts_dir.as_deref(), Some("/ok/dir"));
        let keys: Vec<&str> = loaded
            .project_artifacts_dirs
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["good"]);
        // A map that is not an object drops the whole map and nothing else.
        let doc = json!({ "project_artifacts_dirs": ["/p"], "artifacts_dir": "/ok/dir" });
        std::fs::write(&path, doc.to_string()).unwrap();
        let loaded = load(tmp.path());
        assert!(loaded.project_artifacts_dirs.is_empty());
        assert_eq!(loaded.artifacts_dir.as_deref(), Some("/ok/dir"));
    }

    #[test]
    fn update_artifact_dirs_refuses_a_damaged_file_and_writes_nothing() {
        for stored in [
            &b"{ not json"[..],
            b"[7]",
            br#"{"attachment_retention_days":1000}"#,
        ] {
            let tmp = TempDir::new().unwrap();
            let path = settings_path(tmp.path());
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, stored).unwrap();
            let mut ran = false;
            let res = update_artifact_dirs(tmp.path(), |s| {
                ran = true;
                s.artifacts_dir = Some("/data/x".into());
            });
            assert!(matches!(res, Err(UpdateError::Damaged(_))), "{stored:?}");
            assert_eq!(
                std::fs::read(&path).unwrap(),
                stored,
                "file must not change"
            );
            assert!(!ran, "the closure must not run on a damaged file");
        }
    }

    #[test]
    fn attachment_retention_defaults_to_seven_when_the_file_lacks_it() {
        let tmp = TempDir::new().unwrap();
        let path = settings_path(tmp.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // A file written before the field existed.
        let doc = json!({
            "theme_preference": "light",
            "hub_connection": { "auto_reconnect_ws": true, "poll_interval_secs": 10 },
        });
        std::fs::write(&path, doc.to_string()).unwrap();
        let loaded = load(tmp.path());
        assert_eq!(loaded.attachment_retention_days, 7);
        assert_eq!(loaded.theme_preference, Theme::Light);
        // Stored values outside the contract fall back to the default too.
        for (stored, want) in [
            (json!(0), 0),
            (json!(30), 30),
            (json!(365), 365),
            (json!(366), 7),
            (json!(-1), 7),
            (json!("30"), 7),
            (json!(2.5), 7),
        ] {
            let doc = json!({ "attachment_retention_days": stored });
            std::fs::write(&path, doc.to_string()).unwrap();
            assert_eq!(load(tmp.path()).attachment_retention_days, want, "{stored}");
        }
    }

    #[test]
    fn strict_retention_defaults_only_when_the_file_or_field_is_missing() {
        let tmp = TempDir::new().unwrap();
        let path = settings_path(tmp.path());
        // No file at all.
        assert_eq!(load_attachment_retention_strict(tmp.path()), Ok(7));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // A file without the field (written before it existed).
        std::fs::write(&path, json!({ "theme_preference": "light" }).to_string()).unwrap();
        assert_eq!(load_attachment_retention_strict(tmp.path()), Ok(7));
        for ok in [0, 30, 365] {
            std::fs::write(
                &path,
                json!({ "attachment_retention_days": ok }).to_string(),
            )
            .unwrap();
            assert_eq!(load_attachment_retention_strict(tmp.path()), Ok(ok));
        }
    }

    #[test]
    fn strict_retention_refuses_a_damaged_file_or_an_invalid_field() {
        let tmp = TempDir::new().unwrap();
        let path = settings_path(tmp.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let cases: [&[u8]; 9] = [
            b"{ not json",
            b"",
            b"[0]",
            br#"{"attachment_retention_days":1000}"#,
            br#"{"attachment_retention_days":366}"#,
            br#"{"attachment_retention_days":-1}"#,
            br#"{"attachment_retention_days":"0"}"#,
            br#"{"attachment_retention_days":2.5}"#,
            br#"{"attachment_retention_days":null}"#,
        ];
        for bytes in cases {
            std::fs::write(&path, bytes).unwrap();
            let got = load_attachment_retention_strict(tmp.path());
            assert!(got.is_err(), "{}: {got:?}", String::from_utf8_lossy(bytes));
            // The lenient loader still shows a value for the UI.
            let _ = load(tmp.path());
        }
        // A settings path that cannot be read (a directory) is refused, not defaulted.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(&path).unwrap();
        let err = load_attachment_retention_strict(tmp.path()).unwrap_err();
        assert!(err.contains("could not read"), "{err}");
    }

    #[test]
    fn attachment_retention_patch_sets_accepts_zero_and_refuses_above_365() {
        let tmp = TempDir::new().unwrap();
        let patch = |v: Value| serde_json::from_value::<SettingsPatch>(v).unwrap();
        let out = update(
            tmp.path(),
            patch(json!({ "attachment_retention_days": 30 })),
        )
        .unwrap();
        assert_eq!(out.attachment_retention_days, 30);
        assert_eq!(load(tmp.path()).attachment_retention_days, 30);

        let res = update(
            tmp.path(),
            patch(json!({ "attachment_retention_days": 366 })),
        );
        let Err(UpdateError::Invalid(msg)) = res else {
            panic!("366 must be refused");
        };
        assert!(msg.contains("attachment_retention_days"), "{msg}");
        assert_eq!(load(tmp.path()).attachment_retention_days, 30);

        for ok in [0, 365] {
            let out = update(
                tmp.path(),
                patch(json!({ "attachment_retention_days": ok })),
            )
            .unwrap();
            assert_eq!(out.attachment_retention_days, ok);
            assert_eq!(load(tmp.path()).attachment_retention_days, ok);
        }
        for bad in [json!(-1), json!("7"), json!(1.5)] {
            assert!(
                serde_json::from_value::<SettingsPatch>(
                    json!({ "attachment_retention_days": bad })
                )
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn timezone_validates_patches_and_falls_back_on_stored_load() {
        let tmp = TempDir::new().unwrap();
        let patch = |v: Value| serde_json::from_value::<SettingsPatch>(v).unwrap();

        for (input, expected) in [
            ("UTC", "UTC"),
            ("utc", "UTC"),
            ("local", "local"),
            ("America/New_York", "America/New_York"),
            (
                "America/Argentina/Buenos_Aires",
                "America/Argentina/Buenos_Aires",
            ),
            ("Etc/GMT+5", "Etc/GMT+5"),
            ("Etc/GMT-9", "Etc/GMT-9"),
            ("Asia/Tokyo", "Asia/Tokyo"),
        ] {
            let out = update(tmp.path(), patch(json!({ "timezone": input }))).unwrap();
            assert_eq!(out.timezone, expected);
            assert_eq!(load(tmp.path()).timezone, expected);
        }

        let before = load(tmp.path());
        for bad in [
            "",
            "   ",
            "../etc/passwd",
            "/America/New_York",
            "America/New_York/",
            "America//New_York",
            "America/New York",
            "America/New_York;rm -rf",
            &"A".repeat(65),
        ] {
            let res = update(tmp.path(), patch(json!({ "timezone": bad })));
            assert!(matches!(res, Err(UpdateError::Invalid(_))), "bad={bad:?}");
        }
        assert_eq!(load(tmp.path()), before);

        let path = settings_path(tmp.path());
        for bad_stored in [
            json!(""),
            json!("../escape"),
            json!("/leading/slash"),
            json!(42),
            json!(null),
        ] {
            let doc = json!({ "timezone": bad_stored });
            std::fs::write(&path, doc.to_string()).unwrap();
            assert_eq!(load(tmp.path()).timezone, "UTC", "stored={bad_stored}");
        }
    }

    #[test]
    fn legacy_flow_setting_is_read_and_only_new_name_is_serialized() {
        let tmp = TempDir::new().unwrap();
        let path = settings_path(tmp.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, r#"{"subsystems":{"ferrostep_enabled":false}}"#).unwrap();
        let saved = serde_json::to_value(load(tmp.path())).unwrap();
        assert_eq!(saved["subsystems"]["fl_flow_enabled"], false);
        assert!(saved["subsystems"].get("ferrostep_enabled").is_none());
        std::fs::write(
            &path,
            r#"{"subsystems":{"fl_flow_enabled":true,"ferrostep_enabled":false}}"#,
        )
        .unwrap();
        assert!(load(tmp.path()).subsystems.fl_flow_enabled);
        let patch: SettingsPatch =
            serde_json::from_value(json!({"subsystems":{"ferrostep_enabled":false}})).unwrap();
        assert!(
            !Settings::default()
                .merged(patch)
                .unwrap()
                .subsystems
                .fl_flow_enabled
        );
    }

    #[test]
    fn partial_and_corrupt_files_fall_back_field_by_field() {
        let tmp = TempDir::new().unwrap();
        let path = settings_path(tmp.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();

        std::fs::write(&path, b"{ not json").unwrap();
        assert_eq!(load(tmp.path()), Settings::default());
        std::fs::write(&path, b"[1,2]").unwrap();
        assert_eq!(load(tmp.path()), Settings::default());

        let doc = json!({
            "theme_preference": "light",
            "subsystems": { "ferrostep_enabled": false, "ferrogate_enabled": "yes" },
            "notifications": 7,
            "hub_connection": { "poll_interval_secs": 9999 },
        });
        std::fs::write(&path, doc.to_string()).unwrap();
        let loaded = load(tmp.path());
        assert_eq!(loaded.theme_preference, Theme::Light);
        assert!(!loaded.subsystems.fl_flow_enabled);
        assert!(loaded.subsystems.ferrogate_enabled);
        assert_eq!(loaded.notifications, Settings::default().notifications);
        assert_eq!(loaded.hub_connection.poll_interval_secs, 10);
    }

    #[test]
    fn update_merges_persists_and_rejects_bad_intervals() {
        let tmp = TempDir::new().unwrap();
        let patch = |v: Value| serde_json::from_value::<SettingsPatch>(v).unwrap();
        let out = update(
            tmp.path(),
            patch(json!({ "notifications": { "sound_enabled": true } })),
        )
        .ok()
        .unwrap();
        assert!(out.notifications.sound_enabled);
        assert!(out.notifications.notify_on_pr_review);
        assert_eq!(load(tmp.path()), out);
        for bad in [1, 301] {
            let res = update(
                tmp.path(),
                patch(json!({ "hub_connection": { "poll_interval_secs": bad } })),
            );
            assert!(matches!(res, Err(UpdateError::Invalid(_))), "{bad}");
        }
        assert_eq!(load(tmp.path()), out);
        for ok in [2, 300] {
            assert!(
                update(
                    tmp.path(),
                    patch(json!({ "hub_connection": { "poll_interval_secs": ok } })),
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn patch_rejects_unknown_fields_and_bad_theme() {
        for bad in [
            json!({ "colour": "red" }),
            json!({ "subsystems": { "ferrobogus_enabled": true } }),
            json!({ "theme_preference": "purple" }),
            json!({ "notifications": { "sound_enabled": "loud" } }),
        ] {
            assert!(
                serde_json::from_value::<SettingsPatch>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn concurrent_patches_to_different_fields_all_survive() {
        let tmp = TempDir::new().unwrap();
        let patch = |v: Value| serde_json::from_value::<SettingsPatch>(v).unwrap();
        let patches = [
            json!({ "theme_preference": "light" }),
            json!({ "subsystems": { "ferrogate_enabled": false } }),
            json!({ "notifications": { "sound_enabled": true } }),
            json!({ "hub_connection": { "poll_interval_secs": 42 } }),
            json!({ "hub_connection": { "auto_reconnect_ws": false } }),
        ];
        std::thread::scope(|scope| {
            for body in &patches {
                let home = tmp.path();
                scope.spawn(move || {
                    assert!(update(home, patch(body.clone())).is_ok());
                });
            }
        });
        let now = load(tmp.path());
        assert_eq!(now.theme_preference, Theme::Light);
        assert!(!now.subsystems.ferrogate_enabled);
        assert!(now.notifications.sound_enabled);
        assert_eq!(now.hub_connection.poll_interval_secs, 42);
        assert!(!now.hub_connection.auto_reconnect_ws);
    }

    #[test]
    fn a_rejected_patch_changes_nothing_even_for_its_valid_fields() {
        let tmp = TempDir::new().unwrap();
        let patch = |v: Value| serde_json::from_value::<SettingsPatch>(v).unwrap();
        let res = update(
            tmp.path(),
            patch(json!({
                "theme_preference": "light",
                "hub_connection": { "poll_interval_secs": 1 },
            })),
        );
        assert!(matches!(res, Err(UpdateError::Invalid(_))));
        assert_eq!(load(tmp.path()), Settings::default());
        assert!(
            !settings_path(tmp.path()).exists(),
            "no file for a refused patch"
        );
    }

    #[test]
    fn stored_values_outside_the_contract_fall_back_per_field() {
        let tmp = TempDir::new().unwrap();
        let path = settings_path(tmp.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for (stored, want) in [
            (json!(1.5), 10),
            (json!(-3), 10),
            (json!(0), 10),
            (json!(2), 2),
            (json!(300), 300),
            (json!("30"), 10),
        ] {
            let doc = json!({ "hub_connection": { "poll_interval_secs": stored } });
            std::fs::write(&path, doc.to_string()).unwrap();
            assert_eq!(
                load(tmp.path()).hub_connection.poll_interval_secs,
                want,
                "{stored}"
            );
        }
        // Null or wrong-typed groups do not poison the others.
        let doc = json!({ "theme_preference": null, "subsystems": [], "notifications": { "sound_enabled": true } });
        std::fs::write(&path, doc.to_string()).unwrap();
        let loaded = load(tmp.path());
        assert_eq!(loaded.theme_preference, Theme::Dark);
        assert!(loaded.notifications.sound_enabled);
    }

    #[test]
    fn update_refuses_a_damaged_file_unless_the_patch_repairs_retention() {
        let patch = |v: Value| serde_json::from_value::<SettingsPatch>(v).unwrap();
        let tz = || patch(json!({ "timezone": "Europe/Paris" }));
        for stored in [
            &b"{ not json"[..],
            b"[7]",
            br#"{"attachment_retention_days":1000}"#,
            br#"{"attachment_retention_days":"0"}"#,
            br#"{"attachment_retention_days":null}"#,
        ] {
            let tmp = TempDir::new().unwrap();
            let path = settings_path(tmp.path());
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, stored).unwrap();
            let Err(UpdateError::Damaged(why)) = update(tmp.path(), tz()) else {
                panic!("{stored:?} was not refused");
            };
            assert!(!why.is_empty());
            assert_eq!(
                std::fs::read(&path).unwrap(),
                stored,
                "file must not change"
            );

            let fixed =
                update(tmp.path(), patch(json!({ "attachment_retention_days": 0 }))).unwrap();
            assert_eq!(fixed.attachment_retention_days, 0);
            assert_eq!(load_attachment_retention_strict(tmp.path()), Ok(0));
            assert!(update(tmp.path(), tz()).is_ok());
            assert_eq!(load_attachment_retention_strict(tmp.path()), Ok(0));
        }
        let tmp = TempDir::new().unwrap();
        let out = update(tmp.path(), tz()).unwrap();
        assert_eq!(out.attachment_retention_days, 7);
    }

    #[test]
    fn auto_approval_merges_per_vendor_validates_capabilities_and_drops_stored_invalid_entries() {
        use fl_core::permissions::AutoApproval;

        let tmp = TempDir::new().unwrap();
        let patch = |v: Value| serde_json::from_value::<SettingsPatch>(v).unwrap();

        let defaults = Settings::default();
        assert_eq!(
            defaults.effective_auto_approval_map(),
            BTreeMap::from([
                ("antigravity".to_string(), AutoApproval::Native),
                ("claude".to_string(), AutoApproval::Native),
                ("codex".to_string(), AutoApproval::VendorReviewer),
                ("grok".to_string(), AutoApproval::Native),
                ("muse".to_string(), AutoApproval::VendorReviewer),
            ])
        );
        let caps = auto_approval_capabilities();
        assert!(caps["codex"].configurable);
        assert!(caps["muse"].configurable);
        assert!(!caps["claude"].configurable);
        assert!(!caps["grok"].configurable);
        assert!(!caps["antigravity"].configurable);

        let set = update(
            tmp.path(),
            patch(json!({
                "auto_approval": {
                    "codex": "ask-human",
                    "claude": "native"
                }
            })),
        )
        .unwrap();
        assert_eq!(
            set.effective_auto_approval_for("codex"),
            Some(AutoApproval::AskHuman)
        );
        assert_eq!(
            set.effective_auto_approval_for("muse"),
            Some(AutoApproval::VendorReviewer)
        );
        assert_eq!(
            set.effective_auto_approval_for("claude"),
            Some(AutoApproval::Native)
        );
        assert_eq!(load(tmp.path()), set);

        // Unsupported choices or unknown vendors are refused without modifying stored settings.
        for bad in [
            json!({ "claude": "ask-human" }),
            json!({ "claude": "vendor-reviewer" }),
            json!({ "grok": "ask-human" }),
            json!({ "antigravity": "vendor-reviewer" }),
            json!({ "codex": "native" }),
            json!({ "muse": "native" }),
            json!({ "codex": "yolo" }),
            json!({ "unknown": "vendor-reviewer" }),
            json!({ "unknown": null }),
        ] {
            let res = update(tmp.path(), patch(json!({ "auto_approval": bad })));
            assert!(matches!(res, Err(UpdateError::Invalid(_))), "{bad}");
        }
        assert_eq!(load(tmp.path()), set);

        // Stored entries that are invalid or match the compiler default are dropped on load.
        let doc = json!({
            "timezone": "Asia/Tokyo",
            "auto_approval": {
                "muse": "ask-human",
                "codex": "vendor-reviewer",
                "claude": "ask-human",
                "bogus": "vendor-reviewer"
            }
        });
        std::fs::write(settings_path(tmp.path()), doc.to_string()).unwrap();
        let loaded = load(tmp.path());
        assert_eq!(
            loaded.auto_approval,
            BTreeMap::from([("muse".to_string(), AutoApproval::AskHuman)])
        );
        assert_eq!(
            loaded.effective_auto_approval_for("muse"),
            Some(AutoApproval::AskHuman)
        );
        assert_eq!(
            loaded.effective_auto_approval_for("codex"),
            Some(AutoApproval::VendorReviewer)
        );

        // Resetting with `null` clears the override and omits the key on disk when empty.
        let cleared = update(
            tmp.path(),
            patch(json!({ "auto_approval": { "muse": null } })),
        )
        .unwrap();
        assert!(cleared.auto_approval.is_empty());
        let doc: Value =
            serde_json::from_slice(&std::fs::read(settings_path(tmp.path())).unwrap()).unwrap();
        assert!(doc.get("auto_approval").is_none());
    }
}

#[cfg(test)]
mod acp_opt_in_tests {
    use super::*;

    #[test]
    fn legacy_settings_default_to_native_and_owned_patches_can_toggle_opt_in() {
        let home = tempfile::tempdir().unwrap();
        assert!(!load(home.path()).acp_opt_in);
        let patch =
            |enabled| serde_json::from_value(serde_json::json!({"acp_opt_in": enabled})).unwrap();
        let enabled = update(home.path(), patch(true)).unwrap();
        assert!(enabled.acp_opt_in);
        assert!(load(home.path()).acp_opt_in);
        assert!(!update(home.path(), patch(false)).unwrap().acp_opt_in);
        assert!(!load(home.path()).acp_opt_in);
    }
}
