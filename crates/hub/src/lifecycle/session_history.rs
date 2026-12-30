//! Exact native ownership for usage attribution. These keys never participate in routing.

use std::collections::HashSet;

use ferrohost_codex_route_evidence::VENDOR_ID as CODEX_VENDOR_ID;
use fl_core::state::HOSTED_NATIVE_STATE_SLUG_PREFIX;
use fl_wire::identity::{RouteEntry, canonical_vendor_id, parse_hosted_identity};
use sha2::{Digest, Sha256};

use super::*;

const BACKFILL_SLUG: &str = "hosted-native-backfill-v1";
const ACTOR: &str = "hosted-session-history";

#[cfg(test)]
thread_local! {
    pub(super) static TEST_FAIL_OWNER_PRESERVATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NativeSessionOwner {
    pub native_id: String,
    pub persona: String,
    pub vendor: String,
    pub project: String,
    slot: String,
}

impl NativeSessionOwner {
    fn from_record(record: &HostedSessionRecord, native_id: &str) -> Option<Self> {
        let vendor = canonical_vendor_id(&record.vendor);
        let persona = record.persona.to_ascii_lowercase();
        let valid = record.hosted
            && SUBSCRIPTION_CLI_VENDORS.contains(&vendor)
            && is_valid_persona(&persona)
            && !record.project.trim().is_empty()
            && is_native_session_id(native_id)
            && !native_id.eq_ignore_ascii_case(&persona)
            && native_id.trim() == native_id
            && native_id.len() <= 255
            && !matches!(native_id, "." | "..")
            && !native_id.contains(['/', '\\'])
            && !native_id.chars().any(char::is_control)
            && (vendor != CODEX_VENDOR_ID || native_uuid(native_id));
        valid.then(|| Self {
            native_id: native_id.into(),
            persona,
            vendor: record.vendor.clone(),
            project: record.project.clone(),
            slot: parse_hosted_identity(&record.session_id)
                .map(|(vendor, persona)| format!("{vendor}:{persona}"))
                .unwrap_or_else(|_| record.session_id.clone()),
        })
    }

    fn recorded(record: &HostedSessionRecord) -> Option<Self> {
        record
            .vendor_session_id
            .as_deref()
            .and_then(|id| Self::from_record(record, id))
            .or_else(|| {
                // Some adopted seats were saved under the native UUID itself.
                native_uuid(&record.session_id)
                    .then(|| Self::from_record(record, &record.session_id))
                    .flatten()
            })
    }

    fn registered(record: &HostedSessionRecord, entry: &RouteEntry) -> Option<Self> {
        let generation = registration_generation(record)?;
        let persona = record.persona.to_ascii_lowercase();
        let (registered_id, registered_generation) = entry.registered_hosted_launch(&persona)?;
        if registered_generation != generation
            || parse_hosted_identity(registered_id).ok()?
                != parse_hosted_identity(&record.session_id).ok()?
            || entry.route.canonical_vendor() != canonical_vendor_id(&record.vendor)
        {
            return None;
        }
        let (_, id) = entry.route.session_identity()?;
        Self::from_record(record, id)
    }
}

fn registration_generation(record: &HostedSessionRecord) -> Option<&str> {
    record.hydration_generation.as_deref().filter(|generation| {
        record.hosted
            && SUBSCRIPTION_CLI_VENDORS.contains(&canonical_vendor_id(&record.vendor))
            && is_valid_hydration_generation(generation)
    })
}

pub(super) fn native_uuid(id: &str) -> bool {
    id.len() == 36 && uuid::Uuid::parse_str(id).is_ok_and(|uuid| !uuid.is_nil())
}

impl NativeSessionOwner {
    /// Different hosted slots can independently claim the same native ID. Within one slot,
    /// a resume retaining the ID keeps the original project even if the assignment changed.
    fn slug(&self) -> String {
        let evidence = format!(
            "{}\0{}\0{}\0{}",
            self.native_id,
            canonical_vendor_id(&self.vendor),
            self.persona,
            self.slot
        );
        let digest = format!("{:x}", Sha256::digest(evidence.as_bytes()));
        format!(
            "{HOSTED_NATIVE_STATE_SLUG_PREFIX}{}",
            &digest[..64 - HOSTED_NATIVE_STATE_SLUG_PREFIX.len()]
        )
    }
}

fn insert<S: StateStore>(
    store: &S,
    slug: String,
    value: serde_json::Value,
) -> Result<(), LifecycleError> {
    store.upsert_state_if_current(
        UpsertStateArgs {
            scope: StateScope::Workspace,
            slug,
            sensitivity: SensitivityPatch::Inherit,
            payload: StatePayload::Runtime(RuntimeEntry {
                value,
                merge_mode: MergeMode::LastWriter,
            }),
            at: stamp::now(),
            by: ACTOR.into(),
        },
        None,
    )?;
    Ok(())
}

fn insert_owner<S: StateStore>(
    store: &S,
    owner: &NativeSessionOwner,
) -> Result<(), LifecycleError> {
    // Retrying a replacement or resuming the same ID leaves its first ownership intact.
    let value =
        serde_json::to_value(owner).map_err(|err| LifecycleError::Store(err.to_string()))?;
    insert(store, owner.slug(), value)
}

/// Import legacy record evidence once, oldest first. Tombstone aliases and today's routes
/// cannot establish ownership of a past generation. A failed pass can safely resume from zero.
fn backfill<S: StateStore>(store: &S) -> Result<(), LifecycleError> {
    if store
        .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, BACKFILL_SLUG)?
        .is_some()
    {
        return Ok(());
    }
    let mut seen = HashSet::new();
    for (_, rev) in store.state_revisions_after(0)? {
        if rev.scope == StateScope::Workspace
            && rev.slug.starts_with(HOSTED_SLUG_PREFIX)
            && let StatePayload::Runtime(runtime) = rev.payload
            && let Ok(record) = serde_json::from_value::<HostedSessionRecord>(runtime.value)
            && rev.slug == hosted_session_slug(&record.session_id)
            && let Some(owner) = NativeSessionOwner::recorded(&record)
            && seen.insert(owner.slug())
        {
            insert_owner(store, &owner)?;
        }
    }
    insert(store, BACKFILL_SLUG.into(), serde_json::Value::Bool(true))
}

pub(super) fn preserve_recorded<S: StateStore>(
    store: &S,
    record: &HostedSessionRecord,
) -> Result<(), LifecycleError> {
    preserve_owner(store, NativeSessionOwner::recorded(record))
}

fn preserve_owner<S: StateStore>(
    store: &S,
    owner: Option<NativeSessionOwner>,
) -> Result<(), LifecycleError> {
    if let Some(owner) = owner {
        #[cfg(test)]
        if TEST_FAIL_OWNER_PRESERVATION.take() {
            return Err(LifecycleError::Store(
                "injected session history write failure".into(),
            ));
        }
        backfill(store)?;
        insert_owner(store, &owner)?;
    }
    Ok(())
}

/// Call with the outgoing record while its saved Wire generation is still available.
pub(super) fn preserve_outgoing<S: StateStore>(
    store: &S,
    record: &HostedSessionRecord,
    files: RouteFiles<'_>,
) -> Result<(), LifecycleError> {
    preserve_recorded(store, record)?;
    if registration_generation(record).is_none() {
        return Ok(());
    }
    for path in files.cleanup_paths() {
        // Read each snapshot where it was actually saved, including legacy
        // registrations that never made it into the primary.
        match path.symlink_metadata() {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(route_file_error("read", &path, error)),
        }
        let routes = RouteTable::load_for_write(Some(&path))
            .map_err(|error| LifecycleError::Store(error.to_string()))?;
        if let Some(entry) = routes.get(&record.persona) {
            preserve_route_owner(store, [record], entry)?;
        }
    }
    Ok(())
}

/// Preserve exact ownership of an entry before its snapshot or generation is replaced.
pub(super) fn preserve_route_owner<'a, S: StateStore>(
    store: &S,
    records: impl IntoIterator<Item = &'a HostedSessionRecord>,
    entry: &RouteEntry,
) -> Result<(), LifecycleError> {
    records
        .into_iter()
        .try_for_each(|record| preserve_owner(store, NativeSessionOwner::registered(record, entry)))
}

/// Materialize current exact bindings alongside the compact ownership index. Usage refreshes
/// read the index heads after the one-time backfill, without revisiting the revision log.
pub(crate) fn refresh<S: StateStore>(
    store: &S,
    hosted: &[HostedSessionRecord],
    files: RouteFiles<'_>,
) -> Result<Vec<NativeSessionOwner>, LifecycleError> {
    backfill(store)?;
    let routes: Vec<_> = files
        .cleanup_paths()
        .filter(|path| path.is_file())
        .map(|path| RouteTable::load(Some(&path)))
        .collect();
    for record in hosted {
        for owner in
            NativeSessionOwner::recorded(record)
                .into_iter()
                .chain(routes.iter().filter_map(|table| {
                    let entry = table.get(&record.persona)?;
                    NativeSessionOwner::registered(record, entry)
                }))
        {
            insert_owner(store, &owner)?;
        }
    }
    let owners = store
        .list_state(Some(&StateScope::Workspace), Some(StateConcern::Runtime))?
        .into_iter()
        .filter_map(|entry| match entry.payload {
            StatePayload::Runtime(runtime)
                if entry.slug.starts_with(HOSTED_NATIVE_STATE_SLUG_PREFIX)
                    && entry.slug != BACKFILL_SLUG =>
            {
                serde_json::from_value::<NativeSessionOwner>(runtime.value)
                    .ok()
                    .filter(|owner| entry.slug == owner.slug())
            }
            _ => None,
        })
        .collect();
    Ok(owners)
}
