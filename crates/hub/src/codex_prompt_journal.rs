//! The integrated Hub's exact Codex input boundary. The journal is evidence and
//! an exclusion fence, and contains nothing that could be used to replay input.

use std::ffi::{CStr, OsStr};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fl_core::{StateConcern, StateScope, StateStore, validate_slug};
use fl_store::AnyStore;
use fl_wire::dispatcher::{
    CodexNativeQueueReceipt, CodexSteerError, OperatorPromptError, OperatorPromptIntent,
    OperatorPromptOutcome, push_exact_codex_operator_prompt,
};
use fl_wire::identity::{
    LockedRouteSnapshot, RouteEntry, RouteTable, VendorRoute, normalize_persona,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    HubState, api,
    discovery::RouteFiles,
    lifecycle::{self, LifecycleError, STATUS_DECOMMISSIONING, STATUS_RUNNING},
    stamp,
};

mod handoff;
pub use handoff::{CodexJournalAction, CodexJournalStatus, codex_journal};

const VERSION: u8 = 1;
const AUTHORITY_VERSION: u8 = 1;
const FRESHNESS_VERSION: u8 = 2;
const MAX_PENDING: usize = 128;
const MAX_THREAD_ID: usize = 128;
const MAX_BYTES: usize = 64 * 1024;
const JOURNAL: &CStr = c"journal.json";
const BEFORE_SETTLE: &CStr = c"before-settle.json";
const STAGING: &CStr = c"write.tmp";
const MARKER: &CStr = c"journal.lock";
const BINDING_DIR: &CStr = c"binding";
const BINDING: &CStr = c"owner.json";
const JOURNAL_DIR: &CStr = c"journal";
const CHECKPOINT: &CStr = c"checkpoint.json";

#[derive(Debug, Clone, thiserror::Error)]
pub(crate) enum Refusal {
    #[error("Codex registration changed or is unverified; re-register and resubmit")]
    Route,
    #[error("Codex registration is busy. Resubmit after the current dispatch finishes.")]
    RouteBusy,
    #[error(
        "Codex delivery is already unresolved for this exact thread. Check the owner queue observer."
    )]
    Pending,
    #[error("Codex delivery journal is unavailable. Check the owner queue observer.")]
    Unavailable,
    // Keep the public refusal shape while allowing auto-drain to retry.
    #[error("Codex delivery journal is unavailable. Check the owner queue observer.")]
    WorkspaceBusy,
}

impl Refusal {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Route => "target_unverified",
            Self::RouteBusy => "route_registration_busy",
            Self::Pending => "codex_delivery_pending",
            Self::Unavailable | Self::WorkspaceBusy => "codex_journal_unavailable",
        }
    }

    fn from_admission_error(error: io::Error) -> Self {
        if error
            .get_ref()
            .is_some_and(|source| source.is::<WorkspaceLockContention>())
        {
            Self::WorkspaceBusy
        } else {
            Self::Unavailable
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("Codex workspace authority lock is busy")]
struct WorkspaceLockContention;

pub(crate) enum DispatchError {
    Refused(Refusal),
    Delivery(OperatorPromptError),
    Control(OperatorPromptError),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Intent {
    pub(crate) attempt_id: Uuid,
    pub(crate) thread_id: String,
    registration_id: String,
    pub(crate) staged_at_ms: u64,
    status: IntentStatus,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum IntentStatus {
    Unresolved,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    version: u8,
    hub_id: Uuid,
    pub(crate) pending: Vec<Intent>,
}

impl Snapshot {
    fn empty() -> Self {
        Self {
            version: VERSION,
            hub_id: Uuid::now_v7(),
            pending: Vec::new(),
        }
    }

    fn valid(&self) -> bool {
        let mut attempts = std::collections::HashSet::new();
        let mut threads = std::collections::HashSet::new();
        self.version == VERSION
            && !self.hub_id.is_nil()
            && self.pending.len() <= MAX_PENDING
            && self.pending.iter().all(|row| {
                !row.attempt_id.is_nil()
                    && exact_id(&row.thread_id)
                    && row.registration_id.len() == 64
                    && row.registration_id.bytes().all(|b| b.is_ascii_hexdigit())
                    && row.staged_at_ms > 0
                    && attempts.insert(row.attempt_id)
                    && threads.insert(thread_key(&row.thread_id))
            })
    }

    // Maximum growth relative to the encoding with an empty pending array.
    fn max_pending_bytes() -> io::Result<usize> {
        let longest = Intent {
            attempt_id: Uuid::nil(),
            thread_id: "a".repeat(MAX_THREAD_ID),
            registration_id: "a".repeat(64),
            staged_at_ms: u64::MAX,
            status: IntentStatus::Unresolved,
        };
        Ok(MAX_PENDING * (serde_json::to_vec(&longest)?.len() + 1) - 1)
    }
}

fn exact_id(id: &str) -> bool {
    // Persist only bounded native identifiers, including opaque IDs in old route tables.
    !id.is_empty()
        && id.len() <= MAX_THREAD_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn thread_key(id: &str) -> std::borrow::Cow<'_, str> {
    match Uuid::parse_str(id) {
        Ok(uuid) => uuid.to_string().into(),
        Err(_) => id.into(),
    }
}

struct Workspace {
    logical: PathBuf,
    physical: PathBuf,
    backend: fl_store::BackendKind,
}

struct StoreOwner {
    path: PathBuf,
    file_identity: Option<(u64, u64)>,
    literal: PathBuf,
    ferro_spelling: PathBuf,
    configured: Option<PathBuf>,
    endpoint: Option<PathBuf>,
}

impl Workspace {
    fn logical_path(store: &Path) -> io::Result<PathBuf> {
        let name = store.file_name().ok_or_else(unsafe_journal)?;
        let parent = store
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        Ok(parent.join(name))
    }

    fn from_hub(state: &HubState) -> io::Result<Self> {
        let env = std::env::var_os(fl_store::BACKEND_ENV);
        let env = env.as_deref().map(OsStr::to_string_lossy);
        Self::new(
            &state.config.store_path,
            state.store_backend,
            env.as_deref(),
        )
    }

    fn new(
        store: &Path,
        forced_backend: Option<fl_store::BackendKind>,
        backend_env: Option<&str>,
    ) -> io::Result<Self> {
        let backend = match forced_backend {
            Some(kind) => kind,
            None => fl_store::choose_backend(store, backend_env)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
        };
        Ok(Self {
            logical: Self::logical_path(store)?,
            // Keep the configured spelling for Unix socket identity checks.
            physical: fl_store::physical_path(store, backend),
            backend,
        })
    }

    fn lock_authority(&self, mode: LockMode) -> io::Result<Option<PrivateDirectory>> {
        let path = authority_path(&self.logical)?;
        let Some((authority, _)) = PrivateDirectory::open(path, false)? else {
            return Ok(None);
        };
        verify_private_ancestors(authority.path.parent().ok_or_else(unsafe_journal)?)?;
        // The directory is visible before its creator can take the first lock.
        // Only the creator can lock during that window. Checkpoint admission
        // still verifies the witness under the lock.
        open_private_sidecar(&witness_path(&authority.path))?;
        authority.lock_workspace(mode)?;
        Ok(Some(authority))
    }

    fn owner(&self) -> io::Result<StoreOwner> {
        self.resolve_owner(true)
    }

    fn resolve_owner(&self, discover_served: bool) -> io::Result<StoreOwner> {
        self.resolve_owner_with(|| {
            if let Some(socket) = self.served_socket().filter(|_| discover_served)
                && let Some(endpoint) = StoreEndpoint::read(&socket)?
            {
                let store = endpoint.connect()?;
                return Ok(Some((
                    endpoint.registry_path(&socket, &store)?,
                    endpoint.path,
                )));
            }
            Ok(None)
        })
    }

    fn served_socket(&self) -> Option<PathBuf> {
        (self.backend == fl_store::BackendKind::Ferro)
            .then(|| fl_store::default_socket_path_for_store(&self.physical))
    }

    fn resolve_owner_with(
        &self,
        attached: impl FnOnce() -> io::Result<Option<(PathBuf, PathBuf)>>,
    ) -> io::Result<StoreOwner> {
        let physical = &self.physical;
        let logical = &self.logical;
        let literal = logical.with_file_name(physical.file_name().ok_or_else(unsafe_journal)?);
        let configured = existing_store_file(physical)?;
        let configured_path = configured.as_ref().map(|file| file.path.clone());
        if configured.is_none() && *logical != literal && entry_exists(logical)? {
            // A lone legacy DB may still be the backing Store until migration.
            return Err(unsafe_journal());
        }
        check_restore_guard(physical)?;
        let (file, endpoint) = match attached()? {
            Some((path, endpoint)) => {
                // The authenticated owner must still name its bound namespace.
                let file = existing_store_file(&path)?
                    .filter(|file| file.path == path)
                    .ok_or_else(unsafe_journal)?;
                (Some(file), Some(endpoint))
            }
            None => (configured, None),
        };
        let (path, file_identity) = file.map_or_else(
            || (literal.clone(), None),
            |file| (file.path, Some(file.identity)),
        );
        // The socket may refer to another physical owner with its own guard.
        check_restore_guard(&path)?;
        Ok(StoreOwner {
            path,
            file_identity,
            literal,
            ferro_spelling: fl_store::physical_path(logical, fl_store::BackendKind::Ferro),
            configured: configured_path,
            endpoint,
        })
    }

    fn check_binding_owner(
        &self,
        binding: &Binding,
        owner: &StoreOwner,
        offline_source: bool,
    ) -> io::Result<()> {
        let endpoint = owner
            .endpoint
            .as_deref()
            .map(|path| path.as_os_str().as_bytes());
        if binding.backend != self.backend
            || (binding.endpoint.as_deref() != endpoint && !(offline_source && endpoint.is_none()))
        {
            return Err(unsafe_journal());
        }
        Ok(())
    }

    fn store_names<'a>(&'a self, owner: &'a StoreOwner) -> impl Iterator<Item = &'a Path> {
        [
            Some(self.logical.as_path()),
            Some(owner.literal.as_path()),
            Some(owner.ferro_spelling.as_path()),
            owner.configured.as_deref(),
            Some(owner.path.as_path()),
        ]
        .into_iter()
        .flatten()
    }

    fn require_no_other_authority(&self, owner: &StoreOwner, old: &[Vec<u8>]) -> io::Result<()> {
        let authority = authority_path(&self.logical)?;
        let old = old.iter().map(|bytes| Path::new(OsStr::from_bytes(bytes)));
        for path in self.store_names(owner).chain(old) {
            let sidecar = sidecar_path(path)?;
            require_absent(&sidecar)?;
            require_absent(&append_suffix(&sidecar, ".binding"))?;
            let other = authority_path(path)?;
            if other != authority {
                require_absent(&other)?;
                require_absent(&witness_path(&other))?;
            }
        }
        Ok(())
    }
}

fn authority_path(logical: &Path) -> io::Result<PathBuf> {
    // Reserve the logical slot shared by the .fls/.redb names and by custom
    // configuration suffixes that could select the same .fls. No Store leaf is
    // resolved here, so moving the owner cannot change this path.
    let slot = fl_store::physical_path(logical, fl_store::BackendKind::Ferro);
    Ok(append_suffix(&sidecar_path(&slot)?, ".workspace"))
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn check_restore_guard(physical: &Path) -> io::Result<()> {
    fl_store::recovery::admission::check_restore_admission(physical).map_err(io::Error::other)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    version: u8,
    hub_id: Uuid,
    backend: fl_store::BackendKind,
    endpoint: Option<Vec<u8>>,
    physical_path: Vec<u8>,
    initial_store_names: Vec<Vec<u8>>,
}

impl Binding {
    fn new(workspace: &Workspace, owner: &StoreOwner, hub_id: Uuid) -> Self {
        Self {
            version: AUTHORITY_VERSION,
            hub_id,
            backend: workspace.backend,
            endpoint: owner
                .endpoint
                .as_deref()
                .map(|path| path.as_os_str().as_bytes().to_vec()),
            physical_path: owner.path.as_os_str().as_bytes().to_vec(),
            initial_store_names: workspace
                .store_names(owner)
                .map(|path| path.as_os_str().as_bytes().to_vec())
                .collect(),
        }
    }

    fn digest(&self) -> io::Result<[u8; 32]> {
        Ok(Sha256::digest(serde_json::to_vec(self)?).into())
    }
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerClaim {
    version: u8,
    hub_id: Uuid,
    owner: Vec<u8>,
    authority: Vec<u8>,
}

impl OwnerClaim {
    fn path(owner_path: &Path) -> PathBuf {
        append_suffix(owner_path, ".codex-direct.owner-claim")
    }

    fn paths(owner_path: &Path) -> [PathBuf; 2] {
        let claim = Self::path(owner_path);
        let witness = append_suffix(&claim, ".witness");
        [claim, witness]
    }

    fn new(owner_path: &Path, authority_path: &Path, hub_id: Uuid) -> Self {
        Self {
            version: AUTHORITY_VERSION,
            hub_id,
            owner: owner_path.as_os_str().as_bytes().to_vec(),
            authority: authority_path.as_os_str().as_bytes().to_vec(),
        }
    }

    // The caller supplies a verified canonical owner namespace (or the
    // canonical parent and exact leaf for a Store that does not exist yet).
    // A torn reservation stays occupied. Only the same authority and Hub ID
    // can reuse a verified reservation, including for an interrupted move.
    fn reserve(owner_path: &Path, authority_path: &Path, hub_id: Uuid) -> io::Result<()> {
        let paths = Self::paths(owner_path);
        let [first, witness] = &paths;
        let parent = open_sidecar_parent(first)?;
        let claim = Self::new(owner_path, authority_path, hub_id);
        let create = |path: &Path| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
        };
        // A surviving witness also occupies the namespace. Only the caller
        // that creates the first record may write either member of the pair.
        if !entry_exists(witness)? {
            let bytes = bounded_json(&claim)?;
            match create(first) {
                Ok(file) => {
                    write_private_file(file, &bytes)?;
                    write_private_file(create(witness)?, &bytes)?;
                    return parent.sync_all();
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        for file in claim.open_verified(&paths)? {
            file.sync_all()?;
        }
        parent.sync_all()
    }

    fn verify(owner_path: &Path, authority_path: &Path, hub_id: Uuid) -> io::Result<()> {
        let paths = Self::paths(owner_path);
        verify_private_ancestors(owner_path.parent().ok_or_else(unsafe_journal)?)?;
        Self::new(owner_path, authority_path, hub_id).open_verified(&paths)?;
        Ok(())
    }

    fn open_verified(&self, [first, witness]: &[PathBuf; 2]) -> io::Result<[File; 2]> {
        let files = [open_private_sidecar(first)?, open_private_sidecar(witness)?];
        for file in &files {
            let actual: Self = read_bounded_json(file)?;
            if actual != *self {
                return Err(unsafe_journal());
            }
        }
        Ok(files)
    }
}

fn open_sidecar_parent(path: &Path) -> io::Result<File> {
    let parent = path.parent().ok_or_else(unsafe_journal)?;
    verify_private_ancestors(parent)?;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
}

fn open_private_sidecar(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    verify_private_file(&file)?;
    Ok(file)
}

fn witness_path(authority: &Path) -> PathBuf {
    append_suffix(authority, ".witness")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FreshnessWitness<T> {
    version: u8,
    authority_path: Vec<u8>,
    checkpoint_digest: [u8; 32],
    checkpoint: T,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum CheckpointPhase {
    Ready,
    Settling,
    MovePrepared {
        operation_id: Uuid,
        proof_digest: [u8; 32],
    },
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    revision: Uuid,
    binding_digest: [u8; 32],
    phase: CheckpointPhase,
    snapshot: Snapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    move_record: Option<handoff::MoveRecord>,
}

impl Checkpoint {
    fn digest(&self) -> io::Result<[u8; 32]> {
        Ok(Sha256::digest(bounded_json(self)?).into())
    }

    fn read_witness(authority_path: &Path) -> io::Result<Self> {
        let path = witness_path(authority_path);
        verify_private_ancestors(path.parent().ok_or_else(unsafe_journal)?)?;
        let witness: FreshnessWitness<Self> = read_bounded_json(open_private_sidecar(&path)?)?;
        if witness.version != FRESHNESS_VERSION
            || witness.authority_path != authority_path.as_os_str().as_bytes()
            || witness.checkpoint.revision.is_nil()
            || !witness.checkpoint.snapshot.valid()
            || witness.checkpoint.digest()? != witness.checkpoint_digest
        {
            return Err(unsafe_journal());
        }
        Ok(witness.checkpoint)
    }

    fn read(authority: &PrivateDirectory) -> io::Result<Self> {
        let witness = Self::read_witness(&authority.path).map_err(|error| {
            io::Error::other(format!("cannot verify sibling freshness witness: {error}"))
        })?;
        let checkpoint = authority
            .read_json::<Self>(CHECKPOINT)
            .map_err(|error| io::Error::other(format!("cannot read inner checkpoint: {error}")))?;
        if checkpoint.as_ref() != Some(&witness) {
            return Err(io::Error::other(
                "inner checkpoint and sibling freshness witness disagree",
            ));
        }
        Ok(witness)
    }

    fn witness<'a>(&'a self, authority: &Path, digest: [u8; 32]) -> FreshnessWitness<&'a Self> {
        FreshnessWitness {
            version: FRESHNESS_VERSION,
            authority_path: authority.as_os_str().as_bytes().to_vec(),
            checkpoint_digest: digest,
            checkpoint: self,
        }
    }

    fn encode_for_publish(&mut self, authority: &Path) -> io::Result<EncodedCheckpoint> {
        self.revision = Uuid::now_v7();
        let inner = bounded_json(self)?;
        let witness = bounded_json(&self.witness(authority, Sha256::digest(&inner).into()))?;
        Ok(EncodedCheckpoint { inner, witness })
    }

    fn publish(&mut self, authority: &PrivateDirectory) -> io::Result<()> {
        self.encode_for_publish(&authority.path)?.publish(authority)
    }
}

struct EncodedCheckpoint {
    inner: Vec<u8>,
    witness: Vec<u8>,
}

impl EncodedCheckpoint {
    // Publish the inner checkpoint first, then replace the independent witness.
    // Until the second rename, the old witness is still usable for observation
    // while any visible mismatch fences admission. A new revision also detects
    // rollbacks between checkpoints with identical contents (e.g. two empty
    // snapshots before and after a delivery). An operator must preserve the
    // sibling witness when restoring the authority directory. A consistent
    // rollback of both freshness copies cannot be detected locally.
    fn publish(self, authority: &PrivateDirectory) -> io::Result<()> {
        authority.verify_link()?;
        let path = witness_path(&authority.path);
        let parent = open_sidecar_parent(&path)?;
        let mut staged = tempfile::Builder::new()
            .prefix(".codex-witness-")
            .tempfile_in(path.parent().ok_or_else(unsafe_journal)?)?;
        verify_private_file(staged.as_file())?;
        staged.write_all(&self.witness)?;
        staged.as_file().sync_all()?;
        authority.publish_bytes(CHECKPOINT, &self.inner)?;
        authority.verify_link()?;
        staged.persist(path).map_err(|error| error.error)?;
        sync_witness_parent(&parent)
    }
}

fn sync_witness_parent(parent: &File) -> io::Result<()> {
    #[cfg(test)]
    if tests::FAIL_WITNESS_PARENT_SYNC.get() {
        return Err(io::Error::other("injected witness parent sync failure"));
    }
    parent.sync_all()
}

fn establish(
    authority: &PrivateDirectory,
    workspace: &Workspace,
    owner: &StoreOwner,
    snapshot: Snapshot,
) -> io::Result<()> {
    let binding = Binding::new(workspace, owner, snapshot.hub_id);
    let journal = authority.child(JOURNAL_DIR, true)?;
    journal.write_json(JOURNAL, &snapshot)?;
    let marker = journal.create_file(MARKER)?;
    verify_private_file(&marker)?;
    marker.sync_all()?;
    journal.directory.sync_all()?;
    let binding_dir = authority.child(BINDING_DIR, true)?;
    binding_dir.create_json(BINDING, &binding)?;
    Checkpoint {
        revision: Uuid::nil(),
        binding_digest: binding.digest()?,
        phase: CheckpointPhase::Ready,
        snapshot,
        move_record: None,
    }
    .publish(authority)
}

fn unclaimed_owner(
    workspace: &Workspace,
    path: &Path,
    owner: impl FnOnce() -> io::Result<StoreOwner>,
) -> io::Result<StoreOwner> {
    verify_private_ancestors(path.parent().ok_or_else(unsafe_journal)?)?;
    require_absent(&witness_path(path))?;
    let owner = owner()?;
    verify_private_ancestors(owner.path.parent().ok_or_else(unsafe_journal)?)?;
    workspace.require_no_other_authority(&owner, &[])?;
    for record in OwnerClaim::paths(&owner.path) {
        require_absent(&record)?;
    }
    Ok(owner)
}

#[cfg(test)]
thread_local! {
    static AFTER_AUTHORITY_MKDIR: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

fn initialize_authority(
    workspace: &Workspace,
    path: PathBuf,
    resolve_owner: &impl Fn() -> io::Result<StoreOwner>,
) -> io::Result<()> {
    let owner = unclaimed_owner(workspace, &path, resolve_owner)?;
    let snapshot = Snapshot::empty();
    // Claim the canonical owner before creating any logical authority. Two
    // different leaf symlinks can have different logical slots for this owner.
    // A claim without its authority is an interrupted initialization.
    OwnerClaim::reserve(&owner.path, &path, snapshot.hub_id)?;
    let (authority, created) = PrivateDirectory::open(path, true)?.ok_or_else(unsafe_journal)?;
    if !created {
        return Err(unsafe_journal());
    }
    #[cfg(test)]
    if let Some(hook) = AFTER_AUTHORITY_MKDIR.with_borrow_mut(Option::take) {
        hook();
    }
    authority.lock(LockMode::Exclusive)?;
    if resolve_owner()?.path != owner.path {
        return Err(unsafe_journal());
    }
    workspace.require_no_other_authority(&owner, &[])?;
    establish(&authority, workspace, &owner, snapshot)
}

fn lock_workspace_journal(workspace: &Workspace, mode: LockMode) -> io::Result<Option<Journal>> {
    // This logical exclusion lock stays held from admission through settlement.
    // Only the journal lock may be dropped while the native request is in flight.
    let Some(authority) = workspace.lock_authority(LockMode::Shared)? else {
        return Ok(None);
    };
    let files = authority.child(JOURNAL_DIR, false)?;
    files.lock(mode)?;
    Ok(Some(Journal { files, authority }))
}

fn open_workspace_journal(state: &HubState) -> io::Result<Journal> {
    let workspace = Workspace::from_hub(state)?;
    open_journal(&workspace, || workspace.owner())
}

fn open_journal(
    workspace: &Workspace,
    resolve_owner: impl Fn() -> io::Result<StoreOwner>,
) -> io::Result<Journal> {
    let path = authority_path(&workspace.logical)?;
    if !entry_exists(&path)? {
        initialize_authority(workspace, path, &resolve_owner)?;
    }
    let journal =
        lock_workspace_journal(workspace, LockMode::Exclusive)?.ok_or_else(unsafe_journal)?;
    let checkpoint = journal.admission_checkpoint()?;
    let binding_dir = journal.authority.child(BINDING_DIR, false)?;
    journal.verify_binding(workspace, &binding_dir, &checkpoint, resolve_owner)?;
    if checkpoint.move_record.is_some() {
        // Agreement is visible before the terminal witness rename is durable.
        handoff::sync_checkpoint(&journal.authority)?;
    }
    binding_dir.open_private(BINDING)?.sync_all()?;
    binding_dir.directory.sync_all()?;
    Ok(journal)
}

#[derive(PartialEq, Eq)]
struct StoreEndpoint {
    path: PathBuf,
    identity: (u64, u64),
}

impl StoreEndpoint {
    fn read(socket: &Path) -> io::Result<Option<Self>> {
        if !entry_exists(socket)? {
            return Ok(None);
        }
        let path = socket.canonicalize()?;
        let metadata = path.symlink_metadata()?;
        if !metadata.file_type().is_socket() {
            return Err(unsafe_journal());
        }
        Ok(Some(Self {
            path,
            identity: (metadata.dev(), metadata.ino()),
        }))
    }

    fn connect(&self) -> io::Result<AnyStore> {
        // An ordinary open may fall back to an unrelated embedded Store.
        fl_store::FerroStore::connect_unix_path(&self.path)
            .map(AnyStore::from)
            .map_err(io::Error::other)
    }

    fn registry_path(&self, socket: &Path, store: &AnyStore) -> io::Result<PathBuf> {
        self.check_named(socket)?;
        let path = store.registry_path().map_err(io::Error::other)?;
        self.check_named(socket)?;
        Ok(path)
    }

    fn check_named(&self, socket: &Path) -> io::Result<()> {
        if Self::read(socket)?.as_ref() != Some(self) {
            return Err(unsafe_journal());
        }
        Ok(())
    }
}

fn entry_exists(path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
        Ok(_) => Ok(true),
    }
}

fn sidecar_path(store: &Path) -> io::Result<PathBuf> {
    let mut name = store
        .file_stem()
        .filter(|_| {
            matches!(
                store.extension().and_then(|ext| ext.to_str()),
                Some("fls" | "redb")
            )
        })
        .or_else(|| store.file_name())
        .ok_or_else(unsafe_journal)?
        .to_owned();
    name.push(".codex-direct");
    Ok(store.with_file_name(name))
}

fn require_absent(path: &Path) -> io::Result<()> {
    if entry_exists(path)? {
        return Err(unsafe_journal());
    }
    Ok(())
}

struct StoreFile {
    path: PathBuf,
    identity: (u64, u64),
    // Keep the inode allocated during authorization without holding a Store lock.
    _file: File,
}

fn existing_store_file(path: &Path) -> io::Result<Option<StoreFile>> {
    if !entry_exists(path)? {
        return Ok(None);
    }
    // Once a leaf exists, even a dangling symlink must resolve or fail.
    let resolved = path.canonicalize()?;
    let expected = resolved.symlink_metadata()?;
    if !expected.is_file() || expected.nlink() != 1 {
        return Err(unsafe_journal());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&resolved)?;
    let opened = file.metadata()?;
    if opened.dev() != expected.dev() || opened.ino() != expected.ino() {
        return Err(unsafe_journal());
    }
    Ok(Some(StoreFile {
        path: resolved,
        identity: (opened.dev(), opened.ino()),
        _file: file,
    }))
}

fn unsafe_journal() -> io::Error {
    io::Error::other("unsafe or invalid Codex delivery journal")
}

#[derive(Clone, Copy)]
enum LockMode {
    Shared,
    Exclusive,
}

struct PrivateDirectory {
    path: PathBuf,
    directory: File,
}

impl PrivateDirectory {
    fn open(path: PathBuf, create: bool) -> io::Result<Option<(Self, bool)>> {
        let parent = path.parent().ok_or_else(unsafe_journal)?;
        let open_dir = |path: &Path| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
        };

        let mut created = false;
        if create {
            let parent_dir = open_dir(parent)?;
            verify_private_ancestors(parent)?;
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => created = true,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            parent_dir.sync_all()?;
        }

        let directory = match open_dir(&path) {
            Ok(dir) => dir,
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(Some((Self::verified(path, directory)?, created)))
    }

    fn verified(path: PathBuf, directory: File) -> io::Result<Self> {
        let meta = directory.metadata()?;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7777 != 0o700 {
            return Err(unsafe_journal());
        }
        let private = Self { path, directory };
        private.verify_link()?;
        Ok(private)
    }

    fn child(&self, name: &CStr, create: bool) -> io::Result<Self> {
        if create {
            // SAFETY: the descriptor is live and name is a NUL-terminated leaf.
            if unsafe { libc::mkdirat(self.directory.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
                return Err(io::Error::last_os_error());
            }
            self.directory.sync_all()?;
        }
        let directory = self.open_file(name, libc::O_DIRECTORY | libc::O_RDONLY)?;
        Self::verified(
            self.path.join(OsStr::from_bytes(name.to_bytes())),
            directory,
        )
    }

    fn lock(&self, mode: LockMode) -> io::Result<()> {
        self.lock_directory(mode).map_err(Into::into)
    }

    fn lock_workspace(&self, mode: LockMode) -> io::Result<()> {
        self.lock_directory(mode).map_err(|error| match error {
            TryLockError::WouldBlock => {
                io::Error::new(io::ErrorKind::WouldBlock, WorkspaceLockContention)
            }
            other => other.into(),
        })
    }

    fn lock_directory(&self, mode: LockMode) -> Result<(), TryLockError> {
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            let result = match mode {
                LockMode::Shared => self.directory.try_lock_shared(),
                LockMode::Exclusive => self.directory.try_lock(),
            };
            match result {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        }
        self.verify_link().map_err(TryLockError::Error)
    }

    fn verify_link(&self) -> io::Result<()> {
        let held = self.directory.metadata()?;
        let current = self.path.symlink_metadata()?;
        if current.dev() != held.dev() || current.ino() != held.ino() {
            return Err(unsafe_journal());
        }
        Ok(())
    }

    // Entries are fixed leaves. Keep acting on the locked descriptors if a
    // pathname changes after its identity check.
    fn open_file(&self, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: the descriptor is live and name is a NUL-terminated leaf.
        let fd = unsafe { libc::openat(self.directory.as_raw_fd(), name.as_ptr(), flags, 0o600) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new descriptor owned by this call.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn open_private(&self, name: &CStr) -> io::Result<File> {
        let file = self.open_file(name, libc::O_RDONLY)?;
        verify_private_file(&file)?;
        Ok(file)
    }

    fn create_file(&self, name: &CStr) -> io::Result<File> {
        self.open_file(name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
    }

    fn remove_file(&self, name: &CStr) -> io::Result<()> {
        // SAFETY: the descriptor is live and name is a NUL-terminated leaf.
        let result = unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn publish(&self, name: &CStr) -> io::Result<()> {
        let fd = self.directory.as_raw_fd();
        // SAFETY: both names are NUL-terminated leaves in the same live directory.
        let result = unsafe { libc::renameat(fd, STAGING.as_ptr(), fd, name.as_ptr()) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn read_json<T: serde::de::DeserializeOwned>(&self, name: &CStr) -> io::Result<Option<T>> {
        let file = match self.open_private(name) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        read_bounded_json(file).map(Some)
    }

    fn create_json(&self, name: &CStr, data: &impl Serialize) -> io::Result<()> {
        self.create_synced_file(name, &bounded_json(data)?)?;
        self.directory.sync_all()
    }

    fn write_json(&self, name: &CStr, data: &impl Serialize) -> io::Result<()> {
        self.write_json_bytes(name, &bounded_json(data)?)
    }

    fn write_json_bytes(&self, name: &CStr, bytes: &[u8]) -> io::Result<()> {
        // A crash can leave a known unpublished image behind. The journal lock
        // (or the exclusive authority lock at first use) protects this name.
        match self.open_private(STAGING) {
            Ok(_) => self.remove_file(STAGING)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        self.publish_bytes(name, bytes)
    }

    fn publish_bytes(&self, name: &CStr, bytes: &[u8]) -> io::Result<()> {
        self.create_synced_file(STAGING, bytes)?;
        self.publish(name)?;
        self.directory.sync_all()
    }

    fn create_synced_file(&self, name: &CStr, bytes: &[u8]) -> io::Result<()> {
        write_private_file(self.create_file(name)?, bytes)
    }
}

fn verify_private_ancestors(parent: &Path) -> io::Result<()> {
    let uid = unsafe { libc::geteuid() };
    let ancestors: Vec<_> = parent.ancestors().collect();
    let mut private = false;
    for ancestor in ancestors.into_iter().rev() {
        let meta = fs::metadata(ancestor)?;
        if (meta.uid() != uid && meta.uid() != 0)
            || (!private && meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Codex delivery authority requires a private path (unsafe ancestor: {})",
                    ancestor.display()
                ),
            ));
        }
        // A group-writable subdirectory remains unreachable to other
        // users when a verified owner-private ancestor encloses it.
        private |= meta.uid() == uid && meta.mode() & 0o077 == 0;
    }
    Ok(())
}

fn read_bounded_json<T: serde::de::DeserializeOwned>(file: impl Read) -> io::Result<T> {
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        return Err(unsafe_journal());
    }
    serde_json::from_slice(&bytes).map_err(Into::into)
}

fn write_private_file(mut file: File, bytes: &[u8]) -> io::Result<()> {
    verify_private_file(&file)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn bounded_json(data: &impl Serialize) -> io::Result<Vec<u8>> {
    let bytes = serde_json::to_vec(data)?;
    if bytes.len() > MAX_BYTES {
        return Err(unsafe_journal());
    }
    Ok(bytes)
}

struct Journal {
    files: PrivateDirectory,
    authority: PrivateDirectory,
}

impl Journal {
    fn admission_checkpoint(&self) -> io::Result<Checkpoint> {
        let checkpoint = self.move_checkpoint()?;
        if checkpoint.phase != CheckpointPhase::Ready {
            return Err(unsafe_journal());
        }
        Ok(checkpoint)
    }

    fn move_checkpoint(&self) -> io::Result<Checkpoint> {
        self.files.open_private(MARKER)?;
        let checkpoint = Checkpoint::read(&self.authority)?;
        if checkpoint.phase == CheckpointPhase::Settling
            || self.files.read_json::<Snapshot>(BEFORE_SETTLE)?.is_some()
        {
            return Err(io::Error::other("journal settlement is incomplete"));
        }
        if self.files.read_json::<Snapshot>(JOURNAL)?.as_ref() != Some(&checkpoint.snapshot) {
            return Err(io::Error::other("primary journal and checkpoint disagree"));
        }
        Ok(checkpoint)
    }

    fn verify_binding(
        &self,
        workspace: &Workspace,
        binding_dir: &PrivateDirectory,
        checkpoint: &Checkpoint,
        resolve_owner: impl FnOnce() -> io::Result<StoreOwner>,
    ) -> io::Result<()> {
        let binding = self.checked_binding(binding_dir, checkpoint)?;
        handoff::admit(workspace, self, checkpoint, &binding, resolve_owner)
    }

    fn checked_binding(
        &self,
        binding_dir: &PrivateDirectory,
        checkpoint: &Checkpoint,
    ) -> io::Result<Binding> {
        let binding = binding_dir
            .read_json::<Binding>(BINDING)?
            .ok_or_else(unsafe_journal)?;
        if binding.version != AUTHORITY_VERSION
            || binding.hub_id != checkpoint.snapshot.hub_id
            || binding.digest()? != checkpoint.binding_digest
        {
            return Err(unsafe_journal());
        }
        Ok(binding)
    }

    fn stage(&self, thread_id: &str, registration_id: String) -> Result<Intent, Refusal> {
        let mut checkpoint = self
            .admission_checkpoint()
            .map_err(|_| Refusal::Unavailable)?;
        let snapshot = &mut checkpoint.snapshot;
        if snapshot
            .pending
            .iter()
            .any(|row| thread_key(&row.thread_id) == thread_key(thread_id))
        {
            return Err(Refusal::Pending);
        }
        if snapshot.pending.len() >= MAX_PENDING {
            return Err(Refusal::Unavailable);
        }
        // Only stage mints an attempt ID. No caller can replay a stored ID.
        let intent = Intent {
            attempt_id: Uuid::now_v7(),
            thread_id: thread_id.to_owned(),
            registration_id,
            staged_at_ms: stamp::now().unix_millis(),
            status: IntentStatus::Unresolved,
        };
        snapshot.pending.push(intent.clone());
        if !snapshot.valid() {
            return Err(Refusal::Unavailable);
        }
        // Native delivery starts only after all copies are durable. Until the
        // witness commits, the new intent cannot have reached the vendor and
        // the witness still exposes every previously admitted intent.
        let primary = bounded_json(snapshot).map_err(|_| Refusal::Unavailable)?;
        let publication = checkpoint
            .encode_for_publish(&self.authority.path)
            .map_err(|_| Refusal::Unavailable)?;
        self.files
            .write_json_bytes(JOURNAL, &primary)
            .and_then(|()| publication.publish(&self.authority))
            .map_err(|_| Refusal::Unavailable)?;
        Ok(intent)
    }

    fn settle(&self, intent: &Intent) -> io::Result<()> {
        let mut checkpoint = self.admission_checkpoint()?;
        let Some(index) = checkpoint.snapshot.pending.iter().position(|row| {
            row.attempt_id == intent.attempt_id
                && row.thread_id == intent.thread_id
                && row.registration_id == intent.registration_id
        }) else {
            // Repeated or stale settlement never removes a successor's fence.
            return Ok(());
        };

        // Keep the old unresolved set in independent authority until the
        // replacement and removal of the before-image have both synced.
        // An interrupted settlement fences admission, even if the journal has
        // lost the before-image or an older snapshot has been restored.
        checkpoint.phase = CheckpointPhase::Settling;
        let settling = checkpoint.encode_for_publish(&self.authority.path)?;
        let before = bounded_json(&checkpoint.snapshot)?;
        checkpoint.snapshot.pending.remove(index);
        let primary = bounded_json(&checkpoint.snapshot)?;
        checkpoint.phase = CheckpointPhase::Ready;
        let ready = checkpoint.encode_for_publish(&self.authority.path)?;
        settling.publish(&self.authority)?;
        self.files.write_json_bytes(BEFORE_SETTLE, &before)?;
        self.files.write_json_bytes(JOURNAL, &primary)?;
        self.files.remove_file(BEFORE_SETTLE)?;
        self.files.directory.sync_all()?;
        ready.publish(&self.authority)
    }
}

fn verify_private_file(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
    {
        return Err(unsafe_journal());
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Observation {
    pub(crate) available: bool,
    pub(crate) snapshot: Option<Snapshot>,
}

pub(crate) fn observe(state: &HubState) -> Observation {
    let Ok(path) = Workspace::logical_path(&state.config.store_path)
        .and_then(|logical| authority_path(&logical))
    else {
        return Observation::default();
    };
    let validate = || -> io::Result<Option<Snapshot>> {
        let workspace = Workspace::from_hub(state)?;
        let Some(journal) = lock_workspace_journal(&workspace, LockMode::Shared)? else {
            unclaimed_owner(&workspace, &path, || workspace.owner())?;
            return Ok(None);
        };
        let checkpoint = journal.admission_checkpoint()?;
        let binding_dir = journal.authority.child(BINDING_DIR, false)?;
        journal.verify_binding(&workspace, &binding_dir, &checkpoint, || workspace.owner())?;
        Ok(Some(checkpoint.snapshot))
    };
    match validate() {
        Ok(snapshot) => Observation {
            available: true,
            snapshot,
        },
        // The witness is atomically replaced and independently validated.
        // It remains readable even when the in-directory evidence is lost
        // or the lifecycle lock is held exclusively by an operator.
        Err(_) => Observation {
            available: false,
            snapshot: Checkpoint::read_witness(&path)
                .ok()
                .map(|copy| copy.snapshot),
        },
    }
}

fn read_effective(primary: &Path, fallback: Option<&Path>) -> io::Result<Option<RouteTable>> {
    match RouteTable::read_writer_file(primary)? {
        Some(table) => Ok(Some(table)),
        None => fallback
            .map(RouteTable::read_writer_file)
            .transpose()
            .map(Option::flatten),
    }
}

fn exact_entry(table: &RouteTable, thread_id: &str) -> Result<Option<RouteEntry>, Refusal> {
    let key = thread_key(thread_id);
    let mut matches = table.entries.values().filter(|entry| {
        entry
            .route
            .codex_binding()
            .is_some_and(|binding| thread_key(binding.raw_thread_id()) == key)
    });
    let Some(entry) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some()
        || entry
            .route
            .codex_binding()
            .is_none_or(|binding| binding.raw_thread_id() != thread_id)
        || ((entry.hosted_id.is_some()
            || entry.hydration_generation.is_some()
            || entry.registered_hosted_native_id.is_some())
            && (entry.registered_hosted_native_id.as_deref() != Some(thread_id)
                || entry.registered_hosted_launch(&entry.persona).is_none()))
    {
        return Err(Refusal::Route);
    }
    Ok(Some(entry.clone()))
}

pub(crate) fn capture(
    files: RouteFiles<'_>,
    intended_id: Option<&str>,
) -> Result<Option<RouteEntry>, Refusal> {
    let Some(thread_id) = intended_id else {
        return Ok(None);
    };
    let primary = files.primary();
    let fallback = files.durable_fallback(&primary);
    match read_effective(&primary, fallback.as_deref()).map_err(|_| Refusal::Route)? {
        Some(table) => exact_entry(&table, thread_id),
        None => Ok(None),
    }
}

/// Protect the exact captured registration through an in-memory queue insertion.
pub(crate) fn lock_queue_registration(
    files: RouteFiles<'_>,
    thread_id: &str,
    observed: &RouteEntry,
) -> Result<LockedRouteSnapshot, Refusal> {
    let primary = files.primary();
    let fallback = files.durable_fallback(&primary);
    let (locks, table) = RouteTable::lock_authoritative_snapshot(
        &primary,
        fallback.as_deref(),
        Instant::now() + Duration::from_secs(2),
    )
    .map_err(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            Refusal::RouteBusy
        } else {
            Refusal::Route
        }
    })?;
    if !exact_entry(&table, thread_id)?.is_some_and(|current| {
        observed.persona == current.persona && observed.same_registration_identity(&current)
    }) {
        return Err(Refusal::Route);
    }
    Ok(locks)
}

type Delivery = (OperatorPromptOutcome, Option<CodexNativeQueueReceipt>);

struct DispatchOwner {
    workspace: Workspace,
    file: StoreFile,
    served: Option<(StoreEndpoint, AnyStore)>,
}

impl DispatchOwner {
    fn authorize(
        state: &HubState,
        entry: &RouteEntry,
        thread_id: &str,
    ) -> Result<Self, DispatchError> {
        let unavailable = |_| DispatchError::Refused(Refusal::Unavailable);
        let workspace = Workspace::from_hub(state).map_err(unavailable)?;
        let (file, served) = if let Some(socket) = workspace.served_socket()
            && let Some(endpoint) = StoreEndpoint::read(&socket).map_err(unavailable)?
        {
            let _lock = state
                .try_lock_lifecycle_store()
                .map_err(lifecycle_refusal)?;
            let store = endpoint.connect().map_err(unavailable)?;
            let path = endpoint
                .registry_path(&socket, &store)
                .map_err(unavailable)?;
            let file = existing_store_file(&path);
            verify_lifecycle(&store, entry, thread_id)?;
            let file = file
                .map_err(unavailable)?
                .filter(|file| file.path == path)
                .ok_or(DispatchError::Refused(Refusal::Unavailable))?;
            (file, Some((endpoint, store)))
        } else {
            // Retain normal embedded opening and Redb lock handling. An owner
            // appearing during the open must not silently switch transports.
            let before = existing_store_file(&workspace.physical);
            let store = state
                .try_open_lifecycle_store()
                .map_err(lifecycle_refusal)?;
            if store.is_remote() {
                return Err(DispatchError::Refused(Refusal::Unavailable));
            }
            let path = store.registry_path();
            let file = existing_store_file(&workspace.physical);
            verify_lifecycle(&store, entry, thread_id)?;
            let path = path.map_err(|_| DispatchError::Refused(Refusal::Unavailable))?;
            let file = file
                .map_err(unavailable)?
                .filter(|file| file.path == path && store.kind() == workspace.backend)
                .ok_or(DispatchError::Refused(Refusal::Unavailable))?;
            if before
                .map_err(unavailable)?
                .is_some_and(|before| before.path != file.path || before.identity != file.identity)
            {
                return Err(DispatchError::Refused(Refusal::Unavailable));
            }
            (file, None)
        };
        Ok(Self {
            workspace,
            file,
            served,
        })
    }

    fn resolve(&self) -> io::Result<StoreOwner> {
        let resolved = self.workspace.resolve_owner_with(|| {
            let Some(socket) = self.workspace.served_socket() else {
                return Ok(None);
            };
            if let Some((endpoint, store)) = &self.served {
                // Use the lifecycle reader's authenticated connection. A new
                // connection here could select a different server generation.
                let path = endpoint.registry_path(&socket, store)?;
                Ok(Some((path, endpoint.path.clone())))
            } else if entry_exists(&socket)? {
                Err(unsafe_journal())
            } else {
                Ok(None)
            }
        });
        require_same_owner(&self.file, resolved)
    }

    fn check_before_dispatch(self) -> Result<(), Refusal> {
        self.resolve().map(|_| ()).map_err(|_| Refusal::Unavailable)
    }
}

fn require_same_owner(
    file: &StoreFile,
    resolved: io::Result<StoreOwner>,
) -> io::Result<StoreOwner> {
    let owner = resolved?;
    if owner.path != file.path || owner.file_identity != Some(file.identity) {
        return Err(unsafe_journal());
    }
    Ok(owner)
}

fn verify_lifecycle(
    store: &AnyStore,
    entry: &RouteEntry,
    thread_id: &str,
) -> Result<(), DispatchError> {
    if !lifecycle_authorizes(store, entry, thread_id).map_err(lifecycle_refusal)? {
        return Err(DispatchError::Refused(Refusal::Route));
    }
    Ok(())
}

fn lifecycle_authorizes(
    store: &AnyStore,
    entry: &RouteEntry,
    thread_id: &str,
) -> Result<bool, LifecycleError> {
    let Some(persona) = normalize_persona(&entry.persona) else {
        return Ok(false);
    };
    lifecycle::reject_pending_handback(store, &persona)?;
    let vendor = ferrohost_codex_route_evidence::VENDOR_ID;
    if let Some((hosted_id, generation)) = entry.registered_hosted_launch(&entry.persona) {
        // Generation-bound registration supplies the native proof when spin-up
        // could not record a Codex thread ID.
        return Ok(
            lifecycle::get_hosted_session_record(store, hosted_id)?.is_some_and(|record| {
                record.hosted
                    && record.session_id == hosted_id
                    && record.persona == persona
                    && record.vendor == vendor
                    && record.status == STATUS_RUNNING
                    && record
                        .vendor_session_id
                        .as_deref()
                        .is_none_or(|id| id == thread_id)
                    && record.hydration_generation.as_deref() == Some(generation)
            }),
        );
    }

    let thread = thread_key(thread_id);
    let session_id = format!("{vendor}:{persona}");
    let slug = lifecycle::hosted_session_slug(&session_id);
    let has_slot = validate_slug(&slug).is_ok();
    let record = if has_slot {
        lifecycle::get_hosted_session_record(store, &session_id)?
    } else {
        None
    };
    if let Some(record) = record {
        if record.persona != persona || record.vendor != vendor {
            return Ok(false);
        }
        let native = record
            .vendor_session_id
            .as_deref()
            .filter(|id| exact_id(id))
            .map(thread_key);
        let preparing = record.status == STATUS_DECOMMISSIONING;
        if record
            .tombstone_ids
            .iter()
            .any(|id| thread_key(id) == thread)
            || ((record.hosted || preparing) && native.as_ref() == Some(&thread))
        {
            return Ok(false);
        }
        if (record.hosted && lifecycle::is_live_hosted(&record)) || preparing {
            // Plain explicit rows can predate hosted provenance. Only a durable
            // external rebind to a distinct native ID can disambiguate this row.
            let external_successor = native.is_some()
                && entry.external_codex_thread_id() == Some(thread_id)
                && entry.external_rebind_from.is_some_and(|predecessor| {
                    Uuid::parse_str(thread_id).is_ok_and(|successor| successor != predecessor)
                });
            if !external_successor {
                return Ok(false);
            }
        }
    } else if has_slot
        && store
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &slug)?
            .is_some()
    {
        // The keyed reader skips unusable records. An occupied canonical slot
        // with unverifiable contents cannot establish an unmanaged route.
        return Ok(false);
    }

    // Legacy prepare can adopt an external route under the discovered/native
    // ID or the bare CLI persona instead of the canonical hosted slot.
    let legacy_id = format!("{vendor}-{thread_id}");
    for id in [thread_id, legacy_id.as_str(), persona.as_str()] {
        // Routes may use opaque IDs longer than a persisted State slug.
        if validate_slug(&lifecycle::hosted_session_slug(id)).is_ok()
            && lifecycle::get_hosted_session_record(store, id)?.is_some_and(|record| {
                record.persona == persona
                    && record.vendor == vendor
                    && (record.hosted || record.status == STATUS_DECOMMISSIONING)
                    && lifecycle::is_live_hosted(&record)
            })
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[must_use = "the workspace guard must stay held across native control I/O"]
pub(crate) struct WorkspaceControlGuard {
    _authority: PrivateDirectory,
}

pub(crate) fn admit_control(state: &HubState) -> Result<WorkspaceControlGuard, Refusal> {
    // First use must establish the same authority that move preparation locks.
    // Validate the checkpoint and binding under the journal lock, then release
    // it without staging or settling an intent.
    let Journal { files, authority } =
        open_workspace_journal(state).map_err(Refusal::from_admission_error)?;
    drop(files);
    Ok(WorkspaceControlGuard {
        _authority: authority,
    })
}

pub(crate) fn dispatch(
    state: &HubState,
    observed: &RouteEntry,
    route: &VendorRoute,
    body: &str,
    intent: OperatorPromptIntent,
) -> Result<Delivery, DispatchError> {
    let env = api::lifecycle_env(state);
    lifecycle::with_lifecycle_fence(&env, &observed.persona, "codex-operator-prompt", |_| {
        Ok(dispatch_current(state, observed, route, body, intent))
    })
    .map_err(lifecycle_refusal)?
}

fn lifecycle_refusal(error: LifecycleError) -> DispatchError {
    DispatchError::Refused(match error {
        LifecycleError::Conflict(_) => Refusal::RouteBusy,
        _ => Refusal::Route,
    })
}

#[cfg(test)]
thread_local! {
    static AFTER_DISPATCH_LIFECYCLE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

fn dispatch_current(
    state: &HubState,
    observed: &RouteEntry,
    route: &VendorRoute,
    body: &str,
    intent: OperatorPromptIntent,
) -> Result<Delivery, DispatchError> {
    let refuse = DispatchError::Refused;
    let binding = route
        .codex_binding()
        .ok_or_else(|| refuse(Refusal::Route))?;
    let thread_id = binding.raw_thread_id();
    if !exact_id(thread_id) {
        return Err(refuse(Refusal::Route));
    }
    // The lifecycle fence spans the exact reread and send. Release the Hub
    // Store lock and any embedded Store before taking the writer locks.
    let owner = match DispatchOwner::authorize(state, observed, thread_id) {
        // Independent route evidence can still diagnose a stale registration.
        result @ (Ok(_) | Err(DispatchError::Refused(Refusal::Unavailable))) => result,
        Err(error) => return Err(error),
    };
    let files = state.route_files();
    let primary = files.primary();
    let fallback = files.durable_fallback(&primary);
    // Serialize registration changes with the native dispatch. A missing primary
    // may become authoritative even when an exact legacy row is currently readable.
    let (_route_locks, table) = RouteTable::lock_authoritative_snapshot(
        &primary,
        fallback.as_deref(),
        Instant::now() + Duration::from_secs(2),
    )
    .map_err(|error| {
        refuse(match error.kind() {
            io::ErrorKind::TimedOut if owner.is_ok() => Refusal::RouteBusy,
            io::ErrorKind::TimedOut => Refusal::Unavailable,
            _ => Refusal::Route,
        })
    })?;
    let current = exact_entry(&table, thread_id)
        .map_err(refuse)?
        .filter(|current| current.route == *route)
        .filter(|current| {
            observed.persona == current.persona && observed.same_registration_identity(current)
        })
        .ok_or_else(|| refuse(Refusal::Route))?;
    let tombstones = fl_wire::identity::checked_decommissioned_session_ids(files.home_override)
        .map_err(|_| refuse(Refusal::Route))?;
    let key = thread_key(thread_id);
    if tombstones.iter().any(|id| thread_key(id) == key) {
        return Err(refuse(Refusal::Route));
    }
    let owner = owner?;
    #[cfg(test)]
    if let Some(hook) = AFTER_DISPATCH_LIFECYCLE.with_borrow_mut(Option::take) {
        hook();
    }
    let journal = open_journal(&owner.workspace, || owner.resolve())
        .map_err(Refusal::from_admission_error)
        .map_err(refuse)?;
    if ferrohost_codex_terminal::delivery::is_compact_command(body) {
        owner.check_before_dispatch().map_err(refuse)?;
        // Native compaction is a control operation. It neither creates nor
        // settles an unresolved prompt delivery.
        let Journal {
            files,
            authority: _workspace,
        } = journal;
        drop(files);
        return push_exact_codex_operator_prompt(binding, body, intent, None)
            .map_err(|error| DispatchError::Control(error.into()));
    }
    // Only opaque registration identity is persisted. Route paths stay in memory.
    let metadata = serde_json::to_vec(&(
        &current.persona,
        current.explicit,
        &current.hosted_id,
        &current.hydration_generation,
        &current.external_rebind_from,
    ))
    .map_err(|_| refuse(Refusal::Route))?;
    let registration_id = format!("{:x}", Sha256::digest(metadata));
    let unavailable = |_| refuse(Refusal::Unavailable);
    let staged = journal.stage(thread_id, registration_id).map_err(refuse)?;
    if let Err(refusal) = owner.check_before_dispatch() {
        // The adapter has not seen this attempt. Settle it under the journal lock.
        journal.settle(&staged).map_err(unavailable)?;
        return Err(refuse(refusal));
    }
    // Keep this directory binding but let other threads use it during the RPC.
    journal.files.directory.unlock().map_err(unavailable)?;

    let result = push_exact_codex_operator_prompt(binding, body, intent, Some(staged.attempt_id))
        .map_err(OperatorPromptError::from);
    if can_settle(&result)
        && journal
            .files
            .lock(LockMode::Exclusive)
            .and_then(|()| journal.settle(&staged))
            .is_err()
    {
        // Preserve the vendor receipt independently of journal cleanup.
        // Another submission will still see the unresolved durable claim.
        eprintln!(
            "hub: unable to settle Codex direct intent {}",
            staged.attempt_id
        );
    }
    result.map_err(|error| {
        DispatchError::Delivery(match error {
            OperatorPromptError::Push(_) => OperatorPromptError::CodexQueueUnconfirmed(
                "Codex delivery is unconfirmed. Check the session before resending.".into(),
            ),
            typed => typed,
        })
    })
}

fn can_settle(result: &Result<Delivery, OperatorPromptError>) -> bool {
    matches!(
        result,
        Ok((
            OperatorPromptOutcome::VendorQueued | OperatorPromptOutcome::AppServerAccepted { .. },
            _
        )) | Err(OperatorPromptError::CodexQueueNotSpawned { .. }
            | OperatorPromptError::CodexSteerNotLoaded { .. }
            | OperatorPromptError::Steer(CodexSteerError::Refused { .. }))
    )
}

#[cfg(test)]
mod tests;
