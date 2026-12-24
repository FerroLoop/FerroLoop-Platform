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
use fl_wire::dispatcher::{
    CodexNativeQueueReceipt, CodexSteerError, OperatorPromptError, OperatorPromptIntent,
    OperatorPromptOutcome, push_exact_codex_operator_prompt,
};
use fl_wire::identity::{RouteEntry, RouteTable, VendorRoute, normalize_persona};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    HubState, api,
    discovery::RouteFiles,
    lifecycle::{self, LifecycleError, STATUS_DECOMMISSIONING, STATUS_RUNNING},
    stamp,
};

const VERSION: u8 = 1;
const MAX_PENDING: usize = 128;
const MAX_BYTES: usize = 64 * 1024;
const JOURNAL: &CStr = c"journal.json";
const BEFORE_SETTLE: &CStr = c"before-settle.json";
const STAGING: &CStr = c"write.tmp";
const MARKER: &CStr = c"journal.lock";
const BINDING: &CStr = c"owner.json";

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
}

impl Refusal {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Route => "target_unverified",
            Self::RouteBusy => "route_registration_busy",
            Self::Pending => "codex_delivery_pending",
            Self::Unavailable => "codex_journal_unavailable",
        }
    }
}

pub(crate) enum DispatchError {
    Refused(Refusal),
    Delivery(OperatorPromptError),
    Control(OperatorPromptError),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Intent {
    pub(crate) attempt_id: Uuid,
    pub(crate) thread_id: String,
    registration_id: String,
    pub(crate) staged_at_ms: u64,
    status: IntentStatus,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum IntentStatus {
    Unresolved,
}

#[derive(Serialize, Deserialize)]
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
}

fn exact_id(id: &str) -> bool {
    // Persist only bounded native identifiers, including opaque IDs in old route tables.
    !id.is_empty()
        && id.len() <= 128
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

impl Workspace {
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
        let name = store.file_name().ok_or_else(unsafe_journal)?;
        let parent = store
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        Ok(Self {
            logical: parent.join(name),
            // Keep the configured spelling for the Unix socket address.
            physical: fl_store::physical_path(store, backend),
            backend,
        })
    }

    fn binding_path(&self) -> io::Result<PathBuf> {
        let physical = self
            .logical
            .with_file_name(self.physical.file_name().ok_or_else(unsafe_journal)?);
        let sidecar = sidecar_path(&physical)?;
        let mut name = sidecar.file_name().ok_or_else(unsafe_journal)?.to_owned();
        name.push(".binding");
        Ok(sidecar.with_file_name(name))
    }

    fn journal_path(&self) -> io::Result<PathBuf> {
        let physical = &self.physical;
        let logical = &self.logical;
        let physical_exists = entry_exists(physical)?;
        if !physical_exists && logical.file_name() != physical.file_name() && entry_exists(logical)?
        {
            // A lone legacy DB may still be the backing Store until migration.
            return Err(unsafe_journal());
        }
        let owner = if self.backend == fl_store::BackendKind::Ferro {
            attached_store_path(physical)?
        } else {
            None
        };
        let configured = existing_store_file(physical)?;
        let resolved = match owner {
            Some(path) => {
                // The owner reports its bound canonical namespace. A new alias at
                // that path would redirect the journal away from the owner.
                if existing_store_file(&path)?.as_deref() != Some(path.as_path()) {
                    return Err(unsafe_journal());
                }
                path
            }
            None if physical_exists => configured.clone().ok_or_else(unsafe_journal)?,
            // The Hub may admit exact deliveries before it has written its DB.
            None => logical.with_file_name(physical.file_name().ok_or_else(unsafe_journal)?),
        };
        let resolved = sidecar_path(&resolved)?;
        let legacy = sidecar_path(logical)?;
        if legacy != resolved {
            // A journal under the old alias name carries no binding to its Store.
            // Keep its evidence intact and refuse rather than open a second fence.
            require_absent(&legacy)?;
        }
        if let Some(configured) = configured {
            let legacy = sidecar_path(&configured)?;
            if legacy != resolved {
                require_absent(&legacy)?;
            }
        }
        Ok(resolved)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    version: u8,
    journal_path: Vec<u8>,
    hub_id: Uuid,
}

fn open_workspace_journal(state: &HubState, create: bool) -> io::Result<Option<Journal>> {
    let workspace = Workspace::from_hub(state)?;
    // Admission takes the logical binding lock before the physical journal
    // lock. Settlement uses only the original physical journal descriptor.
    let binding_dir = PrivateDirectory::open(workspace.binding_path()?, create)?;
    let binding = binding_dir
        .as_ref()
        .map(|dir| dir.read_json::<Binding>(BINDING))
        .transpose()?
        .flatten();
    let path = workspace.journal_path()?;
    if let Some(binding) = binding {
        if binding.version != VERSION || binding.journal_path != path.as_os_str().as_bytes() {
            return Err(unsafe_journal());
        }
        let journal = Journal::open(path, false)?.ok_or_else(unsafe_journal)?;
        if journal.snapshot()?.ok_or_else(unsafe_journal)?.hub_id != binding.hub_id {
            return Err(unsafe_journal());
        }
        if create {
            // A previous publisher may have failed after writing the full file
            // but before syncing it. No intent may rely on an unsynced binding.
            let dir = binding_dir.ok_or_else(unsafe_journal)?;
            dir.open_private(BINDING)?.sync_all()?;
            dir.directory.sync_all()?;
        }
        return Ok(Some(journal));
    }

    let Some(journal) = Journal::open(path, create)? else {
        return Ok(None);
    };
    if create {
        let binding = Binding {
            version: VERSION,
            journal_path: journal.0.path.as_os_str().as_bytes().to_vec(),
            hub_id: journal.snapshot()?.ok_or_else(unsafe_journal)?.hub_id,
        };
        let dir = binding_dir.ok_or_else(unsafe_journal)?;
        // Publish the one-time binding before the first intent can be staged.
        // An interrupted write is invalid evidence and is never replaced.
        let bytes = serde_json::to_vec(&binding)?;
        if bytes.len() > MAX_BYTES {
            return Err(unsafe_journal());
        }
        let mut file = dir.create_file(BINDING)?;
        verify_private_file(&file)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        dir.directory.sync_all()?;
    }
    Ok(Some(journal))
}

fn attached_store_path(physical: &Path) -> io::Result<Option<PathBuf>> {
    let socket = fl_store::default_socket_path_for_store(physical);
    if !entry_exists(&socket)? {
        return Ok(None);
    }
    if !fs::metadata(&socket)?.file_type().is_socket() {
        return Err(unsafe_journal());
    }

    fl_store::recovery::admission::check_restore_admission(physical).map_err(io::Error::other)?;
    // Connect explicitly: a normal Store open can fall back to embedded mode
    // when the owner is unavailable. An endpoint entry requires owner evidence.
    let store = fl_store::AnyStore::from(
        fl_store::FerroStore::connect_unix_path(&socket).map_err(io::Error::other)?,
    );
    store.registry_path().map(Some).map_err(io::Error::other)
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

fn existing_store_file(path: &Path) -> io::Result<Option<PathBuf>> {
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
    Ok(Some(resolved))
}

fn unsafe_journal() -> io::Error {
    io::Error::other("unsafe or invalid Codex delivery journal")
}

struct PrivateDirectory {
    path: PathBuf,
    directory: File,
}

impl PrivateDirectory {
    fn open(path: PathBuf, create: bool) -> io::Result<Option<Self>> {
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let flags = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let open_dir = |path: &Path| OpenOptions::new().read(true).custom_flags(flags).open(path);

        if create {
            let parent_dir = open_dir(parent)?;
            let uid = unsafe { libc::geteuid() };
            let ancestors: Vec<_> = parent.ancestors().collect();
            let mut private = false;
            for ancestor in ancestors.into_iter().rev() {
                let meta = fs::metadata(ancestor)?;
                if (meta.uid() != uid && meta.uid() != 0)
                    || (!private && meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
                {
                    return Err(unsafe_journal());
                }
                // A group-writable subdirectory remains unreachable to other
                // users when a verified owner-private ancestor encloses it.
                private |= meta.uid() == uid && meta.mode() & 0o077 == 0;
            }
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            // The directory itself must survive before it can hold a durable claim.
            parent_dir.sync_all()?;
        }

        let directory = match open_dir(&path) {
            Ok(dir) => dir,
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let meta = directory.metadata()?;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7777 != 0o700 {
            return Err(unsafe_journal());
        }
        let directory = Self { path, directory };
        directory.lock()?;
        Ok(Some(directory))
    }

    fn lock(&self) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            match self.directory.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error.into()),
            }
        }
        let locked = self.directory.metadata()?;
        let current = self.path.symlink_metadata()?;
        if current.dev() != locked.dev() || current.ino() != locked.ino() {
            return Err(unsafe_journal());
        }
        Ok(())
    }

    // Journal entries are fixed leaf names. Use the locked directory even if
    // its pathname changes after the identity check in lock().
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
        let mut bytes = Vec::new();
        file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BYTES {
            return Err(unsafe_journal());
        }
        Ok(Some(serde_json::from_slice(&bytes)?))
    }
}

struct Journal(PrivateDirectory);

impl Journal {
    fn open(path: PathBuf, create: bool) -> io::Result<Option<Self>> {
        let Some(directory) = PrivateDirectory::open(path, create)? else {
            return Ok(None);
        };
        let journal = Self(directory);
        match journal.0.open_private(MARKER) {
            Ok(_) => return Ok(Some(journal)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // The empty lock marker distinguishes first use from a lost snapshot.
        // Publish it only after the initial empty snapshot is durable.
        if journal.read(BEFORE_SETTLE)?.is_some() {
            return Err(unsafe_journal());
        }
        match journal.read(JOURNAL)? {
            Some(snapshot) if !snapshot.pending.is_empty() => return Err(unsafe_journal()),
            Some(_) if !create => return Ok(None),
            Some(_) => {}
            None if !create => return Ok(None),
            None => journal.write(JOURNAL, &Snapshot::empty())?,
        }
        let marker = journal.0.create_file(MARKER)?;
        verify_private_file(&marker)?;
        marker.sync_all()?;
        journal.0.directory.sync_all()?;
        Ok(Some(journal))
    }

    fn read(&self, name: &CStr) -> io::Result<Option<Snapshot>> {
        let snapshot = self.0.read_json::<Snapshot>(name)?;
        if snapshot.as_ref().is_some_and(|image| !image.valid()) {
            return Err(unsafe_journal());
        }
        Ok(snapshot)
    }

    fn snapshot(&self) -> io::Result<Option<Snapshot>> {
        let current = self.read(JOURNAL)?.ok_or_else(unsafe_journal)?;
        // An interrupted settlement conservatively presents its before-image.
        if let Some(before) = self.read(BEFORE_SETTLE)? {
            if current.hub_id != before.hub_id {
                return Err(unsafe_journal());
            }
            return Ok(Some(before));
        }
        Ok(Some(current))
    }

    fn write(&self, name: &CStr, snapshot: &Snapshot) -> io::Result<()> {
        let bytes = serde_json::to_vec(snapshot)?;
        if bytes.len() > MAX_BYTES {
            return Err(unsafe_journal());
        }
        // The lock protects this fixed scratch name. A crash can leave one
        // unpublished image; a later transaction may remove only that image.
        match self.0.open_private(STAGING) {
            Ok(_) => self.0.remove_file(STAGING)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = self.0.create_file(STAGING)?;
        let result = verify_private_file(&file)
            .and_then(|()| file.write_all(&bytes))
            .and_then(|()| file.sync_all())
            .and_then(|()| self.0.publish(name));
        if result.is_err() {
            let _ = self.0.remove_file(STAGING);
        }
        result?;
        self.0.directory.sync_all()
    }

    fn remove_before_image(&self) -> io::Result<()> {
        self.0.remove_file(BEFORE_SETTLE)?;
        // The canonical image is already durable. If an interrupted cleanup
        // resurrects the before-image on crash, its fence wins conservatively.
        let _ = self.0.directory.sync_all();
        Ok(())
    }

    fn stage(&self, thread_id: &str, registration_id: String) -> Result<Intent, Refusal> {
        let mut snapshot = self
            .snapshot()
            .map_err(|_| Refusal::Unavailable)?
            .ok_or(Refusal::Unavailable)?;
        if snapshot
            .pending
            .iter()
            .any(|row| thread_key(&row.thread_id) == thread_key(thread_id))
        {
            return Err(Refusal::Pending);
        }
        if self
            .read(BEFORE_SETTLE)
            .map_err(|_| Refusal::Unavailable)?
            .is_some()
        {
            // Recover the old fence before touching an unrelated target.
            self.write(JOURNAL, &snapshot)
                .map_err(|_| Refusal::Unavailable)?;
            self.remove_before_image()
                .map_err(|_| Refusal::Unavailable)?;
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
        self.write(JOURNAL, &snapshot)
            .map_err(|_| Refusal::Unavailable)?;
        Ok(intent)
    }

    fn settle(&self, intent: &Intent) -> io::Result<()> {
        let mut snapshot = self.snapshot()?.ok_or_else(unsafe_journal)?;
        let Some(index) = snapshot.pending.iter().position(|row| {
            row.attempt_id == intent.attempt_id
                && row.thread_id == intent.thread_id
                && row.registration_id == intent.registration_id
        }) else {
            // Repeated or stale settlement never removes a successor's fence.
            return Ok(());
        };
        self.write(BEFORE_SETTLE, &snapshot)?;
        snapshot.pending.remove(index);
        self.write(JOURNAL, &snapshot)?;
        self.remove_before_image()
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

pub(crate) fn observe(state: &HubState) -> io::Result<Option<Snapshot>> {
    open_workspace_journal(state, false)?.map_or(Ok(None), |journal| journal.snapshot())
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

type Delivery = (OperatorPromptOutcome, Option<CodexNativeQueueReceipt>);

fn lifecycle_authorizes(
    state: &HubState,
    entry: &RouteEntry,
    thread_id: &str,
) -> Result<bool, LifecycleError> {
    // A caller already holding the Hub Store must get a pre-write refusal.
    let store = state.try_open_lifecycle_store()?;
    let Some(persona) = normalize_persona(&entry.persona) else {
        return Ok(false);
    };
    lifecycle::reject_pending_handback(&*store, &persona)?;
    let vendor = ferrohost_codex_route_evidence::VENDOR_ID;
    if let Some((hosted_id, generation)) = entry.registered_hosted_launch(&entry.persona) {
        // Generation-bound registration supplies the native proof when spin-up
        // could not record a Codex thread ID.
        return Ok(
            lifecycle::get_hosted_session_record(&*store, hosted_id)?.is_some_and(|record| {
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
        lifecycle::get_hosted_session_record(&*store, &session_id)?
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
            && lifecycle::get_hosted_session_record(&*store, id)?.is_some_and(|record| {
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
    // Release the Store before taking the writer locks or entering vendor I/O.
    // The lifecycle fence keeps this read current through the exact reread and send.
    if !exact_id(thread_id)
        || !lifecycle_authorizes(state, observed, thread_id).map_err(lifecycle_refusal)?
    {
        return Err(refuse(Refusal::Route));
    }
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
        refuse(if error.kind() == io::ErrorKind::TimedOut {
            Refusal::RouteBusy
        } else {
            Refusal::Route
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
    if ferrohost_codex_terminal::delivery::is_compact_command(body) {
        // Native compaction is a control operation. It neither creates nor
        // settles an unresolved prompt delivery.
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
    let journal = open_workspace_journal(state, true)
        .map_err(unavailable)?
        .ok_or_else(|| refuse(Refusal::Unavailable))?;
    let staged = journal.stage(thread_id, registration_id).map_err(refuse)?;
    // Keep this directory binding but let other threads use it during the RPC.
    journal.0.directory.unlock().map_err(unavailable)?;

    let result = push_exact_codex_operator_prompt(binding, body, intent, Some(staged.attempt_id))
        .map_err(OperatorPromptError::from);
    if can_settle(&result)
        && journal
            .0
            .lock()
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
