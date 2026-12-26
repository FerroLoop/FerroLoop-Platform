//! Local, operator-assisted Store continuity for the exact Codex journal.
//!
//! Keep the Hub, Store owner, and all clients that can access the file offline
//! across prepare and the operator's rename and alias update.
//! File locks only exclude cooperating active writers. The operator supplies
//! exclusive offline access, including against old clients and cached handles.
//! For a formerly served file, prepare can use the recorded canonical file
//! while the socket is absent. Complete and abort require that the local
//! configured served owner can authenticate and name the verified file.
//! The logical Store configuration and anchored journal stay in place. Abort
//! requires the original file and configuration again. No command moves Store
//! entries, repairs evidence, or tries to redeliver a pending attempt.

use std::ffi::{CStr, CString};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Seek};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{
    BINDING_DIR, Binding, CHECKPOINT, Checkpoint, CheckpointPhase, JOURNAL, JOURNAL_DIR, Journal,
    LockMode, MARKER, MAX_BYTES, OwnerClaim, PrivateDirectory, STAGING, Snapshot, StoreOwner,
    Workspace, append_suffix, authority_path, entry_exists, open_private_sidecar,
    open_sidecar_parent, read_bounded_json, require_absent, sidecar_path, sync_witness_parent,
    unclaimed_owner, unsafe_journal, verify_private_file, witness_path,
};

/// A local journal operation. The logical Store path uses the Hub's configuration.
pub enum CodexJournalAction {
    Status,
    PrepareMove(PathBuf),
    CompleteMove(Uuid),
    AbortMove(Uuid),
}

/// Safe local observation. Pending entries and their contents stay on disk.
#[derive(Debug, Serialize)]
pub struct CodexJournalStatus {
    pub phase: &'static str,
    pub operation_id: Option<Uuid>,
    pub pending_count: Option<usize>,
    /// A terminal outcome read from the journal without certifying the current Store.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub recorded_result: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreProof {
    identity: (u64, u64),
    size: u64,
    sha256: [u8; 32],
}

fn file_id(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn refused(reason: &'static str) -> io::Error {
    io::Error::other(reason)
}

/// Open canonical path components relative to a live descriptor. A directory
/// symlink or an aliased leaf is never a candidate physical Store location.
fn open_at(dir: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: dir is live and name is a NUL-terminated leaf.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned an owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_directory(path: &Path) -> io::Result<File> {
    let mut parts = path.components();
    if parts.next() != Some(Component::RootDir) {
        return Err(refused("physical Store path must be absolute"));
    }
    let mut dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open("/")?;
    for part in parts {
        let Component::Normal(name) = part else {
            return Err(refused("physical Store path must be canonical"));
        };
        let name = CString::new(name.as_bytes())?;
        dir = open_at(&dir, &name, libc::O_RDONLY | libc::O_DIRECTORY)?;
    }
    Ok(dir)
}

struct StoreSlot {
    path: PathBuf,
    leaf: CString,
    parent: File,
    parent_id: (u64, u64),
}

impl StoreSlot {
    fn open(path: &Path) -> io::Result<Self> {
        let parent_path = path
            .parent()
            .ok_or_else(|| refused("physical Store path has no parent"))?;
        let name = path
            .file_name()
            .ok_or_else(|| refused("physical Store path has no file name"))?;
        let parent = open_directory(parent_path)?;
        if parent_path.canonicalize()?.join(name).as_os_str() != path.as_os_str() {
            return Err(refused("physical Store path must be canonical"));
        }
        let slot = Self {
            path: path.to_owned(),
            leaf: CString::new(name.as_bytes())?,
            parent_id: file_id(&parent.metadata()?),
            parent,
        };
        slot.check_named()?;
        Ok(slot)
    }

    fn check_named(&self) -> io::Result<()> {
        let path = self.path.parent().expect("checked in StoreSlot::open");
        if file_id(&open_directory(path)?.metadata()?) != self.parent_id {
            return Err(refused("physical Store parent changed"));
        }
        Ok(())
    }

    fn require_absent(&self) -> io::Result<()> {
        self.check_named()?;
        match self.path.symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.check_named(),
            Err(error) => Err(error),
            Ok(_) => Err(refused("expected physical Store name to be absent")),
        }
    }

    fn check_guard(&self) -> io::Result<()> {
        self.check_named()?;
        // Inspect the exact spelling even if the vacated source now serves as
        // the logical alias. Recovery's public check also checks its target.
        let mut guard = self.path.as_os_str().to_os_string();
        guard.push(".restore-guard");
        match fs::symlink_metadata(guard) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(refused("Store restore guard is present")),
        }
        fl_store::recovery::admission::check_restore_admission(&self.path)
            .map_err(io::Error::other)?;
        self.check_named()
    }

    fn check_socket(&self, owner: &StoreOwner) -> io::Result<()> {
        self.check_named()?;
        let socket = fl_store::default_socket_path_for_store(&self.path);
        match socket.symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
            Ok(_) => {
                if owner.endpoint.as_deref() != Some(socket.canonicalize()?.as_path()) {
                    return Err(refused(
                        "unexpected served Store endpoint at a move location",
                    ));
                }
                Ok(())
            }
        }
    }

    fn witness(&self) -> io::Result<StoreWitness> {
        self.check_named()?;
        let file = open_at(&self.parent, &self.leaf, libc::O_RDONLY)?;
        // The engine's writer uses exclusive flock on this inode. Taking the
        // same lock on a separate read-only descriptor cannot alter the Store.
        file.try_lock()
            .map_err(|_| refused("physical Store file cannot be locked for move verification"))?;
        let before = file.metadata()?;
        let metadata = WitnessMetadata::from_file(&before)?;
        let mut digest = Sha256::new();
        let count = io::copy(&mut &file, &mut digest)?;
        if count != metadata.size {
            return Err(refused("physical Store length changed while reading it"));
        }
        let witness = StoreWitness {
            proof: StoreProof {
                identity: metadata.identity,
                size: count,
                sha256: digest.finalize().into(),
            },
            metadata,
            file,
        };
        witness.revalidate(self)?;
        Ok(witness)
    }
}

#[derive(PartialEq, Eq)]
struct WitnessMetadata {
    identity: (u64, u64),
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl WitnessMetadata {
    fn from_file(meta: &Metadata) -> io::Result<Self> {
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(refused("a single-link regular Store file is required"));
        }
        Ok(Self {
            identity: file_id(meta),
            size: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}

struct StoreWitness {
    proof: StoreProof,
    metadata: WitnessMetadata,
    file: File,
}

impl StoreWitness {
    fn revalidate(&self, slot: &StoreSlot) -> io::Result<()> {
        slot.check_named()?;
        if WitnessMetadata::from_file(&self.file.metadata()?)? != self.metadata
            || WitnessMetadata::from_file(&slot.path.symlink_metadata()?)? != self.metadata
        {
            return Err(refused(
                "physical Store changed while verifying its continuity",
            ));
        }
        slot.check_named()
    }
}

const MOVE_VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Prepared,
    Completed,
    Aborted,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveState {
    version: u8,
    operation_id: Uuid,
    phase: Phase,
    binding_digest: [u8; 32],
    journal_identity: JournalIdentity,
    prepared_snapshot: [u8; 32],
    logical_path: Vec<u8>,
    source: Vec<u8>,
    source_parent: (u64, u64),
    destination: Vec<u8>,
    destination_parent: (u64, u64),
    prior_locations: Vec<Vec<u8>>,
    store: StoreProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalIdentity {
    directory: (u64, u64),
    marker: (u64, u64),
    primary: (u64, u64),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MoveRecord {
    state: MoveState,
    checksum: [u8; 32],
}

fn byte_path(bytes: &[u8]) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(bytes))
}

fn path_bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

fn checksum(value: &impl Serialize) -> io::Result<[u8; 32]> {
    Ok(Sha256::digest(serde_json::to_vec(value)?).into())
}

impl MoveRecord {
    fn seal(state: MoveState) -> io::Result<Self> {
        let checksum = checksum(&state)?;
        Ok(Self { state, checksum })
    }

    fn with_phase(&self, phase: Phase) -> io::Result<Self> {
        let mut state = self.state.clone();
        state.phase = phase;
        Self::seal(state)
    }

    fn validate(&self) -> io::Result<()> {
        let state = &self.state;
        if checksum(state)? != self.checksum
            || state.version != MOVE_VERSION
            || state.operation_id.is_nil()
            || !byte_path(&state.logical_path).is_absolute()
            || !byte_path(&state.source).is_absolute()
            || !byte_path(&state.destination).is_absolute()
            || state.source == state.destination
            || state.source_parent.0 != state.store.identity.0
            || state.destination_parent.0 != state.store.identity.0
            || state
                .prior_locations
                .iter()
                .any(|path| !byte_path(path).is_absolute())
        {
            return Err(refused("invalid or stale Codex journal move record"));
        }
        Ok(())
    }

    fn effective_path(&self) -> &Path {
        match self.state.phase {
            Phase::Completed => byte_path(&self.state.destination),
            Phase::Prepared | Phase::Aborted => byte_path(&self.state.source),
        }
    }

    fn locations(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.state
            .prior_locations
            .iter()
            .chain([&self.state.source, &self.state.destination])
    }

    fn checkpoint_phase(&self) -> CheckpointPhase {
        match self.state.phase {
            Phase::Prepared => CheckpointPhase::MovePrepared {
                operation_id: self.state.operation_id,
                proof_digest: self.checksum,
            },
            Phase::Completed | Phase::Aborted => CheckpointPhase::Ready,
        }
    }
}

fn journal_anchors(journal: &Journal) -> io::Result<((u64, u64), (u64, u64))> {
    journal.authority.verify_link()?;
    journal.files.verify_link()?;
    Ok((
        file_id(&journal.files.directory.metadata()?),
        file_id(&journal.files.open_private(MARKER)?.metadata()?),
    ))
}

struct JournalFile {
    file: File,
    identity: JournalIdentity,
}

impl JournalFile {
    fn open(journal: &Journal, snapshot: &Snapshot) -> io::Result<Self> {
        let (directory, marker) = journal_anchors(journal)?;
        let file = journal.files.open_private(JOURNAL)?;
        let primary = file_id(&file.metadata()?);
        let held = Self {
            file,
            identity: JournalIdentity {
                directory,
                marker,
                primary,
            },
        };
        held.revalidate(journal, snapshot)?;
        Ok(held)
    }

    fn revalidate(&self, journal: &Journal, snapshot: &Snapshot) -> io::Result<()> {
        let mut file = &self.file;
        verify_private_file(file)?;
        file.rewind()?;
        if read_bounded_json::<Snapshot>(file)? != *snapshot
            || file_id(&journal.files.open_private(JOURNAL)?.metadata()?) != self.identity.primary
            || journal_anchors(journal)? != (self.identity.directory, self.identity.marker)
        {
            return Err(refused(
                "the original primary Codex journal changed during move verification",
            ));
        }
        Ok(())
    }
}

fn check_unpublished(directory: &PrivateDirectory) -> io::Result<()> {
    directory.verify_link()?;
    match directory.open_private(STAGING) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => Err(io::Error::other(format!(
            "interrupted or unverifiable Codex journal publication at {}; preserve the journal and Store evidence{}",
            directory.path.join("write.tmp").display(),
            result
                .err()
                .map_or(String::new(), |error| format!(": {error}"))
        ))),
    }
}

fn validate_record(
    journal: &Journal,
    checkpoint: &Checkpoint,
    record: &MoveRecord,
) -> io::Result<()> {
    record.validate()?;
    let state = &record.state;
    let identity = &state.journal_identity;
    if state.binding_digest != checkpoint.binding_digest
        || journal_anchors(journal)? != (identity.directory, identity.marker)
        || (state.phase == Phase::Prepared
            && (state.prepared_snapshot != checksum(&checkpoint.snapshot)?
                || file_id(&journal.files.open_private(JOURNAL)?.metadata()?) != identity.primary))
    {
        return Err(refused(
            "move record no longer matches the original Codex journal; preserve the journal and Store evidence",
        ));
    }
    Ok(())
}

fn checked_record<'a>(
    journal: &Journal,
    checkpoint: &'a Checkpoint,
) -> io::Result<Option<&'a MoveRecord>> {
    match checkpoint.move_record.as_ref() {
        None if checkpoint.phase == CheckpointPhase::Ready => Ok(None),
        Some(record) if checkpoint.phase == record.checkpoint_phase() => {
            validate_record(journal, checkpoint, record)?;
            for location in
                [&record.state.source, &record.state.destination].map(|name| byte_path(name))
            {
                OwnerClaim::verify(
                    location,
                    &journal.authority.path,
                    checkpoint.snapshot.hub_id,
                ).map_err(|error| io::Error::other(format!(
                    "cannot verify move owner claim at {}: {error}; preserve the journal and Store evidence",
                    location.display()
                )))?;
            }
            Ok(Some(record))
        }
        _ => Err(refused(
            "Codex journal move checkpoint does not match the phase",
        )),
    }
}

/// Validate the prepared invariant before admitting any native Codex work.
pub(super) fn admit(
    workspace: &Workspace,
    journal: &Journal,
    checkpoint: &Checkpoint,
    binding: &Binding,
    resolve_owner: impl FnOnce(&Path) -> io::Result<StoreOwner>,
) -> io::Result<()> {
    check_unpublished(&journal.authority)?;
    let record = checked_record(journal, checkpoint)?;
    if record.is_some_and(|record| record.state.phase == Phase::Prepared) {
        return Err(refused("Codex journal Store move is prepared"));
    }
    let path = record.map_or_else(
        || byte_path(&binding.physical_path),
        MoveRecord::effective_path,
    );
    let owner = resolve_owner(path)?;
    if owner.path != path {
        return Err(unsafe_journal());
    }
    workspace.check_binding_owner(binding, &owner, false)?;
    if record.is_none() {
        OwnerClaim::verify(path, &journal.authority.path, binding.hub_id)?;
    }
    let names = store_names(binding, record);
    workspace.require_no_other_authority(&owner, &names)?;
    Ok(())
}

fn store_names(binding: &Binding, record: Option<&MoveRecord>) -> Vec<Vec<u8>> {
    let mut names = binding.initial_store_names.clone();
    if let Some(record) = record {
        names.extend(record.locations().cloned());
    }
    names
}

pub(super) fn sync_checkpoint(authority: &PrivateDirectory) -> io::Result<()> {
    let witness = witness_path(&authority.path);
    authority.open_private(CHECKPOINT)?.sync_all()?;
    authority.directory.sync_all()?;
    open_private_sidecar(&witness)?.sync_all()?;
    sync_witness_parent(&open_sidecar_parent(&witness)?)
}

/// Inspect local journal state or certify an operator-performed offline Store move.
pub fn codex_journal(logical: &Path, action: CodexJournalAction) -> io::Result<CodexJournalStatus> {
    if !logical.is_absolute() {
        return Err(refused("logical Store configuration must be absolute"));
    }
    let env = std::env::var_os(fl_store::BACKEND_ENV);
    let env = env.as_deref().map(std::ffi::OsStr::to_string_lossy);
    let workspace = Workspace::new(logical, None, env.as_deref())?;
    let mode = match action {
        CodexJournalAction::Status => LockMode::Shared,
        _ => LockMode::Exclusive,
    };
    let Some(authority) = workspace.lock_authority(mode)? else {
        let path = authority_path(&workspace.logical)?;
        return match action {
            CodexJournalAction::Status => {
                unclaimed_owner(&workspace, &path, || workspace.owner())?;
                Ok(CodexJournalStatus {
                    phase: "uninitialized",
                    operation_id: None,
                    pending_count: None,
                    recorded_result: false,
                })
            }
            _ => {
                require_absent(&witness_path(&path))?;
                Err(refused("an established Codex journal is required"))
            }
        };
    };
    let files = authority.child(JOURNAL_DIR, false)?;
    files.lock(mode)?;
    let journal = Journal { files, authority };
    check_unpublished(&journal.authority)?;
    check_unpublished(&journal.files)?;
    let mut checkpoint = journal.move_checkpoint().map_err(|error| {
        io::Error::other(format!("{error}; preserve the journal and Store evidence"))
    })?;
    let binding_dir = journal.authority.child(BINDING_DIR, false)?;
    let binding = journal.checked_binding(&binding_dir, &checkpoint)?;
    checked_record(&journal, &checkpoint)?;
    if !matches!(action, CodexJournalAction::Status)
        && workspace.backend != fl_store::BackendKind::Ferro
    {
        return Err(refused(
            "local journal Store moves require a FerroStore file",
        ));
    }
    let recorded_result = match action {
        CodexJournalAction::Status => checkpoint
            .move_record
            .as_ref()
            .is_some_and(|record| record.state.phase != Phase::Prepared),
        CodexJournalAction::PrepareMove(to) => {
            prepare(&workspace, &journal, &binding, &mut checkpoint, &to)?;
            false
        }
        CodexJournalAction::CompleteMove(operation) => finish(
            &workspace,
            &journal,
            &binding,
            &mut checkpoint,
            operation,
            Phase::Completed,
        )?,
        CodexJournalAction::AbortMove(operation) => finish(
            &workspace,
            &journal,
            &binding,
            &mut checkpoint,
            operation,
            Phase::Aborted,
        )?,
    };
    let record = checkpoint.move_record.as_ref();
    Ok(CodexJournalStatus {
        phase: record.map_or("ready", |record| record.state.phase.as_str()),
        operation_id: record.map(|record| record.state.operation_id),
        pending_count: Some(checkpoint.snapshot.pending.len()),
        recorded_result,
    })
}

fn configured_slot(workspace: &Workspace) -> io::Result<StoreSlot> {
    let name = workspace.physical.file_name().ok_or_else(unsafe_journal)?;
    StoreSlot::open(&workspace.logical.with_file_name(name))
}

fn check_offline(
    workspace: &Workspace,
    binding: &Binding,
    configured: &StoreSlot,
    from: &StoreSlot,
    to: &StoreSlot,
) -> io::Result<()> {
    let sockets = [&workspace.physical, &configured.path, &from.path, &to.path]
        .map(fl_store::default_socket_path_for_store);
    for socket in sockets
        .iter()
        .map(PathBuf::as_path)
        .chain(binding.endpoint.as_deref().map(byte_path))
    {
        match entry_exists(socket) {
            Ok(false) => {}
            result => {
                return Err(io::Error::other(format!(
                    "prepare requires the Store owner offline; endpoint {} {}",
                    socket.display(),
                    result.err().map_or_else(
                        || "exists".to_owned(),
                        |error| format!("cannot be ruled out: {error}")
                    )
                )));
            }
        }
    }
    Ok(())
}

fn store_metadata(store: &Path) -> io::Result<[PathBuf; 8]> {
    let legacy = sidecar_path(store)?;
    let authority = authority_path(store)?;
    let [claim, claim_witness] = OwnerClaim::paths(store);
    Ok([
        append_suffix(&legacy, ".binding"),
        legacy,
        witness_path(&authority),
        authority,
        claim,
        claim_witness,
        append_suffix(store, ".restore-guard"),
        fl_store::MigrationLock::path_for(store),
    ])
}

fn check_destination(
    workspace: &Workspace,
    journal: &Journal,
    binding: &Binding,
    configured: &StoreSlot,
    destination: &Path,
    names: &[Vec<u8>],
) -> io::Result<()> {
    let conflict = || refused("Store destination conflicts with Codex journal or Store metadata");
    let endpoint = binding.endpoint.as_deref().map(byte_path);
    if destination.starts_with(&journal.authority.path)
        || destination == workspace.logical
        || destination == configured.path
        || endpoint == Some(destination)
        || (destination.parent() == journal.authority.path.parent()
            && destination
                .file_name()
                .is_some_and(|name| name.as_bytes().starts_with(b".codex-witness-")))
    {
        return Err(conflict());
    }
    let destination_metadata = store_metadata(destination)?;
    let destination_socket = fl_store::default_socket_path_for_store(destination);
    if endpoint.is_some_and(|endpoint| {
        destination_metadata
            .iter()
            .any(|path| endpoint.starts_with(path))
            || (endpoint != destination_socket && endpoint.starts_with(&destination_socket))
    }) {
        return Err(conflict());
    }
    for name in names.iter().map(|name| byte_path(name)) {
        if store_metadata(name)?
            .iter()
            .any(|path| destination.starts_with(path))
            || destination.starts_with(fl_store::default_socket_path_for_store(name))
            || destination_metadata
                .iter()
                .any(|path| name.starts_with(path))
            || name.starts_with(&destination_socket)
        {
            return Err(conflict());
        }
    }
    Ok(())
}

fn check_move_capacity(
    checkpoint: &Checkpoint,
    record: &MoveRecord,
    authority: &Path,
) -> io::Result<()> {
    // Keep all prior names for conflict checks. Before reserving another one,
    // leave room for a full pending set in either terminal outcome, including
    // the longer Settling phase and the widest possible freshness digest.
    let mut bound = Checkpoint {
        revision: checkpoint.revision,
        binding_digest: checkpoint.binding_digest,
        phase: CheckpointPhase::Settling,
        snapshot: Snapshot {
            version: checkpoint.snapshot.version,
            hub_id: checkpoint.snapshot.hub_id,
            pending: Vec::new(),
        },
        move_record: None,
    };
    let pending_bytes = Snapshot::max_pending_bytes()?;
    for phase in [Phase::Completed, Phase::Aborted] {
        bound.move_record = Some(record.with_phase(phase)?);
        if serde_json::to_vec(&bound.witness(authority, [u8::MAX; 32]))?.len() + pending_bytes
            > MAX_BYTES
        {
            return Err(refused(
                "Codex journal move metadata exceeds the capacity reserved for pending deliveries",
            ));
        }
    }
    Ok(())
}

fn prove_owner(
    workspace: &Workspace,
    binding: &Binding,
    configured: &StoreSlot,
    expected: &Path,
    names: &[Vec<u8>],
    offline: bool,
) -> io::Result<StoreOwner> {
    configured.check_guard()?;
    let owner = workspace.resolve_owner(!offline)?;
    if owner.path != expected || owner.configured.as_deref() != Some(expected) {
        return Err(refused(
            "configured Store owner does not name the expected physical file",
        ));
    }
    workspace.check_binding_owner(binding, &owner, offline)?;
    workspace.require_no_other_authority(&owner, names)?;
    Ok(owner)
}

fn prepare(
    workspace: &Workspace,
    journal: &Journal,
    binding: &Binding,
    checkpoint: &mut Checkpoint,
    destination: &Path,
) -> io::Result<()> {
    let record = checkpoint.move_record.as_ref();
    let repeating = record.filter(|record| record.state.phase == Phase::Prepared);
    if repeating.is_some_and(|record| byte_path(&record.state.destination) != destination) {
        return Err(refused(
            "a different Codex journal Store move is already prepared",
        ));
    }
    if repeating.is_some_and(|record| byte_path(&record.state.logical_path) != workspace.logical) {
        return Err(refused("logical Store configuration changed after prepare"));
    }
    let source = record.map_or_else(
        || byte_path(&binding.physical_path),
        MoveRecord::effective_path,
    );
    let from = StoreSlot::open(source)?;
    let to = StoreSlot::open(destination)?;
    if from.path == to.path || from.parent_id.0 != to.parent_id.0 {
        return Err(refused(
            "Store destination must be a different name on the same filesystem",
        ));
    }
    let configured = configured_slot(workspace)?;
    let mut names = store_names(binding, record);
    check_destination(workspace, journal, binding, &configured, &to.path, &names)?;
    names.push(path_bytes(destination));
    let verify_names = || {
        check_offline(workspace, binding, &configured, &from, &to)?;
        OwnerClaim::verify(&from.path, &journal.authority.path, binding.hub_id)?;
        from.check_guard()?;
        to.check_guard()?;
        to.require_absent()?;
        prove_owner(workspace, binding, &configured, &from.path, &names, true)?;
        check_offline(workspace, binding, &configured, &from, &to)
    };
    verify_names()?;
    let primary = JournalFile::open(journal, &checkpoint.snapshot)?;
    let witness = from.witness()?;
    if witness.proof.identity.0 != from.parent_id.0 {
        return Err(refused("physical Store must share its parent filesystem"));
    }
    if let Some(record) = repeating {
        verify_parents(record, &from, &to)?;
        if record.state.store != witness.proof || record.state.journal_identity != primary.identity
        {
            return Err(refused(
                "source or primary journal differs from the prepared witness; preserve the journal and Store evidence",
            ));
        }
        verify_names()?;
        witness.revalidate(&from)?;
        primary.revalidate(journal, &checkpoint.snapshot)?;
        OwnerClaim::verify(&to.path, &journal.authority.path, binding.hub_id)?;
        check_unpublished(&journal.authority)?;
        check_unpublished(&journal.files)?;
        return sync_checkpoint(&journal.authority);
    }
    if record.is_some() {
        // Make the previous terminal publication durable before superseding it.
        sync_checkpoint(&journal.authority)?;
    }
    let mut prior_locations = record
        .map(|record| record.locations().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    prior_locations.sort_unstable();
    prior_locations.dedup();
    let previously_reserved = prior_locations
        .iter()
        .any(|name| byte_path(name) == destination);
    prior_locations.retain(|name| byte_path(name) != from.path && byte_path(name) != to.path);
    let record = MoveRecord::seal(MoveState {
        version: MOVE_VERSION,
        operation_id: Uuid::now_v7(),
        phase: Phase::Prepared,
        binding_digest: checkpoint.binding_digest,
        journal_identity: primary.identity.clone(),
        prepared_snapshot: checksum(&checkpoint.snapshot)?,
        logical_path: path_bytes(&workspace.logical),
        source: path_bytes(&from.path),
        source_parent: from.parent_id,
        destination: path_bytes(destination),
        destination_parent: to.parent_id,
        prior_locations,
        store: witness.proof.clone(),
    })?;
    check_move_capacity(checkpoint, &record, &journal.authority.path)?;
    checkpoint.phase = record.checkpoint_phase();
    checkpoint.move_record = Some(record);
    let publication = checkpoint
        .encode_for_publish(&journal.authority.path)
        .map_err(|error| {
            io::Error::other(format!(
                "cannot encode the prepared checkpoint and freshness witness: {error}"
            ))
        })?;

    let cannot_reserve = |error| {
        io::Error::other(format!(
            "cannot reserve the destination Store owner: {error}"
        ))
    };
    if previously_reserved {
        OwnerClaim::verify(&to.path, &journal.authority.path, binding.hub_id)
            .map_err(cannot_reserve)?;
    } else if entry_exists(&OwnerClaim::path(&to.path))? {
        OwnerClaim::verify(&to.path, &journal.authority.path, binding.hub_id)
            .map_err(cannot_reserve)?;
        return Err(refused(
            "destination owner claim exists without an agreed move record; preserve the claim and journal evidence",
        ));
    }
    verify_names()?;
    witness.file.sync_all()?;
    from.parent.sync_all()?;
    verify_names()?;
    witness.revalidate(&from)?;
    primary.revalidate(journal, &checkpoint.snapshot)?;
    // The destination must already exclude other workspaces when Prepared
    // authorizes the operator to move the file. reserve syncs the claim and
    // its directory. Keep both claims through completion and abort.
    OwnerClaim::reserve(&to.path, &journal.authority.path, binding.hub_id)
        .map_err(cannot_reserve)?;
    OwnerClaim::verify(&to.path, &journal.authority.path, binding.hub_id)?;
    verify_names()?;
    witness.revalidate(&from)?;
    primary.revalidate(journal, &checkpoint.snapshot)?;
    publication.publish(&journal.authority)
}

fn verify_parents(record: &MoveRecord, from: &StoreSlot, to: &StoreSlot) -> io::Result<()> {
    if record.state.source_parent != from.parent_id
        || record.state.destination_parent != to.parent_id
    {
        return Err(refused("a prepared Store parent directory has changed"));
    }
    Ok(())
}

fn finish(
    workspace: &Workspace,
    journal: &Journal,
    binding: &Binding,
    checkpoint: &mut Checkpoint,
    operation: Uuid,
    phase: Phase,
) -> io::Result<bool> {
    let record = checkpoint
        .move_record
        .as_ref()
        .filter(|record| record.state.operation_id == operation)
        .ok_or_else(|| refused("unknown Codex journal Store move operation"))?;
    let state = &record.state;
    if byte_path(&state.logical_path) != workspace.logical {
        return Err(refused("logical Store configuration changed after prepare"));
    }
    if state.phase == phase {
        sync_checkpoint(&journal.authority)?;
        return Ok(true);
    }
    if state.phase != Phase::Prepared {
        return Err(refused("move operation already ended in a different phase"));
    }
    let configured = configured_slot(workspace)?;
    let names = store_names(binding, Some(record));
    let primary = JournalFile::open(journal, &checkpoint.snapshot)?;
    if primary.identity != state.journal_identity {
        return Err(refused(
            "move record no longer matches the original Codex journal; preserve the journal and Store evidence",
        ));
    }
    let from = StoreSlot::open(byte_path(&state.source))?;
    let to = StoreSlot::open(byte_path(&state.destination))?;
    let expected = if phase == Phase::Completed {
        &to
    } else {
        &from
    };
    verify_parents(record, &from, &to)?;
    let verify_names = || {
        OwnerClaim::verify(&from.path, &journal.authority.path, binding.hub_id)?;
        OwnerClaim::verify(&to.path, &journal.authority.path, binding.hub_id)?;
        from.check_guard()?;
        to.check_guard()?;
        if phase == Phase::Completed {
            // The old physical leaf can become the original configured alias.
            // Every other old physical name must be absent.
            if from.path != configured.path || !from.path.symlink_metadata()?.is_symlink() {
                from.require_absent()?;
            }
        } else {
            to.require_absent()?;
        }
        let owner = prove_owner(
            workspace,
            binding,
            &configured,
            &expected.path,
            &names,
            false,
        )?;
        from.check_socket(&owner)?;
        to.check_socket(&owner)
    };
    verify_names()?;
    let witness = expected.witness()?;
    if state.store != witness.proof {
        return Err(refused(
            "physical Store differs from the prepared file witness",
        ));
    }
    let terminal = record.with_phase(phase)?;
    checkpoint.phase = terminal.checkpoint_phase();
    checkpoint.move_record = Some(terminal);
    let publication = checkpoint.encode_for_publish(&journal.authority.path)?;
    // Order the operator's file and name durability ahead of journal admission.
    witness.file.sync_all()?;
    from.parent.sync_all()?;
    to.parent.sync_all()?;
    configured.parent.sync_all()?;
    verify_names()?;
    witness.revalidate(expected)?;
    primary.revalidate(journal, &checkpoint.snapshot)?;
    publication.publish(&journal.authority)?;
    Ok(false)
}

#[cfg(test)]
mod tests;
