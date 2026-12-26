use super::*;
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{PermissionsExt, symlink};

#[test]
fn readonly_witness_tracks_the_same_inode_and_contents_across_a_rename() {
    let root = private_fixture();
    let source = root.path().join("source.fls");
    let dest = root
        .path()
        .join(std::ffi::OsString::from_vec(b"moved-\xff.fls".to_vec()));
    let contents = vec![b'P'; 1024 * 1024 + 1];
    fs::write(&source, &contents).unwrap();

    let from = StoreSlot::open(&source).unwrap();
    let to = StoreSlot::open(&dest).unwrap();
    to.require_absent().unwrap();
    let prepared = from.witness().unwrap().proof;
    assert_eq!(prepared.size, contents.len() as u64);
    assert_eq!(prepared.sha256, <[u8; 32]>::from(Sha256::digest(&contents)));

    fs::rename(&source, &dest).unwrap();
    from.require_absent().unwrap();
    assert_eq!(to.witness().unwrap().proof, prepared);
    assert_eq!(fs::read(&dest).unwrap(), contents);
}

#[test]
fn witness_cannot_be_substituted_by_a_copy_or_a_same_size_edit() {
    let root = private_fixture();
    let source = root.path().join("source.fls");
    let dest = root.path().join("moved.fls");
    fs::write(&source, b"before").unwrap();
    let prepared = StoreSlot::open(&source).unwrap().witness().unwrap().proof;
    fs::copy(&source, &dest).unwrap();
    let slot = StoreSlot::open(&dest).unwrap();
    let copy = slot.witness().unwrap().proof;
    assert_eq!(copy.sha256, prepared.sha256);
    assert_ne!(copy.identity, prepared.identity);

    fs::rename(&source, &dest).unwrap();
    fs::write(&dest, b"edited").unwrap();
    let edited = slot.witness().unwrap().proof;
    assert_eq!(edited.identity, prepared.identity);
    assert_eq!(edited.size, prepared.size);
    assert_ne!(edited.sha256, prepared.sha256);
}

#[test]
fn witness_refuses_symlinks_hardlinks_and_an_active_flock() {
    let root = private_fixture();
    let source = root.path().join("source.fls");
    fs::write(&source, b"store bytes").unwrap();
    let slot = StoreSlot::open(&source).unwrap();
    let alias = root.path().join("alias.fls");
    symlink(&source, &alias).unwrap();
    assert!(StoreSlot::open(&alias).unwrap().witness().is_err());

    let parent_alias = root.path().join("parent-alias");
    symlink(root.path(), &parent_alias).unwrap();
    assert!(StoreSlot::open(&parent_alias.join("source.fls")).is_err());

    let writer = File::open(&source).unwrap();
    writer.try_lock().unwrap();
    assert!(slot.witness().is_err());
    drop(writer);

    let link = root.path().join("hardlink.fls");
    fs::hard_link(&source, &link).unwrap();
    assert!(slot.witness().is_err());
    fs::remove_file(link).unwrap();
    assert!(slot.witness().is_ok());
}

#[test]
fn witness_checks_guard_at_vacated_name_even_if_it_became_a_symlink() {
    let root = private_fixture();
    let old = root.path().join("source.fls");
    let new = root.path().join("moved.fls");
    fs::write(&new, b"store bytes").unwrap();
    symlink(&new, &old).unwrap();
    let slot = StoreSlot::open(&old).unwrap();
    slot.check_guard().unwrap();
    fs::write(root.path().join("source.fls.restore-guard"), b"present").unwrap();
    assert!(slot.check_guard().is_err());
}

#[test]
fn witness_rechecks_both_held_directory_and_file_name() {
    let root = private_fixture();
    let dir = root.path().join("dir");
    let relocated = root.path().join("relocated");
    fs::create_dir(&dir).unwrap();
    let source = dir.join("source.fls");
    fs::write(&source, b"store bytes").unwrap();
    let slot = StoreSlot::open(&source).unwrap();
    let held = slot.witness().unwrap();
    fs::rename(&source, dir.join("saved")).unwrap();
    fs::write(&source, b"store bytes").unwrap();
    assert!(held.revalidate(&slot).is_err());
    fs::rename(&dir, &relocated).unwrap();
    fs::create_dir(&dir).unwrap();
    assert!(slot.check_named().is_err());
}

fn private_fixture() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap()
}

fn write_private(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

struct Fixture {
    root: tempfile::TempDir,
    logical: PathBuf,
    destination: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self::unbound();
        fs::write(&fixture.logical, b"a quiesced Store witness fixture").unwrap();
        fixture.stage();
        fixture
    }

    fn unbound() -> Self {
        let root = private_fixture();
        let logical = root.path().join("store.fls");
        let dest_dir = root.path().join("moved");
        fs::create_dir(&dest_dir).unwrap();
        Self {
            root,
            logical,
            destination: dest_dir.join("renamed.fls"),
        }
    }

    fn stage(&self) {
        super::super::open_workspace_journal(&self.hub())
            .unwrap()
            .stage("codex-unresolved", "a".repeat(64))
            .unwrap();
    }

    fn hub(&self) -> crate::HubState {
        let root = self.root.path();
        let mut hub = crate::tests::test_hub_state_at(&self.root, root, root);
        hub.config.store_path = self.logical.clone();
        hub
    }

    fn authority_path(&self) -> PathBuf {
        super::super::authority_path(&self.logical).unwrap()
    }

    fn operation(&self, action: CodexJournalAction) -> io::Result<CodexJournalStatus> {
        codex_journal(&self.logical, action)
    }

    fn prepare(&self) -> Uuid {
        let status = self
            .operation(CodexJournalAction::PrepareMove(self.destination.clone()))
            .unwrap();
        assert_eq!(status.phase, "prepared");
        assert_eq!(status.pending_count, Some(1));
        status.operation_id.unwrap()
    }

    fn rename(&self) {
        fs::rename(&self.logical, &self.destination).unwrap();
        symlink(&self.destination, &self.logical).unwrap();
    }

    fn journal_bytes(&self) -> Vec<u8> {
        fs::read(self.journal_file()).unwrap()
    }

    fn journal_file(&self) -> PathBuf {
        self.authority_path().join("journal/journal.json")
    }

    fn evidence(&self) -> [Vec<u8>; 3] {
        [
            self.journal_bytes(),
            fs::read(self.authority_path().join("checkpoint.json")).unwrap(),
            fs::read(witness_path(&self.authority_path())).unwrap(),
        ]
    }
}

#[test]
fn offline_prepare_can_keep_the_destination_socket_as_the_bound_endpoint() {
    let fixture = Fixture::new();
    let workspace = Workspace::new(&fixture.logical, None, None).unwrap();
    let authority = workspace
        .lock_authority(LockMode::Exclusive)
        .unwrap()
        .unwrap();
    let files = authority.child(JOURNAL_DIR, false).unwrap();
    files.lock(LockMode::Exclusive).unwrap();
    let journal = Journal { files, authority };
    let mut checkpoint = journal.move_checkpoint().unwrap();
    let binding_dir = journal.authority.child(BINDING_DIR, false).unwrap();
    let mut binding = journal.checked_binding(&binding_dir, &checkpoint).unwrap();
    // Model the recorded canonical endpoint of a served owner that is offline.
    let endpoint = fl_store::default_socket_path_for_store(&fixture.destination);
    binding.endpoint = Some(path_bytes(&endpoint));

    prepare(
        &workspace,
        &journal,
        &binding,
        &mut checkpoint,
        &fixture.destination,
    )
    .unwrap();

    let record = journal.move_checkpoint().unwrap().move_record.unwrap();
    assert_eq!(record.state.phase, Phase::Prepared);
    assert_eq!(byte_path(&record.state.destination), fixture.destination);
    assert!(!entry_exists(&endpoint).unwrap());
}

#[test]
fn served_move_allows_offline_prepare_but_never_embedded_completion() {
    let fixture = Fixture::unbound();
    let endpoint = fl_store::default_socket_path_for_store(&fixture.logical);
    let serve = |endpoint, physical| {
        fl_store::FerroStoreServer::bind_unix(
            endpoint,
            fl_store::FerroStore::open(physical).unwrap(),
        )
        .unwrap()
    };
    let mut original = serve(&endpoint, &fixture.logical);
    fixture.stage();
    let evidence = fixture.evidence();
    let store = fs::read(&fixture.logical).unwrap();
    let error = fixture
        .operation(CodexJournalAction::PrepareMove(fixture.destination.clone()))
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("prepare requires the Store owner offline")
    );
    assert_eq!(fixture.evidence(), evidence);
    assert_eq!(fs::read(&fixture.logical).unwrap(), store);
    assert!(!OwnerClaim::path(&fixture.destination).exists());
    original.shutdown().unwrap();
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_err());
    let operation = fixture.prepare();
    assert!(
        fixture
            .operation(CodexJournalAction::AbortMove(operation))
            .is_err()
    );
    fixture.rename();
    assert!(
        fixture
            .operation(CodexJournalAction::CompleteMove(operation))
            .is_err()
    );

    let other_endpoint = fixture.root.path().join("other.sock");
    let mut other = serve(&other_endpoint, &fixture.destination);
    symlink(&other_endpoint, &endpoint).unwrap();
    assert!(
        fixture
            .operation(CodexJournalAction::CompleteMove(operation))
            .is_err()
    );
    fs::remove_file(&endpoint).unwrap();
    other.shutdown().unwrap();

    let mut moved = serve(&endpoint, &fixture.destination);
    let status = fixture
        .operation(CodexJournalAction::CompleteMove(operation))
        .unwrap();
    assert_eq!(status.phase, "completed");
    assert_eq!(status.pending_count, Some(1));
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_ok());
    moved.shutdown().unwrap();
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_err());
}

#[test]
fn served_move_retains_the_destination_socket() {
    let fixture = Fixture::unbound();
    let logical_socket = fl_store::default_socket_path_for_store(&fixture.logical);
    let retained_socket = fl_store::default_socket_path_for_store(&fixture.destination);
    let serve = |physical| {
        fl_store::FerroStoreServer::bind_unix(
            &retained_socket,
            fl_store::FerroStore::open(physical).unwrap(),
        )
        .unwrap()
    };

    let mut original = serve(&fixture.logical);
    symlink(&retained_socket, &logical_socket).unwrap();
    fixture.stage();
    original.shutdown().unwrap();
    fs::remove_file(&logical_socket).unwrap();

    let operation = fixture.prepare();
    fixture.rename();

    let mut moved = serve(&fixture.destination);
    symlink(&retained_socket, &logical_socket).unwrap();
    let status = fixture
        .operation(CodexJournalAction::CompleteMove(operation))
        .unwrap();
    assert_eq!(status.phase, "completed");
    assert_eq!(status.operation_id, Some(operation));
    assert_eq!(status.pending_count, Some(1));
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_ok());
    moved.shutdown().unwrap();
}

#[test]
fn prepare_rejects_candidate_claim_at_served_endpoint() {
    assert_prepare_rejects_claim_at_served_endpoint(0);
}

#[test]
fn prepare_rejects_candidate_claim_witness_at_served_endpoint() {
    assert_prepare_rejects_claim_at_served_endpoint(1);
}

fn assert_prepare_rejects_claim_at_served_endpoint(member: usize) {
    let fixture = Fixture::unbound();
    let claims = OwnerClaim::paths(&fixture.destination);
    let endpoint = &claims[member];
    let default_socket = fl_store::default_socket_path_for_store(&fixture.logical);
    let mut server = fl_store::FerroStoreServer::bind_unix(
        endpoint,
        fl_store::FerroStore::open(&fixture.logical).unwrap(),
    )
    .unwrap();
    symlink(endpoint, &default_socket).unwrap();
    fixture.stage();
    let evidence = fixture.evidence();

    server.shutdown().unwrap();
    drop(server);
    fs::remove_file(&default_socket).unwrap();
    let claims_present = || claims.each_ref().map(|path| entry_exists(path).unwrap());
    assert_eq!(claims_present(), [false, false]);

    let error = fixture
        .operation(CodexJournalAction::PrepareMove(fixture.destination.clone()))
        .unwrap_err();
    assert_eq!(fixture.evidence(), evidence);
    assert_eq!(
        claims_present(),
        [false, false],
        "prepare left candidate claim files after refusing {endpoint:?}: {error}"
    );
    assert_eq!(
        error.to_string(),
        "Store destination conflicts with Codex journal or Store metadata"
    );
}

#[test]
fn prepare_refuses_an_ambiguous_endpoint_at_the_canonical_source() {
    let fixture = Fixture::unbound();
    let physical = fixture.root.path().join("physical.fls");
    fs::write(&physical, b"Store fixture").unwrap();
    symlink(&physical, &fixture.logical).unwrap();
    fixture.stage();
    let evidence = fixture.evidence();
    let socket = fl_store::default_socket_path_for_store(&physical);
    symlink(fixture.root.path().join("missing.sock"), &socket).unwrap();
    let error = fixture
        .operation(CodexJournalAction::PrepareMove(fixture.destination.clone()))
        .unwrap_err();
    assert!(error.to_string().contains(socket.to_str().unwrap()));
    assert_eq!(fixture.evidence(), evidence);
    assert!(!OwnerClaim::path(&fixture.destination).exists());
    fs::remove_file(socket).unwrap();
    fixture.prepare();
}

#[test]
fn prepared_fence_survives_reopen_and_completes_without_touching_the_journal() {
    let fixture = Fixture::new();
    let journal_bytes = fixture.journal_bytes();
    let prepared = fixture.prepare();
    assert_eq!(fixture.prepare(), prepared);
    assert!(!fixture.destination.exists());
    assert!(!fixture.logical.symlink_metadata().unwrap().is_symlink());
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_err());
    let status = fixture.operation(CodexJournalAction::Status).unwrap();
    assert_eq!(status.phase, "prepared");
    assert_eq!(status.operation_id, Some(prepared));

    fixture.rename();
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_err());
    let status = fixture.operation(CodexJournalAction::Status).unwrap();
    assert_eq!(status.phase, "prepared");
    assert_eq!(status.operation_id, Some(prepared));
    assert_eq!(status.pending_count, Some(1));
    assert!(
        fixture
            .operation(CodexJournalAction::AbortMove(prepared))
            .is_err()
    );
    assert!(
        fixture
            .operation(CodexJournalAction::CompleteMove(Uuid::now_v7()))
            .is_err()
    );

    for recorded_result in [false, true] {
        let status = fixture
            .operation(CodexJournalAction::CompleteMove(prepared))
            .unwrap();
        assert_eq!(status.phase, "completed");
        assert_eq!(status.pending_count, Some(1));
        assert_eq!(status.operation_id, Some(prepared));
        assert_eq!(status.recorded_result, recorded_result);
    }
    assert_eq!(fixture.journal_bytes(), journal_bytes);
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_ok());
    assert!(
        fixture
            .operation(CodexJournalAction::AbortMove(prepared))
            .is_err()
    );
}

#[test]
fn completion_refuses_a_copy_wrong_destination_edit_and_restore_guards() {
    let fixture = Fixture::new();
    let journal = fixture.journal_bytes();
    let prepared = fixture.prepare();
    let original = fixture.destination.with_file_name("held.fls");
    fs::rename(&fixture.logical, &original).unwrap();
    fs::copy(&original, &fixture.destination).unwrap();
    symlink(&fixture.destination, &fixture.logical).unwrap();
    let complete = || fixture.operation(CodexJournalAction::CompleteMove(prepared));
    assert!(
        complete().is_err(),
        "a byte-for-byte copy has a different inode"
    );

    fs::remove_file(&fixture.logical).unwrap();
    symlink(&original, &fixture.logical).unwrap();
    assert!(
        complete().is_err(),
        "the original inode at a different destination"
    );

    fs::remove_file(&fixture.logical).unwrap();
    fs::rename(&original, &fixture.destination).unwrap();
    symlink(&fixture.destination, &fixture.logical).unwrap();
    let saved_bytes = fs::read(&fixture.destination).unwrap();
    fs::write(&fixture.destination, vec![b'X'; saved_bytes.len()]).unwrap();
    assert!(
        complete().is_err(),
        "the original inode with different contents"
    );
    fs::write(&fixture.destination, saved_bytes).unwrap();
    for path in [&fixture.logical, &fixture.destination] {
        let guard = super::super::append_suffix(path, ".restore-guard");
        fs::write(&guard, b"invalid guard also fences").unwrap();
        assert!(complete().is_err());
        fs::remove_file(&guard).unwrap();
    }
    assert_eq!(fixture.journal_bytes(), journal);
    assert_eq!(complete().unwrap().phase, "completed");
}

#[test]
fn abort_requires_the_original_owner_and_keeps_all_evidence() {
    let fixture = Fixture::new();
    let journal = fixture.journal_bytes();
    let prepared = fixture.prepare();
    let claims = [&fixture.logical, &fixture.destination].map(|path| {
        let claim = OwnerClaim::path(path);
        let bytes = fs::read(&claim).unwrap();
        (claim, bytes)
    });
    fixture.rename();
    assert!(
        fixture
            .operation(CodexJournalAction::AbortMove(prepared))
            .is_err()
    );
    fs::remove_file(&fixture.logical).unwrap();
    fs::rename(&fixture.destination, &fixture.logical).unwrap();
    for recorded_result in [false, true] {
        let status = fixture
            .operation(CodexJournalAction::AbortMove(prepared))
            .unwrap();
        assert_eq!(status.phase, "aborted");
        assert_eq!(status.pending_count, Some(1));
        assert_eq!(status.recorded_result, recorded_result);
    }
    assert_eq!(fixture.journal_bytes(), journal);
    for (claim, bytes) in claims {
        assert_eq!(fs::read(claim).unwrap(), bytes);
    }
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_ok());
    assert!(
        fixture
            .operation(CodexJournalAction::CompleteMove(prepared))
            .is_err()
    );
}

#[test]
fn terminal_results_are_historical_even_after_a_store_file_is_replaced() {
    for phase in [Phase::Completed, Phase::Aborted] {
        let fixture = Fixture::new();
        let operation = fixture.prepare();
        let (action, store): (fn(Uuid) -> CodexJournalAction, &Path) = if phase == Phase::Completed
        {
            fixture.rename();
            (CodexJournalAction::CompleteMove, &fixture.destination)
        } else {
            (CodexJournalAction::AbortMove, &fixture.logical)
        };
        assert!(
            !fixture
                .operation(action(operation))
                .unwrap()
                .recorded_result
        );
        // A normal delivery replaces the primary inode after the move has ended.
        super::super::open_workspace_journal(&fixture.hub())
            .unwrap()
            .stage("codex-later", "a".repeat(64))
            .unwrap();
        let terminal = fixture.evidence();
        let replacement = fixture.root.path().join("different-store");
        fs::rename(store, &replacement).unwrap();
        fs::copy(&replacement, store).unwrap();
        let sync_failure = super::super::tests::FAIL_WITNESS_PARENT_SYNC.with(|fail| {
            fail.set(true);
            let status = fixture.operation(CodexJournalAction::Status);
            let retry = fixture.operation(action(operation));
            fail.set(false);
            assert!(status.unwrap().recorded_result);
            retry.unwrap_err()
        });
        assert_eq!(
            sync_failure.to_string(),
            "injected witness parent sync failure"
        );
        let status = fixture.operation(action(operation)).unwrap();
        assert_eq!(status.phase, phase.as_str());
        assert_eq!(status.pending_count, Some(2));
        assert!(status.recorded_result);
        assert_eq!(fixture.evidence(), terminal);
    }
}

#[test]
fn prepared_move_requires_the_original_primary_inode_even_for_identical_bytes() {
    let fixture = Fixture::new();
    let operation = fixture.prepare();
    let evidence = fixture.evidence();
    let primary = fixture.journal_file();
    let original = fixture.root.path().join("held-original-journal");
    fs::rename(&primary, &original).unwrap();
    write_private(&primary, &evidence[0]);
    for action in [
        CodexJournalAction::Status,
        CodexJournalAction::PrepareMove(fixture.destination.clone()),
        CodexJournalAction::AbortMove(operation),
    ] {
        let error = fixture.operation(action).unwrap_err();
        assert!(error.to_string().contains("original Codex journal"));
        assert_eq!(fixture.evidence(), evidence);
    }
    fixture.rename();
    assert!(
        fixture
            .operation(CodexJournalAction::CompleteMove(operation))
            .is_err()
    );
    fs::rename(&original, &primary).unwrap();
    let inode = file_id(&primary.metadata().unwrap());
    assert_eq!(
        fixture
            .operation(CodexJournalAction::CompleteMove(operation))
            .unwrap()
            .phase,
        "completed"
    );
    assert_eq!(file_id(&primary.metadata().unwrap()), inode);
    assert_eq!(fixture.journal_bytes(), evidence[0]);
}

#[test]
fn move_waits_for_the_workspace_lifecycle_guard_even_with_journal_unlocked() {
    let fixture = Fixture::new();
    let flight = super::super::open_workspace_journal(&fixture.hub()).unwrap();
    flight.files.directory.unlock().unwrap();
    assert!(
        fixture
            .operation(CodexJournalAction::PrepareMove(fixture.destination.clone()))
            .is_err()
    );
    drop(flight);
    fixture.prepare();
}

#[test]
fn partial_settlement_refuses_a_move_without_consuming_the_before_image() {
    let fixture = Fixture::new();
    let journal = fixture.journal_bytes();
    let path = fixture.authority_path().join("journal/before-settle.json");
    write_private(&path, &journal);
    let bytes = fs::read(&path).unwrap();
    assert!(
        fixture
            .operation(CodexJournalAction::PrepareMove(fixture.destination.clone()))
            .is_err()
    );
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert_eq!(fixture.journal_bytes(), journal);
}

#[test]
fn stale_checkpoint_and_torn_publication_do_not_reopen_admission() {
    let fixture = Fixture::new();
    let path = fixture.authority_path().join("checkpoint.json");
    let outside = witness_path(&fixture.authority_path());
    let previous_checkpoint = fs::read(&path).unwrap();
    let previous_witness = fs::read(&outside).unwrap();
    let prepared = fixture.prepare();
    let prepared_checkpoint = fs::read(&path).unwrap();
    let prepared_witness = fs::read(&outside).unwrap();
    // Partial recovery restores Ready locally while the outside witness is Prepared.
    fs::write(&path, previous_checkpoint).unwrap();
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_err());
    assert!(fixture.operation(CodexJournalAction::Status).is_err());
    assert!(
        fixture
            .operation(CodexJournalAction::PrepareMove(fixture.destination.clone()))
            .is_err()
    );
    fs::write(&path, prepared_checkpoint).unwrap();

    // Publication reached the local checkpoint but interrupted before updating
    // the independent witness. Preserve both and fail closed.
    fs::write(&outside, previous_witness).unwrap();
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_err());
    let error = fixture
        .operation(CodexJournalAction::PrepareMove(fixture.destination.clone()))
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("inner checkpoint and sibling freshness witness disagree")
    );
    fs::write(&outside, prepared_witness).unwrap();
    assert_eq!(fixture.prepare(), prepared);

    let torn = fixture.authority_path().join("write.tmp");
    write_private(&torn, b"{");
    let evidence = fixture.evidence();
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_err());
    for action in [
        CodexJournalAction::PrepareMove(fixture.destination.clone()),
        CodexJournalAction::AbortMove(prepared),
    ] {
        let error = fixture.operation(action).unwrap_err();
        assert!(error.to_string().contains(torn.to_str().unwrap()));
    }
    assert_eq!(fs::read(torn).unwrap(), b"{");
    assert_eq!(fixture.evidence(), evidence);
}

#[test]
fn unpublished_matching_claim_is_preserved_without_granting_a_retry() {
    let fixture = Fixture::new();
    let evidence = fixture.evidence();
    let hub_id = Checkpoint::read_witness(&fixture.authority_path())
        .unwrap()
        .snapshot
        .hub_id;
    OwnerClaim::reserve(&fixture.destination, &fixture.authority_path(), hub_id).unwrap();
    let claim = OwnerClaim::path(&fixture.destination);
    let claim_bytes = fs::read(&claim).unwrap();
    let error = fixture
        .operation(CodexJournalAction::PrepareMove(fixture.destination.clone()))
        .unwrap_err();
    assert!(error.to_string().contains("without an agreed move record"));
    assert_eq!(fs::read(claim).unwrap(), claim_bytes);
    assert_eq!(fixture.evidence(), evidence);
}

#[test]
fn other_logical_alias_cannot_claim_the_source_or_reserved_destination() {
    let fixture = Fixture::unbound();
    let physical = fixture.root.path().join("physical.fls");
    let other_alias = fixture.root.path().join("other.fls");
    fs::write(&physical, b"Store on a separate canonical leaf").unwrap();
    symlink(&physical, &fixture.logical).unwrap();
    symlink(&physical, &other_alias).unwrap();
    fixture.stage();
    let mut other = fixture.hub();
    other.config.store_path = other_alias.clone();
    let workspace = Workspace::from_hub(&other).unwrap();
    let other_authority = authority_path(&workspace.logical).unwrap();
    let verify_refused_at_owner = |owner: &Path| {
        assert_eq!(workspace.owner().unwrap().path, owner);
        // Exact Dispatch must pass this gate before contacting Codex.
        assert!(super::super::open_workspace_journal(&other).is_err());
        assert!(codex_journal(&other_alias, CodexJournalAction::Status).is_err());
        assert!(!other_authority.exists());
        assert!(!witness_path(&other_authority).exists());
    };
    verify_refused_at_owner(&physical);

    let operation = fixture.prepare();
    verify_refused_at_owner(&physical);
    let checkpoint = Checkpoint::read_witness(&fixture.authority_path()).unwrap();
    assert!(!fixture.destination.exists());
    let claims = [&physical, &fixture.destination].map(|path| {
        OwnerClaim::verify(path, &fixture.authority_path(), checkpoint.snapshot.hub_id).unwrap();
        let claim = OwnerClaim::path(path);
        let bytes = fs::read(&claim).unwrap();
        (claim, bytes)
    });
    fs::rename(&physical, &fixture.destination).unwrap();
    for alias in [&fixture.logical, &other_alias] {
        fs::remove_file(alias).unwrap();
        symlink(&fixture.destination, alias).unwrap();
    }
    verify_refused_at_owner(&fixture.destination);
    assert!(super::super::open_workspace_journal(&fixture.hub()).is_err());
    assert_eq!(
        fixture
            .operation(CodexJournalAction::CompleteMove(operation))
            .unwrap()
            .phase,
        "completed"
    );
    verify_refused_at_owner(&fixture.destination);
    for (claim, bytes) in claims {
        assert_eq!(fs::read(claim).unwrap(), bytes);
    }
}

#[test]
fn uninitialized_status_checks_ancestors_and_leaves_the_workspace_untouched() {
    let prefix = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o750))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    fs::set_permissions(prefix.path(), fs::Permissions::from_mode(0o750)).unwrap();
    let dir = prefix.path().join("store-dir");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let store = dir.join("store.fls");
    let status = codex_journal(&store, CodexJournalAction::Status).unwrap();
    assert_eq!(status.phase, "uninitialized");
    assert_eq!(status.pending_count, None);
    assert!(fs::read_dir(&dir).unwrap().next().is_none());

    fs::set_permissions(prefix.path(), fs::Permissions::from_mode(0o770)).unwrap();
    let error = codex_journal(&store, CodexJournalAction::Status).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains(prefix.path().to_str().unwrap()));
    assert!(fs::read_dir(&dir).unwrap().next().is_none());
}

#[test]
fn prepare_rejects_destinations_that_occupy_metadata_names() {
    let fixture = Fixture::new();
    let authority = fixture.authority_path();
    let evidence = fixture.evidence();
    let nested = authority.join("unused.fls");
    let mut destinations = store_metadata(&fixture.logical).unwrap().to_vec();
    destinations.push(fl_store::default_socket_path_for_store(&fixture.logical));
    destinations.extend([nested, fixture.journal_file()]);
    for destination in destinations {
        let error = fixture
            .operation(CodexJournalAction::PrepareMove(destination.clone()))
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("conflicts with Codex journal or Store metadata"),
            "{destination:?}: {error}"
        );
        assert!(!OwnerClaim::path(&destination).exists());
        assert_eq!(fixture.evidence(), evidence);
    }
}

#[test]
fn prepare_rejects_vacant_migration_and_owner_witness_names() {
    let mut fixture = Fixture::unbound();
    let [_, logical] = OwnerClaim::paths(&fixture.destination);
    fixture.logical = logical;
    let alias = fl_store::physical_path(&fixture.logical, fl_store::BackendKind::Ferro);
    let physical = fixture.root.path().join("physical.fls");
    fs::write(&physical, b"a quiesced Store witness fixture").unwrap();
    symlink(&physical, &alias).unwrap();
    fixture.stage();

    let migration_lock = fl_store::MigrationLock::path_for(&physical);
    let [_, alias_witness] = OwnerClaim::paths(&alias);
    let evidence = fixture.evidence();
    let claims = OwnerClaim::paths(&physical).map(|path| (fs::read(&path).unwrap(), path));
    for destination in [migration_lock, alias_witness, fixture.destination.clone()] {
        assert!(!entry_exists(&destination).unwrap());
        for claim in OwnerClaim::paths(&destination) {
            assert!(!entry_exists(&claim).unwrap());
        }
        let error = fixture
            .operation(CodexJournalAction::PrepareMove(destination.clone()))
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("conflicts with Codex journal or Store metadata"),
            "{destination:?}: {error}"
        );
        for claim in OwnerClaim::paths(&destination) {
            assert!(!entry_exists(&claim).unwrap());
        }
        assert!(!entry_exists(&destination).unwrap());
        assert_eq!(fixture.evidence(), evidence);
        for (bytes, path) in &claims {
            assert_eq!(&fs::read(path).unwrap(), bytes);
        }
        assert!(super::super::open_workspace_journal(&fixture.hub()).is_ok());
    }
}

#[test]
fn prepare_refuses_history_growth_before_reserving_a_name_or_changing_evidence() {
    let fixture = Fixture::new();
    let operation = fixture.prepare();
    fixture
        .operation(CodexJournalAction::AbortMove(operation))
        .unwrap();
    let opened = super::super::open_workspace_journal(&fixture.hub()).unwrap();
    let mut checkpoint = opened.admission_checkpoint().unwrap();
    let mut state = checkpoint.move_record.take().unwrap().state;
    // Model accumulated names from the pre-qualification implementation.
    state.prior_locations.extend((0..60).map(|index| {
        path_bytes(
            &fixture
                .root
                .path()
                .join(format!("{index}-{}.fls", "x".repeat(170))),
        )
    }));
    checkpoint.move_record = Some(MoveRecord::seal(state).unwrap());
    checkpoint.publish(&opened.authority).unwrap();
    drop(opened);
    let earlier = fixture.evidence();
    let next = fixture.root.path().join("another.fls");
    let error = fixture
        .operation(CodexJournalAction::PrepareMove(next.clone()))
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("capacity reserved for pending deliveries")
    );
    assert!(!OwnerClaim::path(&next).exists());
    assert_eq!(fixture.evidence(), earlier);
    assert!(!fixture.authority_path().join("write.tmp").exists());
    assert_eq!(
        fixture
            .operation(CodexJournalAction::Status)
            .unwrap()
            .operation_id,
        Some(operation)
    );
    super::super::open_workspace_journal(&fixture.hub())
        .unwrap()
        .stage("codex-still-available", "a".repeat(64))
        .unwrap();
}

#[test]
fn a_completed_move_keeps_the_full_pending_budget() {
    use super::super::{MAX_PENDING, MAX_THREAD_ID};

    let fixture = Fixture::new();
    let first = fixture.prepare();
    fixture
        .operation(CodexJournalAction::AbortMove(first))
        .unwrap();
    // The recorded abort proves the retained destination reservation.
    let second = fixture.prepare();
    assert_ne!(first, second);
    fixture.rename();
    fixture
        .operation(CodexJournalAction::CompleteMove(second))
        .unwrap();
    let opened = super::super::open_workspace_journal(&fixture.hub()).unwrap();
    let mut last = None;
    for index in 1..MAX_PENDING {
        let thread_id = format!("{index:02x}").repeat(MAX_THREAD_ID / 2);
        last = Some(opened.stage(&thread_id, "a".repeat(64)).unwrap());
    }
    assert_eq!(
        opened
            .admission_checkpoint()
            .unwrap()
            .snapshot
            .pending
            .len(),
        MAX_PENDING
    );
    opened.settle(&last.unwrap()).unwrap();
    assert_eq!(
        opened
            .admission_checkpoint()
            .unwrap()
            .snapshot
            .pending
            .len(),
        MAX_PENDING - 1
    );
}

#[test]
fn stage_refuses_an_oversized_witness_before_replacing_the_primary() {
    use super::super::{Intent, IntentStatus, MAX_THREAD_ID, StageError, bounded_json};

    let fixture = Fixture::new();
    let operation = fixture.prepare();
    fixture
        .operation(CodexJournalAction::AbortMove(operation))
        .unwrap();
    let opened = super::super::open_workspace_journal(&fixture.hub()).unwrap();
    let mut checkpoint = opened.admission_checkpoint().unwrap();
    let mut state = checkpoint.move_record.take().unwrap().state;
    state.prior_locations.push(vec![b'/']);
    checkpoint.move_record = Some(MoveRecord::seal(state.clone()).unwrap());
    let baseline = serde_json::to_vec(&checkpoint.witness(&opened.authority.path, [u8::MAX; 32]))
        .unwrap()
        .len();
    // Only the serialization boundary matters here. Leave less than the
    // longest pending row in the wrapper while the inner record still fits it.
    state
        .prior_locations
        .last_mut()
        .unwrap()
        .extend(std::iter::repeat_n(b'x', (MAX_BYTES - baseline - 120) / 4));
    checkpoint.move_record = Some(MoveRecord::seal(state).unwrap());
    checkpoint.publish(&opened.authority).unwrap();
    let earlier = fixture.evidence();
    let primary = file_id(&fixture.journal_file().metadata().unwrap());
    let thread_id = "x".repeat(MAX_THREAD_ID);
    checkpoint.snapshot.pending.push(Intent {
        attempt_id: Uuid::now_v7(),
        thread_id: thread_id.clone(),
        registration_id: "a".repeat(64),
        staged_at_ms: u64::MAX,
        status: IntentStatus::Unresolved,
    });
    assert!(bounded_json(&checkpoint).is_ok());
    assert!(
        checkpoint
            .encode_for_publish(&opened.authority.path)
            .is_err()
    );
    assert!(matches!(
        opened.stage(&thread_id, "a".repeat(64)),
        Err(StageError::Unavailable)
    ));
    assert_eq!(fixture.evidence(), earlier);
    assert_eq!(
        file_id(&fixture.journal_file().metadata().unwrap()),
        primary
    );
    assert!(!opened.files.path.join("write.tmp").exists());
}

#[test]
fn prepare_cannot_authorize_a_destination_claimed_by_another_logical_leaf() {
    let fixture = Fixture::new();
    let other_alias = fixture.root.path().join("other.fls");
    fs::write(&fixture.destination, b"previous destination owner").unwrap();
    symlink(&fixture.destination, &other_alias).unwrap();
    let mut other = fixture.hub();
    other.config.store_path = other_alias;
    let other_journal = super::super::open_workspace_journal(&other).unwrap();
    let other_authority = other_journal.authority.path.clone();
    let other_hub = Checkpoint::read(&other_journal.authority)
        .unwrap()
        .snapshot
        .hub_id;
    drop(other_journal);
    fs::rename(&fixture.destination, fixture.root.path().join("parked.fls")).unwrap();
    let checkpoint_path = fixture.authority_path().join("checkpoint.json");
    let checkpoint = fs::read(&checkpoint_path).unwrap();
    let witness_path = witness_path(&fixture.authority_path());
    let witness = fs::read(&witness_path).unwrap();

    let error = fixture
        .operation(CodexJournalAction::PrepareMove(fixture.destination.clone()))
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("cannot reserve the destination Store owner")
    );
    assert_eq!(fs::read(checkpoint_path).unwrap(), checkpoint);
    assert_eq!(fs::read(witness_path).unwrap(), witness);
    OwnerClaim::verify(&fixture.destination, &other_authority, other_hub).unwrap();
    let status = fixture.operation(CodexJournalAction::Status).unwrap();
    assert_eq!(status.phase, "ready");
    assert_eq!(status.operation_id, None);
}
