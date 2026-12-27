//! Shared public-API restore fixture for the standalone and integrated packages.

use fl_core::{
    At,
    agent::{AgentRole, RegisterAgentArgs},
    ferrowire::{
        DeliveryReceipt, DeliveryStatus, MessageKind, MessageUrgency, SendWireArgs, WireAddress,
    },
    ids::{MessageId, RevisionId, seq_iri},
    install::sha256_hex,
    state::{
        MergeMode, RuntimeEntry, SensitivityPatch, StateConcern, StateEntry, StatePayload,
        StateRevision, StateScope, UpsertStateArgs,
    },
    store::{AgentRegistry, MessageStore, StateStore},
};
use fl_store::{FerroStore, FerroStoreServer, RedbStore};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    fmt::Debug,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const SLUG: &str = "restore-lineage";
const RECIPIENT: &str = "restore-recipient";
// Keep the image above both the former 16 MiB scan frame and the
// integrated offline restore's fixed metadata allocation on 4 KiB blocks.
const RETAINED_REVISIONS: usize = 88;
const LEGACY_FRAME_BYTES: usize = 16 << 20;
const SENT_AT: u64 = 4_600;
const FIRST_DELIVERY_AT: u64 = 5_000;
const SECOND_DELIVERY_AT: u64 = 5_100;
const ACK_AT: u64 = 5_300;

fn at(ms: u64) -> At {
    At::from_unix_millis(ms)
}

pub fn private_root() -> tempfile::TempDir {
    let parent = std::env::var_os("FL_RECOVERY_TEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    tempfile::Builder::new()
        .prefix("sr-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .unwrap()
}

fn runtime_args(slug: &str, value: Value, timestamp: u64) -> UpsertStateArgs {
    UpsertStateArgs {
        scope: StateScope::Workspace,
        slug: slug.into(),
        sensitivity: SensitivityPatch::Inherit,
        payload: StatePayload::Runtime(RuntimeEntry {
            value,
            merge_mode: MergeMode::Conflict,
        }),
        at: at(timestamp),
        by: "restore fixture".into(),
    }
}

fn seed_state(store: &impl StateStore) -> StateRevision {
    store
        .upsert_state(runtime_args("auxiliary", json!(["preserve", 7]), 1))
        .unwrap();
    let body = "x".repeat(240 << 10);
    let mut head = store
        .upsert_state(runtime_args(SLUG, json!({"step": 0, "body": &body}), 2))
        .unwrap();
    for step in 1..RETAINED_REVISIONS {
        head = store
            .upsert_state(runtime_args(
                SLUG,
                json!({"step": step, "body": &body}),
                step as u64 + 2,
            ))
            .unwrap();
    }
    let mut history = store.state_revisions(&head.id).unwrap();
    assert_eq!(history.len(), RETAINED_REVISIONS);
    let history_bytes = serde_json::to_vec(&history).unwrap().len();
    assert!(
        history_bytes > LEGACY_FRAME_BYTES,
        "same-lineage history must exceed the former scan response limit"
    );
    eprintln!(
        "retained lineage revisions={} encoded_bytes={history_bytes}",
        history.len()
    );

    let mut incoming = history.pop().unwrap();
    assert_eq!(incoming.revision_id, head.head_revision);
    incoming.parent_revisions = vec![head.head_revision];
    incoming.revision_id = RevisionId(seq_iri(100_001));
    incoming.payload = runtime_args(SLUG, json!({"phase": "imported"}), 4_000).payload;
    incoming.at = at(4_000);
    incoming.by = "fixture peer".into();
    incoming
}

fn seed_wire(store: &(impl AgentRegistry + MessageStore)) -> [DeliveryReceipt; 5] {
    use DeliveryStatus::{Acked, Delivered, Pending};

    let recipient = store
        .register_agent(RegisterAgentArgs {
            display_name: "Restore-Recipient".into(),
            email: None,
            project: "restore-fixture".into(),
            role: AgentRole::Assistant,
            extra_areas: vec![],
            create_area: true,
            replace: false,
            at: at(4_500),
            by: "restore fixture".into(),
        })
        .unwrap();
    let send = |subject: &str| {
        let (message, receipts) = store
            .send_wire(SendWireArgs {
                id: None,
                sender_id: Some(recipient.id.clone()),
                sender_name: RECIPIENT.into(),
                sender_host: None,
                to: WireAddress::AgentName(RECIPIENT.into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: false,
                subject: subject.into(),
                body: "Private restore fixture".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: at(SENT_AT),
            })
            .unwrap();
        let [pending] = receipts.as_slice() else {
            panic!("expected one direct receipt, got {receipts:?}");
        };
        assert_eq!(pending.message_id, message.id);
        assert_eq!(&pending.recipient_id, recipient.id.iri());
        assert!(pending.is_unattempted());
        message.id
    };
    let pending = send("Pending fixture");
    let acknowledged = send("Acknowledged fixture");
    for timestamp in [FIRST_DELIVERY_AT, SECOND_DELIVERY_AT] {
        store
            .update_wire_receipt_for_recipient_id(
                &acknowledged,
                recipient.id.iri(),
                Delivered,
                true,
                at(timestamp),
            )
            .unwrap()
            .unwrap();
    }
    let ack = store
        .update_wire_receipt_for_recipient_id(
            &acknowledged,
            recipient.id.iri(),
            Acked,
            false,
            at(ACK_AT),
        )
        .unwrap()
        .unwrap();
    let event = |message_id: &MessageId, status, attempts, updated_at| DeliveryReceipt {
        message_id: message_id.clone(),
        recipient_id: recipient.id.iri().clone(),
        recipient_name: RECIPIENT.into(),
        status,
        attempts,
        updated_at: at(updated_at),
        acked_at: (status == Acked).then(|| at(ACK_AT)),
    };
    let acked = event(&acknowledged, Acked, 2, ACK_AT);
    assert_eq!(ack, acked);
    [
        event(&pending, Pending, 0, SENT_AT),
        event(&acknowledged, Pending, 0, SENT_AT),
        event(&acknowledged, Delivered, 1, FIRST_DELIVERY_AT),
        event(&acknowledged, Delivered, 2, SECOND_DELIVERY_AT),
        acked,
    ]
}

pub struct Snapshot {
    entries: Vec<StateEntry>,
    revisions: Vec<(u64, StateRevision)>,
    receipts: Vec<DeliveryReceipt>,
    receipt_log: Vec<(u64, DeliveryReceipt)>,
}

impl Snapshot {
    fn read(store: &(impl StateStore + MessageStore)) -> Self {
        let mut entries = store.list_state(None, None).unwrap();
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        let mut revisions = store.state_revisions_after(0).unwrap();
        revisions.sort_by_key(|(sequence, _)| *sequence);
        let mut receipts = Vec::new();
        // Enumerate each store's messages independently, so an extra receipt on
        // an unexpected message cannot be hidden by the expected IDs.
        for (_, message) in store.wire_messages_after(0).unwrap() {
            receipts.extend(store.list_wire_receipts(&message.id).unwrap());
        }
        receipts.sort_by(|a, b| {
            (&a.message_id, &a.recipient_id).cmp(&(&b.message_id, &b.recipient_id))
        });
        let mut receipt_log = store.wire_receipts_after(0).unwrap();
        receipt_log.sort_by_key(|(sequence, _)| *sequence);
        Self {
            entries,
            revisions,
            receipts,
            receipt_log,
        }
    }

    fn compare(&self, restored: &Self) -> Vec<(&'static str, String)> {
        [
            (
                "State entries",
                compare_rows(&self.entries, &restored.entries, |row| row.id.to_string()),
            ),
            (
                "State revisions",
                compare_rows(&self.revisions, &restored.revisions, |(sequence, row)| {
                    (*sequence, row.revision_id.to_string())
                }),
            ),
            (
                "Wire receipts",
                compare_rows(&self.receipts, &restored.receipts, |row| {
                    (row.message_id.to_string(), row.recipient_id.to_string())
                }),
            ),
            (
                "Wire receipt log",
                compare_rows(
                    &self.receipt_log,
                    &restored.receipt_log,
                    |(sequence, row)| {
                        (
                            *sequence,
                            row.message_id.to_string(),
                            row.recipient_id.to_string(),
                        )
                    },
                ),
            ),
        ]
        .into_iter()
        .filter_map(|(domain, mismatch)| mismatch.map(|details| (domain, details)))
        .collect()
    }

    fn report(&self, case: &str) {
        let heads: Vec<_> = self
            .entries
            .iter()
            .map(|row| (&row.id, &row.head_revision))
            .collect();
        eprintln!(
            "{case} restored content equality: State entries={} heads={heads:?} State revisions={} revisions_sha256={} Wire receipts={} Wire receipt events={} receipt_events_sha256={}",
            self.entries.len(),
            self.revisions.len(),
            rows_sha256(&self.revisions),
            self.receipts.len(),
            self.receipt_log.len(),
            rows_sha256(&self.receipt_log),
        );
        eprintln!(
            "{case} exact direct Wire receipt rows={}",
            serde_json::to_string(&self.receipts).unwrap()
        );
    }
}

fn rows_sha256(rows: &(impl Serialize + ?Sized)) -> String {
    sha256_hex(&serde_json::to_vec(rows).unwrap())
}

fn compare_rows<T: PartialEq + Serialize, K: Debug>(
    expected: &[T],
    restored: &[T],
    key: impl Fn(&T) -> K,
) -> Option<String> {
    if expected.len() != restored.len() {
        return Some(format!(
            "expected {} rows, got {}",
            expected.len(),
            restored.len()
        ));
    }
    // Compare the typed contents. Digests are only bounded diagnostics if a
    // large State value differs.
    expected
        .iter()
        .zip(restored)
        .find_map(|(expected, restored)| {
            (expected != restored).then(|| {
                format!(
                    "expected row {:?} sha256={} differs from restored row {:?} sha256={}",
                    key(expected),
                    rows_sha256(expected),
                    key(restored),
                    rows_sha256(restored),
                )
            })
        })
}

fn import_and_snapshot(
    importer: &impl StateStore,
    native: &(impl StateStore + MessageStore),
    incoming: &StateRevision,
    wire_events: &[DeliveryReceipt; 5],
) -> Snapshot {
    importer
        .import_state_revisions(std::slice::from_ref(incoming), at(4_100))
        .unwrap();
    let expected = Snapshot::read(native);
    assert_eq!(expected.entries.len(), 2);
    assert_eq!(expected.receipts.len(), 2);
    assert_eq!(
        expected.receipt_log.len(),
        wire_events.len(),
        "source Wire receipt event count differs from the seeded history"
    );
    for ((sequence, actual), seeded) in expected.receipt_log.iter().zip(wire_events) {
        assert_eq!(
            actual, seeded,
            "source Wire receipt event at sequence {sequence}"
        );
    }
    assert_eq!(expected.revisions.len(), RETAINED_REVISIONS + 2);
    assert_eq!(&expected.revisions.last().unwrap().1, incoming);
    let current = expected
        .entries
        .iter()
        .find(|row| row.id == incoming.entry_id)
        .unwrap();
    assert_eq!(current.head_revision, incoming.revision_id);
    assert_eq!(current.payload, incoming.payload);
    assert!(native.list_conflicts().unwrap().is_empty());

    importer
        .import_state_revisions(std::slice::from_ref(incoming), at(4_200))
        .unwrap();
    let differences = expected.compare(&Snapshot::read(native));
    assert!(
        differences.is_empty(),
        "exact import replay changed source rows: {differences:?}"
    );
    eprintln!(
        "exact import replay unchanged revision_id={} revision_rows={}",
        incoming.revision_id,
        expected.revisions.len()
    );
    expected
}

pub fn populate_ferro(source: &Path) -> Snapshot {
    // A valid data directory can exceed the Unix socket address limit.
    let socket_root = tempfile::Builder::new()
        .prefix("sr-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let socket = socket_root.path().join("s");
    let owner = FerroStore::open(source).unwrap();
    let incoming = seed_state(&owner);
    let wire_events = seed_wire(&owner);

    let server = FerroStoreServer::bind_unix(&socket, owner).unwrap();
    let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
    let expected = import_and_snapshot(&client, &client, &incoming, &wire_events);
    drop(client);
    drop(server);
    FerroStore::open(source).unwrap().checkpoint().unwrap();
    expected
}

pub fn populate_redb(source: &Path) -> Snapshot {
    let owner = RedbStore::open(source).unwrap();
    let incoming = seed_state(&owner);
    let wire_events = seed_wire(&owner);
    import_and_snapshot(&owner, &owner, &incoming, &wire_events)
}

pub fn image_sha256(path: &Path) -> String {
    sha256_hex(&fs::read(path).unwrap())
}

pub fn copy_native_image(case: &str, source: &Path, image: &Path, destination: &Path) {
    assert!(!image.exists());
    assert!(!destination.exists());
    let input = image_sha256(source);
    let bytes = fs::copy(source, image).unwrap();
    let captured = image_sha256(image);
    assert_eq!(input, captured, "{case} capture changed bytes");

    assert_eq!(fs::copy(image, destination).unwrap(), bytes);
    let output = image_sha256(destination);
    assert_eq!(captured, output, "{case} restore changed bytes");
    let inode = |path: &Path| {
        let meta = fs::metadata(path).unwrap();
        (meta.dev(), meta.ino())
    };
    assert_ne!(inode(source), inode(destination));
    assert_ne!(inode(image), inode(destination));
    eprintln!(
        "{case} closed native image bytes={bytes} source_sha256={input} image_sha256={captured} restored_sha256={output}"
    );
}

pub fn verify_restored<S: StateStore + MessageStore>(
    case: &str,
    expected: &Snapshot,
    source: &Path,
    destination_path: &Path,
    open: impl Fn(&Path) -> S,
) {
    let destination = open(destination_path);
    let restored = Snapshot::read(&destination);
    let differences = expected.compare(&restored);
    assert!(
        differences.is_empty(),
        "{case} restore differs: {differences:?}"
    );
    restored.report(case);

    let changed = destination
        .upsert_state(runtime_args(SLUG, json!({"phase": "different"}), 6_000))
        .unwrap();
    let ack = restored
        .receipts
        .iter()
        .find(|row| row.status == DeliveryStatus::Acked)
        .unwrap();
    let modified = destination
        .update_wire_receipt_for_recipient_id(
            &ack.message_id,
            &ack.recipient_id,
            DeliveryStatus::Acked,
            false,
            at(ACK_AT - 1),
        )
        .unwrap()
        .unwrap();
    assert_eq!(modified.status, ack.status);
    assert_eq!(modified.attempts, ack.attempts);
    assert_eq!(modified.updated_at, ack.updated_at);
    assert_eq!(modified.acked_at, Some(at(ACK_AT - 1)));
    drop(destination);
    drop(restored);

    let destination = open(destination_path);
    assert_eq!(
        destination
            .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, SLUG)
            .unwrap(),
        Some(changed),
    );
    let mismatches = expected.compare(&Snapshot::read(&destination));
    let domains: Vec<_> = mismatches.iter().map(|(domain, _)| *domain).collect();
    assert_eq!(
        domains,
        [
            "State entries",
            "State revisions",
            "Wire receipts",
            "Wire receipt log"
        ]
    );
    eprintln!("{case} deliberate persisted differences detected: {mismatches:?}");
    drop(destination);

    let source_store = open(source);
    let differences = expected.compare(&Snapshot::read(&source_store));
    assert!(
        differences.is_empty(),
        "{case} destination mutation changed source rows: {differences:?}"
    );
    eprintln!("{case} reopened source rows unchanged after destination mutation");
}
