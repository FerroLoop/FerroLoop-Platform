use super::{
    FerroStore, FerroStoreServer, Op, SyncAdapter, SyncBatch, SyncMode, SyncOp, backend, lock_mutex,
};
use fl_core::StoreError;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Adapter {
    fail: AtomicBool,
    attempts: Mutex<Vec<u64>>,
}

impl SyncAdapter for Adapter {
    fn name(&self) -> &str {
        "sync-budget-test"
    }

    fn on_commit(&self, batch: &SyncBatch) -> Result<(), StoreError> {
        self.attempts.lock().unwrap().push(batch.seq);
        if self.fail.load(Ordering::SeqCst) {
            return Err(backend("test delivery failed"));
        }
        Ok(())
    }
}

#[test]
fn sync_budget_refuses_a_write_before_commit_then_recovers_after_flush() {
    let store = FerroStore::connect_uri("mem://").unwrap();
    let adapter = Arc::new(Adapter::default());
    store
        .attach_sync_adapter(SyncMode::WriteBehind, adapter.clone())
        .unwrap();

    let first = Value::String("x".repeat(36 << 20));
    store.put_doc("docs", "first", &first).unwrap();
    let last = store.last_seq().unwrap();
    let err = store.put_doc("docs", "refused", &first).unwrap_err();
    assert!(err.to_string().contains("sync queue"), "{err}");
    assert!(!matches!(err, StoreError::Undelivered { .. }));
    assert_eq!(store.last_seq().unwrap(), last);
    assert_eq!(store.get_doc("docs", "refused").unwrap(), None);

    store.sync_flush().unwrap();
    store.put_doc("docs", "retried", &first).unwrap();
    assert_eq!(store.sync_flush().unwrap(), last + 1);
    assert_eq!(*adapter.attempts.lock().unwrap(), [last, last + 1]);
}

const KEY: &str = "example";

fn put_batch(seq: u64, id: &str, doc: Value) -> SyncBatch {
    SyncBatch {
        seq,
        ops: vec![SyncOp::PutDoc {
            collection: "docs".into(),
            id: id.into(),
            doc,
        }],
    }
}

fn write_bytes(id: &str, doc: Value) -> usize {
    FerroStore::outbound_batch(&[Op::Put {
        collection: "docs".into(),
        id: id.into(),
        doc,
    }])
    .queue_bytes()
}

fn budget(store: &FerroStore, bytes: usize) {
    lock_mutex(&store.sync).budget_override = Some(bytes);
}

fn assert_backpressure(error: StoreError) {
    assert!(
        error
            .to_string()
            .contains("sync queue byte budget exhausted"),
        "{error}"
    );
    assert!(!matches!(error, StoreError::Undelivered { .. }));
}

#[test]
fn sync_budget_admits_group_members_before_they_change_the_running_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("group.fls");
    let store = FerroStore::open(&path).unwrap();
    let base = store.last_seq().unwrap();
    let adapter = Arc::new(Adapter::default());
    let doc = json!(17);
    budget(&store, 2 * write_bytes("a", doc.clone()));
    store
        .attach_sync_adapter(SyncMode::WriteBehind, adapter.clone())
        .unwrap();

    std::thread::scope(|scope| {
        let gate = lock_mutex(&store.commit_gate);
        let put = |id| store.put_doc("docs", id, &doc);
        let first = scope.spawn(move || put("a"));
        store.wait_until_queued(1);
        let second = scope.spawn(move || put("b"));
        store.wait_until_queued(2);
        let third = scope.spawn(move || put("c"));
        store.wait_until_queued(3);
        drop(gate);
        first.join().unwrap().unwrap();
        second.join().unwrap().unwrap();
        assert_backpressure(third.join().unwrap().unwrap_err());
    });

    assert_eq!(store.last_seq().unwrap(), base + 2);
    assert_eq!(store.get_doc("docs", "c").unwrap(), None);
    adapter.fail.store(true, Ordering::SeqCst);
    assert!(store.sync_flush().is_err());
    assert!(store.has_pending_sync());
    assert_backpressure(store.put_doc("docs", "d", &doc).unwrap_err());
    assert!(store.sync_flush().is_err());
    assert_eq!(*adapter.attempts.lock().unwrap(), [base + 1, base + 1]);

    adapter.fail.store(false, Ordering::SeqCst);
    assert_eq!(store.sync_flush().unwrap(), base + 2);
    store.put_doc("docs", "c", &doc).unwrap();
    assert_eq!(store.sync_flush().unwrap(), base + 3);
    assert_eq!(
        *adapter.attempts.lock().unwrap(),
        [base + 1, base + 1, base + 1, base + 2, base + 3]
    );

    drop(store);
    let reopened = FerroStore::open(&path).unwrap();
    assert_eq!(reopened.last_seq().unwrap(), base + 3);
    assert_eq!(reopened.get_doc("docs", "d").unwrap(), None);
    assert_eq!(reopened.get_doc("docs", "c").unwrap(), Some(doc));
}

#[test]
fn sync_budget_fences_adapter_changes_until_a_staged_group_fails() {
    use super::crash_sim::{IoOp, SimFs};
    use std::path::Path;
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;

    let fs = SimFs::default();
    let store = FerroStore::open_with(&fs, Path::new("/sim/store.fls")).unwrap();
    let base = store.last_seq().unwrap();
    let doc = json!(17);
    let bytes = 2 * write_bytes("a", doc.clone());
    budget(&store, bytes);
    store
        .attach_sync_adapter(SyncMode::WriteBehind, Arc::new(Adapter::default()))
        .unwrap();

    let (staged, wait_staged) = sync_channel(1);
    let (resume, wait_resume) = sync_channel(1);
    let timeout = Duration::from_secs(5);
    let sim = fs.clone();
    fs.before_next_sync(
        |op| matches!(op, IoOp::SyncData { .. }),
        move || {
            staged.send(()).unwrap();
            wait_resume.recv_timeout(timeout).unwrap();
            sim.fail_next(|op| matches!(op, IoOp::SyncData { .. }));
        },
    );

    std::thread::scope(|scope| {
        let gate = lock_mutex(&store.commit_gate);
        let first = scope.spawn(|| store.put_doc("docs", "a", &doc));
        store.wait_until_queued(1);
        let second = scope.spawn(|| store.put_doc("docs", "b", &doc));
        store.wait_until_queued(2);
        drop(gate);
        wait_staged.recv_timeout(timeout).unwrap();
        {
            let slot = lock_mutex(&store.sync);
            assert!(slot.pending.is_empty());
            assert_eq!(slot.used_bytes, bytes);
            assert_eq!(slot.admissions, 2);
        }
        assert!(
            store
                .attach_sync_adapter(SyncMode::WriteThrough, Arc::new(Adapter::default()))
                .is_err()
        );
        assert!(store.detach_sync_adapter().is_err());
        assert_eq!(store.sync_mode(), Some(SyncMode::WriteBehind));
        resume.send(()).unwrap();
        for writer in [first, second] {
            let error = writer.join().unwrap().unwrap_err();
            assert!(error.to_string().contains("simulated I/O error"), "{error}");
        }
    });

    assert_eq!(store.last_seq().unwrap(), base);
    {
        let slot = lock_mutex(&store.sync);
        assert!(slot.pending.is_empty());
        assert_eq!(slot.used_bytes, 0);
        assert_eq!(slot.admissions, 0);
    }
    store.detach_sync_adapter().unwrap();
    store
        .attach_sync_adapter(SyncMode::WriteThrough, Arc::new(Adapter::default()))
        .unwrap();
}

#[test]
fn sync_budget_charges_write_through_during_the_callback_and_after_failure() {
    use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
    use std::time::Duration;

    struct Blocking {
        started: SyncSender<()>,
        finish: Mutex<Receiver<()>>,
        fail: AtomicBool,
    }

    impl SyncAdapter for Blocking {
        fn name(&self) -> &str {
            "blocked-write-through"
        }

        fn on_commit(&self, _: &SyncBatch) -> Result<(), StoreError> {
            if self.fail.swap(false, Ordering::SeqCst) {
                self.started.send(()).unwrap();
                self.finish
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                return Err(backend("test delivery failed"));
            }
            Ok(())
        }
    }

    let store = FerroStore::in_memory();
    let base = store.last_seq().unwrap();
    let doc = json!(1);
    budget(&store, write_bytes("a", doc.clone()));
    let (started, wait_started) = sync_channel(1);
    let (finish, wait_finish) = sync_channel(1);
    store
        .attach_sync_adapter(
            SyncMode::WriteThrough,
            Arc::new(Blocking {
                started,
                finish: Mutex::new(wait_finish),
                fail: AtomicBool::new(true),
            }),
        )
        .unwrap();

    std::thread::scope(|scope| {
        let write = scope.spawn(|| store.put_doc("docs", "a", &doc));
        wait_started.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_backpressure(store.put_doc("docs", "b", &doc).unwrap_err());
        assert_eq!(store.last_seq().unwrap(), base + 1);
        finish.send(()).unwrap();
        let err = write.join().unwrap().unwrap_err();
        assert!(matches!(err, StoreError::Undelivered { seq, .. } if seq == base + 1));
    });

    assert_backpressure(store.put_doc("docs", "b", &doc).unwrap_err());
    assert_eq!(store.get_doc("docs", "b").unwrap(), None);
    assert_eq!(store.sync_flush().unwrap(), base + 1);
    store.put_doc("docs", "b", &doc).unwrap();
    assert_eq!(store.synced_seq(), base + 2);
}

#[test]
fn sync_budget_rejection_skips_outbound_construction() {
    let store = FerroStore::in_memory();
    budget(&store, 0);
    store
        .attach_sync_adapter(SyncMode::WriteBehind, Arc::new(Adapter::default()))
        .unwrap();
    let _gate = lock_mutex(&store.commit_gate);
    assert!(
        store
            .prepare_sync_with(false, || 1, || panic!("built a rejected batch"))
            .is_err()
    );
    let slot = lock_mutex(&store.sync);
    assert_eq!(slot.used_bytes, 0);
    assert_eq!(slot.admissions, 0);
}

#[test]
fn loud_apply_moves_the_admitted_payload_into_the_queue() {
    let store = FerroStore::in_memory();
    store
        .attach_sync_adapter(SyncMode::WriteBehind, Arc::new(Adapter::default()))
        .unwrap();
    let seq = store.last_seq().unwrap() + 1;
    let payload = String::from("inbound payload");
    let allocation = payload.as_ptr();
    let batch = put_batch(seq, KEY, Value::String(payload));
    assert_eq!(store.apply_sync_batches(vec![batch], false).unwrap(), seq);
    {
        let slot = lock_mutex(&store.sync);
        let SyncOp::PutDoc { doc, .. } = &slot.pending.front().unwrap().batch.ops[0] else {
            panic!("expected the forwarded document");
        };
        assert_eq!(doc.as_str().unwrap().as_ptr(), allocation);
    }
    assert_eq!(store.sync_flush().unwrap(), seq);
}

#[test]
fn sync_budget_refuses_loud_apply_atomically_but_not_silent_inbound() {
    let store = FerroStore::in_memory();
    let base = store.last_seq().unwrap();
    let batch = put_batch(base + 1, KEY, json!({"hello": "world"}));
    budget(&store, batch.queue_bytes() - 1);
    let adapter = Arc::new(Adapter::default());
    store
        .attach_sync_adapter(SyncMode::WriteBehind, adapter.clone())
        .unwrap();

    let error = store
        .apply_sync_batches(vec![batch.clone()], false)
        .unwrap_err();
    assert!(
        error.to_string().contains("sync queue batch exceeds"),
        "{error}"
    );
    assert_eq!(store.last_seq().unwrap(), base);
    assert_eq!(store.get_doc("docs", KEY).unwrap(), None);
    assert_eq!(store.apply_inbound(vec![batch]).unwrap(), base + 1);
    assert_eq!(store.synced_seq(), base + 1);
    assert!(!store.has_pending_sync());
    assert!(adapter.attempts.lock().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn sync_budget_refuses_served_server_and_client_writes_before_adding_to_the_wal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("served.fls");
    let socket = dir.path().join("serve.sock");
    let server_store = FerroStore::open(&path).unwrap();
    let base = server_store.last_seq().unwrap();
    let doc = json!(1);
    let bytes = write_bytes(KEY, doc.clone());
    let adapter = Arc::new(Adapter::default());
    budget(&server_store, bytes);
    server_store
        .attach_sync_adapter(SyncMode::WriteBehind, adapter.clone())
        .unwrap();

    let server = FerroStoreServer::bind_unix(&socket, server_store).unwrap();
    let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
    client.put_doc("docs", KEY, &doc).unwrap();
    assert_backpressure(client.put_doc("docs", "denied!", &doc).unwrap_err());
    assert_eq!(client.last_seq().unwrap(), base + 1);
    assert_eq!(client.get_doc("docs", "denied!").unwrap(), None);
    assert_eq!(server.store().sync_flush().unwrap(), base + 1);
    server.store().detach_sync_adapter().unwrap();

    budget(&client, 2 * bytes);
    client
        .attach_sync_adapter(SyncMode::WriteBehind, adapter.clone())
        .unwrap();
    client.put_doc("docs", KEY, &doc).unwrap();
    client.put_doc("docs", KEY, &doc).unwrap();
    let err = client
        .with_write(|txn| {
            assert_eq!(txn.get("docs", KEY), Some(doc.clone()));
            txn.put("docs", KEY, json!(2));
            Ok(())
        })
        .unwrap_err();
    assert_backpressure(err);
    assert_eq!(client.last_seq().unwrap(), base + 3);
    assert_eq!(client.get_doc("docs", KEY).unwrap(), Some(doc));
    assert_eq!(client.sync_flush().unwrap(), base + 3);

    drop(client);
    drop(server);
    assert_eq!(
        FerroStore::open(&path).unwrap().last_seq().unwrap(),
        base + 3
    );
}

#[cfg(unix)]
#[test]
fn sync_budget_checks_the_remote_mq_publish_size_before_the_request() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("mq.sock");
    let server = FerroStoreServer::bind_unix(&socket, FerroStore::in_memory()).unwrap();
    let client = FerroStore::connect_uri(&format!("unix://{}", socket.display())).unwrap();
    let base = client.last_seq().unwrap();
    budget(&client, 1);
    let adapter = Arc::new(Adapter::default());
    client
        .attach_sync_adapter(SyncMode::WriteBehind, adapter.clone())
        .unwrap();
    let err = client
        .publish_mq("test", "event", &json!("example"))
        .unwrap_err();
    assert!(
        err.to_string().contains("sync queue batch exceeds"),
        "{err}"
    );
    assert_eq!(client.last_seq().unwrap(), base);
    assert!(
        client
            .poll_mq_group("test", "consumer", 1)
            .unwrap()
            .is_empty()
    );

    budget(&client, 8 * 1024);
    assert_eq!(
        client
            .publish_mq("test", "event", &json!("example"))
            .unwrap(),
        1
    );
    {
        let slot = lock_mutex(&client.sync);
        let batch = &slot.pending.front().unwrap().batch;
        assert_eq!(batch.seq, base + 1);
        assert_eq!(
            batch.ops,
            [
                SyncOp::PutDoc {
                    collection: "mq:test".into(),
                    id: "1".into(),
                    doc: json!({"seq": 1, "key": "event", "payload": "example"}),
                },
                SyncOp::PutDoc {
                    collection: "mq_hw:test".into(),
                    id: "high_water".into(),
                    doc: json!({"seq": 1}),
                },
            ],
        );
    }
    assert_eq!(client.sync_flush().unwrap(), base + 1);
    assert_eq!(*adapter.attempts.lock().unwrap(), [base + 1]);

    let server_adapter = Arc::new(Adapter::default());
    server_adapter.fail.store(true, Ordering::SeqCst);
    server
        .store()
        .attach_sync_adapter(SyncMode::WriteThrough, server_adapter.clone())
        .unwrap();
    let error = client
        .publish_mq("test", "refused by server adapter", &json!("example"))
        .unwrap_err();
    assert!(matches!(error, StoreError::Undelivered { seq, .. } if seq == base + 2));
    assert_eq!(client.last_seq().unwrap(), base + 2);
    assert_eq!(client.synced_seq(), base + 1);
    {
        let slot = lock_mutex(&client.sync);
        assert!(slot.pending.is_empty());
        assert_eq!(slot.used_bytes, 0);
        assert_eq!(slot.admissions, 0);
    }
    server_adapter.fail.store(false, Ordering::SeqCst);
    assert_eq!(server.store().sync_flush().unwrap(), base + 2);

    drop(client);
    drop(server);
}
