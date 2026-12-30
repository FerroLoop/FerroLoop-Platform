//! Delivery through the standalone library has the same receipt semantics as the platform.
use fl_core::at::At;
use fl_core::ferrowire::{
    DeliveryStatus, MessageKind, MessageUrgency, SendWireArgs, WireAddress, WireMessage,
};
use fl_core::mem::MemStore;
use fl_core::store::MessageStore;
use fl_wire::dispatcher::dispatch_message_for_store;
use fl_wire::identity::{RouteTable, VendorRoute};
use tempfile::TempDir;

// The dependency is built without cfg(test). Install its guard before libtest
// creates threads, just as the platform integration tests do.
#[used]
#[cfg_attr(
    target_vendor = "apple",
    unsafe(link_section = "__DATA,__mod_init_func")
)]
#[cfg_attr(not(target_vendor = "apple"), unsafe(link_section = ".init_array"))]
static INITIALIZE_ISOLATION: extern "C" fn() = {
    extern "C" fn enable() {
        platform_wire::test_isolation::enable();
    }
    enable
};

fn mail(store: &MemStore) -> WireMessage {
    store
        .send_wire(SendWireArgs {
            id: None,
            sender_id: None,
            sender_name: "sender".into(),
            sender_host: None,
            to: WireAddress::AgentName("recipient".into()),
            kind: MessageKind::Mail,
            urgency: MessageUrgency::Normal,
            durable: true,
            subject: "Delivery fixture".into(),
            body: "Line one\nLine two".into(),
            reply_to: None,
            thread_id: None,
            deadline_at: None,
            at: At::from_unix_millis(1),
        })
        .unwrap()
        .0
}

#[test]
fn delivered_mail_is_never_submitted_again() {
    let home = TempDir::new().unwrap();
    let store = MemStore::default();
    let msg = mail(&store);
    let delivered = store
        .update_wire_receipt(
            &msg.id,
            "recipient",
            DeliveryStatus::Delivered,
            true,
            At::from_unix_millis(2),
        )
        .unwrap()
        .unwrap();
    let mut routes = RouteTable::default();
    routes.upsert(
        "recipient",
        VendorRoute::Webhook {
            socket_path: home.path().join("absent"),
        },
        At::from_unix_millis(3),
    );
    let updated = dispatch_message_for_store(
        &store,
        &mut routes,
        Some(home.path()),
        &msg,
        At::from_unix_millis(4),
    );
    assert!(updated.is_empty(), "unexpected re-delivery {updated:?}");
    assert_eq!(store.list_wire_receipts(&msg.id).unwrap(), [delivered]);
}

#[test]
fn either_entry_point_submits_once_and_the_other_observes_the_receipt() {
    use std::io::Read;
    use std::os::unix::net::UnixListener;

    assert!(platform_wire::test_isolation::is_enabled());
    for standalone_first in [true, false] {
        let home = TempDir::new().unwrap();
        let socket_path = home.path().join("hook.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let _registered =
            platform_wire::test_isolation::register_unix_socket(&socket_path).unwrap();
        let store = MemStore::default();
        let msg = mail(&store);
        let mut table = RouteTable::default();
        table.upsert(
            "recipient",
            VendorRoute::Webhook { socket_path },
            At::from_unix_millis(2),
        );
        for (step, standalone) in [standalone_first, !standalone_first]
            .into_iter()
            .enumerate()
        {
            let dispatch = if standalone {
                dispatch_message_for_store::<MemStore>
            } else {
                platform_wire::dispatcher::dispatch_message_for_store::<MemStore>
            };
            let updates = dispatch(
                &store,
                &mut table,
                Some(home.path()),
                &msg,
                At::from_unix_millis(3 + step as u64),
            );
            if step == 0 {
                assert_eq!(updates.len(), 1);
                assert_eq!(updates[0].status, DeliveryStatus::Acked);
                assert_eq!(updates[0].attempts, 1);
                let (mut stream, _) = listener.accept().unwrap();
                let mut payload = String::new();
                stream.read_to_string(&mut payload).unwrap();
                assert_eq!(
                    payload,
                    format!("{}\n", serde_json::to_string(&msg).unwrap())
                );
            } else {
                assert!(updates.is_empty());
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
        }
    }
}

#[test]
fn old_route_files_round_trip_and_keep_current_registration_evidence() {
    use serde_json::json;
    use std::fs;

    let home = TempDir::new().unwrap();
    let file = home.path().join("routes.json");
    let mut entries = json!({});
    for (persona, route) in [
        (
            "first",
            json!({"kind":"agy","conversation_id":"conversation"}),
        ),
        (
            "second",
            json!({"kind":"codex","thread_id":"thread","cwd":"/project"}),
        ),
        (
            "third",
            json!({"kind":"claude","pid":1,"session_id":"session","socket_path":"fixture.sock"}),
        ),
        ("fourth", json!({"kind":"muse","session_id":"session"})),
        ("fifth", json!({"kind":"grok","session_id":"session"})),
        ("sixth", json!({"kind":"webhook","socket_path":"hook.sock"})),
    ] {
        entries[persona] =
            json!({"persona":persona, "route":route, "updated_at":"2026-12-01T12:00:00.000Z"});
    }
    for snapshot in [entries.clone(), json!({"entries":entries})] {
        fs::write(&file, snapshot.to_string()).unwrap();
        let legacy = RouteTable::load(Some(&file));
        assert_eq!(serde_json::to_value(&legacy).unwrap()["entries"], entries);
        let mut platform =
            platform_wire::identity::RouteTable::load_for_write(Some(&file)).unwrap();
        assert_eq!(legacy.entries, platform.entries);
        let current = platform.entries.get_mut("second").unwrap();
        current.explicit = true;
        current.hosted_id = Some("codex:second".into());
        current.hydration_generation = Some("generation-1".into());
        platform.save(Some(&file)).unwrap();
        let reloaded = RouteTable::load_for_write(Some(&file)).unwrap();
        assert_eq!(reloaded.entries, platform.entries);
        reloaded.save(Some(&file)).unwrap();
        assert_eq!(
            platform_wire::identity::RouteTable::load(Some(&file)).entries,
            platform.entries
        );
    }
}

#[test]
fn legacy_client_can_register_and_query_the_shared_daemon() {
    use fl_wire::daemon::{
        DEFAULT_LOCAL_RPC_TIMEOUT, DaemonConfig, LocalClient, LocalRequest, LocalResponse,
        spawn_daemon,
    };
    use std::sync::Arc;

    assert!(platform_wire::test_isolation::is_enabled());
    let home = TempDir::new().unwrap();
    let config = DaemonConfig {
        node_id: "fixture".into(),
        host: "fixture".into(),
        socket_path: home.path().join("daemon.sock"),
        routes_path: Some(home.path().join("routes.json")),
        home_override: Some(home.path().to_owned()),
        listen_addr: None,
        peers: Vec::new(),
        psk: Vec::new(),
    };
    let store = fl_store::RedbStore::open(&home.path().join("test.redb")).unwrap();
    let handle = spawn_daemon(Arc::new(store), config).unwrap();
    let connect = || LocalClient::connect(handle.socket_path(), DEFAULT_LOCAL_RPC_TIMEOUT).unwrap();
    let route = VendorRoute::Webhook {
        socket_path: home.path().join("hook.sock"),
    };
    let register = LocalRequest::RegisterRoute {
        persona: "recipient".into(),
        route: route.clone(),
    };
    assert!(matches!(
        connect().request(&register).unwrap(),
        LocalResponse::RouteRegistered
    ));
    let LocalResponse::Status(status) = connect().request(&LocalRequest::Status).unwrap() else {
        panic!("missing daemon status");
    };
    let entry = status
        .routes
        .iter()
        .find(|entry| entry.persona == "recipient")
        .unwrap();
    assert_eq!(entry.route, route);
    assert!(!entry.explicit);
    assert_eq!(entry.hosted_id, None);
    assert_eq!(entry.hydration_generation, None);
}

#[test]
fn legacy_frames_do_not_claim_direct_delivery_proof() {
    use fl_wire::peer::PeerFrame;
    use platform_wire::peer::PeerFrame as PlatformFrame;

    let store = MemStore::default();
    let msg = mail(&store);
    let receipts = store.list_wire_receipts(&msg.id).unwrap();
    let publish = PeerFrame::Publish {
        message: msg.clone(),
        receipts: receipts.clone(),
    };
    let batch = PeerFrame::SyncBatch {
        registry_events: vec![],
        messages: vec![msg],
        receipts,
    };
    for frame in [publish, batch] {
        let encoded = serde_json::to_vec(&frame).unwrap();
        let decoded: PlatformFrame = serde_json::from_slice(&encoded).unwrap();
        assert!(matches!(
            decoded,
            PlatformFrame::Publish {
                direct_delivery_proof: None,
                ..
            } | PlatformFrame::SyncBatch {
                direct_delivery_proofs: None,
                ..
            }
        ));
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), encoded);
    }
}

#[test]
fn both_entry_points_apply_the_same_reset_preflight_to_legacy_routes() {
    use fl_wire::dispatcher::{
        SessionResetMode, clear_or_reforge_session, preflight_session_reset,
    };
    let route = VendorRoute::Codex {
        thread_id: "fixture-thread".into(),
        cwd: None,
    };
    let refusal = platform_wire::dispatcher::preflight_session_reset(&route).unwrap_err();
    assert_eq!(refusal.code, "reset_unsupported");
    assert_eq!(preflight_session_reset(&route), Err(refusal.clone()));
    assert_eq!(
        clear_or_reforge_session(&route, SessionResetMode::Clear, "sender", None).unwrap_err(),
        refusal.to_string(),
    );
    for supported in [
        VendorRoute::Agy {
            conversation_id: "fixture-conversation".into(),
            ls_pid: None,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: None,
        },
        VendorRoute::Claude {
            pid: 0,
            session_id: "fixture-session".into(),
            socket_path: "fixture.sock".into(),
            key_path: None,
        },
    ] {
        assert!(preflight_session_reset(&supported).is_ok());
        assert!(platform_wire::dispatcher::preflight_session_reset(&supported).is_ok());
    }
}
