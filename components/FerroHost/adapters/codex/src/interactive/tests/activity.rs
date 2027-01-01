use super::*;
use ferrohost_contracts::interactive::InteractiveActivitySnapshot;

fn run_activity_test(
    on_server: impl FnOnce(&mut ServerConn, &Path) + Send + 'static,
    on_session: impl FnOnce(&CodexInteractiveSession),
) {
    let (tmp, factory, listener) = fixture();
    let request = launch_request(&tmp);
    let cwd = request.cwd.clone();
    let server = serve(Box::new(listener), move |c| {
        boot(c, &cwd);
        on_server(c, &cwd);
        // Only the authoritative reads explicitly scripted above may emit RPCs.
        assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
    });
    let permissions = interactive_permissions(request.posture, request.sandbox).unwrap();
    let session = factory
        .open(&request.binding, &request.cwd, permissions, None, TEST_WAIT)
        .unwrap();
    on_session(&session);
    session.close_session(TEST_WAIT).unwrap();
    server.join().unwrap();
}

fn attest_idle(c: &mut ServerConn, cwd: &Path) {
    read_thread(c, cwd, "idle");
    turns(c, false, json!([]));
}

fn assert_activity(
    session: &CodexInteractiveSession,
    readiness: AdapterReadiness,
    active_work: Option<bool>,
) {
    assert_eq!(
        session
            .observe_activity(&session.binding(), TEST_WAIT)
            .unwrap(),
        InteractiveActivitySnapshot {
            readiness,
            active_work
        },
    );
}

#[test]
fn confirms_an_active_bound_turn_from_passive_events() {
    let (published, await_publication) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, _| {
            notice(
                c,
                "turn/started",
                json!({"threadId":THREAD,"turn":exact_turn("working","inProgress")}),
            );
            published.send(()).unwrap();
        },
        |session| {
            await_publication.recv_timeout(TEST_WAIT).unwrap();
            assert_activity(session, AdapterReadiness::Busy, Some(true));
        },
    );
}

#[test]
fn tool_execution_remains_active_after_its_turn_completes() {
    let (published, await_publication) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, _| {
            notice(
                c,
                "turn/started",
                json!({"threadId":THREAD,"turn":exact_turn("working","inProgress")}),
            );
            notice(
                c,
                "item/started",
                json!({"threadId":THREAD,"turnId":"working",
                    "item":{"id":"cmd","type":"commandExecution","status":"inProgress"}}),
            );
            notice(
                c,
                "turn/completed",
                json!({"threadId":THREAD,"turn":exact_turn("working","completed")}),
            );
            published.send(()).unwrap();
        },
        |session| {
            await_publication.recv_timeout(TEST_WAIT).unwrap();
            assert_eq!(session.active_turn_id(), None);
            assert_activity(session, AdapterReadiness::Busy, Some(true));
        },
    );
}

#[test]
fn unresolved_delivery_is_busy_without_confirmed_active_work() {
    run_activity_test(attest_idle, |session| {
        {
            let mut state = session.state.lock().unwrap();
            state.turns.insert(
                "held-request".into(),
                TurnRecord {
                    digest: [0; 32],
                    attempt: TurnAttempt::Unknown,
                },
            );
            state.change();
        }
        assert_eq!(
            session.observe(&session.binding(), TEST_WAIT).unwrap(),
            AdapterReadiness::Busy,
        );
        assert_activity(session, AdapterReadiness::Busy, Some(false));
    });
}

#[test]
fn idle_readiness_from_the_current_revision_has_no_active_work() {
    run_activity_test(attest_idle, |session| {
        assert_activity(session, AdapterReadiness::Unknown, None);
        assert_eq!(
            session.observe(&session.binding(), TEST_WAIT).unwrap(),
            AdapterReadiness::ReadyIdle,
        );
        assert_activity(session, AdapterReadiness::ReadyIdle, Some(false));
    });
}

#[test]
fn wrong_binding_cannot_read_activity_for_the_attested_thread() {
    run_activity_test(attest_idle, |session| {
        assert_eq!(
            session.observe(&session.binding(), TEST_WAIT).unwrap(),
            AdapterReadiness::ReadyIdle,
        );
        let binding = session.binding();
        let wrong_thread = binding.clone().with_vendor_session_id(OTHER);
        let wrong_generation = AdapterIdentityBinding {
            generation: binding.generation + 1,
            ..binding
        };
        for wrong in [wrong_thread, wrong_generation] {
            assert!(session.observe_activity(&wrong, TEST_WAIT).is_err());
        }
    });
}

#[test]
fn lock_contention_returns_unknown_without_acquiring_the_guard() {
    run_activity_test(
        |_, _| {},
        |session| {
            let _guard = session.state.lock().unwrap();
            let started = Instant::now();
            assert_activity(session, AdapterReadiness::Unknown, None);
            assert!(started.elapsed() < TEST_WAIT / 2);
        },
    );
}

#[test]
fn stale_readiness_revision_is_never_reused_as_idle_evidence() {
    let (publish, await_publish) = mpsc::sync_channel(1);
    let (published, await_publication) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            attest_idle(c, cwd);
            await_publish.recv_timeout(TEST_WAIT).unwrap();
            notice(
                c,
                "turn/completed",
                json!({"threadId":THREAD,"turn":exact_turn("newly-finished","completed")}),
            );
            published.send(()).unwrap();
        },
        |session| {
            assert_eq!(
                session.observe(&session.binding(), TEST_WAIT).unwrap(),
                AdapterReadiness::ReadyIdle,
            );
            publish.send(()).unwrap();
            await_publication.recv_timeout(TEST_WAIT).unwrap();
            assert_activity(session, AdapterReadiness::Unknown, None);
        },
    );
}

fn announce_active_status(c: &mut ServerConn, thread_id: &str) {
    notice(
        c,
        "thread/status/changed",
        json!({"threadId":thread_id,"status":{"type":"active","activeFlags":[]}}),
    );
}

#[test]
fn only_exact_thread_status_invalidates_cached_display_readiness() {
    let (publish, await_publish) = mpsc::sync_channel(1);
    let (published, await_publication) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            attest_idle(c, cwd);
            for thread_id in [OTHER, THREAD] {
                await_publish.recv_timeout(TEST_WAIT).unwrap();
                announce_active_status(c, thread_id);
                published.send(()).unwrap();
            }
        },
        |session| {
            let binding = session.binding();
            assert_eq!(
                session.observe(&binding, TEST_WAIT).unwrap(),
                AdapterReadiness::ReadyIdle,
            );
            publish.send(()).unwrap();
            await_publication.recv_timeout(TEST_WAIT).unwrap();
            assert_activity(session, AdapterReadiness::ReadyIdle, Some(false));
            publish.send(()).unwrap();
            await_publication.recv_timeout(TEST_WAIT).unwrap();
            assert_activity(session, AdapterReadiness::Unknown, None);
        },
    );
}

#[test]
fn observation_spanning_exact_status_change_cannot_republish_display_readiness() {
    run_activity_test(
        |c, cwd| {
            read_thread(c, cwd, "idle");
            announce_active_status(c, THREAD);
            turns(c, false, json!([]));
            attest_idle(c, cwd);
        },
        |session| {
            let binding = session.binding();
            assert_eq!(
                session.observe(&binding, TEST_WAIT).unwrap(),
                AdapterReadiness::ReadyIdle,
            );
            assert_activity(session, AdapterReadiness::Unknown, None);

            assert_eq!(
                session.observe(&binding, TEST_WAIT).unwrap(),
                AdapterReadiness::ReadyIdle,
            );
            assert_activity(session, AdapterReadiness::ReadyIdle, Some(false));
        },
    );
}

#[test]
fn closed_driver_reports_exited_without_active_work() {
    run_activity_test(
        |_, _| {},
        |session| {
            session.close_session(TEST_WAIT).unwrap();
            assert_activity(session, AdapterReadiness::Exited, Some(false));
        },
    );
}
