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
        install_delivery_hold(session, TurnAttempt::Unknown);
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

fn install_delivery_hold(session: &CodexInteractiveSession, attempt: TurnAttempt) {
    let mut state = session.state.lock().unwrap();
    state.turns.insert(
        "held-request".into(),
        TurnRecord {
            digest: [0; 32],
            attempt,
        },
    );
    state.change();
}

#[test]
fn unobserved_unconfirmed_delivery_holds_do_not_establish_readiness() {
    run_activity_test(
        |c, _| {
            rpc(c, "turn/start");
        },
        |session| {
            install_delivery_hold(session, TurnAttempt::Unknown);
            assert_activity(session, AdapterReadiness::Unknown, None);
            let waiting = {
                let mut state = session.state.lock().unwrap();
                let id = state
                    .conn
                    .begin_request("turn/start", json!({}), Instant::now() + TEST_WAIT)
                    .unwrap();
                TurnAttempt::Waiting {
                    id,
                    submitted_revision: state.revision,
                }
            };
            install_delivery_hold(session, waiting);
            assert_activity(session, AdapterReadiness::Unknown, None);
        },
    );
}

#[test]
fn exact_status_change_supersedes_idle_evidence_under_a_delivery_hold() {
    let (publish, await_publish) = mpsc::sync_channel(1);
    let (published, await_publication) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            attest_idle(c, cwd);
            await_publish.recv_timeout(TEST_WAIT).unwrap();
            announce_active_status(c, THREAD);
            published.send(()).unwrap();
        },
        |session| {
            install_delivery_hold(session, TurnAttempt::Unknown);
            assert_eq!(
                session.observe(&session.binding(), TEST_WAIT).unwrap(),
                AdapterReadiness::Busy,
            );
            assert_activity(session, AdapterReadiness::Busy, Some(false));
            publish.send(()).unwrap();
            await_publication.recv_timeout(TEST_WAIT).unwrap();
            assert_activity(session, AdapterReadiness::Unknown, None);
        },
    );
}

#[test]
fn observed_starting_exited_and_unknown_override_unconfirmed_holds() {
    run_activity_test(
        |c, cwd| {
            for status in ["active", "systemError", "notLoaded"] {
                read_thread(c, cwd, status);
                turns(c, false, json!([]));
            }
        },
        |session| {
            install_delivery_hold(session, TurnAttempt::Unknown);
            for (readiness, work) in [
                (AdapterReadiness::Unknown, None),
                (AdapterReadiness::Exited, Some(false)),
                (AdapterReadiness::Starting, Some(false)),
            ] {
                assert_eq!(
                    session.observe(&session.binding(), TEST_WAIT).unwrap(),
                    readiness
                );
                assert_activity(session, readiness, work);
            }
        },
    );
}

#[test]
fn observed_starting_and_exited_override_passive_active_work() {
    let (published, await_publication) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            notice(
                c,
                "turn/started",
                json!({"threadId":THREAD,"turn":exact_turn("working","inProgress")}),
            );
            published.send(()).unwrap();
            for status in ["notLoaded", "systemError"] {
                read_thread(c, cwd, status);
                turns(c, false, json!([exact_turn("working", "inProgress")]));
            }
        },
        |session| {
            await_publication.recv_timeout(TEST_WAIT).unwrap();
            assert_activity(session, AdapterReadiness::Busy, Some(true));
            for readiness in [AdapterReadiness::Starting, AdapterReadiness::Exited] {
                assert_eq!(
                    session.observe(&session.binding(), TEST_WAIT).unwrap(),
                    readiness
                );
                assert_activity(session, readiness, Some(false));
            }
        },
    );
}

#[test]
fn permission_only_hold_requires_observed_idle_before_displaying_busy() {
    let (approval_requested, await_approval_request) = mpsc::sync_channel(1);
    let (complete_turn, await_completion) = mpsc::sync_channel(1);
    let (published, await_publication) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            notice(
                c,
                "turn/started",
                json!({"threadId":THREAD,"turn":exact_turn("one","inProgress")}),
            );
            c.send_text(
                &json!({"id":7,"method":"item/commandExecution/requestApproval",
                    "params":{"threadId":THREAD,"turnId":"one","itemId":"tool",
                        "availableDecisions":["accept","decline"]}})
                .to_string(),
            );
            approval_requested.send(()).unwrap();
            await_completion.recv_timeout(TEST_WAIT).unwrap();
            notice(
                c,
                "turn/completed",
                json!({"threadId":THREAD,"turn":exact_turn("one","completed")}),
            );
            published.send(()).unwrap();
            read_thread(c, cwd, "idle");
            turns(c, false, json!([exact_turn("one", "completed")]));
        },
        |session| {
            await_approval_request.recv_timeout(TEST_WAIT).unwrap();
            let pending = session.pending_permissions();
            let [permission] = pending.as_slice() else {
                panic!("expected one pending approval for the active turn");
            };
            assert_eq!(permission.request.turn_id, "one");
            assert_eq!(permission.tool_call_id, "tool");
            complete_turn.send(()).unwrap();
            await_publication.recv_timeout(TEST_WAIT).unwrap();
            assert_eq!(session.active_turn_id(), None);
            assert_activity(session, AdapterReadiness::Unknown, None);
            assert_eq!(
                session.observe(&session.binding(), TEST_WAIT).unwrap(),
                AdapterReadiness::Busy,
            );
            // The unresolved permission is the only hold after the turn completes.
            assert_activity(session, AdapterReadiness::Busy, Some(false));
        },
    );
}

#[test]
fn failed_exact_inspect_invalidates_idle_at_the_same_execution_revision() {
    run_activity_test(
        |c, cwd| {
            attest_idle(c, cwd);
            let rejected = rpc(c, "thread/read");
            reply(c, &rejected, json!({"thread":thread(cwd,OTHER,"idle")}));
            attest_idle(c, cwd);
        },
        |session| {
            let binding = session.binding();
            assert_eq!(
                session.observe(&binding, TEST_WAIT).unwrap(),
                AdapterReadiness::ReadyIdle,
            );
            let revision = session.state.lock().unwrap().revision;
            assert!(session.observe(&binding, TEST_WAIT).is_err());
            assert_eq!(session.state.lock().unwrap().revision, revision);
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
fn expired_exact_observe_invalidates_idle_after_contention_releases() {
    run_activity_test(attest_idle, |session| {
        let binding = session.binding();
        assert_eq!(
            session.observe(&binding, TEST_WAIT).unwrap(),
            AdapterReadiness::ReadyIdle,
        );
        assert!(
            session
                .observe(
                    &binding.clone().with_vendor_session_id(OTHER),
                    Duration::ZERO
                )
                .is_err()
        );
        assert_activity(session, AdapterReadiness::ReadyIdle, Some(false));
        let state = session.state.lock().unwrap();
        let revision = state.revision;
        assert!(session.observe(&binding, Duration::ZERO).is_err());
        drop(state);
        assert_eq!(session.state.lock().unwrap().revision, revision);
        assert_activity(session, AdapterReadiness::Unknown, None);
    });
}

#[test]
fn incomplete_buffered_frame_invalidates_idle_after_exact_inspect() {
    let (finish, await_finish) = mpsc::sync_channel(1);
    let (finished, await_finished) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            attest_idle(c, cwd);
            read_thread(c, cwd, "idle");
            let latest = rpc(c, "thread/turns/list");
            let response =
                json!({"id":latest["id"],"result":{"data":[],"nextCursor":null}}).to_string();
            let mut frames = vec![0x80 | OP_TEXT, u8::try_from(response.len()).unwrap()];
            frames.extend_from_slice(response.as_bytes());
            frames.push(0x80 | OP_TEXT);
            c.write_raw(&frames);
            await_finish.recv_timeout(TEST_WAIT).unwrap();
            let marker = br#"{"method":"marker","params":{}}"#;
            let mut remainder = vec![u8::try_from(marker.len()).unwrap()];
            remainder.extend_from_slice(marker);
            c.write_raw(&remainder);
            finished.send(()).unwrap();
        },
        |session| {
            let binding = session.binding();
            assert_eq!(
                session.observe(&binding, TEST_WAIT).unwrap(),
                AdapterReadiness::ReadyIdle,
            );
            let revision = session.state.lock().unwrap().revision;
            assert_eq!(
                session.observe(&binding, TEST_WAIT).unwrap(),
                AdapterReadiness::Unknown,
            );
            finish.send(()).unwrap();
            await_finished.recv_timeout(TEST_WAIT).unwrap();
            assert_eq!(session.state.lock().unwrap().revision, revision);
            assert_activity(session, AdapterReadiness::Unknown, None);
        },
    );
}

#[test]
fn observation_spanning_a_failed_read_cannot_restore_stale_idle() {
    let (older_started, await_older) = mpsc::sync_channel(1);
    let (finish_older, await_finish) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            attest_idle(c, cwd);
            read_thread(c, cwd, "idle");
            let older = rpc(c, "thread/turns/list");
            older_started.send(()).unwrap();
            let newer = rpc(c, "thread/read");
            reply(c, &newer, json!({"thread":thread(cwd,OTHER,"idle")}));
            await_finish.recv_timeout(TEST_WAIT).unwrap();
            reply(c, &older, json!({"data":[],"nextCursor":null}));
        },
        |session| {
            let binding = session.binding();
            assert_eq!(
                session.observe(&binding, TEST_WAIT).unwrap(),
                AdapterReadiness::ReadyIdle,
            );
            std::thread::scope(|scope| {
                let older = scope.spawn(|| session.observe(&binding, TEST_WAIT));
                await_older.recv_timeout(TEST_WAIT).unwrap();
                assert!(session.observe(&binding, TEST_WAIT).is_err());
                finish_older.send(()).unwrap();
                assert_eq!(older.join().unwrap().unwrap(), AdapterReadiness::ReadyIdle);
            });
            assert_activity(session, AdapterReadiness::Unknown, None);
        },
    );
}

#[test]
fn rejected_delivery_discards_idle_observed_during_its_reservation() {
    let (delivery_started, await_delivery) = mpsc::sync_channel(1);
    let (finish_delivery, await_finish) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            let delivery = rpc(c, "thread/read");
            delivery_started.send(()).unwrap();
            attest_idle(c, cwd);
            await_finish.recv_timeout(TEST_WAIT).unwrap();
            reply(
                c,
                &delivery,
                json!({"thread":thread(cwd,THREAD,"notLoaded")}),
            );
            turns(c, false, json!([]));
        },
        |session| {
            let binding = session.binding();
            let revision = std::thread::scope(|scope| {
                let delivery = scope.spawn(|| {
                    session.deliver(
                        TurnRequest::new(&binding, "rejected-delivery").unwrap(),
                        "prompt",
                        TEST_WAIT,
                    )
                });
                await_delivery.recv_timeout(TEST_WAIT).unwrap();
                assert_eq!(
                    session.observe(&binding, TEST_WAIT).unwrap(),
                    AdapterReadiness::Busy,
                );
                let revision = {
                    // The in-flight delivery can briefly own the mutex while
                    // waiting for its RPC. Inspect the display under one guard.
                    let state = session.state.lock().unwrap();
                    assert_eq!(
                        state.display_activity(),
                        InteractiveActivitySnapshot {
                            readiness: AdapterReadiness::Busy,
                            active_work: Some(false),
                        }
                    );
                    state.revision
                };
                finish_delivery.send(()).unwrap();
                assert!(matches!(
                    delivery.join().unwrap(),
                    TurnDeliveryOutcome::Rejected { .. }
                ));
                revision
            });
            assert_eq!(session.state.lock().unwrap().revision, revision);
            assert_activity(session, AdapterReadiness::Unknown, None);
        },
    );
}

#[test]
fn expired_delivery_discards_idle_observed_during_its_reservation() {
    let (delivery_started, await_delivery) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            rpc(c, "thread/read");
            delivery_started.send(()).unwrap();
            attest_idle(c, cwd);
        },
        |session| {
            let binding = session.binding();
            let revision = std::thread::scope(|scope| {
                let delivery = scope.spawn(|| {
                    session.deliver(
                        TurnRequest::new(&binding, "expired-delivery").unwrap(),
                        "prompt",
                        TEST_WAIT / 2,
                    )
                });
                await_delivery.recv_timeout(TEST_WAIT).unwrap();
                assert_eq!(
                    session.observe(&binding, TEST_WAIT).unwrap(),
                    AdapterReadiness::Busy,
                );
                let revision = {
                    // The in-flight delivery can briefly own the mutex while
                    // waiting for its RPC. Inspect the display under one guard.
                    let state = session.state.lock().unwrap();
                    assert_eq!(
                        state.display_activity(),
                        InteractiveActivitySnapshot {
                            readiness: AdapterReadiness::Busy,
                            active_work: Some(false),
                        }
                    );
                    state.revision
                };
                assert!(matches!(
                    delivery.join().unwrap(),
                    TurnDeliveryOutcome::Rejected { .. }
                ));
                revision
            });
            assert_eq!(session.state.lock().unwrap().revision, revision);
            assert_activity(session, AdapterReadiness::Unknown, None);
        },
    );
}

#[test]
fn older_observation_cannot_replace_newer_exited_display() {
    for (status, data, original_readiness) in [
        ("idle", json!([]), AdapterReadiness::ReadyIdle),
        (
            "active",
            json!([exact_turn("one", "inProgress")]),
            AdapterReadiness::Busy,
        ),
    ] {
        let (older_started, await_older) = mpsc::sync_channel(1);
        let (finish_older, await_finish) = mpsc::sync_channel(1);
        run_activity_test(
            move |c, cwd| {
                read_thread(c, cwd, status);
                let older = rpc(c, "thread/turns/list");
                older_started.send(()).unwrap();
                read_thread(c, cwd, "systemError");
                turns(c, false, json!([]));
                await_finish.recv_timeout(TEST_WAIT).unwrap();
                reply(c, &older, json!({"data":data,"nextCursor":null}));
            },
            |session| {
                let binding = session.binding();
                std::thread::scope(|scope| {
                    let older = scope.spawn(|| session.observe(&binding, TEST_WAIT));
                    await_older.recv_timeout(TEST_WAIT).unwrap();
                    assert_eq!(
                        session.observe(&binding, TEST_WAIT).unwrap(),
                        AdapterReadiness::Exited
                    );
                    finish_older.send(()).unwrap();
                    assert_eq!(older.join().unwrap().unwrap(), original_readiness);
                });
                assert_activity(session, AdapterReadiness::Exited, Some(false));
            },
        );
    }
}

#[test]
fn activity_follows_thread_read_submission_order() {
    let (entered, await_entry) = mpsc::channel();
    let (resume, await_resume) = mpsc::channel();
    run_activity_test(
        |c, cwd| {
            attest_idle(c, cwd);
            read_thread(c, cwd, "systemError");
            turns(c, false, json!([]));
        },
        |session| {
            let binding = session.binding();
            *session.before_thread_read.lock().unwrap() = Some(ThreadReadSubmissionGate {
                entered,
                resume: await_resume,
            });
            std::thread::scope(|scope| {
                let paused = scope.spawn(|| session.observe(&binding, TEST_WAIT));
                await_entry.recv_timeout(TEST_WAIT).unwrap();
                assert_eq!(
                    session.observe(&binding, TEST_WAIT).unwrap(),
                    AdapterReadiness::ReadyIdle,
                );
                assert_activity(session, AdapterReadiness::ReadyIdle, Some(false));
                resume.send(()).unwrap();
                assert_eq!(paused.join().unwrap().unwrap(), AdapterReadiness::Exited);
            });
            assert_activity(session, AdapterReadiness::Exited, Some(false));
        },
    );
}

#[test]
fn completed_exited_observation_supersedes_idle_while_newer_read_is_pending() {
    let (exit_started, await_exit) = mpsc::sync_channel(1);
    let (finish_newer, await_finish) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            attest_idle(c, cwd);
            read_thread(c, cwd, "systemError");
            let exiting = rpc(c, "thread/turns/list");
            exit_started.send(()).unwrap();
            let newer = rpc(c, "thread/read");
            reply(c, &exiting, json!({"data":[],"nextCursor":null}));
            await_finish.recv_timeout(TEST_WAIT).unwrap();
            reply(c, &newer, json!({"thread":thread(cwd, THREAD, "idle")}));
            turns(c, false, json!([]));
        },
        |session| {
            let binding = session.binding();
            assert_eq!(
                session.observe(&binding, TEST_WAIT).unwrap(),
                AdapterReadiness::ReadyIdle,
            );
            assert_activity(session, AdapterReadiness::ReadyIdle, Some(false));
            let activity = std::thread::scope(|scope| {
                let exiting = scope.spawn(|| session.observe(&binding, TEST_WAIT));
                await_exit.recv_timeout(TEST_WAIT).unwrap();
                let newer = scope.spawn(|| session.observe(&binding, TEST_WAIT));
                assert_eq!(exiting.join().unwrap().unwrap(), AdapterReadiness::Exited,);
                // Read under the guard because the pending RPC may temporarily hold
                // it and make the public passive snapshot conservatively unknown.
                let activity = session.state.lock().unwrap().display_activity();
                finish_newer.send(()).unwrap();
                assert_eq!(newer.join().unwrap().unwrap(), AdapterReadiness::ReadyIdle);
                activity
            });
            assert_eq!(
                activity,
                InteractiveActivitySnapshot {
                    readiness: AdapterReadiness::Exited,
                    active_work: Some(false),
                },
            );
            assert_activity(session, AdapterReadiness::ReadyIdle, Some(false));
        },
    );
}

#[test]
fn newer_observation_from_a_superseded_revision_clears_terminal_display() {
    let (older_started, await_older) = mpsc::sync_channel(1);
    let (finish_latest, await_finish) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            read_thread(c, cwd, "active");
            turns(c, false, json!([exact_turn("one", "inProgress")]));

            read_thread(c, cwd, "idle");
            let older = rpc(c, "thread/turns/list");
            older_started.send(()).unwrap();

            read_thread(c, cwd, "systemError");
            turns(c, false, json!([]));

            read_thread(c, cwd, "idle");
            let stale = rpc(c, "thread/turns/list");
            reply(
                c,
                &older,
                json!({"data":[exact_turn("one", "completed")],"nextCursor":null}),
            );

            let latest = rpc(c, "thread/read");
            reply(c, &stale, json!({"data":[],"nextCursor":null}));
            await_finish.recv_timeout(TEST_WAIT).unwrap();
            reply(c, &latest, json!({"thread":thread(cwd, THREAD, "idle")}));
            turns(c, false, json!([]));
        },
        |session| {
            let binding = session.binding();
            assert_eq!(
                session.observe(&binding, TEST_WAIT).unwrap(),
                AdapterReadiness::Busy,
            );
            let (terminal, cleared) = std::thread::scope(|scope| {
                let older = scope.spawn(|| session.observe(&binding, TEST_WAIT));
                await_older.recv_timeout(TEST_WAIT).unwrap();
                assert_eq!(
                    session.observe(&binding, TEST_WAIT).unwrap(),
                    AdapterReadiness::Exited,
                );
                let stale = scope.spawn(|| session.observe(&binding, TEST_WAIT));
                assert_eq!(older.join().unwrap().unwrap(), AdapterReadiness::ReadyIdle);

                // Pending reads may briefly hold the lock while polling their RPCs.
                let terminal = session.state.lock().unwrap().display_activity();
                let latest = scope.spawn(|| session.observe(&binding, TEST_WAIT));
                assert_eq!(stale.join().unwrap().unwrap(), AdapterReadiness::Unknown);
                let cleared = session.state.lock().unwrap().display_activity();
                finish_latest.send(()).unwrap();
                assert_eq!(latest.join().unwrap().unwrap(), AdapterReadiness::ReadyIdle);
                (terminal, cleared)
            });
            assert_eq!(
                terminal,
                InteractiveActivitySnapshot {
                    readiness: AdapterReadiness::Exited,
                    active_work: Some(false),
                },
            );
            assert_eq!(
                cleared,
                InteractiveActivitySnapshot {
                    readiness: AdapterReadiness::Unknown,
                    active_work: None,
                },
            );
            assert_activity(session, AdapterReadiness::ReadyIdle, Some(false));
        },
    );
}

#[test]
fn activity_reports_uncertainty_while_exact_status_is_still_buffered() {
    let (publish, await_publish) = mpsc::sync_channel(1);
    let (published, await_publication) = mpsc::sync_channel(1);
    run_activity_test(
        move |c, cwd| {
            attest_idle(c, cwd);
            await_publish.recv_timeout(TEST_WAIT).unwrap();
            let status_event = |thread| {
                json!({"method":"thread/status/changed","params":{"threadId":thread,
                    "status":{"type":"active","activeFlags":[]}}})
                .to_string()
            };
            let foreign = status_event(OTHER);
            let exact = status_event(THREAD);
            let mut messages = vec![foreign.as_str(); 8];
            messages.push(exact.as_str());
            c.send_text_batch(&messages);
            published.send(()).unwrap();
        },
        |session| {
            assert_eq!(
                session.observe(&session.binding(), TEST_WAIT).unwrap(),
                AdapterReadiness::ReadyIdle
            );
            publish.send(()).unwrap();
            await_publication.recv_timeout(TEST_WAIT).unwrap();
            assert_activity(session, AdapterReadiness::Unknown, None);
            assert_activity(session, AdapterReadiness::Unknown, None);
        },
    );
}

fn reply_to_control_preflight(
    c: &mut ServerConn,
    cwd: &Path,
    request: &Value,
    exact_status: Option<&str>,
) {
    if let Some(status) = exact_status {
        reply(c, request, json!({"thread":thread(cwd, THREAD, status)}));
        turns(c, false, json!([]));
    } else {
        reply(c, request, json!({"thread":thread(cwd, OTHER, "idle")}));
    }
}

#[test]
fn contrary_or_failed_interrupt_preflight_invalidates_concurrent_idle_display() {
    for exact_status in [Some("systemError"), None] {
        let (interrupt_started, await_interrupt) = mpsc::sync_channel(1);
        let (finish_interrupt, await_finish) = mpsc::sync_channel(1);
        run_activity_test(
            move |c, cwd| {
                let request = rpc(c, "thread/read");
                interrupt_started.send(()).unwrap();
                attest_idle(c, cwd);
                await_finish.recv_timeout(TEST_WAIT).unwrap();
                reply_to_control_preflight(c, cwd, &request, exact_status);
            },
            |session| {
                let binding = session.binding();
                std::thread::scope(|scope| {
                    let interrupt = scope.spawn(|| session.interrupt(&binding, "one", TEST_WAIT));
                    await_interrupt.recv_timeout(TEST_WAIT).unwrap();
                    assert_eq!(
                        session.observe(&binding, TEST_WAIT).unwrap(),
                        AdapterReadiness::ReadyIdle
                    );
                    finish_interrupt.send(()).unwrap();
                    assert!(matches!(
                        interrupt.join().unwrap(),
                        TurnDeliveryOutcome::Rejected { .. }
                    ));
                });
                assert_activity(session, AdapterReadiness::Unknown, None);
            },
        );
    }
}

#[test]
fn contrary_or_failed_permission_preflight_invalidates_hold_only_display() {
    use ferrohost_contracts::interactive::{PendingPermission, PermissionDecision};

    for exact_status in [Some("notLoaded"), None] {
        let (approval_requested, await_approval) = mpsc::sync_channel(1);
        let (complete_turn, await_completion) = mpsc::sync_channel(1);
        let (turn_completed, await_completed) = mpsc::sync_channel(1);
        run_activity_test(
            move |c, cwd| {
                notice(
                    c,
                    "turn/started",
                    json!({"threadId":THREAD,"turn":exact_turn("one","inProgress")}),
                );
                c.send_text(
                    &json!({"id":7,"method":"item/commandExecution/requestApproval",
                        "params":{"threadId":THREAD,"turnId":"one","itemId":"tool",
                            "availableDecisions":["accept","decline"]}})
                    .to_string(),
                );
                approval_requested.send(()).unwrap();
                await_completion.recv_timeout(TEST_WAIT).unwrap();
                notice(
                    c,
                    "turn/completed",
                    json!({"threadId":THREAD,"turn":exact_turn("one","completed")}),
                );
                turn_completed.send(()).unwrap();
                read_thread(c, cwd, "idle");
                turns(c, false, json!([exact_turn("one", "completed")]));
                let request = rpc(c, "thread/read");
                reply_to_control_preflight(c, cwd, &request, exact_status);
            },
            |session| {
                await_approval.recv_timeout(TEST_WAIT).unwrap();
                let pending = session.pending_permissions();
                let [permission] = pending.as_slice() else {
                    panic!("expected one pending approval for the active turn");
                };
                let request = &permission.request;
                let response = PendingPermission::new(request.clone())
                    .unwrap()
                    .decide(request, PermissionDecision::Deny)
                    .unwrap();

                complete_turn.send(()).unwrap();
                await_completed.recv_timeout(TEST_WAIT).unwrap();
                assert_eq!(session.active_turn_id(), None);
                assert_eq!(
                    session.observe(&session.binding(), TEST_WAIT).unwrap(),
                    AdapterReadiness::Busy,
                );
                assert_activity(session, AdapterReadiness::Busy, Some(false));

                let result = session.respond_with_disposition(response, TEST_WAIT);
                assert!(matches!(
                    result.outcome,
                    TurnDeliveryOutcome::Rejected { .. }
                ));
                assert_eq!(
                    result.write_disposition,
                    PermissionWriteDisposition::ProvedZeroBytesWritten
                );
                assert_activity(session, AdapterReadiness::Unknown, None);
            },
        );
    }
}
