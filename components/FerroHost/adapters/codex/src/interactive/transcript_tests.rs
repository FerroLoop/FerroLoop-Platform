use super::*;

fn user_echo(c: &mut ServerConn, item: &str, client: &Value, text: &str) {
    notice(
        c,
        "item/completed",
        json!({"threadId":THREAD,"turnId":"one","item":{
        "id":item,"type":"userMessage","clientId":client,
        "content":[{"type":"text","text":text}]}}),
    );
}

fn answer(c: &mut ServerConn) {
    notice(
        c,
        "item/completed",
        json!({"threadId":THREAD,"turnId":"one","item":{
        "id":"answer","type":"agentMessage","text":"answer"}}),
    );
}

fn assert_local_prompt(view: &InteractiveTranscriptSnapshot) {
    assert_eq!(view.entries.len(), 2, "{view:?}");
    let prompt = &view.entries[0];
    assert_eq!(prompt.role, InteractiveTranscriptRole::User);
    assert_eq!(prompt.content, "local input");
    assert_eq!(prompt.turn_id.as_deref(), Some("one"));
    assert_eq!(prompt.client_request_id.as_deref(), Some("local-request"));
    assert!(prompt.entry_key.is_some());
    assert!(!prompt.streaming);
    assert_eq!(view.entries[1].role, InteractiveTranscriptRole::Assistant);
    assert_eq!(view.entries[1].content, "answer");
    assert_ne!(prompt.entry_key, view.entries[1].entry_key);
}

#[test]
fn accepted_operator_transcript_precedes_buffered_answer_with_or_without_echo() {
    for (echo, extra) in [(false, false), (true, false), (true, true)] {
        let (tmp, factory, listener) = fixture();
        let cwd = tmp.path().to_owned();
        let (publish, await_publish) = mpsc::sync_channel(1);
        let (published, await_published) = mpsc::sync_channel(1);
        let server = serve(Box::new(listener), move |c| {
            boot(c, &cwd);
            read_thread(c, &cwd, "idle");
            turns(c, false, json!([]));
            let start = rpc(c, "turn/start");
            let client = &start["params"]["clientUserMessageId"];
            assert!(client.is_string(), "{start}");
            assert_ne!(client.as_str(), Some("local-request"));
            if echo {
                user_echo(c, "input", client, "local input");
            }
            answer(c);
            reply(c, &start, json!({"turn":exact_turn("one","inProgress")}));
            await_publish.recv_timeout(TEST_WAIT).unwrap();
            if echo {
                user_echo(c, "input", client, "local input");
                if extra {
                    user_echo(c, "extra", client, "local input");
                } else {
                    user_echo(c, "input", client, "UNVERIFIED_CHANGED_TEXT");
                }
            } else {
                user_echo(c, "input", &json!("unrelated-client"), "local input");
            }
            published.send(()).unwrap();
            assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
        });
        let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
        let binding = session.binding();
        let request = || TurnRequest::new(&binding, "local-request").unwrap();
        assert!(matches!(
            session.deliver(request(), "local input", TEST_WAIT),
            TurnDeliveryOutcome::Accepted { .. }
        ));
        let view = session.transcript_snapshot();
        assert_local_prompt(&view);
        assert_eq!(
            view.availability,
            InteractiveTranscriptAvailability::Available
        );
        assert!(matches!(
            session.reconcile(request(), TEST_WAIT),
            TurnDeliveryOutcome::Accepted { .. }
        ));
        assert_eq!(session.transcript_snapshot(), view);

        publish.send(()).unwrap();
        await_published.recv_timeout(TEST_WAIT).unwrap();
        let deadline = Instant::now() + TEST_WAIT;
        loop {
            let with_unverified = session.transcript_snapshot();
            assert_eq!(with_unverified.entries, view.entries);
            if with_unverified.availability == InteractiveTranscriptAvailability::Partial {
                break;
            }
            assert!(Instant::now() < deadline, "{with_unverified:?}");
            std::thread::yield_now();
        }
        session.close_session(TEST_WAIT).unwrap();
        server.join().unwrap();
    }
}

#[test]
fn pending_operator_transcript_waits_for_exact_acceptance_or_rejection() {
    for accepted in [true, false] {
        let (tmp, factory, listener) = fixture();
        let cwd = tmp.path().to_owned();
        let (echoed, await_echoed) = mpsc::sync_channel(1);
        let (acknowledge, await_acknowledge) = mpsc::sync_channel(1);
        let server = serve(Box::new(listener), move |c| {
            boot(c, &cwd);
            read_thread(c, &cwd, "idle");
            turns(c, false, json!([]));
            let start = rpc(c, "turn/start");
            user_echo(
                c,
                "input",
                &start["params"]["clientUserMessageId"],
                "local input",
            );
            if accepted {
                answer(c);
            }
            echoed.send(()).unwrap();
            await_acknowledge.recv_timeout(TEST_WAIT).unwrap();
            if accepted {
                reply(c, &start, json!({"turn":exact_turn("one","inProgress")}));
            } else {
                c.send_text(
                    &json!({"id":start["id"],"error":{"code":-32601,"message":"missing"}})
                        .to_string(),
                );
            }
            assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
        });
        let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
        let binding = session.binding();
        let request = || TurnRequest::new(&binding, "local-request").unwrap();
        assert!(matches!(
            session.deliver(request(), "local input", Duration::from_millis(180)),
            TurnDeliveryOutcome::OutcomeUnknown { .. }
        ));
        await_echoed.recv_timeout(TEST_WAIT).unwrap();
        let pending = session.transcript_snapshot();
        assert_eq!(
            pending.availability,
            InteractiveTranscriptAvailability::Partial
        );
        assert!(
            pending
                .entries
                .iter()
                .all(|row| row.role == InteractiveTranscriptRole::Assistant)
        );
        acknowledge.send(()).unwrap();
        let outcome = session.reconcile(request(), TEST_WAIT);
        let view = session.transcript_snapshot();
        if accepted {
            assert!(matches!(outcome, TurnDeliveryOutcome::Accepted { .. }));
            assert_local_prompt(&view);
            assert_eq!(
                view.availability,
                InteractiveTranscriptAvailability::Available
            );
        } else {
            assert!(matches!(outcome, TurnDeliveryOutcome::Rejected { .. }));
            assert!(view.entries.is_empty());
            assert_eq!(
                view.availability,
                InteractiveTranscriptAvailability::Partial
            );
        }
        session.close_session(TEST_WAIT).unwrap();
        server.join().unwrap();
    }
}

#[test]
fn pending_operator_without_echo_reports_the_exact_delivery_uncertainty() {
    for (accepted, rejected) in [(true, false), (false, true), (false, false)] {
        let (tmp, factory, listener) = fixture();
        let cwd = tmp.path().to_owned();
        let (acknowledge, await_acknowledge) = mpsc::sync_channel(1);
        let server = serve(Box::new(listener), move |c| {
            boot(c, &cwd);
            read_thread(c, &cwd, "idle");
            turns(c, false, json!([]));
            let start = rpc(c, "turn/start");
            if !rejected {
                answer(c);
            }
            await_acknowledge.recv_timeout(TEST_WAIT).unwrap();
            if accepted {
                reply(c, &start, json!({"turn":exact_turn("one","inProgress")}));
            } else if rejected {
                c.send_text(
                    &json!({"id":start["id"],"error":{"code":-32601,"message":"missing"}})
                        .to_string(),
                );
            } else {
                reply(
                    c,
                    &start,
                    json!({"threadId":OTHER,"turn":exact_turn("one","inProgress")}),
                );
            }
            assert_eq!(c.read_client_frame().unwrap().opcode, OP_CLOSE);
        });
        let session = factory.launch(&launch_request(&tmp), TEST_WAIT).unwrap();
        let binding = session.binding();
        let request = || TurnRequest::new(&binding, "local-request").unwrap();
        let initial = session.transcript_snapshot();
        assert!(matches!(
            session.deliver(request(), "local input", Duration::from_millis(180)),
            TurnDeliveryOutcome::OutcomeUnknown { .. }
        ));
        let pending = session.transcript_snapshot();
        assert_eq!(
            pending.availability,
            InteractiveTranscriptAvailability::Partial
        );
        assert!(pending.revision > initial.revision);
        assert_eq!(pending.entries.len(), usize::from(!rejected));
        assert!(
            pending
                .entries
                .iter()
                .all(|row| row.role == InteractiveTranscriptRole::Assistant)
        );

        acknowledge.send(()).unwrap();
        let outcome = session.reconcile(request(), TEST_WAIT);
        let resolved = session.transcript_snapshot();
        assert!(resolved.revision > pending.revision);
        if accepted {
            assert!(matches!(outcome, TurnDeliveryOutcome::Accepted { .. }));
            assert_local_prompt(&resolved);
            assert_eq!(
                resolved.availability,
                InteractiveTranscriptAvailability::Available
            );
        } else if rejected {
            assert!(matches!(outcome, TurnDeliveryOutcome::Rejected { .. }));
            assert!(resolved.entries.is_empty());
            assert_eq!(
                resolved.availability,
                InteractiveTranscriptAvailability::Available
            );
        } else {
            assert!(matches!(
                outcome,
                TurnDeliveryOutcome::OutcomeUnknown { .. }
            ));
            assert_eq!(resolved.entries, pending.entries);
            assert_eq!(
                resolved.availability,
                InteractiveTranscriptAvailability::Partial
            );
        }
        session.close_session(TEST_WAIT).unwrap();
        server.join().unwrap();
    }
}
