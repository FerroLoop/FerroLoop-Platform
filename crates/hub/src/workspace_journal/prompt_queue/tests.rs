use crate::{HubServerConfig, HubState, QueuedDeliveryState};
use tempfile::TempDir;

fn hub(dir: &TempDir) -> HubState {
    crate::tests::private_workspace(dir);
    HubState::new(HubServerConfig {
        store_path: dir.path().join("state.redb"),
        home_override: Some(dir.path().to_owned()),
        ..Default::default()
    })
}

fn enqueue(hub: &HubState, key: &str, body: &str) -> String {
    hub.enqueue_session_prompt(
        key,
        Some("ada".into()),
        body.into(),
        body.into(),
        "owner".into(),
        vec![],
    )
    .0
    .id
}

#[test]
fn restart_preserves_fifo_edits_and_cancellation_without_recreating_authority() {
    let dir = TempDir::new().unwrap();
    let state = hub(&dir);
    let first = enqueue(&state, "native", "one");
    let second = enqueue(&state, "legacy", "two");
    let removed = enqueue(&state, "native", "three");
    state
        .update_queued_prompt("native", &first, "edited".into())
        .ok()
        .flatten()
        .unwrap();
    state.remove_queued_prompt("native", &removed).unwrap();
    drop(state);
    let restarted = hub(&dir);
    let view = restarted.codex_queue_view("native", "legacy");
    assert_eq!(view.queue.len(), 2);
    assert_eq!((&view.queue[0].id, &view.queue[1].id), (&first, &second));
    assert_eq!(view.queue[0].effective_body, "edited");
    for item in &view.queue {
        assert!(!item.admitted_current);
        assert_eq!(item.delivery_state, QueuedDeliveryState::Refused);
        assert!(item.retained_as_draft);
        assert!(
            item.codex_registration.is_none()
                && item.claude_binding.is_none()
                && item.antigravity_target.is_none()
        );
        for automatic in [false, true] {
            assert!(
                restarted
                    .claim_queued_for_dispatch(
                        &item.session_id,
                        &item.session_id,
                        &item.id,
                        automatic
                    )
                    .is_none()
            );
        }
    }
    restarted.remove_queued_prompt("native", &first).unwrap();
    drop(restarted);
    let twice = hub(&dir);
    assert!(twice.session_queue("native").is_empty());
    assert_eq!(twice.session_queue("legacy").len(), 1);
}

#[test]
fn interrupted_claim_is_unconfirmed_and_never_replayed_after_restart() {
    let dir = TempDir::new().unwrap();
    let state = hub(&dir);
    let id = enqueue(&state, "native", "only once");
    // Simulate abrupt exit after the claim and before any completion or unwind.
    state
        .claim_queued_prompt_aliases("native", "native", &id)
        .unwrap();
    drop(state);
    let restarted = hub(&dir);
    let queue = restarted.session_queue("native");
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].delivery_state, QueuedDeliveryState::Unconfirmed);
    assert!(restarted.session_in_flight_unconfirmed("native"));
    assert!(
        restarted
            .claim_queued_for_dispatch("native", "native", &id, false)
            .is_none()
    );
    restarted.remove_queued_prompt("native", &id).unwrap();
    drop(restarted);
    assert!(hub(&dir).session_queue("native").is_empty());
}

#[test]
fn successful_settlement_does_not_resurrect_on_restart() {
    let dir = TempDir::new().unwrap();
    let state = hub(&dir);
    let id = enqueue(&state, "native", "done");
    let (_, claim) = state
        .claim_queued_for_dispatch("native", "native", &id, true)
        .unwrap();
    state.finish_queued_prompt("native", &id, Ok(()));
    claim.finish();
    drop(state);
    assert!(hub(&dir).session_queue("native").is_empty());
}

#[test]
fn unavailable_queue_never_accepts_new_work_or_dispatches() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("state.fls.operator-queue"), b"occupied").unwrap();
    let state = hub(&dir);
    assert!(
        state
            .try_enqueue_session_prompt(
                "native",
                None,
                "one".into(),
                "one".into(),
                "owner".into(),
                vec![]
            )
            .is_none()
    );
    assert!(state.session_queue("native").is_empty());
}

fn input(vendor: &str) -> crate::DirectPromptInput {
    crate::DirectPromptInput {
        queue_target: None,
        claude_terminal: vendor == "claude",
        claude_binding: None,
        intended_vendor: Some(vendor.into()),
        empty_id_placeholder: false,
        pinned_native_session: false,
        intended_codex_thread_id: None,
        codex_registration: None,
        persona: Some("ada".into()),
        prompt: "review me".into(),
        effective_body: "review me".into(),
        by: "owner".into(),
        attachments: vec![crate::SavedPromptAttachment {
            name: "review.txt".into(),
            path: "/fixture/review.txt".into(),
            url: "/attachments/review.txt".into(),
            media_type: "text/plain".into(),
        }],
    }
}

#[test]
fn busy_admission_returns_a_held_draft_with_its_exact_native_id_and_original_alias() {
    for vendor in ["codex", "claude", "antigravity"] {
        let dir = TempDir::new().unwrap();
        let state = hub(&dir);
        let alias = format!("{vendor}:ada");
        let id = match state.admit_direct_prompt("original", &alias, false, true, input(vendor)) {
            crate::DirectPromptDecision::Queued(row, _) => row.id,
            _ => panic!("busy submission must queue"),
        };
        drop(state);
        let state = hub(&dir);
        let row = state.session_queue("original").pop().unwrap();
        assert_eq!(row.id, id);
        assert_eq!(row.session_id, "original");
        assert_eq!(row.intended_vendor.as_deref(), Some(vendor));
        assert_eq!(row.attachments[0].name, "review.txt");
        assert_eq!(row.refusal_reason.as_deref(), Some("hub_restarted"));
        assert!(matches!(
            state.admit_direct_prompt("replacement", &alias, false, false, input(vendor)),
            crate::DirectPromptDecision::FencedAlias(key) if key == "original"
        ));
        assert!(state.session_queue("replacement").is_empty());
        assert!(state.remove_queued_prompt("original", &id).is_some());
    }
}

#[test]
fn failed_claim_or_settlement_keeps_the_previous_snapshot_without_replay() {
    for before_transport in [true, false] {
        let dir = TempDir::new().unwrap();
        let state = hub(&dir);
        let id = enqueue(&state, "native", "one");
        let journal = dir.path().join("state.fls.operator-queue");
        let disrupt = || std::fs::create_dir(journal.join("write.tmp")).unwrap();
        if before_transport {
            disrupt();
            assert!(
                state
                    .claim_queued_for_dispatch("native", "native", &id, true)
                    .is_none()
            );
            assert_eq!(
                state.session_queue("native")[0].delivery_state,
                QueuedDeliveryState::Pending
            );
        } else {
            let (_, claim) = state
                .claim_queued_for_dispatch("native", "native", &id, true)
                .unwrap();
            disrupt();
            let rows = state.finish_queued_prompt("native", &id, Ok(()));
            claim.finish();
            assert_eq!(rows[0].delivery_state, QueuedDeliveryState::Unconfirmed);
        }
        assert!(!state.queue_available());
        assert!(state.remove_queued_prompt("native", &id).is_none());
        drop(state);
        std::fs::remove_dir(journal.join("write.tmp")).unwrap();
        let restarted = hub(&dir);
        assert_eq!(
            restarted.session_queue("native")[0].delivery_state,
            if before_transport {
                QueuedDeliveryState::Refused
            } else {
                QueuedDeliveryState::Unconfirmed
            }
        );
        assert!(
            restarted
                .claim_queued_for_dispatch("native", "native", &id, false)
                .is_none()
        );
    }
}

#[test]
fn competing_writer_or_duplicate_image_cannot_replace_accepted_work() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let state = hub(&dir);
    let stale = hub(&dir);
    let id = enqueue(&state, "native", "one");
    let queue = dir.path().join("state.fls.operator-queue/queue.json");
    assert_eq!(
        std::fs::metadata(&queue).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let original = std::fs::read(&queue).unwrap();
    assert!(
        stale
            .try_enqueue_session_prompt(
                "other",
                None,
                "two".into(),
                "two".into(),
                "owner".into(),
                vec![]
            )
            .is_none()
    );
    assert!(!hub(&dir).queue_available());
    assert_eq!(std::fs::read(&queue).unwrap(), original);
    drop(state);
    let mut image: serde_json::Value = serde_json::from_slice(&original).unwrap();
    let mut duplicate = image["rows"][0].clone();
    assert_eq!(duplicate["item"]["id"], id);
    duplicate["seq"] = 2.into();
    image["next_seq"] = 2.into();
    image["rows"].as_array_mut().unwrap().push(duplicate);
    std::fs::write(&queue, serde_json::to_vec(&image).unwrap()).unwrap();
    let invalid = hub(&dir);
    assert!(!invalid.queue_available());
    assert!(invalid.session_queue("native").is_empty());
}

#[test]
fn stale_and_failed_recovery_never_publish_an_empty_queue() {
    use crate::{HttpRequest, handle_http_request};
    let dir = TempDir::new().unwrap();
    let new_hub = || crate::tests::test_hub_state_at(&dir, dir.path(), dir.path());
    let active = new_hub();
    let stale = new_hub();
    enqueue(&active, "native", "one");
    let unavailable = new_hub();
    let logs = dir
        .path()
        .join(".gemini/antigravity-cli/brain/native/.system_generated/logs");
    std::fs::create_dir_all(&logs).unwrap();
    std::fs::write(logs.join("transcript.jsonl"), concat!(
        r#"{"step_index":0,"type":"USER_INPUT","content":"hello","created_at":"2026-10-27T16:00:00Z"}"#,
        "\n",
    )).unwrap();
    for state in [&stale, &unavailable] {
        let get = |path: &str| {
            handle_http_request(
                state,
                &HttpRequest::new("GET", path)
                    .with_header("Authorization", "Bearer owner-tok-secret"),
            )
        };
        assert_eq!(get("/api/v1/sessions/native/queue").status, 503);
        assert_eq!(get("/api/v1/doctor/prompt-queue").status, 503);
        for (session, expected) in [("native", 200), ("missing", 503)] {
            let response = get(&format!("/api/v1/sessions/{session}/transcript"));
            let body = response.json_value().unwrap();
            assert_eq!(response.status, expected, "{body}");
            for field in ["queue", "queue_epoch", "in_flight_unconfirmed", "is_busy"] {
                assert!(body.get(field).is_none(), "{field}: {body}");
            }
        }
    }
}

#[test]
fn failed_clear_sync_and_rollback_preserve_evidence_and_block_restart() {
    use super::super::{FAIL_RENAME_FROM, FAIL_SYNC_AFTER};
    use super::RETIRING_CLEAR;

    let dir = TempDir::new().unwrap();
    let state = hub(&dir);
    let id = enqueue(&state, "native", "keep me");
    FAIL_SYNC_AFTER.set(Some(RETIRING_CLEAR));
    FAIL_RENAME_FROM.set(Some(RETIRING_CLEAR));
    assert!(!state.clear_session_prompt_queue_entries(&["native"].into(), true));
    assert!(FAIL_SYNC_AFTER.get().is_none());
    assert!(FAIL_RENAME_FROM.get().is_none());
    assert!(!state.queue_available());
    drop(state);

    let restarted = hub(&dir);
    assert!(!restarted.queue_available());
    assert!(
        restarted
            .try_enqueue_session_prompt(
                "other",
                None,
                "two".into(),
                "two".into(),
                "owner".into(),
                vec![]
            )
            .is_none()
    );
    drop(restarted);
    let journal = dir.path().join("state.fls.operator-queue");
    let evidence = journal.join("retiring-clear.json");
    let image: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&evidence).unwrap()).unwrap();
    assert_eq!(image["rows"][0]["item"]["id"], id);
    // An operator can explicitly select the old image after reconciliation.
    std::fs::rename(evidence, journal.join("before-clear.json")).unwrap();
    let recovered = hub(&dir);
    assert!(recovered.queue_available());
    let row = recovered.session_queue("native").pop().unwrap();
    assert_eq!(row.id, id);
    assert!(row.retained_as_draft);
    assert!(
        recovered
            .claim_queued_for_dispatch("native", "native", &id, true)
            .is_none()
    );
}

#[test]
fn interrupted_cleanup_never_rolls_back_a_committed_clear() {
    use super::super::FAIL_REMOVE;
    use super::RETIRING_CLEAR;

    let dir = TempDir::new().unwrap();
    let state = hub(&dir);
    enqueue(&state, "native", "discard me");
    FAIL_REMOVE.set(Some(RETIRING_CLEAR));
    assert!(state.clear_session_prompt_queue_entries(&["native"].into(), true));
    assert!(FAIL_REMOVE.get().is_none());
    assert!(!state.queue_available());
    assert!(state.session_queue("native").is_empty());
    drop(state);

    let restarted = hub(&dir);
    assert!(!restarted.queue_available());
    drop(restarted);
    let journal = dir.path().join("state.fls.operator-queue");
    // Completing the interrupted cleanup must leave the committed image intact.
    std::fs::remove_file(journal.join("retiring-clear.json")).unwrap();
    let recovered = hub(&dir);
    assert!(recovered.queue_available());
    assert!(recovered.session_queue("native").is_empty());
    let id = enqueue(&recovered, "native", "new work");
    drop(recovered);
    let rows = hub(&dir).session_queue("native");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, id);
}

#[test]
fn clear_publication_sync_failure_recovers_aliases_before_a_new_write() {
    use super::super::FAIL_SYNC_AFTER;
    use super::{BEFORE_CLEAR, FILE, RETIRING_CLEAR};

    for fault in [Some(BEFORE_CLEAR), Some(FILE), Some(RETIRING_CLEAR), None] {
        let fail = fault.is_some();
        let dir = TempDir::new().unwrap();
        let state = hub(&dir);
        let keys = ["native", "alias"];
        let ids = keys.map(|key| enqueue(&state, key, key));
        let sent = enqueue(&state, "other", "in flight");
        state
            .claim_queued_prompt_aliases("other", "other", &sent)
            .unwrap();
        FAIL_SYNC_AFTER.set(fault);
        assert_eq!(
            state.clear_session_prompt_queue_entries(&keys.into(), true),
            !fail
        );
        assert!(FAIL_SYNC_AFTER.get().is_none());
        assert_eq!(state.queue_available(), !fail);
        drop(state);
        if fault == Some(RETIRING_CLEAR) {
            // Even an interrupted recovery must leave the old image readable.
            FAIL_SYNC_AFTER.set(Some(FILE));
            assert!(!hub(&dir).queue_available());
            assert!(FAIL_SYNC_AFTER.get().is_none());
        }
        let recovered = hub(&dir);
        assert!(recovered.queue_available());
        for (key, id) in keys.into_iter().zip(&ids) {
            let items = recovered.session_queue(key);
            assert_eq!(items.len(), usize::from(fail));
            if fail {
                assert_eq!(&items[0].id, id);
                assert!(items[0].retained_as_draft);
                for automatic in [false, true] {
                    assert!(
                        recovered
                            .claim_queued_for_dispatch(key, key, id, automatic)
                            .is_none()
                    );
                }
                recovered.remove_queued_prompt(key, id).unwrap();
            }
        }
        drop(recovered);
        let twice = hub(&dir);
        assert!(twice.queue_available());
        assert!(keys.iter().all(|key| twice.session_queue(key).is_empty()));
        assert_eq!(
            twice.session_queue("other")[0].delivery_state,
            QueuedDeliveryState::Unconfirmed
        );
    }
}
