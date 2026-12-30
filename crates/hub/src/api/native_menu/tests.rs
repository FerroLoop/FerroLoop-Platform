use super::*;
use fl_host_proto::{
    ExtensionLimits, ExtensionRequest, ExtensionResponse, HostConfig, HostInstance, HostListener,
    HostRequest, HostResponse, SessionEpoch, SessionId, StreamId,
};

fn stream() -> StreamId {
    StreamId {
        host: HostInstance::new([1; 16]),
        session: SessionId::new("Ada.codex").unwrap(),
        epoch: SessionEpoch(7),
    }
}

fn revision() -> RenderedInputRevision {
    RenderedInputRevision {
        stream: stream(),
        generation: 2,
        output_seq: 3,
        input_seq: 4,
        rows: 24,
        cols: 80,
    }
}

fn target() -> Target {
    Target {
        id: "codex:ada".into(),
        generation: lifecycle::next_hydration_generation(),
        stream: stream(),
        assignment: "assignment".into(),
        project: "lab".into(),
        role: "assistant".into(),
        native: None,
    }
}

#[test]
fn views_are_single_use_bound_to_actor_assignment_generation_stream_and_hub() {
    let views = Views::default();
    let target = target();
    let fresh = || views.create(&target, "operator", revision()).unwrap();
    let old = fresh();
    let current = fresh();
    assert!(views.consume(&target, "operator", old).is_err());
    assert!(views.consume(&target, "peer", current).is_err());
    assert!(
        Views::default()
            .consume(&target, "operator", current)
            .is_err()
    );
    let mut other = target.clone();
    other.stream.epoch.0 += 1;
    assert!(views.consume(&other, "operator", current).is_err());
    other = target.clone();
    other.generation = lifecycle::next_hydration_generation();
    assert!(views.consume(&other, "operator", current).is_err());
    other = target.clone();
    other.assignment.push('X');
    assert!(views.consume(&other, "operator", current).is_err());
    assert_eq!(
        views
            .consume(&target, "operator", current)
            .unwrap()
            .revision,
        revision()
    );
    assert!(views.consume(&target, "operator", current).is_err());
    let expired = fresh();
    views.0.lock().unwrap().get_mut(&target.id).unwrap().expires = Instant::now();
    assert!(views.consume(&target, "operator", expired).is_err());
}

#[test]
fn exact_key_set_excludes_text_and_persistent_permission_decisions() {
    for (name, bytes) in [
        ("confirm", &b"\r"[..]),
        ("cancel", b"\x1b"),
        ("up", b"\x1b[A"),
        ("down", b"\x1b[B"),
    ] {
        let action: Action = serde_json::from_value(json!(name)).unwrap();
        assert_eq!(action.bytes(), bytes);
    }
    for name in [
        "approve",
        "always",
        "allow_session",
        "paste",
        "enter",
        "y",
        "",
    ] {
        assert!(serde_json::from_value::<Action>(json!(name)).is_err());
    }
}

#[tokio::test]
async fn private_host_conditionally_writes_once_or_holds_on_lost_reply_and_stale_input() {
    use std::os::unix::fs::PermissionsExt;
    for scenario in ["written", "lost", "stale", "raced", "foreign", "expired"] {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("menu.sock");
        let endpoint = HostEndpoint::unix(&path).unwrap();
        let mut listener = HostListener::bind(HostConfig::new(endpoint.clone()))
            .await
            .unwrap();
        let _fixture = fl_host_proto::register_hub_test_host_fixture(&path).unwrap();
        let server = tokio::spawn(async move {
            let mut conn = listener.accept().await.unwrap();
            let (mut claims, mut writes, mut owners) = (0, 0, 0);
            while let Ok(HostRequest::Extended { id, request }) = conn.recv().await {
                let response = match request {
                    ExtensionRequest::Capabilities => ExtensionResponse::Capabilities {
                        host: stream().host,
                        features: fl_host_proto::WRITABLE_SESSION_OWNER_FEATURE
                            | fl_host_proto::CONDITIONAL_PTY_INPUT_FEATURE,
                        limits: ExtensionLimits::default(),
                    },
                    ExtensionRequest::CheckWritableSessionOwner {
                        stream: got,
                        hosted_id,
                    } => {
                        owners += 1;
                        assert_eq!(got, stream());
                        assert_eq!(hosted_id, "codex:ada");
                        ExtensionResponse::SessionOwner {
                            matches: scenario != "foreign" || owners == 1,
                        }
                    }
                    ExtensionRequest::CaptureRenderedForInput { stream: got } => {
                        assert_eq!(got, stream());
                        ExtensionResponse::RenderedInputCapture {
                            screen: RenderedScreen {
                                schema: 1,
                                stream: got,
                                contents: "native menu".into(),
                                cursor_row: 0,
                                cursor_col: 0,
                                rows: 24,
                                cols: 80,
                                generation: 2,
                                output_seq: 3,
                                output_bytes: 11,
                            },
                            dim_suffix_line: None,
                            input_seq: if scenario == "stale" { 5 } else { 4 },
                        }
                    }
                    ExtensionRequest::ClaimController { stream: got } => {
                        assert_eq!(got, stream());
                        claims += 1;
                        ExtensionResponse::Controller {
                            lease: fl_host_proto::ControllerLease(38),
                            acked: 0,
                            latest: 3,
                        }
                    }
                    ExtensionRequest::WriteIfRendered {
                        expected,
                        lease,
                        bytes,
                    } => {
                        assert_eq!(expected, revision());
                        assert_eq!(lease.0, 38);
                        assert_eq!(serde_json::to_value(bytes).unwrap(), json!("DQ=="));
                        writes += 1;
                        if scenario == "lost" {
                            break;
                        }
                        let outcome = if scenario == "raced" {
                            SendOutcome::NotWritten {
                                reason: fl_host_proto::SendBlock::StaleScreen,
                            }
                        } else {
                            SendOutcome::Written
                        };
                        ExtensionResponse::Input { outcome }
                    }
                    other => panic!("unexpected operation {other:?}"),
                };
                conn.respond(&HostResponse::Extended { id, response })
                    .await
                    .unwrap();
            }
            (claims, writes)
        });
        let target = target();
        let input = Input {
            revision: revision(),
            expires: if scenario == "expired" {
                Instant::now()
            } else {
                Instant::now() + TTL
            },
        };
        let result = exchange(&endpoint, &target, Some((input, Action::Confirm))).await;
        let counts = server.await.unwrap();
        match scenario {
            "foreign" | "expired" | "stale" => {
                assert!(matches!(result, Err(Failure::Changed)));
                assert_eq!(counts.1, 0);
            }
            _ => {
                assert_eq!(counts, (1, 1));
                let Ok(Reply::Outcome(value)) = result else {
                    panic!()
                };
                assert_eq!(
                    value,
                    match scenario {
                        "lost" => "uncertain",
                        "raced" => "not_written",
                        _ => "written",
                    }
                );
            }
        }
    }
}
