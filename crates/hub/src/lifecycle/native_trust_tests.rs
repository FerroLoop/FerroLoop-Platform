//! The approval menu is reviewed in the adapter. Here verify the actual Host
//! request retains its input revision if the screen or user input changes.
use super::confirm_startup_workspace_trust;
use fl_host_proto::{
    ControllerLease, ExtensionLimits, ExtensionRequest, ExtensionResponse, HostConfig,
    HostEndpoint, HostInstance, HostListener, HostRequest, HostResponse, RenderedScreen, SendBlock,
    SendOutcome, SessionEpoch, SessionId, StreamId,
};
use std::os::unix::fs::PermissionsExt;

#[tokio::test]
async fn native_workspace_trust_is_conditional_and_never_replayed() {
    for case in ["unsupported", "late_input", "lost_reply", "stale"] {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("trust.sock");
        let endpoint = HostEndpoint::unix(&path).unwrap();
        let mut listener = HostListener::bind(HostConfig::new(endpoint.clone()))
            .await
            .unwrap();
        let _fixture = fl_host_proto::register_hub_test_host_fixture(&path).unwrap();
        let stream = StreamId {
            host: HostInstance::new([1; 16]),
            session: SessionId::new("Ada.antigravity").unwrap(),
            epoch: SessionEpoch(1),
        };
        let captured = stream.clone();
        let server = tokio::spawn(async move {
            let mut conn = listener.accept().await.unwrap();
            let (mut captures, mut writes) = (0, 0);
            while let Ok(HostRequest::Extended { id, request }) = conn.recv().await {
                let response = match request {
                    ExtensionRequest::Capabilities => ExtensionResponse::Capabilities {
                        host: captured.host.clone(),
                        limits: ExtensionLimits::default(),
                        features: fl_host_proto::SESSION_OWNER_FEATURE
                            | fl_host_proto::RENDERED_PTY_FEATURE
                            | if case == "unsupported" {
                                0
                            } else {
                                fl_host_proto::CONDITIONAL_PTY_INPUT_FEATURE
                            },
                    },
                    ExtensionRequest::CheckSessionOwner { stream, hosted_id } => {
                        assert_eq!(stream, captured);
                        assert_eq!(hosted_id, "antigravity:ada");
                        ExtensionResponse::SessionOwner { matches: true }
                    }
                    ExtensionRequest::CaptureRenderedForInput { stream } => {
                        captures += 1;
                        assert_eq!(stream, captured);
                        let contents=concat!("Accessing workspace:\n\n/work/ada\n\n",
                            "Do you trust the contents of this project?\n\n",
                            "Antigravity CLI requires permission to read, edit, and execute files here.\n\n",
                            "> Yes, I trust this folder\n  No, exit\n\n↑/↓ Navigate · enter Confirm\n",
                            "accept-edits · Gemini Carbon · low\n").to_string();
                        ExtensionResponse::RenderedInputCapture {
                            screen: RenderedScreen {
                                schema: 1,
                                stream,
                                output_bytes: contents.len() as u64,
                                contents,
                                cursor_row: 0,
                                cursor_col: 0,
                                rows: 24,
                                cols: 80,
                                generation: 2,
                                output_seq: 3,
                            },
                            dim_suffix_line: None,
                            input_seq: if case == "late_input" && captures > 1 {
                                6
                            } else {
                                5
                            },
                        }
                    }
                    ExtensionRequest::ClaimController { stream } => {
                        assert_eq!(stream, captured);
                        ExtensionResponse::Controller {
                            lease: ControllerLease(5),
                            acked: 0,
                            latest: 3,
                        }
                    }
                    ExtensionRequest::WriteIfRendered {
                        expected,
                        lease,
                        bytes,
                    } => {
                        assert_eq!(expected.stream, captured);
                        assert_eq!(
                            (lease.0, expected.input_seq, expected.output_seq),
                            (5, 5, 3)
                        );
                        assert_eq!(serde_json::to_value(bytes).unwrap(), "DQ==");
                        writes += 1;
                        if case == "lost_reply" {
                            break;
                        }
                        ExtensionResponse::Input {
                            outcome: SendOutcome::NotWritten {
                                reason: SendBlock::StaleScreen,
                            },
                        }
                    }
                    other => panic!("unexpected trust operation {other:?}"),
                };
                conn.respond(&HostResponse::Extended { id, response })
                    .await
                    .unwrap();
            }
            (captures, writes)
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            confirm_startup_workspace_trust(&endpoint, &stream, "antigravity:ada", "/work/ada"),
        )
        .await
        .unwrap();
        let counts = server.await.unwrap();
        assert_eq!(
            result.is_err(),
            matches!(case, "lost_reply" | "unsupported")
        );
        assert_eq!(
            counts,
            match case {
                "unsupported" => (0, 0),
                "late_input" => (2, 0),
                _ => (2, 1),
            }
        );
    }
}
