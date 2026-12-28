//! Native Antigravity cascade-control operations on a caller-selected loopback endpoint.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

pub use crate::transport::RequestFailure;
use crate::transport::{Limits, post_control};
use crate::{
    CascadeControlRequest, ModelObservationRequest, REVERT_FALLBACK_MODEL,
    language_server_procedure,
};

const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const CONFIG_TIMEOUT: Duration = Duration::from_secs(2);
const RESPONSE_BODY_BYTES: usize = 256 * 1024;

/// Revert the conversation to its first step. A model-related failure permits one retry
/// using a distinct default model returned by the language server and decoded by the caller.
/// The caller's target check runs before each connection and write.
pub fn revert_to_start(
    port: u16,
    csrf: &str,
    conversation_id: &str,
    parse_default_model: impl FnOnce(&str) -> Option<String>,
    check_target: impl Fn(&SocketAddr) -> io::Result<()>,
) -> Result<(), RequestFailure> {
    revert(
        conversation_id,
        |procedure, body, limits| post_control(port, csrf, procedure, body, limits, &check_target),
        parse_default_model,
    )
}

/// Interrupt the current invocation after checking the target before connection and write.
pub fn cancel_invocation(
    port: u16,
    csrf: &str,
    conversation_id: &str,
    check_target: impl Fn(&SocketAddr) -> io::Result<()>,
) -> Result<(), String> {
    let (procedure, body) = CascadeControlRequest::Cancel { conversation_id }.request();
    let response = post_control(
        port,
        csrf,
        &procedure,
        &body,
        Limits::new(CONTROL_TIMEOUT, RESPONSE_BODY_BYTES),
        check_target,
    )
    .map_err(|error| error.to_string())?;
    require_success("interrupt", response)
}

/// Delete a cascade at the caller-admitted loopback port within the supplied timeout.
/// Accepts any successful HTTP status and leaves the response body unread.
#[cfg(feature = "trajectory-delete")]
pub fn delete_trajectory(
    port: u16,
    csrf_token: Option<&str>,
    conversation_id: &str,
    timeout: Duration,
    check_target: impl Fn(&SocketAddr) -> io::Result<()>,
) -> Result<(), String> {
    let (procedure, body) = CascadeControlRequest::DeleteTrajectory { conversation_id }.request();
    let status = crate::transport::post_connect_status(
        port,
        csrf_token.map(str::trim).filter(|t| !t.is_empty()),
        &procedure,
        &body,
        timeout,
        check_target,
    )?;
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}"));
    }
    Ok(())
}

fn revert(
    conversation_id: &str,
    mut post: impl FnMut(&str, &str, Limits) -> Result<(u16, String, String), RequestFailure>,
    parse_default_model: impl FnOnce(&str) -> Option<String>,
) -> Result<(), RequestFailure> {
    let revert_request = |plan_model: &str| {
        CascadeControlRequest::RevertToStart {
            conversation_id,
            plan_model,
        }
        .request()
    };
    let (procedure, body) = revert_request(REVERT_FALLBACK_MODEL);
    let initial = post(
        &procedure,
        &body,
        Limits::new(CONTROL_TIMEOUT, RESPONSE_BODY_BYTES),
    )?;
    if !rejected_model(&initial) {
        return require_revert_success(initial);
    }

    let (method, body) = ModelObservationRequest::Config.request();
    let model = post(
        &language_server_procedure(method),
        &body,
        Limits::new(CONFIG_TIMEOUT, RESPONSE_BODY_BYTES),
    )
    .ok()
    .filter(|(code, _, _)| *code == 200)
    .and_then(|(_, _, body)| parse_default_model(&body))
    .filter(|model| model != REVERT_FALLBACK_MODEL);
    let Some(model) = model else {
        return require_revert_success(initial);
    };
    let (procedure, body) = revert_request(&model);
    let response = post(
        &procedure,
        &body,
        Limits::new(CONTROL_TIMEOUT, RESPONSE_BODY_BYTES),
    )?;
    require_revert_success(response)
}

/// Only the vendor's known pre-revert planner validation error permits a second write.
fn rejected_model(response: &(u16, String, String)) -> bool {
    matches!(response.0, 400 | 500)
        && response
            .2
            .to_ascii_lowercase()
            .contains("plan model not specified")
}

fn require_revert_success(response: (u16, String, String)) -> Result<(), RequestFailure> {
    let rejected = rejected_model(&response) || matches!(response.0, 401 | 403 | 404);
    require_success("revert", response).map_err(|error| {
        if rejected {
            RequestFailure::NotSubmitted(error)
        } else {
            RequestFailure::Unconfirmed(error)
        }
    })
}

fn require_success(
    operation: &str,
    (code, status_line, body): (u16, String, String),
) -> Result<(), String> {
    if code == 200 {
        return Ok(());
    }
    let detail: String = body.trim().chars().take(512).collect();
    if detail.is_empty() {
        Err(format!("antigravity {operation} returned {status_line}"))
    } else {
        Err(format!(
            "antigravity {operation} returned {status_line}: {detail}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIAL_MODEL: &str = "MODEL_PLACEHOLDER_M418";
    const OBSERVED_MODEL: &str = "MODEL_PLACEHOLDER_M417";

    type Reply = Result<(u16, String, String), RequestFailure>;

    struct Exchange {
        method: &'static str,
        plan_model: Option<&'static str>,
        reply: Reply,
    }

    impl Exchange {
        fn revert(plan_model: &'static str, reply: Reply) -> Self {
            Self {
                method: "RevertToCascadeStep",
                plan_model: Some(plan_model),
                reply,
            }
        }

        fn config(reply: Reply) -> Self {
            Self {
                method: "GetCascadeModelConfigData",
                plan_model: None,
                reply,
            }
        }
    }

    fn http(code: u16, body: &str) -> Reply {
        Ok((code, format!("HTTP/1.1 {code} Fixture"), body.into()))
    }

    fn script(
        exchanges: impl IntoIterator<Item = Exchange>,
        parse_default_model: impl FnOnce(&str) -> Option<String>,
    ) -> Result<(), String> {
        let mut exchanges = exchanges.into_iter();
        let result = revert(
            "conversation",
            |procedure, body, limits| {
                let expected = exchanges.next().expect("unexpected extra RPC");
                assert_eq!(
                    procedure,
                    format!(
                        "/exa.language_server_pb.LanguageServerService/{}",
                        expected.method
                    )
                );
                let seconds = if let Some(plan_model) = expected.plan_model {
                    let json: serde_json::Value = serde_json::from_str(body).unwrap();
                    assert_eq!(json["cascadeId"], "conversation");
                    assert_eq!(json["stepIndex"], 0);
                    assert_eq!(json["conversationOnly"], true);
                    let config = &json["overrideConfig"]["plannerConfig"];
                    assert_eq!(config["planModel"], plan_model);
                    assert_eq!(config["requestedModel"]["model"], plan_model);
                    5
                } else {
                    assert_eq!(body, "{}");
                    2
                };
                assert_eq!(limits.timeout, Duration::from_secs(seconds));
                assert_eq!(limits.overall_timeout, Duration::from_secs(4 * seconds));
                assert_eq!(limits.max_body_bytes, 256 * 1024);
                expected.reply
            },
            parse_default_model,
        );
        assert!(exchanges.next().is_none(), "missing RPC");
        result.map_err(|error| error.to_string())
    }

    #[test]
    fn revert_does_not_retry_success_unrelated_refusals_or_transport_errors() {
        for (reply, expected) in [
            (http(200, "MODEL"), Ok(())),
            (
                http(204, "  denied  "),
                Err("antigravity revert returned HTTP/1.1 204 Fixture: denied"),
            ),
            (
                Err(RequestFailure::Unconfirmed(
                    "initial transport error".into(),
                )),
                Err("initial transport error"),
            ),
        ] {
            let result = script([Exchange::revert(INITIAL_MODEL, reply)], |_| {
                panic!("unrequested model decode")
            });
            assert_eq!(result, expected.map_err(str::to_string));
        }
    }

    #[test]
    fn unusable_default_preserves_the_original_model_refusal() {
        for (config_reply, expected_body, decoded) in [
            (
                Err(RequestFailure::NotSubmitted(
                    "config transport error".into(),
                )),
                None,
                None,
            ),
            (http(503, "unavailable"), None, None),
            (http(200, "missing"), Some("missing"), None),
            (
                http(200, INITIAL_MODEL),
                Some(INITIAL_MODEL),
                Some(INITIAL_MODEL),
            ),
        ] {
            let parsed = std::cell::Cell::new(false);
            let error = script(
                [
                    Exchange::revert(INITIAL_MODEL, http(500, "  PLAN MODEL not specified  ")),
                    Exchange::config(config_reply),
                ],
                |body| {
                    assert_eq!(Some(body), expected_body);
                    parsed.set(true);
                    decoded.map(str::to_string)
                },
            )
            .unwrap_err();
            assert_eq!(parsed.get(), expected_body.is_some());
            assert_eq!(
                error,
                "antigravity revert returned HTTP/1.1 500 Fixture: PLAN MODEL not specified"
            );
        }
    }

    #[test]
    fn distinct_default_retries_once_and_uses_the_retry_result() {
        for (reply, expected) in [
            (http(200, "{}"), Ok(())),
            (
                http(503, "new MODEL refusal"),
                Err("antigravity revert returned HTTP/1.1 503 Fixture: new MODEL refusal"),
            ),
            (
                Err(RequestFailure::Unconfirmed("retry transport error".into())),
                Err("retry transport error"),
            ),
        ] {
            let result = script(
                [
                    Exchange::revert(INITIAL_MODEL, http(500, "MiXeD: plan MoDeL not specified")),
                    Exchange::config(http(200, OBSERVED_MODEL)),
                    Exchange::revert(OBSERVED_MODEL, reply),
                ],
                |body| {
                    assert_eq!(body, OBSERVED_MODEL);
                    Some(body.to_string())
                },
            );
            assert_eq!(result, expected.map_err(str::to_string));
        }
    }

    #[test]
    fn control_refusals_trim_bound_and_preserve_unicode_detail() {
        for operation in ["revert", "interrupt"] {
            let detail = "é".repeat(512);
            let error = require_success(operation, http(201, &format!("  {detail}end ")).unwrap())
                .unwrap_err();
            assert_eq!(
                error,
                format!("antigravity {operation} returned HTTP/1.1 201 Fixture: {detail}")
            );
            let error = require_success(operation, http(400, " \n\t ").unwrap()).unwrap_err();
            assert_eq!(
                error,
                format!("antigravity {operation} returned HTTP/1.1 400 Fixture")
            );
        }
    }

    #[test]
    fn revert_requires_a_complete_response_before_confirmation() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        for (response, confirmed) in [
            ("HTTP/1.1 200 OK\r\n", false),
            ("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n{}", false),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n",
                false,
            ),
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", true),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
                true,
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let reader = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut request = [0; 1024];
                assert_ne!(stream.read(&mut request).unwrap(), 0);
                stream.write_all(response.as_bytes()).unwrap();
            });
            let outcome = revert_to_start(port, "csrf", "conversation", |_| None, |_| Ok(()));
            reader.join().unwrap();
            if confirmed {
                assert_eq!(outcome, Ok(()), "{response:?}");
            } else {
                assert!(
                    matches!(outcome, Err(RequestFailure::Unconfirmed(_))),
                    "{response:?}: {outcome:?}"
                );
            }
        }
    }

    #[test]
    fn control_checks_the_caller_target_before_connecting() {
        let check_target = |target: &SocketAddr| {
            assert_eq!(*target, SocketAddr::from(([127, 0, 0, 1], 7)));
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "target refused",
            ))
        };
        let revert_error = revert_to_start(
            7,
            "csrf",
            "conversation",
            |_| panic!("unrequested model decode"),
            check_target,
        )
        .unwrap_err();
        let cancel_error = cancel_invocation(7, "csrf", "conversation", check_target).unwrap_err();
        assert_eq!(
            revert_error,
            RequestFailure::NotSubmitted("target refused".into())
        );
        assert_eq!(cancel_error, "target refused");
    }
}
