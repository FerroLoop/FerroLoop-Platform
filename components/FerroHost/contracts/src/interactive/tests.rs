use super::*;
use std::sync::Mutex;

fn binding() -> AdapterIdentityBinding {
    AdapterIdentityBinding::new("agent", 4, "host", Some((12, 345)))
        .with_vendor_session_id("native-session")
}

#[test]
fn only_the_observed_release_and_operation_are_qualified() {
    use InteractiveOperation::*;
    let matrix = [
        Qualification {
            version: "1.0.0",
            operations: &[Launch, Resume],
        },
        Qualification {
            version: "2.0.0",
            operations: &[Launch],
        },
        Qualification {
            version: "invalid",
            operations: &[Resume],
        },
    ];
    assert_eq!(require_operation(&matrix, Launch, Some("2.0.0")), Ok(()));
    assert_eq!(require_operation(&matrix, Resume, Some("1.0.0")), Ok(()));
    for observed in [
        None,
        Some("2.0.0"),
        Some("1.0.0+other"),
        Some("invalid"),
        Some(" 1.0.0"),
    ] {
        assert_eq!(
            require_operation(&matrix, Resume, observed),
            Err(InteractiveHold::UnqualifiedVersion(Resume))
        );
    }
    assert_eq!(
        require_operation(&matrix, Interrupt, Some("1.0.0")),
        Err(InteractiveHold::Unsupported(Interrupt))
    );
}

#[test]
fn resume_requires_the_same_explicit_native_identity() {
    let mut request = AttachOrResumeRequest::new(binding(), "native-session");
    assert_eq!(exact_resume_id(&request), Ok("native-session"));
    request.vendor_session_id = "other".into();
    assert_eq!(
        exact_resume_id(&request),
        Err(InteractiveHold::IdentityMismatch)
    );
    request.binding.vendor_session_id = None;
    assert_eq!(
        exact_resume_id(&request),
        Err(InteractiveHold::MissingIdentity)
    );
    for invalid in ["", " ", " native-session", "native-session\n", "bad\0id"] {
        let request =
            AttachOrResumeRequest::new(binding().with_vendor_session_id(invalid), invalid);
        assert_eq!(
            exact_resume_id(&request),
            Err(InteractiveHold::MissingIdentity)
        );
    }
}

fn permission_request() -> PermissionRequest {
    PermissionRequest {
        binding: binding(),
        turn_id: "turn".into(),
        request_id: "permission".into(),
    }
}

#[test]
fn a_decision_consumes_exactly_one_matching_pending_request() {
    let request = permission_request();
    let mut pending = PendingPermission::new(request.clone()).unwrap();
    for alter in [
        |r: &mut PermissionRequest| r.binding.generation += 1,
        |r: &mut PermissionRequest| r.binding.host_session.push('2'),
        |r: &mut PermissionRequest| r.binding.agent_id.push('2'),
        |r: &mut PermissionRequest| r.binding.pid_birth = Some((12, 346)),
        |r: &mut PermissionRequest| r.binding.vendor_session_id = Some("other".into()),
        |r: &mut PermissionRequest| r.turn_id.push('2'),
        |r: &mut PermissionRequest| r.request_id.push('2'),
    ] {
        let mut stale = request.clone();
        alter(&mut stale);
        assert!(matches!(
            pending.decide(&stale, PermissionDecision::AllowOnce),
            Err(InteractiveHold::StalePermission)
        ));
    }
    let response = pending.decide(&request, PermissionDecision::Deny).unwrap();
    assert_eq!(response.request(), &request);
    assert_eq!(response.decision(), PermissionDecision::Deny);
    assert!(matches!(
        pending.decide(&request, PermissionDecision::AllowOnce),
        Err(InteractiveHold::StalePermission)
    ));
}

#[test]
fn a_request_without_correlation_evidence_cannot_be_answered() {
    for alter in [
        |r: &mut PermissionRequest| r.binding.vendor_session_id = None,
        |r: &mut PermissionRequest| r.binding.host_session.clear(),
        |r: &mut PermissionRequest| r.binding.agent_id.clear(),
        |r: &mut PermissionRequest| r.turn_id.clear(),
        |r: &mut PermissionRequest| r.request_id = " ".into(),
    ] {
        let mut invalid = permission_request();
        alter(&mut invalid);
        assert!(PendingPermission::new(invalid).is_err());
    }
}

#[test]
fn delivery_requires_a_bound_session_and_a_stable_caller_id() {
    assert!(TurnRequest::new(&binding(), " ").is_err());
    let mut unbound = binding();
    unbound.vendor_session_id = None;
    assert!(TurnRequest::new(&unbound, "delivery").is_err());
}

/// Fixture that loses the first reply after writing, then reports the accepted
/// turn to the matching caller. No vendor dependencies or runtime processes.
#[derive(Debug, Default)]
struct Synthetic {
    writes: Mutex<Vec<String>>,
    interrupted: Mutex<bool>,
    interrupt_calls: Mutex<usize>,
    decisions: Mutex<Vec<PermissionDecision>>,
}

impl Adapter for Synthetic {
    fn vendor_id(&self) -> &'static str {
        "synthetic"
    }
}

fn unknown() -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::OutcomeUnknown {
        stage: "reply".into(),
        message: "missing".into(),
    }
}

fn accepted() -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::Accepted {
        turn_id: Some("turn".into()),
    }
}

fn refused() -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::Rejected {
        reason: "no matching turn".into(),
    }
}

impl TurnDelivery for Synthetic {
    fn deliver(&self, request: TurnRequest<'_>, _: &str, _: Duration) -> TurnDeliveryOutcome {
        if request.binding() != &binding() {
            return refused();
        }
        self.writes
            .lock()
            .unwrap()
            .push(request.request_id().to_owned());
        unknown()
    }
}

impl TurnReconciliation for Synthetic {
    fn reconcile(&self, request: TurnRequest<'_>, _: Duration) -> TurnDeliveryOutcome {
        if request.binding() == &binding()
            && self
                .writes
                .lock()
                .unwrap()
                .iter()
                .any(|id| id == request.request_id())
        {
            accepted()
        } else {
            unknown()
        }
    }
}

impl SessionObserver for Synthetic {
    fn observe(
        &self,
        target: &AdapterIdentityBinding,
        _: Duration,
    ) -> Result<AdapterReadiness, VendorAdapterError> {
        Ok(if target != &binding() {
            AdapterReadiness::Unknown
        } else if *self.interrupted.lock().unwrap() {
            AdapterReadiness::ReadyIdle
        } else {
            AdapterReadiness::Busy
        })
    }
}

impl TurnInterrupt for Synthetic {
    fn interrupt(
        &self,
        target: &AdapterIdentityBinding,
        turn_id: &str,
        _: Duration,
    ) -> TurnDeliveryOutcome {
        *self.interrupt_calls.lock().unwrap() += 1;
        if target != &binding() || turn_id != "turn" {
            return refused();
        }
        *self.interrupted.lock().unwrap() = true;
        accepted()
    }
}

impl PermissionResponder for Synthetic {
    fn respond(&self, response: PermissionResponse, _: Duration) -> TurnDeliveryOutcome {
        if response.request() != &permission_request() {
            return refused();
        }
        self.decisions.lock().unwrap().push(response.decision());
        unknown()
    }
}

impl InteractiveSessionDriver for Synthetic {
    fn binding(&self) -> AdapterIdentityBinding {
        binding()
    }

    fn vendor_session_id(&self) -> String {
        "native-session".into()
    }

    fn active_turn_id(&self) -> Option<String> {
        (!*self.interrupted.lock().unwrap()).then(|| "turn".into())
    }

    fn config(&self) -> InteractiveSessionConfig {
        InteractiveSessionConfig::default()
    }

    fn set_model(
        &self,
        _model: &str,
        _timeout: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        Ok(InteractiveSessionConfig::default())
    }

    fn set_thought_level(
        &self,
        _level: &str,
        _timeout: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        Ok(InteractiveSessionConfig::default())
    }

    fn set_mode(
        &self,
        _mode: &str,
        _allow_escalation: bool,
        _timeout: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        Ok(InteractiveSessionConfig::default())
    }

    fn pending_permissions(&self) -> Vec<InteractivePendingPermission> {
        Vec::new()
    }

    fn usage_snapshot(&self) -> Option<InteractiveUsageSnapshot> {
        None
    }

    fn operation_support(&self) -> InteractiveOperationSupport {
        InteractiveOperationSupport {
            approvals: InteractiveOperationCapability::Supported,
            interrupt: InteractiveOperationCapability::Supported,
            reset: InteractiveOperationCapability::Unsupported,
            compact: InteractiveOperationCapability::Unsupported,
            thread_identity: InteractiveOperationCapability::Supported,
            usage: InteractiveOperationCapability::Unproven,
        }
    }

    fn close_session(&self, _timeout: Duration) -> Result<(), VendorAdapterError> {
        Ok(())
    }
}

#[test]
fn synthetic_vendor_passes_the_offline_scenarios() {
    let adapter = Synthetic::default();
    let target = binding();
    conformance::late_acceptance(
        &adapter,
        &adapter,
        TurnRequest::new(&target, "delivery").unwrap(),
        "turn",
        || adapter.writes.lock().unwrap().len(),
    );
    conformance::exact_interrupt(&adapter, &adapter, &target, "turn");
    conformance::lost_permission_reply(&adapter, permission_request(), || {
        adapter.decisions.lock().unwrap().clone()
    });
}

#[test]
fn interactive_driver_dtos_round_trip_through_json() {
    use std::path::PathBuf;

    use crate::Posture;

    let config = InteractiveSessionConfig {
        model: Some(InteractiveConfigAxis {
            id: "model".into(),
            name: "Model".into(),
            current_value: "gemini-3-pro".into(),
            options: vec![
                InteractiveConfigOption {
                    value: "gemini-3-pro".into(),
                    name: "Gemini 3 Pro".into(),
                    description: Some("Flagship reasoning model".into()),
                },
                InteractiveConfigOption {
                    value: "gemini-3-flash".into(),
                    name: "Gemini 3 Flash".into(),
                    description: None,
                },
            ],
        }),
        thought_level: Some(InteractiveConfigAxis {
            id: "thought_level".into(),
            name: "Thought Level".into(),
            current_value: "high".into(),
            options: vec![InteractiveConfigOption {
                value: "high".into(),
                name: "High".into(),
                description: None,
            }],
        }),
        mode: Some(InteractiveConfigAxis {
            id: "mode".into(),
            name: "Mode".into(),
            current_value: "default".into(),
            options: vec![
                InteractiveConfigOption {
                    value: "plan".into(),
                    name: "Plan".into(),
                    description: None,
                },
                InteractiveConfigOption {
                    value: "default".into(),
                    name: "Default".into(),
                    description: None,
                },
            ],
        }),
        tier_name: Some("Ultra".into()),
    };
    let config_json = serde_json::to_string(&config).unwrap();
    assert_eq!(
        serde_json::from_str::<InteractiveSessionConfig>(&config_json).unwrap(),
        config
    );

    let usage = InteractiveUsageSnapshot {
        used_tokens: Some(12_345),
        context_window_tokens: Some(1_000_000),
        input_tokens: Some(8_000),
        output_tokens: Some(1_200),
        cached_read_tokens: Some(3_000),
        cached_write_tokens: Some(250),
        thought_tokens: Some(145),
        total_tokens: Some(12_345),
    };
    let usage_json = serde_json::to_string(&usage).unwrap();
    assert_eq!(
        serde_json::from_str::<InteractiveUsageSnapshot>(&usage_json).unwrap(),
        usage
    );

    let support = InteractiveOperationSupport {
        approvals: InteractiveOperationCapability::Supported,
        interrupt: InteractiveOperationCapability::Supported,
        reset: InteractiveOperationCapability::Unsupported,
        compact: InteractiveOperationCapability::Unsupported,
        thread_identity: InteractiveOperationCapability::Supported,
        usage: InteractiveOperationCapability::Unproven,
    };
    let support_val = serde_json::to_value(support).unwrap();
    assert_eq!(support_val["approvals"], "supported");
    assert_eq!(support_val["reset"], "unsupported");
    assert_eq!(support_val["usage"], "unproven");
    assert_eq!(
        serde_json::from_value::<InteractiveOperationSupport>(support_val).unwrap(),
        support
    );
    assert!(support.approvals.is_supported());
    assert!(!support.reset.is_supported());
    assert!(!support.usage.is_supported());

    let pending = InteractivePendingPermission {
        request: permission_request(),
        tool_call_id: "tool-1".into(),
        tool_name: Some("execute".into()),
        title: Some("Run cargo test".into()),
        allow_once_available: true,
        deny_available: true,
    };
    let pending_json = serde_json::to_string(&pending).unwrap();
    assert_eq!(
        serde_json::from_str::<InteractivePendingPermission>(&pending_json).unwrap(),
        pending
    );

    let launch = InteractiveLaunchRequest {
        binding: AdapterIdentityBinding::new("agent", 4, "host", Some((12, 345))),
        cwd: PathBuf::from("/workspace/project"),
        posture: Posture::Auto,
        sandbox: true,
        binary_override: Some(PathBuf::from("/usr/local/bin/agy")),
        system_prompt_append: Some("Follow repository guidelines.".into()),
        extra_env: vec![("CUSTOM_FLAG".into(), "1".into())],
    };
    let launch_json = serde_json::to_string(&launch).unwrap();
    assert_eq!(
        serde_json::from_str::<InteractiveLaunchRequest>(&launch_json).unwrap(),
        launch
    );

    for mode in [InteractiveResumeMode::Resume, InteractiveResumeMode::Load] {
        let resume = InteractiveResumeRequest {
            request: AttachOrResumeRequest::new(binding(), "native-session"),
            cwd: PathBuf::from("/workspace/project"),
            posture: Posture::Plan,
            sandbox: false,
            binary_override: None,
            extra_env: vec![
                ("HOME".into(), "/isolated/home".into()),
                ("XDG_CONFIG_HOME".into(), "/isolated/xdg".into()),
                ("HTTPS_PROXY".into(), "http://127.0.0.1:8080".into()),
            ],
            mode,
        };
        let resume_json = serde_json::to_string(&resume).unwrap();
        assert_eq!(
            serde_json::from_str::<InteractiveResumeRequest>(&resume_json).unwrap(),
            resume
        );
    }

    let resume_empty_env = InteractiveResumeRequest {
        request: AttachOrResumeRequest::new(binding(), "native-session"),
        cwd: PathBuf::from("/workspace/project"),
        posture: Posture::Plan,
        sandbox: false,
        binary_override: None,
        extra_env: Vec::new(),
        mode: InteractiveResumeMode::Resume,
    };
    let resume_empty_val = serde_json::to_value(&resume_empty_env).unwrap();
    assert!(
        resume_empty_val.get("extra_env").is_none(),
        "empty extra_env should be skipped during serialization"
    );
    assert_eq!(
        serde_json::from_value::<InteractiveResumeRequest>(resume_empty_val).unwrap(),
        resume_empty_env
    );
}

#[test]
fn interactive_driver_and_factory_traits_are_object_safe_and_send_sync() {
    use std::sync::Arc;

    #[derive(Debug)]
    struct SyntheticFactory;

    impl Adapter for SyntheticFactory {
        fn vendor_id(&self) -> &'static str {
            "synthetic"
        }
    }

    impl InteractiveSessionFactory for SyntheticFactory {
        fn launch(
            &self,
            _request: &InteractiveLaunchRequest,
            _timeout: Duration,
        ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
            Ok(Arc::new(Synthetic::default()))
        }

        fn resume(
            &self,
            _request: &InteractiveResumeRequest,
            _timeout: Duration,
        ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
            Ok(Arc::new(Synthetic::default()))
        }

        fn operation_support(&self) -> InteractiveOperationSupport {
            InteractiveOperationSupport {
                approvals: InteractiveOperationCapability::Supported,
                interrupt: InteractiveOperationCapability::Supported,
                reset: InteractiveOperationCapability::Unsupported,
                compact: InteractiveOperationCapability::Unsupported,
                thread_identity: InteractiveOperationCapability::Supported,
                usage: InteractiveOperationCapability::Unproven,
            }
        }
    }

    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Arc<dyn InteractiveSessionDriver>>();
    assert_send_sync::<Arc<dyn InteractiveSessionFactory>>();

    let factory: Arc<dyn InteractiveSessionFactory> = Arc::new(SyntheticFactory);
    assert_eq!(factory.vendor_id(), "synthetic");
    assert_eq!(
        factory.operation_support().reset,
        InteractiveOperationCapability::Unsupported
    );

    let launch_req = InteractiveLaunchRequest {
        binding: AdapterIdentityBinding::new("agent", 4, "host", None),
        cwd: std::path::PathBuf::from("/tmp"),
        posture: crate::Posture::Auto,
        sandbox: false,
        binary_override: None,
        system_prompt_append: None,
        extra_env: Vec::new(),
    };
    let driver: Arc<dyn InteractiveSessionDriver> =
        factory.launch(&launch_req, Duration::from_secs(1)).unwrap();
    assert_eq!(driver.vendor_id(), "synthetic");
    assert_eq!(driver.vendor_session_id(), "native-session");
    assert_eq!(driver.active_turn_id().as_deref(), Some("turn"));
    assert_eq!(
        driver.observe(&binding(), Duration::from_secs(1)).unwrap(),
        AdapterReadiness::Busy
    );
    assert!(driver.close_session(Duration::from_secs(1)).is_ok());
}

#[test]
fn interactive_usage_snapshot_round_trips_none_vs_zero_context_and_cached_write_tokens() {
    let turn_only = InteractiveUsageSnapshot {
        used_tokens: None,
        context_window_tokens: None,
        input_tokens: None,
        output_tokens: None,
        cached_read_tokens: None,
        cached_write_tokens: Some(12),
        thought_tokens: None,
        total_tokens: Some(44),
    };
    let turn_only_val = serde_json::to_value(&turn_only).unwrap();
    assert!(
        turn_only_val.get("used_tokens").is_none(),
        "absent used_tokens must be omitted rather than serialized as 0: {turn_only_val}"
    );
    assert!(
        turn_only_val.get("context_window_tokens").is_none(),
        "absent context_window_tokens must be omitted rather than serialized as 0: {turn_only_val}"
    );
    assert_eq!(turn_only_val["cached_write_tokens"], 12);
    assert_eq!(turn_only_val["total_tokens"], 44);
    assert_eq!(
        serde_json::from_value::<InteractiveUsageSnapshot>(turn_only_val).unwrap(),
        turn_only
    );

    let measured_zero_context = InteractiveUsageSnapshot {
        used_tokens: Some(0),
        context_window_tokens: Some(1_000),
        input_tokens: None,
        output_tokens: None,
        cached_read_tokens: None,
        cached_write_tokens: Some(0),
        thought_tokens: None,
        total_tokens: None,
    };
    let zero_val = serde_json::to_value(&measured_zero_context).unwrap();
    assert_eq!(zero_val["used_tokens"], 0);
    assert_eq!(zero_val["context_window_tokens"], 1_000);
    assert_eq!(zero_val["cached_write_tokens"], 0);
    assert_eq!(
        serde_json::from_value::<InteractiveUsageSnapshot>(zero_val).unwrap(),
        measured_zero_context
    );
}

#[test]
fn permission_write_disposition_defaults_to_written_or_unknown() {
    assert_eq!(
        PermissionWriteDisposition::default(),
        PermissionWriteDisposition::WrittenOrUnknown
    );
}

#[test]
fn permission_responder_default_respond_with_disposition_fails_closed() {
    #[derive(Debug)]
    struct FixedOutcomeResponder(TurnDeliveryOutcome);

    impl Adapter for FixedOutcomeResponder {
        fn vendor_id(&self) -> &'static str {
            "fixed"
        }
    }

    impl PermissionResponder for FixedOutcomeResponder {
        fn respond(
            &self,
            _response: PermissionResponse,
            _timeout: Duration,
        ) -> TurnDeliveryOutcome {
            self.0.clone()
        }
    }

    let make_response = || {
        let req = permission_request();
        PendingPermission::new(req.clone())
            .unwrap()
            .decide(&req, PermissionDecision::AllowOnce)
            .unwrap()
    };

    let cases = [
        (accepted(), PermissionWriteDisposition::WrittenOrUnknown),
        (unknown(), PermissionWriteDisposition::WrittenOrUnknown),
        (
            refused(),
            PermissionWriteDisposition::ProvedZeroBytesWritten,
        ),
    ];

    for (expected_outcome, expected_disposition) in cases {
        let responder = FixedOutcomeResponder(expected_outcome.clone());
        let dyn_responder: &dyn PermissionResponder = &responder;
        let result =
            dyn_responder.respond_with_disposition(make_response(), Duration::from_secs(1));
        assert_eq!(
            result,
            PermissionRespondResult {
                outcome: expected_outcome,
                write_disposition: expected_disposition,
            }
        );
    }

    // Also verify object-safe dispatch through `&dyn InteractiveSessionDriver`.
    let synthetic = Synthetic::default();
    let driver: &dyn InteractiveSessionDriver = &synthetic;

    let mut stale_req = permission_request();
    stale_req.request_id = "stale-id".into();
    let stale_resp = PendingPermission::new(stale_req.clone())
        .unwrap()
        .decide(&stale_req, PermissionDecision::Deny)
        .unwrap();
    let stale_result = driver.respond_with_disposition(stale_resp, Duration::from_secs(1));
    assert!(stale_result.outcome.is_rejected());
    assert_eq!(
        stale_result.write_disposition,
        PermissionWriteDisposition::ProvedZeroBytesWritten
    );

    let live_result = driver.respond_with_disposition(make_response(), Duration::from_secs(1));
    assert!(live_result.outcome.is_outcome_unknown());
    assert_eq!(
        live_result.write_disposition,
        PermissionWriteDisposition::WrittenOrUnknown
    );
}

#[test]
fn active_interrupt_target_accessors_validation_and_json_round_trip() {
    let turn_only = ActiveInterruptTarget::VendorTurnId {
        turn_id: "turn-1".into(),
        request_id: None,
    };
    assert!(turn_only.is_valid());
    assert_eq!(turn_only.vendor_turn_id(), Some("turn-1"));
    assert_eq!(turn_only.request_id(), None);
    let turn_only_val = serde_json::to_value(&turn_only).unwrap();
    assert!(
        turn_only_val["VendorTurnId"].get("request_id").is_none(),
        "absent request_id should be omitted from JSON: {turn_only_val}"
    );
    assert_eq!(
        serde_json::from_value::<ActiveInterruptTarget>(turn_only_val).unwrap(),
        turn_only
    );

    let pinned = ActiveInterruptTarget::VendorTurnId {
        turn_id: "turn-1".into(),
        request_id: Some("req-1".into()),
    };
    assert!(pinned.is_valid());
    assert_eq!(pinned.vendor_turn_id(), Some("turn-1"));
    assert_eq!(pinned.request_id(), Some("req-1"));
    let pinned_json = serde_json::to_string(&pinned).unwrap();
    assert_eq!(
        serde_json::from_str::<ActiveInterruptTarget>(&pinned_json).unwrap(),
        pinned
    );

    let in_flight = ActiveInterruptTarget::InFlightRequestId("req-2".into());
    assert!(in_flight.is_valid());
    assert_eq!(in_flight.vendor_turn_id(), None);
    assert_eq!(in_flight.request_id(), Some("req-2"));
    let in_flight_json = serde_json::to_string(&in_flight).unwrap();
    assert_eq!(
        serde_json::from_str::<ActiveInterruptTarget>(&in_flight_json).unwrap(),
        in_flight
    );

    for invalid in ["", " ", " id", "id ", "id\n", "id\t", "bad\0id"] {
        assert!(
            !ActiveInterruptTarget::VendorTurnId {
                turn_id: invalid.into(),
                request_id: None,
            }
            .is_valid(),
            "turn_id {invalid:?} must be invalid"
        );
        assert!(
            !ActiveInterruptTarget::VendorTurnId {
                turn_id: invalid.into(),
                request_id: Some("req-1".into()),
            }
            .is_valid(),
            "turn_id {invalid:?} with valid request_id must be invalid"
        );
        assert!(
            !ActiveInterruptTarget::VendorTurnId {
                turn_id: "turn-1".into(),
                request_id: Some(invalid.into()),
            }
            .is_valid(),
            "request_id {invalid:?} must be invalid"
        );
        assert!(
            !ActiveInterruptTarget::InFlightRequestId(invalid.into()).is_valid(),
            "in-flight request_id {invalid:?} must be invalid"
        );
    }
}

#[test]
fn turn_interrupt_default_interrupt_target_delegates_valid_vendor_turn_and_rejects_others_without_calling_interrupt()
 {
    let synthetic = Synthetic::default();
    let control: &dyn TurnInterrupt = &synthetic;
    let target_binding = binding();

    // Request-only in-flight target must be rejected without calling `interrupt()`.
    let in_flight = ActiveInterruptTarget::InFlightRequestId("req-1".into());
    assert!(
        control
            .interrupt_target(&target_binding, &in_flight, Duration::from_secs(1))
            .is_rejected()
    );
    assert_eq!(*synthetic.interrupt_calls.lock().unwrap(), 0);
    assert!(!*synthetic.interrupted.lock().unwrap());

    // Invalid targets (bad in-flight ID, bad turn_id, or valid turn_id with bad request_id)
    // must be rejected before calling `interrupt()`.
    for invalid_target in [
        ActiveInterruptTarget::InFlightRequestId("".into()),
        ActiveInterruptTarget::InFlightRequestId(" req-1".into()),
        ActiveInterruptTarget::VendorTurnId {
            turn_id: "".into(),
            request_id: None,
        },
        ActiveInterruptTarget::VendorTurnId {
            turn_id: "turn\n".into(),
            request_id: None,
        },
        ActiveInterruptTarget::VendorTurnId {
            turn_id: "turn".into(),
            request_id: Some("".into()),
        },
        ActiveInterruptTarget::VendorTurnId {
            turn_id: "turn".into(),
            request_id: Some(" req".into()),
        },
        ActiveInterruptTarget::VendorTurnId {
            turn_id: "turn".into(),
            request_id: Some("bad\0req".into()),
        },
    ] {
        assert!(
            control
                .interrupt_target(&target_binding, &invalid_target, Duration::from_secs(1))
                .is_rejected(),
            "invalid target {invalid_target:?} must be rejected"
        );
        assert_eq!(
            *synthetic.interrupt_calls.lock().unwrap(),
            0,
            "invalid target {invalid_target:?} must not invoke interrupt()"
        );
        assert!(!*synthetic.interrupted.lock().unwrap());
    }

    // Valid VendorTurnId with an explicit request_id pin MUST NOT silently discard the pin on
    // legacy default implementations; it must reject without calling `interrupt()`.
    let pinned = ActiveInterruptTarget::VendorTurnId {
        turn_id: "turn".into(),
        request_id: Some("req-1".into()),
    };
    assert!(
        control
            .interrupt_target(&target_binding, &pinned, Duration::from_secs(1))
            .is_rejected()
    );
    assert_eq!(*synthetic.interrupt_calls.lock().unwrap(), 0);
    assert!(!*synthetic.interrupted.lock().unwrap());

    // Valid VendorTurnId without request_id delegates to `interrupt()`.
    let synthetic_unpinned = Synthetic::default();
    let control_unpinned: &dyn TurnInterrupt = &synthetic_unpinned;
    let unpinned = ActiveInterruptTarget::VendorTurnId {
        turn_id: "turn".into(),
        request_id: None,
    };
    assert_eq!(
        control_unpinned.interrupt_target(&target_binding, &unpinned, Duration::from_secs(1)),
        accepted()
    );
    assert_eq!(*synthetic_unpinned.interrupt_calls.lock().unwrap(), 1);
    assert!(*synthetic_unpinned.interrupted.lock().unwrap());

    // Valid syntax with mismatched turn_id still delegates to `interrupt()`.
    let mismatched = ActiveInterruptTarget::VendorTurnId {
        turn_id: "other-turn".into(),
        request_id: None,
    };
    assert!(
        control_unpinned
            .interrupt_target(&target_binding, &mismatched, Duration::from_secs(1))
            .is_rejected()
    );
    assert_eq!(*synthetic_unpinned.interrupt_calls.lock().unwrap(), 2);
}

#[test]
fn interactive_session_driver_default_active_interrupt_target_maps_active_turn_id() {
    let synthetic = Synthetic::default();
    let driver: &dyn InteractiveSessionDriver = &synthetic;

    assert_eq!(driver.active_turn_id().as_deref(), Some("turn"));
    assert_eq!(
        driver.active_interrupt_target(),
        Some(ActiveInterruptTarget::VendorTurnId {
            turn_id: "turn".into(),
            request_id: None,
        })
    );

    assert!(
        driver
            .interrupt(&binding(), "turn", Duration::from_secs(1))
            .is_accepted()
    );
    assert_eq!(driver.active_turn_id(), None);
    assert_eq!(driver.active_interrupt_target(), None);
}

#[test]
fn jarvis_782_legacy_default_must_not_silently_discard_a_request_pin() {
    let synthetic = Synthetic::default();
    let target = ActiveInterruptTarget::VendorTurnId {
        turn_id: "turn".into(),
        request_id: Some("other-attempt".into()),
    };
    let got = synthetic.interrupt_target(&binding(), &target, Duration::from_secs(1));
    assert_eq!(
        *synthetic.interrupt_calls.lock().unwrap(),
        0,
        "pin ignored: {got:?}"
    );
    assert!(got.is_rejected());
}
