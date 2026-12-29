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
