//! Offline scenarios for adapter test doubles or scripted vendor transports.
//! Each fixture starts with no captured writes and controls the vendor replies.

use super::*;

const TIMEOUT: Duration = Duration::from_secs(1);

fn stale(binding: &AdapterIdentityBinding) -> AdapterIdentityBinding {
    let mut other = binding.clone();
    other.generation = other.generation.wrapping_add(1);
    other
}

/// Drop the vendor acknowledgement after the first write, then expose positive
/// evidence only for that exact request. Count writes at the transport boundary.
pub fn late_acceptance(
    delivery: &dyn TurnDelivery,
    receipts: &dyn TurnReconciliation,
    request: TurnRequest<'_>,
    expected_turn: &str,
    write_count: impl Fn() -> usize,
) {
    let other = stale(request.binding());
    let old = TurnRequest::new(&other, request.request_id()).unwrap();
    assert!(delivery.deliver(old, "stale", TIMEOUT).is_rejected());
    assert_eq!(write_count(), 0);
    assert!(
        delivery
            .deliver(request, "fixture", TIMEOUT)
            .is_outcome_unknown()
    );
    assert_eq!(write_count(), 1);
    let other_id = format!("{}-other", request.request_id());
    let unrelated = TurnRequest::new(request.binding(), &other_id).unwrap();
    for unmatched in [old, unrelated] {
        assert!(receipts.reconcile(unmatched, TIMEOUT).is_outcome_unknown());
    }
    assert_eq!(
        receipts.reconcile(request, TIMEOUT),
        TurnDeliveryOutcome::Accepted {
            turn_id: Some(expected_turn.into())
        }
    );
    assert_eq!(write_count(), 1);
}

/// Script a busy turn followed by an idle observation only after its interrupt.
pub fn exact_interrupt(
    observer: &dyn SessionObserver,
    control: &dyn TurnInterrupt,
    binding: &AdapterIdentityBinding,
    turn_id: &str,
) {
    assert_eq!(
        observer.observe(binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    assert!(
        control
            .interrupt(&stale(binding), turn_id, TIMEOUT)
            .is_rejected()
    );
    assert!(control.interrupt(binding, "", TIMEOUT).is_rejected());
    assert!(
        control
            .interrupt(binding, &format!("{turn_id}-other"), TIMEOUT)
            .is_rejected()
    );
    assert_eq!(
        observer.observe(binding, TIMEOUT),
        Ok(AdapterReadiness::Busy)
    );
    assert!(control.interrupt(binding, turn_id, TIMEOUT).is_accepted());
    assert_eq!(
        observer.observe(binding, TIMEOUT),
        Ok(AdapterReadiness::ReadyIdle)
    );
}

/// Drop the acknowledgement of a denial. A second decision must never reach
/// the transport, even if it carries the same binding and request ID.
pub fn lost_permission_reply(
    responder: &dyn PermissionResponder,
    request: PermissionRequest,
    decisions: impl Fn() -> Vec<PermissionDecision>,
) {
    let mut pending = PendingPermission::new(request.clone()).unwrap();
    let response = pending.decide(&request, PermissionDecision::Deny).unwrap();
    assert!(responder.respond(response, TIMEOUT).is_outcome_unknown());
    assert!(matches!(
        pending.decide(&request, PermissionDecision::AllowOnce),
        Err(InteractiveHold::StalePermission)
    ));
    assert_eq!(decisions(), [PermissionDecision::Deny]);
}
