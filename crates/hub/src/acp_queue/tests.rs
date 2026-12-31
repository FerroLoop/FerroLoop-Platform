use super::*;
use crate::HubServerConfig;
use fl_core::vendor_adapter::{
    Adapter, InteractiveOperationCapability, InteractiveOperationSupport,
    InteractivePendingPermission, InteractiveSessionConfig, InteractiveUsageSnapshot,
    PermissionResponder, PermissionResponse, SessionObserver, TurnDelivery, TurnInterrupt,
    TurnReconciliation, VendorAdapterError,
};
use std::sync::{Barrier, Mutex};
use tempfile::TempDir;

const HOSTED_ID: &str = "test:queue";
const WIRE_ID: &str = "urn:uuid:da59a05b-1750-4078-b7d4-36d6627ccbea";

fn hub(dir: &TempDir) -> HubState {
    crate::tests::private_workspace(dir);
    HubState::new(HubServerConfig {
        store_path: dir.path().join("state.redb"),
        home_override: Some(dir.path().to_owned()),
        ..Default::default()
    })
}

fn binding(generation: u64) -> AdapterIdentityBinding {
    AdapterIdentityBinding::new("queue", generation, HOSTED_ID, None)
        .with_vendor_session_id("test-conversation")
}

fn input(body: &str) -> DirectPromptInput {
    DirectPromptInput {
        queue_target: None,
        claude_terminal: false,
        claude_binding: None,
        intended_vendor: Some("test".into()),
        intended_codex_thread_id: None,
        codex_registration: None,
        persona: Some("queue".into()),
        prompt: body.into(),
        effective_body: body.into(),
        by: "owner".into(),
        attachments: vec![],
    }
}

fn accepted() -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::Accepted { turn_id: None }
}

fn unknown() -> TurnDeliveryOutcome {
    TurnDeliveryOutcome::OutcomeUnknown {
        stage: "delivery".into(),
        message: "acknowledgement lost".into(),
    }
}

#[derive(Debug)]
struct FakeDriver {
    binding: AdapterIdentityBinding,
    readiness: Mutex<AdapterReadiness>,
    deliveries: Mutex<Vec<(String, String)>>,
    reconciliations: Mutex<Vec<String>>,
    delivery_outcome: TurnDeliveryOutcome,
    reconciliation_outcome: Mutex<TurnDeliveryOutcome>,
}

impl FakeDriver {
    fn new(binding: AdapterIdentityBinding, delivery_outcome: TurnDeliveryOutcome) -> Self {
        Self {
            binding,
            readiness: Mutex::new(AdapterReadiness::ReadyIdle),
            deliveries: Mutex::new(vec![]),
            reconciliations: Mutex::new(vec![]),
            delivery_outcome,
            reconciliation_outcome: Mutex::new(unknown()),
        }
    }

    fn drain_step(&self, hub: &HubState) {
        if let Some(claim) = hub.claim_acp_queue_head(HOSTED_ID) {
            claim.run(self, || true);
        }
    }
}

impl Adapter for FakeDriver {
    fn vendor_id(&self) -> &'static str {
        "test"
    }
}

impl SessionObserver for FakeDriver {
    fn observe(
        &self,
        binding: &AdapterIdentityBinding,
        _timeout: Duration,
    ) -> Result<AdapterReadiness, VendorAdapterError> {
        assert_eq!(binding, &self.binding);
        Ok(*self.readiness.lock().unwrap())
    }
}

impl TurnDelivery for FakeDriver {
    fn deliver(&self, request: TurnRequest<'_>, body: &str, _: Duration) -> TurnDeliveryOutcome {
        assert_eq!(request.binding(), &self.binding);
        assert_eq!(*self.readiness.lock().unwrap(), AdapterReadiness::ReadyIdle);
        self.deliveries
            .lock()
            .unwrap()
            .push((request.request_id().into(), body.into()));
        self.delivery_outcome.clone()
    }
}

impl TurnReconciliation for FakeDriver {
    fn reconcile(&self, request: TurnRequest<'_>, _: Duration) -> TurnDeliveryOutcome {
        assert_eq!(request.binding(), &self.binding);
        self.reconciliations
            .lock()
            .unwrap()
            .push(request.request_id().into());
        self.reconciliation_outcome.lock().unwrap().clone()
    }
}

impl TurnInterrupt for FakeDriver {
    fn interrupt(&self, _: &AdapterIdentityBinding, _: &str, _: Duration) -> TurnDeliveryOutcome {
        unreachable!("the FIFO does not issue control operations")
    }
}

impl PermissionResponder for FakeDriver {
    fn respond(&self, _: PermissionResponse, _: Duration) -> TurnDeliveryOutcome {
        unreachable!("the FIFO does not issue permission decisions")
    }
}

impl InteractiveSessionDriver for FakeDriver {
    fn binding(&self) -> AdapterIdentityBinding {
        self.binding.clone()
    }

    fn vendor_session_id(&self) -> String {
        self.binding.vendor_session_id.clone().unwrap()
    }

    fn active_turn_id(&self) -> Option<String> {
        None
    }

    fn config(&self) -> InteractiveSessionConfig {
        InteractiveSessionConfig::default()
    }

    fn set_model(
        &self,
        _: &str,
        _: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        unreachable!("the FIFO does not configure drivers")
    }

    fn set_thought_level(
        &self,
        _: &str,
        _: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        unreachable!("the FIFO does not configure drivers")
    }

    fn set_mode(
        &self,
        _: &str,
        _: bool,
        _: Duration,
    ) -> Result<InteractiveSessionConfig, VendorAdapterError> {
        unreachable!("the FIFO does not configure drivers")
    }

    fn pending_permissions(&self) -> Vec<InteractivePendingPermission> {
        vec![]
    }

    fn usage_snapshot(&self) -> Option<InteractiveUsageSnapshot> {
        None
    }

    fn operation_support(&self) -> InteractiveOperationSupport {
        use InteractiveOperationCapability::Unsupported;
        InteractiveOperationSupport {
            approvals: Unsupported,
            interrupt: Unsupported,
            reset: Unsupported,
            compact: Unsupported,
            thread_identity: Unsupported,
            usage: Unsupported,
        }
    }

    fn close_session(&self, _: Duration) -> Result<(), VendorAdapterError> {
        unreachable!("the FIFO does not close drivers")
    }
}

#[test]
fn operator_and_wire_commit_to_one_fifo_and_wait_for_idle_after_an_early_end_turn() {
    let dir = TempDir::new().unwrap();
    let hub = hub(&dir);
    let driver = FakeDriver::new(binding(3), accepted());
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        let enqueue = |body, wire_id| {
            start.wait();
            assert!(matches!(
                hub.enqueue_bound_acp_prompt(HOSTED_ID, &driver.binding, input(body), wire_id),
                Ok(Some(_))
            ));
        };
        scope.spawn(move || enqueue("operator", None));
        scope.spawn(move || enqueue("wire", Some(WIRE_ID)));
    });

    let before = hub.session_queue(HOSTED_ID);
    assert_eq!(before.len(), 2);
    assert_ne!(before[0].source, before[1].source);
    assert!(matches!(
        hub.enqueue_bound_acp_prompt(HOSTED_ID, &driver.binding, input("wire"), Some(WIRE_ID)),
        Ok(None)
    ));

    driver.drain_step(&hub);
    // The first request was accepted. Its vendor can report end_turn before
    // its active tool settles, so only the readiness observation can release the next.
    *driver.readiness.lock().unwrap() = AdapterReadiness::Busy;
    driver.drain_step(&hub);
    assert_eq!(driver.deliveries.lock().unwrap().len(), 1);
    assert_eq!(hub.session_queue(HOSTED_ID)[0].id, before[1].id);
    *driver.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;
    driver.drain_step(&hub);
    let delivered: Vec<_> = driver
        .deliveries
        .lock()
        .unwrap()
        .iter()
        .map(|(_, body)| body.clone())
        .collect();
    assert_eq!(
        delivered,
        [before[0].prompt.clone(), before[1].prompt.clone()]
    );

    drop(hub);
    let restarted = self::hub(&dir);
    assert!(matches!(
        restarted.enqueue_bound_acp_prompt(
            HOSTED_ID,
            &driver.binding,
            input("wire"),
            Some(WIRE_ID)
        ),
        Ok(None)
    ));
    assert!(restarted.session_queue(HOSTED_ID).is_empty());
}

#[test]
fn uncertainty_fences_the_fifo_across_restart_and_never_retries_a_turn() {
    let dir = TempDir::new().unwrap();
    let hub = hub(&dir);
    let driver = FakeDriver::new(binding(5), unknown());
    for (body, wire_id) in [("first", None), ("second", Some(WIRE_ID))] {
        assert!(matches!(
            hub.enqueue_bound_acp_prompt(HOSTED_ID, &driver.binding, input(body), wire_id),
            Ok(Some(_))
        ));
    }
    driver.drain_step(&hub);
    let queue = hub.session_queue(HOSTED_ID);
    assert_eq!(queue[0].delivery_state, QueuedDeliveryState::Unconfirmed);
    assert!(hub.remove_queued_prompt(HOSTED_ID, &queue[0].id).is_none());
    assert!(
        hub.claim_queued_for_dispatch(HOSTED_ID, HOSTED_ID, &queue[1].id, false)
            .is_none()
    );
    let request_id = queue[0].acp_request_id.clone().unwrap();
    assert_eq!(
        driver.deliveries.lock().unwrap().as_slice(),
        &[(request_id.clone(), "first".into())]
    );
    drop(hub);

    let restarted = self::hub(&dir);
    let successor = FakeDriver::new(binding(6), accepted());
    successor.drain_step(&restarted);
    assert!(successor.reconciliations.lock().unwrap().is_empty());
    assert!(successor.deliveries.lock().unwrap().is_empty());
    let wrong_conversation = FakeDriver::new(
        binding(5).with_vendor_session_id("different-conversation"),
        accepted(),
    );
    wrong_conversation.drain_step(&restarted);
    assert!(
        wrong_conversation
            .reconciliations
            .lock()
            .unwrap()
            .is_empty()
    );
    assert!(wrong_conversation.deliveries.lock().unwrap().is_empty());
    driver.drain_step(&restarted);
    assert_eq!(
        driver.reconciliations.lock().unwrap().as_slice(),
        std::slice::from_ref(&request_id)
    );
    assert_eq!(
        restarted.session_queue(HOSTED_ID)[1].delivery_state,
        QueuedDeliveryState::Pending
    );
    assert_eq!(driver.deliveries.lock().unwrap().len(), 1);
    *driver.reconciliation_outcome.lock().unwrap() = TurnDeliveryOutcome::Rejected {
        reason: "proved pre-execution rejection".into(),
    };
    driver.drain_step(&restarted);
    driver.drain_step(&restarted);
    assert_eq!(driver.deliveries.lock().unwrap()[1].1, "second");
}

#[test]
fn recovered_sending_claim_is_reconciled_without_redispatch() {
    let dir = TempDir::new().unwrap();
    let hub = hub(&dir);
    let driver = FakeDriver::new(binding(9), accepted());
    assert!(matches!(
        hub.enqueue_bound_acp_prompt(HOSTED_ID, &driver.binding, input("claimed"), None),
        Ok(Some(_))
    ));
    {
        // Publish the exact image a crash after the first possible write would leave.
        let mut queue = hub.prompt_queues.lock().unwrap();
        queue.queues.get_mut(HOSTED_ID).unwrap()[0].delivery_state = QueuedDeliveryState::Sending;
        assert!(queue.checkpoint());
    }
    let request_id = hub.session_queue(HOSTED_ID)[0]
        .acp_request_id
        .clone()
        .unwrap();
    drop(hub);

    let restarted = self::hub(&dir);
    *driver.reconciliation_outcome.lock().unwrap() = accepted();
    driver.drain_step(&restarted);
    assert_eq!(
        driver.reconciliations.lock().unwrap().as_slice(),
        &[request_id]
    );
    assert!(driver.deliveries.lock().unwrap().is_empty());
    assert!(restarted.session_queue(HOSTED_ID).is_empty());
}
