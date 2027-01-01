use super::*;
use crate::HubServerConfig;
use crate::lifecycle::{Caller, DecommissionMode, SpinUpRequest};
use fl_core::store::AgentRegistry;
use fl_core::vendor_adapter::{
    Adapter, InteractiveOperationCapability, InteractiveOperationSupport,
    InteractivePendingPermission, InteractiveSessionConfig, InteractiveSessionProtocol,
    InteractiveUsageSnapshot, PermissionResponder, PermissionResponse, SessionObserver,
    TurnDelivery, TurnInterrupt, TurnReconciliation, VendorAdapterError,
};
use std::sync::{Barrier, Mutex, mpsc};
use tempfile::TempDir;

const HOSTED_ID: &str = "claude:queue";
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
        intended_vendor: Some("claude".into()),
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

fn operation_support() -> InteractiveOperationSupport {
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

#[derive(Debug)]
struct BlockedDriverCall {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

impl BlockedDriverCall {
    fn wait(self) {
        if self.entered.send(()).is_ok() {
            let _ = self.release.recv();
        }
    }
}

#[derive(Debug)]
struct FakeDriver {
    binding: AdapterIdentityBinding,
    readiness: Mutex<AdapterReadiness>,
    deliveries: Mutex<Vec<(String, String)>>,
    reconciliations: Mutex<Vec<String>>,
    closes: Mutex<usize>,
    delivery_outcome: Mutex<TurnDeliveryOutcome>,
    reconciliation_outcome: Mutex<TurnDeliveryOutcome>,
    delivery_block: Mutex<Option<BlockedDriverCall>>,
    reconciliation_block: Mutex<Option<BlockedDriverCall>>,
}

impl FakeDriver {
    fn new(binding: AdapterIdentityBinding, delivery_outcome: TurnDeliveryOutcome) -> Self {
        Self {
            binding,
            readiness: Mutex::new(AdapterReadiness::ReadyIdle),
            deliveries: Mutex::new(vec![]),
            reconciliations: Mutex::new(vec![]),
            closes: Mutex::new(0),
            delivery_outcome: Mutex::new(delivery_outcome),
            reconciliation_outcome: Mutex::new(unknown()),
            delivery_block: Mutex::new(None),
            reconciliation_block: Mutex::new(None),
        }
    }

    fn drain_step(&self, hub: &HubState) {
        if let Some(claim) = hub.claim_acp_queue_head(HOSTED_ID, &self.binding, false)
            && let Some(request) = claim.prepare(self, &self.binding, &|| true)
        {
            claim.execute(self, request, || true);
        }
    }
}

impl Adapter for FakeDriver {
    fn vendor_id(&self) -> &'static str {
        "claude"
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
        if let Some(block) = self.delivery_block.lock().unwrap().take() {
            block.wait();
        }
        self.delivery_outcome.lock().unwrap().clone()
    }
}

impl TurnReconciliation for FakeDriver {
    fn reconcile(&self, request: TurnRequest<'_>, _: Duration) -> TurnDeliveryOutcome {
        assert_eq!(request.binding(), &self.binding);
        self.reconciliations
            .lock()
            .unwrap()
            .push(request.request_id().into());
        if let Some(block) = self.reconciliation_block.lock().unwrap().take() {
            block.wait();
        }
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
        operation_support()
    }

    fn close_session(&self, _: Duration) -> Result<(), VendorAdapterError> {
        *self.closes.lock().unwrap() += 1;
        Ok(())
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
    let (successor_prompt, _) = restarted
        .enqueue_bound_acp_prompt(HOSTED_ID, &successor.binding, input("successor"), None)
        .ok()
        .flatten()
        .expect("successor prompt was admitted");
    successor.drain_step(&restarted);
    assert!(successor.reconciliations.lock().unwrap().is_empty());
    assert!(successor.deliveries.lock().unwrap().is_empty());
    assert!(
        restarted
            .remove_queued_prompt(HOSTED_ID, &successor_prompt.id)
            .is_some()
    );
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

#[derive(Debug, Default)]
struct FakeFactory(Mutex<Vec<Arc<FakeDriver>>>);

impl Adapter for FakeFactory {
    fn vendor_id(&self) -> &'static str {
        "claude"
    }
}

impl fl_core::vendor_adapter::InteractiveSessionFactory for FakeFactory {
    fn launch(
        &self,
        request: &fl_core::vendor_adapter::InteractiveLaunchRequest,
        _: Duration,
    ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
        let mut launches = self.0.lock().unwrap();
        let binding = request
            .binding
            .clone()
            .with_vendor_session_id(format!("native-{}", launches.len()));
        let outcome = if launches.is_empty() {
            unknown()
        } else {
            accepted()
        };
        let driver = Arc::new(FakeDriver::new(binding, outcome));
        launches.push(driver.clone());
        Ok(driver)
    }

    fn resume(
        &self,
        _: &fl_core::vendor_adapter::InteractiveResumeRequest,
        _: Duration,
    ) -> Result<Arc<dyn InteractiveSessionDriver>, VendorAdapterError> {
        unreachable!("the test creates two distinct conversations")
    }

    fn operation_support(&self) -> InteractiveOperationSupport {
        operation_support()
    }
}

fn drain_scheduled(hub: &HubState) {
    assert!(hub.schedule_acp_queue_drain(HOSTED_ID));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while hub
        .prompt_queues
        .lock()
        .unwrap()
        .active_queue_sends
        .contains(HOSTED_ID)
    {
        assert!(
            std::time::Instant::now() < deadline,
            "ACP drain did not finish"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

struct HostedQueueFixture {
    _dir: TempDir,
    hub: HubState,
    factory: Arc<FakeFactory>,
    request: SpinUpRequest,
}

impl HostedQueueFixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let hub = hub(&dir);
        hub.set_acp_wire_socket(Some(dir.path().join("hub-acp.sock")));
        let factory = Arc::new(FakeFactory::default());
        hub.acp_sessions
            .registry
            .register(InteractiveSessionProtocol::AcpV1Stdio, factory.clone());
        crate::settings::update(
            dir.path(),
            serde_json::from_value(json!({"acp_opt_in": true})).unwrap(),
        )
        .unwrap();
        let request = SpinUpRequest {
            session_protocol: fl_core::SessionProtocolKind::AcpV1Stdio,
            persona: "queue".into(),
            project: "test-project".into(),
            role: "assistant".into(),
            vendor: "claude".into(),
            cwd: Some(dir.path().canonicalize().unwrap().to_str().unwrap().into()),
            ..SpinUpRequest::default()
        };
        Self {
            _dir: dir,
            hub,
            factory,
            request,
        }
    }

    fn start(&self) -> Arc<FakeDriver> {
        lifecycle::spin_up_acp_http(
            &self.hub,
            &crate::api::lifecycle_env(&self.hub),
            &self.request,
            "owner",
            Caller::Owner,
        )
        .unwrap();
        self.factory.0.lock().unwrap().last().unwrap().clone()
    }

    fn decommission(&self, mode: DecommissionMode) {
        let record =
            lifecycle::get_hosted_session_by_id(&*self.hub.open_store().unwrap(), HOSTED_ID)
                .unwrap()
                .unwrap();
        lifecycle::decommission_acp_http(
            &self.hub,
            &crate::api::lifecycle_env(&self.hub),
            &record,
            mode,
            "owner",
            Caller::Owner,
        )
        .unwrap();
    }

    fn enqueue(&self, driver: &FakeDriver, body: &str, wire_id: Option<&str>) {
        assert!(matches!(
            self.hub
                .enqueue_acp_prompt(HOSTED_ID, &driver.binding, input(body), wire_id),
            Ok(Some(_))
        ));
    }
}

#[test]
fn blocking_driver_calls_release_workspace_authority_and_fence_only_their_session() {
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let driver = fixture.start();
    fixture.enqueue(&driver, "head", None);
    fixture.enqueue(&driver, "tail", Some(WIRE_ID));
    let request_id = hub.session_queue(HOSTED_ID)[0]
        .acp_request_id
        .clone()
        .unwrap();

    for (block, head_state) in [
        (&driver.delivery_block, QueuedDeliveryState::Sending),
        (
            &driver.reconciliation_block,
            QueuedDeliveryState::Unconfirmed,
        ),
    ] {
        std::thread::scope(|scope| {
            let (entered, entered_rx) = mpsc::channel();
            let (release_tx, release) = mpsc::channel();
            *block.lock().unwrap() = Some(BlockedDriverCall { entered, release });
            let claim = hub
                .claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
                .unwrap();
            let active_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
            scope.spawn(move || claim.run_protected(active_driver));
            entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

            let journal = fixture
                ._dir
                .path()
                .join("state.fls.operator-queue/queue.json");
            let snapshot: serde_json::Value =
                serde_json::from_slice(&std::fs::read(journal).unwrap()).unwrap();
            assert_eq!(
                snapshot["rows"][0]["item"]["delivery_state"],
                json!(head_state)
            );
            assert_eq!(snapshot["rows"][0]["item"]["acp_request_id"], request_id);
            assert_eq!(snapshot["rows"][1]["item"]["delivery_state"], "pending");

            let record = {
                let store = hub.open_store().unwrap();
                let authority = RegistryAuthorityGuard::acquire(&store, true)
                    .expect("a blocked ACP driver call must leave workspace authority available");
                let record = lifecycle::get_hosted_session_by_id(&*store, HOSTED_ID)
                    .unwrap()
                    .unwrap();
                drop(authority);
                record
            };
            assert!(
                hub.claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
                    .is_none()
            );
            let env = crate::api::lifecycle_env(hub);
            let restart = lifecycle::restart_acp_http(hub, &env, &record, "owner");
            assert!(matches!(
                restart,
                Err(lifecycle::LifecycleError::ProtocolConflict {
                    code: "acp_queue_busy",
                    ..
                })
            ));
            for mode in [DecommissionMode::Prepare, DecommissionMode::Teardown] {
                let result = lifecycle::decommission_acp_http(
                    hub,
                    &env,
                    &record,
                    mode,
                    "owner",
                    Caller::Owner,
                );
                assert!(matches!(
                    result,
                    Err(lifecycle::LifecycleError::ProtocolConflict {
                        code: "acp_queue_busy",
                        ..
                    })
                ));
            }
            release_tx.send(()).unwrap();
        });
    }

    assert_eq!(*driver.closes.lock().unwrap(), 0);
    assert_eq!(
        driver.deliveries.lock().unwrap().as_slice(),
        &[(request_id.clone(), "head".into())]
    );
    assert_eq!(
        driver.reconciliations.lock().unwrap().as_slice(),
        &[request_id]
    );
    let queue = hub.session_queue(HOSTED_ID);
    assert_eq!(queue[0].delivery_state, QueuedDeliveryState::Unconfirmed);
    assert_eq!(queue[1].delivery_state, QueuedDeliveryState::Pending);
}

#[test]
fn exited_driver_stays_attached_until_in_flight_delivery_settles() {
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let driver = fixture.start();
    *driver.delivery_outcome.lock().unwrap() = accepted();
    fixture.enqueue(&driver, "head", None);
    let request_id = hub.session_queue(HOSTED_ID)[0]
        .acp_request_id
        .clone()
        .unwrap();
    let record = || {
        let store = hub.open_store().unwrap();
        lifecycle::get_hosted_session_by_id(&*store, HOSTED_ID)
            .unwrap()
            .unwrap()
    };

    std::thread::scope(|scope| {
        let (entered, entered_rx) = mpsc::channel();
        let (release_tx, release) = mpsc::channel();
        *driver.delivery_block.lock().unwrap() = Some(BlockedDriverCall { entered, release });
        let claim = hub
            .claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
            .unwrap();
        let exact_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
        let worker_driver = exact_driver.clone();
        scope.spawn(move || claim.run_protected(worker_driver));
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

        // The child can exit before the response reader delivers its buffered result.
        *driver.readiness.lock().unwrap() = AdapterReadiness::Exited;
        lifecycle::reconcile_and_respawn_hosted_sessions_in_hub(hub).unwrap();
        assert_eq!(record().status, STATUS_RUNNING);
        assert!(
            hub.acp_driver(HOSTED_ID)
                .is_some_and(|current| Arc::ptr_eq(&current, &exact_driver))
        );
        assert_eq!(*driver.closes.lock().unwrap(), 0);
        let queue = hub.session_queue(HOSTED_ID);
        assert_eq!(queue[0].delivery_state, QueuedDeliveryState::Sending);
        assert_eq!(queue[0].acp_request_id.as_ref(), Some(&request_id));

        release_tx.send(()).unwrap();
    });

    assert!(hub.session_queue(HOSTED_ID).is_empty());
    assert_eq!(
        driver.deliveries.lock().unwrap().as_slice(),
        &[(request_id, "head".into())]
    );
    assert!(driver.reconciliations.lock().unwrap().is_empty());
    lifecycle::reconcile_and_respawn_hosted_sessions_in_hub(hub).unwrap();
    let stopped = record();
    assert_eq!(stopped.status, lifecycle::STATUS_STOPPED);
    assert_eq!(stopped.stop_reason.as_deref(), Some("acp_driver_exited"));
    assert!(hub.acp_driver(HOSTED_ID).is_none());
    assert_eq!(*driver.closes.lock().unwrap(), 1);
}

#[test]
fn pending_head_cannot_dispatch_after_decommission_prepare() {
    let fixture = HostedQueueFixture::new();
    let driver = fixture.start();
    *driver.readiness.lock().unwrap() = AdapterReadiness::Busy;
    fixture.enqueue(&driver, "pending", None);
    drain_scheduled(&fixture.hub);
    fixture.decommission(DecommissionMode::Prepare);
    *driver.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;
    drain_scheduled(&fixture.hub);
    assert!(driver.deliveries.lock().unwrap().is_empty());
    assert_eq!(
        fixture.hub.session_queue(HOSTED_ID)[0].delivery_state,
        QueuedDeliveryState::Pending,
    );
}

#[test]
fn pending_head_cannot_dispatch_after_the_same_agent_id_reacquires_the_persona() {
    use fl_core::agent::RegisterAgentArgs;

    let fixture = HostedQueueFixture::new();
    let driver = fixture.start();
    *driver.readiness.lock().unwrap() = AdapterReadiness::Busy;
    fixture.enqueue(&driver, "pending", None);
    drain_scheduled(&fixture.hub);
    {
        let store = fixture.hub.open_store().unwrap();
        let agent = store.agent_by_name("queue").unwrap().unwrap();
        store
            .retire_agent(&agent.id, agent.updated_at.clone(), "owner")
            .unwrap();
        let renewed = store
            .register_agent(RegisterAgentArgs {
                display_name: agent.display_name,
                email: Some(agent.email),
                project: agent.project,
                role: agent.role,
                extra_areas: agent.extra_areas,
                create_area: false,
                replace: true,
                at: agent.updated_at,
                by: "owner".into(),
            })
            .unwrap();
        assert_eq!(renewed.id, agent.id);
    }
    *driver.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;
    drain_scheduled(&fixture.hub);
    assert!(driver.deliveries.lock().unwrap().is_empty());
    assert_eq!(
        fixture.hub.session_queue(HOSTED_ID)[0].delivery_state,
        QueuedDeliveryState::Pending,
    );
}

#[test]
fn decommission_fences_admitted_work_and_a_new_conversation_drains_its_own_fifo() {
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let original = fixture.start();
    *original.readiness.lock().unwrap() = AdapterReadiness::Busy;
    fixture.enqueue(&original, "unknown", Some(WIRE_ID));
    fixture.enqueue(&original, "pending", None);
    drain_scheduled(hub);
    assert!(original.deliveries.lock().unwrap().is_empty());
    *original.readiness.lock().unwrap() = AdapterReadiness::ReadyIdle;
    drain_scheduled(hub);
    assert_eq!(original.deliveries.lock().unwrap().len(), 1);
    {
        // Make reconciliation eligible now so Prepare's durable fence, rather than
        // the process-local backoff, prevents the original driver's second call.
        let mut queue = hub.prompt_queues.lock().unwrap();
        queue.queues.get_mut(HOSTED_ID).unwrap()[0].unconfirmed_since = None;
    }
    fixture.decommission(DecommissionMode::Prepare);
    drain_scheduled(hub);
    assert!(original.reconciliations.lock().unwrap().is_empty());
    assert_eq!(hub.session_queue(HOSTED_ID).len(), 2);
    fixture.decommission(DecommissionMode::Teardown);
    let successor = fixture.start();
    assert!(matches!(
        hub.enqueue_acp_prompt(
            HOSTED_ID,
            &successor.binding,
            input("repeat"),
            Some(WIRE_ID)
        ),
        Ok(None)
    ));
    fixture.enqueue(&successor, "current", None);
    drain_scheduled(hub);
    assert_eq!(successor.deliveries.lock().unwrap()[0].1, "current");
    assert_eq!(original.deliveries.lock().unwrap().len(), 1);
    assert!(successor.reconciliations.lock().unwrap().is_empty());
    let historical = hub.retired_acp_queue(HOSTED_ID);
    assert_eq!(historical.len(), 2);
    assert_eq!(
        historical[0].delivery_state,
        QueuedDeliveryState::Unconfirmed
    );
    assert_eq!(historical[1].delivery_state, QueuedDeliveryState::Pending);
}

#[test]
fn decommissioned_acp_history_does_not_block_the_native_successor() {
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let original = fixture.start();
    fixture.enqueue(&original, "uncertain old prompt", Some(WIRE_ID));
    drain_scheduled(hub);
    let uncertain = hub.session_queue(HOSTED_ID)[0].clone();
    assert_eq!(uncertain.delivery_state, QueuedDeliveryState::Unconfirmed);
    assert!(matches!(
        hub.admit_direct_prompt(
            "native-successor",
            "queue",
            false,
            false,
            input("new prompt")
        ),
        crate::DirectPromptDecision::FencedAlias(_)
    ));

    fixture.decommission(DecommissionMode::Teardown);
    let mut env = crate::api::lifecycle_env(hub);
    env.spawn_runtime = false;
    let native = SpinUpRequest {
        session_protocol: fl_core::SessionProtocolKind::Native,
        ..fixture.request.clone()
    };
    lifecycle::spin_up(
        &*hub.open_store().unwrap(),
        &env,
        &native,
        "owner",
        Caller::Owner,
    )
    .unwrap();
    let HostedQueueFixture {
        _dir,
        hub: previous,
        ..
    } = fixture;
    drop(previous);
    let reopened_hub = self::hub(&_dir);
    let record =
        lifecycle::get_hosted_session_by_id(&*reopened_hub.open_store().unwrap(), HOSTED_ID)
            .unwrap()
            .unwrap();
    assert_eq!(
        record.session_protocol,
        fl_core::SessionProtocolKind::Native
    );
    assert!(!reopened_hub.schedule_acp_queue_drain(HOSTED_ID));
    let retired = reopened_hub.retired_acp_queue(HOSTED_ID);
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].id, uncertain.id);
    assert_eq!(retired[0].acp_request_id, uncertain.acp_request_id);
    assert_eq!(retired[0].delivery_state, QueuedDeliveryState::Unconfirmed);
    assert!(retired[0].retired_acp);
    assert!(
        reopened_hub
            .prompt_queues
            .lock()
            .unwrap()
            .acp_wire_admissions
            .contains(&AcpWireAdmission::new(HOSTED_ID, WIRE_ID))
    );
    let queued = reopened_hub.admit_direct_prompt(
        "native-successor",
        "queue",
        false,
        true,
        input("new prompt"),
    );
    let crate::DirectPromptDecision::Queued(item, _) = queued else {
        panic!("busy native successor should accept a prompt");
    };
    let (claimed, _) = reopened_hub
        .claim_queued_for_dispatch("native-successor", "queue", &item.id, true)
        .expect("native worker can claim only its own prompt");
    assert_eq!(claimed.effective_body, "new prompt");
    assert_eq!(original.deliveries.lock().unwrap().len(), 1);
}

fn seed_unconfirmed_history(hub: &HubState, driver: &FakeDriver, count: usize) {
    let mut queues = hub.prompt_queues.lock().unwrap();
    let mut pin = AcpQueueBinding::capture(&driver.binding).unwrap();
    pin.vendor_session_id = "retired-conversation".into();
    let mut history = Vec::with_capacity(count);
    for _ in 0..count {
        let seq = queues.next_admission_seq();
        let mut item = queues.make_item(HOSTED_ID, input("retired"), seq);
        item.acp_request_id = Some(uuid::Uuid::now_v7().to_string());
        item.acp_binding = Some(pin.clone());
        item.retired_acp = true;
        item.mark_unconfirmed();
        history.push(item);
    }
    queues.retired_acp_prompts.insert(HOSTED_ID.into(), history);
}

#[test]
fn full_acp_history_refuses_decommission_before_any_lifecycle_change() {
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let driver = fixture.start();
    fixture.enqueue(&driver, "current uncertain prompt", Some(WIRE_ID));
    drain_scheduled(hub);
    let active_queue = hub.session_queue(HOSTED_ID);
    assert_eq!(
        active_queue[0].delivery_state,
        QueuedDeliveryState::Unconfirmed
    );

    // Simulate the recovery case where retained evidence and the active prompt
    // predate reservation of history capacity.
    seed_unconfirmed_history(hub, &driver, MAX_RETIRED_ACP_PROMPTS);
    let history = hub.retired_acp_queue(HOSTED_ID);
    let (record, agent) = {
        let store = hub.open_store().unwrap();
        (
            lifecycle::get_hosted_session_by_id(&*store, HOSTED_ID)
                .unwrap()
                .unwrap(),
            store.agent_by_name("queue").unwrap().unwrap(),
        )
    };
    let route = || {
        fl_wire::identity::RouteTable::read_writer_file(&hub.route_files().primary())
            .unwrap()
            .and_then(|routes| routes.get("queue").cloned())
    };
    let original_route = route().unwrap();

    for mode in [DecommissionMode::Prepare, DecommissionMode::Teardown] {
        let error = lifecycle::decommission_acp_http(
            hub,
            &crate::api::lifecycle_env(hub),
            &record,
            mode,
            "owner",
            Caller::Owner,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            lifecycle::LifecycleError::ProtocolConflict {
                code: "acp_queue_history_full",
                ..
            }
        ));
        let store = hub.open_store().unwrap();
        assert_eq!(
            lifecycle::get_hosted_session_by_id(&*store, HOSTED_ID).unwrap(),
            Some(record.clone())
        );
        assert_eq!(store.agent_by_name("queue").unwrap(), Some(agent.clone()));
        assert_eq!(route(), Some(original_route.clone()));
        assert_eq!(hub.acp_driver(HOSTED_ID).unwrap().binding(), driver.binding);
        assert_eq!(*driver.closes.lock().unwrap(), 0);
        assert_eq!(hub.session_queue(HOSTED_ID), active_queue);
        assert_eq!(hub.retired_acp_queue(HOSTED_ID), history);
    }
}

#[test]
fn acp_admission_reserves_history_without_counting_native_prompts() {
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let driver = fixture.start();
    seed_unconfirmed_history(hub, &driver, MAX_RETIRED_ACP_PROMPTS - 1);
    fixture.enqueue(&driver, "last available slot", Some(WIRE_ID));
    assert!(matches!(
        hub.enqueue_acp_prompt(HOSTED_ID, &driver.binding, input("one too many"), None),
        Err(DirectQueueRefusal::Full { .. })
    ));
    assert!(matches!(
        hub.enqueue_acp_prompt(
            HOSTED_ID,
            &driver.binding,
            input("wire retry"),
            Some(WIRE_ID)
        ),
        Ok(None)
    ));
    assert!(matches!(
        hub.admit_direct_prompt(
            "independent-native",
            "independent-native",
            false,
            true,
            input("native")
        ),
        crate::DirectPromptDecision::Queued(..)
    ));
    fixture.decommission(DecommissionMode::Teardown);
    assert_eq!(
        hub.retired_acp_queue(HOSTED_ID).len(),
        MAX_RETIRED_ACP_PROMPTS
    );
}

#[test]
fn drain_claim_drop_reschedules_prompt_enqueued_between_settle_and_drop_without_early_exit_loop() {
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let driver = fixture.start();
    *driver.delivery_outcome.lock().unwrap() = accepted();

    // 1. Prompt 1 is claimed and settled; prompt 2 arrives right before the claim drops
    //    (while active_queue_sends still holds HOSTED_ID), so prompt 2's own schedule call
    //    cannot claim it — Drop for AcpDrainClaim must reschedule and drain prompt 2.
    fixture.enqueue(&driver, "prompt-1", None);
    {
        let claim = hub
            .claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
            .expect("prompt-1 claim");
        let request = claim
            .prepare(&*driver, &driver.binding, &|| true)
            .expect("prompt-1 request");
        claim.execute(&*driver, request, || true);
        // Simulate prompt 2 arriving between settle() removing prompt 1 and Drop releasing
        // active_queue_sends.
        fixture.enqueue(&driver, "prompt-2", None);
        assert!(
            hub.claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
                .is_none(),
            "active_queue_sends still fences concurrent claims before Drop"
        );
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while driver.deliveries.lock().unwrap().len() < 2
        || hub
            .prompt_queues
            .lock()
            .unwrap()
            .active_queue_sends
            .contains(HOSTED_ID)
    {
        assert!(
            std::time::Instant::now() < deadline,
            "prompt-2 was stranded after AcpDrainClaim drop"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let bodies: Vec<String> = driver
        .deliveries
        .lock()
        .unwrap()
        .iter()
        .map(|(_, body)| body.clone())
        .collect();
    assert_eq!(bodies, vec!["prompt-1", "prompt-2"]);
    assert!(hub.session_queue(HOSTED_ID).is_empty());

    // 2. Early exit (driver Busy -> prepare returns None) must NOT set reschedule_after_drop
    //    or spin-loop spawning claims.
    *driver.readiness.lock().unwrap() = AdapterReadiness::Busy;
    fixture.enqueue(&driver, "prompt-busy", None);
    {
        let claim = hub
            .claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
            .expect("prompt-busy claim");
        assert!(claim.prepare(&*driver, &driver.binding, &|| true).is_none());
        assert!(!claim.reschedule_after_drop.load(Ordering::Acquire));
    }
    assert!(
        !hub.prompt_queues
            .lock()
            .unwrap()
            .active_queue_sends
            .contains(HOSTED_ID)
    );
    assert_eq!(driver.deliveries.lock().unwrap().len(), 2);
}

fn shared_auth(hub: &HubState) -> RegistryAuthorityGuard {
    let store = hub.open_store().unwrap();
    let auth = RegistryAuthorityGuard::acquire(&store, false).unwrap();
    drop(store);
    auth
}

fn latch_test_fence(
    hub: &HubState,
    driver: &Arc<FakeDriver>,
    turn_id: &str,
    perm_id: &str,
    attempt_id: &str,
) -> lifecycle::AcpPermissionFenceKey {
    let binding = driver.binding();
    let key = lifecycle::AcpPermissionFenceKey {
        hosted_session_id: HOSTED_ID.into(),
        vendor_session_id: binding.vendor_session_id.clone().unwrap(),
        agent_id: binding.agent_id.clone(),
        generation: binding.generation,
        turn_id: turn_id.into(),
        permission_id: perm_id.into(),
        attempt_id: attempt_id.into(),
    };
    let auth = shared_auth(hub);
    let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
    hub.latch_acp_uncertain_permission_fence(
        &auth,
        HOSTED_ID,
        &dyn_driver,
        key.clone(),
        "allow_once",
        "write-ahead fence latched",
        "owner",
    )
    .unwrap();
    key
}

#[test]
fn permission_fence_blocks_operator_and_wire_pending_claims_but_allows_unconfirmed_reconciliation()
{
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let driver = fixture.start();
    // First driver from FakeFactory defaults to TurnDeliveryOutcome::OutcomeUnknown on deliver.
    fixture.enqueue(&driver, "operator-first", None);
    fixture.enqueue(&driver, "wire-second", Some(WIRE_ID));

    // Latch permission fence before any delivery: claim_acp_queue_head refuses Pending Operator head.
    let key1 = latch_test_fence(hub, &driver, "turn-0", "perm-0", "att-0");
    assert!(
        hub.claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
            .is_none()
    );
    assert!(driver.deliveries.lock().unwrap().is_empty());

    // Clear fence -> deliver operator-first -> transitions to Unconfirmed.
    {
        let auth = shared_auth(hub);
        let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
        hub.clear_acp_uncertain_permission_fence(&auth, HOSTED_ID, &dyn_driver, &key1, "owner")
            .unwrap();
    }
    drain_scheduled(hub);
    assert_eq!(driver.deliveries.lock().unwrap().len(), 1);
    let queue = hub.session_queue(HOSTED_ID);
    assert_eq!(queue.len(), 2);
    assert_eq!(queue[0].delivery_state, QueuedDeliveryState::Unconfirmed);
    assert_eq!(queue[1].delivery_state, QueuedDeliveryState::Pending);
    assert_eq!(queue[1].source, PromptSource::Wire);

    // Re-latch permission fence while queue is [Unconfirmed, Pending(Wire)].
    let _key2 = latch_test_fence(hub, &driver, "turn-1", "perm-1", "att-1");

    // Read-only reconciliation of Unconfirmed head MUST still be claimable and run!
    let mut ws_rx = hub.subscribe();
    *driver.reconciliation_outcome.lock().unwrap() = TurnDeliveryOutcome::Rejected {
        reason: "proved pre-execution rejection".into(),
    };
    let claim = hub
        .claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
        .expect("Unconfirmed head must not be blocked by permission fence");
    let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
    claim.run_protected(dyn_driver);
    drop(claim);
    assert!(
        !hub.prompt_queues
            .lock()
            .unwrap()
            .active_queue_sends
            .contains(HOSTED_ID)
    );

    assert_eq!(driver.reconciliations.lock().unwrap().len(), 1);
    // Even though reconciliation returned Rejected, queue_updated broadcast MUST keep is_busy=true
    // because the permission fence is still latched!
    let queue_updated = std::iter::from_fn(|| ws_rx.try_recv().ok())
        .find(|frame| frame.channel == "session" && frame.event == "queue_updated")
        .expect("queue_updated broadcast on reconcile settlement");
    assert_eq!(queue_updated.data["is_busy"], true);

    // Now the Wire Pending row is at head, and MUST remain fenced (0 extra deliver() calls).
    assert!(
        hub.claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
            .is_none(),
        "Pending Wire head must stay blocked while permission fence is latched"
    );
    drain_scheduled(hub);
    assert_eq!(driver.deliveries.lock().unwrap().len(), 1);
    let remaining = hub.session_queue(HOSTED_ID);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].source, PromptSource::Wire);
    assert_eq!(remaining[0].delivery_state, QueuedDeliveryState::Pending);
}

#[test]
fn pre_dispatch_permission_fence_race_restores_sending_head_without_deliver() {
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let driver = fixture.start();
    *driver.delivery_outcome.lock().unwrap() = accepted();
    fixture.enqueue(&driver, "operator-raced", None);
    fixture.enqueue(&driver, "wire-behind", Some(WIRE_ID));

    // Take claim BEFORE any permission fence exists.
    let claim = hub
        .claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
        .expect("claim acquired before fence latches");
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let active_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();

    std::thread::scope(|scope| {
        scope.spawn(move || {
            let _gate = crate::acp_queue::test_hooks::arm_pre_deliver_gate(entered_tx, release_rx);
            claim.run_protected(active_driver);
        });

        // Deterministic rendezvous AFTER prepare()/persist_sending() and BEFORE driver.deliver().
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker paused right before driver.deliver()");

        // Verify head is currently persisted as Sending.
        assert_eq!(
            hub.session_queue(HOSTED_ID)[0].delivery_state,
            QueuedDeliveryState::Sending
        );

        // Concurrently latch a durable write-ahead permission fence!
        let _fence = latch_test_fence(hub, &driver, "turn-race", "perm-race", "att-race");

        // Release worker; pre-dispatch fence check must abort without calling driver.deliver()
        // and restore head cleanly from Sending back to Pending.
        release_tx.send(()).unwrap();
    });

    assert!(
        driver.deliveries.lock().unwrap().is_empty(),
        "already-taken claim must NOT call driver.deliver() once permission fence latches"
    );
    let queue = hub.session_queue(HOSTED_ID);
    assert_eq!(queue.len(), 2);
    assert_eq!(queue[0].prompt, "operator-raced");
    assert_eq!(queue[0].delivery_state, QueuedDeliveryState::Pending);
    assert_eq!(queue[1].prompt, "wire-behind");
    assert_eq!(queue[1].delivery_state, QueuedDeliveryState::Pending);

    // Verify the persisted queue journal also reflects Pending (not Sending or Unconfirmed).
    let journal = fixture
        ._dir
        .path()
        .join("state.fls.operator-queue/queue.json");
    let snapshot: serde_json::Value =
        serde_json::from_slice(&std::fs::read(journal).unwrap()).unwrap();
    assert_eq!(snapshot["rows"][0]["item"]["delivery_state"], "pending");
    assert_eq!(snapshot["rows"][1]["item"]["delivery_state"], "pending");

    // Subsequent claim attempts stay fenced.
    assert!(
        hub.claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
            .is_none()
    );
}

#[test]
fn pre_dispatch_dispatch_authority_and_prepare_block_already_taken_claim_when_fenced() {
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let driver = fixture.start();
    *driver.delivery_outcome.lock().unwrap() = accepted();
    fixture.enqueue(&driver, "already-claimed-head", None);

    // 1. Claim acquired before fence latches -> dispatch_authority rejects Pending head cleanly.
    let claim = hub
        .claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
        .expect("claim before fence");
    let _fence = latch_test_fence(hub, &driver, "turn-auth", "perm-auth", "att-auth");
    assert!(claim.dispatch_authority(driver.as_ref()).is_none());
    // 2. prepare() also refuses Pending head without persisting Sending.
    assert!(
        claim
            .prepare(driver.as_ref(), &driver.binding, &|| true)
            .is_none()
    );
    drop(claim);

    assert!(driver.deliveries.lock().unwrap().is_empty());
    assert_eq!(
        hub.session_queue(HOSTED_ID)[0].delivery_state,
        QueuedDeliveryState::Pending
    );
}

#[test]
fn settle_rejected_fails_closed_busy_when_driver_is_closing_or_absent() {
    let fixture = HostedQueueFixture::new();
    let hub = &fixture.hub;
    let driver = fixture.start();
    let dyn_driver: Arc<dyn InteractiveSessionDriver> = driver.clone();
    *driver.reconciliation_outcome.lock().unwrap() = TurnDeliveryOutcome::Rejected {
        reason: "proved pre-execution rejection".into(),
    };

    // 1. Control: live non-closing driver with no permission fences -> Rejected sets is_busy=false.
    fixture.enqueue(&driver, "control-rejected", None);
    drain_scheduled(hub);
    assert_eq!(
        hub.session_queue(HOSTED_ID)[0].delivery_state,
        QueuedDeliveryState::Unconfirmed
    );
    let mut ws_rx = hub.subscribe();
    let claim = hub
        .claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
        .expect("control unconfirmed claim");
    claim.run_protected(Arc::clone(&dyn_driver));
    drop(claim);
    let control_event = std::iter::from_fn(|| ws_rx.try_recv().ok())
        .find(|frame| frame.channel == "session" && frame.event == "queue_updated")
        .expect("queue_updated broadcast for control reject");
    assert_eq!(control_event.data["is_busy"], false);

    // 2. Driver marked closing while reconcile is in flight (no fences latched) -> fails closed.
    fixture.enqueue(&driver, "closing-rejected", None);
    drain_scheduled(hub);
    assert_eq!(
        hub.session_queue(HOSTED_ID)[0].delivery_state,
        QueuedDeliveryState::Unconfirmed
    );
    let mut ws_rx = hub.subscribe();
    std::thread::scope(|scope| {
        let (entered, entered_rx) = mpsc::channel();
        let (release_tx, release) = mpsc::channel();
        *driver.reconciliation_block.lock().unwrap() = Some(BlockedDriverCall { entered, release });
        let claim = hub
            .claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
            .expect("closing unconfirmed claim");
        let worker_driver = Arc::clone(&dyn_driver);
        scope.spawn(move || claim.run_protected(worker_driver));
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        hub.set_acp_driver_closing_for_test(HOSTED_ID, true);
        release_tx.send(()).unwrap();
    });
    let closing_event = std::iter::from_fn(|| ws_rx.try_recv().ok())
        .find(|frame| frame.channel == "session" && frame.event == "queue_updated")
        .expect("queue_updated broadcast for closing driver reject");
    assert_eq!(
        closing_event.data["is_busy"], true,
        "closing driver on Rejected settlement must fail closed to is_busy: true"
    );
    hub.set_acp_driver_closing_for_test(HOSTED_ID, false);

    // 3. Driver removed (absent) while reconcile is in flight (no fences latched) -> fails closed.
    fixture.enqueue(&driver, "absent-rejected", None);
    drain_scheduled(hub);
    assert_eq!(
        hub.session_queue(HOSTED_ID)[0].delivery_state,
        QueuedDeliveryState::Unconfirmed
    );
    let mut ws_rx = hub.subscribe();
    std::thread::scope(|scope| {
        let (entered, entered_rx) = mpsc::channel();
        let (release_tx, release) = mpsc::channel();
        *driver.reconciliation_block.lock().unwrap() = Some(BlockedDriverCall { entered, release });
        let claim = hub
            .claim_acp_queue_head(HOSTED_ID, &driver.binding, false)
            .expect("absent unconfirmed claim");
        let worker_driver = Arc::clone(&dyn_driver);
        scope.spawn(move || claim.run_protected(worker_driver));
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        assert!(
            hub.remove_exited_acp_driver(HOSTED_ID, &dyn_driver)
                .is_some()
        );
        release_tx.send(()).unwrap();
    });
    let absent_event = std::iter::from_fn(|| ws_rx.try_recv().ok())
        .find(|frame| frame.channel == "session" && frame.event == "queue_updated")
        .expect("queue_updated broadcast for absent driver reject");
    assert_eq!(
        absent_event.data["is_busy"], true,
        "absent driver on Rejected settlement must fail closed to is_busy: true"
    );
}
