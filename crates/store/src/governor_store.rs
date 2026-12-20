//! Persistent [`GovernorStore`] over an [`AnyStore`] (Record #97).
//!
//! State lives in ONE Runtime state entry (Workspace scope, slug
//! `gate-governor-state`) holding the JSON snapshot of the in-memory
//! governor engine. Updates load the snapshot and its head revision, run
//! the `MemGovernorStore` logic, and commit changed snapshots only if the
//! revision still matches. A revision mismatch triggers a bounded retry
//! from a fresh snapshot.

use std::sync::Mutex;

use fl_core::governor::{
    AdmissionOutcome, AdmissionRequest, GovernorError, GovernorPolicy, GovernorSnapshot,
    GovernorStore, MemGovernorStore, ReplayDecision, ReplayRecordAction, ReplayRequest,
    SettleRequest,
};
use fl_core::state::{
    MergeMode, RuntimeEntry, SensitivityPatch, StateConcern, StatePayload, StateScope,
    UpsertStateArgs,
};
use fl_core::store::StateStore;
use fl_core::{At, Permit, RevisionId};

use crate::AnyStore;

pub const GOVERNOR_STATE_SLUG: &str = "gate-governor-state";
pub const FAILOVER_JOURNAL_SLUG: &str = "failover-journal";
pub const FAILOVER_JOURNAL_CAP: usize = 200;
const STATE_UPDATE_ATTEMPTS: usize = 16;

/// [`GovernorStore`] persisted in an [`AnyStore`]'s Runtime state.
pub struct PersistentGovernorStore {
    store: AnyStore,
    policy: GovernorPolicy,
    lock: Mutex<()>,
}

impl PersistentGovernorStore {
    pub fn new(store: AnyStore) -> Self {
        Self::with_policy(store, GovernorPolicy::default())
    }
    pub fn with_policy(store: AnyStore, policy: GovernorPolicy) -> Self {
        Self {
            store,
            policy,
            lock: Mutex::new(()),
        }
    }

    /// Missing entry means a fresh governor. A present but corrupt or
    /// unparseable snapshot is `GovernorError::Unavailable`, never a
    /// silent reset to fresh state.
    fn load(&self) -> Result<(GovernorSnapshot, Option<RevisionId>), GovernorError> {
        let Some(entry) = self
            .store
            .get_state_by_key(
                &StateScope::Workspace,
                StateConcern::Runtime,
                GOVERNOR_STATE_SLUG,
            )
            .map_err(|_| GovernorError::Unavailable)?
        else {
            return Ok((MemGovernorStore::new(self.policy.clone()).snapshot(), None));
        };
        let StatePayload::Runtime(runtime) = entry.payload else {
            return Err(GovernorError::Unavailable);
        };
        let json = runtime.value.as_str().ok_or(GovernorError::Unavailable)?;
        let snapshot = serde_json::from_str(json).map_err(|_| GovernorError::Unavailable)?;
        Ok((snapshot, Some(entry.head_revision)))
    }

    /// Returns false when the stored head differs from the expected revision.
    fn save(
        &self,
        snapshot: &GovernorSnapshot,
        expected: Option<&RevisionId>,
    ) -> Result<bool, GovernorError> {
        let json = serde_json::to_string(snapshot).map_err(|_| GovernorError::Unavailable)?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        self.store
            .upsert_state_if_current(
                UpsertStateArgs {
                    scope: StateScope::Workspace,
                    slug: GOVERNOR_STATE_SLUG.to_string(),
                    sensitivity: SensitivityPatch::Inherit,
                    payload: StatePayload::Runtime(RuntimeEntry {
                        value: serde_json::Value::String(json),
                        merge_mode: MergeMode::LastWriter,
                    }),
                    at: At::from_unix_millis(now_ms),
                    by: "gate-governor".to_string(),
                },
                expected,
            )
            .map(|entry| entry.is_some())
            .map_err(|e| GovernorError::Invalid(e.to_string()))
    }

    /// Apply the operation to an isolated snapshot. Read-only results take effect at
    /// the read. A proposed update may be recomputed on a newer revision.
    fn with_state<T>(
        &self,
        f: impl Fn(GovernorSnapshot) -> Result<(T, Option<GovernorSnapshot>), GovernorError>,
    ) -> Result<T, GovernorError> {
        let _g = self.lock.lock().map_err(|_| GovernorError::Unavailable)?;
        for _ in 0..STATE_UPDATE_ATTEMPTS {
            let (snapshot, revision) = self.load()?;
            let (out, update) = f(snapshot)?;
            let Some(update) = update else {
                return Ok(out);
            };
            if self.save(&update, revision.as_ref())? {
                return Ok(out);
            }
        }
        Err(GovernorError::Unavailable)
    }
}

/// Evict oldest finished entries to fit the cap; never evict
/// `Dispatching`. Err(Unavailable) when unfinished alone exceed the cap.
fn cap_failover_journal(
    entries: &[fl_core::failover::AttemptJournalEntry],
) -> Result<Vec<fl_core::failover::AttemptJournalEntry>, GovernorError> {
    use fl_core::failover::AttemptState;
    let mut out = entries.to_vec();
    while out.len() > FAILOVER_JOURNAL_CAP {
        match out
            .iter()
            .position(|e| e.state != AttemptState::Dispatching)
        {
            Some(pos) => {
                out.remove(pos);
            }
            None => return Err(GovernorError::Unavailable),
        }
    }
    Ok(out)
}

impl GovernorStore for PersistentGovernorStore {
    fn reserve(
        &self,
        req: &AdmissionRequest,
        now_ms: u64,
    ) -> Result<AdmissionOutcome, GovernorError> {
        self.with_state(|snapshot| {
            let mem = MemGovernorStore::from_snapshot(snapshot);
            let outcome = mem.reserve(req, now_ms)?;
            // The policy engine checks every scope before consuming any capacity.
            let update = matches!(outcome, AdmissionOutcome::Admitted(_)).then(|| mem.snapshot());
            Ok((outcome, update))
        })
    }
    fn settle(&self, req: &SettleRequest) -> Result<(), GovernorError> {
        self.with_state(|snapshot| {
            let already_settled = snapshot
                .permits
                .get(&req.permit_id)
                .is_some_and(|record| record.settled);
            let mem = MemGovernorStore::from_snapshot(snapshot);
            mem.settle(req)?;
            Ok(((), (!already_settled).then(|| mem.snapshot())))
        })
    }
    fn record_and_check_replay(
        &self,
        req: &ReplayRequest,
    ) -> Result<ReplayDecision, GovernorError> {
        self.with_state(|snapshot| {
            // Clearing an absent record or recording an identical outcome can be a no-op.
            let replay_before = match req.record {
                Some(ReplayRecordAction::ClearDispatching | ReplayRecordAction::Outcome(_)) => {
                    Some(snapshot.replay.clone())
                }
                _ => None,
            };
            let mem = MemGovernorStore::from_snapshot(snapshot);
            let decision = mem.record_and_check_replay(req)?;
            let update = req
                .record
                .is_some()
                .then(|| mem.snapshot())
                .filter(|updated| replay_before.as_ref() != Some(&updated.replay));
            Ok((decision, update))
        })
    }
    fn unconfirmed_permits(&self) -> Vec<Permit> {
        // Read-only: no save needed.
        let _g = match self.lock.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        self.load()
            .map(|(snapshot, _)| MemGovernorStore::from_snapshot(snapshot).unconfirmed_permits())
            .unwrap_or_default()
    }
    fn load_failover_journal(
        &self,
    ) -> Result<Vec<fl_core::failover::AttemptJournalEntry>, GovernorError> {
        let entry = self
            .store
            .get_state_by_key(
                &StateScope::Workspace,
                StateConcern::Runtime,
                FAILOVER_JOURNAL_SLUG,
            )
            .map_err(|_| GovernorError::Unavailable)?;
        match entry {
            Some(e) => match &e.payload {
                StatePayload::Runtime(r) => {
                    let json = r.value.as_str().ok_or(GovernorError::Unavailable)?;
                    serde_json::from_str(json).map_err(|_| GovernorError::Unavailable)
                }
                _ => Err(GovernorError::Unavailable),
            },
            None => Ok(Vec::new()),
        }
    }
    fn save_failover_journal(
        &self,
        entries: &[fl_core::failover::AttemptJournalEntry],
    ) -> Result<(), GovernorError> {
        // Never evict unfinished (`Dispatching`) entries; evict finished
        // only. Full of unfinished -> Unavailable (JournalUnavailable).
        let capped = cap_failover_journal(entries)?;
        let json = serde_json::to_string(&capped).map_err(|_| GovernorError::Unavailable)?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        self.store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: FAILOVER_JOURNAL_SLUG.to_string(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: serde_json::Value::String(json),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: At::from_unix_millis(now_ms),
                by: "gate-failover".to_string(),
            })
            .map(|_| ())
            .map_err(|e| GovernorError::Invalid(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fl_core::governor::{Principal, SettledOutcome};

    fn req(units: u64) -> AdmissionRequest {
        AdmissionRequest::new(Principal::Owner, "proj", "api.example.com/v1", units)
    }

    fn policy1000() -> GovernorPolicy {
        GovernorPolicy {
            budget_units_per_scope: 1000,
            ..Default::default()
        }
    }

    #[test]
    fn refused_reservations_leave_snapshot_head_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("governor.fls");
        let policy = GovernorPolicy {
            freshness_max_age_ms: 100,
            ..policy1000()
        };
        let governor = PersistentGovernorStore::with_policy(
            crate::FerroStore::open(&path).unwrap().into(),
            policy,
        );
        let mut stale = req(1);
        stale.quota_observed_at_ms = Some(0);

        let assert_refused_without_advancing = || {
            let head = governor.load().unwrap().1;
            assert!(matches!(
                governor.reserve(&stale, 1_000).unwrap(),
                AdmissionOutcome::Deferred { .. }
            ));
            assert_eq!(governor.load().unwrap().1, head);
            assert!(matches!(
                governor.reserve(&req(1_001), 1_000).unwrap(),
                AdmissionOutcome::Denied { .. }
            ));
            assert_eq!(governor.load().unwrap().1, head);
        };
        assert!(governor.load().unwrap().1.is_none());
        assert_refused_without_advancing();
        assert!(matches!(
            governor.reserve(&req(1), 1_000).unwrap(),
            AdmissionOutcome::Admitted(_)
        ));
        assert!(governor.load().unwrap().1.is_some());
        assert_refused_without_advancing();
    }

    #[test]
    fn settlement_commits_during_denial_burst() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("governor.fls");
        let policy = GovernorPolicy {
            concurrency_per_scope: 2,
            ..policy1000()
        };
        let connect = || {
            PersistentGovernorStore::with_policy(
                crate::FerroStore::open(&path).unwrap().into(),
                policy.clone(),
            )
        };
        let governor = connect();
        let denier = connect();
        let AdmissionOutcome::Admitted(permit) = governor.reserve(&req(10), 1_000).unwrap() else {
            panic!("initial reservation must be admitted");
        };
        let request = SettleRequest {
            permit_id: permit.id,
            actual_units: 4,
            outcome: SettledOutcome::Executed,
            complete: true,
        };
        let denied = req(1_001);
        governor
            .with_state(|snapshot| {
                let mem = MemGovernorStore::from_snapshot(snapshot);
                mem.settle(&request)?;
                // Repeat the interleaving on every retry, including the last possible attempt.
                for _ in 0..STATE_UPDATE_ATTEMPTS {
                    assert!(matches!(
                        denier.reserve(&denied, 2_000)?,
                        AdmissionOutcome::Denied { .. }
                    ));
                }
                Ok(((), Some(mem.snapshot())))
            })
            .unwrap();
        assert!(denier.unconfirmed_permits().is_empty());
        assert!(matches!(
            denier.reserve(&req(997), 2_000).unwrap(),
            AdmissionOutcome::Denied { .. }
        ));
        assert!(matches!(
            denier.reserve(&req(996), 2_000).unwrap(),
            AdmissionOutcome::Admitted(_)
        ));
    }

    #[test]
    fn repeating_settlement_does_not_advance_snapshot_head() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::open_redb(&dir.path().join("governor.redb")).unwrap();
        let governor = PersistentGovernorStore::with_policy(store, policy1000());
        let AdmissionOutcome::Admitted(permit) = governor.reserve(&req(10), 1_000).unwrap() else {
            panic!("initial reservation must be admitted");
        };
        let request = SettleRequest {
            permit_id: permit.id,
            actual_units: 4,
            outcome: SettledOutcome::Executed,
            complete: true,
        };
        governor.settle(&request).unwrap();
        let head = governor.load().unwrap().1;
        governor.settle(&request).unwrap();
        assert_eq!(governor.load().unwrap().1, head);
    }

    #[test]
    fn replay_advances_snapshot_head_only_on_changes() {
        use fl_core::governor::{
            LogicalOperationId, RecordedOutcome, ReplayAttempt, SideEffectClass,
        };

        let dir = tempfile::tempdir().unwrap();
        let store = crate::open_redb(&dir.path().join("governor.redb")).unwrap();
        let governor = PersistentGovernorStore::with_policy(store, policy1000());
        let mut request = ReplayRequest {
            attempt: ReplayAttempt {
                operation: LogicalOperationId {
                    digest: "operation".into(),
                    principal: Principal::Owner,
                    project: "proj".into(),
                    endpoint_set_digest: "endpoints".into(),
                },
                endpoint: "api.example.com/v1".into(),
                original_key: None,
                side_effect_class: SideEffectClass::SideEffectful,
                owner_fresh_action: false,
            },
            now_ms: 1_000,
            record: None,
        };

        let executed = Some(ReplayRecordAction::Outcome(RecordedOutcome::Executed));
        for (record, changed) in [
            (None, false),
            (Some(ReplayRecordAction::ClearDispatching), false),
            (Some(ReplayRecordAction::Dispatching), true),
            (None, false),
            (Some(ReplayRecordAction::ClearDispatching), true),
            (executed.clone(), true),
            (executed, false),
        ] {
            let head = governor.load().unwrap().1;
            request.record = record;
            governor.record_and_check_replay(&request).unwrap();
            assert_eq!(governor.load().unwrap().1 != head, changed, "{request:?}");
        }
    }

    #[test]
    fn corrupt_snapshot_is_unavailable_not_fresh() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("fl.redb");
        let store = crate::open_store(&path).unwrap();
        // Plant a corrupt snapshot directly.
        store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: GOVERNOR_STATE_SLUG.to_string(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: serde_json::Value::String("not-json{{{".into()),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: At::from_unix_millis(1_000),
                by: "test".to_string(),
            })
            .unwrap();
        let gov = PersistentGovernorStore::with_policy(store, policy1000());
        assert_eq!(gov.reserve(&req(1), 1_000), Err(GovernorError::Unavailable));
    }

    #[test]
    fn failover_journal_persists_and_corrupt_is_strict() {
        use fl_core::failover::{AttemptJournalEntry, AttemptState};
        use fl_core::governor::GovernorStore as _;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("fl.redb");
        let entry = AttemptJournalEntry {
            logical_operation_id: "op-crash".into(),
            attempt_index: 0,
            endpoint: "https://a.example/x".into(),
            state: AttemptState::Dispatching,
            at_ms: 100,
        };
        let s1 =
            PersistentGovernorStore::with_policy(crate::open_store(&path).unwrap(), policy1000());
        s1.save_failover_journal(std::slice::from_ref(&entry))
            .unwrap();
        // New instance over same store: Dispatching without finish is visible (uncertain).
        let s2 =
            PersistentGovernorStore::with_policy(crate::open_store(&path).unwrap(), policy1000());
        let loaded = s2.load_failover_journal().unwrap();
        assert_eq!(loaded, vec![entry]);
        assert_eq!(loaded[0].state, AttemptState::Dispatching);
        // Corrupt journal is strict Unavailable, never a silent reset.
        s2.store
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: FAILOVER_JOURNAL_SLUG.to_string(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: serde_json::Value::String("not-json{{{".into()),
                    merge_mode: MergeMode::LastWriter,
                }),
                at: At::from_unix_millis(1_000),
                by: "test".to_string(),
            })
            .unwrap();
        assert_eq!(s2.load_failover_journal(), Err(GovernorError::Unavailable));
    }

    #[test]
    fn dispatching_survives_journal_cap_pressure() {
        use fl_core::failover::{AttemptJournalEntry, AttemptState};
        let live = AttemptJournalEntry {
            logical_operation_id: "op-live".into(),
            attempt_index: 0,
            endpoint: "https://a.example/x".into(),
            state: AttemptState::Dispatching,
            at_ms: 1,
        };
        let mut entries = vec![live.clone()];
        for i in 0..(FAILOVER_JOURNAL_CAP + 10) {
            entries.push(AttemptJournalEntry {
                logical_operation_id: format!("op-{i}"),
                attempt_index: 0,
                endpoint: "https://a.example/x".into(),
                state: AttemptState::Executed,
                at_ms: 1,
            });
        }
        let capped = cap_failover_journal(&entries).unwrap();
        assert_eq!(capped.len(), FAILOVER_JOURNAL_CAP);
        assert!(capped.contains(&live), "Dispatching must survive cap");
        let unfinished: Vec<_> = (0..=FAILOVER_JOURNAL_CAP)
            .map(|i| AttemptJournalEntry {
                logical_operation_id: format!("op-u-{i}"),
                attempt_index: 0,
                endpoint: "https://a.example/x".into(),
                state: AttemptState::Dispatching,
                at_ms: 1,
            })
            .collect();
        assert_eq!(
            cap_failover_journal(&unfinished),
            Err(GovernorError::Unavailable)
        );
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_reservations_over_one_served_store_admit_one_per_round() {
        use crate::{FerroStore, FerroStoreServer};
        use std::sync::Barrier;
        use std::thread;

        const CONTENDERS: usize = 8;
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("governor.sock");
        let store = FerroStore::open(dir.path().join("governor.fls")).unwrap();
        let _server = FerroStoreServer::bind_unix(&socket, store).unwrap();
        let uri = format!("unix://{}", socket.display());
        let policy = GovernorPolicy {
            concurrency_per_scope: 1,
            ..policy1000()
        };
        let connect = || {
            let store = FerroStore::connect_uri(&uri).unwrap();
            PersistentGovernorStore::with_policy(store.into(), policy.clone())
        };
        let observer = connect();
        let settler = connect();
        for (units, now_ms) in [(10, 1_000), (996, 2_000)] {
            let contenders: Vec<_> = (0..CONTENDERS).map(|_| connect()).collect();
            let start = Barrier::new(CONTENDERS);
            let request = req(units);
            let outcomes = thread::scope(|scope| {
                let threads: Vec<_> = contenders
                    .iter()
                    .map(|governor| {
                        scope.spawn(|| {
                            start.wait();
                            governor.reserve(&request, now_ms).unwrap()
                        })
                    })
                    .collect();
                threads
                    .into_iter()
                    .map(|worker| worker.join().unwrap())
                    .collect::<Vec<_>>()
            });

            let mut admitted = Vec::new();
            for outcome in outcomes {
                match outcome {
                    AdmissionOutcome::Admitted(permit) => admitted.push(permit),
                    AdmissionOutcome::Deferred { reason, .. } => {
                        assert!(reason.starts_with("concurrency_exhausted:"), "{reason}");
                    }
                    other => panic!("unexpected admission outcome: {other:?}"),
                }
            }
            assert_eq!(admitted.len(), 1, "admissions: {admitted:?}");
            assert_eq!(observer.unconfirmed_permits(), admitted);
            settler
                .settle(&SettleRequest {
                    permit_id: admitted.pop().unwrap().id,
                    actual_units: 4,
                    outcome: SettledOutcome::Executed,
                    complete: true,
                })
                .unwrap();
            assert!(observer.unconfirmed_permits().is_empty());
            assert!(matches!(
                observer.reserve(&req(997), now_ms).unwrap(),
                AdmissionOutcome::Denied { reason } if reason.starts_with("budget_exhausted:")
            ));
        }
    }

    #[test]
    fn reservation_is_recomputed_after_concurrent_settlement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("governor.fls");
        let policy = GovernorPolicy {
            concurrency_per_scope: 2,
            ..policy1000()
        };
        let governor =
            PersistentGovernorStore::with_policy(crate::open_store(&path).unwrap(), policy.clone());
        let settler =
            PersistentGovernorStore::with_policy(crate::open_store(&path).unwrap(), policy);
        let AdmissionOutcome::Admitted(first) = governor.reserve(&req(10), 1_000).unwrap() else {
            panic!("initial reservation must be admitted");
        };
        let settle = std::cell::Cell::new(Some(SettleRequest {
            permit_id: first.id,
            actual_units: 4,
            outcome: SettledOutcome::Executed,
            complete: true,
        }));

        let outcome = governor
            .with_state(|snapshot| {
                let mem = MemGovernorStore::from_snapshot(snapshot);
                let outcome = mem.reserve(&req(990), 2_000)?;
                if let Some(request) = settle.take() {
                    // Advance the head after the first decision, before its save.
                    settler.settle(&request)?;
                }
                assert!(matches!(outcome, AdmissionOutcome::Admitted(_)));
                Ok((outcome, Some(mem.snapshot())))
            })
            .unwrap();
        let AdmissionOutcome::Admitted(second) = outcome else {
            panic!("reservation must be admitted after settlement, got {outcome:?}");
        };
        assert_eq!(settler.unconfirmed_permits(), vec![second]);
    }

    #[test]
    fn reserve_persists_across_instances_and_settle_persists() {
        // Two instances over the same file-backed store: a reservation made
        // on one must be visible to a fresh instance (persistence), and a
        // settle through the second must persist to a third.
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("fl.redb");

        let s1 =
            PersistentGovernorStore::with_policy(crate::open_store(&path).unwrap(), policy1000());
        let permit = match s1.reserve(&req(10), 1_000).unwrap() {
            AdmissionOutcome::Admitted(p) => p,
            other => panic!("expected admitted, got {other:?}"),
        };
        // Fresh instance over the same store sees the reservation:
        // budget 1000 default, reserved 10, so 991 more is denied project-wide? Use unconfirmed.
        let s2 =
            PersistentGovernorStore::with_policy(crate::open_store(&path).unwrap(), policy1000());
        let unconfirmed = s2.unconfirmed_permits();
        assert!(
            unconfirmed.iter().any(|p| p.id == permit.id),
            "new instance must see reservation: {unconfirmed:?}"
        );
        // Settle through s2 persists.
        s2.settle(&SettleRequest {
            permit_id: permit.id.clone(),
            actual_units: 4,
            outcome: SettledOutcome::Executed,
            complete: true,
        })
        .unwrap();
        let s3 =
            PersistentGovernorStore::with_policy(crate::open_store(&path).unwrap(), policy1000());
        assert!(
            !s3.unconfirmed_permits().iter().any(|p| p.id == permit.id),
            "settled permit must not remain unconfirmed on a fresh instance"
        );
        // Budget charge persisted: a fresh MemGovernorStore would have 0 used;
        // reserve 997 (4 used + 997 > 1000) must be denied on endpoint scope? Default
        // budget checks all scopes at 1000: 4+997=1001>1000 => Denied.
        match s3.reserve(&req(997), 2_000).unwrap() {
            AdmissionOutcome::Denied { .. } => {}
            other => panic!("expected denied after persisted charge, got {other:?}"),
        }
    }
}
