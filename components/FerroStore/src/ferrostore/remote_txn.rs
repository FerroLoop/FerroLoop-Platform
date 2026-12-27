//! The client side of a remote transaction (spec §6.1): a `Txn` whose base
//! is a read session on the server, not a state in this process.
//!
//! Each read primitive is one `txn_read` against the session's pinned
//! snapshot; the first read opens the session. An answer is cached for the
//! rest of the body, and recorded once in the read set with the hash the
//! server computed. A read the overlay answers alone (the body's own put or
//! delete of that document, its own create of a column table or a vector
//! collection) asks nothing and is not recorded; a scan or a query merges the
//! overlay over the base, so the base's answer is fetched and recorded whole.
//!
//! A read whose RPC fails records its error, answers as if empty, and every
//! later read answers the same without asking: the transaction then returns
//! that error, whatever the body returned.

use super::doc::{self, RevisionFilter, STATE_REVISIONS};
use super::layout::backend;
use super::server::RemoteShared;
use super::session::{Pinned, ReadKey, ReadSet, STATE_REVISIONS_PAGE_KEYS};
use super::vector::VectorParams;
use fl_core::{StoreError, state::StateRevision};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

const REVISION_PAGE_METHOD: &str = "state_revisions_page";
const REVISION_PAGE_UNSUPPORTED: &str = "no such method `state_revisions_page`";
const LEGACY_READ_PRIMITIVES: &str = "`, expected one of `get`, `scan`, `query`, `columns`, `vector_params`, `get_vector`, `inventory`";

#[derive(Clone, Copy)]
enum ImportReads {
    Unknown,
    Supported,
    Legacy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportRevisionPage {
    rows: Vec<(String, Value)>,
    complete: bool,
}

#[derive(Deserialize)]
struct RevisionPage {
    rows: Vec<(String, Value)>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next_after: Option<String>,
}

/// Older peers can relay the Backend display message instead of its detail.
fn backend_detail(error: &StoreError) -> Option<&str> {
    let StoreError::Backend(detail) = error else {
        return None;
    };
    Some(detail.strip_prefix("backend failure: ").unwrap_or(detail))
}

fn legacy_revision_scan_overflow(error: &StoreError) -> bool {
    backend_detail(error)
        .and_then(|detail| detail.strip_prefix("scan of `state_revisions`: the result is "))
        .and_then(|detail| {
            detail.strip_suffix(
                " bytes, more than one 16 MiB frame holds (a paginated read is a known limit)",
            )
        })
        .is_some_and(|bytes| bytes.parse::<u64>().is_ok())
}

/// A remote transaction's base: its session, its cache and its read set.
pub(super) struct RemoteBase {
    shared: Arc<RemoteShared>,
    /// `(session, base_seq)` once the first read opened it.
    session: Cell<Option<Pinned>>,
    cache: RefCell<HashMap<ReadKey, Arc<Value>>>,
    /// Each distinct read and its answer's hash, in the order first read.
    reads: RefCell<ReadSet>,
    error: RefCell<Option<StoreError>>,
    import_reads: Cell<ImportReads>,
    /// Vector collections this transaction creates: their parameters.
    pub(super) created_vectors: BTreeMap<String, VectorParams>,
    /// Vector collections this transaction creates or changes. A read of
    /// one of their vectors is refused: the server applies the change.
    pub(super) written_vectors: BTreeSet<String>,
}

impl RemoteBase {
    pub(super) fn new(shared: Arc<RemoteShared>) -> Self {
        Self {
            shared,
            session: Cell::new(None),
            cache: RefCell::new(HashMap::new()),
            reads: RefCell::new(Vec::new()),
            error: RefCell::new(None),
            import_reads: Cell::new(ImportReads::Unknown),
            created_vectors: BTreeMap::new(),
            written_vectors: BTreeSet::new(),
        }
    }

    /// `key`'s answer at the session's snapshot. `None` once a read failed.
    pub(super) fn read(&self, key: ReadKey) -> Option<Arc<Value>> {
        if self.error.borrow().is_some() {
            return None;
        }
        match self.read_cached(key) {
            Ok(result) => Some(result),
            Err(err) => {
                self.fail(err);
                None
            }
        }
    }

    fn read_cached(&self, key: ReadKey) -> Result<Arc<Value>, StoreError> {
        if let Some(hit) = self.cache.borrow().get(&key) {
            return Ok(Arc::clone(hit));
        }
        let (result, hash) = self.fetch(&key)?;
        let result = Arc::new(result);
        self.cache
            .borrow_mut()
            .insert(key.clone(), Arc::clone(&result));
        self.reads.borrow_mut().push((key, hash));
        Ok(result)
    }

    fn fetch(&self, key: &ReadKey) -> Result<(Value, String), StoreError> {
        let mut params = serde_json::Map::new();
        params.insert(
            "read".into(),
            serde_json::to_value(key).map_err(|err| backend(format!("encode read: {err}")))?,
        );
        let opened = self.session.get();
        if let Some((session, _)) = opened {
            params.insert("session".into(), json!(session));
        }
        let mut reply = self.shared.call("txn_read", Value::Object(params))?;
        if opened.is_none() {
            let session = reply.get("session").and_then(Value::as_u64);
            let base_seq = reply.get("base_seq").and_then(Value::as_u64);
            let (Some(session), Some(base_seq)) = (session, base_seq) else {
                return Err(backend("txn_read opened no session"));
            };
            self.session.set(Some((session, base_seq)));
        }
        let hash = match reply.get("hash").and_then(Value::as_str) {
            Some(hash) if hash.len() == 64 => hash.to_string(),
            _ => return Err(backend("txn_read reply has no 32-byte hash")),
        };
        let result = reply
            .get_mut("result")
            .map(Value::take)
            .ok_or_else(|| backend("txn_read reply has no result"))?;
        check_shape(key, &result)?;
        Ok((result, hash))
    }

    /// An old owner can validate its ordinary scan on the original pin.
    /// Once any import primitive succeeds, every subsequent one must succeed.
    fn read_import(&self, key: ReadKey) -> Result<Option<Arc<Value>>, StoreError> {
        let support = self.import_reads.get();
        if matches!(support, ImportReads::Legacy) {
            return Ok(None);
        }
        let primitive = key.primitive();
        match self.read_cached(key) {
            Ok(result) => {
                self.import_reads.set(ImportReads::Supported);
                Ok(Some(result))
            }
            Err(error)
                if matches!(support, ImportReads::Unknown)
                    && self.session.get().is_some()
                    && backend_detail(&error)
                        .and_then(|detail| detail.strip_prefix("read primitive: unknown variant `"))
                        .and_then(|detail| detail.strip_prefix(primitive))
                        == Some(LEGACY_READ_PRIMITIVES) =>
            {
                self.import_reads.set(ImportReads::Legacy);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn legacy_import_scan(&self) -> Result<Arc<Value>, StoreError> {
        self.read_cached(ReadKey::Scan { collection: STATE_REVISIONS.into() })
            .map_err(|error| {
                if legacy_revision_scan_overflow(&error) {
                    backend("State import history exceeds the legacy server's 16 MiB frame limit; upgrade the FerroStore server to a version that supports validated State import reads")
                } else {
                    error
                }
            })
    }

    pub(super) fn import_slot_occupied(&self, seq: u64, legacy_source: Option<&str>) -> bool {
        if self.error.borrow().is_some() {
            return false;
        }
        match self.fetch_import_slot(seq, legacy_source) {
            Ok(occupied) => occupied,
            Err(error) => {
                self.fail(error);
                false
            }
        }
    }

    fn fetch_import_slot(&self, seq: u64, legacy_source: Option<&str>) -> Result<bool, StoreError> {
        let key = ReadKey::StateImportSlot {
            seq,
            legacy_source: legacy_source.map(str::to_owned),
        };
        if let Some(held) = self.read_import(key)? {
            return Ok(*held == Value::Bool(true));
        }
        let scan = self.legacy_import_scan()?;
        Ok(scan.as_array().into_iter().flatten().any(|pair| {
            pair[0]
                .as_str()
                .is_some_and(|key| doc::import_slot_key_matches(seq, legacy_source, key))
        }))
    }

    /// Read the base of an import's history. Every page, including an empty
    /// result, contributes its key and hash to the transaction's read set.
    pub(super) fn import_state_history(
        &self,
        ids: &BTreeSet<String>,
        through: u64,
    ) -> Option<Vec<(String, Value)>> {
        if self.error.borrow().is_some() {
            return None;
        }
        match self.fetch_import_history(ids, through) {
            Ok(rows) => Some(rows),
            Err(error) => {
                self.fail(error);
                None
            }
        }
    }

    fn fetch_import_history(
        &self,
        ids: &BTreeSet<String>,
        through: u64,
    ) -> Result<Vec<(String, Value)>, StoreError> {
        let mut rows: Vec<(String, Value)> = Vec::new();
        loop {
            let key = ReadKey::StateImportPage {
                ids: ids.clone(),
                through,
                after: rows.last().map(|(key, _)| key.clone()),
            };
            let Some(held) = self.read_import(key)? else {
                let scan = self.legacy_import_scan()?;
                return Deserialize::deserialize(&*scan).map_err(backend);
            };
            let page: ImportRevisionPage = Deserialize::deserialize(&*held)
                .map_err(|err| backend(format!("state_import_page reply: {err}")))?;
            if page.rows.len() > STATE_REVISIONS_PAGE_KEYS
                || (!page.complete && page.rows.is_empty())
            {
                return Err(backend("state_import_page reply has invalid row count"));
            }
            for (key, revision) in page.rows {
                if rows.last().is_some_and(|(previous, _)| previous >= &key)
                    || doc::import_revision_sequence(ids, through, &key, &revision)?.is_none()
                {
                    return Err(backend(
                        "state_import_page reply has a row out of order or outside the requested filter",
                    ));
                }
                rows.push((key, revision));
            }
            if page.complete {
                return Ok(rows);
            }
        }
    }

    /// Scan revision history for a read-only API call. Use the same pin as
    /// earlier reads (such as State ID resolution), or open it before paging.
    pub(super) fn state_revisions(
        &self,
        filter: &RevisionFilter,
    ) -> Result<Vec<(u64, StateRevision)>, StoreError> {
        if let Some(err) = self.take_error() {
            return Err(err);
        }
        let session = self.pin_for_pages()?;
        let filter_param = serde_json::to_value(filter).map_err(backend)?;
        let mut rows = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let reply = self.shared.call(
                REVISION_PAGE_METHOD,
                json!({ "session": session, "filter": filter_param, "after": after }),
            );
            let reply = match reply {
                Err(err)
                    if after.is_none()
                        && backend_detail(&err) == Some(REVISION_PAGE_UNSUPPORTED) =>
                {
                    rows = self.legacy_state_revisions()?;
                    rows.retain(|(seq, revision)| {
                        filter.includes(*seq, Some(revision.entry_id.iri()))
                    });
                    break;
                }
                other => other?,
            };
            let page: RevisionPage = serde_json::from_value(reply)
                .map_err(|err| backend(format!("{REVISION_PAGE_METHOD} reply: {err}")))?;
            if page.rows.len() > STATE_REVISIONS_PAGE_KEYS {
                return Err(backend(format!(
                    "{REVISION_PAGE_METHOD} reply has invalid row count"
                )));
            }
            if let Some(cursor) = &page.next_after {
                doc::revision_sequence(cursor)?;
                if after.as_ref().is_some_and(|previous| cursor <= previous) {
                    return Err(backend(format!(
                        "{REVISION_PAGE_METHOD} reply did not advance the cursor"
                    )));
                }
            }

            let mut previous = after;
            for (key, document) in page.rows {
                if previous.as_ref().is_some_and(|previous| previous >= &key)
                    || page.next_after.as_ref().is_some_and(|cursor| &key > cursor)
                {
                    return Err(backend(format!(
                        "{REVISION_PAGE_METHOD} reply has a row outside the cursor bounds or out of order"
                    )));
                }
                let seq = doc::revision_sequence(&key)?;
                let revision: StateRevision =
                    serde_json::from_value(document).map_err(crate::decode)?;
                if !filter.includes(seq, Some(revision.entry_id.iri())) {
                    return Err(backend(format!(
                        "{REVISION_PAGE_METHOD} reply has a row outside the requested filter"
                    )));
                }
                rows.push((seq, revision));
                previous = Some(key);
            }
            let Some(next_after) = page.next_after else {
                break;
            };
            after = Some(next_after);
        }
        rows.sort_by_key(|(seq, _)| *seq);
        Ok(rows)
    }

    fn pin_for_pages(&self) -> Result<u64, StoreError> {
        if let Some((session, _)) = self.session.get() {
            return Ok(session);
        }
        let reply = self.shared.call("open_session", json!({}))?;
        let Some(session) = reply["session"].as_u64() else {
            return Err(backend("open_session result is missing session"));
        };
        let Some(base_seq) = reply["base_seq"].as_u64() else {
            return Err(backend("open_session result is missing base_seq"));
        };
        self.session.set(Some((session, base_seq)));
        Ok(session)
    }

    fn legacy_state_revisions(&self) -> Result<Vec<(u64, StateRevision)>, StoreError> {
        let key = ReadKey::Scan {
            collection: STATE_REVISIONS.into(),
        };
        let (result, _) = self.fetch(&key).map_err(|err| {
            if legacy_revision_scan_overflow(&err) {
                backend("State revision history exceeds the legacy server's 16 MiB frame limit; upgrade the FerroStore server to a version that supports state_revisions_page")
            } else {
                err
            }
        })?;
        let pairs: Vec<(String, Value)> = serde_json::from_value(result).map_err(backend)?;
        pairs
            .into_iter()
            .map(|(id, doc)| doc::decode_u64_row(&id, doc))
            .collect()
    }

    /// Record `err` as the transaction's, unless one is already recorded.
    pub(super) fn fail(&self, err: StoreError) {
        let mut slot = self.error.borrow_mut();
        if slot.is_none() {
            *slot = Some(err);
        }
    }

    /// The error a read recorded, which the transaction returns.
    pub(super) fn take_error(&self) -> Option<StoreError> {
        self.error.borrow_mut().take()
    }

    /// The session and the read set, for `commit_txn`, which ends the
    /// session on the server: it is not closed again here.
    pub(super) fn take_for_commit(&self) -> (Option<Pinned>, ReadSet) {
        (
            self.session.take(),
            std::mem::take(&mut *self.reads.borrow_mut()),
        )
    }

    /// The answers read so far (not the keys asked for), formatted only when
    /// the retry test hook formats them: what it knows of the state, so an id
    /// in it is not fresh. A build without tests never formats them.
    pub(super) fn known(&self) -> Known<'_> {
        Known(self)
    }
}

/// [`RemoteBase::known`]: its `Debug` lists the cached answers.
pub(super) struct Known<'a>(&'a RemoteBase);

impl std::fmt::Debug for Known<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.cache.borrow().values())
            .finish()
    }
}

impl Drop for RemoteBase {
    /// A session not handed to `commit_txn` is closed: a read-only body, an
    /// error, a lost attempt the client gave up, or an unwind.
    fn drop(&mut self) {
        if let Some((session, _)) = self.session.take() {
            self.shared
                .send_only("close_session", json!({ "session": session }));
        }
    }
}

/// `Err` unless `result` has the form `key`'s primitive answers with.
fn check_shape(key: &ReadKey, result: &Value) -> Result<(), StoreError> {
    let ok = match key {
        ReadKey::Get { .. } => result.is_null() || result.get("doc").is_some(),
        ReadKey::Scan { .. } => result.as_array().is_some_and(|items| {
            items.iter().all(|pair| {
                pair.as_array()
                    .is_some_and(|pair| pair.len() == 2 && pair[0].is_string())
            })
        }),
        ReadKey::Query { .. } => result
            .as_array()
            .is_some_and(|ids| ids.iter().all(Value::is_string)),
        ReadKey::StateImportPage { .. } => result.is_object(),
        ReadKey::StateImportSlot { .. } => result.is_boolean(),
        ReadKey::Columns { .. } => result.is_null() || result.is_array(),
        ReadKey::VectorParams { .. } => result.is_null() || result.is_object(),
        ReadKey::GetVector { .. } => result.is_null() || result.is_object(),
        ReadKey::Inventory => ["collections", "tables", "vectors"]
            .iter()
            .all(|field| result.get(field).is_some_and(Value::is_array)),
    };
    if ok {
        Ok(())
    } else {
        Err(backend(format!(
            "txn_read {} of `{}` answered in the wrong form",
            key.primitive(),
            key.subject()
        )))
    }
}

/// The names under `field` of an inventory answer.
pub(super) fn inventory_names(result: &Value, field: &str) -> Vec<String> {
    result
        .get(field)
        .and_then(Value::as_array)
        .map(|names| {
            names
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
