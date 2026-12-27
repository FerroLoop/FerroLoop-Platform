//! Remote transactions on the server (spec §6.1): read sessions pinned at
//! one snapshot, the read primitives a remote `Txn` asks for, the commit
//! that validates a read set by value, and the table of recent request ids
//! that makes a write exactly-once.
//!
//! A read primitive's answer is canonical JSON. Its hash is SHA-256 of that
//! JSON's bytes, computed here on the server both when the read is served
//! and when the commit validates it, so the client never re-encodes a value
//! to hash it.

use super::auth::Principal;
use super::columnar;
use super::doc;
use super::layout::{Op, backend};
use super::state::{self, DocState};
use super::vector::{self, VectorParams};
use super::{FerroStore, lock_mutex, wait_mutex};
use fl_core::{StoreError, iri::Iri};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// A session no read or commit has used for this long is gone.
pub(super) const SESSION_IDLE: Duration = Duration::from_secs(30);
/// A session open this long is gone, however often it is read: a reader
/// cannot pin one version forever.
pub(super) const SESSION_LIFETIME: Duration = Duration::from_secs(300);
/// The most sessions one connection holds open.
pub(super) const SESSIONS_PER_CONN: usize = 64;
/// The most sessions one server holds open.
pub(super) const SESSIONS_PER_SERVER: usize = 1024;
/// The most sessions one TCP principal (`token:*`, `psk`) holds open, over all its
/// connections: a quarter of the server's, so one credential cannot take them all.
/// A `unix:<uid>` principal has no such quota: every Unix client of a server is the
/// owner's own uid (`SO_PEERCRED`), so only the connection and server limits bound it.
pub(super) const SESSIONS_PER_PRINCIPAL: usize = SESSIONS_PER_SERVER / 4;
/// The start of the error a principal at [`SESSIONS_PER_PRINCIPAL`] gets.
pub(super) const SESSION_QUOTA: &str = "session quota for this credential reached";
/// The most request ids the exactly-once table remembers.
const DEDUP_ENTRIES: usize = 65_536;
/// One shared budget for compact JSON bodies and maximum-sized reservations.
/// Leave 64 MiB for completed replies alongside 64 frame-sized reservations.
const DEDUP_REPLY_BYTES: usize = 64 * super::server::MAX_FRAME_BYTES as usize + 64 * 1024 * 1024;
const MAX_CACHED_REPLY_BYTES: usize =
    super::server::MAX_FRAME_BYTES as usize - super::server::REPLY_ID_BYTES;

/// `true` when the per-principal quotas apply to `principal`: a TCP credential
/// (`token:*`, `psk`). A `unix:<uid>` principal is the server's own user, shared by
/// every local client, so a per-credential quota would cap all of them together.
pub(super) fn quota_applies(principal: &str) -> bool {
    !principal.starts_with("unix:")
}
/// How long the exactly-once table remembers a request id.
pub(super) const DEDUP_TTL: Duration = Duration::from_secs(600);
/// An answered request id younger than this is kept even when the table is
/// full: the client resends a write once, after its call timeout.
pub(super) const DEDUP_MIN_AGE: Duration =
    Duration::from_secs(2 * super::server::CALL_TIMEOUT.as_secs());
/// The start of the error a new write gets while the exactly-once table is
/// full of ids it may not forget yet.
pub(super) const DEDUP_FULL: &str = "dedup table full, retry";
/// The start of the error a new write gets while its principal holds
/// its quarter of the server entries, all still protected. Like
/// [`DEDUP_FULL`] it ran nothing.
pub(super) const DEDUP_QUOTA: &str = "dedup quota for this credential reached, retry";
/// The start of the error a write gets when its principal already used its
/// request id for another method: it runs nothing, and is not answered with
/// that method's reply.
pub(super) const DEDUP_OTHER_METHOD: &str = "request id already used for another method";
/// Room a read's reply keeps in its frame for the envelope around the result.
const ENVELOPE_BYTES: usize = 4096;
const READ_RESULT_BYTES: usize = super::server::MAX_FRAME_BYTES as usize - ENVELOPE_BYTES;
const MAX_REPLY_HEADER_BYTES: usize = 10;

// Keep the same room for the rows array as Scan. The paging wrapper fits
// in the reserved envelope space, even when a reply opens a new session.
const IMPORT_PAGE_WRAPPER_BYTES: usize = br#"{"complete":false,"rows":[]}"#.len() - b"[]".len();
const IMPORT_PAGE_RESULT_BYTES: usize = READ_RESULT_BYTES + IMPORT_PAGE_WRAPPER_BYTES;
const MAX_TXN_READ_ENVELOPE_BYTES: usize =
    br#"{"id":0,"ok":true,"result":{"base_seq":0,"hash":"","result":null,"session":0}}"#.len()
        + 3 * u64::MAX.ilog10() as usize
        + 64
        - b"null".len();
const _: () = assert!(
    IMPORT_PAGE_RESULT_BYTES + MAX_TXN_READ_ENVELOPE_BYTES + MAX_REPLY_HEADER_BYTES
        < super::server::MAX_FRAME_BYTES as usize
);

/// A transaction's reads, each with its answer's hash, in the order read.
pub(super) type ReadSet = Vec<(ReadKey, String)>;

// A commit-only read tag. Older peers reject it instead of skipping checks.
const IMPORT_PAGES: &str = "state_import_pages";

pub(super) fn encode_commit_reads(reads: &[(ReadKey, String)]) -> Result<Value, StoreError> {
    let mut encoded = Vec::with_capacity(reads.len());
    let mut reads = reads.iter().peekable();
    while let Some((key, hash)) = reads.next() {
        if let ReadKey::StateImportPage {
            ids,
            through,
            after,
        } = key
        {
            // A history traversal records consecutive checks for one filter,
            // only after the peer has served the page reads.
            let mut pages = vec![(after, hash)];
            while let Some((
                ReadKey::StateImportPage {
                    ids: next_ids,
                    through: next_through,
                    after,
                },
                hash,
            )) = reads.peek().copied()
                && ids == next_ids
                && through == next_through
            {
                pages.push((after, hash));
                reads.next();
            }
            if pages.len() > 1 {
                encoded.push(json!({
                    "read": { "p": IMPORT_PAGES, "ids": ids, "through": through, "pages": pages }
                }));
                continue;
            }
        }
        let key =
            serde_json::to_value(key).map_err(|err| backend(format!("encode read: {err}")))?;
        encoded.push(json!({ "read": key, "hash": hash }));
    }
    Ok(Value::Array(encoded))
}

enum CommitRead {
    Single(ReadKey, String),
    ImportPages(ImportPages),
}

#[derive(Deserialize)]
struct ImportPages {
    ids: BTreeSet<String>,
    through: u64,
    pages: Vec<(Option<String>, String)>,
}

/// An open read session: its id and the `last_seq` of the state it pinned.
pub(super) type Pinned = (u64, u64);

/// One read primitive of a remote `Txn` (spec §6.1). Its JSON form is the
/// `read` of `txn_read` and of each entry of `commit_txn`'s `reads`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "p", rename_all = "snake_case")]
pub(super) enum ReadKey {
    /// `null`, or `{"doc": value}`.
    Get { collection: String, id: String },
    /// `[[id, doc], ...]` in id order.
    Scan { collection: String },
    /// A page of revision rows for the requested lineages, in physical key order.
    StateImportPage {
        ids: BTreeSet<String>,
        through: u64,
        after: Option<String>,
    },
    /// Whether the next append or a legacy relocation has an occupied slot.
    StateImportSlot {
        seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        legacy_source: Option<String>,
    },
    /// The ids whose top-level `field` matches `value`, ascending.
    Query {
        collection: String,
        field: String,
        value: String,
    },
    /// `null`, or the column table's columns.
    Columns { name: String },
    /// `null`, or the vector collection's parameters.
    VectorParams { name: String },
    /// `{"err": message}`, `null` for a missing id, or `{"values", "metadata"?}`.
    GetVector { collection: String, id: String },
    /// `{"collections", "tables", "vectors"}`: the names that hold anything.
    Inventory,
}

impl ReadKey {
    /// The primitive's name, as an error names it.
    pub(super) fn primitive(&self) -> &'static str {
        match self {
            Self::Get { .. } => "get",
            Self::Scan { .. } => "scan",
            Self::StateImportPage { .. } => "state_import_page",
            Self::StateImportSlot { .. } => "state_import_slot",
            Self::Query { .. } => "query",
            Self::Columns { .. } => "table_columns",
            Self::VectorParams { .. } => "vector",
            Self::GetVector { .. } => "get_vector",
            Self::Inventory => "inventory",
        }
    }

    /// The collection, table or vector collection the primitive reads.
    pub(super) fn subject(&self) -> &str {
        match self {
            Self::Get { collection, .. }
            | Self::Scan { collection }
            | Self::Query { collection, .. }
            | Self::GetVector { collection, .. } => collection,
            Self::StateImportPage { .. } | Self::StateImportSlot { .. } => doc::STATE_REVISIONS,
            Self::Columns { name } | Self::VectorParams { name } => name,
            Self::Inventory => "*",
        }
    }
}

/// The canonical answer to `key` at `state`. An error that depends on the
/// state (a missing vector collection) is part of the answer, so a commit
/// validates it as it validates a value.
fn eval(
    state: &DocState,
    key: &ReadKey,
    #[cfg(test)] validating: bool,
) -> Result<Value, StoreError> {
    Ok(match key {
        ReadKey::Get { collection, .. } if collection == doc::WIRE_QUEUE_RETENTION => Value::Null,
        ReadKey::Scan { collection } | ReadKey::Query { collection, .. }
            if collection == doc::WIRE_QUEUE_RETENTION =>
        {
            json!([])
        }
        ReadKey::Get { collection, id } => match state.docs.get(collection, id) {
            Some(doc) => json!({ "doc": doc }),
            None => Value::Null,
        },
        ReadKey::Scan { collection } => Value::Array(
            state
                .docs
                .in_collection(collection)
                .map(|(id, doc)| json!([id, doc]))
                .collect(),
        ),
        ReadKey::StateImportPage {
            ids,
            through,
            after,
        } => {
            return state_import_page(
                state,
                ids,
                *through,
                after.as_deref(),
                #[cfg(test)]
                validating,
            );
        }
        ReadKey::StateImportSlot { seq, legacy_source } => Value::Bool(
            doc::import_slot_occupied_in(state, *seq, legacy_source.as_deref()),
        ),
        ReadKey::Query {
            collection,
            field,
            value,
        } => Value::Array(
            state::query_by_field(state, collection, field, value)
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
        ReadKey::Columns { name } => match state.tables.get(name) {
            Some(table) => Value::Array(
                table
                    .columns
                    .iter()
                    .map(columnar::column_def_json)
                    .collect(),
            ),
            None => Value::Null,
        },
        ReadKey::VectorParams { name } => match state.vectors.get(name) {
            Some(col) => VectorParams::of(col).to_json(),
            None => Value::Null,
        },
        ReadKey::GetVector { collection, id } => match stored_vector(state, collection, id) {
            Ok(value) => value,
            Err(err) => json!({ "err": err.to_string() }),
        },
        ReadKey::Inventory => json!({
            "collections": state.docs.collections()
                .filter(|collection| collection.as_str() != doc::WIRE_QUEUE_RETENTION)
                .collect::<Vec<_>>(),
            "tables": state.tables.keys().collect::<Vec<_>>(),
            "vectors": state.vectors.keys().collect::<Vec<_>>(),
        }),
    })
}

fn stored_vector(state: &DocState, collection: &str, id: &str) -> Result<Value, StoreError> {
    let Some(col) = state.vectors.get(collection) else {
        return Err(backend(format!("no vector collection `{collection}`")));
    };
    vector::check_vector_id(id)?;
    let Some(record) = col.vectors.get(id) else {
        return Ok(Value::Null);
    };
    let values = vector::dequantize(col.storage, &record.bytes)?;
    vector::vector_get_json(&values, &record.metadata)
}

/// SHA-256 of `bytes`, as 64 lower-case hex digits.
fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn encode(result: &Value) -> Result<Vec<u8>, StoreError> {
    serde_json::to_vec(result).map_err(|err| backend(format!("encode read result: {err}")))
}

/// The answer to `key` at `state` and its hash, for a reply. An answer
/// larger than a frame holds is an error that names the primitive and the
/// collection (spec §6.1).
pub(super) fn answer(state: &DocState, key: &ReadKey) -> Result<(Value, String), StoreError> {
    let result = eval(
        state,
        key,
        #[cfg(test)]
        false,
    )?;
    let bytes = encode(&result)?;
    let budget = match key {
        ReadKey::StateImportPage { .. } => IMPORT_PAGE_RESULT_BYTES,
        _ => READ_RESULT_BYTES,
    };
    if bytes.len() > budget {
        return Err(backend(format!(
            "{} of `{}`: the result is {} bytes, more than one 16 MiB frame holds \
             (a paginated read is a known limit)",
            key.primitive(),
            key.subject(),
            bytes.len()
        )));
    }
    Ok((result, hex_digest(&bytes)))
}

/// Maximum keys per page, including nonmatches on read-only pages.
pub(super) const STATE_REVISIONS_PAGE_KEYS: usize = 256;

/// Apply the filter on the pinned snapshot in physical key order. A continuation
/// points to the last consumed key, even if no revision on the page matched.
pub(super) fn state_revisions_page(
    state: &DocState,
    filter: &doc::RevisionFilter,
    after: Option<&str>,
    frame_id: u64,
) -> Result<Value, StoreError> {
    if let Some(key) = after {
        doc::revision_sequence(key)?;
    }
    let mut rows = Vec::new();
    let mut next_after = None;
    // An empty cursor string accounts for the quotes. Charge the digits of
    // the actual cursor (or two additional bytes for null) for each candidate.
    let envelope = json!({"id": frame_id, "ok": true, "result": {"rows": [], "next_after": ""}});
    // Keep the full frame below 16 MiB on both transports. Unix uses a
    // four-byte prefix, and an unmasked server WebSocket frame uses up to ten.
    let mut budget =
        PageBudget(super::server::MAX_FRAME_BYTES as usize - 1 - MAX_REPLY_HEADER_BYTES);
    serde_json::to_writer(&mut budget, &envelope).map_err(backend)?;
    let mut entries = state
        .docs
        .in_collection_after(doc::STATE_REVISIONS, after)
        .peekable();
    for _ in 0..STATE_REVISIONS_PAGE_KEYS {
        let Some((key, revision)) = entries.next() else {
            break;
        };
        let seq = doc::revision_sequence(key)?;
        let entry_id = if matches!(filter, doc::RevisionFilter::EntryIds { .. }) {
            let raw = revision
                .get("entry_id")
                .and_then(Value::as_str)
                .ok_or_else(|| backend(format!("State revision `{key}` has no entry_id")))?;
            // Older documents can hold an IRI spelling that normalizes on read.
            Some(Iri::parse(raw).map_err(crate::decode)?)
        } else {
            None
        };
        let matched = filter.includes(seq, entry_id.as_ref());
        let cursor = entries.peek().is_some().then_some(key.as_str());
        let cursor_bytes = cursor.map_or(2, str::len);
        let mut candidate = PageBudget(budget.0);
        let size = candidate.charge(cursor_bytes).and_then(|()| {
            if matched {
                candidate.charge(usize::from(!rows.is_empty()))?;
                serde_json::to_writer(&mut candidate, &(key, revision))
                    .map_err(io::Error::other)?;
            }
            Ok(())
        });
        match size {
            Ok(()) => {
                budget.0 = candidate.0 + cursor_bytes;
                next_after = cursor;
                if matched {
                    rows.push(Value::Array(vec![json!(key), revision.clone()]));
                }
            }
            // Retry this key on the next page. The preceding cursor still fits.
            Err(_) if !rows.is_empty() => break,
            Err(err) => {
                return Err(backend(format!(
                    "state_revisions_page could not encode a revision: {err}"
                )));
            }
        }
    }
    let mut page = json!({"next_after": next_after});
    page["rows"] = Value::Array(rows);
    Ok(page)
}

/// A page boundary depends only on matching rows. Commit validation can
/// therefore detect inserts into an empty page and changes across a boundary
/// without treating mutations to unrelated rows as changes to this read.
fn state_import_page(
    state: &DocState,
    ids: &BTreeSet<String>,
    through: u64,
    after: Option<&str>,
    #[cfg(test)] validating: bool,
) -> Result<Value, StoreError> {
    #[cfg(test)]
    let visits = if validating {
        &state.docs.state_import_visits().validation
    } else {
        &state.docs.state_import_visits().served
    };
    if let Some(after) = after
        && let Some(tail) = state.docs.cold_state_import_tail(
            after,
            STATE_REVISIONS_PAGE_KEYS,
            #[cfg(test)]
            visits,
        )
    {
        return render_state_import_page(tail, ids, through);
    }
    let history = state.docs.state_import_history(
        #[cfg(test)]
        visits,
    );
    let revisions = history.keys_after(ids, after).map(|key| {
        #[cfg(test)]
        visits.fetch_add(1, Ordering::Relaxed);
        let revision = state
            .docs
            .get(doc::STATE_REVISIONS, key)
            .expect("State import index key belongs to the snapshot");
        (key, revision)
    });
    render_state_import_page(revisions, ids, through)
}

fn render_state_import_page<'a>(
    revisions: impl IntoIterator<Item = (&'a str, &'a Value)>,
    ids: &BTreeSet<String>,
    through: u64,
) -> Result<Value, StoreError> {
    let mut rows = Vec::new();
    let mut complete = true;
    let mut budget = PageBudget(READ_RESULT_BYTES - b"[]".len());
    for (key, revision) in revisions {
        if doc::import_revision_sequence(ids, through, key, revision)?.is_none() {
            continue;
        }
        if rows.len() == STATE_REVISIONS_PAGE_KEYS {
            complete = false;
            break;
        }
        let mut candidate = PageBudget(budget.0);
        let sized = candidate
            .charge(usize::from(!rows.is_empty()))
            .and_then(|()| {
                serde_json::to_writer(&mut candidate, &(key, revision)).map_err(io::Error::other)
            });
        match sized {
            Ok(()) => {
                budget = candidate;
                rows.push(Value::Array(vec![json!(key), revision.clone()]));
            }
            Err(_) if !rows.is_empty() => {
                complete = false;
                break;
            }
            Err(error) => {
                return Err(backend(format!(
                    "state_import_page could not encode revision `{key}`: {error}"
                )));
            }
        }
    }
    Ok(Value::Object(serde_json::Map::from_iter([
        ("complete".into(), Value::Bool(complete)),
        ("rows".into(), Value::Array(rows)),
    ])))
}

/// Count JSON bytes without allocating an encoded copy of the row, and
/// stop serializing as soon as it cannot fit.
struct PageBudget(usize);

impl PageBudget {
    fn charge(&mut self, len: usize) -> io::Result<()> {
        self.0 = self
            .0
            .checked_sub(len)
            .ok_or_else(|| io::Error::other("state revision exceeds the 16 MiB frame budget"))?;
        Ok(())
    }
}

impl Write for PageBudget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.charge(bytes.len())?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The hash of `key`'s answer at `state`, as a commit recomputes it.
fn fingerprint(state: &DocState, key: &ReadKey) -> Result<String, StoreError> {
    let result = eval(
        state,
        key,
        #[cfg(test)]
        true,
    )?;
    Ok(hex_digest(&encode(&result)?))
}

/// What a remote commit's op does to the schema version.
#[derive(Clone, Copy)]
enum SchemaOp {
    /// A put of this version, which is on this build's ladder.
    Put(u64),
    Delete,
}

/// A reserved op a remote commit may carry: the schema version, which only
/// the store's own bodies write (a raise through format 10, or the
/// migration's copy or removal of it). Format 11 starts at a typed guard
/// transaction or trusted full sync. Any other reserved op
/// is refused, as public `put_doc` and `delete_doc` refuse it. `Some` names
/// a schema-version op, which [`admit_schema_op`] then checks against the
/// committed state.
fn admit_remote_op(op: &Op) -> Result<Option<SchemaOp>, StoreError> {
    let (collection, id, version) = match op {
        Op::Put {
            collection,
            id,
            doc,
        } => (collection, id, Some(doc.as_u64())),
        Op::Delete { collection, id } => (collection, id, None),
        _ => return Ok(None),
    };
    if !doc::is_reserved(collection) {
        return Ok(None);
    }
    if collection == doc::SCHEMA_COLLECTION && id == doc::SCHEMA_KEY {
        match version {
            None => return Ok(Some(SchemaOp::Delete)),
            Some(Some(to))
                if to < crate::FORMAT_WITH_WIRE_QUEUE_GUARD
                    && crate::check_format(Some(to)).is_ok() =>
            {
                return Ok(Some(SchemaOp::Put(to)));
            }
            Some(_) => {}
        }
    }
    doc::refuse_reserved(collection, "commit_txn").map(|()| None)
}

/// `true` when `state` holds nothing outside `__meta`: no other document
/// collection, no column table, no vector collection. That is the target
/// `migrate_redb_to_ferrostore` copies into, the one write that lowers or
/// deletes the schema version.
fn holds_only_meta(state: &DocState) -> bool {
    state
        .docs
        .collections()
        .all(|collection| collection == doc::SCHEMA_COLLECTION)
        && state.tables.is_empty()
        && state.vectors.is_empty()
}

/// `Err` unless a remote commit may apply `op` to the schema version of the
/// committed state `current` (before any of the commit's ops). A put that
/// raises the version is applied, as `raise_format` raises it. A put that
/// does not raise it, or a delete, is applied only to a store that holds
/// nothing outside `__meta` ([`holds_only_meta`]): lowering the version of
/// a store with data would let an older build open data it cannot read.
fn admit_schema_op(current: &DocState, op: SchemaOp) -> Result<(), StoreError> {
    let now = doc::schema_version_in(|collection, id| current.docs.get(collection, id).cloned())?
        .unwrap_or(crate::FORMAT_VERSION);
    if let SchemaOp::Put(to) = op
        && to > now
    {
        return Ok(());
    }
    if holds_only_meta(current) {
        return Ok(());
    }
    let what = match op {
        SchemaOp::Put(to) => format!("set the schema version from {now} to {to}"),
        SchemaOp::Delete => format!("delete the schema version {now}"),
    };
    Err(backend(format!(
        "commit_txn refused: it would {what} on a store that holds data; a remote commit \
         only raises the schema version, except into an empty store"
    )))
}

/// `commit_txn` (spec §6.1): inside the write lock, as one write body of
/// the group, recompute every read against the committed state. All equal:
/// stage `ops`, each checked as a local write checks it, and commit. Any
/// different: write nothing and reply `committed: false` (lost).
pub(super) fn commit_txn(
    store: &FerroStore,
    sessions: &Sessions,
    conn: u64,
    params: &Value,
    registry_import: bool,
) -> Result<Value, StoreError> {
    // The session ends with its commit, lost or not.
    if let Some(session) = optional_u64(params, "session")? {
        let pinned = sessions.close(conn, session);
        if let (Some(pinned), Some(base_seq)) = (pinned, optional_u64(params, "base_seq")?)
            && pinned.last_seq != base_seq
        {
            return Err(backend(format!(
                "commit_txn base_seq {base_seq} is not session {session}'s snapshot {}",
                pinned.last_seq
            )));
        }
    }
    let reads = parse_reads(params.get("reads"))?;
    let ops = super::server::parse_ops(
        params
            .get("ops")
            .ok_or_else(|| backend("missing param `ops`"))?,
    )?;
    let silent = match params.get("silent") {
        None => false,
        Some(Value::Bool(silent)) => *silent,
        Some(_) => return Err(backend("param `silent` is not a bool")),
    };
    let mut schema_ops = Vec::new();
    for op in &ops {
        schema_ops.extend(admit_remote_op(op)?);
    }
    let _assignments = if registry_import {
        crate::registry_authority::RegistryAuthorityGuard::for_import(
            store.bound_disk_path().map(std::path::Path::to_path_buf),
            crate::BackendKind::Ferro,
        )?
    } else {
        None
    };
    let (committed, seq) = store.write_local(silent, |txn| {
        let current = txn.local_arc()?;
        for read in &reads {
            match read {
                CommitRead::Single(key, hash) => match fingerprint(&current, key) {
                    Ok(actual) if actual == *hash => {}
                    Ok(_) => return Ok(false),
                    // A previously readable page may no longer fit in a frame.
                    Err(_) if matches!(key, ReadKey::StateImportPage { .. }) => return Ok(false),
                    Err(error) => return Err(error),
                },
                CommitRead::ImportPages(group) => {
                    for (after, hash) in &group.pages {
                        let matches = state_import_page(
                            &current,
                            &group.ids,
                            group.through,
                            after.as_deref(),
                            #[cfg(test)]
                            true,
                        )
                        .and_then(|page| encode(&page))
                        .is_ok_and(|bytes| hex_digest(&bytes) == *hash);
                        if !matches {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        // Checked against the committed state before any op of this commit.
        for op in &schema_ops {
            admit_schema_op(&current, *op)?;
        }
        for op in &ops {
            if let Some((collection, id, replacement)) = super::document_write(op) {
                super::refuse_pinned_wire_key_write(
                    &current,
                    Some(&txn.overlay),
                    collection,
                    id,
                    replacement,
                )?;
            }
            txn.stage(op.clone())?;
        }
        Ok(true)
    })?;
    Ok(json!({ "committed": committed, "seq": seq }))
}

fn parse_reads(value: Option<&Value>) -> Result<Vec<CommitRead>, StoreError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let items = value
        .as_array()
        .ok_or_else(|| backend("param `reads` is not an array"))?;
    let mut reads = Vec::with_capacity(items.len());
    for item in items {
        let read = item.get("read");
        if let Some(group) = read.filter(|read| read["p"] == IMPORT_PAGES) {
            let group = ImportPages::deserialize(group)
                .map_err(|error| backend(format!("{IMPORT_PAGES}: {error}")))?;
            if group.pages.is_empty() {
                return Err(backend(format!("{IMPORT_PAGES}: missing page checks")));
            }
            for (after, _) in &group.pages {
                validate_import_page_cursor(after.as_deref())?;
            }
            reads.push(CommitRead::ImportPages(group));
            continue;
        }
        let key = parse_key(read)?;
        let hash = item
            .get("hash")
            .and_then(Value::as_str)
            .ok_or_else(|| backend("a read is missing its hash"))?;
        reads.push(CommitRead::Single(key, hash.to_string()));
    }
    Ok(reads)
}

pub(super) fn parse_key(value: Option<&Value>) -> Result<ReadKey, StoreError> {
    let value = value.ok_or_else(|| backend("missing param `read`"))?;
    let key =
        ReadKey::deserialize(value).map_err(|err| backend(format!("read primitive: {err}")))?;
    if let ReadKey::StateImportPage { after, .. } = &key {
        validate_import_page_cursor(after.as_deref())?;
    }
    if let ReadKey::StateImportSlot {
        seq,
        legacy_source: Some(source),
    } = &key
        && (source.parse::<u64>() != Ok(*seq) || source == &doc::key_u64(*seq))
    {
        return Err(backend(
            "state_import_slot source does not spell the requested sequence as a legacy key",
        ));
    }
    Ok(key)
}

fn validate_import_page_cursor(after: Option<&str>) -> Result<(), StoreError> {
    if let Some(after) = after
        && after.parse::<u64>().is_err()
    {
        return Err(backend(format!(
            "state_import_page cursor: sequence key `{after}` is not a u64"
        )));
    }
    Ok(())
}

pub(super) fn optional_u64(params: &Value, key: &str) -> Result<Option<u64>, StoreError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| backend(format!("param `{key}` is not an integer"))),
    }
}

// ---- sessions ----------------------------------------------------------------

/// The start of the error a read in a session that is no longer open gets:
/// it expired, idle or at its lifetime, or was swept. The client treats it
/// as a lost attempt and runs the body again over a new session.
pub(super) const SESSION_EXPIRED: &str = "read session expired, retry";

/// `true` for the error [`SESSION_EXPIRED`] starts, also as the client
/// rebuilds it from the server's message.
pub(super) fn is_session_expired(err: &StoreError) -> bool {
    matches!(err, StoreError::Backend(detail) if detail.contains(SESSION_EXPIRED))
}

/// `true` for the refusal [`DEDUP_FULL`] or [`DEDUP_QUOTA`] starts, also as
/// the client rebuilds it from the server's message: the write ran
/// nothing, so the client may send it again.
pub(super) fn is_dedup_full(err: &StoreError) -> bool {
    matches!(err, StoreError::Backend(detail)
        if detail.contains(DEDUP_FULL) || detail.contains(DEDUP_QUOTA))
}

fn expired(detail: impl std::fmt::Display) -> StoreError {
    backend(format!("{SESSION_EXPIRED}: {detail}"))
}

/// A `txn_read` sweeps expired sessions once per this many reads.
const SWEEP_EVERY_READS: u64 = 64;
/// The most swept session ids remembered, so a read in one says it expired.
const SWEPT_REMEMBERED: usize = 2 * SESSIONS_PER_SERVER;

struct Session {
    conn: u64,
    principal: Principal,
    state: Arc<DocState>,
    opened: Instant,
    last_used: Instant,
}

#[derive(Default)]
struct Open {
    sessions: HashMap<u64, Session>,
    /// `(session, conn)` of the sessions a sweep dropped, newest last.
    swept: VecDeque<(u64, u64)>,
}

/// Every open read session of one server, keyed by a server-wide id.
pub(super) struct Sessions {
    open: Mutex<Open>,
    next: AtomicU64,
    /// [`SESSION_IDLE`] in milliseconds; a test lowers it.
    idle_ms: AtomicU64,
    /// [`SESSION_LIFETIME`] in milliseconds; a test lowers it.
    lifetime_ms: AtomicU64,
    /// Reads served, for [`SWEEP_EVERY_READS`].
    reads: AtomicU64,
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl Sessions {
    pub(super) fn new() -> Self {
        Self {
            open: Mutex::new(Open::default()),
            next: AtomicU64::new(1),
            idle_ms: AtomicU64::new(millis(SESSION_IDLE)),
            lifetime_ms: AtomicU64::new(millis(SESSION_LIFETIME)),
            reads: AtomicU64::new(0),
        }
    }

    fn idle(&self) -> Duration {
        Duration::from_millis(self.idle_ms.load(Ordering::Relaxed))
    }

    fn lifetime(&self) -> Duration {
        Duration::from_millis(self.lifetime_ms.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub(super) fn set_idle(&self, idle: Duration) {
        self.idle_ms.store(millis(idle), Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn set_lifetime(&self, lifetime: Duration) {
        self.lifetime_ms.store(millis(lifetime), Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn count(&self) -> usize {
        lock_mutex(&self.open).sessions.len()
    }

    /// Why `session` is no longer usable at `now`: idle past the limit, or
    /// open past its lifetime. `None` while it is usable.
    fn expiry(&self, session: &Session, now: Instant) -> Option<String> {
        let idle = self.idle();
        let lifetime = self.lifetime();
        if now.duration_since(session.last_used) > idle {
            Some(format!("idle more than {} ms", idle.as_millis()))
        } else if now.duration_since(session.opened) > lifetime {
            Some(format!(
                "open more than its {} ms lifetime",
                lifetime.as_millis()
            ))
        } else {
            None
        }
    }

    /// Drop every expired session, remembering its id.
    fn sweep(&self, open: &mut Open, now: Instant) {
        let gone: Vec<(u64, u64)> = open
            .sessions
            .iter()
            .filter(|(_, session)| self.expiry(session, now).is_some())
            .map(|(id, session)| (*id, session.conn))
            .collect();
        for (id, conn) in gone {
            open.sessions.remove(&id);
            open.swept.push_back((id, conn));
        }
        while open.swept.len() > SWEPT_REMEMBERED {
            open.swept.pop_front();
        }
    }

    /// Pin `state` for `conn` of `principal`. Expired sessions are dropped
    /// first; then a connection, a TCP principal ([`SESSIONS_PER_PRINCIPAL`];
    /// not a Unix one, see [`quota_applies`]) or a server still at its limit refuses the new session, and the
    /// sessions already open are kept.
    pub(super) fn open(
        &self,
        conn: u64,
        principal: &Principal,
        state: Arc<DocState>,
    ) -> Result<u64, StoreError> {
        let now = Instant::now();
        let mut guard = lock_mutex(&self.open);
        self.sweep(&mut guard, now);
        let open = &mut guard.sessions;
        let mine = open.values().filter(|session| session.conn == conn).count();
        if mine >= SESSIONS_PER_CONN {
            return Err(backend(format!(
                "too many open read sessions: this connection holds {SESSIONS_PER_CONN}"
            )));
        }
        let theirs = if quota_applies(principal) {
            open.values()
                .filter(|session| session.principal == *principal)
                .count()
        } else {
            0
        };
        if theirs >= SESSIONS_PER_PRINCIPAL {
            return Err(backend(format!(
                "{SESSION_QUOTA}: its connections hold {SESSIONS_PER_PRINCIPAL} of this \
                 server's {SESSIONS_PER_SERVER} read sessions"
            )));
        }
        if open.len() >= SESSIONS_PER_SERVER {
            return Err(backend(format!(
                "too many open read sessions: this server holds {SESSIONS_PER_SERVER}"
            )));
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        open.insert(
            id,
            Session {
                conn,
                principal: Arc::clone(principal),
                state,
                opened: now,
                last_used: now,
            },
        );
        Ok(id)
    }

    /// The state `session` pinned, which is used again from now. A session
    /// of another connection is unknown here. A session that expired, or
    /// that a sweep dropped, is a [`SESSION_EXPIRED`] error. Every
    /// [`SWEEP_EVERY_READS`]th read also sweeps the expired sessions.
    pub(super) fn state(&self, conn: u64, session: u64) -> Result<Arc<DocState>, StoreError> {
        let now = Instant::now();
        let mut guard = lock_mutex(&self.open);
        if self.reads.fetch_add(1, Ordering::Relaxed) % SWEEP_EVERY_READS == SWEEP_EVERY_READS - 1 {
            self.sweep(&mut guard, now);
        }
        let open = &mut *guard;
        match open.sessions.get_mut(&session) {
            Some(held) if held.conn == conn => {
                if let Some(why) = self.expiry(held, now) {
                    open.sessions.remove(&session);
                    return Err(expired(format!("session {session} was {why}")));
                }
                held.last_used = now;
                Ok(Arc::clone(&held.state))
            }
            _ if open.swept.contains(&(session, conn)) => Err(expired(format!(
                "session {session} expired and was dropped"
            ))),
            _ => Err(backend(format!(
                "no open read session {session} on this connection"
            ))),
        }
    }

    /// End `session`; its pinned state, when it was open on `conn`. Expired
    /// sessions are swept too.
    pub(super) fn close(&self, conn: u64, session: u64) -> Option<Arc<DocState>> {
        let now = Instant::now();
        let mut guard = lock_mutex(&self.open);
        let state = match guard.sessions.get(&session) {
            Some(held) if held.conn == conn => {
                guard.sessions.remove(&session).map(|held| held.state)
            }
            _ => None,
        };
        self.sweep(&mut guard, now);
        state
    }

    /// End every session of a connection that closed.
    pub(super) fn drop_conn(&self, conn: u64) {
        let mut guard = lock_mutex(&self.open);
        guard.sessions.retain(|_, session| session.conn != conn);
        guard.swept.retain(|(_, of)| *of != conn);
    }
}

// ---- exactly-once --------------------------------------------------------------

/// A request id in the table: ids are per principal, so one principal's id
/// never answers another's request.
type Key = (Principal, u128);
// Break ties in finish order, even when the clock has not advanced.
type Completion = (Instant, u64);

struct Entry {
    method: &'static str,
    // Compact JSON without the frame id. None while the write is running.
    reply: Option<Arc<[u8]>>,
}

struct CompletedReply {
    key: Key,
    bytes_before: usize,
}

#[derive(Default)]
struct PrincipalEntries {
    count: usize,
    completed: BTreeSet<Completion>,
}

#[derive(Default)]
struct Table {
    entries: HashMap<Key, Entry>,
    // Both indexes contain completed ids only. Eviction updates both by key.
    completed: BTreeMap<Completion, CompletedReply>,
    principals: HashMap<Principal, PrincipalEntries>,
    next_completion: u64,
    finished_reply_bytes: usize,
    cached_reply_bytes: usize,
    entry_refusals: u64,
    byte_refusals: u64,
    principal_refusals: u64,
}

struct Limits {
    entries: usize,
    reply_bytes: usize,
    max_reply_bytes: usize,
}

/// The server's aggregate write replay cache occupancy and admission refusals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ReplayCacheStats {
    pub entries: usize,
    pub running: usize,
    pub entry_limit: usize,
    pub per_principal_entry_limit: usize,
    pub cached_reply_bytes: usize,
    pub reserved_reply_bytes: usize,
    pub reply_byte_limit: usize,
    pub max_reply_bytes: usize,
    /// Delay until the oldest completed reply may be evicted under pressure.
    /// Zero means it is eligible now. None means there are no completed replies.
    pub oldest_evictable_in_ms: Option<u64>,
    /// Cumulative refusals since this server started, by admission limit.
    pub entry_refusals: u64,
    pub byte_refusals: u64,
    pub principal_refusals: u64,
}

fn evictable_in_ms((at, _): Completion, now: Instant) -> u64 {
    let age = now.saturating_duration_since(at);
    if age > DEDUP_MIN_AGE {
        0
    } else {
        // The boundary itself is protected. Round strictly above it.
        millis(DEDUP_MIN_AGE - age) + 1
    }
}

const DEDUP_RETRY_POLL_MS: u64 = 50;

fn retry_after_ms(oldest: Option<Completion>, now: Instant) -> u64 {
    // A running write can free capacity, but its timing is unknown.
    // Suggest a bounded poll if no reply can age out.
    oldest.map_or(DEDUP_RETRY_POLL_MS, |oldest| evictable_in_ms(oldest, now))
}

impl Table {
    fn running(&self) -> usize {
        self.entries.len() - self.completed.len()
    }

    fn oldest(&self) -> Option<Completion> {
        self.completed.keys().next().copied()
    }

    fn insert(&mut self, key: Key, method: &'static str) {
        if quota_applies(&key.0) {
            self.principals.entry(Arc::clone(&key.0)).or_default().count += 1;
        }
        self.entries.insert(
            key,
            Entry {
                method,
                reply: None,
            },
        );
    }

    fn finish(&mut self, key: &Key, reply: Arc<[u8]>, at: Instant) {
        let order = (at, self.next_completion);
        self.next_completion += 1;
        let bytes_before = self.finished_reply_bytes;
        self.finished_reply_bytes = bytes_before.wrapping_add(reply.len());
        self.cached_reply_bytes += reply.len();
        self.entries.get_mut(key).expect("running claim").reply = Some(reply);
        self.completed.insert(
            order,
            CompletedReply {
                key: key.clone(),
                bytes_before,
            },
        );
        if let Some(held) = self.principals.get_mut(&*key.0) {
            held.completed.insert(order);
        }
    }

    fn remove(&mut self, key: &Key) -> Entry {
        let entry = self.entries.remove(key).expect("held request");
        if let Some(held) = self.principals.get_mut(&*key.0) {
            held.count -= 1;
            if held.count == 0 {
                self.principals.remove(&*key.0);
            }
        }
        entry
    }

    fn evict(&mut self, order: Completion) {
        let CompletedReply { key, .. } = self.completed.remove(&order).expect("completed request");
        if let Some(held) = self.principals.get_mut(&*key.0) {
            held.completed.remove(&order);
        }
        let reply = self.remove(&key).reply.expect("completed reply");
        self.cached_reply_bytes -= reply.len();
    }

    fn expire(&mut self, now: Instant) {
        while let Some(oldest) = self.oldest() {
            if now.saturating_duration_since(oldest.0) <= DEDUP_TTL {
                break;
            }
            self.evict(oldest);
        }
    }

    fn oldest_protected(&self, now: Instant) -> Option<(&Completion, &CompletedReply)> {
        match now.checked_sub(DEDUP_MIN_AGE) {
            Some(cutoff) => self.completed.range((cutoff, 0)..).next(),
            None => self.completed.first_key_value(),
        }
    }

    fn make_room(
        &mut self,
        principal: &str,
        limits: &Limits,
        now: Instant,
    ) -> Result<(), StoreError> {
        let quota = limits.entries / 4;
        let quota_eviction = if let Some(held) = self.principals.get(principal)
            && held.count >= quota
        {
            let oldest = held.completed.first().copied();
            if let Some(oldest) = oldest.filter(|&order| evictable_in_ms(order, now) == 0) {
                Some(oldest)
            } else {
                self.principal_refusals += 1;
                let delay = retry_after_ms(oldest, now);
                return Err(backend(format!(
                    "{DEDUP_QUOTA}: this credential holds {quota} protected entries; \
                     retry_after_ms={delay}"
                )));
            }
        } else {
            None
        };

        // Reserve a maximum-sized reply before dispatch, including for an
        // error. Completion replaces that reservation with actual bytes.
        let running = self.running();
        let reserved = (running + 1) * limits.max_reply_bytes;
        let needs_room = |table: &Self| {
            table.entries.len() >= limits.entries
                || table.cached_reply_bytes + reserved > limits.reply_bytes
        };
        if needs_room(self) {
            // The completion window is an intact suffix of the bytes ever
            // finished. Its size fits in the budget even if the total wraps.
            let protected = self.oldest_protected(now);
            let protected_bytes = protected.map_or(0, |(_, reply)| {
                self.finished_reply_bytes.wrapping_sub(reply.bytes_before)
            });
            let oldest_protected = protected.map(|(&order, _)| order);
            // One eligible reply is enough to free an entry at the cap.
            let count_full =
                self.entries.len() >= limits.entries && self.oldest() == oldest_protected;
            if count_full || protected_bytes + reserved > limits.reply_bytes {
                let reason = if count_full {
                    self.entry_refusals += 1;
                    "server entry limit reached"
                } else {
                    self.byte_refusals += 1;
                    "server replay reply byte budget has no room for another reply reservation"
                };
                let delay = retry_after_ms(oldest_protected, now);
                // A running write can shrink its byte reservation on completion.
                let delay = if !count_full && running > 0 {
                    delay.min(DEDUP_RETRY_POLL_MS)
                } else {
                    delay
                };
                return Err(backend(format!(
                    "{DEDUP_FULL}: {reason}; retry_after_ms={delay}"
                )));
            }
        }

        if let Some(oldest) = quota_eviction {
            self.evict(oldest);
        }
        while needs_room(self) {
            let oldest = self.oldest().expect("admission checked evictable capacity");
            debug_assert_eq!(evictable_in_ms(oldest, now), 0);
            self.evict(oldest);
        }
        Ok(())
    }
}

/// The server's recent request ids and their replies (spec §6.1).
pub(super) struct Dedup {
    limits: Limits,
    table: Mutex<Table>,
    cv: Condvar,
}

impl Default for Dedup {
    fn default() -> Self {
        Self::new(Limits {
            entries: DEDUP_ENTRIES,
            reply_bytes: DEDUP_REPLY_BYTES,
            max_reply_bytes: MAX_CACHED_REPLY_BYTES,
        })
    }
}

/// What a request with an id does.
pub(super) enum Claim<'a> {
    /// The first with this id: run it and finish the claim with its reply.
    Run(Running<'a>),
    /// Seen before: send this reply and apply nothing.
    Replay(Arc<[u8]>),
}

/// The claim of a request that runs. Dropped without a reply (an unwind),
/// it releases the id and reservation, so a later request with it runs.
pub(super) struct Running<'a> {
    dedup: &'a Dedup,
    key: Key,
    done: bool,
}

impl Running<'_> {
    pub(super) fn finish(self, reply: &Value) -> Arc<[u8]> {
        self.finish_at(reply, Instant::now)
    }

    pub(super) fn finish_at(mut self, reply: &Value, now: impl FnOnce() -> Instant) -> Arc<[u8]> {
        let reply = encode_reply(reply, self.dedup.limits.max_reply_bytes);
        let mut table = lock_mutex(&self.dedup.table);
        // Read the clock under the lock so timestamps follow completion order.
        table.finish(&self.key, Arc::clone(&reply), now());
        self.done = true;
        self.dedup.cv.notify_all();
        reply
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut table = lock_mutex(&self.dedup.table);
        table.remove(&self.key);
        self.dedup.cv.notify_all();
    }
}

fn encode_reply(reply: &Value, limit: usize) -> Arc<[u8]> {
    let mut buffer = ReplyBuffer {
        data: Vec::new(),
        limit,
    };
    if serde_json::to_writer(&mut buffer, reply).is_ok() {
        return buffer.data.into();
    }

    // The original cannot be kept for a retry with the largest frame id.
    // Keep a bounded reply, including any known durable sequence.
    let message = "write reply exceeds frame limit; check the store before starting a new write";
    let fallback = if reply["kind"] == "undelivered" {
        json!({
            "ok": false, "kind": "undelivered", "seq": reply["seq"],
            "error": message, "cause": message,
        })
    } else {
        json!({"ok": false, "error": message, "backend": message})
    };
    let bytes = serde_json::to_vec(&fallback).expect("write frame error encodes as JSON");
    debug_assert!(bytes.len() <= limit);
    bytes.into()
}

struct ReplyBuffer {
    data: Vec<u8>,
    limit: usize,
}

impl Write for ReplyBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let needed = self.data.len() + bytes.len();
        if needed > self.limit {
            return Err(io::Error::other("write reply exceeds replay frame budget"));
        }
        if needed > self.data.capacity() {
            let capacity = needed
                .max(2 * self.data.capacity())
                .max(128)
                .min(self.limit);
            self.data.reserve_exact(capacity - self.data.len());
        }
        self.data.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Dedup {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            table: Mutex::default(),
            cv: Condvar::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn with_limits(entries: usize, reply_bytes: usize, max_reply_bytes: usize) -> Self {
        assert!(entries >= 4 && reply_bytes >= max_reply_bytes && max_reply_bytes >= 256);
        Self::new(Limits {
            entries,
            reply_bytes,
            max_reply_bytes,
        })
    }

    pub(super) fn stats(&self) -> ReplayCacheStats {
        self.stats_at(Instant::now)
    }

    pub(super) fn stats_at(&self, now: impl FnOnce() -> Instant) -> ReplayCacheStats {
        let mut table = lock_mutex(&self.table);
        let now = now();
        table.expire(now);
        ReplayCacheStats {
            entries: table.entries.len(),
            running: table.running(),
            entry_limit: self.limits.entries,
            per_principal_entry_limit: self.limits.entries / 4,
            cached_reply_bytes: table.cached_reply_bytes,
            reserved_reply_bytes: table.running() * self.limits.max_reply_bytes,
            reply_byte_limit: self.limits.reply_bytes,
            max_reply_bytes: self.limits.max_reply_bytes,
            oldest_evictable_in_ms: table.oldest().map(|oldest| evictable_in_ms(oldest, now)),
            entry_refusals: table.entry_refusals,
            byte_refusals: table.byte_refusals,
            principal_refusals: table.principal_refusals,
        }
    }

    /// Claim a new write before it runs. The same id for this method waits
    /// or replays. The same id for another method is refused.
    pub(super) fn claim(
        &self,
        principal: &Principal,
        method: &'static str,
        req: u128,
    ) -> Result<Claim<'_>, StoreError> {
        self.claim_at(principal, method, req, Instant::now)
    }

    /// The reply the table keeps for this principal and id, without evicting.
    #[cfg(test)]
    pub(super) fn reply_of(&self, principal: &Principal, req: u128) -> Option<Value> {
        let reply = Arc::clone(
            lock_mutex(&self.table)
                .entries
                .get(&(Arc::clone(principal), req))?
                .reply
                .as_ref()?,
        );
        Some(serde_json::from_slice(&reply).expect("cached JSON reply"))
    }

    /// Claim using an injected clock.
    pub(super) fn claim_at(
        &self,
        principal: &Principal,
        method: &'static str,
        req: u128,
        now: impl Fn() -> Instant,
    ) -> Result<Claim<'_>, StoreError> {
        let key = (Arc::clone(principal), req);
        let mut table = lock_mutex(&self.table);
        loop {
            let now = now();
            table.expire(now);
            match table.entries.get(&key) {
                Some(entry) if entry.method != method => {
                    return Err(backend(format!(
                        "{DEDUP_OTHER_METHOD}: this credential sent request id {req:032x} \
                         for `{}`, and this request is `{method}`; nothing ran",
                        entry.method
                    )));
                }
                Some(Entry {
                    reply: Some(reply), ..
                }) => return Ok(Claim::Replay(Arc::clone(reply))),
                Some(_) => table = wait_mutex(&self.cv, table),
                None => {
                    table.make_room(principal, &self.limits, now)?;
                    table.insert(key.clone(), method);
                    return Ok(Claim::Run(Running {
                        dedup: self,
                        key,
                        done: false,
                    }));
                }
            }
        }
    }
}

/// The request id of `params`: 32 hex digits, or absent.
pub(super) fn request_id(params: &Value) -> Result<Option<u128>, StoreError> {
    match params.get("req") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.len() == 32 => u128::from_str_radix(text, 16)
            .map(Some)
            .map_err(|_| backend("param `req` is not 32 hex digits")),
        Some(_) => Err(backend("param `req` is not 32 hex digits")),
    }
}

/// A new request id for one logical attempt of a write: 32 hex digits.
pub(super) fn new_request_id() -> String {
    format!("{:032x}", uuid::Uuid::now_v7().as_u128())
}
