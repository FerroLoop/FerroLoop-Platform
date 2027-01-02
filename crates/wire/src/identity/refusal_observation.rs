//! Read-only evidence for the Deck prompt-queue doctor.

use std::io;
use std::path::Path;

use fl_core::At;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{RouteTable, normalize_persona};
use crate::dispatch_diagnostics::{MAX_REGISTRATION_DIAGNOSTICS, RouteAdapter};

#[derive(PartialEq, Eq, Serialize)]
pub struct NativeClaimRefusal {
    challenger: String,
    owner: String,
    adapter: RouteAdapter,
    identity_digest: String,
    last_seen_at: At,
}

#[derive(Deserialize)]
struct RecordedThreadClaim {
    owner: String,
    adapter: RouteAdapter,
    identity_digest: String,
    #[serde(rename = "source")]
    _source: RecordedClaimSource,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RecordedClaimSource {
    RouteSidecar,
    HostedAllocation,
}

/// Extract the typed refusal only from an already recorded, checked snapshot.
/// The running Wire version may be unable to produce this metadata.
pub fn read_snapshot(path: &Path) -> io::Result<Option<(RouteTable, Vec<NativeClaimRefusal>)>> {
    const MAX_ROUTE_SNAPSHOT_BYTES: u64 = 1024 * 1024;
    RouteTable::read_checked_file(path, Some(MAX_ROUTE_SNAPSHOT_BYTES), false, |value| {
        let Some(rows) = value
            .get("registration_diagnostics")
            .and_then(Value::as_array)
        else {
            return Vec::new();
        };
        rows[rows.len().saturating_sub(MAX_REGISTRATION_DIAGNOSTICS)..]
            .iter()
            .filter_map(|row| {
                if row["reason"] != "thread_claim_conflict" || row["outcome"] != "refused" {
                    return None;
                }
                let claim = RecordedThreadClaim::deserialize(row.get("thread_claim")?).ok()?;
                if normalize_persona(&claim.owner).as_deref() != Some(&claim.owner)
                    || claim.identity_digest.len() != 64
                    || !claim
                        .identity_digest
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit())
                {
                    return None;
                }
                let challenger = normalize_persona(row["persona"].as_str()?)?;
                let last_seen_at = At::deserialize(
                    row.get("last_seen_at")
                        .filter(|at| !at.is_null())
                        .unwrap_or(&row["at"]),
                )
                .ok()?;
                Some(NativeClaimRefusal {
                    challenger,
                    owner: claim.owner,
                    adapter: claim.adapter,
                    identity_digest: claim.identity_digest,
                    last_seen_at,
                })
            })
            .collect()
    })
}
