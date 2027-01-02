//! Reader for versioned route snapshots. The legacy writer remains the source of
//! the serialized format during the reader compatibility release.

use std::fmt;
use std::path::PathBuf;

use ferrohost_contracts::RouteEnvelope;
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use serde_json::value::RawValue;

use super::{
    RouteEntry, RouteEntryInput, RouteTable, VendorRoute, antigravity_route, claude_route,
    codex_route, grok_route, muse_route, parse_legacy_route_item,
};
const FORMAT_KEY: &str = "route_format";
const FORMAT_V1: &str = "ferrowire-route-envelope-v1";

pub(super) fn is_wrapped_entries(entries: &Value) -> bool {
    // A flat legacy table can have a persona named entries. Use the existing
    // typed and legacy row readers to avoid reserving that person's sibling alias.
    entries.is_object()
        && !(entries.get("persona").is_some_and(Value::is_string) && entries.get("route").is_some())
        && RouteEntry::deserialize(entries).is_err()
        && parse_legacy_route_item(entries).is_none()
}

pub(crate) fn is_versioned_route_snapshot(value: &Value) -> bool {
    value.get(FORMAT_KEY).is_some_and(|marker| {
        !marker.is_object() || value.get("entries").is_some_and(is_wrapped_entries)
    })
}

fn raw_wrapped_entries(entries: &RawValue) -> bool {
    let raw = entries.get();
    raw.starts_with('{')
        && serde_json::from_str::<RouteEntry>(raw).is_err()
        && serde_json::from_str::<Value>(raw)
            .ok()
            .is_none_or(|entries| is_wrapped_entries(&entries))
}

/// Probe only the top-level discriminator and entries shape. Borrow their raw
/// JSON so a malformed version such as an out-of-range number is still reserved.
/// The duplicate-checked reader remains responsible for validating the file.
pub(super) fn has_format_marker(raw: &[u8]) -> bool {
    #[derive(Default)]
    struct Probe<'de> {
        saw_marker: bool,
        non_object_marker: bool,
        entries: Option<&'de RawValue>,
    }

    impl<'de> Visitor<'de> for &mut Probe<'de> {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a route snapshot object")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
            while let Some(key) = map.next_key::<String>()? {
                match key.as_str() {
                    FORMAT_KEY => {
                        self.saw_marker = true;
                        let marker: &RawValue = map.next_value()?;
                        if !marker.get().starts_with('{') {
                            self.non_object_marker = true;
                            break;
                        }
                    }
                    "entries" => {
                        let entries = map.next_value()?;
                        // A later duplicate must not hide the earlier wrapper.
                        if !self.entries.is_some_and(raw_wrapped_entries) {
                            self.entries = Some(entries);
                        }
                    }
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(())
        }
    }

    let mut probe = Probe::default();
    let mut de = serde_json::Deserializer::from_slice(raw);
    let _ = de.deserialize_map(&mut probe);
    probe.non_object_marker || (probe.saw_marker && probe.entries.is_some_and(raw_wrapped_entries))
}

/// Decode the envelope route field directly while sharing row metadata and
/// checked table validation with the legacy format.
pub(crate) fn decode_versioned_route_snapshot(mut value: Value) -> Option<RouteTable> {
    let object = value.as_object_mut()?;
    if object.remove(FORMAT_KEY)?.as_str()? != FORMAT_V1 {
        return None;
    }
    let entries = object
        .get("entries")?
        .as_object()?
        .iter()
        .map(|(key, entry)| {
            let entry = RouteEntryInput::<EnvelopeRoute>::deserialize(entry).ok()?;
            Some((key.clone(), entry.into_entry(|route| route.0)))
        })
        .collect::<Option<_>>()?;
    let registration_diagnostics = object
        .get("registration_diagnostics")
        .map(Vec::deserialize)
        .transpose()
        .ok()?
        .unwrap_or_default();
    let table = RouteTable {
        entries,
        registration_diagnostics,
        ..RouteTable::default()
    };
    // EnvelopeRoute has already validated the envelope and its payload fields.
    RouteTable::check_wrapped_writer_table(object, table, |_, _| true)
}

struct EnvelopeRoute(VendorRoute);

impl<'de> Deserialize<'de> for EnvelopeRoute {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        decode_route(Value::deserialize(deserializer)?)
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("invalid route envelope"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostCliPayload {
    vendor: String,
    cwd: Option<PathBuf>,
    tmux_target: Option<String>,
    tmux_pane: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookPayload {
    socket_path: PathBuf,
}

/// Validate the common envelope and registration metadata even when the
/// protocol-specific payload cannot be decoded by this reader.
pub(super) fn validate_quarantined_entry(entry: &Value) -> Option<()> {
    if !super::writer_entry_fields_known(entry.as_object()?) {
        return None;
    }
    let entry = RouteEntryInput::<Value>::deserialize(entry).ok()?;
    decode_envelope(entry.route)?;
    Some(())
}

fn decode_envelope(value: Value) -> Option<RouteEnvelope<Value>> {
    let fields = value.as_object()?;
    if fields
        .keys()
        .any(|key| !matches!(key.as_str(), "vendor" | "native_id" | "payload"))
    {
        return None;
    }
    let has_native_id = fields.contains_key("native_id");
    let envelope = RouteEnvelope::<Value>::deserialize(value).ok()?;
    envelope.payload.as_object()?;
    let valid_identity = match envelope.vendor.as_str() {
        "webhook" => !has_native_id,
        claude_route::VENDOR_ID
        | antigravity_route::VENDOR_ID
        | codex_route::VENDOR_ID
        | muse_route::VENDOR_ID
        | grok_route::VENDOR_ID
        | "host_cli" => envelope.native_id.is_some(),
        _ => false,
    };
    valid_identity.then_some(envelope)
}

fn decode_route(value: Value) -> Option<VendorRoute> {
    let RouteEnvelope {
        vendor,
        native_id,
        payload,
    } = decode_envelope(value)?;
    if vendor == "webhook" {
        let WebhookPayload { socket_path } = WebhookPayload::deserialize(payload).ok()?;
        return Some(VendorRoute::Webhook { socket_path });
    }

    // Every other current typed route carries a string ID. Preserve its exact
    // bytes, including an explicit empty or whitespace-only provisional ID.
    let native_id = native_id?;
    Some(match vendor.as_str() {
        claude_route::VENDOR_ID => {
            let claude_route::PersistedRoutePayload {
                pid,
                socket_path,
                key_path,
            } = claude_route::PersistedRoutePayload::deserialize(payload).ok()?;
            VendorRoute::Claude {
                pid,
                session_id: native_id,
                socket_path,
                key_path,
            }
        }
        antigravity_route::VENDOR_ID => {
            let antigravity_route::PersistedRoutePayload {
                ls_pid,
                ls_address,
                csrf_token,
                agentapi_exe,
            } = antigravity_route::PersistedRoutePayload::deserialize(payload).ok()?;
            VendorRoute::Agy {
                conversation_id: native_id,
                ls_pid,
                ls_address,
                csrf_token,
                agentapi_exe,
            }
        }
        codex_route::VENDOR_ID => {
            let codex_route::PersistedRoutePayload { cwd } =
                codex_route::PersistedRoutePayload::deserialize(payload).ok()?;
            VendorRoute::Codex {
                thread_id: native_id,
                cwd,
            }
        }
        grok_route::VENDOR_ID => {
            let grok_route::PersistedRoutePayload {
                cwd,
                tmux_target,
                tmux_pane,
            } = grok_route::PersistedRoutePayload::deserialize(payload).ok()?;
            VendorRoute::Grok {
                session_id: native_id,
                cwd,
                tmux_target,
                tmux_pane,
            }
        }
        muse_route::VENDOR_ID => {
            let muse_route::PersistedRoutePayload {
                cwd,
                tmux_target,
                tmux_pane,
            } = muse_route::PersistedRoutePayload::deserialize(payload).ok()?;
            VendorRoute::Muse {
                session_id: native_id,
                cwd,
                tmux_target,
                tmux_pane,
            }
        }
        "host_cli" => {
            let HostCliPayload {
                vendor,
                cwd,
                tmux_target,
                tmux_pane,
            } = HostCliPayload::deserialize(payload).ok()?;
            VendorRoute::HostCli {
                vendor,
                session_id: native_id,
                cwd,
                tmux_target,
                tmux_pane,
            }
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use std::{fs, io};

    use fl_core::at::At;
    use tempfile::TempDir;

    use super::*;
    use crate::identity::tests::codex_rollout_fixture;

    fn disk_snapshot_entry(persona: &str, route: Value) -> Value {
        serde_json::json!({
            "persona": persona, "route": route, "updated_at": "2026-12-03T12:00:00.000Z",
        })
    }

    fn envelope_disk_fixture() -> (Value, Value) {
        let shapes = [
            (
                "ada",
                serde_json::json!({
                    "vendor":"claude", "native_id":" Native-id ", "payload":{
                        "pid":4200042, "socket_path":"../run/./ada.sock", "key_path":"../keys/ada.key"
                    },
                }),
                serde_json::json!({
                    "kind":"claude", "session_id":" Native-id ", "pid":4200042,
                    "socket_path":"../run/./ada.sock", "key_path":"../keys/ada.key",
                }),
            ),
            (
                "bea",
                serde_json::json!({
                    "vendor":"antigravity", "native_id":" Conversation ", "payload":{
                        "ls_pid":42, "ls_address":" 127.0.0.1:5000 ", "csrf_token":" fixture token ",
                        "agentapi_exe":"../bin/./agentapi",
                    },
                }),
                serde_json::json!({
                    "kind":"agy", "conversation_id":" Conversation ", "ls_pid":42,
                    "ls_address":" 127.0.0.1:5000 ", "csrf_token":" fixture token ",
                    "agentapi_exe":"../bin/./agentapi",
                }),
            ),
            (
                "cy",
                serde_json::json!({
                    "vendor":"codex", "native_id":" Thread-ID ", "payload":{"cwd":"../projects/./cy"},
                }),
                serde_json::json!({
                    "kind":"codex", "thread_id":" Thread-ID ", "cwd":"../projects/./cy",
                }),
            ),
            (
                "dee",
                serde_json::json!({
                    "vendor":"muse", "native_id":" Muse-ID ", "payload":{
                        "cwd":"../projects/./dee", "tmux_target":" tools:1 ", "tmux_pane":"%4",
                    },
                }),
                serde_json::json!({
                    "kind":"muse", "session_id":" Muse-ID ", "cwd":"../projects/./dee",
                    "tmux_target":" tools:1 ", "tmux_pane":"%4",
                }),
            ),
            (
                "eve",
                serde_json::json!({
                    "vendor":"grok", "native_id":"", "payload":{
                        "cwd":"../projects/./eve", "tmux_target":" tools:2 ", "tmux_pane":"%5",
                    },
                }),
                serde_json::json!({
                    "kind":"grok", "session_id":"", "cwd":"../projects/./eve",
                    "tmux_target":" tools:2 ", "tmux_pane":"%5",
                }),
            ),
            (
                "flo",
                serde_json::json!({
                    "vendor":"host_cli", "native_id":" Hosted-ID ", "payload":{
                        "vendor":" CoDeX ", "cwd":"../projects/./flo",
                        "tmux_target":" tools:3 ", "tmux_pane":"%6",
                    },
                }),
                serde_json::json!({
                    "kind":"host_cli", "session_id":" Hosted-ID ", "vendor":" CoDeX ",
                    "cwd":"../projects/./flo", "tmux_target":" tools:3 ", "tmux_pane":"%6",
                }),
            ),
            (
                "gia",
                serde_json::json!({"vendor":"webhook", "payload":{"socket_path":"../run/./gia.sock"}}),
                serde_json::json!({"kind":"webhook", "socket_path":"../run/./gia.sock"}),
            ),
        ];
        let mut envelope = serde_json::Map::new();
        let mut typed = serde_json::Map::new();
        for (persona, next, old) in shapes {
            envelope.insert(persona.to_owned(), disk_snapshot_entry(persona, next));
            typed.insert(persona.to_owned(), disk_snapshot_entry(persona, old));
        }
        let metadata = serde_json::json!({
            "identity_at":"2026-12-03T12:01:00.000Z", "explicit":true, "hosted_id":"claude:ada",
            "hydration_generation":"generation-a", "registered_hosted_native_id":" Native-id ",
            "pid_start_time":4280042,
        });
        for entries in [&mut envelope, &mut typed] {
            entries
                .get_mut("ada")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .extend(metadata.as_object().unwrap().clone());
        }
        let diagnostics = serde_json::json!([{
            "at":"2026-12-03T12:02:00.000Z", "count":2, "persona":"ada", "outcome":"refused",
            "reason":"registration_contention", "challenger_adapter":"claude", "replace":false,
        }]);
        (
            serde_json::json!({
                "route_format":"ferrowire-route-envelope-v1", "entries":envelope,
                "registration_diagnostics":diagnostics,
            }),
            serde_json::json!({"entries":typed, "registration_diagnostics":diagnostics}),
        )
    }

    #[test]
    fn versioned_route_snapshot_loads_all_route_shapes_and_can_save_as_legacy() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let (mut next, mut typed) = envelope_disk_fixture();
        let entries = next["entries"].as_object_mut().unwrap();
        let mut ada = entries.remove("ada").unwrap();
        ada["persona"] = serde_json::json!(" ADA ");
        entries.insert("AdA".into(), ada);
        typed["entries"]["ada"]["persona"] = serde_json::json!(" ADA ");
        let bytes = serde_json::to_vec(&next).unwrap();
        fs::write(&path, &bytes).unwrap();

        let recovery = RouteTable::load(Some(&path));
        let checked = RouteTable::load_for_write(Some(&path)).unwrap();
        assert_eq!(serde_json::to_value(recovery).unwrap(), typed);
        assert_eq!(serde_json::to_value(&checked).unwrap(), typed);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(
            checked.get("flo").unwrap().route.canonical_vendor(),
            "codex"
        );
        assert!(checked.get("flo").unwrap().route.codex_binding().is_none());
        assert!(
            checked
                .get("eve")
                .unwrap()
                .route
                .session_identity()
                .is_none()
        );

        checked.save(Some(&path)).unwrap();
        let saved = fs::read(&path).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&saved).unwrap(), typed);
        assert_eq!(
            RouteTable::load_for_write(Some(&path)).unwrap().entries,
            checked.entries
        );
    }

    #[test]
    fn wrapped_route_snapshots_share_diagnostic_defaults_sanitization_and_retention() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let (mut versioned, mut legacy) = envelope_disk_fixture();
        let mut diagnostic = versioned["registration_diagnostics"][0].clone();
        diagnostic.as_object_mut().unwrap().remove("count");
        diagnostic["future"] = serde_json::json!({"nested": true});
        let diagnostics: Vec<_> = (0..65)
            .map(|index| {
                let mut row = diagnostic.clone();
                row["persona"] = serde_json::json!(format!(" Diag-{index} "));
                row["incumbent_hosted_id"] = serde_json::json!("not a hosted identity");
                row["challenger_generation"] = serde_json::json!(" valid-generation ");
                row
            })
            .collect();
        versioned["registration_diagnostics"] = serde_json::json!(diagnostics);
        legacy["registration_diagnostics"] = versioned["registration_diagnostics"].clone();

        let mut saved = Vec::new();
        for snapshot in [versioned, legacy] {
            fs::write(&path, snapshot.to_string()).unwrap();
            let recovery = RouteTable::load(Some(&path));
            let checked = RouteTable::load_for_write(Some(&path)).unwrap();
            assert_eq!(
                recovery.registration_diagnostics,
                checked.registration_diagnostics
            );
            let retained = &checked.registration_diagnostics;
            assert_eq!(retained.len(), 64);
            assert_eq!(retained[0].persona, "diag-1");
            assert_eq!(retained[63].persona, "diag-64");
            for row in retained {
                assert_eq!(row.count, 1);
                assert_eq!(row.incumbent_hosted_id, None);
                assert_eq!(
                    row.challenger_generation.as_deref(),
                    Some("valid-generation")
                );
            }
            checked.save(Some(&path)).unwrap();
            saved.push(fs::read(&path).unwrap());
        }
        assert_eq!(saved[0], saved[1]);
    }

    #[test]
    fn legacy_route_snapshot_keeps_its_bytes_and_private_mode() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let legacy = r#"{
  "entries": {
    "route_format": {
      "persona": "route_format",
      "route": {
        "kind": "codex",
        "thread_id": " Raw-Thread ",
        "cwd": "../projects/./one"
      },
      "updated_at": "2026-12-03T12:00:00.000Z"
    }
  }
}"#;
        fs::write(&path, legacy).unwrap();
        let recovery = RouteTable::load(Some(&path));
        let checked = RouteTable::load_for_write(Some(&path)).unwrap();
        assert_eq!(recovery.entries, checked.entries);
        checked.save(Some(&path)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), legacy);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let legacy_json: Value = serde_json::from_str(legacy).unwrap();
        for flat in [
            legacy_json["entries"].clone(),
            serde_json::json!({
                "route_format": {
                    "kind":"codex", "thread_id":" Raw-Thread ", "cwd":"../projects/./one",
                    "updated_at":"2026-12-03T12:00:00.000Z",
                }
            }),
        ] {
            fs::write(&path, flat.to_string()).unwrap();
            let recovered = RouteTable::load(Some(&path));
            let loaded = RouteTable::load_for_write(Some(&path)).unwrap();
            assert_eq!(recovered.entries, loaded.entries);
            assert_eq!(
                loaded.entries["route_format"].route,
                checked.entries["route_format"].route
            );
        }
    }

    #[test]
    fn wrapped_route_format_rejects_malformed_markers_for_recovery_and_writes() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("routes.json");
        let fallback = tmp.path().join("legacy.json");
        let (_, typed) = envelope_disk_fixture();
        fs::write(&fallback, typed.to_string()).unwrap();

        // Unreserved extension data remains ignorable by the legacy recovery reader.
        let mut unmarked = typed.clone();
        unmarked["extension"] = serde_json::json!({"future": true});
        fs::write(&primary, unmarked.to_string()).unwrap();
        assert_eq!(RouteTable::load(Some(&primary)).entries.len(), 7);

        let entries = &typed["entries"];
        for marker in ["{}", r#"{"looks":"like an extension"}"#, "1e10000"] {
            for raw in [
                format!(r#"{{"route_format":{marker},"entries":{entries}}}"#),
                format!(r#"{{"entries":{entries},"route_format":{marker}}}"#),
            ] {
                fs::write(&primary, &raw).unwrap();
                assert!(
                    RouteTable::load(Some(&primary)).entries.is_empty(),
                    "{marker}"
                );
                assert!(
                    RouteTable::load_with_legacy(&primary, Some(&fallback))
                        .entries
                        .is_empty(),
                    "{marker}"
                );
                assert_eq!(
                    RouteTable::load_for_write(Some(&primary))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidData,
                    "{marker}"
                );
                assert_eq!(fs::read_to_string(&primary).unwrap(), raw);
            }
        }
    }

    #[test]
    fn flat_route_format_and_entries_persona_rows_remain_readable() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("routes.json");
        let first = serde_json::json!({"kind":"codex", "thread_id":"First-Thread"});
        let second = serde_json::json!({"kind":"codex", "thread_id":"Second-Thread"});
        for (format_row, entries_row) in [
            (
                disk_snapshot_entry("route_format", first.clone()),
                disk_snapshot_entry("entries", second.clone()),
            ),
            (first, second),
        ] {
            for raw in [
                format!(r#"{{"route_format":{format_row},"entries":{entries_row}}}"#),
                format!(r#"{{"entries":{entries_row},"route_format":{format_row}}}"#),
            ] {
                fs::write(&path, raw).unwrap();
                let recovered = RouteTable::load(Some(&path));
                let checked = RouteTable::load_for_write(Some(&path)).unwrap();
                assert_eq!(recovered.entries, checked.entries);
                for (alias, id) in [
                    ("route_format", "First-Thread"),
                    ("entries", "Second-Thread"),
                ] {
                    assert_eq!(
                        recovered.entries[alias].route.session_identity(),
                        Some(("codex", id))
                    );
                }
            }
        }
    }

    #[test]
    fn versioned_diagnostic_quarantines_only_the_unsupported_protocol_row() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("routes.json");
        let fallback = tmp.path().join("legacy.json");
        let (versioned, legacy) = envelope_disk_fixture();
        fs::write(&fallback, legacy.to_string()).unwrap();
        for (field, protocol) in [
            (
                "/entries/cy/route/payload",
                serde_json::json!("codex_app_server_v1"),
            ),
            (
                "/entries/cy/route/payload",
                serde_json::json!(" acp_v1_stdio "),
            ),
            ("/entries/cy/route/payload", Value::Null),
            ("/entries/cy/route", serde_json::json!("future_v2")),
        ] {
            let mut candidate = versioned.clone();
            candidate.pointer_mut(field).unwrap()["session_protocol"] = protocol;
            candidate["entries"]["bea"]["route"]["payload"]["session_protocol"] =
                serde_json::json!("native");
            let bytes = serde_json::to_vec(&candidate).unwrap();
            fs::write(&primary, &bytes).unwrap();
            for table in [
                RouteTable::load(Some(&primary)),
                RouteTable::load_with_legacy(&primary, Some(&fallback)),
                RouteTable::load_for_dispatch(Some(&primary)).unwrap(),
            ] {
                assert_eq!(table.entries.len(), 6);
                assert!(table.get("bea").is_some());
                assert!(table.get("cy").is_none());
                let native_id = candidate["entries"]["cy"]["route"]["native_id"]
                    .as_str()
                    .unwrap();
                assert!(table.is_protocol_blocked_selector(native_id));
                assert_eq!(
                    table.save(Some(&primary)).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
            }
            assert_eq!(
                RouteTable::read_writer_file(&primary).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(fs::read(&primary).unwrap(), bytes);
        }
    }

    #[test]
    fn versioned_protocol_quarantine_still_checks_entry_and_envelope_structure() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("routes.json");
        let fallback = tmp.path().join("legacy.json");
        let (mut versioned, legacy) = envelope_disk_fixture();
        fs::write(&fallback, legacy.to_string()).unwrap();
        versioned["entries"]["cy"]["route"]["payload"]["session_protocol"] =
            serde_json::json!("future_v2");
        versioned["entries"]["cy"]["hydration_generation"] = Value::Null;
        let cached = RouteTable::load_with_legacy(&primary, Some(&fallback));
        assert!(cached.get("cy").is_some(), "legacy control must contain cy");

        let now = At::from_unix_millis(5);
        let thread = "018fad03-5d92-73bd-a0e6-36125a5458fd";
        codex_rollout_fixture(tmp.path(), thread, "cy", 1_700_000_000_001);
        let mut discovered = RouteTable::default();
        discovered.discover_routes(Some(tmp.path()), now.clone());
        assert_eq!(
            discovered.get("cy").unwrap().route.session_identity(),
            Some(("codex", thread)),
            "discovery control must find the fake Native route"
        );

        for (field, invalid) in [
            ("/entries/cy/updated_at", serde_json::json!("yesterday")),
            ("/entries/bea/updated_at", serde_json::json!("yesterday")),
            ("/entries/cy/hydration_generation", serde_json::json!(42)),
            ("/entries/cy/route/vendor", serde_json::json!("Codex")),
            ("/entries/cy/route/native_id", Value::Null),
        ] {
            let mut candidate = versioned.clone();
            *candidate
                .pointer_mut(field)
                .unwrap_or_else(|| panic!("{field}")) = invalid;
            let bytes = serde_json::to_vec(&candidate).unwrap();
            fs::write(&primary, &bytes).unwrap();

            for mut diagnostic in [
                RouteTable::load(Some(&primary)),
                RouteTable::load_with_legacy(&primary, Some(&fallback)),
            ] {
                assert!(diagnostic.entries.is_empty(), "{field}");

                let mut merged = cached.clone();
                merged.merge_newer(diagnostic.clone());
                assert!(merged.get("cy").is_none(), "{field}: cached cy survived");
                assert!(merged.get("bea").is_some(), "{field}: cached bea was lost");

                diagnostic.discover_routes(Some(tmp.path()), now.clone());
                assert!(
                    diagnostic.get("cy").is_none(),
                    "{field}: discovery resurrected cy"
                );
                assert!(diagnostic.is_protocol_blocked(" Cy "), "{field}");
            }
            assert_eq!(
                RouteTable::load_for_dispatch(Some(&primary))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData,
                "{field}"
            );
            assert_eq!(
                RouteTable::read_writer_file(&primary).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{field}"
            );
            assert_eq!(fs::read(&primary).unwrap(), bytes);
        }
    }

    #[test]
    fn versioned_route_snapshot_refuses_partial_recovery_and_checked_replacement() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("routes.json");
        let fallback = tmp.path().join("legacy.json");
        let (next, typed) = envelope_disk_fixture();
        fs::write(&fallback, typed.to_string()).unwrap();
        assert_eq!(
            RouteTable::load_with_legacy(&primary, Some(&fallback))
                .entries
                .len(),
            7
        );

        let mut invalid = Vec::new();
        for (pointer, value) in [
            (
                "/route_format",
                serde_json::json!("ferrowire-route-envelope-v2"),
            ),
            ("/route_format", serde_json::json!(null)),
            ("/entries/ada/persona", serde_json::json!("wrong")),
            ("/entries/ada/updated_at", serde_json::json!("yesterday")),
            ("/entries/ada/hydration_generation", serde_json::json!(42)),
            ("/entries/bea/route/vendor", serde_json::json!("unknown")),
            ("/entries/bea/route/vendor", serde_json::json!("agy")),
            ("/entries/cy/route/vendor", serde_json::json!("Codex")),
            ("/entries/ada/route/native_id", serde_json::json!(null)),
            (
                "/entries/ada/route/payload/pid",
                serde_json::json!(u64::from(u32::MAX) + 1),
            ),
            (
                "/entries/ada/route/payload",
                serde_json::json!([42, "socket", null]),
            ),
            ("/entries/dee/route/payload/tmux_pane", serde_json::json!(7)),
            ("/entries/cy/route", typed["entries"]["cy"]["route"].clone()),
            ("/registration_diagnostics", serde_json::json!(null)),
            ("/registration_diagnostics/0/count", serde_json::json!("1")),
        ] {
            let mut candidate = next.clone();
            *candidate.pointer_mut(pointer).unwrap() = value;
            invalid.push((pointer, candidate.to_string()));
        }
        let mut collision = next.clone();
        collision["entries"]["ADA"] = next["entries"]["ada"].clone();
        invalid.push(("alias collision", collision.to_string()));
        let mut collision = next.clone();
        collision["entries"]["bea"]["persona"] = serde_json::json!(" ADA ");
        invalid.push(("persona collision", collision.to_string()));
        let mut missing_id = next.clone();
        missing_id["entries"]["cy"]["route"]
            .as_object_mut()
            .unwrap()
            .remove("native_id");
        invalid.push(("missing native ID", missing_id.to_string()));
        let mut unknown_null = next.clone();
        unknown_null["entries"]["ada"]["future"] = Value::Null;
        invalid.push(("unknown null entry field", unknown_null.to_string()));
        let mut webhook_null = next.clone();
        webhook_null["entries"]["gia"]["route"]["native_id"] = Value::Null;
        invalid.push(("present null webhook ID", webhook_null.to_string()));
        for (scope, key) in [
            ("", "extra"),
            ("/entries/ada", "registration"),
            ("/entries/ada/route", "kind"),
            ("/entries/ada/route/payload", "hydration_generation"),
            ("/entries/cy/route/payload", "thread_id"),
            ("/entries/gia/route", "native_id"),
        ] {
            let mut candidate = next.clone();
            candidate
                .pointer_mut(scope)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(key.to_owned(), serde_json::json!("shadow"));
            invalid.push((key, candidate.to_string()));
        }
        let next_raw = next.to_string();
        let duplicate_diagnostic = r#""future":{"nested":false,"nested":true},"count":2"#;
        for (field, prior, duplicate) in [
            (
                "nested payload",
                r#""pid":4200042"#,
                r#""pid":7,"pid":4200042"#,
            ),
            (
                "registration metadata",
                r#""explicit":true"#,
                r#""explicit":false,"explicit":true"#,
            ),
            (
                "route envelope",
                r#""vendor":"grok""#,
                r#""vendor":"unknown","vendor":"grok""#,
            ),
            ("diagnostic extension", r#""count":2"#, duplicate_diagnostic),
        ] {
            assert!(next_raw.contains(prior));
            invalid.push((field, next_raw.replacen(prior, duplicate, 1)));
        }
        invalid.push((
            "shadowed marker",
            format!(r#"{{"route_format":"ferrowire-route-envelope-v1","route_format":{{}},"entries":{}}}"#,
                typed["entries"]),
        ));
        invalid.push((
            "reverse shadowed marker",
            format!(r#"{{"route_format":{{}},"route_format":"ferrowire-route-envelope-v1","entries":{}}}"#,
                typed["entries"]),
        ));
        invalid.push((
            "truncated marked file",
            r#"{"route_format":"ferrowire-route-envelope-v1","entries":"#.into(),
        ));

        for (case, raw) in invalid {
            fs::write(&primary, &raw).unwrap();
            assert!(
                RouteTable::load(Some(&primary)).entries.is_empty(),
                "{case}"
            );
            assert!(
                RouteTable::load_with_legacy(&primary, Some(&fallback))
                    .entries
                    .is_empty(),
                "{case}"
            );
            let err = RouteTable::load_for_write(Some(&primary)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{case}");
            assert_eq!(fs::read_to_string(&primary).unwrap(), raw, "{case}");
        }
        let invalid_utf8 =
            b"{\"route_format\":\"ferrowire-route-envelope-v1\",\"entries\":\"\xff\"}";
        fs::write(&primary, invalid_utf8).unwrap();
        assert!(
            RouteTable::load_with_legacy(&primary, Some(&fallback))
                .entries
                .is_empty()
        );
        assert!(RouteTable::load_for_write(Some(&primary)).is_err());

        fs::write(&primary, "unmarked invalid data").unwrap();
        assert_eq!(
            RouteTable::load_with_legacy(&primary, Some(&fallback))
                .entries
                .len(),
            7
        );
    }
}
