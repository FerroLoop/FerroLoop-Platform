//! Explicit Linux version/help inventory. Never used on a launch path or by passive Doctor.

#[cfg(target_os = "linux")]
mod installed;
mod inventory;

use std::collections::BTreeMap;
use std::process::ExitCode;

use ferrohost_contracts::valid_release_version;
use inventory::{Probe, Vendor, vendors};

type Observation = Result<String, &'static str>;

#[derive(Debug)]
struct Row {
    observed: String,
    args: &'static [&'static str],
    capability: &'static str,
    status: &'static str,
    missing: Vec<&'static str>,
}

// Accept a declaration column, never option names inside explanatory prose. Preserve short
// aliases and value markers so that optional/required arguments remain distinguishable.
fn declarations(help: &str) -> BTreeMap<&str, Vec<&str>> {
    let mut declarations = BTreeMap::new();
    let mut current = None;
    for line in help.lines() {
        let text = line.trim_start();
        let details = match line.len() - text.len() {
            2 | 6 if !text.is_empty() => {
                let (key, details) = text.split_once("  ").unwrap_or((text, ""));
                current = Some(key.trim_end());
                details
            }
            10.. => text,
            _ => {
                current = None;
                continue;
            }
        };
        if let Some(key) = current {
            let values = declarations.entry(key).or_insert_with(Vec::new);
            values.extend(
                details.split(|ch: char| !ch.is_ascii_alphanumeric() && !"-:/".contains(ch)),
            );
        }
    }
    declarations
}

fn inspect(vendor: &Vendor, mut observe: impl FnMut(&Probe) -> Observation) -> Vec<Row> {
    let banner = Probe {
        args: &["--version"],
        fixture: vendor.banner,
        checks: &[],
    };
    let (prefix, suffix) = vendor
        .banner
        .split_once(vendor.version)
        .expect("version fixture must contain the adapter's reviewed release");
    let snapshot = observe(&banner);
    let version = snapshot.as_deref().map_err(|e| *e).and_then(|s| {
        s.trim()
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .and_then(valid_release_version)
            .ok_or("invalid_version")
    });
    let mut rows = Vec::new();
    for probe in vendor.help {
        let evidence = match version {
            Ok(v) if v == vendor.version => observe(probe),
            Ok(_) => Err("version_drift"),
            Err(reason) => Err(reason),
        };
        let usage = probe
            .fixture
            .lines()
            .next()
            .expect("fixture must have usage");
        let status = match &evidence {
            Ok(text) if text.lines().any(|line| line == usage) => "matched",
            Ok(_) => "usage_drift",
            Err(reason) => *reason,
        };
        let actual = declarations(evidence.as_deref().unwrap_or_default());
        let recorded = declarations(probe.fixture);
        for &(capability, flags) in probe.checks {
            let mut missing = Vec::new();
            if status == "matched" {
                for &requirement in flags {
                    let (flag, value) = requirement.split_once('=').unwrap_or((requirement, ""));
                    let signature = recorded
                        .keys()
                        .copied()
                        .find(|line| {
                            line.split_ascii_whitespace()
                                .any(|arg| arg.trim_end_matches(',') == flag)
                        })
                        .expect("each check must name a recorded declaration");
                    match actual.get(signature) {
                        None => missing.push(signature),
                        Some(values) if !value.is_empty() && !values.contains(&value) => {
                            missing.push(requirement)
                        }
                        _ => {}
                    }
                }
            }
            missing.dedup();
            rows.push(Row {
                observed: version.unwrap_or("-").to_owned(),
                args: probe.args,
                capability,
                status: if missing.is_empty() {
                    status
                } else {
                    "option_drift"
                },
                missing,
            });
        }
    }
    rows
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let source = match args.as_slice() {
        [arg] if arg == "--fixtures" => "fixture",
        [arg] if arg == "--installed" && cfg!(target_os = "linux") => "installed",
        _ => {
            eprintln!("usage: cli_matrix --fixtures | --installed (Linux)");
            return ExitCode::from(2);
        }
    };
    println!(
        "source\tscope\tvendor\tbinary\tbaseline\tobserved\tcommand\tcapability\tstatus\tmissing"
    );
    let mut matched = true;
    for vendor in vendors() {
        let doctor = vendor.doctor.as_ref();
        #[cfg(target_os = "linux")]
        let image = (source == "installed").then(|| installed::resolve(doctor.cli_binary_name()));
        let rows = inspect(&vendor, |probe| {
            #[cfg(target_os = "linux")]
            if let Some(image) = &image {
                return installed::sample(
                    doctor,
                    image.as_deref().ok_or("missing_binary")?,
                    probe.args,
                );
            }
            Ok(probe.fixture.into())
        });
        for row in rows {
            matched &= row.status == "matched";
            println!(
                "{}\tversion_help_only\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                source,
                doctor.vendor_id(),
                doctor.cli_binary_name(),
                vendor.version,
                row.observed,
                row.args.join(" "),
                row.capability,
                row.status,
                if row.missing.is_empty() {
                    "-".into()
                } else {
                    row.missing.join(" | ")
                }
            );
        }
    }
    if matched {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_help_matches_only_the_reviewed_version() {
        for vendor in vendors() {
            let report = inspect(&vendor, |probe| Ok(probe.fixture.to_string()));
            assert!(
                report.iter().all(|row| row.status == "matched"),
                "{report:?}"
            );
            assert!(report.iter().any(|row| row.capability == "launch"));
            assert!(report.iter().any(|row| row.capability == "resume"));
            let drift = inspect(&vendor, |probe| {
                Ok(probe.fixture.replace(vendor.version, "9.8.7"))
            });
            assert!(drift.iter().all(|row| row.status == "version_drift"));
        }
    }

    #[test]
    fn exact_signatures_ignore_prose_and_similar_names() {
        let vendor = vendors()
            .into_iter()
            .find(|v| v.doctor.vendor_id() == "claude")
            .unwrap();
        let rows = inspect(&vendor, |probe| {
            Ok(probe.fixture.replace("--remote-control [name]", "--remote-control <name>    See --remote-control [name]\n  --remote-control-session-name-prefix <prefix>"))
        });
        assert_eq!(
            rows.iter()
                .filter(|r| r.status != "matched")
                .map(|r| r.capability)
                .collect::<Vec<_>>(),
            ["remote_control"]
        );
    }

    #[test]
    fn usage_and_value_drift_affect_only_their_commands_and_capabilities() {
        let [agy, codex, claude] = vendors();
        for vendor in [agy, claude] {
            let rows = inspect(&vendor, |probe| {
                Ok(probe.fixture.replace("stream-json", "stream"))
            });
            let changed: Vec<_> = rows.iter().filter(|row| row.status != "matched").collect();
            assert_eq!(changed.len(), 1);
            assert_eq!(changed[0].capability, "stream");
            assert_eq!(changed[0].status, "option_drift");
        }
        let rows = inspect(&codex, |probe| {
            Ok(probe.fixture.replace("[SESSION_ID]", "[ID]"))
        });
        assert!(
            rows.iter()
                .any(|row| row.capability == "resume" && row.status == "usage_drift")
        );
        assert!(
            rows.iter()
                .any(|row| row.capability == "launch" && row.status == "matched")
        );
    }

    #[test]
    fn missing_queue_help_leaves_unrelated_commands_alone() {
        let vendor = vendors()
            .into_iter()
            .find(|v| v.doctor.vendor_id() == "codex")
            .unwrap();
        let rows = inspect(&vendor, |probe| {
            if probe.args == ["queue", "--help"] {
                Err("timeout")
            } else {
                Ok(probe.fixture.to_string())
            }
        });
        assert!(
            rows.iter()
                .any(|row| row.capability == "deliver_queue" && row.status == "timeout")
        );
        assert!(
            rows.iter()
                .any(|row| row.capability == "launch" && row.status == "matched")
        );
    }

    #[test]
    fn malformed_version_never_appears_in_the_report() {
        for vendor in vendors() {
            let rows = inspect(&vendor, |_| Ok("unknown vendor output".into()));
            assert!(rows.iter().all(|row| row.status == "invalid_version"));
            assert!(!format!("{rows:?}").contains("unknown vendor output"));
        }
    }
}
