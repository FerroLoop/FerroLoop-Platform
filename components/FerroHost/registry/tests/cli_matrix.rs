//! Linux subprocess checks for the opt-in executable sampler. No installed vendor required.
#![cfg(target_os = "linux")]

#[path = "../examples/cli_matrix/installed.rs"]
mod installed;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use ferrohost_adapter_antigravity::AntigravityVersionAdapter;
use ferrohost_adapter_codex::CodexVersionAdapter;

#[test]
fn exiting_launcher_does_not_let_a_trickling_writer_extend_the_deadline() {
    let start = Instant::now();
    let result = installed::sample_with_timeout(
        &AntigravityVersionAdapter,
        Path::new("/bin/sh"),
        &[
            "-c",
            "(for i in 1 2 3 4 5 6 7 8; do echo tick >&2; sleep 0.1; done) & exit 0",
        ],
        Duration::from_millis(200),
    );
    assert_eq!(result, Err("timeout"));
    assert!(start.elapsed() < Duration::from_millis(700));
}

#[test]
fn closing_the_stream_does_not_remove_the_exit_deadline() {
    let start = Instant::now();
    let result = installed::sample_with_timeout(
        &AntigravityVersionAdapter,
        Path::new("/bin/sh"),
        &["-c", "exec 2>&-; exec sleep 2"],
        Duration::from_millis(200),
    );
    assert_eq!(result, Err("timeout"));
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn missing_binary_is_distinct_from_failed_probe() {
    assert!(installed::resolve("ferrohost-nonexistent-cli-test").is_none());
    let image = installed::resolve("false").unwrap();
    assert_eq!(
        installed::sample(&CodexVersionAdapter, &image, &["--version"]),
        Err("nonzero_exit")
    );
}

#[test]
fn captures_the_reviewed_stream_and_applies_update_policy_in_a_disposable_home() {
    let image = std::env::temp_dir().join(format!("ferrohost-test-cli-{}", std::process::id()));
    let mut file = std::fs::File::create_new(&image).unwrap();
    use std::io::Write;
    file.write_all(
        br#"#!/bin/sh
test "$HOME" = "$PWD" && test -d "$TMPDIR" && test -z "$CARGO_MANIFEST_DIR" || exit 1
case "$*" in
    '--version') echo "agent:$AGY_CLI_DISABLE_AUTO_UPDATE" ;;
    'help acp') echo discarded; echo "acp:$AGY_CLI_DISABLE_AUTO_UPDATE" >&2 ;;
    '-c check_for_update_on_startup=false queue --help') echo queued ;;
    '-c check_for_update_on_startup=false --help') head -c 150000 /dev/zero ;;
    *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    file.set_permissions(std::fs::Permissions::from_mode(0o700))
        .unwrap();
    drop(file);
    let agy = &AntigravityVersionAdapter;
    let codex = &CodexVersionAdapter;
    let banner = installed::sample(agy, &image, &["--version"]);
    let help = installed::sample(agy, &image, &["help", "acp"]);
    let queue = installed::sample(codex, &image, &["queue", "--help"]);
    let oversize = installed::sample(codex, &image, &["--help"]);
    std::fs::remove_file(image).unwrap();
    assert_eq!(banner.as_deref(), Ok("agent:true\n"));
    assert_eq!(help.as_deref(), Ok("acp:true\n"));
    assert_eq!(queue.as_deref(), Ok("queued\n"));
    assert_eq!(oversize, Err("output_limit"));
}
