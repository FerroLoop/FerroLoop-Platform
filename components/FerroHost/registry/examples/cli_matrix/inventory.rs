//! Reviewed declarations from Linux help. Keys select complete signatures in each fixture.

use ferrohost_adapter_antigravity as agy;
use ferrohost_adapter_claude as claude;
use ferrohost_adapter_codex as codex;
use ferrohost_contracts::Doctor;

pub struct Vendor {
    pub doctor: Box<dyn Doctor>,
    pub version: &'static str,
    pub banner: &'static str,
    pub help: &'static [Probe],
}

pub struct Probe {
    pub args: &'static [&'static str],
    pub fixture: &'static str,
    pub checks: &'static [(&'static str, &'static [&'static str])],
}

pub fn vendors() -> [Vendor; 3] {
    [
        Vendor {
            doctor: Box::new(agy::AntigravityVersionAdapter),
            version: agy::CLI_SURFACE_VERSION,
            banner: "1.6.4",
            help: &[
                Probe {
                    args: &["--help"],
                    fixture: include_str!("fixtures/agy.txt"),
                    checks: &[
                        ("launch", &["--prompt-interactive", "--model"]),
                        (
                            "effort",
                            &["--effort=low", "--effort=medium", "--effort=high"],
                        ),
                        (
                            "permissions",
                            &[
                                "--mode=accept-edits",
                                "--mode=auto",
                                "--mode=plan",
                                "--settings",
                                "--sandbox",
                                "--add-dir",
                            ],
                        ),
                        ("resume", &["--conversation"]),
                        ("remote_control", &["--remote-control"]),
                        ("server_selection", &["--server", "--no-server"]),
                        ("attempt", &["-p", "--print", "--output-format=json"]),
                        (
                            "stream",
                            &[
                                "--print",
                                "--input-format=stream-json",
                                "--output-format=stream-json",
                            ],
                        ),
                        ("acp_command", &["acp"]),
                    ],
                },
                Probe {
                    args: &["help", "acp"],
                    fixture: include_str!("fixtures/agy-acp.txt"),
                    checks: &[
                        ("acp_stdio", &["--stdio"]),
                        ("acp_worker", &["--process-per-session"]),
                    ],
                },
            ],
        },
        Vendor {
            doctor: Box::new(codex::CodexVersionAdapter),
            version: codex::CLI_SURFACE_VERSION,
            banner: "codex-cli 0.180.0",
            help: &[
                Probe {
                    args: &["--help"],
                    fixture: include_str!("fixtures/codex.txt"),
                    checks: &[
                        ("launch", &["--model", "--config"]),
                        (
                            "permissions",
                            &["--ask-for-approval", "--sandbox", "--add-dir"],
                        ),
                        ("approve_for_me", &["--approve-for-me"]),
                        ("search", &["--search"]),
                        ("remote_control", &["--remote=unix://", "app-server"]),
                        ("resume_command", &["resume"]),
                        ("queue_command", &["queue"]),
                        ("attempt_command", &["exec"]),
                    ],
                },
                Probe {
                    args: &["resume", "--help"],
                    fixture: include_str!("fixtures/codex-resume.txt"),
                    checks: &[("resume", &["--model"]), ("remote_resume", &["--remote"])],
                },
                Probe {
                    args: &["queue", "--help"],
                    fixture: include_str!("fixtures/codex-queue.txt"),
                    checks: &[
                        ("deliver_queue", &["--thread", "--message"]),
                        ("queue_resume", &["--resume"]),
                        ("queue_remote", &["--remote"]),
                    ],
                },
                Probe {
                    args: &["app-server", "--help"],
                    fixture: include_str!("fixtures/codex-app-server.txt"),
                    checks: &[
                        ("app_server", &["--listen", "--stdio"]),
                        ("app_server_daemon", &["daemon", "proxy"]),
                    ],
                },
                Probe {
                    args: &["exec", "--help"],
                    fixture: include_str!("fixtures/codex-exec.txt"),
                    checks: &[("attempt", &["--cd", "--json", "--skip-git-repo-check"])],
                },
            ],
        },
        Vendor {
            doctor: Box::new(claude::ClaudeVersionAdapter::default()),
            version: claude::CLI_SURFACE_VERSION,
            banner: "2.1.358 (Claude Code)",
            help: &[Probe {
                args: &["--help"],
                fixture: include_str!("fixtures/claude.txt"),
                checks: &[
                    (
                        "launch",
                        &["--model", "--name", "--session-id", "--settings"],
                    ),
                    (
                        "effort",
                        &[
                            "--effort=low",
                            "--effort=medium",
                            "--effort=high",
                            "--effort=xhigh",
                            "--effort=max",
                        ],
                    ),
                    (
                        "permissions",
                        &[
                            "--permission-mode=auto",
                            "--permission-mode=plan",
                            "--allowed-tools",
                            "--disallowed-tools",
                            "--add-dir",
                        ],
                    ),
                    ("resume", &["--resume"]),
                    ("remote_control", &["--remote-control"]),
                    (
                        "attempt",
                        &["--print", "--output-format=json", "--max-budget-usd"],
                    ),
                    (
                        "stream",
                        &[
                            "--print",
                            "--input-format=stream-json",
                            "--output-format=stream-json",
                            "--verbose",
                        ],
                    ),
                ],
            }],
        },
    ]
}
