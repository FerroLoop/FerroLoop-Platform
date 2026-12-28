//! Table, property and golden tests. Everything here is data in, data out: no vendor is run
//! and no vendor file is read.

use super::*;
use std::collections::BTreeSet;

// ---------------------------------------------------------------- helpers

fn facts(v: Vendor) -> VendorFacts {
    let mut f = VendorFacts::new(Transport::Pty);
    match v {
        Vendor::Muse => {
            f.muse_profiles = vec![
                MuseProfileFact {
                    id: "ro".into(),
                    ceiling: ProfileCeiling::ReadOnly,
                },
                MuseProfileFact {
                    id: "ws".into(),
                    ceiling: ProfileCeiling::Workspace,
                },
            ];
        }
        Vendor::Antigravity => {
            f.exact_commands = vec!["git status".into(), "npm test".into(), "git a;b".into()];
        }
        _ => {}
    }
    f
}

/// A policy that acknowledges unenforced defaults, so a fixture about something else compiles
/// on every vendor. The refusal path has its own tests.
fn pol(posture: Posture, rules: &[Rule]) -> PermissionPolicy {
    let mut p = PermissionPolicy::new(posture, SandboxChoice::VendorDefault);
    p.unenforced_defaults = UnenforcedDefaults::Acknowledge;
    p.rules = rules.to_vec();
    p
}

fn ack(p: Preset) -> PermissionPolicy {
    let mut q = p.policy();
    q.unenforced_defaults = UnenforcedDefaults::Acknowledge;
    q
}

fn r(cap: Capability, eff: Effect, pat: Option<Pattern>) -> Rule {
    Rule::new(cap, eff, pat)
}

fn pg(g: &str) -> Option<Pattern> {
    Some(Pattern::PathGlob { glob: g.into() })
}
fn ag(g: &str) -> Option<Pattern> {
    Some(Pattern::AbsPathGlob { glob: g.into() })
}
fn argv(a: &[&str]) -> Option<Pattern> {
    Some(Pattern::ArgvPrefix {
        argv: a.iter().map(|s| (*s).to_owned()).collect(),
    })
}
fn sg(g: &str) -> Option<Pattern> {
    Some(Pattern::ShellGlob { glob: g.into() })
}
fn dom(d: &str) -> Option<Pattern> {
    Some(Pattern::Domain { domain: d.into() })
}
fn mcp(s: &str, t: Option<&str>) -> Option<Pattern> {
    Some(Pattern::Mcp {
        server: s.into(),
        tool: t.map(str::to_owned),
    })
}
fn class(c: PathClass) -> Option<Pattern> {
    Some(Pattern::PathClass { class: c })
}

fn ok(v: Vendor, p: &PermissionPolicy) -> CompiledPlan {
    compile(v, &facts(v), p).unwrap_or_else(|e| panic!("{v:?} refused: {e}"))
}

fn json(plan: &CompiledPlan) -> String {
    serde_json::to_string(plan).unwrap()
}

fn file(plan: &CompiledPlan, t: ConfigTarget) -> Option<&str> {
    plan.config_files
        .iter()
        .find(|f| f.target == t)
        .map(|f| f.content.as_str())
}

fn has_arg(plan: &CompiledPlan, a: &str) -> bool {
    plan.launch_args.iter().any(|x| x == a)
}

fn pair(plan: &CompiledPlan, k: &str, v: &str) -> bool {
    plan.launch_args.windows(2).any(|w| w[0] == k && w[1] == v)
}

fn claude_settings(plan: &CompiledPlan) -> serde_json::Value {
    serde_json::from_str(file(plan, ConfigTarget::ClaudeSettings).unwrap_or("{}")).unwrap()
}

fn claude_raw(plan: &CompiledPlan, which: &str) -> Vec<String> {
    claude_settings(plan)["permissions"][which]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default()
}

/// The entries a user rule produced: without the protected-path defaults.
fn user_only(v: Vec<String>) -> Vec<String> {
    v.into_iter()
        .filter(|e| {
            ![".claude/", ".git/", ".mcp.json", ".grok/"]
                .iter()
                .any(|p| e.contains(p))
        })
        .collect()
}

fn claude_list(plan: &CompiledPlan, which: &str) -> Vec<String> {
    user_only(claude_raw(plan, which))
}

fn line_for<'a>(plan: &'a CompiledPlan, requested_prefix: &str) -> &'a ReceiptLine {
    plan.receipts
        .iter()
        .find(|l| l.requested.starts_with(requested_prefix))
        .unwrap_or_else(|| panic!("no receipt `{requested_prefix}` in {:#?}", plan.receipts))
}

fn refusal(v: Vendor, p: &PermissionPolicy) -> CompileRefusal {
    compile(v, &facts(v), p).expect_err("expected a refusal")
}

/// The fixture patterns per capability.
fn fixtures(cap: Capability) -> Vec<Option<Pattern>> {
    match cap {
        Capability::FsReadWorkspace | Capability::FsWriteWorkspace => vec![None, pg("src/**")],
        Capability::FsReadExternal | Capability::FsWriteExternal => {
            vec![None, ag("/opt/data/**"), ag("/opt/data/*.csv")]
        }
        Capability::FsWriteProtected => vec![None, class(PathClass::Git)],
        Capability::ShellExec => vec![
            None,
            argv(&["git", "status"]),
            argv(&["git", "a b"]),
            argv(&["rm", "-rf", "x;y"]),
            sg("git *"),
        ],
        Capability::NetworkWeb => vec![None, dom("example.com"), dom("*.example.com")],
        Capability::McpToolCall => vec![None, mcp("srv", None), mcp("srv", Some("tool"))],
    }
}

fn all_rules() -> Vec<Rule> {
    let mut v = Vec::new();
    for cap in Capability::ALL {
        for pat in fixtures(cap) {
            for eff in [Effect::Allow, Effect::Ask, Effect::Deny] {
                v.push(r(cap, eff, pat.clone()));
            }
        }
    }
    v
}

const BYPASS_ARGS: [&str; 7] = [
    "--yolo",
    "--disable-approval",
    "--dangerously-skip-permissions",
    "--allow-dangerously-skip-permissions",
    "--dangerously-bypass-approvals-and-sandbox",
    "--always-approve",
    "bypassPermissions",
];

fn bypass_construct(plan: &CompiledPlan) -> bool {
    plan.launch_args
        .iter()
        .any(|a| BYPASS_ARGS.contains(&a.as_str()))
        || plan
            .launch_args
            .windows(2)
            .any(|w| matches!(w[0].as_str(), "-a" | "--approval-mode") && w[1] == "never")
        || plan.config_files.iter().any(|f| {
            f.content
                .lines()
                .any(|l| l.starts_with("approval_policy = \"never\""))
        })
}

fn sandbox_off_construct(plan: &CompiledPlan) -> bool {
    has_arg(plan, "--disable-sandbox")
        || has_arg(plan, "danger-full-access")
        || has_arg(plan, "--yolo")
}

/// Splitmix-style generator, so the property runs are reproducible.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn wild(pat: &str, s: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        match p.split_first() {
            None => s.is_empty(),
            Some((b'*', rest)) => (0..=s.len()).any(|i| go(rest, &s[i..])),
            Some((c, rest)) => s.split_first().is_some_and(|(h, t)| h == c && go(rest, t)),
        }
    }
    go(pat.as_bytes(), s.as_bytes())
}

// ---------------------------------------------------------------- policy wire + validation

#[test]
fn policy_wire_form_is_stable() {
    let json = serde_json::to_string(&Preset::Workspace.policy()).unwrap();
    assert_eq!(
        json,
        r#"{"schema_version":1,"posture":"ask","sandbox":"vendor-default","require_fs_enforcement":false,"unenforced_defaults":"refuse","rules":[{"capability":"fs_read_workspace","effect":"allow"},{"capability":"fs_write_workspace","effect":"allow"},{"capability":"network_web","effect":"deny"}]}"#
    );
    let back: PermissionPolicy = serde_json::from_str(&json).unwrap();
    assert_eq!(back, Preset::Workspace.policy());
    let typed = serde_json::to_string(&r(
        Capability::ShellExec,
        Effect::Ask,
        argv(&["git", "push"]),
    ))
    .unwrap();
    assert_eq!(
        typed,
        r#"{"capability":"shell_exec","effect":"ask","pattern":{"kind":"argv_prefix","argv":["git","push"]}}"#
    );
}

/// The sandbox axis and the rule presets keep their wire spelling under the old `fl-core`
/// paths (both moved to `ferrohost-contracts` in #635).
#[test]
fn sandbox_choice_and_preset_wire_forms_are_stable() {
    for (choice, text) in [
        (SandboxChoice::Off, "off"),
        (SandboxChoice::VendorDefault, "vendor-default"),
    ] {
        let json = format!("\"{text}\"");
        assert_eq!(serde_json::to_string(&choice).unwrap(), json);
        assert_eq!(
            serde_json::from_str::<SandboxChoice>(&json).unwrap(),
            choice
        );
    }
    assert!(serde_json::from_str::<SandboxChoice>("\"vendor_default\"").is_err());
    assert!(SandboxChoice::Off < SandboxChoice::VendorDefault);
    let names = [
        (Preset::ReadOnly, "read-only"),
        (Preset::Workspace, "workspace"),
        (Preset::WorkspaceWeb, "workspace-web"),
        (Preset::Custom, "custom"),
    ];
    assert_eq!(Preset::ALL, names.map(|(preset, _)| preset));
    for (preset, text) in names {
        let json = format!("\"{text}\"");
        assert_eq!(preset.as_str(), text);
        assert_eq!(serde_json::to_string(&preset).unwrap(), json);
        assert_eq!(serde_json::from_str::<Preset>(&json).unwrap(), preset);
    }
    assert!(serde_json::from_str::<Preset>("\"read_only\"").is_err());
    assert!(serde_json::from_str::<Preset>("\"ReadOnly\"").is_err());
}

#[test]
fn inputs_refuse_unknown_fields_and_values() {
    let bad = [
        r#"{"schema_version":1,"posture":"ask","sandbox":"off","rules":[],"extra":1}"#,
        r#"{"schema_version":1,"posture":"ask","sandbox":"off","rules":[{"capability":"shell_exec","effect":"deny","x":1}]}"#,
        r#"{"schema_version":1,"posture":"ask","sandbox":"off","rules":[{"capability":"shell_exec","effect":"deny","pattern":{"kind":"argv_prefix","argv":["a"],"x":1}}]}"#,
        r#"{"schema_version":1,"posture":"ask","sandbox":"off","rules":[{"capability":"telepathy","effect":"deny"}]}"#,
        r#"{"schema_version":1,"posture":"yolo","sandbox":"off","rules":[]}"#,
        r#"{"posture":"ask","sandbox":"off","rules":[]}"#,
    ];
    for b in bad {
        assert!(serde_json::from_str::<PermissionPolicy>(b).is_err(), "{b}");
    }
    let mut p = Preset::Custom.policy();
    p.schema_version = 2;
    assert_eq!(
        p.normalized(),
        Err(PolicyError::UnsupportedSchemaVersion(2))
    );
    assert!(serde_json::from_str::<VendorFacts>(r#"{"transport":"pty","x":1}"#).is_err());
}

fn invalid(cap: Capability, pat: Option<Pattern>) -> PolicyError {
    pol(Posture::Ask, &[r(cap, Effect::Deny, pat)])
        .normalized()
        .expect_err("invalid")
}

#[test]
fn pattern_grammars_are_strict() {
    use Capability::*;
    let long = "a".repeat(MAX_PATTERN_BYTES + 1);
    let bad_paths = [
        "", "../x", "a/../b", "a/..", "/abs", "~/x", "C:/x", "a//b", "a/", "./a", "a/./b", "a\\b",
        "a\0b", "a\nb", "a/[b]", "a/{b,c}", "a**b", "!a", "#a", " a", "a ", &long, "a/***",
        "data?/**", "?", "a/b?.rs",
    ];
    for g in bad_paths {
        for cap in [FsReadWorkspace, FsWriteWorkspace] {
            assert!(
                matches!(invalid(cap, pg(g)), PolicyError::InvalidPattern { .. }),
                "workspace glob {g:?} must be refused"
            );
        }
    }
    let bad_abs = [
        "",
        "/",
        "rel/x",
        "/a/../b",
        "/a//b",
        "/a/",
        "~/x",
        "/a\0",
        "/a/[x]",
        "/a**",
        "/opt/d?ta/**",
    ];
    for g in bad_abs {
        assert!(
            matches!(
                invalid(FsReadExternal, ag(g)),
                PolicyError::InvalidPattern { .. }
            ),
            "{g:?}"
        );
    }
    for g in ["src/**", "a/*.rs", "**/x", "dir with space/x", "héllo/*"] {
        assert!(
            pol(Posture::Ask, &[r(FsWriteWorkspace, Effect::Deny, pg(g))])
                .normalized()
                .is_ok(),
            "{g}"
        );
    }
    // Shell.
    assert!(matches!(
        invalid(ShellExec, argv(&[])),
        PolicyError::InvalidPattern { .. }
    ));
    assert!(matches!(
        invalid(ShellExec, argv(&["-rf"])),
        PolicyError::InvalidPattern { .. }
    ));
    assert!(matches!(
        invalid(ShellExec, argv(&["git", ""])),
        PolicyError::InvalidPattern { .. }
    ));
    assert!(matches!(
        invalid(ShellExec, argv(&["git", "a\nb"])),
        PolicyError::InvalidPattern { .. }
    ));
    assert!(matches!(
        invalid(ShellExec, argv(&["git", "a\0"])),
        PolicyError::InvalidPattern { .. }
    ));
    let many: Vec<&str> = std::iter::repeat_n("x", MAX_ARGV_TOKENS + 1).collect();
    assert!(matches!(
        invalid(ShellExec, argv(&many)),
        PolicyError::InvalidPattern { .. }
    ));
    for g in [
        "", " git", "git(", "a\\b", "a**", "a?b", "a[b]", "a{b}", "a\0",
    ] {
        assert!(
            matches!(
                invalid(ShellExec, sg(g)),
                PolicyError::InvalidPattern { .. }
            ),
            "{g:?}"
        );
    }
    // Network.
    for d in [
        "",
        "Ex ample.com",
        "exa_mple.com",
        "-a.com",
        "a-.com",
        "a..com",
        "a.com.",
        "a.com:80",
        "https://a.com",
        "a.com/x",
        "héllo.com",
        "*",
        "*.",
        "**.a.com",
        "a.*.com",
    ] {
        let res = pol(Posture::Ask, &[r(NetworkWeb, Effect::Deny, dom(d))]).normalized();
        if d == "*" {
            assert!(res.is_ok());
        } else {
            assert!(
                matches!(res, Err(PolicyError::InvalidPattern { .. })),
                "{d:?}"
            );
        }
    }
    // MCP.
    for (s, t) in [
        ("", None),
        ("a__b", None),
        ("_a", None),
        ("a_", None),
        ("-a", None),
        ("a b", None),
        ("a", Some("")),
        ("a", Some("b c")),
    ] {
        assert!(
            matches!(
                invalid(McpToolCall, mcp(s, t)),
                PolicyError::InvalidPattern { .. }
            ),
            "{s:?} {t:?}"
        );
    }
    // Kind mismatch.
    assert!(matches!(
        invalid(ShellExec, pg("a")),
        PolicyError::PatternKindMismatch { .. }
    ));
    assert!(matches!(
        invalid(FsWriteProtected, pg("a")),
        PolicyError::PatternKindMismatch { .. }
    ));
    assert!(matches!(
        invalid(NetworkWeb, argv(&["a"])),
        PolicyError::PatternKindMismatch { .. }
    ));
    assert!(matches!(
        invalid(FsReadWorkspace, ag("/a")),
        PolicyError::PatternKindMismatch { .. }
    ));
}

#[test]
fn rule_count_is_bounded() {
    let rules: Vec<Rule> = (0..=MAX_RULES)
        .map(|i| {
            r(
                Capability::FsReadWorkspace,
                Effect::Allow,
                pg(&format!("d{i}/**")),
            )
        })
        .collect();
    assert_eq!(
        pol(Posture::Ask, &rules).normalized(),
        Err(PolicyError::TooManyRules(MAX_RULES + 1))
    );
}

#[test]
fn normalisation_canonicalises_dedups_and_orders() {
    let a = pol(
        Posture::Ask,
        &[
            r(Capability::NetworkWeb, Effect::Allow, dom("B.example.com")),
            r(Capability::FsReadWorkspace, Effect::Allow, pg("**")),
            r(Capability::NetworkWeb, Effect::Deny, dom("*")),
            r(Capability::NetworkWeb, Effect::Allow, dom("B.example.com")),
            r(Capability::ShellExec, Effect::Allow, sg("*")),
            r(Capability::FsReadExternal, Effect::Ask, ag("/**")),
        ],
    );
    let mut b = a.clone();
    b.rules.reverse();
    let (na, nb) = (a.normalized().unwrap(), b.normalized().unwrap());
    assert_eq!(na, nb, "input order must not matter");
    assert_eq!(na.rules.len(), 5);
    assert_eq!(
        na.rules[0],
        r(Capability::FsReadWorkspace, Effect::Allow, None)
    );
    // deny before allow within a capability; `*` and `**` collapse to the whole capability.
    assert_eq!(na.rules[3], r(Capability::NetworkWeb, Effect::Deny, None));
    assert_eq!(
        na.rules[4],
        r(Capability::NetworkWeb, Effect::Allow, dom("b.example.com"))
    );
    assert_eq!(na.normalized().unwrap(), na, "idempotent");
}

#[test]
fn conflicting_duplicates_are_refused() {
    let p = pol(
        Posture::Ask,
        &[
            r(Capability::ShellExec, Effect::Allow, argv(&["git"])),
            r(Capability::FsReadWorkspace, Effect::Allow, None),
            r(Capability::ShellExec, Effect::Deny, argv(&["git"])),
        ],
    );
    assert!(matches!(
        p.normalized(),
        Err(PolicyError::ConflictingRules {
            capability: Capability::ShellExec,
            ..
        })
    ));
    // Different patterns resolve by precedence instead.
    let q = pol(
        Posture::Ask,
        &[
            r(Capability::ShellExec, Effect::Allow, argv(&["git"])),
            r(Capability::ShellExec, Effect::Deny, argv(&["git", "push"])),
        ],
    );
    assert!(q.normalized().is_ok());
}

#[test]
fn postures_that_disable_needed_checks_are_refused() {
    for eff in [Effect::Deny, Effect::Ask] {
        let p = pol(
            Posture::Bypass,
            &[r(Capability::ShellExec, eff, argv(&["rm"]))],
        );
        assert!(matches!(
            p.normalized(),
            Err(PolicyError::BypassWithRestrictions { .. })
        ));
    }
    assert!(
        pol(
            Posture::Bypass,
            &[r(Capability::ShellExec, Effect::Allow, None)]
        )
        .normalized()
        .is_ok()
    );
    assert!(matches!(
        pol(
            Posture::Auto,
            &[r(Capability::ShellExec, Effect::Ask, None)]
        )
        .normalized(),
        Err(PolicyError::PostureDisablesChecks {
            posture: Posture::Auto,
            ..
        })
    ));
    assert!(matches!(
        pol(
            Posture::AcceptEdits,
            &[r(Capability::FsWriteWorkspace, Effect::Ask, None)]
        )
        .normalized(),
        Err(PolicyError::PostureDisablesChecks {
            posture: Posture::AcceptEdits,
            ..
        })
    ));
    assert!(
        pol(
            Posture::AcceptEdits,
            &[r(Capability::ShellExec, Effect::Ask, None)]
        )
        .normalized()
        .is_ok()
    );
    let mut p = pol(Posture::Ask, &[]);
    p.sandbox = SandboxChoice::Off;
    p.require_fs_enforcement = true;
    assert!(matches!(
        p.normalized(),
        Err(PolicyError::EnforcementWithoutBoundary(_))
    ));
    let mut p = pol(Posture::Bypass, &[]);
    p.require_fs_enforcement = true;
    assert!(matches!(
        p.normalized(),
        Err(PolicyError::EnforcementWithoutBoundary(_))
    ));
}

#[test]
fn presets_are_valid_and_documented() {
    for p in Preset::ALL {
        let pol = p.policy();
        assert_eq!(
            pol.normalized().unwrap().rules.len(),
            pol.rules.len(),
            "{p:?} is already canonical"
        );
    }
    assert_eq!(ack(Preset::ReadOnly).posture, Posture::Plan);
    assert!(ack(Preset::Custom).rules.is_empty());
    assert_eq!(
        canonical_default(Capability::FsWriteProtected),
        Effect::Deny
    );
    assert!(
        Capability::ALL
            .iter()
            .filter(|c| canonical_default(**c) == Effect::Ask)
            .count()
            == 7
    );
}

// ---------------------------------------------------------------- refusals before compile

#[test]
fn transport_facts_and_policy_are_checked_first() {
    let p = ack(Preset::Custom);
    let f = VendorFacts::new(Transport::Msp);
    assert!(matches!(
        compile(Vendor::Claude, &f, &p),
        Err(CompileRefusal::UnsupportedTransport { .. })
    ));
    let mut f = VendorFacts::new(Transport::Pty);
    f.installed_version = Some("1 2".into());
    assert!(matches!(
        compile(Vendor::Claude, &f, &p),
        Err(CompileRefusal::InvalidFacts(_))
    ));
    let mut bad = p.clone();
    bad.rules
        .push(r(Capability::ShellExec, Effect::Deny, argv(&[])));
    assert!(matches!(
        compile(Vendor::Claude, &facts(Vendor::Claude), &bad),
        Err(CompileRefusal::InvalidPolicy(_))
    ));
}

// ---------------------------------------------------------------- determinism + goldens

fn render(res: &Result<CompiledPlan, CompileRefusal>) -> String {
    let mut s = String::new();
    match res {
        Err(e) => {
            s.push_str(&format!("REFUSED: {e}\n"));
        }
        Ok(p) => {
            s.push_str("== launch_args ==\n");
            for a in &p.launch_args {
                s.push_str(a);
                s.push('\n');
            }
            for f in &p.config_files {
                let (base, rel) = f.target.location();
                s.push_str(&format!(
                    "== file {:?} {:?} ({base:?}:{rel}) ==\n{}",
                    f.target, f.format, f.content
                ));
                if !f.content.ends_with('\n') {
                    s.push('\n');
                }
            }
            s.push_str("== receipts ==\n");
            for l in &p.receipts {
                s.push_str(&format!(
                    "[{:?}/{:?}] {:?} {:?}: {} -> {} | {}\n",
                    l.class,
                    l.evidence,
                    l.subject,
                    l.origin,
                    l.requested,
                    l.native.join(" ; "),
                    l.note
                ));
            }
            s.push_str("== change classes ==\n");
            for c in &p.change_classes {
                s.push_str(&format!("{:?} {:?}\n", c.field, c.class));
            }
            s.push_str(&format!("requires_respawn {}\n", p.requires_respawn));
            let u: Vec<String> = p
                .unenforced
                .iter()
                .map(|u| format!("{:?}/{:?}/{:?}", u.vendor, u.capability, u.kind))
                .collect();
            s.push_str(&format!("unenforced [{}]\n", u.join(", ")));
        }
    }
    s
}

fn golden_path(v: Vendor, p: Preset, acknowledged: bool) -> String {
    format!(
        "{}/src/permissions/golden/{}_{}{}.txt",
        env!("CARGO_MANIFEST_DIR"),
        v.as_str(),
        p.as_str(),
        if acknowledged { ".ack" } else { "" }
    )
}

fn golden_policy(p: Preset, acknowledged: bool) -> PermissionPolicy {
    if acknowledged { ack(p) } else { p.policy() }
}

#[test]
fn compile_is_deterministic() {
    for v in Vendor::ALL {
        for pr in Preset::ALL {
            let p = pr.policy();
            let a = compile(v, &facts(v), &p);
            let b = compile(v, &facts(v), &p);
            assert_eq!(a, b);
            assert_eq!(render(&a), render(&b));
            if let (Ok(a), Ok(b)) = (&a, &b) {
                assert_eq!(json(a), json(b));
            }
        }
    }
}

macro_rules! golden {
    ($v:literal, $p:literal) => {
        (
            include_str!(concat!("golden/", $v, "_", $p, ".txt")),
            include_str!(concat!("golden/", $v, "_", $p, ".ack.txt")),
        )
    };
}

/// Each preset as shipped (`unenforced_defaults: refuse`) and acknowledged.
#[test]
fn presets_match_their_goldens() {
    #[rustfmt::skip]
    let goldens: [(Vendor, Preset, (&str, &str)); 20] = [
        (Vendor::Claude, Preset::ReadOnly, golden!("claude", "read-only")),
        (Vendor::Claude, Preset::Workspace, golden!("claude", "workspace")),
        (Vendor::Claude, Preset::WorkspaceWeb, golden!("claude", "workspace-web")),
        (Vendor::Claude, Preset::Custom, golden!("claude", "custom")),
        (Vendor::Codex, Preset::ReadOnly, golden!("codex", "read-only")),
        (Vendor::Codex, Preset::Workspace, golden!("codex", "workspace")),
        (Vendor::Codex, Preset::WorkspaceWeb, golden!("codex", "workspace-web")),
        (Vendor::Codex, Preset::Custom, golden!("codex", "custom")),
        (Vendor::Muse, Preset::ReadOnly, golden!("muse", "read-only")),
        (Vendor::Muse, Preset::Workspace, golden!("muse", "workspace")),
        (Vendor::Muse, Preset::WorkspaceWeb, golden!("muse", "workspace-web")),
        (Vendor::Muse, Preset::Custom, golden!("muse", "custom")),
        (Vendor::Grok, Preset::ReadOnly, golden!("grok", "read-only")),
        (Vendor::Grok, Preset::Workspace, golden!("grok", "workspace")),
        (Vendor::Grok, Preset::WorkspaceWeb, golden!("grok", "workspace-web")),
        (Vendor::Grok, Preset::Custom, golden!("grok", "custom")),
        (Vendor::Antigravity, Preset::ReadOnly, golden!("antigravity", "read-only")),
        (Vendor::Antigravity, Preset::Workspace, golden!("antigravity", "workspace")),
        (Vendor::Antigravity, Preset::WorkspaceWeb, golden!("antigravity", "workspace-web")),
        (Vendor::Antigravity, Preset::Custom, golden!("antigravity", "custom")),
    ];
    for (v, p, (refuse, acknowledged)) in goldens {
        for (ackd, want) in [(false, refuse), (true, acknowledged)] {
            let got = render(&compile(v, &facts(v), &golden_policy(p, ackd)));
            assert_eq!(
                got,
                want,
                "golden {} {} (ack {ackd}) differs; run the ignored `bless_goldens` test to review",
                v.as_str(),
                p.as_str()
            );
        }
    }
}

/// Claude matches only `Edit(path)` in its file permission checks and ignores `Write(path)`
/// (#691), so no Claude plan may carry a `Write(` rule, every file-write receipt entry must be
/// an `Edit(` rule that the plan's list for that effect holds, and every protected path keeps
/// its `Edit(...)` deny.
#[test]
fn claude_plans_state_file_writes_only_as_edit_rules() {
    let protected = [
        "Edit(.claude/**)",
        "Edit(.claude/settings.json)",
        "Edit(.claude/settings.local.json)",
        "Edit(.git/**)",
        "Edit(.mcp.json)",
    ];
    let mut policies: Vec<PermissionPolicy> = Preset::ALL
        .iter()
        .flat_map(|p| [p.policy(), ack(*p)])
        .collect();
    for posture in [
        Posture::Ask,
        Posture::AcceptEdits,
        Posture::Auto,
        Posture::Plan,
        Posture::Bypass,
    ] {
        policies.push(pol(posture, &[]));
        for rule in all_rules() {
            policies.push(pol(posture, &[rule]));
        }
    }
    let mut checked = 0;
    for policy in &policies {
        let Ok(plan) = compile(Vendor::Claude, &facts(Vendor::Claude), policy) else {
            continue;
        };
        checked += 1;
        for list in ["allow", "ask", "deny"] {
            let entries = claude_raw(&plan, list);
            assert!(
                !entries.iter().any(|e| e.starts_with("Write")),
                "{list} {entries:?} for {policy:?}"
            );
        }
        for l in &plan.receipts {
            assert!(
                !l.native.iter().any(|n| n.contains("Write(")) && !l.note.contains("Write"),
                "{l:?}"
            );
            let ReceiptSubject::Capability(cap) = l.subject else {
                continue;
            };
            let write_cap = matches!(
                cap,
                Capability::FsWriteWorkspace
                    | Capability::FsWriteExternal
                    | Capability::FsWriteProtected
            );
            let (Some(effect), true) = (l.effect, write_cap) else {
                continue;
            };
            let list = claude_raw(&plan, effect.as_str());
            for n in &l.native {
                assert!(n.starts_with("Edit("), "{l:?}");
                assert!(list.contains(n), "{n} missing from {effect:?} {list:?}");
            }
        }
        let only_denies = policy
            .rules
            .iter()
            .all(|r| r.capability != Capability::FsWriteProtected || r.effect == Effect::Deny);
        if policy.posture != Posture::Bypass && only_denies {
            let deny = claude_raw(&plan, "deny");
            for g in protected {
                assert!(deny.iter().any(|d| d == g), "{g} not denied: {deny:?}");
            }
        }
    }
    assert!(
        checked > 200,
        "the matrix must compile real plans ({checked})"
    );
}

/// `cargo test -p fl-core bless_goldens -- --ignored` rewrites the golden files.
#[test]
#[ignore = "rewrites the golden files"]
fn bless_goldens() {
    for v in Vendor::ALL {
        for p in Preset::ALL {
            for ackd in [false, true] {
                let got = render(&compile(v, &facts(v), &golden_policy(p, ackd)));
                std::fs::write(golden_path(v, p, ackd), got).unwrap();
            }
        }
    }
    let plan = ok(Vendor::Claude, &ack(Preset::Workspace));
    std::fs::write(
        format!(
            "{}/src/permissions/golden/claude_workspace.plan.json",
            env!("CARGO_MANIFEST_DIR")
        ),
        serde_json::to_string_pretty(&plan).unwrap() + "\n",
    )
    .unwrap();
}

#[test]
fn compiled_plan_wire_shape_matches_its_golden() {
    let plan = ok(Vendor::Claude, &ack(Preset::Workspace));
    let want = include_str!("golden/claude_workspace.plan.json");
    assert_eq!(serde_json::to_string_pretty(&plan).unwrap() + "\n", want);
    let back: CompiledPlan = serde_json::from_str(want).unwrap();
    assert_eq!(back, plan);
}

#[test]
fn symbolic_targets_never_hold_a_tilde() {
    for t in [
        ConfigTarget::ClaudeSettings,
        ConfigTarget::CodexConfig,
        ConfigTarget::CodexRules,
    ] {
        let (_, rel) = t.location();
        assert!(!rel.contains('~') && !rel.starts_with('/'), "{rel}");
    }
    for v in Vendor::ALL {
        for p in Preset::ALL {
            if let Ok(plan) = compile(v, &facts(v), &ack(p)) {
                assert!(plan.env.is_empty(), "no env, so no secret can be there");
                for a in &plan.launch_args {
                    assert!(!a.starts_with('~'));
                }
            }
        }
    }
}

// ---------------------------------------------------------------- safety properties

/// The allow constructs a plan contains, by vendor. `ignore_mode`: skip the sandbox mode that
/// the posture itself selects.
fn allow_constructs(v: Vendor, plan: &CompiledPlan, posture: Posture) -> Vec<String> {
    let mut out = Vec::new();
    match v {
        Vendor::Claude => out.extend(claude_raw(plan, "allow")),
        Vendor::Grok => {
            for w in plan.launch_args.windows(2) {
                if w[0] == "--allow" || w[0] == "--add-dir" {
                    out.push(w[1].clone());
                }
            }
        }
        Vendor::Codex => {
            if let Some(rules) = file(plan, ConfigTarget::CodexRules) {
                out.extend(
                    rules
                        .lines()
                        .filter(|l| l.contains("decision=\"allow\""))
                        .map(str::to_owned),
                );
            }
            if let Some(cfg) = file(plan, ConfigTarget::CodexConfig) {
                for l in cfg.lines() {
                    if l.starts_with("network_access = true") {
                        out.push("net".into());
                    }
                    if l.starts_with("writable_roots = [\"") {
                        out.push(l.to_owned());
                    }
                }
            }
            if has_arg(plan, "--search") {
                out.push("search".into());
            }
            if plan
                .launch_args
                .iter()
                .any(|a| a.contains("disk-full-read-access"))
            {
                out.push("read-all".into());
            }
            if posture == Posture::Ask && pair(plan, "-s", "workspace-write") {
                out.push("workspace-write".into());
            }
        }
        Vendor::Muse => {
            if pair(plan, "--permission-profile", "ws") {
                out.push("ws-profile".into());
            }
            if pair(plan, "--sandbox-network", "enabled")
                || pair(plan, "--sandbox-network", "proxy-only")
            {
                out.push("net".into());
            }
        }
        Vendor::Antigravity => {
            if let Some(i) = plan.launch_args.iter().position(|a| a == "--settings") {
                let s: serde_json::Value = serde_json::from_str(&plan.launch_args[i + 1]).unwrap();
                if let Some(a) = s["permissions"]["allow"].as_array() {
                    out.extend(a.iter().map(|x| x.as_str().unwrap().to_owned()));
                }
                if s["allowNonWorkspaceAccess"] == serde_json::Value::Bool(true) {
                    out.push("nonworkspace".into());
                }
            }
        }
    }
    out
}

/// An independent oracle: may a lone `allow` of this rule produce an allow construct at all?
fn allow_supported(v: Vendor, posture: Posture, cap: Capability, pat: &Option<Pattern>) -> bool {
    use Capability::*;
    let safe_argv = |p: &Option<Pattern>| match p {
        Some(Pattern::ArgvPrefix { argv }) => argv.iter().all(|t| {
            t.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_./:=@%+,-".contains(c))
        }),
        _ => true,
    };
    let claude_like = match cap {
        FsReadWorkspace | FsWriteWorkspace | FsWriteProtected => true,
        FsReadExternal | FsWriteExternal => pat.is_some(),
        ShellExec => safe_argv(pat),
        NetworkWeb => !matches!(pat, Some(Pattern::Domain { domain }) if domain.starts_with("*.")),
        McpToolCall => pat.is_some(),
    };
    match v {
        Vendor::Claude | Vendor::Grok => claude_like,
        Vendor::Codex => match cap {
            FsWriteWorkspace => pat.is_none(),
            FsReadExternal => pat.is_none(),
            FsWriteExternal => {
                matches!(pat, Some(Pattern::AbsPathGlob { glob }) if glob == "/opt/data/**")
                    && posture != Posture::Ask
            }
            // An execpolicy allow may bypass the sandbox: it compiles to `prompt` without proof.
            ShellExec => false,
            NetworkWeb => pat.is_none() && posture != Posture::Ask,
            _ => false,
        },
        Vendor::Muse => match cap {
            FsWriteWorkspace => pat.is_none(),
            NetworkWeb => true,
            _ => false,
        },
        Vendor::Antigravity => false,
    }
}

#[test]
fn an_uncompilable_allow_never_compiles_to_an_allow() {
    let mut supported_seen = 0;
    for v in Vendor::ALL {
        for posture in [Posture::Ask, Posture::AcceptEdits] {
            for cap in Capability::ALL {
                for pat in fixtures(cap) {
                    let policy = pol(posture, &[r(cap, Effect::Allow, pat.clone())]);
                    let plan = compile(v, &facts(v), &policy).unwrap_or_else(|e| {
                        panic!("a lone allow never refuses: {v:?} {cap:?} {pat:?}: {e}")
                    });
                    let constructs = allow_constructs(v, &plan, posture);
                    let want = allow_supported(v, posture, cap, &pat);
                    // A pre-existing mode (accept-edits workspace-write, default network) is
                    // not an allow construct of this rule.
                    if want {
                        supported_seen += 1;
                        if !(v == Vendor::Codex && cap == Capability::FsWriteWorkspace) {
                            assert!(
                                !constructs.is_empty()
                                    || matches!(cap, Capability::FsReadWorkspace),
                                "{v:?} {posture:?} {cap:?} {pat:?}: expected a native allow, got {constructs:?}"
                            );
                        }
                    } else {
                        assert!(
                            constructs.is_empty(),
                            "{v:?} {posture:?} {cap:?} {pat:?}: an uncompilable allow became {constructs:?}"
                        );
                        let l = plan
                            .receipts
                            .iter()
                            .find(|l| l.effect == Some(Effect::Allow) && l.origin == Origin::Rule);
                        let l = l.expect("every rule has a receipt line");
                        // A baseline or posture-granted allow is Exact with no construct of its own.
                        if !(l.class == ReceiptClass::Exact && l.native.is_empty()) {
                            assert!(
                                matches!(
                                    l.class,
                                    ReceiptClass::StricterDowngrade | ReceiptClass::Unsupported
                                ),
                                "{l:?}"
                            );
                        }
                    }
                }
            }
        }
    }
    assert!(
        supported_seen > 40,
        "the oracle must exercise real allows ({supported_seen})"
    );
}

#[test]
fn a_dropped_allow_names_its_fallback_by_the_facts() {
    let p = pol(
        Posture::Ask,
        &[r(Capability::McpToolCall, Effect::Allow, mcp("srv", None))],
    );
    let no = compile(Vendor::Codex, &facts(Vendor::Codex), &p).unwrap();
    assert!(
        line_for(&no, "allow mcp_tool_call")
            .note
            .contains("treated as denied")
    );
    let yes = compile(
        Vendor::Codex,
        &facts(Vendor::Codex).with(ProvenFact::InteractiveAsk),
        &p,
    )
    .unwrap();
    assert!(
        line_for(&yes, "allow mcp_tool_call")
            .note
            .contains("native prompt")
    );
}

#[test]
fn rules_never_produce_bypass_or_sandbox_off() {
    let pool = all_rules();
    let mut rng = Rng(7);
    let mut compiled = 0;
    for v in Vendor::ALL {
        for posture in [
            Posture::Ask,
            Posture::AcceptEdits,
            Posture::Auto,
            Posture::Plan,
        ] {
            for _ in 0..120 {
                let n = 1 + rng.below(5);
                let rules: Vec<Rule> = (0..n)
                    .map(|_| pool[rng.below(pool.len())].clone())
                    .collect();
                let mut policy = pol(posture, &rules);
                policy.sandbox = SandboxChoice::VendorDefault;
                match compile(v, &facts(v), &policy) {
                    Ok(plan) => {
                        compiled += 1;
                        assert!(
                            !bypass_construct(&plan),
                            "{v:?} {posture:?} {rules:?}\n{}",
                            render(&Ok(plan.clone()))
                        );
                        assert!(!sandbox_off_construct(&plan), "{v:?} {posture:?} {rules:?}");
                    }
                    Err(CompileRefusal::InternalInvariant(m)) => {
                        panic!("audit tripped: {m} for {v:?} {rules:?}")
                    }
                    Err(_) => {}
                }
                // And with the sandbox off the flag is allowed, but a bypass still is not.
                policy.sandbox = SandboxChoice::Off;
                match compile(v, &facts(v), &policy) {
                    Ok(plan) => assert!(!bypass_construct(&plan), "{v:?} {posture:?} {rules:?}"),
                    Err(CompileRefusal::InternalInvariant(m)) => panic!("audit tripped: {m}"),
                    Err(_) => {}
                }
            }
        }
    }
    assert!(
        compiled > 300,
        "the run must compile real plans ({compiled})"
    );
}

#[test]
fn bypass_flags_exist_only_for_the_bypass_posture_and_follow_it() {
    for v in Vendor::ALL {
        let plan = ok(v, &pol(Posture::Bypass, &[]));
        assert!(
            bypass_construct(&plan),
            "{v:?} bypass must be visible: {:?}",
            plan.launch_args
        );
        assert!(
            !sandbox_off_construct(&plan),
            "{v:?} bypass keeps the sandbox axis separate"
        );
        // Sandbox off adds the sandbox construct and nothing else.
        let mut off = pol(Posture::Bypass, &[]);
        off.sandbox = SandboxChoice::Off;
        let plan = ok(v, &off);
        assert!(bypass_construct(&plan));
    }
    let mut off = pol(Posture::Bypass, &[]);
    off.sandbox = SandboxChoice::Off;
    assert!(has_arg(&ok(Vendor::Muse, &off), "--yolo"));
    assert!(has_arg(
        &ok(Vendor::Muse, &pol(Posture::Bypass, &[])),
        "--disable-approval"
    ));
    assert!(!has_arg(
        &ok(Vendor::Muse, &pol(Posture::Bypass, &[])),
        "--yolo"
    ));
    let c = ok(Vendor::Claude, &pol(Posture::Bypass, &[]));
    assert!(
        pair(&c, "--permission-mode", "bypassPermissions")
            && has_arg(&c, "--allow-dangerously-skip-permissions")
    );
    assert!(
        !has_arg(&c, "--dangerously-skip-permissions"),
        "the offer, not the skip flag"
    );
    let x = ok(Vendor::Codex, &pol(Posture::Bypass, &[]));
    assert!(pair(&x, "-a", "never") && pair(&x, "-s", "workspace-write"));
    assert!(pair(&ok(Vendor::Codex, &off), "-s", "danger-full-access"));
    assert!(has_arg(
        &ok(Vendor::Antigravity, &pol(Posture::Bypass, &[])),
        "--dangerously-skip-permissions"
    ));
    assert!(pair(
        &ok(Vendor::Grok, &pol(Posture::Bypass, &[])),
        "--permission-mode",
        "bypassPermissions"
    ));
}

#[test]
fn bypass_with_any_deny_or_ask_is_refused_on_every_vendor() {
    for v in Vendor::ALL {
        for cap in Capability::ALL {
            for pat in fixtures(cap) {
                for eff in [Effect::Deny, Effect::Ask] {
                    let e = compile(
                        v,
                        &facts(v),
                        &pol(Posture::Bypass, &[r(cap, eff, pat.clone())]),
                    )
                    .unwrap_err();
                    assert!(
                        matches!(
                            e,
                            CompileRefusal::InvalidPolicy(
                                PolicyError::BypassWithRestrictions { .. }
                            )
                        ),
                        "{v:?} {cap:?} {eff:?}: {e}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_deny_is_enforced_or_refused_never_unsupported_or_asked() {
    let mut refused = 0;
    let mut compiled = 0;
    for v in Vendor::ALL {
        for cap in Capability::ALL {
            for pat in fixtures(cap) {
                let policy = pol(Posture::Ask, &[r(cap, Effect::Deny, pat.clone())]);
                match compile(v, &facts(v), &policy) {
                    Err(CompileRefusal::UnenforceableDeny { .. }) => refused += 1,
                    Err(e) => panic!("{v:?} {cap:?} {pat:?}: unexpected {e}"),
                    Ok(plan) => {
                        compiled += 1;
                        for l in plan.receipts.iter().filter(|l| l.origin == Origin::Rule) {
                            assert_eq!(l.effect, Some(Effect::Deny));
                            assert_ne!(
                                l.class,
                                ReceiptClass::Unsupported,
                                "{v:?} {cap:?} {pat:?}: {l:?}"
                            );
                        }
                        assert!(
                            allow_constructs(v, &plan, Posture::Plan).is_empty()
                                || v == Vendor::Codex
                                || v == Vendor::Muse,
                            "{v:?} {cap:?} {pat:?}"
                        );
                    }
                }
            }
        }
    }
    assert!(
        refused > 20 && compiled > 20,
        "{refused} refused, {compiled} compiled"
    );
}

#[test]
fn an_unenforceable_deny_refuses_the_whole_plan() {
    use Capability::*;
    // Antigravity has no native deny at all.
    for cap in [
        ShellExec,
        NetworkWeb,
        McpToolCall,
        FsWriteProtected,
        FsReadExternal,
        FsWriteExternal,
        FsReadWorkspace,
        FsWriteWorkspace,
    ] {
        let e = refusal(
            Vendor::Antigravity,
            &pol(Posture::Ask, &[r(cap, Effect::Deny, None)]),
        );
        assert!(
            matches!(
                e,
                CompileRefusal::UnenforceableDeny {
                    vendor: Vendor::Antigravity,
                    ..
                }
            ),
            "{cap:?}: {e}"
        );
    }
    // A proven hard deny lifts it.
    let f = facts(Vendor::Antigravity).with(ProvenFact::HardDeny(NetworkWeb));
    assert!(
        compile(
            Vendor::Antigravity,
            &f,
            &pol(Posture::Ask, &[r(NetworkWeb, Effect::Deny, None)])
        )
        .is_ok()
    );
    // Claude: every external path cannot be separated from the workspace.
    assert!(matches!(
        refusal(
            Vendor::Claude,
            &pol(Posture::Ask, &[r(FsWriteExternal, Effect::Deny, None)])
        ),
        CompileRefusal::UnenforceableDeny { .. }
    ));
    assert!(matches!(
        refusal(
            Vendor::Grok,
            &pol(Posture::Ask, &[r(FsReadExternal, Effect::Deny, None)])
        ),
        CompileRefusal::UnenforceableDeny { .. }
    ));
    assert!(matches!(
        refusal(
            Vendor::Claude,
            &pol(Posture::Ask, &[r(McpToolCall, Effect::Deny, None)])
        ),
        CompileRefusal::UnenforceableDeny { .. }
    ));
    // A deny whose first token cannot be stated.
    assert!(matches!(
        refusal(
            Vendor::Claude,
            &pol(
                Posture::Ask,
                &[r(ShellExec, Effect::Deny, argv(&["a b", "x"]))]
            )
        ),
        CompileRefusal::UnenforceableDeny { .. }
    ));
    // Codex: no deny-all-commands, no read hiding, no MCP deny without proof.
    for rule in [
        r(ShellExec, Effect::Deny, None),
        r(ShellExec, Effect::Deny, sg("*x")),
        r(FsReadWorkspace, Effect::Deny, pg("secret/**")),
        r(McpToolCall, Effect::Deny, mcp("s", None)),
    ] {
        assert!(
            matches!(
                refusal(
                    Vendor::Codex,
                    &pol(Posture::Ask, std::slice::from_ref(&rule))
                ),
                CompileRefusal::UnenforceableDeny { .. }
            ),
            "{rule:?}"
        );
    }
    // Codex with the sandbox off has no boundary for any fs or network deny.
    for rule in [
        r(FsWriteWorkspace, Effect::Deny, pg("a/**")),
        r(FsWriteExternal, Effect::Deny, ag("/etc/**")),
        r(FsReadExternal, Effect::Deny, None),
        r(NetworkWeb, Effect::Deny, None),
        r(FsWriteProtected, Effect::Deny, None),
    ] {
        let mut p = pol(Posture::Ask, std::slice::from_ref(&rule));
        p.sandbox = SandboxChoice::Off;
        assert!(
            matches!(
                refusal(Vendor::Codex, &p),
                CompileRefusal::UnenforceableDeny { .. }
            ),
            "{rule:?}"
        );
    }
    let mut p = pol(Posture::Ask, &[r(NetworkWeb, Effect::Deny, None)]);
    p.sandbox = SandboxChoice::Off;
    assert!(matches!(
        refusal(Vendor::Muse, &p),
        CompileRefusal::UnenforceableDeny { .. }
    ));
    // Muse: a scoped write deny needs a verified read-only profile.
    let bare = VendorFacts::new(Transport::Pty);
    let p = pol(
        Posture::Ask,
        &[r(FsWriteWorkspace, Effect::Deny, pg("src/**"))],
    );
    assert!(matches!(
        compile(Vendor::Muse, &bare, &p),
        Err(CompileRefusal::UnenforceableDeny { .. })
    ));
    assert!(compile(Vendor::Muse, &facts(Vendor::Muse), &p).is_ok());
    assert!(matches!(
        compile(Vendor::Muse, &bare, &pol(Posture::Plan, &[])),
        Err(CompileRefusal::PostureNotEnforceable { .. })
    ));
}

#[test]
fn a_deny_never_degrades_to_an_ask_on_any_vendor() {
    // For each vendor the deny is either a native deny/forbidden entry, a strictly stronger
    // restriction, or a refusal; never an ask entry.
    let p = pol(
        Posture::Ask,
        &[r(
            Capability::ShellExec,
            Effect::Deny,
            argv(&["git", "push"]),
        )],
    );
    let c = ok(Vendor::Claude, &p);
    assert!(claude_list(&c, "ask").is_empty());
    assert_eq!(
        claude_list(&c, "deny"),
        ["Bash(git push *)", "Bash(git push)"]
    );
    let x = ok(Vendor::Codex, &p);
    assert!(
        file(&x, ConfigTarget::CodexRules)
            .unwrap()
            .contains("decision=\"forbidden\"")
    );
    assert!(
        !file(&x, ConfigTarget::CodexRules)
            .unwrap()
            .contains("prompt")
    );
    let g = ok(Vendor::Grok, &p);
    assert!(pair(&g, "--deny", "Bash(git push)") && !has_arg(&g, "--allow"));
    for v in [Vendor::Muse, Vendor::Antigravity] {
        assert!(
            matches!(refusal(v, &p), CompileRefusal::UnenforceableDeny { .. }),
            "{v:?}"
        );
    }
}

#[test]
fn an_ask_that_cannot_be_stated_withdraws_the_allows_it_would_lose_to() {
    // Grok has no ask list: `git push` ask must not coexist with a `git` allow.
    let p = pol(
        Posture::Ask,
        &[
            r(Capability::ShellExec, Effect::Allow, argv(&["git"])),
            r(Capability::ShellExec, Effect::Ask, argv(&["git", "push"])),
        ],
    );
    let g = ok(Vendor::Grok, &p);
    assert!(!has_arg(&g, "--allow"), "{:?}", g.launch_args);
    assert_eq!(
        line_for(&g, "allow shell_exec").class,
        ReceiptClass::StricterDowngrade
    );
    // Claude states it natively and keeps both.
    let c = ok(Vendor::Claude, &p);
    assert_eq!(
        claude_list(&c, "ask"),
        ["Bash(git push *)", "Bash(git push)"]
    );
    assert_eq!(claude_list(&c, "allow"), ["Bash(git *)", "Bash(git)"]);
    // Codex: without proof an allow prompts as well, so no `allow` line exists to outrank.
    let pe = pol(Posture::AcceptEdits, &p.rules);
    let x = ok(Vendor::Codex, &pe);
    let rules = file(&x, ConfigTarget::CodexRules).unwrap();
    assert!(
        rules.contains("pattern=[\"git\"], decision=\"prompt\""),
        "{rules}"
    );
    assert!(
        rules.contains("pattern=[\"git\", \"push\"], decision=\"prompt\""),
        "{rules}"
    );
    assert!(!rules.contains("decision=\"allow\""), "{rules}");
    assert!(matches!(
        refusal(Vendor::Antigravity, &p),
        CompileRefusal::UnenforceableAsk { .. }
    ));
    // An ask the sandbox cannot make a prompt at all is refused rather than run.
    let mut off = pol(
        Posture::Ask,
        &[r(Capability::FsWriteExternal, Effect::Ask, ag("/opt/x/**"))],
    );
    off.sandbox = SandboxChoice::Off;
    assert!(matches!(
        refusal(Vendor::Codex, &off),
        CompileRefusal::UnenforceableAsk { .. }
    ));
    assert!(matches!(
        refusal(
            Vendor::Codex,
            &pol(
                Posture::Ask,
                &[r(Capability::FsReadWorkspace, Effect::Ask, None)]
            )
        ),
        CompileRefusal::UnenforceableAsk { .. }
    ));
}

// ---------------------------------------------------------------- named fixtures

#[test]
fn fixture_deny_fallback() {
    // Claude: a wildcard-domain deny widens to every fetch, receipted.
    let p = pol(
        Posture::Ask,
        &[r(
            Capability::NetworkWeb,
            Effect::Deny,
            dom("*.evil.example"),
        )],
    );
    let c = ok(Vendor::Claude, &p);
    assert_eq!(claude_list(&c, "deny"), ["WebFetch"]);
    assert_eq!(
        line_for(&c, "deny network_web").class,
        ReceiptClass::ToolScopedEmulation
    );
    // Muse: a domain deny becomes the restricted mode.
    let m = ok(Vendor::Muse, &p);
    assert!(pair(&m, "--sandbox-network", "restricted"));
    assert_eq!(
        line_for(&m, "deny network_web").class,
        ReceiptClass::StricterDowngrade
    );
    // Codex: a path deny in the workspace becomes the read-only sandbox, never a wider one.
    let w = pol(
        Posture::AcceptEdits,
        &[r(
            Capability::FsWriteWorkspace,
            Effect::Deny,
            pg("secrets/**"),
        )],
    );
    let x = ok(Vendor::Codex, &w);
    assert!(pair(&x, "-s", "read-only") && !has_arg(&x, "danger-full-access"));
    assert_eq!(
        line_for(&x, "deny fs_write_workspace").class,
        ReceiptClass::StricterDowngrade
    );
    // Codex: a string-glob deny keeps its literal leading tokens.
    let g = pol(
        Posture::Ask,
        &[r(Capability::ShellExec, Effect::Deny, sg("git push*"))],
    );
    let x = ok(Vendor::Codex, &g);
    assert!(
        file(&x, ConfigTarget::CodexRules)
            .unwrap()
            .contains("prefix_rule(pattern=[\"git\"], decision=\"forbidden\")")
    );
    assert_eq!(
        line_for(&x, "deny shell_exec").class,
        ReceiptClass::StricterDowngrade
    );
}

#[test]
fn fixture_codex_never_widens_to_satisfy_a_narrow_policy() {
    for posture in [
        Posture::Ask,
        Posture::AcceptEdits,
        Posture::Auto,
        Posture::Plan,
    ] {
        for rule in all_rules() {
            if let Ok(plan) = compile(
                Vendor::Codex,
                &facts(Vendor::Codex),
                &pol(posture, std::slice::from_ref(&rule)),
            ) {
                assert!(
                    !has_arg(&plan, "danger-full-access"),
                    "{posture:?} {rule:?}"
                );
            }
        }
    }
    // Narrow external write allow: an exact subtree becomes a root, anything else is dropped.
    let p = pol(
        Posture::AcceptEdits,
        &[
            r(
                Capability::FsWriteExternal,
                Effect::Allow,
                ag("/data/out/**"),
            ),
            r(
                Capability::FsWriteExternal,
                Effect::Allow,
                ag("/data/*.log"),
            ),
            r(Capability::FsWriteExternal, Effect::Allow, None),
        ],
    );
    let x = ok(Vendor::Codex, &p);
    let cfg = file(&x, ConfigTarget::CodexConfig).unwrap();
    assert!(cfg.contains("writable_roots = [\"/data/out\"]"), "{cfg}");
    assert!(pair(&x, "-s", "workspace-write"));
    // A deny that overlaps a root withdraws the root.
    let p = pol(
        Posture::AcceptEdits,
        &[
            r(
                Capability::FsWriteExternal,
                Effect::Allow,
                ag("/data/out/**"),
            ),
            r(
                Capability::FsWriteExternal,
                Effect::Deny,
                ag("/data/out/secret/**"),
            ),
        ],
    );
    let x = ok(Vendor::Codex, &p);
    // No root survives: a local compile writes the empty list, which clears any root the user's
    // config file sets (#697).
    assert!(
        file(&x, ConfigTarget::CodexConfig)
            .unwrap()
            .contains("writable_roots = []")
    );
    // Plan with the sandbox off is a conflict, not a silent widening.
    let mut off = pol(Posture::Plan, &[]);
    off.sandbox = SandboxChoice::Off;
    assert!(matches!(
        refusal(Vendor::Codex, &off),
        CompileRefusal::SandboxConflict { .. }
    ));
}

#[test]
fn fixture_codex_network_splits_three_ways() {
    let p = pol(
        Posture::AcceptEdits,
        &[r(Capability::NetworkWeb, Effect::Allow, None)],
    );
    let x = ok(Vendor::Codex, &p);
    let legs: Vec<_> = x
        .receipts
        .iter()
        .filter(|l| l.requested.contains('['))
        .collect();
    assert_eq!(legs.len(), 3);
    assert!(legs[0].requested.ends_with("[sandbox network transport]"));
    assert!(legs[1].requested.ends_with("[host approvals]"));
    assert!(legs[2].requested.ends_with("[WebSearch tool]"));
    assert!(
        file(&x, ConfigTarget::CodexConfig)
            .unwrap()
            .contains("network_access = true")
            && has_arg(&x, "--search")
    );
    // A domain allow grants nothing: host approvals are runtime decisions, not config.
    let d = ok(
        Vendor::Codex,
        &pol(
            Posture::AcceptEdits,
            &[r(Capability::NetworkWeb, Effect::Allow, dom("example.com"))],
        ),
    );
    assert!(
        file(&d, ConfigTarget::CodexConfig)
            .unwrap()
            .contains("network_access = false")
    );
    assert!(!has_arg(&d, "--search"));
    assert_eq!(
        d.receipts
            .iter()
            .filter(|l| l.requested.contains('['))
            .count(),
        3
    );
    // A deny turns the search tool off too.
    let n = ok(
        Vendor::Codex,
        &pol(
            Posture::AcceptEdits,
            &[r(Capability::NetworkWeb, Effect::Deny, None)],
        ),
    );
    assert!(
        file(&n, ConfigTarget::CodexConfig)
            .unwrap()
            .contains("web_search = \"disabled\"")
    );
}

#[test]
fn fixture_codex_mcp_is_classified_not_substituted() {
    let allow = ok(
        Vendor::Codex,
        &pol(
            Posture::Ask,
            &[r(
                Capability::McpToolCall,
                Effect::Allow,
                mcp("srv", Some("t")),
            )],
        ),
    );
    assert_eq!(
        line_for(&allow, "allow mcp_tool_call").class,
        ReceiptClass::StricterDowngrade
    );
    let f = facts(Vendor::Codex).with(ProvenFact::HardDeny(Capability::McpToolCall));
    let d = compile(
        Vendor::Codex,
        &f,
        &pol(
            Posture::Ask,
            &[r(
                Capability::McpToolCall,
                Effect::Deny,
                mcp("srv", Some("t")),
            )],
        ),
    )
    .unwrap();
    assert!(
        file(&d, ConfigTarget::CodexConfig)
            .unwrap()
            .contains("[mcp_servers.srv]\nenabled = false")
    );
    assert_eq!(
        line_for(&d, "deny mcp_tool_call").class,
        ReceiptClass::StricterDowngrade,
        "disabling the server is stricter than one tool"
    );
    let s = compile(
        Vendor::Codex,
        &f,
        &pol(
            Posture::Ask,
            &[r(Capability::McpToolCall, Effect::Deny, mcp("srv", None))],
        ),
    )
    .unwrap();
    assert_eq!(
        line_for(&s, "deny mcp_tool_call").class,
        ReceiptClass::Exact
    );
    assert!(matches!(
        compile(
            Vendor::Codex,
            &f,
            &pol(
                Posture::Ask,
                &[r(Capability::McpToolCall, Effect::Deny, None)]
            )
        ),
        Err(CompileRefusal::UnenforceableDeny { .. })
    ));
}

#[test]
fn antigravity_reports_paired_external_allows_as_conditional_file_access() {
    use Capability::*;
    for posture in [Posture::Plan, Posture::Auto] {
        let policy = pol(
            posture,
            &[
                r(FsReadExternal, Effect::Allow, None),
                r(FsWriteExternal, Effect::Allow, None),
            ],
        );
        let plan = ok(Vendor::Antigravity, &policy);
        assert!(pair(
            &plan,
            "--settings",
            r#"{"allowNonWorkspaceAccess":true}"#
        ));
        for requested in ["allow fs_read_external", "allow fs_write_external"] {
            let line = line_for(&plan, requested);
            assert_eq!(line.native, ["allowNonWorkspaceAccess=true"]);
            assert_eq!(line.class, ReceiptClass::ToolScopedEmulation);
            assert_eq!(line.evidence, EvidenceClass::Documented);
            assert!(line.note.contains("govern effective access"));
        }
    }
}

#[test]
fn antigravity_external_allows_keep_narrow_rules_under_native_auto_permissions() {
    use Capability::*;
    let read = r(FsReadExternal, Effect::Allow, None);
    let policy_options = [
        vec![read.clone()],
        vec![read, r(FsWriteExternal, Effect::Allow, ag("/opt/data/**"))],
    ];
    for facts in [
        facts(Vendor::Antigravity),
        facts(Vendor::Antigravity).with(ProvenFact::InteractiveAsk),
    ] {
        for rules in &policy_options {
            let policy = pol(Posture::Auto, rules);
            let plan = compile(Vendor::Antigravity, &facts, &policy).unwrap();
            assert!(pair(
                &plan,
                "--settings",
                r#"{"allowNonWorkspaceAccess":false}"#
            ));
            for rule in rules {
                let line = line_for(&plan, &rule.describe());
                assert_eq!(line.native, ["allowNonWorkspaceAccess=false"]);
                assert_eq!(line.class, ReceiptClass::Unsupported);
                assert!(line.note.contains("no rule-specific allow was emitted"));
                assert!(
                    line.note
                        .contains("Auto can approve external reads and some writes")
                );
            }
        }
    }
}

#[test]
fn fixture_mixed_external_read_and_write() {
    use Capability::*;
    let mixed = pol(
        Posture::Ask,
        &[
            r(FsReadExternal, Effect::Allow, None),
            r(FsWriteExternal, Effect::Ask, None),
        ],
    );
    assert!(matches!(
        refusal(Vendor::Antigravity, &mixed),
        CompileRefusal::UnenforceableAsk { .. }
    ));
    let deny = pol(
        Posture::Ask,
        &[
            r(FsReadExternal, Effect::Allow, None),
            r(FsWriteExternal, Effect::Deny, None),
        ],
    );
    assert!(matches!(
        refusal(Vendor::Antigravity, &deny),
        CompileRefusal::UnenforceableDeny { .. }
    ));
    // Codex: read-all and the write fence are independent mechanisms.
    let mixed = pol(
        Posture::AcceptEdits,
        &[
            r(FsReadExternal, Effect::Allow, None),
            r(FsWriteExternal, Effect::Deny, None),
        ],
    );
    let x = ok(Vendor::Codex, &mixed);
    assert!(
        x.launch_args
            .iter()
            .any(|a| a.contains("disk-full-read-access"))
    );
    assert_eq!(
        line_for(&x, "deny fs_write_external").class,
        ReceiptClass::Exact
    );
    // Codex: a read deny beats a read allow; the full-disk grant is withdrawn.
    let rd = pol(
        Posture::AcceptEdits,
        &[
            r(FsReadExternal, Effect::Allow, None),
            r(FsReadExternal, Effect::Deny, ag("/etc/**")),
        ],
    );
    let x = ok(Vendor::Codex, &rd);
    assert!(
        !x.launch_args
            .iter()
            .any(|a| a.contains("disk-full-read-access"))
    );
    // Claude: absolute globs are `//` rules; "all external" cannot be stated.
    let c = ok(
        Vendor::Claude,
        &pol(
            Posture::Ask,
            &[
                r(FsReadExternal, Effect::Allow, ag("/opt/data/**")),
                r(FsWriteExternal, Effect::Deny, ag("/etc/**")),
            ],
        ),
    );
    assert_eq!(claude_list(&c, "allow"), ["Read(//opt/data/**)"]);
    assert_eq!(claude_list(&c, "deny"), ["Edit(//etc/**)"]);
    let c = ok(
        Vendor::Claude,
        &pol(Posture::Ask, &[r(FsReadExternal, Effect::Allow, None)]),
    );
    assert!(claude_list(&c, "allow").is_empty());
    // Grok: a root granted for both read and write is a launch root.
    let g = ok(
        Vendor::Grok,
        &pol(
            Posture::Ask,
            &[
                r(FsReadExternal, Effect::Allow, ag("/opt/shared/**")),
                r(FsWriteExternal, Effect::Allow, ag("/opt/shared/**")),
            ],
        ),
    );
    assert!(pair(&g, "--add-dir", "/opt/shared"));
    let g = ok(
        Vendor::Grok,
        &pol(
            Posture::Ask,
            &[r(FsWriteExternal, Effect::Allow, ag("/opt/shared/**"))],
        ),
    );
    assert!(!has_arg(&g, "--add-dir"));
}

#[test]
fn fixture_shell_writes_around_tool_rules() {
    // A protected-path deny on Claude is an Edit emulation, and says so.
    let p = pol(
        Posture::Ask,
        &[r(
            Capability::FsWriteProtected,
            Effect::Deny,
            class(PathClass::Git),
        )],
    );
    let c = ok(Vendor::Claude, &p);
    assert_eq!(
        claude_raw(&c, "deny")
            .iter()
            .filter(|e| e.contains(".git/**"))
            .count(),
        1
    );
    assert_eq!(
        line_for(&c, "deny fs_write_protected").class,
        ReceiptClass::ToolScopedEmulation
    );
    // The defaults protect the other classes, emulated too.
    let defaults: Vec<_> = c
        .receipts
        .iter()
        .filter(|l| {
            l.origin == Origin::Default
                && l.subject == ReceiptSubject::Capability(Capability::FsWriteProtected)
        })
        .collect();
    assert_eq!(defaults.len(), 2);
    assert!(
        defaults
            .iter()
            .all(|l| l.class == ReceiptClass::ToolScopedEmulation)
    );
    // A policy that requires filesystem enforcement is refused...
    let mut req = p.clone();
    req.require_fs_enforcement = true;
    assert!(matches!(
        refusal(Vendor::Claude, &req),
        CompileRefusal::FsEnforcementRequired {
            class: ReceiptClass::ToolScopedEmulation,
            ..
        }
    ));
    assert!(matches!(
        refusal(Vendor::Grok, &req),
        CompileRefusal::FsEnforcementRequired { .. }
    ));
    // ...unless the facts prove an OS boundary covers every access path.
    let f = facts(Vendor::Claude).with(ProvenFact::FsEnforcementCoverage);
    assert!(compile(Vendor::Claude, &f, &req).is_ok());
    // Codex enforces a workspace write deny with the read-only sandbox: allowed.
    let mut sandboxed = pol(
        Posture::Ask,
        &[
            r(Capability::FsWriteWorkspace, Effect::Deny, None),
            r(Capability::FsWriteProtected, Effect::Deny, None),
        ],
    );
    sandboxed.require_fs_enforcement = true;
    let x = ok(Vendor::Codex, &sandboxed);
    assert!(pair(&x, "-s", "read-only"));
    // Workspace tool denies on Claude are tool-scoped as well.
    let w = ok(
        Vendor::Claude,
        &pol(
            Posture::Ask,
            &[r(
                Capability::FsWriteWorkspace,
                Effect::Deny,
                pg("secrets/**"),
            )],
        ),
    );
    assert_eq!(
        line_for(&w, "deny fs_write_workspace").class,
        ReceiptClass::ToolScopedEmulation
    );
    assert_eq!(
        line_for(&w, "deny fs_write_workspace").evidence,
        EvidenceClass::Documented
    );
}

#[test]
fn antigravity_does_not_lower_exact_command_candidates_to_native_prefix_grants() {
    let mut facts = facts(Vendor::Antigravity);
    facts.exact_commands = vec!["git status".into(), "npm test".into()];
    let policy = pol(
        Posture::Auto,
        &[
            r(
                Capability::ShellExec,
                Effect::Allow,
                argv(&["git", "status"]),
            ),
            r(Capability::ShellExec, Effect::Allow, sg("npm *")),
            r(Capability::ShellExec, Effect::Allow, None),
        ],
    );
    let plan = compile(Vendor::Antigravity, &facts, &policy).unwrap();
    assert!(pair(&plan, "--mode", "auto"));
    assert!(pair(
        &plan,
        "--settings",
        r#"{"allowNonWorkspaceAccess":false}"#
    ));
    for line in plan
        .receipts
        .iter()
        .filter(|line| line.effect == Some(Effect::Allow))
    {
        assert_eq!(line.class, ReceiptClass::Unsupported, "{line:?}");
        assert!(line.native.is_empty(), "{line:?}");
        assert!(line.note.contains("match prefixes"), "{line:?}");
    }
}

#[test]
fn antigravity_refuses_explicit_asks_even_when_a_version_or_prompt_channel_is_known() {
    use Capability::*;
    let cases = [
        (FsReadWorkspace, pg("src/**")),
        (FsWriteWorkspace, pg("src/**")),
        (FsReadExternal, ag("/opt/data/**")),
        (FsWriteExternal, None),
        (FsWriteProtected, class(PathClass::Git)),
        (ShellExec, argv(&["git", "status"])),
        (NetworkWeb, dom("a.example.com")),
        (McpToolCall, mcp("server", None)),
    ];
    for version in [None, Some("1.5.0"), Some("1.6.4")] {
        let mut facts = facts(Vendor::Antigravity).with(ProvenFact::InteractiveAsk);
        facts.installed_version = version.map(str::to_owned);
        for posture in [
            Posture::Ask,
            Posture::AcceptEdits,
            Posture::Auto,
            Posture::Plan,
        ] {
            for (capability, pattern) in &cases {
                let rule = r(*capability, Effect::Ask, pattern.clone());
                let policy = pol(posture, std::slice::from_ref(&rule));
                let result = compile(Vendor::Antigravity, &facts, &policy);
                if posture == Posture::Auto
                    || (posture == Posture::AcceptEdits
                        && matches!(
                            capability,
                            FsWriteWorkspace | FsWriteExternal | FsWriteProtected
                        ))
                {
                    assert!(
                        matches!(
                            result,
                            Err(CompileRefusal::InvalidPolicy(PolicyError::PostureDisablesChecks {
                                posture: reported, capability: rejected,
                            })) if reported == posture && rejected == *capability
                        ),
                        "{result:?}"
                    );
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(CompileRefusal::UnenforceableAsk { ref rule, .. })
                                if *rule == policy.rules[0].describe()
                        ),
                        "{result:?}"
                    );
                }
            }
        }
        let plan = compile(Vendor::Antigravity, &facts, &pol(Posture::Auto, &[])).unwrap();
        assert!(pair(&plan, "--mode", "auto"));
        let mode = line_for(&plan, "posture Auto");
        assert_eq!(mode.evidence, EvidenceClass::Documented);
        assert!(mode.note.contains("account"));
        for (capability, _) in &cases {
            if *capability != FsWriteProtected {
                assert!(
                    plan.unenforced.contains(&UnenforcedItem {
                        capability: *capability,
                        vendor: Vendor::Antigravity,
                        kind: Effect::Ask,
                    }),
                    "{capability:?}"
                );
            }
        }
    }
}

#[test]
fn fixture_antigravity_unmanaged_and_modes() {
    let a = ok(Vendor::Antigravity, &pol(Posture::Plan, &[]));
    assert!(pair(&a, "--mode", "plan"));
    let l = line_for(&a, "artifactReviewPolicy");
    assert_eq!(l.class, ReceiptClass::Unsupported);
    assert!(l.note.contains("unmanaged"));
    assert!(
        a.launch_args
            .iter()
            .any(|x| x.contains("\"allowNonWorkspaceAccess\":false"))
    );
    assert!(
        !ok(Vendor::Antigravity, &pol(Posture::Ask, &[]))
            .launch_args
            .contains(&"--mode".to_owned())
    );
}

#[test]
fn fixture_muse_profiles_and_network() {
    // Workspace preset: the workspace profile, restricted network.
    let m = ok(Vendor::Muse, &ack(Preset::Workspace));
    assert!(
        pair(&m, "--permission-profile", "ws")
            && pair(&m, "--sandbox-network", "restricted")
            && pair(&m, "--approval-mode", "untrusted")
    );
    assert!(pair(&m, "--approval-judge", "off"));
    // Read-only preset: the read-only profile.
    let m = ok(Vendor::Muse, &ack(Preset::ReadOnly));
    assert!(pair(&m, "--permission-profile", "ro"));
    // Domain allows degrade to proxy-only, receipted.
    let m = ok(
        Vendor::Muse,
        &pol(
            Posture::Ask,
            &[r(
                Capability::NetworkWeb,
                Effect::Allow,
                dom("a.example.com"),
            )],
        ),
    );
    assert!(pair(&m, "--sandbox-network", "proxy-only"));
    assert_eq!(
        line_for(&m, "allow network_web").class,
        ReceiptClass::StricterDowngrade
    );
    let m = ok(
        Vendor::Muse,
        &pol(
            Posture::Ask,
            &[r(Capability::NetworkWeb, Effect::Allow, None)],
        ),
    );
    assert!(pair(&m, "--sandbox-network", "enabled"));
    // A pattern-scoped write allow gets the read-only fallback, not the workspace profile.
    let m = ok(
        Vendor::Muse,
        &pol(
            Posture::Ask,
            &[r(Capability::FsWriteWorkspace, Effect::Allow, pg("src/**"))],
        ),
    );
    assert!(
        pair(&m, "--permission-profile", "ro"),
        "{:?}",
        m.launch_args
    );
    // A write deny pins the read-only profile even beside a workspace allow.
    let m = ok(
        Vendor::Muse,
        &pol(
            Posture::Ask,
            &[
                r(Capability::FsWriteWorkspace, Effect::Allow, None),
                r(Capability::FsWriteWorkspace, Effect::Deny, pg("a/**")),
            ],
        ),
    );
    assert!(pair(&m, "--permission-profile", "ro"));
    // Auto defaults to vendor-reviewer (approval judge on, Exact) and supports ask-human (off, StricterDowngrade).
    let m = ok(Vendor::Muse, &pol(Posture::Auto, &[]));
    assert!(pair(&m, "--approval-judge", "on"));
    assert_eq!(line_for(&m, "posture").class, ReceiptClass::Exact);
    let m_ask = ok(
        Vendor::Muse,
        &pol(Posture::Auto, &[]).with_auto_approval(AutoApproval::AskHuman),
    );
    assert!(pair(&m_ask, "--approval-judge", "off"));
    assert_eq!(
        line_for(&m_ask, "posture").class,
        ReceiptClass::StricterDowngrade
    );
    // No profile in the facts: the plan says the vendor default governs.
    let bare = compile(
        Vendor::Muse,
        &VendorFacts::new(Transport::Pty),
        &ack(Preset::Workspace),
    )
    .unwrap();
    assert!(!has_arg(&bare, "--permission-profile"));
    assert_eq!(
        line_for(&bare, "permission profile").class,
        ReceiptClass::Unsupported
    );
    // Sandbox off is its own flag.
    let mut off = pol(Posture::Ask, &[]);
    off.sandbox = SandboxChoice::Off;
    let m = ok(Vendor::Muse, &off);
    assert!(
        has_arg(&m, "--disable-sandbox")
            && !has_arg(&m, "--yolo")
            && !has_arg(&m, "--sandbox-network")
    );
}

#[test]
fn fixture_grok_reuses_the_claude_rules() {
    let rules = [
        r(
            Capability::ShellExec,
            Effect::Allow,
            argv(&["cargo", "test"]),
        ),
        r(Capability::NetworkWeb, Effect::Deny, None),
        r(Capability::FsWriteWorkspace, Effect::Deny, pg("secrets/**")),
    ];
    let p = pol(Posture::Ask, &rules);
    let c = ok(Vendor::Claude, &p);
    let g = ok(Vendor::Grok, &p);
    // Grok keeps a `Write(path)` beside each `Edit(path)`; Claude states only the `Edit` (#691).
    let from_args = |flag: &str| -> Vec<String> {
        user_only(
            g.launch_args
                .windows(2)
                .filter(|w| w[0] == flag && !w[1].starts_with("Write("))
                .map(|w| w[1].clone())
                .collect(),
        )
    };
    assert!(pair(&g, "--deny", "Write(./secrets/**)"));
    let mut d = claude_list(&c, "deny");
    d.sort();
    let mut gd = from_args("--deny");
    gd.sort();
    assert_eq!(gd, d);
    assert_eq!(
        from_args("--allow"),
        claude_list(&c, "allow")
            .into_iter()
            .collect::<Vec<_>>()
            .tap_sorted()
    );
    assert!(has_arg(&g, "--disable-web-search"));
    assert!(pair(&g, "--permission-mode", "default"));
    let mut f = facts(Vendor::Grok);
    f.sandbox_profile = Some("strict".into());
    let g = compile(Vendor::Grok, &f, &p).unwrap();
    assert!(pair(&g, "--sandbox", "strict"));
}

#[test]
fn grok_native_arguments_and_receipts_keep_their_order_and_boundaries() {
    let mut f = facts(Vendor::Grok);
    f.sandbox_profile = Some("strict".into());
    let p = pol(
        Posture::Ask,
        &[
            r(Capability::NetworkWeb, Effect::Deny, None),
            r(
                Capability::FsReadExternal,
                Effect::Allow,
                ag("/opt/data/**"),
            ),
            r(
                Capability::FsWriteExternal,
                Effect::Allow,
                ag("/opt/data/**"),
            ),
        ],
    );
    let g = compile(Vendor::Grok, &f, &p).unwrap();
    assert_eq!(
        g.launch_args,
        [
            "--permission-mode",
            "default",
            "--sandbox",
            "strict",
            "--deny",
            "Edit(.git/**)",
            "--deny",
            "Edit(.grok/**)",
            "--deny",
            "Edit(.grok/config.toml)",
            "--deny",
            "Edit(.mcp.json)",
            "--deny",
            "WebFetch",
            "--deny",
            "WebSearch",
            "--deny",
            "Write(.git/**)",
            "--deny",
            "Write(.grok/**)",
            "--deny",
            "Write(.grok/config.toml)",
            "--deny",
            "Write(.mcp.json)",
            "--allow",
            "Edit(//opt/data/**)",
            "--allow",
            "Read(//opt/data/**)",
            "--allow",
            "Write(//opt/data/**)",
            "--disable-web-search",
            "--add-dir",
            "/opt/data",
        ],
    );
    let sandbox = line_for(&g, "sandbox vendor-default");
    assert_eq!(sandbox.native, ["--sandbox", "strict"]);
    assert_eq!(sandbox.class, ReceiptClass::Exact);
    assert_eq!(sandbox.origin, Origin::Axis);
    assert_eq!(
        sandbox.note,
        "the caller-verified profile; the sandbox is a separate axis from the rules",
    );
    let web = line_for(&g, "deny network_web (web search hard off)");
    assert_eq!(web.native, ["--disable-web-search"]);
    assert_eq!(web.class, ReceiptClass::Exact);
    assert_eq!(web.effect, Some(Effect::Deny));
    let root = g.receipts.last().unwrap();
    assert_eq!(
        root.requested,
        "allow fs_read_external+fs_write_external root /opt/data"
    );
    assert_eq!(root.native, ["--add-dir", "/opt/data"]);
    assert_eq!(root.class, ReceiptClass::Exact);
    assert_eq!(root.effect, Some(Effect::Allow));
    assert_eq!(
        root.note,
        "a launch root grants read and write together; emitted only where both are allowed",
    );

    let axes = compile_axes(
        Vendor::Grok,
        &f,
        Posture::Bypass,
        SandboxChoice::Off,
        Vendor::Grok.default_auto_approval(),
    )
    .unwrap();
    assert_eq!(axes.launch_args, ["--permission-mode", "bypassPermissions"]);
    assert_eq!(axes.receipts.len(), 2);
    let sandbox = line_for(&axes, "sandbox off");
    assert!(sandbox.native.is_empty());
    assert_eq!(sandbox.class, ReceiptClass::Unsupported);
}

trait TapSorted {
    fn tap_sorted(self) -> Self;
}
impl TapSorted for Vec<String> {
    fn tap_sorted(mut self) -> Self {
        self.sort();
        self
    }
}

#[test]
fn claude_posture_and_files() {
    let expect = [
        (Posture::Ask, "manual"),
        (Posture::AcceptEdits, "acceptEdits"),
        (Posture::Auto, "auto"),
        (Posture::Plan, "plan"),
    ];
    for (p, m) in expect {
        let plan = ok(Vendor::Claude, &pol(p, &[]));
        assert!(pair(&plan, "--permission-mode", m));
        assert!(!has_arg(&plan, "--allow-dangerously-skip-permissions"));
    }
    let g = ok(Vendor::Grok, &pol(Posture::Ask, &[]));
    assert!(pair(&g, "--permission-mode", "default"));
    // The default settings protect the three classes and say so.
    let c = ok(Vendor::Claude, &pol(Posture::Ask, &[]));
    let deny = claude_raw(&c, "deny");
    for needle in [".claude/**", ".git/**", ".claude/settings.json"] {
        assert!(
            deny.contains(&format!("Edit({needle})")),
            "{needle} in {deny:?}"
        );
    }
    let (base, rel) = c.config_files[0].target.location();
    assert_eq!(
        (base, rel),
        (ConfigBase::Workspace, ".claude/settings.local.json")
    );
    // Bypass applies no defaults.
    assert!(
        ok(Vendor::Claude, &pol(Posture::Bypass, &[]))
            .config_files
            .is_empty()
    );
    // Claude sandbox off is unsupported, not silently dropped.
    let mut off = pol(Posture::Ask, &[]);
    off.sandbox = SandboxChoice::Off;
    assert_eq!(
        line_for(&ok(Vendor::Claude, &off), "sandbox off").class,
        ReceiptClass::Unsupported
    );
}

// ---------------------------------------------------------------- pattern escaping

/// A reference matcher for Claude `Bash(...)` entries: `prefix *` matches the prefix at a
/// token boundary followed by arguments free of shell operators; other entries match whole
/// or by `*` glob.
fn claude_bash_matches(inner: &str, cmd: &str) -> bool {
    const OPS: &str = ";|&<>$`\n()";
    if let Some(prefix) = inner.strip_suffix(" *") {
        let rest = if cmd == prefix {
            Some("")
        } else {
            cmd.strip_prefix(&format!("{prefix} "))
        };
        return rest.is_some_and(|r| !r.chars().any(|c| OPS.contains(c)));
    }
    if inner.contains('*') {
        return wild(inner, cmd);
    }
    cmd == inner
}

fn bash_inner(e: &str) -> Option<&str> {
    e.strip_prefix("Bash(")?.strip_suffix(')')
}

fn tokens_start_with(cmd: &str, want: &[String]) -> bool {
    let t: Vec<&str> = cmd.split(' ').collect();
    t.len() >= want.len() && t.iter().zip(want).all(|(a, b)| a == b)
}

#[test]
fn claude_shell_entries_never_match_more_than_requested() {
    let argvs: [&[&str]; 12] = [
        &["git", "status"],
        &["cargo", "test", "--", "--nocapture"],
        &["ls", "-la"],
        &["git", "-C", "x"],
        &["echo", "a b"],
        &["echo", "*"],
        &["echo", "a;b"],
        &["echo", "'q'"],
        &["echo", "\"dq\""],
        &["echo", "héllo"],
        &["echo", "$HOME"],
        &["rm", "-rf", "a*"],
    ];
    for a in argvs {
        let want: Vec<String> = a.iter().map(|s| (*s).to_owned()).collect();
        let joined = a.join(" ");
        let mut corpus = vec![
            joined.clone(),
            format!("{joined} extra"),
            format!("{joined}x"),
            format!("{joined}; rm -rf /"),
            format!("{joined} && rm -rf /"),
            format!("{joined} | sh"),
            format!("x {joined}"),
            joined.replacen(' ', "  ", 1),
            format!("{joined}$(id)"),
            format!("{joined} `id`"),
            a[..a.len() - 1].join(" "),
            a[0].to_owned(),
        ];
        corpus.push(format!("{} z", a[..a.len() - 1].join(" ")));
        for eff in [Effect::Allow, Effect::Ask, Effect::Deny] {
            let policy = pol(Posture::Ask, &[r(Capability::ShellExec, eff, argv(a))]);
            let res = compile(Vendor::Claude, &facts(Vendor::Claude), &policy);
            let Ok(plan) = res else {
                assert_eq!(eff, Effect::Deny, "only a deny may refuse: {a:?}");
                assert!(a[0].contains(' ') || a[0].contains('*'), "{a:?}");
                continue;
            };
            let list = claude_list(
                &plan,
                if eff == Effect::Allow {
                    "allow"
                } else if eff == Effect::Ask {
                    "ask"
                } else {
                    "deny"
                },
            );
            let entries: Vec<&str> = list.iter().filter_map(|e| bash_inner(e)).collect();
            let safe = a.iter().all(|t| {
                !t.is_empty()
                    && t.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_./:=@%+,-".contains(c))
            });
            if eff == Effect::Allow && !safe {
                assert!(
                    entries.is_empty(),
                    "an unquotable allow must not be emitted: {a:?} {entries:?}"
                );
                continue;
            }
            for cmd in &corpus {
                let hit = entries.iter().any(|e| claude_bash_matches(e, cmd));
                if eff == Effect::Allow {
                    if hit {
                        assert!(
                            tokens_start_with(cmd, &want),
                            "allow {entries:?} matched {cmd:?}, which is not an extension of {a:?}"
                        );
                        assert!(
                            !cmd.chars().any(|c| ";|&<>$`".contains(c)) || cmd == &joined,
                            "operators: {cmd:?}"
                        );
                    }
                } else if tokens_start_with(cmd, &want)
                    && !cmd.chars().any(|c| ";|&<>$`\n()".contains(c))
                    && cmd.split(' ').all(|t| !t.is_empty())
                {
                    // A restriction must catch everything the request names.
                    assert!(
                        hit || !safe && entries.is_empty(),
                        "{eff:?} {entries:?} missed {cmd:?} for {a:?}"
                    );
                }
            }
        }
    }
    // Truncation, exactly.
    let t = ok(
        Vendor::Claude,
        &pol(
            Posture::Ask,
            &[r(
                Capability::ShellExec,
                Effect::Deny,
                argv(&["echo", "a b"]),
            )],
        ),
    );
    assert_eq!(claude_list(&t, "deny"), ["Bash(echo *)", "Bash(echo)"]);
    assert_eq!(
        line_for(&t, "deny shell_exec").class,
        ReceiptClass::StricterDowngrade
    );
    // Leading dashes beyond the command name are ordinary tokens.
    let d = ok(
        Vendor::Claude,
        &pol(
            Posture::Ask,
            &[r(
                Capability::ShellExec,
                Effect::Allow,
                argv(&["git", "-C", "--no-pager"]),
            )],
        ),
    );
    assert_eq!(
        claude_list(&d, "allow"),
        ["Bash(git -C --no-pager *)", "Bash(git -C --no-pager)"]
    );
}

#[test]
fn claude_path_and_domain_entries_are_exact() {
    let c = ok(
        Vendor::Claude,
        &pol(
            Posture::Ask,
            &[
                r(Capability::FsReadWorkspace, Effect::Allow, pg("src/**")),
                r(Capability::FsWriteWorkspace, Effect::Allow, None),
                r(Capability::NetworkWeb, Effect::Allow, dom("Example.COM")),
                r(
                    Capability::McpToolCall,
                    Effect::Allow,
                    mcp("git_hub", Some("create_issue")),
                ),
                r(Capability::McpToolCall, Effect::Deny, mcp("evil", None)),
            ],
        ),
    );
    assert_eq!(
        claude_list(&c, "allow"),
        [
            "Edit(./**)",
            "Read(./src/**)",
            "WebFetch(domain:example.com)",
            "mcp__git_hub__create_issue"
        ]
    );
    assert_eq!(
        claude_list(&c, "deny")
            .iter()
            .filter(|e| *e == "mcp__evil")
            .count(),
        1
    );
}

fn parse_starlark_tokens(line: &str) -> Vec<String> {
    let body = line.strip_prefix("prefix_rule(pattern=[").unwrap();
    let body = &body[..body.rfind("], decision=").unwrap()];
    let mut out = Vec::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut s = String::new();
        while let Some(c) = chars.next() {
            match c {
                '\\' => s.push(chars.next().unwrap()),
                '"' => break,
                c => s.push(c),
            }
        }
        out.push(s);
    }
    out
}

#[test]
fn codex_prefix_rules_roundtrip_exactly() {
    let cases: [&[&str]; 8] = [
        &["git", "push"],
        &["echo", "a \"b\" ; *"],
        &["echo", "back\\slash"],
        &["echo", "héllo wörld"],
        &["echo", "$(id)"],
        &["echo", "--", "-x"],
        &["echo", "tab\u{7f}"[..4].trim_end_matches('\u{7f}')],
        &["echo", "a,b]\", \"c"],
    ];
    for a in cases {
        let policy = pol(
            Posture::Ask,
            &[r(Capability::ShellExec, Effect::Deny, argv(a))],
        );
        let Ok(plan) = compile(Vendor::Codex, &facts(Vendor::Codex), &policy) else {
            continue;
        };
        let rules = file(&plan, ConfigTarget::CodexRules).unwrap();
        let line = rules
            .lines()
            .find(|l| l.starts_with("prefix_rule"))
            .unwrap();
        let want: Vec<String> = a.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(parse_starlark_tokens(line), want, "{line}");
        assert!(line.ends_with("decision=\"forbidden\")"));
    }
}

// ---------------------------------------------------------------- change classes + evidence

#[test]
fn change_classes_default_to_the_slow_path() {
    for v in Vendor::ALL {
        let plan = ok(v, &ack(Preset::WorkspaceWeb));
        assert!(plan.requires_respawn, "{v:?}");
        assert_eq!(plan.change_classes.len(), 2 + 8);
        for c in &plan.change_classes {
            assert!(
                matches!(
                    c.class,
                    ChangeClass::PendingNextStart | ChangeClass::Respawn
                ),
                "{v:?} {c:?}"
            );
        }
        let sandbox = plan
            .change_classes
            .iter()
            .find(|c| c.field == ChangeField::Sandbox)
            .unwrap();
        assert_eq!(sandbox.class, ChangeClass::Respawn);
        assert_eq!(plan.key.vendor, v);
    }
    let c = ok(Vendor::Claude, &ack(Preset::Workspace));
    let shell = c
        .change_classes
        .iter()
        .find(|c| c.field == ChangeField::Rules(Capability::ShellExec))
        .unwrap();
    assert_eq!(shell.class, ChangeClass::PendingNextStart);
    // Proven keys upgrade; the sandbox never does.
    let f = facts(Vendor::Claude)
        .with(ProvenFact::HotEdit(ChangeField::Rules(
            Capability::ShellExec,
        )))
        .with(ProvenFact::HotEdit(ChangeField::Posture))
        .with(ProvenFact::HotEdit(ChangeField::Sandbox));
    let c = compile(Vendor::Claude, &f, &ack(Preset::Workspace)).unwrap();
    let get = |field: ChangeField| {
        c.change_classes
            .iter()
            .find(|e| e.field == field)
            .unwrap()
            .class
    };
    assert_eq!(
        get(ChangeField::Rules(Capability::ShellExec)),
        ChangeClass::Hot
    );
    assert_eq!(get(ChangeField::Posture), ChangeClass::Session);
    assert_eq!(get(ChangeField::Sandbox), ChangeClass::Respawn);
    assert_eq!(
        get(ChangeField::Rules(Capability::NetworkWeb)),
        ChangeClass::PendingNextStart
    );
}

#[test]
fn evidence_is_runtime_proven_only_when_the_facts_say_so() {
    for v in Vendor::ALL {
        for p in Preset::ALL {
            if let Ok(plan) = compile(v, &facts(v), &ack(p)) {
                assert!(
                    plan.receipts
                        .iter()
                        .all(|l| l.evidence != EvidenceClass::RuntimeProven)
                );
            }
        }
    }
    let f = facts(Vendor::Codex).with(ProvenFact::RuntimeProven(Surface::Posture));
    let plan = compile(Vendor::Codex, &f, &ack(Preset::Workspace)).unwrap();
    assert_eq!(
        line_for(&plan, "posture").evidence,
        EvidenceClass::RuntimeProven
    );
    assert_ne!(
        line_for(&plan, "allow fs_write_workspace").evidence,
        EvidenceClass::RuntimeProven
    );
    assert_eq!(
        evidence_for(Vendor::Codex, Surface::ProtectedPath, &facts(Vendor::Codex)),
        EvidenceClass::Unsupported
    );
    assert_eq!(
        evidence_for(Vendor::Codex, Surface::FsRule, &facts(Vendor::Codex)),
        EvidenceClass::SchemaDefined
    );
    assert_eq!(
        evidence_for(Vendor::Claude, Surface::ShellRule, &facts(Vendor::Claude)),
        EvidenceClass::Documented
    );
    assert_eq!(
        evidence_for(
            Vendor::Antigravity,
            Surface::NetworkRule,
            &facts(Vendor::Antigravity)
        ),
        EvidenceClass::Unsupported
    );
}

#[test]
fn every_rule_and_every_omitted_capability_has_a_receipt() {
    let mut rng = Rng(99);
    let pool = all_rules();
    for v in Vendor::ALL {
        for _ in 0..80 {
            let n = rng.below(4);
            let rules: Vec<Rule> = (0..n)
                .map(|_| pool[rng.below(pool.len())].clone())
                .collect();
            let policy = pol(Posture::Ask, &rules);
            let Ok(plan) = compile(v, &facts(v), &policy) else {
                continue;
            };
            let norm = policy.normalized().unwrap();
            let covered: BTreeSet<Capability> = plan
                .receipts
                .iter()
                .filter_map(|l| match l.subject {
                    ReceiptSubject::Capability(c) => Some(c),
                    _ => None,
                })
                .collect();
            for cap in Capability::ALL {
                assert!(
                    covered.contains(&cap),
                    "{v:?} {cap:?} has no receipt: {rules:?}"
                );
            }
            for rule in &norm.rules {
                assert!(
                    plan.receipts
                        .iter()
                        .any(|l| l.origin == Origin::Rule
                            && l.requested.starts_with(&rule.describe())),
                    "{v:?}: no receipt for {}",
                    rule.describe()
                );
            }
        }
    }
}

// ---------------------------------------------------------------- review fixes

fn denied(plan: &CompiledPlan) -> Vec<UnenforcedItem> {
    plan.unenforced
        .iter()
        .filter(|u| u.kind == Effect::Deny)
        .cloned()
        .collect()
}

fn compile_default(v: Vendor, p: &PermissionPolicy) -> Result<CompiledPlan, CompileRefusal> {
    compile(v, &facts(v), p)
}

#[test]
fn grok_ask_never_leaves_a_covering_allow_across_capabilities() {
    // allow workspace writes + ask on .git: the broad Edit/Write allow would cover .git.
    let p = pol(
        Posture::Ask,
        &[
            r(Capability::FsWriteWorkspace, Effect::Allow, None),
            r(
                Capability::FsWriteProtected,
                Effect::Ask,
                class(PathClass::Git),
            ),
        ],
    );
    let g = ok(Vendor::Grok, &p);
    assert!(
        !has_arg(&g, "--allow"),
        "no allow may stay: {:?}",
        g.launch_args
    );
    assert!(
        pair(&g, "--deny", "Edit(.git/**)") && pair(&g, "--deny", "Write(.git/**)"),
        "the default deny covers the class: {:?}",
        g.launch_args
    );
    assert_eq!(
        line_for(&g, "allow fs_write_workspace").class,
        ReceiptClass::StricterDowngrade
    );
    assert!(
        line_for(&g, "allow fs_write_workspace")
            .note
            .contains("withdrawn")
    );
    // Claude states the ask natively and keeps the allow.
    let c = ok(Vendor::Claude, &p);
    assert_eq!(claude_list(&c, "allow"), ["Edit(./**)"]);
    assert!(claude_raw(&c, "ask").contains(&"Edit(.git/**)".to_owned()));
    assert!(
        !claude_raw(&c, "deny").contains(&"Edit(.git/**)".to_owned()),
        "an honoured ask is not overridden by the default"
    );
    // The reverse direction: a path ask in the workspace withdraws a protected allow.
    let q = pol(
        Posture::Ask,
        &[
            r(Capability::FsWriteWorkspace, Effect::Ask, pg("src/**")),
            r(
                Capability::FsWriteProtected,
                Effect::Allow,
                class(PathClass::Git),
            ),
        ],
    );
    let g = ok(Vendor::Grok, &q);
    assert!(!has_arg(&g, "--allow"), "{:?}", g.launch_args);
    assert!(
        pair(&g, "--deny", "Edit(.git/**)"),
        "the withdrawn protected allow falls back to the default deny"
    );
    // An explicit deny of the class still counts as covering it.
    let d = pol(
        Posture::Ask,
        &[r(
            Capability::FsWriteProtected,
            Effect::Deny,
            class(PathClass::Git),
        )],
    );
    let g = ok(Vendor::Grok, &d);
    assert_eq!(
        g.launch_args
            .iter()
            .filter(|a| *a == "Edit(.git/**)")
            .count(),
        1
    );
}

#[test]
fn grok_refuses_an_ask_on_workspace_reads() {
    let p = pol(
        Posture::Ask,
        &[r(Capability::FsReadWorkspace, Effect::Ask, pg("src/**"))],
    );
    assert!(matches!(
        refusal(Vendor::Grok, &p),
        CompileRefusal::UnenforceableAsk {
            vendor: Vendor::Grok,
            ..
        }
    ));
    assert!(
        compile_default(Vendor::Claude, &p).is_ok(),
        "Claude states the ask natively"
    );
}

#[test]
fn codex_shell_allow_prompts_unless_the_sandbox_is_proven_kept() {
    let rules = [r(
        Capability::ShellExec,
        Effect::Allow,
        argv(&["cargo", "test"]),
    )];
    let p = pol(Posture::AcceptEdits, &rules);
    let x = ok(Vendor::Codex, &p);
    let text = file(&x, ConfigTarget::CodexRules).unwrap();
    assert!(text.contains("pattern=[\"cargo\", \"test\"], decision=\"prompt\""));
    assert!(!text.contains("decision=\"allow\""));
    let l = line_for(&x, "allow shell_exec");
    assert_eq!(l.class, ReceiptClass::StricterDowngrade);
    assert!(l.note.contains("may bypass the sandbox") && l.note.contains("unverified"));
    // With the fact (and a writable sandbox) it is a real allow.
    let f = facts(Vendor::Codex).with(ProvenFact::ExecpolicyAllowKeepsSandbox);
    let x = compile(Vendor::Codex, &f, &p).unwrap();
    assert!(
        file(&x, ConfigTarget::CodexRules)
            .unwrap()
            .contains("decision=\"allow\"")
    );
    assert_eq!(line_for(&x, "allow shell_exec").class, ReceiptClass::Exact);
    // Under -s read-only (Plan, or Ask without a workspace-write allow) an allow is never emitted.
    for posture in [Posture::Plan, Posture::Ask] {
        let ro = pol(posture, &rules);
        for facts in [facts_plain(), f.clone()] {
            let x = compile(Vendor::Codex, &facts, &ro).unwrap();
            assert!(pair(&x, "-s", "read-only"));
            assert!(file(&x, ConfigTarget::CodexRules).is_none(), "{posture:?}");
            assert_eq!(
                line_for(&x, "allow shell_exec").native,
                Vec::<String>::new()
            );
        }
    }
}

fn facts_plain() -> VendorFacts {
    VendorFacts::new(Transport::Pty)
}

#[test]
fn codex_shell_glob_tokens_must_be_plain() {
    let deny = |g: &str| {
        pol(
            Posture::AcceptEdits,
            &[r(Capability::ShellExec, Effect::Deny, sg(g))],
        )
    };
    // A quoted argument is cut away: the prefix is stricter and says so.
    let x = ok(Vendor::Codex, &deny("rm \"a b\""));
    let text = file(&x, ConfigTarget::CodexRules).unwrap();
    assert!(
        text.contains("prefix_rule(pattern=[\"rm\"], decision=\"forbidden\")"),
        "{text}"
    );
    assert!(
        !text.contains('\\'),
        "no quote may leak into a pattern element: {text}"
    );
    assert_eq!(
        line_for(&x, "deny shell_exec").class,
        ReceiptClass::StricterDowngrade
    );
    // The metacharacter ends the plain run too.
    let x = ok(Vendor::Codex, &deny("git push;x"));
    assert!(
        file(&x, ConfigTarget::CodexRules)
            .unwrap()
            .contains("pattern=[\"git\"]")
    );
    let x = ok(Vendor::Codex, &deny("git push"));
    assert!(
        file(&x, ConfigTarget::CodexRules)
            .unwrap()
            .contains("pattern=[\"git\", \"push\"]")
    );
    // An unsafe command name cannot be cut further: refuse.
    for g in ["\"rm\" x", "r$m x", "'rm' x"] {
        assert!(
            matches!(
                refusal(Vendor::Codex, &deny(g)),
                CompileRefusal::UnenforceableDeny { .. }
            ),
            "{g}"
        );
    }
    // An ask with an unsafe command name tightens the approval policy instead.
    let a = pol(
        Posture::AcceptEdits,
        &[r(Capability::ShellExec, Effect::Ask, sg("\"rm\" x"))],
    );
    let x = ok(Vendor::Codex, &a);
    assert!(pair(&x, "-a", "untrusted") && file(&x, ConfigTarget::CodexRules).is_none());
    // A glob allow is never granted.
    let al = pol(
        Posture::AcceptEdits,
        &[r(Capability::ShellExec, Effect::Allow, sg("rm \"a b\""))],
    );
    assert!(file(&ok(Vendor::Codex, &al), ConfigTarget::CodexRules).is_none());
    // No element of any emitted rule line holds a character outside the plain set when it came from a glob.
    for g in [
        "git push*",
        "git \"x\" y",
        "ls -la",
        "a/b c",
        "echo h\u{e9}llo",
    ] {
        if let Ok(x) = compile(Vendor::Codex, &facts(Vendor::Codex), &deny(g)) {
            let line = file(&x, ConfigTarget::CodexRules)
                .unwrap()
                .lines()
                .find(|l| l.starts_with("prefix_rule"))
                .unwrap()
                .to_owned();
            for t in parse_starlark_tokens(&line) {
                assert!(
                    t.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_./:=@%+,-".contains(c)),
                    "{g}: {t}"
                );
            }
        }
    }
}

#[test]
fn muse_external_restrictions_need_a_proven_confining_profile() {
    let deny = pol(
        Posture::Ask,
        &[r(Capability::FsWriteExternal, Effect::Deny, ag("/etc/**"))],
    );
    let ask = pol(
        Posture::Ask,
        &[r(Capability::FsReadExternal, Effect::Ask, None)],
    );
    for (name, p) in [("deny", &deny), ("ask", &ask)] {
        // No profiles at all.
        let bare = VendorFacts::new(Transport::Pty);
        assert!(
            compile(Vendor::Muse, &bare, p).is_err(),
            "{name}: empty facts must refuse"
        );
        // Verified profiles, but nothing proves they confine external paths.
        assert!(
            compile(Vendor::Muse, &facts(Vendor::Muse), p).is_err(),
            "{name}"
        );
        // Proven confinement without a verified profile.
        let only_fact = VendorFacts::new(Transport::Pty).with(ProvenFact::ProfileConfinesExternal);
        assert!(compile(Vendor::Muse, &only_fact, p).is_err(), "{name}");
        // Both.
        let f = facts(Vendor::Muse).with(ProvenFact::ProfileConfinesExternal);
        let plan = compile(Vendor::Muse, &f, p).unwrap();
        assert!(
            line_for(
                &plan,
                if name == "deny" {
                    "deny fs_write_external"
                } else {
                    "ask fs_read_external"
                }
            )
            .native
            .iter()
            .any(|n| n.starts_with("--permission-profile")),
            "the receipt names the profile"
        );
        // Sandbox off removes the boundary whatever the profile says.
        let mut off = p.clone();
        off.sandbox = SandboxChoice::Off;
        assert!(
            compile(Vendor::Muse, &f, &off).is_err(),
            "{name}: sandbox off"
        );
    }
    assert!(matches!(
        refusal(Vendor::Muse, &deny),
        CompileRefusal::UnenforceableDeny { .. }
    ));
    assert!(matches!(
        refusal(Vendor::Muse, &ask),
        CompileRefusal::UnenforceableAsk { .. }
    ));
    // A proven hard deny stands in for the profile.
    let hard = facts(Vendor::Muse).with(ProvenFact::HardDeny(Capability::FsWriteExternal));
    assert!(compile(Vendor::Muse, &hard, &deny).is_ok());
    // Plan with the sandbox off is a conflict, as on Codex.
    let mut plan_off = pol(Posture::Plan, &[]);
    plan_off.sandbox = SandboxChoice::Off;
    assert!(matches!(
        refusal(Vendor::Muse, &plan_off),
        CompileRefusal::SandboxConflict { .. }
    ));
}

#[test]
fn muse_filesystem_rules_preserve_proof_and_profile_precedence() {
    use Capability::{
        FsReadExternal, FsReadWorkspace, FsWriteExternal, FsWriteProtected, FsWriteWorkspace,
    };
    use Effect::{Allow, Ask, Deny};

    let on = pol(
        Posture::Ask,
        &[
            r(FsReadWorkspace, Allow, pg("src/**")),
            r(FsReadExternal, Deny, None),
            r(FsReadExternal, Allow, ag("/data/reference/**")),
            r(FsWriteWorkspace, Deny, None),
            r(FsWriteWorkspace, Allow, pg("src/**")),
            r(FsWriteExternal, Deny, ag("/data/reference/**")),
            r(FsWriteProtected, Ask, class(PathClass::Git)),
        ],
    );
    let proofs = facts(Vendor::Muse)
        .with(ProvenFact::RuntimeProven(Surface::FsRule))
        .with(ProvenFact::ProfileConfinesExternal)
        .with(ProvenFact::HardDeny(FsReadExternal))
        .with(ProvenFact::HardDeny(FsWriteWorkspace));
    let compile_fixture =
        |facts: &VendorFacts, policy: &PermissionPolicy| compile(Vendor::Muse, facts, policy);
    let plan = compile_fixture(&proofs, &on).unwrap();
    let scoped = line_for(&plan, "allow fs_read_workspace");
    assert_eq!(scoped.class, ReceiptClass::Unsupported);
    assert_ne!(
        scoped.evidence,
        line_for(&plan, "deny fs_read_external").evidence
    );
    assert!(scoped.native.is_empty());
    assert!(!scoped.note.contains("not granted"));

    let external = line_for(&plan, "deny fs_read_external");
    assert_eq!(external.class, ReceiptClass::Exact);
    assert!(external.native.is_empty());
    assert!(external.note.contains("HardDeny"));
    let workspace = line_for(&plan, "deny fs_write_workspace");
    assert_eq!(workspace.class, ReceiptClass::Exact);
    assert!(workspace.native.is_empty());
    assert!(workspace.note.contains("read-only profile"));
    let external_scoped = line_for(&plan, "deny fs_write_external");
    assert_eq!(external_scoped.class, ReceiptClass::StricterDowngrade);
    assert_eq!(external_scoped.native, ["--permission-profile ro"]);
    let protected = line_for(&plan, "ask fs_write_protected");
    assert_eq!(protected.class, ReceiptClass::StricterDowngrade);
    assert!(protected.native.is_empty());
    for requested in ["allow fs_read_external", "allow fs_write_workspace"] {
        let withdrawn = line_for(&plan, requested);
        assert_eq!(withdrawn.class, ReceiptClass::StricterDowngrade);
        assert!(withdrawn.native.is_empty());
        assert!(withdrawn.note.starts_with("withdrawn:"));
    }

    let mut off = on.clone();
    off.sandbox = SandboxChoice::Off;
    assert!(matches!(
        compile_fixture(&proofs, &off),
        Err(CompileRefusal::UnenforceableDeny { rule, reason, .. })
            if rule.starts_with("deny fs_write_external")
                && reason == "sandbox off leaves no boundary outside the workspace"
    ));
    let external_hard = proofs.clone().with(ProvenFact::HardDeny(FsWriteExternal));
    assert!(matches!(
        compile_fixture(&external_hard, &off),
        Err(CompileRefusal::UnenforceableAsk { rule, reason, .. })
            if rule.starts_with("ask fs_write_protected") && reason.contains("so the write would run")
    ));
    off.rules.retain(|rule| rule.capability != FsWriteProtected);
    let off_with_hard = compile_fixture(&external_hard, &off).unwrap();
    for requested in ["deny fs_write_workspace", "deny fs_write_external"] {
        let line = line_for(&off_with_hard, requested);
        assert_eq!(line.class, ReceiptClass::Exact);
        assert!(line.native.is_empty());
        assert!(line.note.contains("HardDeny"));
    }
    off.rules = vec![r(FsWriteExternal, Ask, None)];
    assert!(matches!(
        compile_fixture(&external_hard, &off),
        Err(CompileRefusal::UnenforceableAsk { rule, reason, .. })
            if rule.starts_with("ask fs_write_external")
                && reason == "sandbox off leaves no boundary outside the workspace"
    ));
    off.rules = vec![r(FsWriteWorkspace, Allow, None)];
    let workspace_only = compile_fixture(&proofs, &off).unwrap();
    assert_eq!(
        line_for(&workspace_only, "allow fs_write_workspace").class,
        ReceiptClass::Exact
    );

    let mut no_selected = proofs;
    no_selected
        .muse_profiles
        .retain(|profile| profile.ceiling == ProfileCeiling::Workspace);
    assert!(matches!(
        compile_fixture(&no_selected, &on),
        Err(CompileRefusal::UnenforceableDeny { rule, reason, .. })
            if rule.starts_with("deny fs_write_external")
                && reason == "no selected verified profile is proven to confine access to the workspace"
    ));
}

#[test]
fn shell_globs_have_a_bounded_star_count() {
    // The star count is bounded by the grammar.
    let nine = "*a".repeat(MAX_SHELL_GLOB_STARS + 1);
    assert!(matches!(
        invalid(Capability::ShellExec, sg(&nine)),
        PolicyError::InvalidPattern { .. }
    ));
    assert!(
        pol(
            Posture::Ask,
            &[r(
                Capability::ShellExec,
                Effect::Allow,
                sg(&"*a".repeat(MAX_SHELL_GLOB_STARS))
            )]
        )
        .normalized()
        .is_ok()
    );
}

#[test]
fn a_legacy_prefix_glob_is_not_a_shell_glob() {
    for g in ["npm:*", "git push:*", ":*"] {
        assert!(
            matches!(
                invalid(Capability::ShellExec, sg(g)),
                PolicyError::InvalidPattern { .. }
            ),
            "{g}"
        );
    }
    // `:*` that is not trailing, and an ordinary star, stay valid and emit as written.
    let p = pol(
        Posture::Ask,
        &[
            r(Capability::ShellExec, Effect::Allow, sg("npm:* run")),
            r(Capability::ShellExec, Effect::Allow, sg("npm *")),
        ],
    );
    let c = ok(Vendor::Claude, &p);
    assert_eq!(claude_list(&c, "allow"), ["Bash(npm *)", "Bash(npm:* run)"]);
    // And the argv form of the same text is an exact token, not a prefix form.
    let a = ok(
        Vendor::Claude,
        &pol(
            Posture::Ask,
            &[r(
                Capability::ShellExec,
                Effect::Allow,
                argv(&["npm:", "x"]),
            )],
        ),
    );
    assert_eq!(claude_list(&a, "allow"), ["Bash(npm: x *)", "Bash(npm: x)"]);
}

#[test]
fn unenforced_defaults_refuse_unless_acknowledged() {
    // The default policy field is `refuse`, on the wire and in code.
    let json = r#"{"schema_version":1,"posture":"ask","sandbox":"vendor-default","rules":[]}"#;
    assert_eq!(
        serde_json::from_str::<PermissionPolicy>(json)
            .unwrap()
            .unenforced_defaults,
        UnenforcedDefaults::Refuse
    );
    assert!(
        serde_json::from_str::<PermissionPolicy>(&json.replace(
            "\"rules\":[]",
            "\"unenforced_defaults\":\"yes\",\"rules\":[]"
        ))
        .is_err()
    );
    for p in Preset::ALL {
        assert_eq!(p.policy().unenforced_defaults, UnenforcedDefaults::Refuse);
    }
    // Vendors that cannot enforce the protected-path default refuse every preset that leaves
    // the sandbox writable, naming the capability.
    // (Codex without a workspace-write allow runs read-only, and Muse selects the read-only
    // profile; both block every write, so only the writable presets refuse there.)
    for (v, presets) in [
        (Vendor::Codex, vec![Preset::Workspace, Preset::WorkspaceWeb]),
        (Vendor::Muse, vec![Preset::Workspace, Preset::WorkspaceWeb]),
        (
            Vendor::Antigravity,
            vec![Preset::WorkspaceWeb, Preset::Custom],
        ),
    ] {
        for p in presets {
            match compile(v, &facts(v), &p.policy()) {
                Err(CompileRefusal::UnenforcedRequest {
                    vendor, capability, ..
                }) => {
                    assert_eq!(
                        (vendor, capability),
                        (v, Capability::FsWriteProtected),
                        "{v:?} {p:?}"
                    );
                }
                other => panic!("{v:?} {p:?}: expected UnenforcedRequest, got {other:?}"),
            }
            let plan = compile(v, &facts(v), &ack(p)).unwrap();
            assert_eq!(
                denied(&plan),
                vec![UnenforcedItem {
                    capability: Capability::FsWriteProtected,
                    vendor: v,
                    kind: Effect::Deny
                }],
                "{v:?} {p:?}"
            );
            assert_eq!(
                line_for(&plan, "deny fs_write_protected").class,
                ReceiptClass::Unsupported
            );
        }
    }
    // Claude and Grok emulate it (tool-scoped), so nothing is unenforced there.
    for v in [Vendor::Claude, Vendor::Grok] {
        for p in Preset::ALL {
            let plan = compile(v, &facts(v), &p.policy()).unwrap();
            assert!(plan.unenforced.is_empty(), "{v:?} {p:?}");
        }
    }
    // Read-only sandbox / profile blocks every write, so the read-only preset needs no acknowledgement
    // on Codex and Muse; Antigravity cannot prove it.
    for v in [Vendor::Codex, Vendor::Muse] {
        let plan = compile(v, &facts(v), &Preset::ReadOnly.policy()).unwrap();
        assert!(denied(&plan).is_empty());
        assert_eq!(
            line_for(&plan, "deny fs_write_protected").class,
            ReceiptClass::StricterDowngrade
        );
    }
    assert!(matches!(
        compile(
            Vendor::Antigravity,
            &facts(Vendor::Antigravity),
            &Preset::ReadOnly.policy()
        ),
        Err(CompileRefusal::UnenforcedRequest { .. })
            | Err(CompileRefusal::UnenforceableDeny { .. })
    ));
    // Bypass applies no defaults, so nothing is unenforced or refused.
    for v in Vendor::ALL {
        let plan = compile(
            v,
            &facts(v),
            &PermissionPolicy::new(Posture::Bypass, SandboxChoice::VendorDefault),
        )
        .unwrap();
        assert!(plan.unenforced.is_empty());
    }
    // An unenforced list is stable and deduplicated.
    let plan = compile(
        Vendor::Codex,
        &facts(Vendor::Codex),
        &ack(Preset::Workspace),
    )
    .unwrap();
    let again = compile(
        Vendor::Codex,
        &facts(Vendor::Codex),
        &ack(Preset::Workspace),
    )
    .unwrap();
    assert_eq!(plan.unenforced, again.unenforced);
}

#[test]
fn minor_review_fixes() {
    // A leading `-` is not an id.
    let mut f = facts(Vendor::Grok);
    f.sandbox_profile = Some("-strict".into());
    assert!(matches!(
        compile(Vendor::Grok, &f, &Preset::Custom.policy()),
        Err(CompileRefusal::InvalidFacts(_))
    ));
    let mut f = facts(Vendor::Muse);
    f.muse_profiles[0].id = "-ro".into();
    assert!(matches!(
        compile(Vendor::Muse, &f, &Preset::Custom.policy()),
        Err(CompileRefusal::InvalidFacts(_))
    ));
    // Codex with the sandbox off does not claim the network default is off.
    let mut off = pol(Posture::Ask, &[]);
    off.sandbox = SandboxChoice::Off;
    let x = ok(Vendor::Codex, &off);
    let l = line_for(&x, "ask network_web");
    assert_eq!(l.class, ReceiptClass::Unsupported);
    assert!(l.native.is_empty() && l.note.contains("open"), "{l:?}");
    // A runtime proof never stamps a line the vendor cannot carry.
    let f = facts(Vendor::Codex)
        .with(ProvenFact::RuntimeProven(Surface::ProtectedPath))
        .with(ProvenFact::RuntimeProven(Surface::McpRule));
    let x = compile(Vendor::Codex, &f, &ack(Preset::Workspace)).unwrap();
    for l in x
        .receipts
        .iter()
        .filter(|l| l.class == ReceiptClass::Unsupported)
    {
        assert_ne!(l.evidence, EvidenceClass::RuntimeProven, "{l:?}");
    }
    // requires_respawn follows the fields the plan sets.
    let mut f = facts(Vendor::Claude).with(ProvenFact::HotEdit(ChangeField::Posture));
    for c in [
        Capability::FsReadWorkspace,
        Capability::FsWriteWorkspace,
        Capability::NetworkWeb,
        Capability::FsWriteProtected,
    ] {
        f = f.with(ProvenFact::HotEdit(ChangeField::Rules(c)));
    }
    let calm = compile(Vendor::Claude, &f, &Preset::Workspace.policy()).unwrap();
    assert!(!calm.requires_respawn, "{:?}", calm.change_classes);
    assert!(
        compile(
            Vendor::Claude,
            &facts(Vendor::Claude),
            &Preset::Workspace.policy()
        )
        .unwrap()
        .requires_respawn
    );
    // Antigravity `ask` sets no native posture: the posture alone does not force a respawn.
    let a = ok(Vendor::Antigravity, &pol(Posture::Ask, &[]));
    assert!(
        !a.requires_respawn
            || a.receipts.iter().any(|l| l.subject
                == ReceiptSubject::Capability(Capability::FsReadExternal)
                && !l.native.is_empty())
    );
    // Bare workspace globs are anchored, so gitignore any-depth reading cannot widen an allow.
    let c = ok(
        Vendor::Claude,
        &pol(
            Posture::Ask,
            &[
                r(Capability::FsReadWorkspace, Effect::Allow, pg("*.rs")),
                r(Capability::FsWriteWorkspace, Effect::Allow, pg("Makefile")),
            ],
        ),
    );
    assert_eq!(
        claude_list(&c, "allow"),
        ["Edit(./Makefile)", "Read(./*.rs)"]
    );
    // Parentheses cannot enter a path glob.
    for g in ["a(b)", "a)", "(a"] {
        assert!(
            matches!(
                invalid(Capability::FsReadWorkspace, pg(g)),
                PolicyError::InvalidPattern { .. }
            ),
            "{g}"
        );
        assert!(
            matches!(
                invalid(Capability::FsReadExternal, ag(&format!("/{g}"))),
                PolicyError::InvalidPattern { .. }
            ),
            "{g}"
        );
    }
    // Muse proxy-only says the proxy's allowlist governs.
    let m = ok(
        Vendor::Muse,
        &pol(
            Posture::Ask,
            &[r(
                Capability::NetworkWeb,
                Effect::Allow,
                dom("a.example.com"),
            )],
        ),
    );
    assert!(line_for(&m, "allow network_web").note.contains("broader"));
}

// ---------------------------------------------------------------- second review fixes

fn default_class_lines(plan: &CompiledPlan) -> Vec<String> {
    plan.receipts
        .iter()
        .filter(|l| {
            l.origin == Origin::Default
                && l.subject == ReceiptSubject::Capability(Capability::FsWriteProtected)
        })
        .map(|l| l.requested.clone())
        .collect()
}

/// The exact reported input: an allow of one protected class, nothing else restricting writes.
fn protected_allow_policy(v: Vendor, mode: UnenforcedDefaults) -> PermissionPolicy {
    let mut rules = vec![r(
        Capability::FsWriteProtected,
        Effect::Allow,
        class(PathClass::Git),
    )];
    if v == Vendor::Muse {
        // Muse needs a workspace-write allow to select the writable profile.
        rules.push(r(Capability::FsWriteWorkspace, Effect::Allow, None));
    }
    let posture = if v == Vendor::Codex {
        Posture::AcceptEdits
    } else {
        Posture::Ask
    };
    let mut p = PermissionPolicy::new(posture, SandboxChoice::VendorDefault);
    p.rules = rules;
    p.unenforced_defaults = mode;
    p
}

#[test]
fn a_class_allow_never_silences_the_unenforced_check_of_the_other_classes() {
    for v in [Vendor::Codex, Vendor::Muse, Vendor::Antigravity] {
        // Without the allow the plan is refused; with the allow it still is.
        let refused = compile(
            v,
            &facts(v),
            &protected_allow_policy(v, UnenforcedDefaults::Refuse),
        );
        assert!(
            matches!(
                refused,
                Err(CompileRefusal::UnenforcedRequest {
                    capability: Capability::FsWriteProtected,
                    ..
                })
            ),
            "{v:?}: {refused:?}"
        );
        // Acknowledged: settings and tool-config are listed and receipted; git is not.
        let plan = compile(
            v,
            &facts(v),
            &protected_allow_policy(v, UnenforcedDefaults::Acknowledge),
        )
        .unwrap();
        assert_eq!(
            denied(&plan),
            vec![UnenforcedItem {
                capability: Capability::FsWriteProtected,
                vendor: v,
                kind: Effect::Deny
            }],
            "{v:?}"
        );
        let lines = default_class_lines(&plan);
        assert_eq!(
            lines,
            [
                "deny fs_write_protected class:settings (canonical default)",
                "deny fs_write_protected class:tool-config (canonical default)"
            ],
            "{v:?}"
        );
        for l in plan
            .receipts
            .iter()
            .filter(|l| l.origin == Origin::Default && l.effect == Some(Effect::Deny))
        {
            assert_eq!(l.class, ReceiptClass::Unsupported, "{v:?}");
        }
        // The allow itself is not granted on these vendors.
        assert_eq!(
            line_for(&plan, "allow fs_write_protected").native,
            Vec::<String>::new(),
            "{v:?}"
        );
    }
    // Every class named by a rule: nothing is left to default, so nothing is flagged.
    let mut all = pol(Posture::Ask, &[]);
    for c in PathClass::ALL {
        all.rules
            .push(r(Capability::FsWriteProtected, Effect::Allow, class(c)));
    }
    all.unenforced_defaults = UnenforcedDefaults::Refuse;
    let plan = compile(Vendor::Antigravity, &facts(Vendor::Antigravity), &all).unwrap();
    assert!(denied(&plan).is_empty() && default_class_lines(&plan).is_empty());
    // A restricting rule on Codex forces the read-only sandbox, which covers the other classes.
    let mut deny = pol(
        Posture::AcceptEdits,
        &[r(
            Capability::FsWriteProtected,
            Effect::Deny,
            class(PathClass::Git),
        )],
    );
    deny.unenforced_defaults = UnenforcedDefaults::Refuse;
    let plan = compile(Vendor::Codex, &facts(Vendor::Codex), &deny).unwrap();
    assert!(denied(&plan).is_empty());
    assert!(
        default_class_lines(&plan)
            .iter()
            .all(|l| !l.contains("git"))
    );
    // Claude and Grok keep covering each class themselves.
    for v in [Vendor::Claude, Vendor::Grok] {
        let plan = compile(
            v,
            &facts(v),
            &protected_allow_policy(v, UnenforcedDefaults::Refuse),
        )
        .unwrap();
        assert_eq!(default_class_lines(&plan).len(), 2, "{v:?}");
    }
}

#[test]
fn grok_ask_withdraws_external_allows_that_could_cover_it() {
    // The workspace may live under /home/u: the external allow could cover `src/**`.
    let p = pol(
        Posture::Ask,
        &[
            r(Capability::FsWriteWorkspace, Effect::Ask, pg("src/**")),
            r(Capability::FsWriteExternal, Effect::Allow, ag("/home/u/**")),
        ],
    );
    let g = ok(Vendor::Grok, &p);
    assert!(!has_arg(&g, "--allow"), "{:?}", g.launch_args);
    assert!(
        line_for(&g, "allow fs_write_external")
            .note
            .contains("withdrawn")
    );
    // A launch root grants write too, so it is not emitted either.
    let both = pol(
        Posture::Ask,
        &[
            r(Capability::FsWriteWorkspace, Effect::Ask, pg("src/**")),
            r(Capability::FsReadExternal, Effect::Allow, ag("/home/u/**")),
            r(Capability::FsWriteExternal, Effect::Allow, ag("/home/u/**")),
        ],
    );
    let g = ok(Vendor::Grok, &both);
    assert!(!has_arg(&g, "--add-dir"), "{:?}", g.launch_args);
    assert!(
        !g.launch_args
            .iter()
            .any(|a| a.starts_with("Edit(//") || a.starts_with("Write(//")),
        "no external write allow may stay: {:?}",
        g.launch_args
    );
    // Without any ask the same allows stand.
    let free = pol(
        Posture::Ask,
        &[
            r(Capability::FsReadExternal, Effect::Allow, ag("/home/u/**")),
            r(Capability::FsWriteExternal, Effect::Allow, ag("/home/u/**")),
        ],
    );
    assert!(pair(&ok(Vendor::Grok, &free), "--add-dir", "/home/u"));
    // The other direction: an ask on an external write withdraws the workspace allows.
    let rev = pol(
        Posture::Ask,
        &[
            r(Capability::FsWriteExternal, Effect::Ask, ag("/home/u/**")),
            r(Capability::FsWriteWorkspace, Effect::Allow, None),
        ],
    );
    assert!(!has_arg(&ok(Vendor::Grok, &rev), "--allow"));
    // Reads: an external read ask withdraws the workspace read allow too.
    let reads = pol(
        Posture::Ask,
        &[
            r(Capability::FsReadExternal, Effect::Ask, ag("/home/u/**")),
            r(Capability::FsReadWorkspace, Effect::Allow, None),
            r(Capability::FsReadExternal, Effect::Allow, ag("/opt/x/**")),
        ],
    );
    let g = ok(Vendor::Grok, &reads);
    assert!(!has_arg(&g, "--allow"), "{:?}", g.launch_args);
    // Shell and network asks do not reach the filesystem capabilities.
    let shell = pol(
        Posture::Ask,
        &[
            r(Capability::ShellExec, Effect::Ask, argv(&["git", "push"])),
            r(Capability::FsWriteExternal, Effect::Allow, ag("/home/u/**")),
        ],
    );
    assert!(pair(
        &ok(Vendor::Grok, &shell),
        "--allow",
        "Edit(//home/u/**)"
    ));
    // Claude states the ask natively and keeps the allow.
    let c = ok(Vendor::Claude, &p);
    assert_eq!(claude_list(&c, "allow"), ["Edit(//home/u/**)"]);
}

#[test]
fn ungated_ask_defaults_are_listed_and_never_refuse() {
    // Refuse policy: the plan still compiles, and the ask defaults are listed as `ask` entries.
    let plan = compile(
        Vendor::Codex,
        &facts(Vendor::Codex),
        &Preset::Custom.policy(),
    )
    .unwrap();
    let asks: Vec<_> = plan
        .unenforced
        .iter()
        .filter(|u| u.kind == Effect::Ask)
        .map(|u| u.capability)
        .collect();
    assert!(
        asks.contains(&Capability::FsReadWorkspace) && asks.contains(&Capability::McpToolCall),
        "{asks:?}"
    );
    assert!(plan.unenforced.iter().all(|u| u.vendor == Vendor::Codex));
    // Claude gates every ask default.
    assert!(
        ok(Vendor::Claude, &Preset::Custom.policy())
            .unenforced
            .is_empty()
    );
    // An older plan without the field still reads, and an entry without `kind` is a deny.
    let mut v: serde_json::Value = serde_json::to_value(&plan).unwrap();
    v.as_object_mut().unwrap().remove("unenforced");
    let old: CompiledPlan = serde_json::from_value(v).unwrap();
    assert!(old.unenforced.is_empty());
    let item: UnenforcedItem =
        serde_json::from_str(r#"{"capability":"fs_write_protected","vendor":"codex"}"#).unwrap();
    assert_eq!(item.kind, Effect::Deny);
}

// ---------------------------------------------------------------- review round: ask and boundary gaps

fn muse_arg_pair(plan: &CompiledPlan, k: &str) -> Option<String> {
    plan.launch_args
        .windows(2)
        .find(|w| w[0] == k)
        .map(|w| w[1].clone())
}

#[test]
fn a_shell_ask_tightens_the_muse_approval_mode() {
    let rule = r(Capability::ShellExec, Effect::Ask, argv(&["git", "push"]));
    // `auto` refuses an ask rule outright, so accept-edits is the posture that reaches here.
    {
        let posture = Posture::AcceptEdits;
        let x = ok(Vendor::Muse, &pol(posture, std::slice::from_ref(&rule)));
        assert_eq!(
            muse_arg_pair(&x, "--approval-mode").as_deref(),
            Some("untrusted"),
            "{posture:?}: on-request would run the ask without a prompt"
        );
        assert!(!pair(&x, "--approval-mode", "on-request"));
        let l = line_for(&x, "ask shell_exec");
        assert_eq!(l.class, ReceiptClass::StricterDowngrade);
        assert!(l.native.iter().any(|n| n.contains("untrusted")), "{l:?}");
        let p = x
            .receipts
            .iter()
            .find(|l| l.subject == ReceiptSubject::Posture && l.requested.starts_with("posture"))
            .unwrap();
        assert_eq!(p.class, ReceiptClass::StricterDowngrade);
        assert!(p.native.iter().any(|n| n == "untrusted"), "{p:?}");
    }
    // Without a shell ask, accept-edits keeps on-request.
    let x = ok(Vendor::Muse, &pol(Posture::AcceptEdits, &[]));
    assert!(pair(&x, "--approval-mode", "on-request"));
    // The ask posture is already the strictest mode.
    let x = ok(Vendor::Muse, &pol(Posture::Ask, &[rule]));
    assert!(pair(&x, "--approval-mode", "untrusted"));
}

#[test]
fn an_mcp_ask_is_refused_where_the_vendor_does_not_gate_mcp() {
    let rule = r(Capability::McpToolCall, Effect::Ask, mcp("srv", None));
    for v in [Vendor::Codex, Vendor::Muse] {
        for posture in [Posture::Ask, Posture::AcceptEdits] {
            assert!(
                matches!(
                    refusal(v, &pol(posture, std::slice::from_ref(&rule))),
                    CompileRefusal::UnenforceableAsk { .. }
                ),
                "{v:?} {posture:?}: an MCP ask would run without a prompt"
            );
        }
    }
}

#[test]
fn muse_sandbox_off_removes_the_read_only_profile_boundary() {
    let off = |rules: &[Rule]| {
        let mut p = pol(Posture::Ask, rules);
        p.sandbox = SandboxChoice::Off;
        p
    };
    let f = facts(Vendor::Muse);
    for (cap, pat) in [
        (Capability::FsWriteWorkspace, None),
        (Capability::FsWriteWorkspace, pg("src/**")),
        (Capability::FsWriteProtected, class(PathClass::Git)),
        (Capability::FsWriteProtected, None),
    ] {
        let d = compile(Vendor::Muse, &f, &off(&[r(cap, Effect::Deny, pat.clone())]));
        assert!(
            matches!(d, Err(CompileRefusal::UnenforceableDeny { .. })),
            "{cap:?} {pat:?} deny with sandbox off: {d:?}"
        );
        let a = compile(Vendor::Muse, &f, &off(&[r(cap, Effect::Ask, pat.clone())]));
        assert!(
            matches!(a, Err(CompileRefusal::UnenforceableAsk { .. })),
            "{cap:?} {pat:?} ask with sandbox off: {a:?}"
        );
    }
    // The same deny with the sandbox on still compiles Exact.
    let on = compile(
        Vendor::Muse,
        &f,
        &pol(
            Posture::Ask,
            &[r(Capability::FsWriteWorkspace, Effect::Deny, None)],
        ),
    )
    .unwrap();
    assert_eq!(
        line_for(&on, "deny fs_write_workspace").class,
        ReceiptClass::Exact
    );
    // A proven hard deny still carries it.
    let hard = f
        .clone()
        .with(ProvenFact::HardDeny(Capability::FsWriteWorkspace));
    let x = compile(
        Vendor::Muse,
        &hard,
        &off(&[r(Capability::FsWriteWorkspace, Effect::Deny, None)]),
    )
    .unwrap();
    assert_eq!(
        line_for(&x, "deny fs_write_workspace").class,
        ReceiptClass::Exact
    );
    // The protected-path default is no longer credited to the profile: it is unenforced.
    let rules = [r(Capability::FsReadWorkspace, Effect::Allow, None)];
    let mut p = off(&rules);
    assert!(matches!(
        compile(Vendor::Muse, &f, &{
            p.unenforced_defaults = UnenforcedDefaults::Refuse;
            p.clone()
        }),
        Err(CompileRefusal::UnenforcedRequest { .. })
    ));
    p.unenforced_defaults = UnenforcedDefaults::Acknowledge;
    let x = compile(Vendor::Muse, &f, &p).unwrap();
    let l = line_for(&x, "deny fs_write_protected");
    assert_eq!(l.class, ReceiptClass::Unsupported, "{l:?}");
    assert!(
        x.unenforced
            .iter()
            .any(|u| u.capability == Capability::FsWriteProtected && u.kind == Effect::Deny)
    );
    // A partial protected-path rule leaves the other classes at the unenforced default.
    let part = [r(
        Capability::FsWriteProtected,
        Effect::Allow,
        class(PathClass::Git),
    )];
    let mut p = off(&part);
    p.unenforced_defaults = UnenforcedDefaults::Acknowledge;
    let x = compile(Vendor::Muse, &f, &p).unwrap();
    assert!(
        x.receipts
            .iter()
            .filter(|l| l.origin == Origin::Default && l.requested.contains("fs_write_protected"))
            .all(|l| l.class == ReceiptClass::Unsupported)
    );
}

#[test]
fn codex_excludes_the_default_tmp_writes_when_external_writes_are_restricted() {
    let sandbox_table = |x: &CompiledPlan| {
        file(x, ConfigTarget::CodexConfig)
            .unwrap_or_default()
            .to_owned()
    };
    for eff in [Effect::Deny, Effect::Ask] {
        for pat in [None, ag("/tmp/**")] {
            // Workspace-write: a workspace allow with no write restriction selects it.
            let rules = [
                r(Capability::FsWriteWorkspace, Effect::Allow, None),
                r(Capability::FsWriteExternal, eff, pat.clone()),
            ];
            let x = ok(Vendor::Codex, &pol(Posture::Ask, &rules));
            assert!(pair(&x, "-s", "workspace-write"), "{eff:?} {pat:?}");
            let t = sandbox_table(&x);
            assert!(t.contains("exclude_slash_tmp = true"), "{t}");
            assert!(t.contains("exclude_tmpdir_env_var = true"), "{t}");
            let l = x
                .receipts
                .iter()
                .find(|l| {
                    l.origin == Origin::Rule
                        && l.effect == Some(eff)
                        && l.requested.contains("fs_write_external")
                })
                .unwrap();
            assert!(
                l.native.iter().any(|n| n.contains("exclude_slash_tmp"))
                    && l.native
                        .iter()
                        .any(|n| n.contains("exclude_tmpdir_env_var")),
                "{l:?}"
            );
        }
    }
    // No external write restriction: the sandbox table is unchanged.
    let x = ok(
        Vendor::Codex,
        &pol(
            Posture::AcceptEdits,
            &[r(Capability::FsWriteWorkspace, Effect::Allow, None)],
        ),
    );
    let t = sandbox_table(&x);
    assert!(
        t.contains("[sandbox_workspace_write]") && !t.contains("exclude_"),
        "{t}"
    );
    // Read-only already blocks /tmp: nothing to exclude.
    let x = ok(
        Vendor::Codex,
        &pol(
            Posture::Ask,
            &[r(Capability::FsWriteExternal, Effect::Deny, None)],
        ),
    );
    assert!(!sandbox_table(&x).contains("exclude_"));
}

#[test]
fn a_scoped_network_allow_under_sandbox_off_is_reported_unenforced() {
    let scoped = r(Capability::NetworkWeb, Effect::Allow, dom("example.com"));
    for v in [Vendor::Muse, Vendor::Codex] {
        let mut p = pol(Posture::Ask, std::slice::from_ref(&scoped));
        p.sandbox = SandboxChoice::Off;
        let x = ok(v, &p);
        let allow = x
            .receipts
            .iter()
            .filter(|l| l.origin == Origin::Rule && l.requested.starts_with("allow network_web"))
            .collect::<Vec<_>>();
        assert!(!allow.is_empty());
        assert!(
            allow.iter().all(|l| l.class == ReceiptClass::Unsupported),
            "{v:?}: {allow:?}"
        );
        // Nothing is receipted as native that the plan does not emit.
        assert!(!has_arg(&x, "--sandbox-network"));
        for l in x
            .receipts
            .iter()
            .filter(|l| l.requested.contains("network_web"))
        {
            assert!(
                l.native.iter().all(|n| !n.contains("sandbox-network")),
                "{v:?}: {l:?}"
            );
        }
        assert!(
            x.unenforced
                .iter()
                .any(|u| u.capability == Capability::NetworkWeb && u.kind == Effect::Ask),
            "{v:?}: {:?}",
            x.unenforced
        );
    }
    // An all-domain allow under sandbox off lists no flag it does not emit.
    let mut p = pol(
        Posture::Ask,
        &[r(Capability::NetworkWeb, Effect::Allow, None)],
    );
    p.sandbox = SandboxChoice::Off;
    let x = ok(Vendor::Muse, &p);
    assert!(!has_arg(&x, "--sandbox-network"));
    assert!(
        x.receipts
            .iter()
            .filter(|l| l.requested.contains("network_web"))
            .all(|l| l.native.is_empty())
    );
    // With the sandbox on, Muse still emits and receipts the flag.
    let x = ok(Vendor::Muse, &pol(Posture::Ask, &[scoped]));
    assert!(pair(&x, "--sandbox-network", "proxy-only"));
    // Muse without rules and the sandbox off does not call the open network enforced.
    let mut p = pol(Posture::Ask, &[]);
    p.sandbox = SandboxChoice::Off;
    let x = ok(Vendor::Muse, &p);
    assert_eq!(
        line_for(&x, "ask network_web").class,
        ReceiptClass::Unsupported
    );
}

#[test]
fn antigravity_does_not_claim_an_unemitted_posture_or_sandbox_off() {
    let x = ok(Vendor::Antigravity, &pol(Posture::Ask, &[]));
    assert!(x.launch_args.iter().all(|a| a != "--mode"));
    let p = x
        .receipts
        .iter()
        .find(|l| l.subject == ReceiptSubject::Posture && l.requested.starts_with("posture"))
        .unwrap();
    assert_eq!(p.class, ReceiptClass::Unsupported, "{p:?}");
    let mut off = pol(Posture::AcceptEdits, &[]);
    off.sandbox = SandboxChoice::Off;
    let x = ok(Vendor::Antigravity, &off);
    let s = x
        .receipts
        .iter()
        .find(|l| l.subject == ReceiptSubject::Sandbox)
        .unwrap();
    assert_eq!(s.class, ReceiptClass::Unsupported, "{s:?}");
    assert!(s.native.is_empty());
    // A posture the vendor does emit stays exact.
    let p = x
        .receipts
        .iter()
        .find(|l| l.subject == ReceiptSubject::Posture && l.requested.starts_with("posture"))
        .unwrap();
    assert_eq!(p.class, ReceiptClass::Exact);
    // The default sandbox is a vendor default: unchanged.
    let x = ok(Vendor::Antigravity, &pol(Posture::AcceptEdits, &[]));
    let s = x
        .receipts
        .iter()
        .find(|l| l.subject == ReceiptSubject::Sandbox)
        .unwrap();
    assert_eq!(s.class, ReceiptClass::Exact);
}

/// `compile_axes` with the vendor-default sandbox is `compile_posture`; with the sandbox off it
/// compiles the sandbox axis alone, never a capability rule file.
#[test]
fn compile_axes_is_compile_posture_with_a_sandbox_choice() {
    let pty = VendorFacts::new(Transport::Pty);
    for vendor in Vendor::ALL {
        for posture in [Posture::Auto, Posture::Bypass] {
            let auto = vendor.default_auto_approval();
            assert_eq!(
                compile_axes(vendor, &pty, posture, SandboxChoice::VendorDefault, auto),
                compile_posture(vendor, &pty, posture, auto),
                "{vendor:?} {posture:?}"
            );
        }
        let off = compile_axes(
            vendor,
            &pty,
            Posture::Bypass,
            SandboxChoice::Off,
            vendor.default_auto_approval(),
        )
        .unwrap_or_else(|e| panic!("{vendor:?}: {e}"));
        assert!(
            off.receipts.iter().all(|line| line.origin == Origin::Axis),
            "{vendor:?}"
        );
    }
}

#[test]
fn compile_posture_compiles_axes_only_and_refuses_unenforceable_launch_postures() {
    assert_eq!(Posture::default(), Posture::Auto);
    for (p, wire) in [
        (Posture::Ask, "ask"),
        (Posture::AcceptEdits, "accept-edits"),
        (Posture::Auto, "auto"),
        (Posture::Plan, "plan"),
        (Posture::Bypass, "bypass"),
    ] {
        assert_eq!(p.as_str(), wire);
        assert_eq!(p.to_string(), wire);
        assert_eq!(wire.parse::<Posture>().unwrap(), p);
        assert_eq!(
            format!("  {}  ", wire.to_uppercase())
                .parse::<Posture>()
                .unwrap(),
            p
        );
    }
    assert!("yolo".parse::<Posture>().is_err());

    let pty = VendorFacts::new(Transport::Pty);
    for (vendor, posture, want_args) in [
        (
            Vendor::Claude,
            Posture::Ask,
            vec!["--permission-mode", "manual"],
        ),
        (
            Vendor::Claude,
            Posture::AcceptEdits,
            vec!["--permission-mode", "acceptEdits"],
        ),
        (
            Vendor::Claude,
            Posture::Auto,
            vec!["--permission-mode", "auto"],
        ),
        (
            Vendor::Claude,
            Posture::Plan,
            vec!["--permission-mode", "plan"],
        ),
        (
            Vendor::Claude,
            Posture::Bypass,
            vec![
                "--permission-mode",
                "bypassPermissions",
                "--allow-dangerously-skip-permissions",
            ],
        ),
        (
            Vendor::Codex,
            Posture::AcceptEdits,
            vec!["-a", "on-request", "-s", "workspace-write"],
        ),
        (Vendor::Codex, Posture::Auto, vec!["--approve-for-me"]),
        (
            Vendor::Codex,
            Posture::Plan,
            vec!["-a", "on-request", "-s", "read-only"],
        ),
        (
            Vendor::Codex,
            Posture::Bypass,
            vec!["-a", "never", "-s", "workspace-write"],
        ),
        (
            Vendor::Muse,
            Posture::Ask,
            vec!["--approval-mode", "untrusted", "--approval-judge", "off"],
        ),
        (
            Vendor::Muse,
            Posture::AcceptEdits,
            vec!["--approval-mode", "on-request", "--approval-judge", "off"],
        ),
        (
            Vendor::Muse,
            Posture::Auto,
            vec!["--approval-mode", "on-request", "--approval-judge", "on"],
        ),
        (Vendor::Muse, Posture::Bypass, vec!["--disable-approval"]),
        (
            Vendor::Grok,
            Posture::Ask,
            vec!["--permission-mode", "default"],
        ),
        (
            Vendor::Grok,
            Posture::AcceptEdits,
            vec!["--permission-mode", "acceptEdits"],
        ),
        (
            Vendor::Grok,
            Posture::Auto,
            vec!["--permission-mode", "auto"],
        ),
        (
            Vendor::Grok,
            Posture::Plan,
            vec!["--permission-mode", "plan"],
        ),
        (
            Vendor::Grok,
            Posture::Bypass,
            vec!["--permission-mode", "bypassPermissions"],
        ),
        (
            Vendor::Antigravity,
            Posture::AcceptEdits,
            vec!["--mode", "accept-edits"],
        ),
        (Vendor::Antigravity, Posture::Auto, vec!["--mode", "auto"]),
        (Vendor::Antigravity, Posture::Plan, vec!["--mode", "plan"]),
        (
            Vendor::Antigravity,
            Posture::Bypass,
            vec!["--dangerously-skip-permissions"],
        ),
    ] {
        let plan = compile_posture(vendor, &pty, posture, vendor.default_auto_approval())
            .expect("supported launch posture");
        assert_eq!(plan.launch_args, want_args, "{vendor:?} {posture:?}");
        assert!(plan.config_files.is_empty(), "{vendor:?} {posture:?}");
        assert!(!plan.receipts.is_empty(), "{vendor:?} {posture:?}");
    }

    for (vendor, posture) in [
        (Vendor::Codex, Posture::Ask),
        (Vendor::Antigravity, Posture::Ask),
        (Vendor::Muse, Posture::Plan),
    ] {
        assert!(
            matches!(
                compile_posture(vendor, &pty, posture, vendor.default_auto_approval()),
                Err(CompileRefusal::PostureNotEnforceable { .. })
            ),
            "{vendor:?} {posture:?} must be refused"
        );
    }

    // Per-vendor auto_approval capability truth, receipts, and Codex clap conflicts_with guard.
    assert_eq!(
        Vendor::Codex.supported_auto_approvals(),
        &[AutoApproval::VendorReviewer, AutoApproval::AskHuman]
    );
    assert_eq!(
        Vendor::Muse.supported_auto_approvals(),
        &[AutoApproval::VendorReviewer, AutoApproval::AskHuman]
    );
    assert_eq!(
        Vendor::Codex.default_auto_approval(),
        AutoApproval::VendorReviewer
    );
    assert_eq!(
        Vendor::Muse.default_auto_approval(),
        AutoApproval::VendorReviewer
    );
    assert!(Vendor::Codex.is_auto_approval_configurable());
    assert!(Vendor::Muse.is_auto_approval_configurable());

    for native_vendor in [Vendor::Claude, Vendor::Grok, Vendor::Antigravity] {
        assert_eq!(
            native_vendor.supported_auto_approvals(),
            &[AutoApproval::Native]
        );
        assert_eq!(native_vendor.default_auto_approval(), AutoApproval::Native);
        assert!(!native_vendor.is_auto_approval_configurable());
        for bad in [AutoApproval::VendorReviewer, AutoApproval::AskHuman] {
            assert!(matches!(
                compile_posture(native_vendor, &pty, Posture::Auto, bad),
                Err(CompileRefusal::AutoApprovalNotSupported { .. })
            ));
        }
    }

    for reviewer_vendor in [Vendor::Codex, Vendor::Muse] {
        assert!(matches!(
            compile_posture(reviewer_vendor, &pty, Posture::Auto, AutoApproval::Native),
            Err(CompileRefusal::AutoApprovalNotSupported { .. })
        ));
    }

    // Codex vendor-reviewer: emits `--approve-for-me` alone, never `-a` or `-s` (clap conflicts_with),
    // and records Exact receipts with no StricterDowngrade.
    let codex_reviewer = compile_posture(
        Vendor::Codex,
        &pty,
        Posture::Auto,
        AutoApproval::VendorReviewer,
    )
    .unwrap();
    assert_eq!(codex_reviewer.launch_args, vec!["--approve-for-me"]);
    for forbidden in ["-a", "--ask-for-approval", "-s", "--sandbox"] {
        assert!(
            !codex_reviewer.launch_args.iter().any(|a| a == forbidden),
            "Codex vendor-reviewer argv must never include {forbidden}: {:?}",
            codex_reviewer.launch_args
        );
    }
    assert!(
        codex_reviewer
            .receipts
            .iter()
            .all(|r| r.class == ReceiptClass::Exact),
        "Codex vendor-reviewer receipts must be Exact: {:?}",
        codex_reviewer.receipts
    );
    assert!(
        line_for(&codex_reviewer, "posture")
            .requested
            .contains("vendor-reviewer")
    );

    // Codex ask-human pins the user reviewer and records the stricter posture.
    let codex_human =
        compile_posture(Vendor::Codex, &pty, Posture::Auto, AutoApproval::AskHuman).unwrap();
    assert_eq!(
        codex_human.launch_args,
        vec![
            "-a",
            "on-request",
            "-s",
            "workspace-write",
            "-c",
            r#"approvals_reviewer="user""#,
        ]
    );
    assert_eq!(
        line_for(&codex_human, "posture").class,
        ReceiptClass::StricterDowngrade
    );
    assert!(
        line_for(&codex_human, "posture")
            .requested
            .contains("ask-human")
    );
    let reviewer = line_for(&codex_human, "approval reviewer");
    assert_eq!(reviewer.subject, ReceiptSubject::ApprovalReviewer);
    assert_eq!(reviewer.class, ReceiptClass::Exact);

    // Muse vendor-reviewer vs ask-human.
    let muse_reviewer = compile_posture(
        Vendor::Muse,
        &pty,
        Posture::Auto,
        AutoApproval::VendorReviewer,
    )
    .unwrap();
    assert_eq!(
        muse_reviewer.launch_args,
        vec!["--approval-mode", "on-request", "--approval-judge", "on"]
    );
    assert_eq!(
        line_for(&muse_reviewer, "posture").class,
        ReceiptClass::Exact
    );
    assert!(
        line_for(&muse_reviewer, "posture")
            .requested
            .contains("vendor-reviewer")
    );

    let muse_human =
        compile_posture(Vendor::Muse, &pty, Posture::Auto, AutoApproval::AskHuman).unwrap();
    assert_eq!(
        muse_human.launch_args,
        vec!["--approval-mode", "on-request", "--approval-judge", "off"]
    );
    assert_eq!(
        line_for(&muse_human, "posture").class,
        ReceiptClass::StricterDowngrade
    );
    assert!(
        line_for(&muse_human, "posture")
            .requested
            .contains("ask-human")
    );
}

#[test]
fn codex_vendor_review_cannot_reopen_a_sandbox_tightened_by_rules() {
    let mut policy = pol(
        Posture::Auto,
        &[r(Capability::FsWriteWorkspace, Effect::Deny, None)],
    );
    policy.auto_approval = Some(AutoApproval::VendorReviewer);
    let plan = ok(Vendor::Codex, &policy);

    assert_eq!(plan.launch_args, ["-a", "on-request", "-s", "read-only"]);
    let posture = line_for(&plan, "posture");
    assert_eq!(posture.class, ReceiptClass::StricterDowngrade);
    assert_eq!(posture.native, ["-a", "on-request"]);
    assert!(posture.note.contains("to preserve -s read-only"));
}
