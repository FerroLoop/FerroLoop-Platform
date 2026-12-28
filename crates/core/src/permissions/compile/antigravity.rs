//! Compile Antigravity startup modes and the session-only external access setting.
//! The current renderer does not lower canonical rules to native permission lists.

use super::{Cx, surface_of};
use crate::permissions::facts::{ProvenFact, Surface};
use crate::permissions::plan::{CompileRefusal, Origin, ReceiptClass, ReceiptSubject};
use crate::permissions::policy::{Capability, Effect, Posture};
use ferrohost_antigravity_permission_syntax::{
    ACCEPT_EDITS_ARGS, AUTO_ARGS, BYPASS_ARGS, PLAN_ARGS, settings_args,
};

pub(super) fn compile(cx: &mut Cx) -> Result<(), CompileRefusal> {
    let vendor = cx.vendor;
    let posture = cx.policy.posture;
    let bypass = posture == Posture::Bypass;

    let (args, note, posture_class): (&[&str], &str, ReceiptClass) = match posture {
        Posture::Ask if cx.axes_only => {
            return Err(CompileRefusal::PostureNotEnforceable {
                vendor,
                posture,
                reason: "no explicit ask mode exists on the Antigravity CLI".into(),
            });
        }
        Posture::Ask => (
            &[],
            "no flag: no explicit ask mode exists, so the vendor's default mode governs and is not pinned by this plan",
            ReceiptClass::Unsupported,
        ),
        Posture::AcceptEdits => (
            ACCEPT_EDITS_ARGS,
            "requests Accept Edits at startup; native settings and rules can change tool behavior",
            ReceiptClass::Exact,
        ),
        Posture::Auto => (
            AUTO_ARGS,
            "requests Auto at startup; the account, terminal sandbox and native settings determine availability and behavior",
            ReceiptClass::Exact,
        ),
        Posture::Plan => (
            PLAN_ARGS,
            "requests Plan at startup; this is a working mode and carries no read-only guarantee",
            ReceiptClass::Exact,
        ),
        Posture::Bypass => (BYPASS_ARGS, "bypass; restart required", ReceiptClass::Exact),
    };
    let args: Vec<_> = args.iter().copied().map(str::to_owned).collect();
    cx.args.extend(args.iter().cloned());
    let posture_requested = if posture == Posture::Auto {
        format!("posture Auto (auto_approval={})", cx.auto_approval.as_str())
    } else {
        format!("posture {posture:?}")
    };
    cx.push(
        ReceiptSubject::Posture,
        Origin::Axis,
        None,
        posture_requested,
        args,
        posture_class,
        Surface::Posture,
        note,
    );
    let sandbox_off = cx.policy.sandbox == crate::permissions::policy::SandboxChoice::Off;
    cx.push(
        ReceiptSubject::Sandbox,
        Origin::Axis,
        None,
        format!("sandbox {}", if sandbox_off { "off" } else { "vendor-default" }),
        vec![],
        if sandbox_off {
            ReceiptClass::Unsupported
        } else {
            ReceiptClass::Exact
        },
        Surface::Sandbox,
        if sandbox_off {
            "no sandbox-off flag exists: nothing is emitted and terminal restrictions stay as the vendor ships them"
        } else {
            "no --sandbox flag is compiled; terminal restrictions stay as the vendor ships them"
        },
    );
    cx.push(
        ReceiptSubject::Posture,
        Origin::Axis,
        None,
        "artifactReviewPolicy".to_owned(),
        vec![],
        ReceiptClass::Unsupported,
        Surface::Posture,
        "a vendor-local review posture with no canonical counterpart: left unmanaged",
    );
    if cx.axes_only {
        return Ok(());
    }

    let mut non_ws = None;
    const DEFAULT_NOTE: &str =
        "canonical default is not pinned by this plan; native mode and settings govern";
    const PROTECTED_DEFAULT_NOTE: &str =
        "no qualified protected-path rule is emitted; the default is not enforced";

    for cap in Capability::ALL {
        let rules = cx.rules(cap);
        let surface = surface_of(cap);
        let sub = ReceiptSubject::Capability(cap);
        if rules.is_empty() {
            if !bypass {
                let (native, note) = match cap {
                    Capability::FsReadExternal | Capability::FsWriteExternal => {
                        non_ws = Some(false);
                        (
                            vec!["allowNonWorkspaceAccess=false".to_owned()],
                            "native mode and settings govern access. Auto can approve external reads and some writes even with this setting disabled",
                        )
                    }
                    Capability::FsWriteProtected => (vec![], PROTECTED_DEFAULT_NOTE),
                    _ => (vec![], DEFAULT_NOTE),
                };
                cx.default_line(cap, surface, native, ReceiptClass::Unsupported, note);
            }
            continue;
        }

        let hard = cx.proves(&ProvenFact::HardDeny(cap));
        let restricted = rules.iter().any(|rule| rule.effect == Effect::Deny);
        for rule in &rules {
            match rule.effect {
                Effect::Ask => {
                    return Err(CompileRefusal::UnenforceableAsk {
                        vendor,
                        rule: rule.describe(),
                        reason: "no qualified session rule enforces an approval prompt for this request"
                            .into(),
                    });
                }
                Effect::Deny if !hard => {
                    return Err(cx.refuse_deny(
                        rule,
                        "no qualified session rule or proven external restriction enforces this deny",
                    ));
                }
                Effect::Deny => {
                    cx.push(
                        sub,
                        Origin::Rule,
                        Some(Effect::Deny),
                        rule.describe(),
                        vec![],
                        ReceiptClass::Exact,
                        surface,
                        "enforcement asserted by the facts (HardDeny)",
                    );
                }
                Effect::Allow if restricted => {
                    cx.dropped_allow(rule, surface, "a proven hard restriction also applies");
                }
                Effect::Allow => match cap {
                    Capability::FsReadExternal | Capability::FsWriteExternal => {
                        let other = if cap == Capability::FsReadExternal {
                            Capability::FsWriteExternal
                        } else {
                            Capability::FsReadExternal
                        };
                        let other_rules = cx.rules(other);
                        let both_unrestricted = rules.iter().all(|candidate| {
                            candidate.effect == Effect::Allow && candidate.pattern.is_none()
                        }) && !other_rules.is_empty()
                            && other_rules.iter().all(|other| {
                                other.effect == Effect::Allow && other.pattern.is_none()
                            });
                        if both_unrestricted {
                            non_ws = Some(true);
                            cx.push(
                                sub,
                                Origin::Rule,
                                Some(Effect::Allow),
                                rule.describe(),
                                vec!["allowNonWorkspaceAccess=true".to_owned()],
                                ReceiptClass::ToolScopedEmulation,
                                surface,
                                "requests the native file-tool setting for external reads and writes. Native mode, tool permissions, sandbox, and rules govern effective access",
                            );
                        } else {
                            non_ws = Some(false);
                            cx.push(
                                sub,
                                Origin::Rule,
                                Some(Effect::Allow),
                                rule.describe(),
                                vec!["allowNonWorkspaceAccess=false".to_owned()],
                                ReceiptClass::Unsupported,
                                surface,
                                "no rule-specific allow was emitted. Native mode and settings govern access, and Auto can approve external reads and some writes",
                            );
                        }
                    }
                    Capability::ShellExec => cx.push(
                        sub,
                        Origin::Rule,
                        Some(Effect::Allow),
                        rule.describe(),
                        vec![],
                        ReceiptClass::Unsupported,
                        surface,
                        "native command entries match prefixes; no qualified exact-command rule was emitted",
                    ),
                    _ => cx.push(
                        sub,
                        Origin::Rule,
                        Some(Effect::Allow),
                        rule.describe(),
                        vec![],
                        ReceiptClass::Unsupported,
                        surface,
                        "no session rule was emitted; native mode and settings govern",
                    ),
                },
            }
        }
        if cap == Capability::FsWriteProtected {
            cx.protected_class_defaults(ReceiptClass::Unsupported, vec![], PROTECTED_DEFAULT_NOTE);
        }
    }

    if let Some(args) = settings_args(non_ws)
        .map_err(|error| CompileRefusal::InternalInvariant(error.to_string()))?
    {
        cx.args.extend(args);
    }
    Ok(())
}
