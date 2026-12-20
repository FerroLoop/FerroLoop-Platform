//! Stamps the build with the commit, the dirty flag and the build time. The logic is the
//! shared, tested `crates/core/build/stamp.rs`.

#[path = "../core/build/stamp.rs"]
mod stamp;

fn main() {
    let mut inputs = vec![".", "../../components/FerroHost/contracts", "../core"];
    // Cargo can enable Core's integrations through another package in the same build.
    // Core reports its resolved feature, including that unification.
    let integrations = std::env::var("DEP_FL_CORE_BUILD_HOST_INTEGRATIONS");
    match integrations.as_deref() {
        Ok("0") => {}
        Ok("1") => inputs.extend([
            "../../components/FerroHost/adapters/antigravity/mcp-target",
            "../../components/FerroHost/adapters/antigravity/permission-syntax",
            "../../components/FerroHost/adapters/claude/mcp-target",
            "../../components/FerroHost/adapters/claude/session-maintenance",
            "../../components/FerroHost/adapters/claude/settings-syntax",
            "../../components/FerroHost/adapters/claude/terminal",
            "../../components/FerroHost/adapters/codex/config-syntax",
            "../../components/FerroHost/adapters/codex/mcp-target",
            "../../components/FerroHost/adapters/codex/permission-syntax",
            "../../components/FerroHost/adapters/grok/mcp-target",
            "../../components/FerroHost/adapters/grok/permission-syntax",
            "../../components/FerroHost/adapters/mcp-rendering",
            "../../components/FerroHost/adapters/muse/mcp-target",
            "../../components/FerroHost/adapters/muse/permission-syntax",
            "../../components/FerroHost/adapters/tool-permission-syntax",
        ]),
        _ => panic!("missing or invalid Core host integrations metadata: {integrations:?}"),
    }
    stamp::emit(&inputs);
}
