//! The Starlark repository types bundled with the registry (E10, ADR-003:
//! the agent types are Starlark from day one). Each is a script the host
//! loads at start like an operator's, before `[extensions.repo_types]`: a
//! script of the same name from config or the admin API replaces it, so a
//! format changes without a release. This crate holds the scripts' text
//! only; it never links the Starlark runtime (`xtask check-deps`).
//!
//! Story 10.1: `agent-plugin` in its 1.0 format `claude-code`; story
//! 10.2: `agent-skills` and `mcp`; story 10.3: the families
//! ([`FAMILIES`]) whose further formats load without a release. Each kit project (script, `cases.json`,
//! `golden/`) is `types/<name>/`; `openseat-registry ext check` runs on
//! it as on any third-party type.

/// A bundled script: the type it declares, its file name, its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bundled {
    pub name: &'static str,
    pub file_name: &'static str,
    pub text: &'static str,
}

/// The `agent-plugin` type, format `claude-code` (story 10.1).
pub const AGENT_PLUGIN: Bundled = Bundled {
    name: "agent-plugin",
    file_name: "agent-plugin.star",
    text: include_str!("../types/agent-plugin/agent-plugin.star"),
};

/// The `agent-skills` type (story 10.2): Agent Skills, `SKILL.md`
/// validated against the specification.
pub const AGENT_SKILLS: Bundled = Bundled {
    name: "agent-skills",
    file_name: "agent-skills.star",
    text: include_str!("../types/agent-skills/agent-skills.star"),
};

/// The `mcp` type (story 10.2): MCP `server.json` metadata, served by the
/// host's MCP Registry v0.1 read API (json_api `mcp_servers`).
pub const MCP: Bundled = Bundled {
    name: "mcp",
    file_name: "mcp.star",
    text: include_str!("../types/mcp/mcp.star"),
};

/// Every bundled script, in load order.
pub const BUNDLED: &[Bundled] = &[AGENT_PLUGIN, AGENT_SKILLS, MCP];

/// The family types bundled here and their built-in formats (story
/// 10.3): `agent-plugin`'s own script is its 1.0 format `claude-code`.
/// A further format is a Starlark type declaring `family =
/// "agent-plugin"`, loaded from config or the admin API without a
/// release; a repository names it in `config.format`.
pub const FAMILIES: &[(&str, &[&str])] = &[("agent-plugin", &["claude-code"])];

/// The kit project of the test fixture format `name` in a checkout
/// (story 10.3: `fixtures/example-agent/`, a second `agent-plugin`
/// format; never bundled).
pub fn fixture_dir(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

/// The directory of the `agent-plugin` kit project in a checkout.
pub fn kit_dir() -> std::path::PathBuf {
    type_dir("agent-plugin")
}

/// The kit project of the bundled type `name` in a checkout
/// (`types/<name>/`: script, `cases.json`, `golden/`).
pub fn type_dir(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("types")
        .join(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_bundled_script_declares_its_name() {
        for b in BUNDLED {
            assert!(
                b.text.contains(&format!("name = \"{}\"", b.name)),
                "{}",
                b.file_name
            );
        }
        assert_eq!(FAMILIES, &[("agent-plugin", &["claude-code"][..])]);
    }
}
