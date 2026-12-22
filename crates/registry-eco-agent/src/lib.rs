//! The Starlark repository types bundled with the registry (E10, ADR-003:
//! the agent types are Starlark from day one). Each is a script the host
//! loads at start like an operator's, before `[extensions.repo_types]`: a
//! script of the same name from config or the admin API replaces it, so a
//! format changes without a release. This crate holds the scripts' text
//! only; it never links the Starlark runtime (`xtask check-deps`).
//!
//! Story 10.1: `agent-plugin` in its 1.0 format `claude-code`. Its kit
//! project (script, `cases.json`, `golden/`) is
//! `types/agent-plugin/`; `openseat-registry ext check` runs on it as on
//! any third-party type.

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

/// Every bundled script, in load order.
pub const BUNDLED: &[Bundled] = &[AGENT_PLUGIN];

/// The repository setting naming a family type's format
/// (`config.format`).
pub const FORMAT_FIELD: &str = "format";

/// The formats a family type takes, for the repository setting
/// `config.format`; `None` for a type that has no formats (every other
/// type, which then refuses the setting). 1.0 ships one format of the
/// `agent-plugin` family, `claude-code`, which the bundled script is
/// (story 10.3 loads further formats from config).
pub fn formats(repo_type: &str) -> Option<&'static [&'static str]> {
    match repo_type {
        "agent-plugin" => Some(&["claude-code"]),
        _ => None,
    }
}

/// The directory of the `agent-plugin` kit project in a checkout.
pub fn kit_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("types/agent-plugin")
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
        assert_eq!(formats("agent-plugin"), Some(&["claude-code"][..]));
        assert_eq!(formats("pypi"), None);
    }
}
