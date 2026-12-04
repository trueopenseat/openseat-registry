//! Egress isolation of the tools an egress-`none` adapter runs (story 3.4
//! review F12, decided 2026-12-04): defence in depth. INV-10 itself is
//! enforced by the registry's scheduling (a private repository's file
//! reaches a `content` adapter only with its opt-in, AD-60); this only
//! keeps a `none` tool from reaching the network if it, or a dependency,
//! tries.
//!
//! At start the adapter probes, in order: the tool's own sandbox (GuardDog's
//! kernel sandbox blocks the network), then an unprivileged network
//! namespace (`unshare --user --map-root-user --net`; AppArmor, seccomp or
//! a container may forbid it). It uses the first that works. With neither,
//! it starts only when the operator says so (`--allow-unisolated`), and
//! logs that the tool runs without egress isolation: every proxy variable
//! still points at a closed port, which a tool that opens its own sockets
//! ignores. Namespaces are never required: they break a loopback model,
//! and an unprivileged process cannot rely on them.

use std::path::{Path, PathBuf};

/// How a tool's network is shut off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Isolation {
    /// The tool's own sandbox blocks the network (GuardDog's).
    ToolSandbox,
    /// The tool runs in a new network namespace, through this `unshare`.
    Namespace(PathBuf),
    /// Nothing but the proxy variables; the operator allowed it.
    Unisolated,
}

/// The arguments `unshare` gets before the tool.
pub const UNSHARE_ARGS: &[&str] = &["--user", "--map-root-user", "--net", "--"];

/// The one line logged when a tool runs without egress isolation.
pub fn unisolated_warning(tool: &str) -> String {
    format!(
        "warn: {tool} runs without egress isolation (no tool sandbox, no network namespace; \
         --allow-unisolated): its egress `none` rests on proxy variables only. INV-10 is \
         enforced by the registry's scheduling; this was defence in depth"
    )
}

/// The isolation to use: the tool's sandbox when it works, else a
/// namespace when one works, else none when `allow_unisolated`; `Err`
/// (the adapter does not start) otherwise.
pub fn choose(
    tool_sandbox: bool,
    namespace: Option<PathBuf>,
    allow_unisolated: bool,
) -> Result<Isolation, String> {
    if tool_sandbox {
        return Ok(Isolation::ToolSandbox);
    }
    if let Some(u) = namespace {
        return Ok(Isolation::Namespace(u));
    }
    if allow_unisolated {
        return Ok(Isolation::Unisolated);
    }
    Err(
        "no egress isolation is available (no tool sandbox, no network namespace): \
         pass --allow-unisolated to run the tool without it, relying on the registry's \
         scheduling (INV-10) and the proxy variables"
            .to_owned(),
    )
}

/// Whether `unshare` can give this process a network namespace of its own.
pub async fn namespace_works(unshare: &Path) -> bool {
    let mut c = tokio::process::Command::new(unshare);
    c.args(UNSHARE_ARGS)
        .arg("true")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(10), c.status()).await,
        Ok(Ok(s)) if s.success()
    )
}

impl Isolation {
    /// The command that runs `tool` under this isolation.
    pub fn command(&self, tool: &Path) -> tokio::process::Command {
        match self {
            Isolation::Namespace(unshare) => {
                let mut c = tokio::process::Command::new(unshare);
                c.args(UNSHARE_ARGS).arg(tool);
                c
            }
            Isolation::ToolSandbox | Isolation::Unisolated => tokio::process::Command::new(tool),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review F12: the tool's sandbox first, then a namespace; without
    /// either only an explicit operator flag starts the tool.
    #[test]
    fn isolation_is_chosen_or_the_operator_must_say_so() {
        let u = PathBuf::from("/usr/bin/unshare");
        assert_eq!(
            choose(true, Some(u.clone()), false),
            Ok(Isolation::ToolSandbox)
        );
        assert_eq!(
            choose(false, Some(u.clone()), false),
            Ok(Isolation::Namespace(u.clone()))
        );
        assert!(choose(false, None, false).is_err());
        assert_eq!(choose(false, None, true), Ok(Isolation::Unisolated));
    }

    /// A namespace runs the tool through `unshare`; the others run it as is.
    #[test]
    fn a_namespace_wraps_the_tool() {
        let c = Isolation::Namespace("/usr/bin/unshare".into()).command(Path::new("/opt/t"));
        let std = c.as_std();
        assert_eq!(std.get_program(), "/usr/bin/unshare");
        let args: Vec<_> = std
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, ["--user", "--map-root-user", "--net", "--", "/opt/t"]);
        assert_eq!(
            Isolation::Unisolated
                .command(Path::new("/opt/t"))
                .as_std()
                .get_program(),
            "/opt/t"
        );
    }

    /// A missing `unshare` is no namespace.
    #[tokio::test]
    async fn a_missing_unshare_is_no_namespace() {
        assert!(!namespace_works(Path::new("/nonexistent/unshare")).await);
    }
}
