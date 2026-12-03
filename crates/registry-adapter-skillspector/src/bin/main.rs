//! `openseat-registry-adapter-skillspector`: the NVIDIA SkillSpector
//! adapter as its own process. One process serves the static stage, the
//! semantic stage, or both (AD-59: two registrations, one binary); its
//! worker token needs `(jobs:lease, pool/<pool>)` and `(jobs:lease,
//! scanner/<name>)` for each stage it serves.
//!
//! ```text
//! SKILLSPECTOR_PROVIDER=openai_compatible SKILLSPECTOR_COMPAT_BASE_URL=https://llm.example/v1 \
//! SKILLSPECTOR_COMPAT_API_KEY=… openseat-registry-adapter-skillspector \
//!   --registry https://registry.example --token-file /etc/openseat-registry/skillspector.token \
//!   --skillspector /opt/skillspector/bin/skillspector --model llm.example/model-x \
//!   --egress-host llm.example
//! ```
//!
//! Registrations: `[scanners.skillspector-static]` egress `none`, and
//! `[scanners.skillspector-semantic]` egress `content` with
//! `egress_hosts = ["llm.example"]` (or `none` for a local model). The
//! semantic stage's tool reaches loopback and the `--egress-host`s only
//! (every proxy variable points at a closed port, `NO_PROXY` lists them):
//! give it exactly its registration's `egress_hosts`, and none for a local
//! model. A tool or provider that ignores proxy variables is not held by
//! this (review F12).

use clap::{Parser, ValueEnum};
use registry_adapter_skillspector::{
    PINNED_SKILLSPECTOR, SkillSpector, StageKind, VERSION, epoch, tool_version,
};
use registry_worker_kit::HttpLeaseClient;
use registry_worker_kit::scan_worker::{ScanWorker, Stage};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Serve {
    Static,
    Semantic,
    Both,
}

#[derive(Parser)]
#[command(
    name = "openseat-registry-adapter-skillspector",
    version,
    about = "NVIDIA SkillSpector agent skill adapter for OpenSeat Registry"
)]
struct Cli {
    /// The registry's base URL.
    #[arg(long, env = "OPENSEAT_REGISTRY_URL")]
    registry: String,
    /// A file holding the worker token (`osr_…`).
    #[arg(long, env = "OPENSEAT_WORKER_TOKEN_FILE")]
    token_file: PathBuf,
    /// The stages this process serves.
    #[arg(long, value_enum, default_value = "both")]
    stage: Serve,
    /// The static stage's registration.
    #[arg(long, default_value = "skillspector-static")]
    static_name: String,
    /// The semantic stage's registration.
    #[arg(long, default_value = "skillspector-semantic")]
    semantic_name: String,
    /// This worker's name in leases (default: <host>-skillspector).
    #[arg(long)]
    worker: Option<String>,
    /// The `skillspector` command.
    #[arg(long, default_value = "skillspector")]
    skillspector: PathBuf,
    /// The semantic stage's model, as the epoch names it and passed to
    /// SkillSpector as SKILLSPECTOR_MODEL. Required with the semantic
    /// stage: a new model is a new epoch, which rescans what the stage
    /// judged.
    #[arg(long, env = "SKILLSPECTOR_MODEL")]
    model: Option<String>,
    /// A host the semantic stage may reach: its registration's
    /// `egress_hosts` (repeat). Without one the semantic stage reaches
    /// loopback only (a local model, a registration of egress `none`).
    #[arg(long = "egress-host")]
    egress_hosts: Vec<String>,
    /// Registry media types it scans (repeat; default the agent skill
    /// archive type).
    #[arg(long = "media-type")]
    media_types: Vec<String>,
    /// Jobs scanned at once.
    #[arg(long, default_value_t = 2)]
    max_concurrent: u32,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let fail = |m: String| {
        eprintln!("error: {m}");
        ExitCode::from(2)
    };
    let token = match std::fs::read_to_string(&cli.token_file) {
        Ok(t) => t.trim().to_owned(),
        Err(e) => return fail(format!("{}: {e}", cli.token_file.display())),
    };
    if cli.stage == Serve::Both && cli.static_name == cli.semantic_name {
        return fail(format!(
            "--static-name and --semantic-name are both `{}`: each stage is its own registration",
            cli.static_name
        ));
    }
    if cli.stage != Serve::Static && cli.model.as_deref().is_none_or(str::is_empty) {
        return fail(
            "the semantic stage needs --model (or SKILLSPECTOR_MODEL): the model is part of its epoch"
                .to_owned(),
        );
    }
    if let Some(h) = cli
        .egress_hosts
        .iter()
        .find(|h| h.is_empty() || h.contains([',', '/', ' ', ':']))
    {
        return fail(format!("--egress-host `{h}`: a host name"));
    }
    let mut s = SkillSpector::new(cli.skillspector.clone());
    s.model = cli.model.clone();
    s.egress_hosts = cli.egress_hosts.clone();
    if !cli.media_types.is_empty() {
        s.media_types = cli.media_types.iter().cloned().collect();
    }
    if cli.stage != Serve::Semantic {
        s.stages.insert(cli.static_name.clone(), StageKind::Static);
    }
    if cli.stage != Serve::Static {
        s.stages
            .insert(cli.semantic_name.clone(), StageKind::Semantic);
    }
    let worker = cli.worker.clone().unwrap_or_else(|| {
        let host = std::fs::read_to_string("/etc/hostname")
            .map(|h| h.trim().to_owned())
            .unwrap_or_default();
        format!(
            "{}-skillspector",
            if host.is_empty() { "adapter" } else { &host }
        )
    });
    // Checked above when the semantic stage is served; the static epoch
    // does not name a model.
    let model = cli.model.clone().unwrap_or_default();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(format!("cannot start the runtime: {e}")),
    };
    rt.block_on(async move {
        let version = match tool_version(&s.tool).await {
            Ok(v) => v,
            Err(e) => return fail(e.message),
        };
        if version != PINNED_SKILLSPECTOR {
            eprintln!("warn: skillspector {version} is not the pinned {PINNED_SKILLSPECTOR}");
        }
        let stages = s
            .stages
            .iter()
            .map(|(name, kind)| Stage {
                name: name.clone(),
                version: VERSION.to_owned(),
                db_epoch: epoch(*kind, &version, &model),
            })
            .collect();
        let client = Arc::new(HttpLeaseClient::new(&cli.registry, &token));
        let w = ScanWorker::new(
            client,
            stages,
            &worker,
            "skillspector",
            cli.max_concurrent,
            Arc::new(s),
        );
        let (stop, rx) = tokio::sync::watch::channel(false);
        let run = tokio::spawn(w.run(rx));
        wait_for_signal().await;
        let _ = stop.send(true);
        let _ = run.await;
        ExitCode::SUCCESS
    })
}

/// Ctrl-c or SIGTERM (systemd, containers).
async fn wait_for_signal() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending().await } } => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
