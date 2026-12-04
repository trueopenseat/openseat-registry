//! `openseat-registry-adapter-guarddog`: the GuardDog adapter as its own
//! process (it is never embedded: `check` refuses `embedded = true` for a
//! name the server does not link). It leases scan jobs over
//! `/api/v1/jobs/*` with a worker token granted `(jobs:lease, pool/<pool>)`
//! and `(jobs:lease, scanner/<name>)`, and runs `guarddog` (pinned 3.2.0,
//! in its own venv or image) on each archive.
//!
//! ```text
//! openseat-registry-adapter-guarddog --registry https://registry.example \
//!   --token-file /etc/openseat-registry/guarddog.token \
//!   --guarddog /opt/guarddog/bin/guarddog
//! ```
//!
//! Its registration: `[scanners.guarddog]` with `egress = "none"` and the
//! PyPI and npm media types.

use clap::Parser;
use registry_adapter_guarddog::{GuardDog, PINNED_GUARDDOG, VERSION, epoch, tool_version};
use registry_worker_kit::HttpLeaseClient;
use registry_worker_kit::isolation::{self, Isolation};
use registry_worker_kit::scan_worker::{ScanWorker, Stage};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "openseat-registry-adapter-guarddog",
    version,
    about = "GuardDog scanner adapter for OpenSeat Registry (egress none)"
)]
struct Cli {
    /// The registry's base URL.
    #[arg(long, env = "OPENSEAT_REGISTRY_URL")]
    registry: String,
    /// A file holding the worker token (`osr_…`).
    #[arg(long, env = "OPENSEAT_WORKER_TOKEN_FILE")]
    token_file: PathBuf,
    /// The registration this process serves (`[scanners.<name>]`).
    #[arg(long, default_value = "guarddog")]
    name: String,
    /// This worker's name in leases (default: <host>-<name>).
    #[arg(long)]
    worker: Option<String>,
    /// The `guarddog` command.
    #[arg(long, default_value = "guarddog")]
    guarddog: PathBuf,
    /// media-type=pypi|npm, over the defaults (repeat).
    #[arg(long = "media-type")]
    media_types: Vec<String>,
    /// Do not use GuardDog's kernel sandbox (a network namespace, or
    /// `--allow-unisolated`, then isolates the scans).
    #[arg(long)]
    no_sandbox: bool,
    /// The `unshare` command probed for a network namespace when
    /// GuardDog's sandbox is not used.
    #[arg(long, default_value = "unshare")]
    unshare: PathBuf,
    /// Start even when neither GuardDog's sandbox nor a network namespace
    /// is available: scans then run without egress isolation (logged).
    #[arg(long)]
    allow_unisolated: bool,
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
    let mut g = GuardDog::new(cli.guarddog.clone());
    for pair in &cli.media_types {
        let set = pair
            .split_once('=')
            .ok_or_else(|| "write media-type=ecosystem".to_owned())
            .and_then(|(m, e)| g.set_media_type(m, e));
        if let Err(p) = set {
            return fail(format!("--media-type {pair}: {p}"));
        }
    }
    let worker = cli.worker.clone().unwrap_or_else(|| {
        let host = std::fs::read_to_string("/etc/hostname")
            .map(|h| h.trim().to_owned())
            .unwrap_or_default();
        format!(
            "{}-{}",
            if host.is_empty() { "adapter" } else { &host },
            cli.name
        )
    });
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(format!("cannot start the runtime: {e}")),
    };
    rt.block_on(async move {
        let version = match tool_version(&g.tool).await {
            Ok(v) => v,
            Err(e) => return fail(e.message),
        };
        if version != PINNED_GUARDDOG {
            eprintln!("warn: guarddog {version} is not the pinned {PINNED_GUARDDOG}");
        }
        // Egress isolation (review F12): GuardDog's sandbox, else a
        // network namespace, else only when the operator allows none.
        let sandbox = !cli.no_sandbox && g.sandbox_works().await;
        let namespace = if sandbox {
            None
        } else if isolation::namespace_works(&cli.unshare).await {
            Some(cli.unshare.clone())
        } else {
            None
        };
        g.isolation = match isolation::choose(sandbox, namespace, cli.allow_unisolated) {
            Ok(i) => i,
            Err(e) => return fail(e),
        };
        match &g.isolation {
            Isolation::Unisolated => eprintln!("{}", isolation::unisolated_warning("guarddog")),
            i => eprintln!("info: guarddog scans run isolated: {i:?}"),
        }
        let stage = Stage {
            name: cli.name.clone(),
            version: VERSION.to_owned(),
            db_epoch: epoch(&version),
        };
        let client = Arc::new(HttpLeaseClient::new(&cli.registry, &token));
        let w = ScanWorker::new(
            client,
            vec![stage],
            &worker,
            "guarddog",
            cli.max_concurrent,
            Arc::new(g),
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
