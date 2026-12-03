//! `openseat-registry-adapter-osv`: the OSV and malicious-packages feed
//! adapter as its own process. It leases scan jobs over `/api/v1/jobs/*`
//! with an E02 worker token granted `(jobs:lease, pool/<pool>)` and
//! `(jobs:lease, scanner/<name>)`.
//!
//! ```text
//! openseat-registry-adapter-osv --registry https://registry.example \
//!   --token-file /etc/openseat-registry/osv.token --db-dir /var/lib/osv \
//!   --feed https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip \
//!   --feed https://github.com/ossf/malicious-packages/archive/refs/heads/main.tar.gz
//! ```

use clap::Parser;
use registry_adapter_osv::{OsvAdapter, Settings, parse_duration};
use registry_worker_kit::HttpLeaseClient;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "openseat-registry-adapter-osv",
    version,
    about = "OSV and malicious-packages scanner adapter for OpenSeat Registry"
)]
struct Cli {
    /// The registry's base URL.
    #[arg(long, env = "OPENSEAT_REGISTRY_URL")]
    registry: String,
    /// A file holding the worker token (`osr_…`).
    #[arg(long, env = "OPENSEAT_WORKER_TOKEN_FILE")]
    token_file: PathBuf,
    /// The registration this process serves (`[scanners.<name>]`).
    #[arg(long, default_value = "osv")]
    name: String,
    /// This worker's name in leases (default: <host>-<name>).
    #[arg(long)]
    worker: Option<String>,
    /// Where the OSV data lives (operator-managed `*.json` entries and the
    /// `feeds/` directory that refreshes replace).
    #[arg(long)]
    db_dir: PathBuf,
    /// A feed URL (.zip, .tar.gz or .json; repeat for several). None: the
    /// data in --db-dir is used as it is and nothing is fetched.
    #[arg(long = "feed")]
    feeds: Vec<String>,
    /// How often the feeds are fetched again.
    #[arg(long, default_value = "6h")]
    refresh: String,
    /// Data older than this pauses leasing until a refresh brings newer
    /// data (`feed.max_age`; at least 1m, like 72h). Default: no bound.
    #[arg(long)]
    feed_max_age: Option<String>,
    /// purl type = OSV ecosystem, over the defaults (repeat).
    #[arg(long = "ecosystem")]
    ecosystems: Vec<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    let fail = |m: String| {
        eprintln!("error: {m}");
        ExitCode::from(2)
    };
    let token = match std::fs::read_to_string(&cli.token_file) {
        Ok(t) => t.trim().to_owned(),
        Err(e) => return fail(format!("{}: {e}", cli.token_file.display())),
    };
    let mut settings = Settings::new(cli.db_dir.clone());
    for f in &cli.feeds {
        if let Err(p) = registry_adapter_osv::feed::check_source(f) {
            return fail(format!("--feed {p}"));
        }
    }
    settings.feeds = cli.feeds.clone();
    settings.refresh = match parse_duration(&cli.refresh) {
        Some(d) if d.as_secs() >= 60 => d,
        _ => return fail("--refresh: a duration of at least 1m, like 30m or 6h".to_owned()),
    };
    if let Some(m) = &cli.feed_max_age {
        settings.max_age = match parse_duration(m) {
            Some(d) if d.as_secs() >= 60 => Some(d),
            _ => return fail("--feed-max-age: a duration of at least 1m, like 72h".to_owned()),
        };
    }
    for pair in &cli.ecosystems {
        let set = pair
            .split_once('=')
            .ok_or_else(|| "write purl-type=Ecosystem".to_owned())
            .and_then(|(ty, eco)| settings.set_ecosystem(ty, eco));
        if let Err(p) = set {
            return fail(format!("--ecosystem {pair}: {p}"));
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
        let client = Arc::new(HttpLeaseClient::new(&cli.registry, &token));
        let adapter = match OsvAdapter::new(client, &cli.name, &worker, settings) {
            Ok(a) => a,
            Err(e) => return fail(e),
        };
        let (stop, rx) = tokio::sync::watch::channel(false);
        let run = tokio::spawn(adapter.run(rx));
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
