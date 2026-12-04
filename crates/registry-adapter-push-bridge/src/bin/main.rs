//! `openseat-registry-adapter-push-bridge`: lets HTTP-only scanners
//! (Harbor-style `POST /scan` + report poll) answer scan jobs
//! (push-bridge.yaml). It is a lease worker like any adapter; its config
//! is its own TOML, one `[[bridged]]` per adapter:
//!
//! ```toml
//! registry_url = "https://registry.example"
//! token_file = "/etc/openseat-registry/bridge.token"   # pool/<pool> + scanner/<adapter> grants
//!
//! [[bridged]]
//! adapter = "trivy"                                     # [scanners.trivy] in registry.toml, egress content(<host>)
//! scanner_base = "https://trivy-adapter.example/api/v1"
//! report_media_type = "application/vnd.security.vulnerability.report; version=1.1"
//! ```

use clap::Parser;
use registry_adapter_push_bridge::{BridgeConfig, serve};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "openseat-registry-adapter-push-bridge",
    version,
    about = "Push bridge for HTTP-only scanners of OpenSeat Registry"
)]
struct Cli {
    /// The bridge's TOML config.
    #[arg(long, env = "OPENSEAT_BRIDGE_CONFIG")]
    config: PathBuf,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let fail = |m: String| {
        eprintln!("error: {m}");
        ExitCode::from(2)
    };
    let text = match std::fs::read_to_string(&cli.config) {
        Ok(t) => t,
        Err(e) => return fail(format!("{}: {e}", cli.config.display())),
    };
    let cfg = match BridgeConfig::parse(&text) {
        Ok(c) => c,
        Err(e) => return fail(format!("{}: {e}", cli.config.display())),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(format!("cannot start the runtime: {e}")),
    };
    rt.block_on(async move {
        let (stop, rx) = tokio::sync::watch::channel(false);
        let mut run = tokio::spawn(serve(cfg, rx));
        // Until a signal, or the bridge ends by itself (a token file it
        // cannot read).
        let ended = tokio::select! {
            () = wait_for_signal() => None,
            r = &mut run => Some(r),
        };
        let _ = stop.send(true);
        let r = match ended {
            Some(r) => r,
            None => run.await,
        };
        match r {
            Ok(Err(e)) => fail(e),
            _ => ExitCode::SUCCESS,
        }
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
