//! `openseat-registry-runner`: `run` leases and builds until stopped
//! (SIGINT or SIGTERM);
//! `check` reads the config, the token and the engine (rootless podman)
//! and exits.

use clap::{Parser, Subcommand};
use registry_runner::Runner;
use registry_runner::config::RunnerConfig;
use registry_runner::engine::{CliEngine, Engine};
use registry_worker_kit::HttpLeaseClient;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "openseat-registry-runner",
    version,
    about = "Builds R binaries for an OpenSeat Registry in rootless, offline podman containers"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Lease and build until interrupted.
    Run {
        #[arg(long, env = "OPENSEAT_RUNNER_CONFIG")]
        config: PathBuf,
    },
    /// Check the config, the token and the engine, then exit.
    Check {
        #[arg(long, env = "OPENSEAT_RUNNER_CONFIG")]
        config: PathBuf,
    },
}

fn token(cfg: &RunnerConfig) -> Result<String, String> {
    if let Ok(t) = std::env::var("OPENSEAT_RUNNER_TOKEN")
        && !t.trim().is_empty()
    {
        return Ok(t.trim().to_owned());
    }
    let file = cfg
        .token_file
        .as_ref()
        .ok_or("no worker token: set token_file or OPENSEAT_RUNNER_TOKEN")?;
    std::fs::read_to_string(file)
        .map(|t| t.trim().to_owned())
        .map_err(|e| format!("token_file {}: {e}", file.display()))
}

fn setup(config: &PathBuf) -> Result<Runner, String> {
    let text = std::fs::read_to_string(config).map_err(|e| format!("{}: {e}", config.display()))?;
    let cfg = RunnerConfig::parse(&text).map_err(|e| format!("{}: {e}", config.display()))?;
    let token = token(&cfg)?;
    let client = Arc::new(HttpLeaseClient::new(&cfg.registry, &token));
    let engine: Arc<dyn Engine> = Arc::new(CliEngine::podman(cfg.podman.clone()));
    Runner::new(client, engine, cfg)
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("OPENSEAT_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let (config, run) = match cli.command {
        Command::Run { config } => (config, true),
        Command::Check { config } => (config, false),
    };
    let runner = match setup(&config) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("openseat-registry-runner: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("engine: {}", runner.engine_info().describe());
    if !run {
        return ExitCode::SUCCESS;
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("openseat-registry-runner: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(async move {
        // SIGINT or SIGTERM (systemd's stop) stops the runner: a build
        // running then has its containers removed and is posted for a
        // retry before the runner exits (story 6.1 review F62).
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            let terminated = async {
                match term.as_mut() {
                    Some(t) => {
                        t.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                () = terminated => {}
            }
            let _ = tx.send(true);
        });
        runner.run(rx).await;
    });
    ExitCode::SUCCESS
}
