//! `openseat-registry`: `serve`, `check` and the admin subcommands.

use clap::{Parser, Subcommand};
use registry_cli::{Client, Connection, FleetCommand, OrgCommand, RepoCommand, SeedCommand};
use registry_server::config::{self, Config, LogFormat, Role};
use registry_types::Error;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const DEFAULT_CONFIG: &str = "/etc/openseat-registry/registry.toml";

#[derive(Parser)]
#[command(
    name = "openseat-registry",
    version,
    about = "OpenSeat Registry: a gated package registry"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the registry.
    Serve {
        /// Data directory (SQLite database, blobs, bootstrap token).
        #[arg(long)]
        data: Option<PathBuf>,
        /// Config file (default /etc/openseat-registry/registry.toml when it exists).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Address to listen on, overriding server.listen.
        #[arg(long)]
        listen: Option<String>,
        /// Roles of this process, overriding server.roles (serve, scheduler).
        #[arg(long = "role", value_delimiter = ',')]
        roles: Vec<String>,
    },
    /// Check a config file and print the effective config.
    Check {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        data: Option<PathBuf>,
    },
    /// Organisations (calls /api/v1).
    Org {
        #[command(flatten)]
        conn: Connection,
        #[command(subcommand)]
        cmd: OrgCommand,
    },
    /// Repositories (calls /api/v1).
    Repo {
        #[command(flatten)]
        conn: Connection,
        #[command(subcommand)]
        cmd: RepoCommand,
    },
    /// The nodes of the installation and the lowest version that may open its
    /// store (calls /api/v1).
    Fleet {
        #[command(flatten)]
        conn: Connection,
        #[command(subcommand)]
        cmd: FleetCommand,
    },
    /// Queue fetch-and-scan of a proxy's packages from a lockfile or the
    /// upstream's top N (calls /api/v1).
    Seed {
        #[command(flatten)]
        conn: Connection,
        #[command(flatten)]
        cmd: SeedCommand,
    },
    /// The extension SDK: start, generate golden files for and check a
    /// Starlark repository type or decide() script (AUTHORING.md).
    Ext {
        #[command(subcommand)]
        cmd: ExtCommand,
    },
}

#[derive(Subcommand)]
enum ExtCommand {
    /// Start a type project in an empty directory.
    New {
        dir: PathBuf,
        /// The type's name.
        #[arg(long)]
        name: String,
    },
    /// Run every case and write golden/<case>.json (review before
    /// committing).
    Golden {
        dir: PathBuf,
        /// The script, when the directory holds several.
        #[arg(long)]
        script: Option<PathBuf>,
    },
    /// Run every case and compare with golden/; exit 1 on any difference.
    Check {
        dir: PathBuf,
        #[arg(long)]
        script: Option<PathBuf>,
        /// Also write the result as JSON.
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Print the authoring guide.
    Guide,
}

/// Runs an `ext` subcommand (story 4.3): the kit loads a script as the
/// registry does, at the api range this binary runs.
fn ext(cmd: ExtCommand) -> ExitCode {
    use registry_ext::{Apis, kit};
    let failed = |m: String| {
        eprintln!("error: {m}");
        ExitCode::FAILURE
    };
    match cmd {
        ExtCommand::Guide => {
            print!("{}", kit::AUTHORING);
            ExitCode::SUCCESS
        }
        ExtCommand::New { dir, name } => match kit::new_project(&dir, &name) {
            Ok(files) => {
                for f in files {
                    println!("wrote {}", f.display());
                }
                println!(
                    "next: add cases, then `openseat-registry ext golden {0}` and `openseat-registry ext check {0}`",
                    dir.display()
                );
                ExitCode::SUCCESS
            }
            Err(e) => failed(e),
        },
        ExtCommand::Golden { dir, script } => {
            let run = || -> Result<usize, String> {
                let k = kit::load_dir(&dir, script.as_deref())?;
                let subject = kit::load_subject(&k.script, &k.cases, Apis::HOST)?;
                let out = kit::outputs(&subject, &k.cases);
                kit::write_golden(&k.golden, &out)?;
                Ok(out.len())
            };
            match run() {
                Ok(n) => {
                    println!(
                        "wrote {n} golden files to {}; review them before committing",
                        dir.join("golden").display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => failed(e),
            }
        }
        ExtCommand::Check {
            dir,
            script,
            report,
        } => {
            let k = match kit::load_dir(&dir, script.as_deref()) {
                Ok(k) => k,
                Err(e) => return failed(e),
            };
            let (r, digest) = match kit::load_subject(&k.script, &k.cases, Apis::HOST) {
                Ok(subject) => (
                    kit::check(&k.golden, &kit::outputs(&subject, &k.cases)),
                    subject.digest(),
                ),
                Err(e) => (
                    kit::Report {
                        passed: Vec::new(),
                        failures: vec![format!("the script does not load: {e}")],
                    },
                    None,
                ),
            };
            // The result first: a report that cannot be written does not
            // hide it.
            for f in &r.failures {
                eprintln!("FAIL {f}");
            }
            if r.ok() {
                println!(
                    "ok: {} cases pass ({})",
                    r.passed.len(),
                    digest.as_deref().unwrap_or_default()
                );
            } else {
                eprintln!(
                    "{} of {} cases pass; {} problems",
                    r.passed.len(),
                    k.cases.as_array().map_or(0, Vec::len),
                    r.failures.len()
                );
            }
            if let Some(path) = report {
                let mut v = r.to_json();
                // The file name only: a report is shared (a CI artefact),
                // the author's local path is not part of it.
                v["script"] = serde_json::json!(
                    k.script
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                );
                v["script_digest"] = serde_json::json!(digest);
                v["api_supported"] = serde_json::json!(Apis::HOST.supported());
                if let Err(e) =
                    std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap_or_default())
                {
                    return failed(format!("cannot write {}: {e}", path.display()));
                }
            }
            if r.ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

/// Says why, and answers the exit status: 2 for a configuration to correct,
/// 1 for anything else.
fn fail(e: &Error) -> ExitCode {
    eprintln!("error: {}: {}", e.code, e.message);
    if let Some(d) = &e.detail {
        eprintln!("{d}");
    }
    let config_error = matches!(
        e.code,
        registry_types::RegistryCode::ConfigInvalid
            | registry_types::RegistryCode::ConfigUnknownKey
    );
    ExitCode::from(if config_error { 2 } else { 1 })
}

fn load(path: Option<&Path>, data: Option<PathBuf>) -> Result<Config, Error> {
    let mut c = match path {
        Some(p) => config::load(p)?,
        None if Path::new(DEFAULT_CONFIG).is_file() => config::load(Path::new(DEFAULT_CONFIG))?,
        None => Config::default(),
    };
    if let Some(d) = data {
        c.data.dir = d;
    }
    Ok(c)
}

fn print(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn main() -> ExitCode {
    // One TLS provider (rustls with ring) for every HTTP client in the
    // process: the S3 client and the OTLP exporter.
    registry_blob::install_crypto_provider();
    let cli = Cli::parse();
    match cli.command {
        Command::Check { config, data } => {
            let c = match load(config.as_deref(), data) {
                Ok(c) => c,
                Err(e) => return fail(&e),
            };
            if let Err(e) = registry_server::app::check_config(&c) {
                return fail(&e);
            }
            // `[extensions.repo_types]` are loaded as `serve` loads them, so
            // `check` refuses what `serve` would.
            let mut types = registry_server::app::type_registry();
            if let Err(e) = registry_server::app::load_extension_types(&c, &mut types) {
                return fail(&e);
            }
            println!("# the configuration is valid; effective values:");
            print!("{}", c.effective_toml());
            // Per-type first-fetch hold defaults (a proxy's own
            // first_fetch.hold wins).
            println!(
                "# repository types in this binary and [extensions] (default first-fetch hold):"
            );
            for t in types.all() {
                let m = t.manifest();
                println!(
                    "#   {} {}",
                    m.name,
                    registry_types::time::format_duration(m.default_hold)
                );
            }
            // Story 5.1 crit 6: each type's proxy timings (a proxy's own
            // config.proxy.metadata_refresh and sync win).
            println!("# proxy timings by repository type (metadata refresh, sync):");
            println!(
                "#   cran {} {}",
                registry_types::time::format_duration(c.cran.proxy.metadata_refresh.0),
                registry_types::time::format_duration(c.cran.proxy.sync.0)
            );
            println!(
                "#   pypi {} {}",
                registry_types::time::format_duration(c.pypi.proxy.metadata_refresh.0),
                registry_types::time::format_duration(c.pypi.proxy.sync.0)
            );
            // Story 3.1 crit 1: each adapter with its role, effective
            // timeout and egress (AD-59).
            println!("# scanner adapters (role, timeout, egress, pool, embedded):");
            if c.scanners.is_empty() {
                println!("#   (none)");
            }
            for (name, s) in &c.scanners {
                let hosts = if s.egress_hosts.is_empty() {
                    String::new()
                } else {
                    format!("({})", s.egress_hosts.join(","))
                };
                println!(
                    "#   {name} {} timeout={} egress={}{hosts} pool={} embedded={} media_types={}",
                    if s.required { "required" } else { "advisory" },
                    registry_types::time::format_duration(s.timeout.0),
                    s.egress.as_str(),
                    s.pool,
                    s.embedded,
                    s.media_types.join(","),
                );
            }
            ExitCode::SUCCESS
        }
        Command::Serve {
            data,
            config,
            listen,
            roles,
        } => {
            let mut c = match load(config.as_deref(), data) {
                Ok(c) => c,
                Err(e) => return fail(&e),
            };
            if let Some(l) = listen {
                c.server.listen = l;
            }
            if !roles.is_empty() {
                let mut parsed = Vec::new();
                for r in roles {
                    match r.as_str() {
                        "serve" => parsed.push(Role::Serve),
                        "scheduler" => parsed.push(Role::Scheduler),
                        other => {
                            return fail(&Error::new(
                                registry_types::RegistryCode::ConfigInvalid,
                                format!("`{other}` is not a role (serve, scheduler)"),
                            ));
                        }
                    }
                }
                c.server.roles = parsed;
            }
            serve(c)
        }
        Command::Org { conn, cmd } => {
            match Client::connect(&conn).and_then(|client| registry_cli::run_org(&client, &cmd)) {
                Ok(v) => {
                    print(&v);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        Command::Seed { conn, cmd } => {
            match Client::connect(&conn).and_then(|client| registry_cli::run_seed(&client, &cmd)) {
                Ok(v) => {
                    print(&v);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        Command::Fleet { conn, cmd } => {
            match Client::connect(&conn).and_then(|client| registry_cli::run_fleet(&client, &cmd)) {
                Ok(v) => {
                    print(&v);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        Command::Ext { cmd } => ext(cmd),
        Command::Repo { conn, cmd } => {
            match Client::connect(&conn).and_then(|client| registry_cli::run_repo(&client, &cmd)) {
                Ok(v) => {
                    print(&v);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
    }
}

fn serve(c: Config) -> ExitCode {
    let telemetry = match openseat_telemetry::init(&openseat_telemetry::TelemetryConfig {
        otlp_endpoint: c.telemetry.otlp_endpoint.clone(),
        service_name: c.telemetry.service_name.clone(),
        json_logs: c.telemetry.log_format == LogFormat::Json,
        // Measurement runs of a test build only (E09 story 3: the
        // first-sync load run); a release build has no such switch.
        count_store: cfg!(feature = "test-fixtures")
            && std::env::var_os("OPENSEAT_COUNT_STORE").is_some(),
    }) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = rt.block_on(async {
        match registry_server::start(c).await {
            Ok(running) => {
                println!("openseat-registry listening on http://{}", running.addr);
                println!("bootstrap admin token: {}", running.token_file.display());
                match running.wait_for_signal().await {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fail(&e),
                }
            }
            Err(e) => fail(&e),
        }
    });
    telemetry.shutdown();
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_types::RegistryCode;

    /// A start a slow machine failed asks for no change of configuration.
    #[test]
    fn only_a_configuration_error_exits_with_2() {
        let exit = |code| fail(&Error::new(code, "why"));
        assert_eq!(exit(RegistryCode::ConfigInvalid), ExitCode::from(2));
        for code in [RegistryCode::ExtLimitExceeded, RegistryCode::RequestBusy] {
            assert_eq!(exit(code), ExitCode::from(1), "{code:?}");
        }
    }
}
