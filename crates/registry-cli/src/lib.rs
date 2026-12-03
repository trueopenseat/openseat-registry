//! Admin subcommands of `openseat-registry` (spine AD-1). They reach the
//! registry only through the management API `/api/v1`, with the bootstrap
//! admin token (AD-43) until E02's tokens.

use clap::{Args, Subcommand};
use registry_types::{Error, RegistryCode, Result};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;

/// Where the API is and who calls it.
#[derive(Args, Clone, Debug)]
pub struct Connection {
    /// Base URL of the registry.
    #[arg(
        long,
        global = true,
        env = "OPENSEAT_REGISTRY_URL",
        default_value = "http://127.0.0.1:8470"
    )]
    pub url: String,
    /// File holding the admin token (default: <data>/bootstrap-admin.token).
    #[arg(long, global = true, env = "OPENSEAT_REGISTRY_TOKEN_FILE")]
    pub token_file: Option<PathBuf>,
    /// Data directory whose bootstrap token to use when no token file is named.
    #[arg(long, global = true, default_value = "/var/lib/openseat-registry")]
    pub data: PathBuf,
}

/// `openseat-registry org …`
#[derive(Subcommand, Clone, Debug)]
pub enum OrgCommand {
    /// Create an organisation.
    Create {
        name: String,
        #[arg(long)]
        display_name: Option<String>,
    },
    /// List organisations.
    List,
}

/// `openseat-registry repo …`
#[derive(Subcommand, Clone, Debug)]
pub enum RepoCommand {
    /// Create a repository.
    Create {
        org: String,
        name: String,
        /// hosted, proxy or virtual.
        #[arg(long, default_value = "hosted")]
        kind: String,
        /// Registered repository type, e.g. `stub` (test builds), `pypi`.
        #[arg(long = "type")]
        repo_type: String,
        /// public or private.
        #[arg(long, default_value = "public")]
        visibility: String,
    },
    /// List the repositories of an organisation.
    List { org: String },
}

/// `openseat-registry seed <org> <repo> --from lockfile <file>` or
/// `--from top-<N>`: starts a background seed that queues fetch-and-scan
/// of a proxy's packages before anyone asks for them (api-v1 `seedRepo`),
/// then follows it (`getSeed`) until it is done.
#[derive(Args, Clone, Debug)]
pub struct SeedCommand {
    pub org: String,
    pub repo: String,
    /// `lockfile` (then give the file) or `top-<N>`, e.g. `top-100`.
    #[arg(long)]
    pub from: String,
    /// The lockfile, with `--from lockfile`.
    pub file: Option<PathBuf>,
}

/// Parses a stub lockfile (E01 ships the stub format only; ecosystem
/// epics add theirs): one `name==version` or bare `name` per line, `#`
/// comments and blank lines ignored.
pub fn parse_lockfile(text: &str) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let word = |w: &str| !w.is_empty() && !w.contains(char::is_whitespace) && !w.contains('=');
        let entry = match line.split_once("==") {
            Some((name, version)) if word(name.trim()) && word(version.trim()) => {
                json!({ "name": name.trim(), "version": version.trim() })
            }
            None if word(line) => json!({ "name": line }),
            _ => {
                return Err(Error::new(
                    RegistryCode::RequestInvalid,
                    format!("lockfile line {}: expected name==version or name", n + 1),
                ));
            }
        };
        out.push(entry);
    }
    Ok(out)
}

/// Parses an `renv.lock` (E05 story 5.1): every package it pins from a
/// CRAN-like repository (`Source` `Repository`, or none given), with its
/// version. Packages from elsewhere (GitHub, Bioconductor, a local path)
/// are not this proxy's to seed and are left out.
pub fn parse_renv_lock(text: &str) -> Result<Vec<Value>> {
    let bad = |why: &str| Error::new(RegistryCode::RequestInvalid, format!("renv.lock: {why}"));
    let doc: Value = serde_json::from_str(text).map_err(|e| bad(&e.to_string()))?;
    let packages = doc
        .get("Packages")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("no `Packages` object"))?;
    let mut out = Vec::new();
    for (key, p) in packages {
        let name = p.get("Package").and_then(Value::as_str).unwrap_or(key);
        let source = p.get("Source").and_then(Value::as_str);
        if !matches!(source, None | Some("Repository" | "CRAN")) {
            continue;
        }
        let version = p
            .get("Version")
            .and_then(Value::as_str)
            .ok_or_else(|| bad(&format!("package `{name}` has no Version")))?;
        out.push(json!({ "name": name, "version": version }));
    }
    Ok(out)
}

/// Parses a lockfile by its format: an `renv.lock` (JSON), else the stub
/// format.
pub fn parse_any_lockfile(path: &std::path::Path, text: &str) -> Result<Vec<Value>> {
    let renv = path
        .file_name()
        .is_some_and(|n| n.to_string_lossy().ends_with(".lock"))
        || text.trim_start().starts_with('{');
    if renv {
        parse_renv_lock(text)
    } else {
        parse_lockfile(text)
    }
}

/// Runs `seed`; returns what to print.
pub fn run_seed(client: &Client, cmd: &SeedCommand) -> Result<Value> {
    let body = if cmd.from == "lockfile" {
        let path = cmd.file.as_ref().ok_or_else(|| {
            Error::new(RegistryCode::RequestInvalid, "--from lockfile needs a file")
        })?;
        let text = std::fs::read_to_string(path).map_err(|e| {
            Error::new(
                RegistryCode::RequestInvalid,
                format!("cannot read {}: {e}", path.display()),
            )
        })?;
        json!({ "packages": parse_any_lockfile(path, &text)? })
    } else if let Some(n) = cmd
        .from
        .strip_prefix("top-")
        .and_then(|n| n.parse::<u32>().ok())
    {
        json!({ "top": n })
    } else {
        return Err(Error::new(
            RegistryCode::RequestInvalid,
            format!("`{}` is not lockfile or top-<N>", cmd.from),
        ));
    };
    run_seed_polling(client, cmd, &body, Duration::from_millis(500))
}

/// Starts the seed and polls it every `every` until it is `done` (its
/// report) or `failed` (an error).
pub fn run_seed_polling(
    client: &Client,
    cmd: &SeedCommand,
    body: &Value,
    every: Duration,
) -> Result<Value> {
    let base = format!("/orgs/{}/repos/{}/seeds", cmd.org, cmd.repo);
    let started = client.post(&base, body)?;
    let id = started["id"].as_str().ok_or_else(|| {
        Error::new(
            RegistryCode::StoreUnavailable,
            "the registry did not name the seed it started",
        )
    })?;
    let mut last = started.clone();
    loop {
        match last["state"].as_str() {
            Some("done") => return Ok(last),
            Some("failed") => {
                return Err(Error::new(
                    RegistryCode::ProxyUpstreamUnreachable,
                    format!(
                        "seed {id} failed: {}",
                        last["error"]
                            .as_str()
                            .unwrap_or("its package list could not be read")
                    ),
                ));
            }
            _ => {}
        }
        if let (Some(done), Some(total)) = (last["processed"].as_i64(), last["total"].as_i64()) {
            eprintln!("seed {id}: {done}/{total} packages");
        }
        std::thread::sleep(every);
        last = client.get(&format!("{base}/{id}"))?;
    }
}

/// A client of the management API.
pub struct Client {
    agent: ureq::Agent,
    base: String,
    token: Option<String>,
}

impl Client {
    pub fn new(url: &str, token: Option<String>) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .into();
        Self {
            agent,
            base: url.trim_end_matches('/').to_owned(),
            token,
        }
    }

    /// Opens a client from the command line's connection options.
    pub fn connect(c: &Connection) -> Result<Self> {
        let path = c
            .token_file
            .clone()
            .unwrap_or_else(|| c.data.join("bootstrap-admin.token"));
        let token = std::fs::read_to_string(&path)
            .map(|t| t.trim().to_owned())
            .map_err(|e| {
                Error::new(
                    RegistryCode::AuthUnauthorized,
                    format!("cannot read the admin token file {}: {e}", path.display()),
                )
            })?;
        Ok(Self::new(&c.url, Some(token)))
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1{path}", self.base)
    }

    fn finish(
        &self,
        resp: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Value> {
        let mut resp = resp.map_err(|e| {
            Error::new(
                RegistryCode::StoreUnavailable,
                format!("cannot reach the registry: {e}"),
            )
        })?;
        let status = resp.status().as_u16();
        let body: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
        if status < 400 {
            return Ok(body);
        }
        Err(
            serde_json::from_value::<Error>(body.clone()).unwrap_or_else(|_| {
                Error::new(
                    RegistryCode::StoreUnavailable,
                    format!("the registry answered {status}"),
                )
            }),
        )
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        let mut req = self.agent.get(&self.url(path));
        if let Some(t) = &self.token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        self.finish(req.call())
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let mut req = self.agent.post(&self.url(path));
        if let Some(t) = &self.token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        self.finish(req.send_json(body))
    }
}

/// Follows `next_cursor` until the last page; returns every item as one
/// page (`{"items": [...], "next_cursor": null}`).
pub fn list_all(client: &Client, path: &str) -> Result<Value> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let url = match &cursor {
            Some(c) => format!("{path}?limit=100&cursor={c}"),
            None => format!("{path}?limit=100"),
        };
        let page = client.get(&url)?;
        if let Some(a) = page["items"].as_array() {
            items.extend(a.iter().cloned());
        }
        match page["next_cursor"].as_str() {
            Some(c) if !c.is_empty() && cursor.as_deref() != Some(c) => cursor = Some(c.to_owned()),
            _ => break,
        }
    }
    Ok(json!({ "items": items, "next_cursor": null }))
}

/// Runs an `org` subcommand; returns what to print.
pub fn run_org(client: &Client, cmd: &OrgCommand) -> Result<Value> {
    match cmd {
        OrgCommand::Create { name, display_name } => {
            let mut body = json!({ "name": name });
            if let Some(d) = display_name {
                body["display_name"] = json!(d);
            }
            client.post("/orgs", &body)
        }
        OrgCommand::List => list_all(client, "/orgs"),
    }
}

/// Runs a `repo` subcommand; returns what to print.
pub fn run_repo(client: &Client, cmd: &RepoCommand) -> Result<Value> {
    match cmd {
        RepoCommand::Create {
            org,
            name,
            kind,
            repo_type,
            visibility,
        } => client.post(
            &format!("/orgs/{org}/repos"),
            &json!({ "name": name, "kind": kind, "repo_type": repo_type, "visibility": visibility }),
        ),
        RepoCommand::List { org } => list_all(client, &format!("/orgs/{org}/repos")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renv_lockfiles_pin_cran_packages() {
        let text = r#"{
          "R": { "Version": "4.4.1", "Repositories": [{ "Name": "CRAN", "URL": "https://cran.example" }] },
          "Packages": {
            "praise": { "Package": "praise", "Version": "1.0.0", "Source": "Repository", "Repository": "CRAN" },
            "R6": { "Package": "R6", "Version": "2.5.1", "Source": "Repository" },
            "mine": { "Package": "mine", "Version": "0.1", "Source": "GitHub", "RemoteRepo": "mine" },
            "Biobase": { "Package": "Biobase", "Version": "2.66.0", "Source": "Bioconductor" }
          }
        }"#;
        let got = parse_renv_lock(text).unwrap();
        assert_eq!(
            got,
            vec![
                json!({ "name": "R6", "version": "2.5.1" }),
                json!({ "name": "praise", "version": "1.0.0" }),
            ]
        );
        assert!(parse_renv_lock("{}").is_err());
        assert!(parse_renv_lock(r#"{"Packages": {"a": {"Source": "Repository"}}}"#).is_err());
        let p = std::path::Path::new("renv.lock");
        assert_eq!(parse_any_lockfile(p, text).unwrap().len(), 2);
        let stub = std::path::Path::new("requirements.txt");
        assert_eq!(parse_any_lockfile(stub, "alpha==1.0\n").unwrap().len(), 1);
    }

    #[test]
    fn stub_lockfiles_parse() {
        let got = parse_lockfile("# pinned\nalpha==1.0\n\nbeta  # latest\n gamma == 2 \n").unwrap();
        assert_eq!(
            got,
            vec![
                json!({ "name": "alpha", "version": "1.0" }),
                json!({ "name": "beta" }),
                json!({ "name": "gamma", "version": "2" }),
            ]
        );
        assert!(parse_lockfile("a b c").is_err());
        assert!(parse_lockfile("==1").is_err());
        for bad in ["a b==1", "a==b==c", "a==1 0", "a==", "a=b", "a==1=2"] {
            let e = parse_lockfile(&format!("ok==1\n{bad}\n")).unwrap_err();
            assert!(e.message.contains("line 2"), "{bad}: {}", e.message);
        }
    }
}
