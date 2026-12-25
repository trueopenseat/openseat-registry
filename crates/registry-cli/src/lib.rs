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

/// `openseat-registry fleet …` (E06 story 6.7).
#[derive(Subcommand, Clone, Debug)]
pub enum FleetCommand {
    /// Show the nodes, the fleet floor, and which features wait for it.
    Status,
    /// Let no node older than this one open the store again, so that the
    /// features older nodes would misread can be used. It cannot be undone:
    /// after it, a rollback means restoring a backup. Refused while an older
    /// node runs.
    Finalize {
        /// Raise the floor to this level only (default: the level of the node
        /// that answers).
        #[arg(long)]
        to: Option<i64>,
        /// You have stopped, not paused, every node of a build that does not
        /// record itself. Needed once, on a Postgres store made by such a
        /// build: the registry cannot see those nodes, and one that still
        /// runs would serve files it should refuse.
        #[arg(long)]
        all_nodes_upgraded: bool,
    },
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
    /// Story 5.3 (OQ-5): import the set as a historical snapshot dated
    /// `YYYY-MM-DD`, before the proxy first observed anything. Pinned
    /// versions are imported as pinned; a bare name takes the version its
    /// upstream listed as current that day (a CRAN archive date).
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub as_of: Option<String>,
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

/// Parses a lockfile for a repository of `repo_type` (one parser per
/// type): for `pypi`, `uv.lock` as a uv lockfile and anything else as pip
/// requirements; for every other type, an `renv.lock` or the stub format
/// ([`parse_any_lockfile`]).
pub fn parse_lockfile_for(repo_type: &str, file_name: &str, text: &str) -> Result<Vec<Value>> {
    match repo_type {
        "pypi" if file_name == "uv.lock" => parse_uv_lock(text),
        "pypi" => parse_requirements(text),
        // E08 story 8.1: npm's `package-lock.json` (and its
        // `npm-shrinkwrap.json` twin).
        "npm" => parse_package_lock(text),
        _ => parse_any_lockfile(std::path::Path::new(file_name), text),
    }
}

fn lock_error(line: usize, problem: &str) -> Error {
    Error::new(
        RegistryCode::RequestInvalid,
        format!("lockfile line {line}: {problem}"),
    )
}

/// Parses pip requirements (`pip freeze`, `uv pip compile`): one
/// requirement per logical line (`\` continues a line), `#` comments,
/// option lines (`-r`, `--index-url`, `-e`, …) skipped, environment
/// markers and `--hash` options ignored. `name==version` (or `===`) seeds
/// that version; any other requirement seeds the name, whose newest
/// versions the registry picks.
pub fn parse_requirements(text: &str) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    let mut logical = String::new();
    let mut first_line = 0;
    let lines: Vec<&str> = text.lines().collect();
    for (n, raw) in lines.iter().enumerate() {
        if logical.is_empty() {
            first_line = n + 1;
        }
        // A comment starts at `#` at the line's start or after whitespace.
        let mut line = *raw;
        if let Some(i) = line
            .char_indices()
            .find(|&(i, c)| c == '#' && (i == 0 || line[..i].ends_with(char::is_whitespace)))
            .map(|(i, _)| i)
        {
            line = &line[..i];
        }
        let last = n + 1 == lines.len();
        if let Some(cont) = line.trim_end().strip_suffix('\\') {
            logical.push_str(cont);
            logical.push(' ');
            // A continuation on the last line ends the requirement.
            if !last {
                continue;
            }
        } else {
            logical.push_str(line);
        }
        let req = std::mem::take(&mut logical);
        let req = req.trim();
        if req.is_empty() || req.starts_with('-') {
            continue;
        }
        // Markers and per-requirement options (`--hash`, after any
        // whitespace) do not change what is seeded.
        let req = req.split(';').next().unwrap_or("");
        let cut = req
            .match_indices("--")
            .map(|(i, _)| i)
            .find(|&i| req[..i].ends_with(char::is_whitespace))
            .unwrap_or(req.len());
        let req = req[..cut].trim();
        let name_end = req
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
            .unwrap_or(req.len());
        let name = &req[..name_end];
        if name.is_empty()
            || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !name.ends_with(|c: char| c.is_ascii_alphanumeric())
        {
            return Err(lock_error(
                first_line,
                "expected a requirement such as name==1.0",
            ));
        }
        let mut rest = req[name_end..].trim_start();
        if let Some(r) = rest.strip_prefix('[') {
            let Some(close) = r.find(']') else {
                return Err(lock_error(first_line, "an extras list is not closed"));
            };
            rest = r[close + 1..].trim_start();
        }
        // A direct reference (`name @ url`) is not on an index: seeding it
        // by name would fetch whatever the upstream has under that name.
        if rest.starts_with('@') {
            continue;
        }
        let pinned = rest
            .strip_prefix("===")
            .or_else(|| rest.strip_prefix("=="))
            .map(str::trim)
            .filter(|v| {
                !v.is_empty() && !v.contains(|c: char| c == ',' || c == '*' || c.is_whitespace())
            });
        out.push(match pinned {
            Some(v) => json!({ "name": name, "version": v }),
            None => json!({ "name": name }),
        });
    }
    Ok(out)
}

/// Parses a `uv.lock`: every `[[package]]` from a registry, at its locked
/// version. The project itself and editable, path, git or URL sources are
/// not on an index and are left out.
pub fn parse_uv_lock(text: &str) -> Result<Vec<Value>> {
    let doc: toml::Table = toml::from_str(text).map_err(|e| {
        Error::new(
            RegistryCode::RequestInvalid,
            format!("the uv.lock is not TOML: {}", e.message()),
        )
    })?;
    let mut out = Vec::new();
    for (i, p) in doc
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let name = p.get("name").and_then(toml::Value::as_str);
        let version = p.get("version").and_then(toml::Value::as_str);
        let from_registry = p
            .get("source")
            .and_then(toml::Value::as_table)
            .is_some_and(|s| s.contains_key("registry"));
        match (name, version) {
            (Some(n), Some(v)) if from_registry => {
                out.push(json!({ "name": n, "version": v }));
            }
            (Some(_), _) => {}
            (None, _) => {
                return Err(Error::new(
                    RegistryCode::RequestInvalid,
                    format!("uv.lock package {} has no name", i + 1),
                ));
            }
        }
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

/// Parses an npm `package-lock.json` (lockfile versions 1, 2 and 3):
/// every package it locks from a registry, at its version, once. The
/// project itself, linked workspaces, bundled dependencies and packages
/// from git, a file or a URL other than a registry tarball are not this
/// proxy's to seed and are left out. An alias (`"x": "npm:y@1"`) seeds
/// the real name.
pub fn parse_package_lock(text: &str) -> Result<Vec<Value>> {
    let bad = |why: &str| {
        Error::new(
            RegistryCode::RequestInvalid,
            format!("package-lock.json: {why}"),
        )
    };
    let doc: Value = serde_json::from_str(text).map_err(|e| bad(&e.to_string()))?;
    let doc = doc.as_object().ok_or_else(|| bad("not a JSON object"))?;
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let mut push = |name: &str, version: &str, entry: &Value| {
        let from_registry = match entry.get("resolved").and_then(Value::as_str) {
            Some(r) => {
                // A registry may sign its tarball URLs (`….tgz?token=…`).
                let path = r.split(['?', '#']).next().unwrap_or(r);
                (r.starts_with("https://") || r.starts_with("http://")) && path.ends_with(".tgz")
            }
            // Lockfile v1 without `resolved` (an offline install): a
            // plain version is a registry one.
            None => true,
        };
        let plain = !version.is_empty()
            && version.starts_with(|c: char| c.is_ascii_digit())
            && !version.contains([':', '/', ' ']);
        if from_registry && plain && seen.insert((name.to_owned(), version.to_owned())) {
            out.push(json!({ "name": name, "version": version }));
        }
    };
    if let Some(packages) = doc.get("packages").and_then(Value::as_object) {
        for (path, p) in packages {
            let Some(at) = path.rfind("node_modules/") else {
                // "" is the project; other paths are workspaces.
                continue;
            };
            if p.get("link") == Some(&Value::Bool(true))
                || p.get("inBundle") == Some(&Value::Bool(true))
            {
                continue;
            }
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&path[at + "node_modules/".len()..]);
            let Some(version) = p.get("version").and_then(Value::as_str) else {
                continue;
            };
            push(name, version, p);
        }
        return Ok(out);
    }
    if let Some(deps) = doc.get("dependencies").and_then(Value::as_object) {
        let mut todo: Vec<&serde_json::Map<String, Value>> = vec![deps];
        while let Some(deps) = todo.pop() {
            for (name, d) in deps {
                if d.get("bundled") == Some(&Value::Bool(true)) {
                    continue;
                }
                let version = d.get("version").and_then(Value::as_str).unwrap_or("");
                // `npm:real@1.0.0`: an alias of another package.
                match version
                    .strip_prefix("npm:")
                    .and_then(|a| a.rsplit_once('@'))
                {
                    Some((real, v)) if !real.is_empty() => push(real, v, d),
                    _ => push(name, version, d),
                }
                if let Some(inner) = d.get("dependencies").and_then(Value::as_object) {
                    todo.push(inner);
                }
            }
        }
        return Ok(out);
    }
    Err(bad("no `packages` or `dependencies` object"))
}

/// Parses a lockfile by its format: an `renv.lock` (JSON), else the stub
/// format.
pub fn parse_any_lockfile(path: &std::path::Path, text: &str) -> Result<Vec<Value>> {
    let renv = path
        .file_name()
        .is_some_and(|n| n.to_string_lossy().ends_with("renv.lock"))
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
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // The repository's type picks the parser, never the file name alone.
        let repo = client.get(&format!("/orgs/{}/repos/{}", cmd.org, cmd.repo))?;
        let repo_type = repo["repo_type"].as_str().unwrap_or_default();
        json!({ "packages": parse_lockfile_for(repo_type, &file_name, &text)? })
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
    let mut body = body;
    if let Some(d) = &cmd.as_of {
        body["as_of"] = json!(d);
    }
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

/// Runs a `fleet` subcommand; returns what to print.
pub fn run_fleet(client: &Client, cmd: &FleetCommand) -> Result<Value> {
    match cmd {
        FleetCommand::Status => client.get("/fleet"),
        FleetCommand::Finalize {
            to,
            all_nodes_upgraded,
        } => {
            let mut body = json!({ "all_nodes_upgraded": all_nodes_upgraded });
            if let Some(to) = to {
                body["to"] = json!(to);
            }
            client.post("/fleet/finalize", &body)
        }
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
    fn requirements_parse() {
        let text = "# pip freeze\n--index-url https://example/simple\n-r base.txt\nnumpy==2.1.3 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n\npandas[performance]==2.2.3 ; python_version >= \"3.9\"  # via x\nrequests>=2,<3\nscipy===1.14.1\nflask\nurllib3==2.*\nmy-lib @ https://example/my_lib-1.0.whl\n";
        let got = parse_requirements(text).unwrap();
        assert_eq!(
            got,
            vec![
                json!({ "name": "numpy", "version": "2.1.3" }),
                json!({ "name": "pandas", "version": "2.2.3" }),
                json!({ "name": "requests" }),
                json!({ "name": "scipy", "version": "1.14.1" }),
                json!({ "name": "flask" }),
                json!({ "name": "urllib3" }),
            ],
            "a direct reference (my-lib @ url) is not seeded"
        );
        // A continuation on the last line; options after a tab.
        assert_eq!(
            parse_requirements("a==1.0\t--hash=sha256:aa\nc==2.0 \\").unwrap(),
            vec![
                json!({ "name": "a", "version": "1.0" }),
                json!({ "name": "c", "version": "2.0" })
            ]
        );
        let e = parse_requirements("ok==1\n==2\n").unwrap_err();
        assert!(e.message.contains("line 2"), "{}", e.message);
        assert!(parse_requirements("a[x==1\n").is_err());
        assert_eq!(
            parse_lockfile_for("pypi", "requirements-dev.txt", "a==1\n").unwrap(),
            vec![json!({ "name": "a", "version": "1" })]
        );
        // Another type's `.txt` lockfile keeps its own (stub) format.
        assert_eq!(
            parse_lockfile_for("stub", "packages.txt", "@scope/x==1\n").unwrap(),
            vec![json!({ "name": "@scope/x", "version": "1" })]
        );
    }

    #[test]
    fn uv_locks_parse() {
        let text = r#"version = 1
requires-python = ">=3.12"

[[package]]
name = "me"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "numpy"
version = "2.1.3"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://x/numpy-2.1.3.tar.gz", hash = "sha256:aa" }

[[package]]
name = "pandas"
version = "2.2.3"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "numpy" }]

[[package]]
name = "vendored"
version = "1.0"
source = { git = "https://example/v.git" }
"#;
        let got = parse_lockfile_for("pypi", "uv.lock", text).unwrap();
        assert_eq!(
            got,
            vec![
                json!({ "name": "numpy", "version": "2.1.3" }),
                json!({ "name": "pandas", "version": "2.2.3" }),
            ]
        );
        assert!(parse_uv_lock("[[package]\n").is_err());
        assert!(parse_uv_lock("[[package]]\nversion = \"1\"\n").is_err());
    }

    #[test]
    fn package_locks_seed_registry_packages() {
        let v3 = r#"{"name": "app", "lockfileVersion": 3, "packages": {
            "": {"name": "app", "dependencies": {"left-pad": "^1"}},
            "node_modules/left-pad": {"version": "1.3.0",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
            "node_modules/a/node_modules/@acme/utils": {"version": "2.0.0-rc.1",
                "resolved": "https://registry.npmjs.org/@acme/utils/-/utils-2.0.0-rc.1.tgz"},
            "node_modules/alias": {"name": "real", "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/real/-/real-1.0.0.tgz"},
            "node_modules/gitdep": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/y.git#abc"},
            "node_modules/local": {"resolved": "packages/local", "link": true},
            "node_modules/bundled": {"version": "1.0.0", "inBundle": true},
            "packages/local": {"version": "0.0.1"},
            "node_modules/signed": {"version": "1.0.0", "resolved": "https://r/signed/-/signed-1.0.0.tgz?token=x#f"},
            "node_modules/dup": {"version": "1.0.0", "resolved": "https://r/dup/-/dup-1.0.0.tgz"},
            "node_modules/x/node_modules/dup": {"version": "1.0.0", "resolved": "https://r/dup/-/dup-1.0.0.tgz"}
        }}"#;
        let got = parse_lockfile_for("npm", "package-lock.json", v3).unwrap();
        assert_eq!(
            got,
            vec![
                json!({"name": "@acme/utils", "version": "2.0.0-rc.1"}),
                json!({"name": "real", "version": "1.0.0"}),
                json!({"name": "dup", "version": "1.0.0"}),
                json!({"name": "left-pad", "version": "1.3.0"}),
                json!({"name": "signed", "version": "1.0.0"}),
            ]
        );
        let v1 = r#"{"lockfileVersion": 1, "dependencies": {
            "a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                  "dependencies": {"b": {"version": "2.0.0"}}},
            "c": {"version": "file:../c"},
            "d": {"version": "npm:e@3.0.0"},
            "f": {"version": "1.0.0", "bundled": true}
        }}"#;
        let mut got = parse_package_lock(v1).unwrap();
        got.sort_by_key(|v| v["name"].as_str().unwrap().to_owned());
        assert_eq!(
            got,
            vec![
                json!({"name": "a", "version": "1.0.0"}),
                json!({"name": "b", "version": "2.0.0"}),
                json!({"name": "e", "version": "3.0.0"}),
            ]
        );
        for bad in ["[]", "{", "{}"] {
            assert_eq!(
                parse_package_lock(bad).unwrap_err().code,
                RegistryCode::RequestInvalid,
                "{bad}"
            );
        }
    }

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
        let stub = std::path::Path::new("pins.lock");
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
