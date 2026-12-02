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
