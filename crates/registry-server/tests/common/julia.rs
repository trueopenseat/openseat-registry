//! Julia fixtures for the `julia` type's tests: tarball uploads,
//! repositories, `julia_refresh` tokens, and reads of the rendered
//! registry (waited for as rendered documents, never only as decisions).

use super::{Backend, Reg, Resp};
use registry_eco_julia::fixture::Pkg;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;

pub const TARBALL: &str = registry_eco_julia::TARBALL_MEDIA_TYPE;

/// UUIDs of the fixtures (`AcmeUtils` depends on `AcmeCore` and the
/// `Dates` standard library).
pub const UTILS: &str = "7876af07-990d-54b4-ab0e-23690620f79a";
pub const CORE: &str = "0d3c1e4b-5a6f-4c7d-8e9f-a0b1c2d3e4f5";
pub const DATES: &str = "ade2ca70-3891-5945-98fb-dc099432e06a";

pub fn core(version: &str) -> Pkg {
    Pkg::new("AcmeCore", CORE, version).compat("julia", "1.6")
}

pub fn utils(version: &str) -> Pkg {
    Pkg::new("AcmeUtils", UTILS, version)
        .dep("AcmeCore", CORE, Some("0.1"))
        .dep("Dates", DATES, None)
        .compat("julia", "1.6")
}

/// A required scanner over Julia tarballs, run as an external worker.
pub fn scanner() -> String {
    format!("[scanners.stub]\nrequired = true\nmedia_types = [\"{TARBALL}\"]\negress = \"none\"\n")
}

/// A registry with the Julia scanner running and `extra` config.
pub async fn start(b: Backend, extra: &str) -> (Reg, tokio::sync::watch::Sender<bool>) {
    start_clocked(
        b,
        extra,
        std::sync::Arc::new(registry_types::time::SystemClock),
    )
    .await
}

/// As [`start`], with `clock` as the registry's "now".
pub async fn start_clocked(
    b: Backend,
    extra: &str,
    clock: registry_types::time::SharedClock,
) -> (Reg, tokio::sync::watch::Sender<bool>) {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "{}\n{extra}",
        super::config_text_with(b, dir.path(), &scanner()).await
    );
    let reg =
        super::start_text_clocked(b, dir, &text, registry_server::app::type_registry(), clock)
            .await;
    let stop = super::npm::scan(&reg);
    (reg, stop)
}

/// The clean stub scanner over `reg` again (after the one [`start`]
/// runs was stopped).
pub fn scanner_for(reg: &Reg) -> tokio::sync::watch::Sender<bool> {
    super::npm::scan(reg)
}

/// Creates org `default` (once) and a hosted `julia` repository.
pub async fn repo(reg: &Reg, name: &str, visibility: &str) -> Value {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status.is_success() || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "hosted", "repo_type": "julia",
                    "visibility": visibility }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    r.json()
}

/// PUTs a package tarball to `repo` with `token`.
pub async fn upload_bytes(reg: &Reg, repo: &str, token: &str, p: &Pkg, bytes: Vec<u8>) -> Resp {
    reg.send(
        reg.http
            .put(format!(
                "{}/default/{repo}/upload/{}/{}",
                reg.base, p.name, p.version
            ))
            .bearer_auth(token)
            .body(bytes),
    )
    .await
}

pub async fn upload(reg: &Reg, repo: &str, token: &str, p: &Pkg) -> Resp {
    upload_bytes(reg, repo, token, p, p.tarball()).await
}

/// Uploads with the bootstrap token, waits for the decision to be
/// published and for the registry to list the version; its decision id.
pub async fn publish(reg: &Reg, repo: &str, p: &Pkg) -> String {
    let r = upload(reg, repo, &reg.token, p).await;
    assert_eq!(
        r.status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    reg.wait_state(&id, "published").await;
    let (name, version) = (p.name.clone(), p.version.clone());
    wait_registry(reg, repo, &reg.token, |r| r.lists(&name, &version)).await;
    id
}

/// A registry as a client reads it: `/registries`, then its tarball.
#[derive(Clone, Debug)]
pub struct Registry {
    pub uuid: String,
    pub hash: String,
    pub tarball: Vec<u8>,
    pub files: BTreeMap<String, String>,
}

impl Registry {
    /// Whether `Versions.toml` of `name` lists `version`.
    pub fn lists(&self, name: &str, version: &str) -> bool {
        let dir = registry_eco_julia::name::registry_path(name);
        self.files
            .get(&format!("{dir}/Versions.toml"))
            .is_some_and(|v| v.contains(&format!("[\"{version}\"]")))
    }

    /// The `git-tree-sha1` `Versions.toml` gives `name` `version`.
    pub fn tree_of(&self, name: &str, version: &str) -> Option<String> {
        let dir = registry_eco_julia::name::registry_path(name);
        let v: toml::Table = self
            .files
            .get(&format!("{dir}/Versions.toml"))?
            .parse()
            .ok()?;
        v.get(version)?
            .get("git-tree-sha1")?
            .as_str()
            .map(str::to_owned)
    }
}

/// The file texts of a registry tarball.
pub fn untar(gz: &[u8]) -> BTreeMap<String, String> {
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(gz));
    let mut out = BTreeMap::new();
    for e in ar.entries().unwrap() {
        let mut e = e.unwrap();
        if e.header().entry_type().is_dir() {
            continue;
        }
        let path = e.path().unwrap().to_string_lossy().into_owned();
        let mut s = String::new();
        e.read_to_string(&mut s).unwrap();
        out.insert(path, s);
    }
    out
}

/// GET with a bearer token.
pub async fn get(reg: &Reg, path: &str, token: &str) -> Resp {
    reg.send(
        reg.http
            .get(format!("{}{path}", reg.base))
            .bearer_auth(token),
    )
    .await
}

/// The registry `repo` serves now, read with `token`.
pub async fn registry(reg: &Reg, repo: &str, token: &str) -> Option<Registry> {
    let r = get(reg, &format!("/default/{repo}/registries"), token).await;
    if r.status != StatusCode::OK {
        return None;
    }
    let line = String::from_utf8(r.body).ok()?;
    let path = line.trim().strip_prefix("/registry/")?;
    let (uuid, hash) = path.split_once('/')?;
    let t = get(
        reg,
        &format!("/default/{repo}/registry/{uuid}/{hash}"),
        token,
    )
    .await;
    if t.status != StatusCode::OK {
        return None;
    }
    Some(Registry {
        uuid: uuid.to_owned(),
        hash: hash.to_owned(),
        files: untar(&t.body),
        tarball: t.body,
    })
}

/// Waits until the registry `repo` serves satisfies `check`.
pub async fn wait_registry(
    reg: &Reg,
    repo: &str,
    token: &str,
    check: impl Fn(&Registry) -> bool,
) -> Registry {
    for _ in 0..800 {
        if let Some(r) = registry(reg, repo, token).await
            && check(&r)
        {
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!(
        "the registry of {repo} never held: {:?}",
        registry(reg, repo, token).await.map(|r| r.files)
    );
}

/// A user `login` with role `reader` on `default/{repo}` and a
/// `julia_refresh` token reading it: (user id, the create answer).
pub async fn refresh_token(reg: &Reg, login: &str, repo: &str) -> (String, Value) {
    let u = reg.post("/api/v1/users", json!({ "login": login })).await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
    let id = u.json()["id"].as_str().unwrap().to_owned();
    let b = reg
        .post(
            &format!("/api/v1/users/{id}/roles"),
            json!({ "role": "reader", "resource": format!("default/{repo}") }),
        )
        .await;
    assert!(b.status.is_success(), "{}", b.json());
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "julia_refresh", "name": format!("{login} julia"), "owner": id,
                    "grants": [{ "action": "read", "resource": format!("default/{repo}") }] }),
        )
        .await;
    assert_eq!(t.status, StatusCode::CREATED, "{}", t.json());
    (id, t.json())
}

/// A refresh at `refresh_url` with `refresh`: the answer.
pub async fn refresh(reg: &Reg, refresh: &str) -> Resp {
    get(reg, "/oauth/julia/refresh", refresh).await
}

/// The fields of an `auth.toml` text.
pub fn auth_toml(text: &str) -> toml::Table {
    text.parse().unwrap()
}

/// Story 9.2: creates org `default` (once) and a `julia` repository of
/// `kind` (`hosted`, `proxy`, `virtual`) with `config`.
pub async fn repo_of(reg: &Reg, name: &str, kind: &str, visibility: &str, config: Value) -> Value {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status.is_success() || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": kind, "repo_type": "julia",
                    "visibility": visibility, "config": config }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    r.json()
}

/// A public `julia` proxy of the Pkg server at `upstream`.
pub async fn proxy(reg: &Reg, name: &str, upstream: &str, extra: Value) -> Value {
    let mut config = json!({ "upstream": { "url": upstream } });
    if let (Some(c), Some(e)) = (config.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            c.insert(k.clone(), v.clone());
        }
    }
    repo_of(reg, name, "proxy", "public", config).await
}

/// A public virtual `julia` repository over `members`, in order.
pub async fn virtual_of(reg: &Reg, name: &str, members: &[&str]) -> Value {
    repo_of(
        reg,
        name,
        "virtual",
        "public",
        json!({ "members": members }),
    )
    .await
}

/// Every registry a Pkg server path serves (`/default/julia`,
/// `/default/julia@2030-03-10`): `registries`, then each tarball, in order.
pub async fn registries_at(reg: &Reg, base: &str, token: &str) -> Option<Vec<Registry>> {
    let r = get(reg, &format!("{base}/registries"), token).await;
    if r.status != StatusCode::OK {
        return None;
    }
    let text = String::from_utf8(r.body).ok()?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let path = line.trim().strip_prefix("/registry/")?;
        let (uuid, hash) = path.split_once('/')?;
        let t = get(reg, &format!("{base}/registry/{uuid}/{hash}"), token).await;
        if t.status != StatusCode::OK {
            return None;
        }
        out.push(Registry {
            uuid: uuid.to_owned(),
            hash: hash.to_owned(),
            files: untar(&t.body),
            tarball: t.body,
        });
    }
    Some(out)
}

/// Waits until the registries at `base` satisfy `check`.
pub async fn wait_registries(
    reg: &Reg,
    base: &str,
    check: impl Fn(&[Registry]) -> bool,
) -> Vec<Registry> {
    for _ in 0..1200 {
        if let Some(r) = registries_at(reg, base, &reg.token).await
            && check(&r)
        {
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!(
        "the registries at {base} never held: {:?}",
        registries_at(reg, base, &reg.token)
            .await
            .map(|r| r.into_iter().map(|r| (r.uuid, r.files)).collect::<Vec<_>>())
    );
}

/// The status line (`HTTP/1.1 403 artifact.quarantined`) of a GET of
/// `path`, read off the wire: the reason phrase Pkg prints.
pub async fn status_line(reg: &Reg, path: &str) -> String {
    status_line_as(reg, path, Some(&reg.token)).await
}

/// [`status_line`] with `token` as the bearer credential, or none.
pub async fn status_line_as(reg: &Reg, path: &str, token: Option<&str>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = reg.base.trim_start_matches("http://").to_owned();
    let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let auth = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(40), s.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}
