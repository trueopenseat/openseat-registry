//! E10 story 10.1 crit 4 (R2, R9; OKR-1 for agent clients): the pinned
//! Claude Code of `conformance/client/claude/package.json`, run as the real
//! program, adds an organisation's agent plugin marketplace and installs a
//! plugin pinned by sha256, from a public repository and from a private
//! one whose marketplace source carries a `headersHelper` printing an
//! `osr_` bearer token; a wrong pin is refused by the client, and the
//! private repository answers the uniform `401` without the header.
//!
//! Claude Code downloads `archive` sources over `https://` only, and never
//! from a loopback host, so the registry is reached through a TLS front
//! this test runs on a non-loopback address of this machine (a test CA the
//! client trusts through `NODE_EXTRA_CA_CERTS`); the registry's
//! `public_url` is that front, so the marketplace's archive URLs are on
//! its origin. The client is installed with this machine's `npm` into
//! `CARGO_TARGET_TMPDIR` (from registry.npmjs.org) on first use.
//! `REGISTRY_TEST_REQUIRE_CLAUDE` (CI) makes a missing Node, npm, client
//! or non-loopback address a failure; without it the run is reported as
//! not made. On SQLite, and Postgres with `REGISTRY_TEST_POSTGRES_URL`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, Reg, backends, config_text_with, sha256_hex, start_text};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

fn required() -> bool {
    std::env::var_os("REGISTRY_TEST_REQUIRE_CLAUDE").is_some_and(|v| !v.is_empty())
}

/// Stops the run: a failure when the client is required, else a note.
fn not_run(why: &str) -> Option<()> {
    assert!(!required(), "REGISTRY_TEST_REQUIRE_CLAUDE is set: {why}");
    eprintln!("Claude Code conformance not run: {why}");
    None
}

fn pins() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/client/claude/package.json")
}

/// The pinned client's version, from the pin file.
fn pinned() -> String {
    let p: Value = serde_json::from_slice(&std::fs::read(pins()).unwrap()).unwrap();
    p["dependencies"]["@anthropic-ai/claude-code"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The pinned `claude` binary, installed once per pin file. The npm
/// package's own launcher needs its postinstall script; the install runs
/// none and uses the platform package's binary directly.
fn client() -> Option<PathBuf> {
    static BIN: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    let r = BIN.get_or_init(|| {
        let platform = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => "linux-x64",
            ("linux", "aarch64") => "linux-arm64",
            ("macos", "x86_64") => "darwin-x64",
            ("macos", "aarch64") => "darwin-arm64",
            (os, arch) => return Err(format!("no pinned client for {os}/{arch}")),
        };
        let text = std::fs::read_to_string(pins()).unwrap();
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("claude-client");
        let bin = dir
            .join("node_modules/@anthropic-ai")
            .join(format!("claude-code-{platform}"))
            .join("claude");
        let stamp = dir.join("osr-pins.json");
        if std::fs::read_to_string(&stamp).ok().as_deref() != Some(text.as_str()) {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("package.json"), &text).unwrap();
            let npm = std::env::var("NPM").unwrap_or_else(|_| "npm".to_owned());
            let out = Command::new(&npm)
                .args([
                    "install",
                    "--no-package-lock",
                    "--ignore-scripts",
                    "--no-audit",
                    "--no-fund",
                    "--registry",
                    "https://registry.npmjs.org/",
                ])
                .current_dir(&dir)
                .output()
                .map_err(|e| format!("running {npm} (Node and npm are needed): {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "installing the pinned client (needs registry.npmjs.org): {}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            std::fs::write(&stamp, text).unwrap();
        }
        let out = Command::new(&bin)
            .arg("--version")
            .output()
            .map_err(|e| format!("running {}: {e}", bin.display()))?;
        let version = String::from_utf8_lossy(&out.stdout);
        if !version.starts_with(&pinned()) {
            return Err(format!("{} is {version}, not {}", bin.display(), pinned()));
        }
        Ok(bin)
    });
    match r {
        Ok(b) => Some(b.clone()),
        Err(e) => {
            not_run(e);
            None
        }
    }
}

/// An address of this machine other than loopback: the one it routes
/// public traffic from (no packet is sent).
fn non_loopback() -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// A test CA and a server certificate for `ip` it signed: (CA PEM, the
/// server's chain and key).
fn tls_for(
    ip: IpAddr,
) -> (
    String,
    Vec<rustls_pki_types::CertificateDer<'static>>,
    rustls_pki_types::PrivateKeyDer<'static>,
) {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "openseat registry test CA");
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca, &ca_key);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf = CertificateParams::default();
    leaf.subject_alt_names = vec![SanType::IpAddress(ip)];
    leaf.distinguished_name
        .push(DnType::CommonName, ip.to_string());
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = leaf.signed_by(&key, &issuer).unwrap();
    let pem = {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(ca_cert.der());
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    };
    (
        pem,
        vec![cert.der().clone()],
        rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
}

/// A TLS front on `listener` that forwards each connection's bytes to
/// `to` (the registry, on loopback).
fn front(
    listener: tokio::net::TcpListener,
    to: SocketAddr,
    chain: Vec<rustls_pki_types::CertificateDer<'static>>,
    key: rustls_pki_types::PrivateKeyDer<'static>,
) -> tokio::task::JoinHandle<()> {
    registry_blob::install_crypto_provider();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut plain) = tokio::net::TcpStream::connect(to).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut plain).await;
            });
        }
    })
}

/// A registry behind a TLS front: (registry, front URL, CA file, front).
async fn start(
    b: Backend,
    work: &Path,
) -> Option<(Reg, String, PathBuf, tokio::task::JoinHandle<()>)> {
    let Some(ip) = non_loopback() else {
        not_run(
            "this machine has no non-loopback address (Claude Code downloads no archive from loopback)",
        );
        return None;
    };
    // Code review 10.1 F268 (V5): a front that cannot bind is a failure
    // when the client is required, not a silent pass.
    let listener = match tokio::net::TcpListener::bind(SocketAddr::new(ip, 0)).await {
        Ok(l) => l,
        Err(e) => {
            not_run(&format!("binding the TLS front on {ip}: {e}"));
            return None;
        }
    };
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let text = config_text_with(b, dir.path(), "").await.replacen(
        "listen = \"127.0.0.1:0\"",
        &format!("listen = \"127.0.0.1:0\"\npublic_url = \"{origin}\""),
        1,
    );
    let reg = start_text(b, dir, &text).await;
    let (ca, chain, key) = tls_for(ip);
    let ca_file = work.join("ca.pem");
    std::fs::write(&ca_file, ca).unwrap();
    let to = reg.running.as_ref().unwrap().addr;
    let task = front(listener, to, chain, key);
    Some((reg, origin, ca_file, task))
}

/// One `claude` run in its own configuration directory, with no proxy
/// (the front is on this machine) and nothing sent anywhere but there.
async fn claude(bin: &Path, home: &Path, ca: &Path, args: &[&str]) -> Output {
    let mut c = tokio::process::Command::new(bin);
    c.args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("CLAUDE_CONFIG_DIR", home.join("config"))
        .env("NODE_EXTRA_CA_CERTS", ca)
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
        .env("DISABLE_AUTOUPDATER", "1")
        .env("DISABLE_TELEMETRY", "1")
        .env("NO_COLOR", "1")
        .kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(180), c.output()).await {
        Ok(out) => out.unwrap(),
        Err(_) => panic!("claude {args:?} did not finish within 180 s"),
    }
}

fn show(o: &Output) -> String {
    format!(
        "exit {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// A plugin zip, its root one directory down as a packed directory is.
fn plugin(name: &str, version: &str) -> Vec<u8> {
    let manifest = json!({ "name": name, "version": version, "description": "Tools for CSV data" })
        .to_string();
    registry_ext::kit::zip(&[
        (
            &format!("{name}/.claude-plugin/plugin.json"),
            manifest.as_bytes(),
        ),
        (
            &format!("{name}/commands/summarise.md"),
            b"---\ndescription: Summarise a CSV\n---\nSummarise $ARGUMENTS\n",
        ),
    ])
}

/// Creates repository `name` and publishes `data-tools` 1.0.0 to it
/// (unscanned: no adapter runs here; audited fail-open); returns the
/// archive's sha256 and the marketplace's name once it lists it.
async fn publish(reg: &Reg, name: &str, visibility: &str) -> (String, String) {
    let o = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(o.status == StatusCode::CREATED || o.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "hosted", "repo_type": "agent-plugin",
                    "visibility": visibility,
                    "config": { "format": "claude-code", "allow_unscanned": true } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let bytes = plugin("data-tools", "1.0.0");
    let r = reg
        .put(
            &format!("/default/{name}/plugins/data-tools/1.0.0/data-tools-1.0.0.zip"),
            bytes.clone(),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let sha = sha256_hex(&bytes);
    let path = format!("/default/{name}/.claude-plugin/marketplace.json");
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let m = reg.admin_get(&path).await.json();
        if m["plugins"][0]["source"]["sha256"] == sha.as_str() {
            return (sha, m["name"].as_str().unwrap().to_owned());
        }
        assert!(Instant::now() < end, "{path} never listed data-tools: {m}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A developer bound to `reader` on `repo` and a read token of theirs.
async fn reader(reg: &Reg, repo: &str) -> String {
    let u = reg.post("/api/v1/users", json!({ "login": "dev" })).await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
    let id = u.json()["id"].as_str().unwrap().to_owned();
    let b = reg
        .post(
            &format!("/api/v1/users/{id}/roles"),
            json!({ "role": "reader", "resource": repo }),
        )
        .await;
    assert!(b.status.is_success(), "{}", b.json());
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": "dev", "owner": id,
                    "grants": [{ "action": "read", "resource": repo }] }),
        )
        .await;
    assert!(t.status.is_success(), "{}", t.json());
    t.json()["token"].as_str().unwrap().to_owned()
}

/// The installed plugin's manifest, from the client's cache.
fn installed(home: &Path, marketplace: &str) -> Option<Value> {
    let p = home
        .join("config/plugins/cache")
        .join(marketplace)
        .join("data-tools/1.0.0/.claude-plugin/plugin.json");
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn claude_code_installs_pinned_plugins_from_public_and_private_marketplaces() {
    let Some(bin) = client() else { return };
    for b in backends() {
        let work = tempfile::tempdir().unwrap();
        let Some((reg, origin, ca, task)) = start(b, work.path()).await else {
            return;
        };
        let (sha, public) = publish(&reg, "plugins", "public").await;

        // Public: add the marketplace by its URL, install, verified.
        let home = work.path().join("public");
        std::fs::create_dir_all(&home).unwrap();
        let url = format!("{origin}/default/plugins/.claude-plugin/marketplace.json");
        let o = claude(&bin, &home, &ca, &["plugin", "marketplace", "add", &url]).await;
        assert!(o.status.success(), "{b:?} marketplace add: {}", show(&o));
        let o = claude(
            &bin,
            &home,
            &ca,
            &["plugin", "install", &format!("data-tools@{public}")],
        )
        .await;
        assert!(o.status.success(), "{b:?} install: {}", show(&o));
        let m = installed(&home, &public).expect("the plugin is in the client's cache");
        assert_eq!(m["version"], "1.0.0");

        // The client checks the pin (code review 10.1 F267, V3): two local
        // marketplaces of one shape name the same archive URL, one under
        // its sha256 and one under another; the first installs, the second
        // is refused for its digest.
        let archive =
            format!("{origin}/default/plugins/plugins/data-tools/1.0.0/data-tools-1.0.0.zip");
        assert_ne!(sha, "0".repeat(64));
        for (pin, digest) in [("good-pin", sha.clone()), ("bad-pin", "0".repeat(64))] {
            let dir = work.path().join(pin);
            std::fs::create_dir_all(dir.join(".claude-plugin")).unwrap();
            std::fs::write(
                dir.join(".claude-plugin/marketplace.json"),
                json!({ "name": pin, "owner": { "name": "test" }, "plugins": [{
                    "name": "data-tools", "version": "1.0.0",
                    "source": { "source": "archive", "url": archive, "sha256": digest } }] })
                .to_string(),
            )
            .unwrap();
            let home2 = work.path().join(format!("{pin}-home"));
            std::fs::create_dir_all(&home2).unwrap();
            let o = claude(
                &bin,
                &home2,
                &ca,
                &["plugin", "marketplace", "add", dir.to_str().unwrap()],
            )
            .await;
            assert!(o.status.success(), "{b:?} add {pin}: {}", show(&o));
            let o = claude(
                &bin,
                &home2,
                &ca,
                &["plugin", "install", &format!("data-tools@{pin}")],
            )
            .await;
            if pin == "good-pin" {
                assert!(o.status.success(), "{b:?} the right pin: {}", show(&o));
                assert!(installed(&home2, pin).is_some());
            } else {
                assert!(
                    !o.status.success(),
                    "{b:?} a wrong pin installed: {}",
                    show(&o)
                );
                assert!(installed(&home2, pin).is_none());
                let said = show(&o).to_lowercase();
                assert!(
                    said.contains("sha256"),
                    "{b:?} refused, not for its digest: {said}"
                );
            }
        }

        // Private: without credentials the uniform 401, to the client too.
        let (secret_sha, private) = publish(&reg, "secret", "private").await;
        let secret = format!("{origin}/default/secret/.claude-plugin/marketplace.json");
        let anon = reg
            .get("/default/secret/.claude-plugin/marketplace.json")
            .await;
        let unknown = reg
            .get("/default/nowhere/.claude-plugin/marketplace.json")
            .await;
        assert_eq!(anon.status, StatusCode::UNAUTHORIZED);
        assert_eq!(anon.body, unknown.body);
        let home3 = work.path().join("private");
        std::fs::create_dir_all(home3.join("config/plugins")).unwrap();
        let o = claude(
            &bin,
            &home3,
            &ca,
            &["plugin", "marketplace", "add", &secret],
        )
        .await;
        assert!(
            !o.status.success(),
            "{b:?} added a private marketplace without a token: {}",
            show(&o)
        );
        // With a headersHelper printing a read token's bearer header. The
        // marketplace's `url` source declares it (as an admin's managed
        // settings would); its headers go to same-origin archive downloads.
        let token = reader(&reg, "default/secret").await;
        assert!(token.starts_with("osr_"));
        let headers = home3.join("headers.json");
        std::fs::write(
            &headers,
            json!({ "Authorization": format!("Bearer {token}") }).to_string(),
        )
        .unwrap();
        let source = json!({ "source": "url", "url": secret,
                             "headersHelper": format!("cat {}", headers.display()) });
        std::fs::write(
            home3.join("config/settings.json"),
            json!({ "extraKnownMarketplaces": { &private: { "source": source } } }).to_string(),
        )
        .unwrap();
        std::fs::write(
            home3.join("config/plugins/known_marketplaces.json"),
            json!({ &private: { "source": source,
                    "installLocation": home3.join(format!("config/plugins/marketplaces/{private}")),
                    "lastUpdated": "2026-01-01T00:00:00.000Z" } })
            .to_string(),
        )
        .unwrap();
        let o = claude(
            &bin,
            &home3,
            &ca,
            &["plugin", "marketplace", "update", &private],
        )
        .await;
        assert!(
            o.status.success(),
            "{b:?} private marketplace: {}",
            show(&o)
        );
        let o = claude(
            &bin,
            &home3,
            &ca,
            &["plugin", "install", &format!("data-tools@{private}")],
        )
        .await;
        assert!(o.status.success(), "{b:?} private install: {}", show(&o));
        assert_eq!(installed(&home3, &private).unwrap()["version"], "1.0.0");
        assert_eq!(
            secret_sha, sha,
            "the same archive bytes in both repositories"
        );
        task.abort();
        reg.stop().await;
    }
}
