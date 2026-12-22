//! PEP 740 fixtures for story 7.2's tests: a registry whose trust root
//! trusts both Sigstore's public-good instance (the real `sampleproject`
//! 4.0.0 attestations, signed by `pypa/sampleproject`'s release workflow)
//! and a local test Sigstore (`openseat-sigstore` feature `test-signer`),
//! trusted-publishing tokens, and attested legacy uploads.

use super::ci_issuer::{AUDIENCE, CiIssuer};
use super::{Backend, Reg, Resp};
use openseat_sigstore::testsigner::{Sign, Signer, TestSigstore};
use reqwest::StatusCode;
use reqwest::header;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::path::PathBuf;

pub const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";
pub const SAMPLE_WHEEL: &str = "sampleproject-4.0.0-py3-none-any.whl";
pub const SAMPLE_SDIST: &str = "sampleproject-4.0.0.tar.gz";

/// A real file of `sampleproject` 4.0.0 as PyPI serves it, and its one
/// attestation from PyPI's Integrity API.
pub fn sample(name: &str) -> (Vec<u8>, Value) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../openseat-sigstore/tests/data");
    let bytes = std::fs::read(dir.join(name)).unwrap();
    let prov: Value =
        serde_json::from_slice(&std::fs::read(dir.join(format!("{name}.provenance"))).unwrap())
            .unwrap();
    (
        bytes,
        prov["attestation_bundles"][0]["attestations"][0].clone(),
    )
}

/// `trusted_root.json` trusting the public-good instance and `test`.
pub fn combined_root(test: &TestSigstore) -> String {
    let mut a: Value = serde_json::from_str(openseat_sigstore::root::PUBLIC_GOOD).unwrap();
    let b: Value = serde_json::from_str(&test.trusted_root_json()).unwrap();
    for k in ["certificateAuthorities", "tlogs", "ctlogs"] {
        let extra = b[k].as_array().unwrap().clone();
        a[k].as_array_mut().unwrap().extend(extra);
    }
    a.to_string()
}

/// A pypi registry (scanner running) that trusts `ci` for trusted
/// publishing and `sig` (and public good) for attestations.
pub struct Setup {
    pub reg: Reg,
    pub ci: CiIssuer,
    pub sig: TestSigstore,
    pub scan: Option<tokio::sync::watch::Sender<bool>>,
}

pub async fn start(b: Backend) -> Setup {
    start_cfg(b, "").await
}

/// [`start`] with `attestations` more lines of `[attestations]`.
pub async fn start_cfg(b: Backend, attestations: &str) -> Setup {
    let ci = CiIssuer::start().await;
    let sig = TestSigstore::new();
    let root = tempfile::NamedTempFile::new()
        .unwrap()
        .into_temp_path()
        .keep()
        .unwrap();
    std::fs::write(&root, combined_root(&sig)).unwrap();
    let extra = format!(
        "[attestations]\ntrusted_root = \"{}\"\n{attestations}\n[auth.federation]\njwks_min_refresh = \"0s\"\n[[auth.federation.issuers]]\nissuer = \"{}\"\nsubject_claims = [\"repository\", \"repository_owner\", \"sub\"]\n",
        root.display(),
        ci.issuer
    );
    let (reg, scan) = super::pypi::start(b, true, &extra).await;
    Setup { reg, ci, sig, scan }
}

/// [`start`] on `clock` (dated views: the test moves the day on).
pub async fn start_clocked(b: Backend, clock: registry_types::time::SharedClock) -> Setup {
    let ci = CiIssuer::start().await;
    let sig = TestSigstore::new();
    let root = tempfile::NamedTempFile::new()
        .unwrap()
        .into_temp_path()
        .keep()
        .unwrap();
    std::fs::write(&root, combined_root(&sig)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "{}\n[attestations]\ntrusted_root = \"{}\"\n[auth.federation]\njwks_min_refresh = \"0s\"\n[[auth.federation.issuers]]\nissuer = \"{}\"\nsubject_claims = [\"repository\", \"repository_owner\", \"sub\"]\n",
        super::config_text_with(b, dir.path(), &super::pypi::scanner()).await,
        root.display(),
        ci.issuer
    );
    let reg =
        super::start_text_clocked(b, dir, &text, registry_server::app::type_registry(), clock)
            .await;
    let scan = Some(super::pypi::scan(&reg));
    Setup { reg, ci, sig, scan }
}

/// `acme/acmeutils`'s release workflow on `main`, as Fulcio records it.
pub fn acme_signer(ci: &CiIssuer) -> Signer {
    Signer::github(
        &ci.issuer,
        "acme/acmeutils",
        "release.yml",
        "refs/heads/main",
    )
}

/// A PEP 740 publish attestation of `bytes` named `filename` by `who`.
pub fn attest(sig: &TestSigstore, who: &Signer, filename: &str, bytes: &[u8]) -> Value {
    sig.attest(&Sign {
        filename,
        sha256: Sha256::digest(bytes).into(),
        predicate_type: openseat_sigstore::PYPI_PUBLISH_V1,
        signer: who,
        integrated_time: None,
        statement: None,
        knobs: Default::default(),
    })
}

/// A `ci` rule for `acme/acmeutils` on any branch with `stage` and
/// `publish` on every repository of `default`, and a token exchanged
/// from `ci`'s id-token (claims `extra` on top of the defaults).
pub async fn tp_token(reg: &Reg, ci: &CiIssuer, extra: Value) -> String {
    tp_token_at(reg, ci, extra, registry_types::time::now_ms() / 1000).await
}

/// [`tp_token`] with an id-token issued at `now_s` (a registry on a test
/// clock).
pub async fn tp_token_at(reg: &Reg, ci: &CiIssuer, extra: Value, now_s: i64) -> String {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status.is_success() || r.status == StatusCode::CONFLICT);
    let rules = reg.admin_get("/api/v1/federation-rules").await.json();
    if rules["items"].as_array().is_none_or(|a| a.is_empty()) {
        let r = reg
            .post(
                "/api/v1/federation-rules",
                json!({
                    "name": "acmeutils-release",
                    "kind": "ci",
                    "org": "default",
                    "issuer": ci.issuer,
                    "audience": AUDIENCE,
                    "matchers": [
                        { "claim": "repository", "equals": "acme/acmeutils" },
                        { "claim": "ref", "glob": "refs/heads/*" },
                    ],
                    "grants": [
                        { "action": "stage", "resource": "default/*" },
                        { "action": "publish", "resource": "default/*" },
                    ],
                }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    }
    let id_token = ci.sign("k1", &ci.claims(now_s, extra));
    let body = format!(
        "grant_type={}&subject_token={id_token}&subject_token_type={}",
        "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange",
        "urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aid_token"
    );
    let r = reg
        .send(
            reg.http
                .post(format!("{}/oauth/token", reg.base))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(body),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    r.json()["access_token"].as_str().unwrap().to_owned()
}

/// The id-token claims GitHub Actions issued to `pypa/sampleproject`'s
/// release job on `main` that signed the 4.0.0 attestations (the values
/// its Fulcio certificate records).
pub fn sampleproject_claims() -> Value {
    let wf = "pypa/sampleproject/.github/workflows/release.yml@refs/heads/main";
    json!({
        "iss": GITHUB_ISSUER,
        "aud": AUDIENCE,
        "sub": "repo:pypa/sampleproject:ref:refs/heads/main",
        "repository": "pypa/sampleproject",
        "repository_owner": "pypa",
        "repository_id": "14899596",
        "repository_owner_id": "647025",
        "ref": "refs/heads/main",
        "ref_type": "branch",
        "workflow": "Release",
        "workflow_ref": wf,
        "job_workflow_ref": wf,
        "event_name": "push",
        "jti": "jti-sampleproject",
    })
}

/// A trusted-publishing token as the exchange records one for a GitHub
/// Actions job of `pypa/sampleproject` on `main` (issuer GitHub's). The
/// rule and token rows are written to the store directly, as there is no
/// GitHub id-token outside GitHub Actions, but the token's `claims` and
/// binding claims are recorded from the job's id-token claims by the
/// exchange's own functions (review F21). Grants `stage` and `publish`
/// on `default/*`.
pub async fn github_token(reg: &Reg) -> String {
    github_token_for(reg, &sampleproject_claims()).await
}

/// The id-token claims GitHub Actions issued to `sigstore/sigstore-js`'s
/// release job on `main` that signed `@sigstore/core` 4.0.2's npm
/// provenance (the values its Fulcio certificate records; E08 story 8.2).
pub fn sigstore_js_claims() -> Value {
    let wf = "sigstore/sigstore-js/.github/workflows/release.yml@refs/heads/main";
    json!({
        "iss": GITHUB_ISSUER,
        "aud": AUDIENCE,
        "sub": "repo:sigstore/sigstore-js:ref:refs/heads/main",
        "repository": "sigstore/sigstore-js",
        "repository_owner": "sigstore",
        "repository_id": "495574555",
        "repository_owner_id": "71096353",
        "ref": "refs/heads/main",
        "ref_type": "branch",
        "workflow": "Release",
        "workflow_ref": wf,
        "job_workflow_ref": wf,
        "event_name": "push",
        "jti": "jti-sigstore-js",
    })
}

/// [`github_token`] for the GitHub Actions job whose id-token `claims`
/// are given (its rule matches the claims' `repository`).
pub async fn github_token_for(reg: &Reg, claims: &Value) -> String {
    use registry_store::{
        FederationRepo, FederationRule, IdentityRepo, IssuerJwks, Outbox, TokenRow,
    };
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status.is_success() || r.status == StatusCode::CONFLICT);
    let org = reg.admin_get("/api/v1/orgs/default").await.json();
    let state = reg.state();
    let now = registry_types::time::now_ms();
    let grants = json!([
        { "action": "stage", "resource": "default/*" },
        { "action": "publish", "resource": "default/*" },
    ]);
    let matchers = json!([{ "claim": "repository", "equals": claims["repository"] }]);
    let matched = registry_auth::federation::matched_claims(&matchers, claims)
        .expect("the rule matches the job");
    let rule = FederationRule {
        id: registry_types::id::RowId::new(),
        created_at: now,
        updated_at: now,
        revision: 1,
        name: format!(
            "{}-{}",
            claims["repository"]
                .as_str()
                .unwrap_or_default()
                .replace('/', "-"),
            registry_types::id::RowId::new()
        ),
        kind: "ci".into(),
        issuer: GITHUB_ISSUER.into(),
        audience: AUDIENCE.into(),
        matchers,
        grants: grants.clone(),
        max_ttl_ms: 900_000,
        scope_org_id: Some(org["id"].as_str().unwrap().parse().unwrap()),
        priority: 0,
        enabled: true,
        created_by_kind: "system".into(),
        created_by_id: None,
        jwks_checked_at: now,
    };
    let keys = IssuerJwks {
        issuer: GITHUB_ISSUER.into(),
        discovery: json!({ "issuer": GITHUB_ISSUER }),
        jwks: json!({ "keys": [] }),
        fetched_at: now,
    };
    state
        .store
        .insert_federation_rule(&rule, &keys, Outbox::new(), now)
        .await
        .unwrap();
    let value = openseat_token::generate().unwrap();
    let row = TokenRow {
        id: registry_types::id::RowId::new(),
        created_at: now,
        kind: "trusted_publishing".into(),
        name: format!(
            "{} release",
            claims["repository"].as_str().unwrap_or_default()
        ),
        hash: openseat_token::hash(&value),
        hint: openseat_token::hint(&value),
        grants,
        owner_kind: "federation_rule".into(),
        owner_id: Some(rule.id.to_string()),
        expires_at: Some(now + 900_000),
        revoked_at: None,
        revoked_by_kind: None,
        revoked_by_id: None,
        created_by_kind: "federated".into(),
        created_by_id: Some(rule.id.to_string()),
        fed_issuer: Some(GITHUB_ISSUER.into()),
        fed_subject: claims["sub"].as_str().map(str::to_owned),
        fed_jti: Some(format!("jti-{}", rule.id)),
        fed_claims: Some(Value::Object(matched)),
        fed_binding: registry_auth::federation::binding_claims(claims),
    };
    state
        .store
        .insert_token(&row, Outbox::new(), now)
        .await
        .unwrap();
    value
}

/// The legacy upload form with `attestations` (a JSON array) before
/// `content`, as twine `--attestations` sends it.
pub async fn upload(
    reg: &Reg,
    repo: &str,
    token: &str,
    (name, version, filename): (&str, &str, &str),
    bytes: &[u8],
    attestations: &Value,
) -> Resp {
    let (ct, body) = super::pypi::form_with(
        name,
        version,
        filename,
        bytes,
        Some(&super::sha256_hex(bytes)),
        &[("attestations", &attestations.to_string())],
    );
    reg.send(
        reg.http
            .post(format!("{}/default/{repo}/legacy/", reg.base))
            .basic_auth("__token__", Some(token))
            .header(header::CONTENT_TYPE, ct)
            .body(body),
    )
    .await
}

/// POSTs a prepared legacy upload form to `repo` with `token`.
pub async fn send_form(reg: &Reg, repo: &str, token: &str, ct: String, body: Vec<u8>) -> Resp {
    reg.send(
        reg.http
            .post(format!("{}/default/{repo}/legacy/", reg.base))
            .basic_auth("__token__", Some(token))
            .header(header::CONTENT_TYPE, ct)
            .body(body),
    )
    .await
}

/// A legacy upload form with the `attestations` field (and `extra`) after
/// the `content` part.
pub fn form_with_late(
    (name, version, filename): (&str, &str, &str),
    bytes: &[u8],
    late: &[(&str, &str)],
) -> (String, Vec<u8>) {
    let (ct, mut body) = super::pypi::form_with(
        name,
        version,
        filename,
        bytes,
        Some(&super::sha256_hex(bytes)),
        &[],
    );
    let boundary = "osr-test-boundary-7f3a";
    let end = format!("--{boundary}--\r\n");
    body.truncate(body.len() - end.len());
    for (k, v) in late {
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                .as_bytes(),
        );
    }
    body.extend_from_slice(end.as_bytes());
    (ct, body)
}
