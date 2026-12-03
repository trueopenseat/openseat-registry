//! Story 2.3 crit 7 (E02 R6): the real GitHub path. Inside this
//! repository's own GitHub Actions workflow (`id-token: write`), the job
//! starts `openseat-registry`, saves a `ci` rule for GitHub's issuer, asks
//! GitHub for its own id-token (audience `openseat-registry`), exchanges it
//! at `/oauth/token`, uploads with the 15-minute token, and a request with
//! the token after its expiry gets `401`. The registry's clock is moved
//! past the 15 minutes instead of waiting them out.
//!
//! Outside GitHub Actions there is no id-token to ask for: the test says
//! so and returns, unless `REGISTRY_TEST_REQUIRE_GITHUB_OIDC=1` (set by the
//! CI job), which turns that into a failure.

#![cfg(feature = "test-fixtures")]

mod common;

use common::Backend;
use registry_types::time::OffsetClock;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;

const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";
const AUDIENCE: &str = "openseat-registry";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// GitHub's id-token for this job (actions/toolkit `getIDToken`).
async fn github_id_token(url: &str, bearer: &str) -> String {
    let sep = if url.contains('?') { '&' } else { '?' };
    let r = reqwest::Client::new()
        .get(format!("{url}{sep}audience={AUDIENCE}"))
        .bearer_auth(bearer)
        .send()
        .await
        .expect("GitHub answers the id-token request");
    assert!(r.status().is_success(), "id-token request: {}", r.status());
    let v: Value = r.json().await.unwrap();
    v["value"].as_str().expect("an id-token").to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_github_actions_job_publishes_with_its_own_id_token() {
    let (Some(url), Some(bearer), Some(repository), Some(git_ref)) = (
        env("ACTIONS_ID_TOKEN_REQUEST_URL"),
        env("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
        env("GITHUB_REPOSITORY"),
        env("GITHUB_REF"),
    ) else {
        assert!(
            env("REGISTRY_TEST_REQUIRE_GITHUB_OIDC").as_deref() != Some("1"),
            "REGISTRY_TEST_REQUIRE_GITHUB_OIDC=1 but this job has no GitHub id-token (id-token: write?)"
        );
        eprintln!(
            "not inside GitHub Actions with id-token: write: the GitHub exchange did not run"
        );
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text(Backend::Sqlite, dir.path()).await;
    let clock = Arc::new(OffsetClock::at(registry_types::time::now_ms()));
    let reg = common::start_text_clocked(
        Backend::Sqlite,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    assert_eq!(
        reg.post("/api/v1/orgs", json!({ "name": "acme" }))
            .await
            .status,
        StatusCode::CREATED
    );
    let r = reg
        .post(
            "/api/v1/orgs/acme/repos",
            json!({ "name": "internal", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    // The rule, saved after the registry read GitHub's discovery document
    // and JWKS.
    let r = reg
        .post(
            "/api/v1/federation-rules",
            json!({
                "name": "github-release",
                "kind": "ci",
                "org": "acme",
                "issuer": GITHUB_ISSUER,
                "audience": AUDIENCE,
                "matchers": [
                    { "claim": "repository", "equals": repository },
                    { "claim": "ref", "equals": git_ref },
                ],
                "grants": [
                    { "action": "stage", "resource": "acme/internal/acmeutils" },
                    { "action": "publish", "resource": "acme/internal/acmeutils" },
                ],
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    // This job's own id-token, exchanged.
    let id_token = github_id_token(&url, &bearer).await;
    let r = reg
        .send(
            reg.http
                .post(format!("{}/oauth/token", reg.base))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(format!(
                    "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
                     &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aid_token\
                     &subject_token={id_token}"
                )),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "{} {:?}",
        r.json(),
        r.header("x-openseat-error")
    );
    assert_eq!(r.json()["expires_in"], 900);
    let token = r.json()["access_token"].as_str().unwrap().to_owned();
    // The upload succeeds.
    let upload =
        |version: &'static str| {
            let (reg, token) = (&reg, token.clone());
            async move {
                reg.send(
                reg.http
                    .put(format!(
                        "{}/acme/internal/upload/acmeutils/{version}/acmeutils-{version}.tar.gz",
                        reg.base
                    ))
                    .bearer_auth(token)
                    .body(registry_testkit::stub_archive("acmeutils", version, None, None)),
            )
            .await
            }
        };
    let r = upload("1.0").await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let decision = r.json()["decision_id"].as_str().unwrap().to_owned();
    let d = reg.wait_state(&decision, "published").await;
    eprintln!("published {decision} as {}", d["state"]);
    // After its 15 minutes the token is refused.
    clock.set(registry_types::time::now_ms() + 15 * 60_000 + 1_000);
    let r = upload("1.1").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.json());
    reg.stop().await;
}
