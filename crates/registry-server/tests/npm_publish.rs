//! E08 story 8.2 (R4, R5; INV-3, AD-22, AD-57): `npm publish` stages a
//! version through the gate, versions are immutable (republish and
//! unpublish refused npm-shaped), dist-tags move only under `dist_tag`,
//! deprecation is an audited message, and provenance bundles are verified
//! at publish (preview, ADR-006) and served with the keys endpoint. Code
//! review 8.1 F48 (one publish implementation for both upload routes),
//! F50, F51 and F52. On SQLite and (with `REGISTRY_TEST_POSTGRES_URL`)
//! Postgres. The protocol is driven as libnpmpublish and npm's
//! `deprecate`/`dist-tag` send it; `npm_clients.rs` runs the real client.

#![cfg(feature = "test-fixtures")]

mod common;

use common::ci_issuer::CiIssuer;
use common::npm::{
    self, FakeNpm, NPM_ACCEPT, dist_tag, doc_path, npm_error, packument, put_doc, tarball_path,
    versions, wait_packument,
};
use common::{Reg, Resp, attest, backends};
use openseat_sigstore::testsigner::{Sign, TestSigstore};
use registry_eco_npm::fixture::Pkg;
use reqwest::StatusCode;
use serde_json::{Value, json};

async fn events_of(reg: &Reg, after: i64, ty: &str) -> Vec<Value> {
    reg.events(after)
        .await
        .into_iter()
        .filter(|e| e["type"] == ty)
        .collect()
}

/// A user with the `publisher` role on `default/js` and a personal token
/// granting `grants` there.
async fn token(reg: &Reg, login: &str, grants: &[&str]) -> String {
    let u = reg
        .post("/api/v1/users", json!({ "login": login }))
        .await
        .json();
    let uid = u["id"].as_str().unwrap().to_owned();
    let r = reg
        .post(
            &format!("/api/v1/users/{uid}/roles"),
            json!({ "role": "publisher", "resource": "default/js" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let grants: Vec<Value> = grants
        .iter()
        .map(|a| json!({ "action": a, "resource": "default/js" }))
        .collect();
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": login, "owner": uid, "grants": grants }),
        )
        .await;
    assert_eq!(t.status, StatusCode::CREATED, "{}", t.json());
    t.json()["token"].as_str().unwrap().to_owned()
}

fn full(reg: &Reg, repo: &str, name: &str) -> impl std::future::Future<Output = Resp> {
    let path = doc_path(repo, name);
    async move { packument(reg, &path, "application/json").await }
}

/// Crit 1: `npm publish` with `stage` and `publish` validates the tarball,
/// gates and publishes it, points `latest` at it and audits it; with only
/// `stage` the version is held for a publisher's release (AD-57), and its
/// tag applies once it is.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_npm_publish_stages_a_version_through_the_gate() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let publisher = token(&reg, "ada", &["read", "stage", "publish"]).await;
        let stager = token(&reg, "bob", &["read", "stage"]).await;
        let seq = reg.last_seq().await;
        let p = Pkg::new("@acme/utils", "1.0.0").dep("left-pad", "^1.3.0");
        let r = put_doc(
            &reg,
            "js",
            &publisher,
            &p.name,
            &p.publish_body(&["latest"], None),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["ok"], true);
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&id, "published").await;
        let path = doc_path("js", "@acme/utils");
        let d = wait_packument(&reg, &path, |d| versions(d) == ["1.0.0"]).await;
        assert_eq!(d["dist-tags"], json!({"latest": "1.0.0"}));
        assert_eq!(
            d["versions"]["1.0.0"]["dependencies"],
            json!({"left-pad": "^1.3.0"})
        );
        assert_eq!(reg.get(&tarball_path("js", &p)).await.body, p.tarball());
        // Audited: the stage and the tag, by the publisher.
        let staged = events_of(&reg, seq, "artifact.staged").await;
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0]["principal"]["kind"], "user");
        let tags = events_of(&reg, seq, "package.dist_tag_set").await;
        assert_eq!(tags.len(), 1, "{tags:?}");
        assert_eq!(tags[0]["payload"]["tag"], "latest");
        assert_eq!(tags[0]["payload"]["version"], "1.0.0");
        assert_eq!(tags[0]["principal"], staged[0]["principal"]);
        // Stage only: held for a publisher; `latest` stays until released.
        let p2 = Pkg::new("@acme/utils", "2.0.0");
        let r = put_doc(
            &reg,
            "js",
            &stager,
            &p2.name,
            &p2.publish_body(&["latest"], None),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let held = r.json()["decision_id"].as_str().unwrap().to_owned();
        let d = reg.wait_state(&held, "awaiting_review").await;
        assert_eq!(d["reason"], "auth.publish_required");
        // Read once the render its tag queued is done (code review 8.2
        // F114: read before it, the check proved nothing).
        reg.settle().await;
        let d = packument(&reg, &path, NPM_ACCEPT).await.json();
        assert_eq!(versions(&d), ["1.0.0"]);
        assert_eq!(d["dist-tags"], json!({"latest": "1.0.0"}));
        let r = reg.transition(&held, "publish").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let d = wait_packument(&reg, &path, |d| versions(d).len() == 2).await;
        assert_eq!(d["dist-tags"], json!({"latest": "2.0.0"}));
        // Without `stage`: forbidden, npm-shaped; anonymous: the 401.
        let reader = token(&reg, "cy", &["read"]).await;
        let p3 = Pkg::new("@acme/utils", "3.0.0");
        let body = p3.publish_body(&["latest"], None);
        npm_error(
            &put_doc(&reg, "js", &reader, &p3.name, &body).await,
            StatusCode::FORBIDDEN,
            "auth.forbidden",
        );
        let r = reg
            .send(
                reg.http
                    .put(format!("{}{}", reg.base, path))
                    .body(body.to_string()),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        reg.stop().await;
    }
}

/// Crit 2: a version is published once: `npm publish` of 1.0.0 again (the
/// same or other bytes, either upload route) is `409
/// artifact.version_exists`, and every request `npm unpublish` sends is
/// `405 artifact.unpublish_unsupported`; 1.0.0 keeps serving.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_versions_are_immutable() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let p = Pkg::new("@acme/utils", "1.0.0");
        npm::publish_doc(&reg, "js", &p, &["latest"]).await;
        let other = Pkg::new("@acme/utils", "1.0.0").payload("other bytes");
        for body in [
            p.publish_body(&["latest"], None),
            other.publish_body(&["latest"], None),
        ] {
            let r = put_doc(&reg, "js", &reg.token, &p.name, &body).await;
            npm_error(&r, StatusCode::CONFLICT, "artifact.version_exists");
        }
        for q in [&p, &other] {
            npm_error(
                &npm::upload(&reg, "js", &reg.token, q).await,
                StatusCode::CONFLICT,
                "artifact.version_exists",
            );
        }
        // What `npm unpublish` sends: the packument without the version
        // (`PUT …/-rev/…`), a whole-package or tarball `DELETE`.
        let base = format!("{}/default/js", reg.base);
        let refused = [
            reg.http
                .put(format!("{base}/@acme%2futils/-rev/undefined"))
                .body(json!({"name": "@acme/utils", "versions": {}}).to_string()),
            reg.http
                .delete(format!("{base}/@acme%2futils/-rev/undefined")),
            reg.http.delete(format!("{base}/@acme%2futils")),
            reg.http.delete(format!(
                "{base}/@acme/utils/-/utils-1.0.0.tgz/-rev/undefined"
            )),
            reg.http
                .delete(format!("{base}/@acme/utils/-/utils-1.0.0.tgz")),
        ];
        for (i, rb) in refused.into_iter().enumerate() {
            let r = reg.send(rb.bearer_auth(&reg.token)).await;
            npm_error(
                &r,
                StatusCode::METHOD_NOT_ALLOWED,
                "artifact.unpublish_unsupported",
            );
            // Code review 8.2 F111: a revision `PUT` is also what `npm
            // owner` sends; its refusal says owners are grants.
            let says = r.json()["error"].as_str().unwrap().contains("grants");
            assert_eq!(says, i == 0, "{}", r.json());
        }
        // A packument sent back without a listed version is one too.
        let r = put_doc(
            &reg,
            "js",
            &reg.token,
            &p.name,
            &json!({"name": "@acme/utils", "versions": {}}),
        )
        .await;
        npm_error(
            &r,
            StatusCode::METHOD_NOT_ALLOWED,
            "artifact.unpublish_unsupported",
        );
        // Anonymous: the uniform 401, never the refusal.
        let r = reg
            .send(reg.http.delete(format!("{base}/@acme%2futils/-rev/x")))
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reg.get(&tarball_path("js", &p)).await.body, p.tarball());
        let d = packument(&reg, &doc_path("js", &p.name), NPM_ACCEPT)
            .await
            .json();
        assert_eq!(versions(&d), ["1.0.0"]);
        reg.stop().await;
    }
}

/// Crit 3: dist-tags move under the `dist_tag` grant only: a token with
/// it adds and removes `beta`, one with only `publish` is `403
/// auth.forbidden`; each change re-renders the packument and is audited.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_dist_tags_need_the_dist_tag_grant() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        npm::publish_doc(&reg, "js", &Pkg::new("@acme/utils", "1.0.0"), &["latest"]).await;
        npm::publish_doc(&reg, "js", &Pkg::new("@acme/utils", "1.1.0"), &["latest"]).await;
        let tagger = token(&reg, "ada", &["read", "dist_tag"]).await;
        let publisher = token(&reg, "bob", &["read", "stage", "publish"]).await;
        let path = doc_path("js", "@acme/utils");
        let tags_path = "/default/js/-/package/@acme%2futils/dist-tags";
        let d = wait_packument(&reg, &path, |d| d["dist-tags"]["latest"] == "1.1.0").await;
        assert_eq!(d["dist-tags"], json!({"latest": "1.1.0"}));
        assert_eq!(
            reg.wait_json(tags_path, |t| t["latest"] == "1.1.0").await,
            json!({"latest": "1.1.0"})
        );
        let seq = reg.last_seq().await;
        let r = dist_tag(&reg, "js", &publisher, "@acme/utils", "beta", Some("1.0.0")).await;
        npm_error(&r, StatusCode::FORBIDDEN, "auth.forbidden");
        assert_eq!(r.json()["openseat"]["action"], "dist_tag");
        let r = dist_tag(&reg, "js", &tagger, "@acme/utils", "beta", Some("1.0.0")).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let d = wait_packument(&reg, &path, |d| d["dist-tags"]["beta"] == "1.0.0").await;
        assert_eq!(d["dist-tags"], json!({"latest": "1.1.0", "beta": "1.0.0"}));
        let full_doc = full(&reg, "js", "@acme/utils").await.json();
        assert_eq!(full_doc["dist-tags"]["beta"], "1.0.0");
        let t = reg.wait_json(tags_path, |t| t["beta"] == "1.0.0").await;
        assert_eq!(t, json!({"latest": "1.1.0", "beta": "1.0.0"}));
        // Moving `latest` back is the tag's to do, not a publish's.
        let r = dist_tag(&reg, "js", &tagger, "@acme/utils", "latest", Some("1.0.0")).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        wait_packument(&reg, &path, |d| d["dist-tags"]["latest"] == "1.0.0").await;
        // Removal: the publish-only token is refused, the tagger's works.
        let r = dist_tag(&reg, "js", &publisher, "@acme/utils", "beta", None).await;
        npm_error(&r, StatusCode::FORBIDDEN, "auth.forbidden");
        let r = dist_tag(&reg, "js", &tagger, "@acme/utils", "beta", None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let d = wait_packument(&reg, &path, |d| d["dist-tags"].get("beta").is_none()).await;
        assert_eq!(d["dist-tags"], json!({"latest": "1.0.0"}));
        let set = events_of(&reg, seq, "package.dist_tag_set").await;
        let removed = events_of(&reg, seq, "package.dist_tag_removed").await;
        assert_eq!(set.len(), 2, "{set:?}");
        assert_eq!(removed.len(), 1);
        assert_eq!(
            removed[0]["payload"],
            json!({"tag": "beta", "previous": "1.0.0"})
        );
        assert_eq!(removed[0]["principal"], set[0]["principal"]);
        // Refusals: an unknown version, a tag that reads as a range,
        // `latest`'s removal, a tag never set.
        npm_error(
            &dist_tag(&reg, "js", &tagger, "@acme/utils", "beta", Some("9.0.0")).await,
            StatusCode::NOT_FOUND,
            "artifact.not_found",
        );
        let r = dist_tag(&reg, "js", &tagger, "@acme/utils", "1.x", Some("1.0.0")).await;
        npm_error(&r, StatusCode::BAD_REQUEST, "artifact.invalid");
        assert_eq!(r.json()["openseat"]["type_code"], "npm.invalid_tag");
        npm_error(
            &dist_tag(&reg, "js", &tagger, "@acme/utils", "latest", None).await,
            StatusCode::BAD_REQUEST,
            "request.invalid",
        );
        npm_error(
            &dist_tag(&reg, "js", &tagger, "@acme/utils", "gone", None).await,
            StatusCode::NOT_FOUND,
            "request.not_found",
        );
        reg.stop().await;
    }
}

/// Crit 4: `npm deprecate` sends the full packument back with a message:
/// the packument shows it, the tarball still installs, the change is
/// audited, and `""` clears it; a token without `publish` is refused.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_deprecation_is_a_message_not_a_removal() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let p = Pkg::new("@acme/utils", "1.0.0");
        npm::publish_doc(&reg, "js", &p, &["latest"]).await;
        let path = doc_path("js", &p.name);
        let deprecate = |msg: &'static str| {
            let reg = &reg;
            let path = path.clone();
            async move {
                wait_packument(reg, &path, |d| versions(d).len() == 1).await;
                let mut doc = packument(reg, &path, "application/json").await.json();
                doc["versions"]["1.0.0"]["deprecated"] = json!(msg);
                doc
            }
        };
        let tagger = token(&reg, "ada", &["read", "dist_tag"]).await;
        let body = deprecate("use 2.x").await;
        let r = put_doc(&reg, "js", &tagger, &p.name, &body).await;
        npm_error(&r, StatusCode::FORBIDDEN, "auth.forbidden");
        let seq = reg.last_seq().await;
        let r = put_doc(&reg, "js", &reg.token, &p.name, &body).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let d = wait_packument(&reg, &path, |d| {
            d["versions"]["1.0.0"]["deprecated"] == "use 2.x"
        })
        .await;
        assert_eq!(versions(&d), ["1.0.0"], "a message, not a removal");
        assert_eq!(reg.get(&tarball_path("js", &p)).await.body, p.tarball());
        let e = events_of(&reg, seq, "package.deprecated").await;
        assert_eq!(e.len(), 1);
        assert_eq!(e[0]["payload"]["version"], "1.0.0");
        assert_eq!(e[0]["payload"]["message"], "use 2.x");
        assert_eq!(e[0]["principal"]["kind"], "bootstrap_admin");
        // Sent back unchanged: nothing written.
        let same = packument(&reg, &path, "application/json").await.json();
        let r = put_doc(&reg, "js", &reg.token, &p.name, &same).await;
        assert_eq!(r.json()["changed"], 0);
        // Cleared.
        let r = put_doc(&reg, "js", &reg.token, &p.name, &deprecate("").await).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        wait_packument(&reg, &path, |d| {
            d["versions"]["1.0.0"].get("deprecated").is_none()
        })
        .await;
        assert_eq!(events_of(&reg, seq, "package.deprecated").await.len(), 2);
        reg.stop().await;
    }
}

/// An npm registry trusting `ci` for trusted publishing and `sig` (and
/// Sigstore's public-good instance) for provenance.
async fn start_attested(
    b: common::Backend,
    sig: &TestSigstore,
    ci: &CiIssuer,
    extra: &str,
) -> (Reg, Option<tokio::sync::watch::Sender<bool>>) {
    let root = tempfile::NamedTempFile::new()
        .unwrap()
        .into_temp_path()
        .keep()
        .unwrap();
    std::fs::write(&root, attest::combined_root(sig)).unwrap();
    let cfg = format!(
        "[attestations]\ntrusted_root = \"{}\"\n{extra}\n[auth.federation]\njwks_min_refresh = \"0s\"\n[[auth.federation.issuers]]\nissuer = \"{}\"\nsubject_claims = [\"repository\", \"repository_owner\", \"sub\"]\n",
        root.display(),
        ci.issuer
    );
    npm::start(b, true, &cfg).await
}

/// npm provenance of `p` (statement subject: its purl and its tarball's
/// sha512) signed by the test Sigstore as `acme/acmeutils`'s release
/// workflow, as the Sigstore bundle npm attaches.
fn provenance(sig: &TestSigstore, ci: &CiIssuer, p: &Pkg, tarball: &[u8]) -> Value {
    use sha2::Digest as _;
    let purl = registry_eco_npm::name::purl(&p.name, &p.version);
    let statement = json!({
        "_type": openseat_sigstore::INTOTO_STATEMENT_V1,
        "subject": [{ "name": purl, "digest": { "sha512": hex::encode(sha2::Sha512::digest(tarball)) } }],
        "predicateType": openseat_sigstore::SLSA_PROVENANCE_V1,
        "predicate": { "buildDefinition": {}, "runDetails": {} },
    });
    let signer = attest::acme_signer(ci);
    let att = sig.attest(&Sign {
        filename: &purl,
        sha256: [0; 32],
        predicate_type: openseat_sigstore::SLSA_PROVENANCE_V1,
        signer: &signer,
        integrated_time: None,
        statement: Some(statement),
        knobs: Default::default(),
    });
    openseat_sigstore::bundle::to_bundle(&att)
}

/// Crit 5: `npm publish --provenance` from a trusted-publishing job: the
/// bundle is verified against the tarball digest and the publisher,
/// stored once, pointed at by `dist.attestations` and served at
/// `/-/npm/v1/attestations/@acme%2futils@1.0.0` (preview); `/-/npm/v1/keys`
/// answers; a publish whose provenance does not verify is refused whole
/// and audited. The real `@sigstore/core` 4.0.2 provenance (public good)
/// verifies too.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_provenance_is_verified_and_served() {
    for b in backends() {
        let sig = TestSigstore::new();
        let ci = CiIssuer::start().await;
        let (reg, _scan) = start_attested(b, &sig, &ci, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let tp = attest::tp_token(&reg, &ci, json!({})).await;
        let p = Pkg::new("@acme/utils", "1.0.0");
        let bundle = provenance(&sig, &ci, &p, &p.tarball());
        // Another tarball's provenance: refused whole, audited, nothing
        // staged.
        let other = Pkg::new("@acme/utils", "1.0.0").payload("x");
        let wrong = provenance(&sig, &ci, &other, &other.tarball());
        let seq = reg.last_seq().await;
        let r = put_doc(
            &reg,
            "js",
            &tp,
            &p.name,
            &p.publish_body(&["latest"], Some(&wrong)),
        )
        .await;
        npm_error(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
        assert_eq!(r.json()["openseat"]["reason"], "subject");
        assert_eq!(events_of(&reg, seq, "attestation.rejected").await.len(), 1);
        assert!(events_of(&reg, seq, "artifact.staged").await.is_empty());
        // A personal token's provenance: not a trusted publisher's.
        let r = put_doc(
            &reg,
            "js",
            &reg.token,
            &p.name,
            &p.publish_body(&["latest"], Some(&bundle)),
        )
        .await;
        npm_error(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
        assert_eq!(r.json()["openseat"]["reason"], "not_trusted_publishing");
        // The job's own provenance publishes.
        let r = put_doc(
            &reg,
            "js",
            &tp,
            &p.name,
            &p.publish_body(&["latest"], Some(&bundle)),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        let recorded = events_of(&reg, seq, "attestation.recorded").await;
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0]["payload"]["attestations"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let path = doc_path("js", &p.name);
        let d = wait_packument(&reg, &path, |d| versions(d) == ["1.0.0"]).await;
        let url = format!(
            "{}/default/js/-/npm/v1/attestations/@acme%2futils@1.0.0",
            reg.base
        );
        assert_eq!(
            d["versions"]["1.0.0"]["dist"]["attestations"],
            json!({"url": url, "provenance": {"predicateType": openseat_sigstore::SLSA_PROVENANCE_V1}})
        );
        let r = reg
            .get("/default/js/-/npm/v1/attestations/@acme%2futils@1.0.0")
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.header("x-openseat-preview"), Some("npm-provenance"));
        let served = r.json();
        assert_eq!(
            served["attestations"][0]["predicateType"],
            openseat_sigstore::SLSA_PROVENANCE_V1
        );
        // The bundle as verified (rebuilt from its fields), which reads
        // back and verifies.
        assert_eq!(served["attestations"][0]["bundle"], bundle);
        assert_eq!(served["attestations"].as_array().unwrap().len(), 1);
        let keys = reg.get("/default/js/-/npm/v1/keys").await;
        assert_eq!(keys.status, StatusCode::OK);
        assert_eq!(keys.json(), json!({"keys": []}));
        let keys = reg
            .get_with("/default/js/-/npm/v1/keys", &[("accept", NPM_ACCEPT)])
            .await;
        assert_eq!(keys.json(), json!({"keys": []}));
        // A version without provenance has none.
        let plain = Pkg::new("@acme/utils", "1.1.0");
        let r = put_doc(
            &reg,
            "js",
            &tp,
            &plain.name,
            &plain.publish_body(&["latest"], None),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        let d = wait_packument(&reg, &path, |d| versions(d).len() == 2).await;
        assert!(d["versions"]["1.1.0"]["dist"].get("attestations").is_none());
        npm_error(
            &reg.get("/default/js/-/npm/v1/attestations/@acme%2futils@1.1.0")
                .await,
            StatusCode::NOT_FOUND,
            "request.not_found",
        );
        // Sigstore's public good: `@sigstore/core` 4.0.2 as npmjs serves
        // it, published by `sigstore/sigstore-js`'s release job.
        let data = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../openseat-sigstore/tests/data");
        let tgz = std::fs::read(data.join("sigstore-core-4.0.2.tgz")).unwrap();
        let real: Value = serde_json::from_slice(
            &std::fs::read(data.join("sigstore-core-4.0.2.sigstore")).unwrap(),
        )
        .unwrap();
        let manifest = registry_eco_npm::tarball::read(
            &registry_repo::types::ArchiveReader::from_bytes(tgz.clone()),
        )
        .unwrap()
        .manifest;
        let body = registry_eco_npm::fixture::publish_body(
            &Value::Object(manifest),
            &tgz,
            &["latest"],
            Some(&real),
        );
        let gh = attest::github_token_for(&reg, &attest::sigstore_js_claims()).await;
        let r = put_doc(&reg, "js", &gh, "@sigstore/core", &body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        let r = reg
            .get("/default/js/-/npm/v1/attestations/@sigstore%2fcore@4.0.2")
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let att = openseat_sigstore::bundle::to_attestation(&r.json()["attestations"][0]["bundle"])
            .unwrap();
        use sha2::Digest as _;
        let expect = openseat_sigstore::Expect {
            filename: "pkg:npm/%40sigstore/core@4.0.2",
            digest: openseat_sigstore::SubjectDigest::Sha512(sha2::Sha512::digest(&tgz).into()),
            predicate_types: &[openseat_sigstore::SLSA_PROVENANCE_V1],
        };
        assert!(
            openseat_sigstore::verify(
                &att,
                &openseat_sigstore::TrustRoot::public_good().unwrap(),
                &expect
            )
            .is_ok(),
            "the served bundle verifies"
        );
        reg.stop().await;
    }
}

/// Preview (ADR-006): `[attestations] enabled = false` refuses provenance
/// (`disabled`) and lists none.
#[tokio::test(flavor = "multi_thread")]
async fn provenance_is_a_preview_an_operator_can_turn_off() {
    let b = backends()[0];
    let sig = TestSigstore::new();
    let ci = CiIssuer::start().await;
    let (reg, _scan) = start_attested(b, &sig, &ci, "enabled = false").await;
    npm::repo(&reg, "js", "hosted", "public", json!({})).await;
    let tp = attest::tp_token(&reg, &ci, json!({})).await;
    let p = Pkg::new("@acme/utils", "1.0.0");
    let bundle = provenance(&sig, &ci, &p, &p.tarball());
    let r = put_doc(
        &reg,
        "js",
        &tp,
        &p.name,
        &p.publish_body(&["latest"], Some(&bundle)),
    )
    .await;
    npm_error(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
    assert_eq!(r.json()["openseat"]["reason"], "disabled");
    reg.stop().await;
}

/// The upload routes of F48.
#[derive(Clone, Copy, Debug)]
enum Route {
    /// `PUT {package}`: `npm publish`'s document.
    Document,
    /// `PUT {package}/-/{file}`: the raw tarball (story 8.1).
    Tarball,
}

async fn send(reg: &Reg, route: Route, repo: &str, token: &str, p: &Pkg) -> Resp {
    match route {
        Route::Document => {
            put_doc(
                reg,
                repo,
                token,
                &p.name,
                &p.publish_body(&["latest"], None),
            )
            .await
        }
        Route::Tarball => npm::upload(reg, repo, token, p).await,
    }
}

/// Code review 8.1 F48, F50, F51, F52: one publish implementation. Every
/// refusal and effect, on both upload routes: a version is published
/// once; the new-name rules; the stage-only hold; the audit record; a
/// case variant of a name held by a virtual's other member (F50); build
/// metadata (F51); the package budget (F52, nothing staged); a raw upload
/// moves no tag and is refused where trusted publishing is enforced.
#[tokio::test(flavor = "multi_thread")]
async fn f48_both_upload_routes_publish_alike() {
    for b in backends() {
        let up = FakeNpm::start().await;
        up.add(&Pkg::new("JSONStream", "1.0.0"));
        let (reg, _scan) = npm::start(b, true, "[limits]\nmax_package_doc = \"3KiB\"\n").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        npm::proxy(&reg, "npmjs", &up, json!({})).await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "all", "kind": "virtual", "repo_type": "npm",
                        "config": { "members": ["js", "npmjs"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        // The proxy holds the legacy `JSONStream` (fetched once).
        let t = reg
            .get("/default/npmjs/JSONStream/-/JSONStream-1.0.0.tgz")
            .await;
        assert_eq!(t.status, StatusCode::OK);
        let stager = token(&reg, "bob", &["read", "stage"]).await;
        for (i, route) in [Route::Document, Route::Tarball].into_iter().enumerate() {
            let name = format!("pkg-{i}");
            let seq = reg.last_seq().await;
            let p = Pkg::new(&name, "1.0.0");
            let r = send(&reg, route, "js", &reg.token, &p).await;
            assert_eq!(r.status, StatusCode::CREATED, "{route:?}: {}", r.json());
            reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
                .await;
            // Audited, by the uploader.
            let staged = events_of(&reg, seq, "artifact.staged").await;
            assert_eq!(staged.len(), 1, "{route:?}");
            assert_eq!(staged[0]["principal"]["kind"], "bootstrap_admin");
            // A version is published once, whatever its bytes or route.
            for again in [p.clone(), p.clone().payload("other")] {
                for r2 in [Route::Document, Route::Tarball] {
                    npm_error(
                        &send(&reg, r2, "js", &reg.token, &again).await,
                        StatusCode::CONFLICT,
                        "artifact.version_exists",
                    );
                }
            }
            // The new-name rules (validForNewPackages).
            let r = send(
                &reg,
                route,
                "js",
                &reg.token,
                &Pkg::new(&format!("Bad{i}"), "1.0.0"),
            )
            .await;
            npm_error(&r, StatusCode::BAD_REQUEST, "artifact.invalid");
            assert_eq!(
                r.json()["openseat"]["type_code"],
                "npm.invalid_name",
                "{route:?}"
            );
            // F51: build metadata, refused, never stripped.
            let r = send(&reg, route, "js", &reg.token, &Pkg::new(&name, "1.0.1+a")).await;
            npm_error(&r, StatusCode::BAD_REQUEST, "artifact.invalid");
            assert_eq!(
                r.json()["openseat"]["type_code"],
                "npm.invalid_version",
                "{route:?}"
            );
            // Stage only: held for a publisher.
            let r = send(&reg, route, "js", &stager, &Pkg::new(&name, "1.1.0")).await;
            assert_eq!(r.status, StatusCode::CREATED, "{route:?}: {}", r.json());
            let d = reg
                .wait_state(r.json()["decision_id"].as_str().unwrap(), "awaiting_review")
                .await;
            assert_eq!(d["reason"], "auth.publish_required");
            // F50: `jsonstream` differs from the proxy member's
            // `JSONStream` only by case; the detail names the request.
            let r = send(
                &reg,
                route,
                "js",
                &reg.token,
                &Pkg::new("jsonstream", "1.0.0"),
            )
            .await;
            npm_error(&r, StatusCode::CONFLICT, "conflict.name_taken");
            assert_eq!(
                r.json()["openseat"],
                json!({"name": "jsonstream"}),
                "{route:?}"
            );
            // Code review 8.2 F100: nothing in the refusal names the
            // twin or the member holding it.
            let text = String::from_utf8_lossy(&r.body);
            for leak in ["JSONStream", "npmjs"] {
                assert!(!text.contains(leak), "{route:?}: {text}");
            }
            // F52: a version whose manifest would take the package's
            // documents past the limit stages nothing.
            let big = Pkg::new(&name, "2.0.0").description(&"x".repeat(4000));
            let seq = reg.last_seq().await;
            let r = send(&reg, route, "js", &reg.token, &big).await;
            npm_error(&r, StatusCode::PAYLOAD_TOO_LARGE, "request.too_large");
            assert_eq!(
                r.json()["openseat"],
                json!({"limit": 3072, "package": name}),
                "{route:?}"
            );
            assert!(events_of(&reg, seq, "artifact.staged").await.is_empty());
        }
        // Code review 8.2 F100 (8.1 F50): an existing name stays
        // publishable after a co-member comes to hold a case twin of it.
        npm::publish_doc(&reg, "js", &Pkg::new("acme-up", "1.0.0"), &["latest"]).await;
        up.add(&Pkg::new("Acme-Up", "1.0.0"));
        let t = reg.get("/default/npmjs/Acme-Up/-/Acme-Up-1.0.0.tgz").await;
        assert_eq!(t.status, StatusCode::OK);
        for (i, route) in [Route::Document, Route::Tarball].into_iter().enumerate() {
            let r = send(
                &reg,
                route,
                "js",
                &reg.token,
                &Pkg::new("acme-up", &format!("1.{}.0", i + 1)),
            )
            .await;
            assert_eq!(r.status, StatusCode::CREATED, "{route:?}: {}", r.json());
        }
        // A raw upload moves no tag: `beta` and `latest` stay where the
        // document's publish and the tagger put them.
        let p = Pkg::new("tags", "1.0.0");
        npm::publish_doc(&reg, "js", &p, &["latest", "beta"]).await;
        npm::publish(&reg, "js", &Pkg::new("tags", "1.1.0")).await;
        let d = wait_packument(&reg, &doc_path("js", "tags"), |d| versions(d).len() == 2).await;
        assert_eq!(d["dist-tags"], json!({"latest": "1.0.0", "beta": "1.0.0"}));
        // A virtual over the hosted repository shows its tags.
        let v = wait_packument(&reg, "/default/all/tags", |d| versions(d).len() == 2).await;
        assert_eq!(v["dist-tags"], json!({"latest": "1.0.0", "beta": "1.0.0"}));
        // F48: where trusted publishing is enforced, the raw route is
        // refused even to a trusted publisher's job; personal tokens are
        // refused on both.
        let repo = reg.admin_get("/api/v1/orgs/default/repos/js").await.json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/js",
                json!({ "revision": repo["revision"], "config": { "trusted_publishing": { "enforce": true } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        for route in [Route::Document, Route::Tarball] {
            npm_error(
                &send(
                    &reg,
                    route,
                    "js",
                    &reg.token,
                    &Pkg::new("enforced", "1.0.0"),
                )
                .await,
                StatusCode::FORBIDDEN,
                "auth.trusted_publishing_required",
            );
        }
        reg.stop().await;
        up.stop();
    }
}

/// F48 with a trusted publisher's job: where trusted publishing is
/// enforced it publishes with `npm publish` and is refused the raw route.
#[tokio::test(flavor = "multi_thread")]
async fn f48_a_trusted_publisher_publishes_through_the_document_only() {
    for b in backends() {
        let sig = TestSigstore::new();
        let ci = CiIssuer::start().await;
        let (reg, _scan) = start_attested(b, &sig, &ci, "").await;
        npm::repo(
            &reg,
            "js",
            "hosted",
            "public",
            json!({ "trusted_publishing": { "enforce": true } }),
        )
        .await;
        let tp = attest::tp_token(&reg, &ci, json!({})).await;
        let r = send(
            &reg,
            Route::Tarball,
            "js",
            &tp,
            &Pkg::new("acmeutils", "1.0.0"),
        )
        .await;
        npm_error(
            &r,
            StatusCode::METHOD_NOT_ALLOWED,
            "request.method_not_allowed",
        );
        assert_eq!(r.json()["openseat"]["reason"], "trusted_publishing");
        let r = send(
            &reg,
            Route::Document,
            "js",
            &tp,
            &Pkg::new("acmeutils", "1.0.0"),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.stop().await;
    }
}

/// Code review 8.2 F93: a publish's tags name its version only once
/// it is listed. A stage-only publish's `latest` leaves a tagger's pin in
/// place while the version is held, and applies when it is released; a
/// tag other than `latest` in a publish is a tag move, under `dist_tag`,
/// refused before anything is staged.
#[tokio::test(flavor = "multi_thread")]
async fn document_tags_apply_once_the_version_is_listed() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        npm::publish_doc(&reg, "js", &Pkg::new("@acme/utils", "1.0.0"), &["latest"]).await;
        npm::publish_doc(&reg, "js", &Pkg::new("@acme/utils", "1.1.0"), &["latest"]).await;
        let tagger = token(&reg, "ada", &["read", "dist_tag"]).await;
        let stager = token(&reg, "bob", &["read", "stage"]).await;
        let stage_tagger = token(&reg, "cy", &["read", "stage", "dist_tag"]).await;
        let path = doc_path("js", "@acme/utils");
        let r = dist_tag(&reg, "js", &tagger, "@acme/utils", "latest", Some("1.0.0")).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        wait_packument(&reg, &path, |d| d["dist-tags"]["latest"] == "1.0.0").await;
        // Held: the pin stays (not the computed 1.1.0).
        let p = Pkg::new("@acme/utils", "2.0.0");
        let r = put_doc(
            &reg,
            "js",
            &stager,
            &p.name,
            &p.publish_body(&["latest"], None),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let held = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&held, "awaiting_review").await;
        reg.settle().await;
        let d = packument(&reg, &path, NPM_ACCEPT).await.json();
        assert_eq!(d["dist-tags"], json!({"latest": "1.0.0"}));
        // `beta` without `dist_tag`: refused, nothing staged.
        let seq = reg.last_seq().await;
        let q = Pkg::new("@acme/utils", "2.1.0");
        let r = put_doc(
            &reg,
            "js",
            &stager,
            &q.name,
            &q.publish_body(&["beta"], None),
        )
        .await;
        npm_error(&r, StatusCode::FORBIDDEN, "auth.forbidden");
        assert_eq!(r.json()["openseat"]["action"], "dist_tag");
        assert!(events_of(&reg, seq, "artifact.staged").await.is_empty());
        // With it: held too, and `beta` waits for the release.
        let r = put_doc(
            &reg,
            "js",
            &stage_tagger,
            &q.name,
            &q.publish_body(&["beta"], None),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let beta = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&beta, "awaiting_review").await;
        reg.settle().await;
        let d = packument(&reg, &path, NPM_ACCEPT).await.json();
        assert_eq!(d["dist-tags"], json!({"latest": "1.0.0"}));
        // Released: each tag names its version.
        let r = reg.transition(&held, "publish").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        wait_packument(&reg, &path, |d| d["dist-tags"]["latest"] == "2.0.0").await;
        let r = reg.transition(&beta, "publish").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let d = wait_packument(&reg, &path, |d| d["dist-tags"]["beta"] == "2.1.0").await;
        assert_eq!(d["dist-tags"], json!({"latest": "2.0.0", "beta": "2.1.0"}));
        reg.stop().await;
    }
}

/// Code review 8.2 F96: where trusted publishing is enforced, a
/// personal token holding `dist_tag` moves no tag either.
#[tokio::test(flavor = "multi_thread")]
async fn dist_tags_pass_the_trusted_publishing_gate() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        npm::publish_doc(&reg, "js", &Pkg::new("@acme/utils", "1.0.0"), &["latest"]).await;
        let tagger = token(&reg, "ada", &["read", "dist_tag"]).await;
        let repo = reg.admin_get("/api/v1/orgs/default/repos/js").await.json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/js",
                json!({ "revision": repo["revision"], "config": { "trusted_publishing": { "enforce": true } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let seq = reg.last_seq().await;
        for version in [Some("1.0.0"), None] {
            npm_error(
                &dist_tag(&reg, "js", &tagger, "@acme/utils", "beta", version).await,
                StatusCode::FORBIDDEN,
                "auth.trusted_publishing_required",
            );
        }
        assert!(
            events_of(&reg, seq, "package.dist_tag_set")
                .await
                .is_empty()
        );
        reg.stop().await;
    }
}

/// Code review 8.2 F94: a package document takes its upload's permit
/// before its body is read, from the one pool raw uploads take theirs
/// from: over `limits.max_concurrent_uploads` it is told to come back
/// (503 `request.busy`, Retry-After) at once, never queued; and a
/// repository taking no writes refuses it before reading it.
#[tokio::test(flavor = "multi_thread")]
async fn a_document_takes_its_upload_permit_before_its_body() {
    let b = backends()[0];
    let (reg, _scan) = npm::start(
        b,
        true,
        "[limits]\nmax_concurrent_uploads = 1\nmax_upload = \"1KiB\"\nmax_package_doc = \"2KiB\"\n",
    )
    .await;
    npm::repo(&reg, "js", "hosted", "public", json!({})).await;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(1);
    tx.send(Ok(b"{\"name\":".to_vec())).await.unwrap();
    let body = reqwest::Body::wrap_stream(futures_util::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|c| (c, rx))
    }));
    let slow = {
        let req = reg
            .http
            .put(format!("{}{}", reg.base, doc_path("js", "slow")))
            .bearer_auth(&reg.token)
            .header("content-type", "application/json")
            .body(body);
        tokio::spawn(async move { req.send().await.unwrap().status() })
    };
    let state = reg.state();
    for _ in 0..400 {
        if state.repos.uploads_in_progress() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        state.repos.uploads_in_progress(),
        1,
        "the slow document holds the permit"
    );
    let p = Pkg::new("fast", "1.0.0");
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        put_doc(
            &reg,
            "js",
            &reg.token,
            &p.name,
            &p.publish_body(&["latest"], None),
        ),
    )
    .await
    .expect("answered at once, not queued");
    npm_error(&r, StatusCode::SERVICE_UNAVAILABLE, "request.busy");
    assert!(r.header("retry-after").is_some());
    drop(tx);
    assert_eq!(slow.await.unwrap(), StatusCode::BAD_REQUEST);
    let r = put_doc(
        &reg,
        "js",
        &reg.token,
        &p.name,
        &p.publish_body(&["latest"], None),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    // Read-only: refused as such, before a body over the limit is read.
    let repo = reg.admin_get("/api/v1/orgs/default/repos/js").await.json();
    let r = reg
        .send_patch(
            "/api/v1/orgs/default/repos/js",
            json!({ "revision": repo["revision"], "state": "read_only" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let big = json!({ "name": "fast", "readme": "x".repeat(16 << 10) });
    npm_error(
        &put_doc(&reg, "js", &reg.token, "fast", &big).await,
        StatusCode::CONFLICT,
        "repo.read_only",
    );
    reg.stop().await;
}

/// The largest variant of a stored packument, in bytes.
async fn largest(reg: &Reg, path: &str) -> usize {
    let full = packument(reg, path, "application/json").await.body.len();
    let short = packument(reg, path, NPM_ACCEPT).await.body.len();
    full.max(short)
}

/// Code review 8.2 F108: a deprecation message and a new tag count
/// against `limits.max_package_doc` as an upload's manifest does: one
/// that would take the package's documents past it is `413
/// request.too_large`, and nothing is written.
#[tokio::test(flavor = "multi_thread")]
async fn messages_and_tags_count_against_the_package_budget() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "[limits]\nmax_package_doc = \"3KiB\"\n").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let p = Pkg::new("@acme/utils", "1.0.0");
        npm::publish_doc(&reg, "js", &p, &["latest"]).await;
        let path = doc_path("js", &p.name);
        let doc = wait_packument(&reg, &path, |d| versions(d).len() == 1).await;
        let size = largest(&reg, &path).await;
        let with = |msg: String| {
            let mut d = doc.clone();
            d["versions"]["1.0.0"]["deprecated"] = json!(msg);
            d
        };
        let seq = reg.last_seq().await;
        let r = put_doc(&reg, "js", &reg.token, &p.name, &with("x".repeat(2500))).await;
        npm_error(&r, StatusCode::PAYLOAD_TOO_LARGE, "request.too_large");
        assert_eq!(
            r.json()["openseat"],
            json!({"limit": 3072, "package": "@acme/utils"})
        );
        assert!(events_of(&reg, seq, "package.deprecated").await.is_empty());
        // A message leaving 40 bytes: taken; then a tag needing more is
        // refused, a short one taken.
        let fits = 3072 - 1024 - 40 - 16 - size;
        let r = put_doc(&reg, "js", &reg.token, &p.name, &with("y".repeat(fits))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        wait_packument(&reg, &path, |d| {
            d["versions"]["1.0.0"]["deprecated"].is_string()
        })
        .await;
        let now = largest(&reg, &path).await;
        assert!(now <= 3072 - 1024 - 40, "{now}");
        let long = "t".repeat(60);
        npm_error(
            &dist_tag(&reg, "js", &reg.token, &p.name, &long, Some("1.0.0")).await,
            StatusCode::PAYLOAD_TOO_LARGE,
            "request.too_large",
        );
        assert!(
            events_of(&reg, seq, "package.dist_tag_set")
                .await
                .is_empty()
        );
        let r = dist_tag(&reg, "js", &reg.token, &p.name, "beta", Some("1.0.0")).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.stop().await;
    }
}

/// Code review 8.2 F97: `npm deprecate pkg@v ""` clears a
/// message the version's own `package.json` carries.
#[tokio::test(flavor = "multi_thread")]
async fn clearing_a_message_clears_the_manifest_s_own() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let p = Pkg::new("@acme/utils", "1.0.0").extra(json!({"deprecated": "old"}));
        npm::publish_doc(&reg, "js", &p, &["latest"]).await;
        let path = doc_path("js", &p.name);
        let mut doc = wait_packument(&reg, &path, |d| versions(d).len() == 1).await;
        assert_eq!(doc["versions"]["1.0.0"]["deprecated"], "old");
        let full = packument(&reg, &path, "application/json").await.json();
        assert_eq!(full["versions"]["1.0.0"]["deprecated"], "old");
        doc = full;
        doc["versions"]["1.0.0"]["deprecated"] = json!("");
        let seq = reg.last_seq().await;
        let r = put_doc(&reg, "js", &reg.token, &p.name, &doc).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["changed"], 1);
        for accept in [NPM_ACCEPT, "application/json"] {
            let path = path.clone();
            wait_packument(&reg, &path, |d| {
                d["versions"]["1.0.0"].get("deprecated").is_none()
            })
            .await;
            let d = packument(&reg, &path, accept).await.json();
            assert!(d["versions"]["1.0.0"].get("deprecated").is_none(), "{d}");
        }
        let e = events_of(&reg, seq, "package.deprecated").await;
        assert_eq!(e.len(), 1);
        assert_eq!(e[0]["payload"]["message"], "");
        // Set again, then cleared again: the client's message goes too.
        doc["versions"]["1.0.0"]["deprecated"] = json!("use 2.x");
        let r = put_doc(&reg, "js", &reg.token, &p.name, &doc).await;
        assert_eq!(r.json()["changed"], 1);
        wait_packument(&reg, &path, |d| {
            d["versions"]["1.0.0"]["deprecated"] == "use 2.x"
        })
        .await;
        doc["versions"]["1.0.0"]["deprecated"] = json!("");
        let r = put_doc(&reg, "js", &reg.token, &p.name, &doc).await;
        assert_eq!(r.json()["changed"], 1);
        wait_packument(&reg, &path, |d| {
            d["versions"]["1.0.0"].get("deprecated").is_none()
        })
        .await;
        reg.stop().await;
    }
}

/// Code review 8.2 F98 (8.1 F52): the stored documents count. Small
/// versions, each well under the limit alone, are taken until the
/// package's packument has grown to it; the next is `413` and stages
/// nothing. And the rule is the host's, for every type (a stub upload).
#[tokio::test(flavor = "multi_thread")]
async fn the_package_budget_counts_the_stored_documents() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "[limits]\nmax_package_doc = \"4KiB\"\n").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let desc = "d".repeat(200);
        let mut taken = 0;
        let mut refused = None;
        for minor in 0..40 {
            let p = Pkg::new("grows", &format!("1.{minor}.0")).description(&desc);
            assert!(p.manifest().to_string().len() < 1024, "small by itself");
            let seq = reg.last_seq().await;
            let r = put_doc(
                &reg,
                "js",
                &reg.token,
                &p.name,
                &p.publish_body(&["latest"], None),
            )
            .await;
            if r.status == StatusCode::PAYLOAD_TOO_LARGE {
                npm_error(&r, StatusCode::PAYLOAD_TOO_LARGE, "request.too_large");
                assert!(events_of(&reg, seq, "artifact.staged").await.is_empty());
                refused = Some(minor);
                break;
            }
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
            reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
                .await;
            // The next check reads the documents this one leads to.
            reg.settle().await;
            taken += 1;
        }
        assert!(
            taken >= 2 && refused.is_some(),
            "taken {taken}, refused {refused:?}"
        );
        reg.stop().await;
    }
    // Every type: a stub upload past the limit, nothing staged.
    let reg = common::start_with(backends()[0], "[limits]\nmax_package_doc = \"1KiB\"\n").await;
    reg.repo("stubs").await;
    let seq = reg.last_seq().await;
    let r = reg
        .upload(
            "stubs",
            "demo",
            "1.0",
            registry_testkit::stub_archive("demo", "1.0", None, None),
        )
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.json());
    assert_eq!(r.header("x-openseat-error"), Some("request.too_large"));
    assert_eq!(
        r.json()["detail"],
        json!({"limit": 1024, "package": "demo"})
    );
    assert!(events_of(&reg, seq, "artifact.staged").await.is_empty());
    reg.stop().await;
}

/// Code review 8.2 F99: a dated view shows the tags and deprecation
/// messages of its day, the live view today's (AD-14).
#[tokio::test(flavor = "multi_thread")]
async fn dated_views_keep_the_day_s_tags_and_messages() {
    use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date};
    const DAY: &str = "2030-03-10";
    const HOUR: i64 = 3_600_000;
    for b in backends() {
        let midnight = parse_utc_date(DAY).unwrap();
        let clock = std::sync::Arc::new(OffsetClock::at(midnight + 22 * HOUR));
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), &npm::scanner()).await;
        let reg = common::start_text_clocked(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await;
        let _scan = npm::scan(&reg);
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        for v in ["1.0.0", "1.1.0"] {
            npm::publish_doc(&reg, "js", &Pkg::new("@acme/utils", v), &["latest"]).await;
        }
        let path = doc_path("js", "@acme/utils");
        let deprecate = |msg: &'static str| {
            let reg = &reg;
            let path = path.clone();
            async move {
                let mut doc = packument(reg, &path, "application/json").await.json();
                doc["versions"]["1.0.0"]["deprecated"] = json!(msg);
                let r = put_doc(reg, "js", &reg.token, "@acme/utils", &doc).await;
                assert_eq!(r.status, StatusCode::OK, "{}", r.json());
                wait_packument(reg, &path, |d| d["versions"]["1.0.0"]["deprecated"] == msg).await;
            }
        };
        let r = dist_tag(&reg, "js", &reg.token, "@acme/utils", "beta", Some("1.0.0")).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        wait_packument(&reg, &path, |d| d["dist-tags"]["beta"] == "1.0.0").await;
        deprecate("old").await;
        // After midnight: both change; the day closes.
        clock.set(midnight + DAY_MS + HOUR);
        let r = dist_tag(&reg, "js", &reg.token, "@acme/utils", "beta", Some("1.1.0")).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        wait_packument(&reg, &path, |d| d["dist-tags"]["beta"] == "1.1.0").await;
        deprecate("new").await;
        reg.wait_closed(DAY).await;
        let dated = packument(
            &reg,
            &format!("/default/js@{DAY}/@acme%2futils"),
            NPM_ACCEPT,
        )
        .await;
        assert_eq!(
            dated.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&dated.body)
        );
        let d = dated.json();
        assert_eq!(d["dist-tags"], json!({"latest": "1.1.0", "beta": "1.0.0"}));
        assert_eq!(d["versions"]["1.0.0"]["deprecated"], "old");
        let live = packument(&reg, &path, NPM_ACCEPT).await.json();
        assert_eq!(
            live["dist-tags"],
            json!({"latest": "1.1.0", "beta": "1.1.0"})
        );
        assert_eq!(live["versions"]["1.0.0"]["deprecated"], "new");
        reg.stop().await;
    }
}

/// Code review 8.2 F102 (ADR-006): with the preview off, a stored npm
/// provenance record is neither served nor pointed at by a new render.
#[tokio::test(flavor = "multi_thread")]
async fn provenance_turned_off_is_neither_served_nor_listed() {
    use registry_store::{Attestation, FileKey, LifecycleRepo, Outbox, TrustWrite};
    for b in backends() {
        let sig = TestSigstore::new();
        let ci = CiIssuer::start().await;
        let (reg, _scan) = start_attested(b, &sig, &ci, "enabled = false").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let p = Pkg::new("@acme/utils", "1.0.0");
        npm::publish_doc(&reg, "js", &p, &["latest"]).await;
        let files = reg.files("js", "@acme/utils").await;
        let f = files
            .iter()
            .find(|f| {
                f["artifact"]["filename"] == "utils-1.0.0.tgz" || f["filename"] == "utils-1.0.0.tgz"
            })
            .unwrap_or_else(|| panic!("{files:?}"));
        let digest: registry_types::Digest =
            f["artifact"]["digest"].as_str().unwrap().parse().unwrap();
        let repo = reg.admin_get("/api/v1/orgs/default/repos/js").await.json();
        let mut ob = Outbox::new();
        ob.trust(TrustWrite::Attestation(Attestation {
            id: registry_types::id::RowId::new(),
            created_at: 1,
            file: FileKey {
                repo_id: repo["id"].as_str().unwrap().parse().unwrap(),
                package: "@acme/utils".into(),
                version: "1.0.0".into(),
                filename: "utils-1.0.0.tgz".into(),
                digest,
            },
            predicate_type: openseat_sigstore::SLSA_PROVENANCE_V1.into(),
            bundle_digest: digest,
            publisher: json!({ "kind": "GitHub" }),
            verified_at: 1,
            integrated_time: 1,
            log_index: 1,
            created_by_kind: "system".into(),
            created_by_id: None,
        }));
        reg.state().store.write_outbox(ob, 1).await.unwrap();
        let r = reg
            .get("/default/js/-/npm/v1/attestations/@acme%2futils@1.0.0")
            .await;
        assert_eq!(
            r.status,
            StatusCode::NOT_FOUND,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        npm::publish_doc(&reg, "js", &Pkg::new("@acme/utils", "2.0.0"), &["latest"]).await;
        let path = doc_path("js", "@acme/utils");
        let d = wait_packument(&reg, &path, |d| versions(d).len() == 2).await;
        assert!(
            d["versions"]["1.0.0"]["dist"].get("attestations").is_none(),
            "{d}"
        );
        reg.stop().await;
    }
}

/// Code review 8.2 F105: provenance from npm 9.5–10.x (Rekor `intoto`
/// entries; the fuzz seed `intoto-0.0.2`) refuses the whole publish
/// `400 attestation.invalid`, reason `unsupported`, audited, nothing
/// staged, and says what to do (`detail.hint`, also in the message). An
/// unsupported bundle of another kind carries no hint.
#[tokio::test(flavor = "multi_thread")]
async fn npm_10_provenance_is_refused_with_a_hint() {
    for b in backends() {
        let sig = TestSigstore::new();
        let ci = CiIssuer::start().await;
        let (reg, _scan) = start_attested(b, &sig, &ci, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let root =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../openseat-sigstore");
        let tgz = std::fs::read(root.join("tests/data/sigstore-core-4.0.2.tgz")).unwrap();
        let seed = std::fs::read(root.join("fuzz/seeds/bundle/intoto-0.0.2")).unwrap();
        // The seed's first byte is the fuzz target's mode.
        let intoto: Value = serde_json::from_slice(&seed[1..]).unwrap();
        assert_eq!(
            intoto["verificationMaterial"]["tlogEntries"][0]["kindVersion"]["kind"],
            "intoto"
        );
        let manifest = registry_eco_npm::tarball::read(
            &registry_repo::types::ArchiveReader::from_bytes(tgz.clone()),
        )
        .unwrap()
        .manifest;
        let gh = attest::github_token_for(&reg, &attest::sigstore_js_claims()).await;
        let send = |bundle: Value| {
            let body = registry_eco_npm::fixture::publish_body(
                &Value::Object(manifest.clone()),
                &tgz,
                &["latest"],
                Some(&bundle),
            );
            let (reg, gh) = (&reg, gh.clone());
            async move { put_doc(reg, "js", &gh, "@sigstore/core", &body).await }
        };
        let seq = reg.last_seq().await;
        let r = send(intoto.clone()).await;
        npm_error(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
        let o = &r.json()["openseat"];
        assert_eq!(o["reason"], "unsupported", "{o}");
        let hint = o["hint"].as_str().unwrap_or_else(|| panic!("no hint: {o}"));
        assert!(hint.contains("npm older than 11"), "{hint}");
        assert!(r.json()["error"].as_str().unwrap().contains(hint));
        assert!(events_of(&reg, seq, "artifact.staged").await.is_empty());
        let rejected = events_of(&reg, seq, "attestation.rejected").await;
        assert_eq!(rejected.len(), 1, "{rejected:?}");
        assert_eq!(rejected[0]["payload"]["reason"], "unsupported");
        // Another unsupported bundle: no hint.
        let mut v01 = intoto;
        v01["verificationMaterial"]["tlogEntries"][0]["kindVersion"] =
            json!({"kind": "dsse", "version": "0.0.1"});
        v01["mediaType"] = json!("application/vnd.dev.sigstore.bundle+json;version=0.1");
        let r = send(v01).await;
        npm_error(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
        assert_eq!(r.json()["openseat"]["reason"], "unsupported");
        assert!(r.json()["openseat"].get("hint").is_none(), "{}", r.json());
        reg.stop().await;
    }
}
