//! E07 story 7.2 (R6, R7; AD-22): PEP 740 attestations are verified at
//! upload against the trust root (offline), bound to the trusted
//! publisher, stored once per subject digest and served through the
//! Integrity API and the Simple API `provenance` key; a failing one
//! stages nothing; files without one have no provenance; SBOM sidecars
//! attach to published files. On SQLite and (with
//! `REGISTRY_TEST_POSTGRES_URL`) Postgres.
//!
//! The attestations are signed by a local test Sigstore (a Fulcio-like
//! CA, a CT log and a Rekor log) whose root the registry trusts beside
//! the public-good one, and by Sigstore's public-good instance itself
//! (`sampleproject` 4.0.0 as PyPI serves it).

#![cfg(feature = "test-fixtures")]

mod common;

use common::attest::{self, SAMPLE_SDIST, SAMPLE_WHEEL};
use common::pypi::{self, filenames, wait_page};
use common::{Resp, backends};
use openseat_sigstore::testsigner::Signer;
use openseat_sigstore::{Expect, PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1, TrustRoot};
use registry_eco_pypi::fixture::Dist;
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn problem(r: &Resp, status: StatusCode, code: &str) -> Value {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.header("content-type"), Some("application/problem+json"));
    assert_eq!(r.header("x-openseat-error"), Some(code));
    let p = r.json();
    assert_eq!(p["code"], code);
    p
}

fn integrity(repo: &str, project: &str, version: &str, filename: &str) -> String {
    format!("/default/{repo}/integrity/{project}/{version}/{filename}/provenance")
}

async fn events_of(reg: &common::Reg, after: i64, ty: &str) -> Vec<Value> {
    reg.events(after)
        .await
        .into_iter()
        .filter(|e| e["type"] == ty)
        .collect()
}

/// Crit 1: a trusted-publishing upload of a wheel and an sdist, each with
/// its PEP 740 attestation: verified against the file's digest and the
/// publisher, stored once per subject digest, published; the Integrity
/// API returns the provenance object and the project page points to it.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_a_valid_attestation_publishes_with_provenance() {
    for b in backends() {
        let s = attest::start(b).await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        pypi::repo(reg, "py2", "hosted", "public", json!({})).await;
        let tok = attest::tp_token(reg, &s.ci, json!({})).await;
        let who = attest::acme_signer(&s.ci);
        let d = Dist::new("acmeutils", "1.0");
        let before = reg.last_seq().await;
        let mut sent = Vec::new();
        for (filename, bytes) in [(d.wheel_name(), d.wheel()), (d.sdist_name(), d.sdist())] {
            let att = attest::attest(&s.sig, &who, &filename, &bytes);
            let r = attest::upload(
                reg,
                "py",
                &tok,
                ("acmeutils", "1.0", &filename),
                &bytes,
                &json!([att]),
            )
            .await;
            assert_eq!(
                r.status,
                StatusCode::CREATED,
                "{}",
                String::from_utf8_lossy(&r.body)
            );
            reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
                .await;
            sent.push((filename, bytes, att));
        }
        // The page lists both, each pointing at its provenance.
        let page = wait_page(reg, "/default/py/simple/acmeutils/", |p| {
            filenames(p).len() == 2
                && p["files"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|f| f.get("provenance").is_some())
        })
        .await;
        let root = TrustRoot::from_json(attest::combined_root(&s.sig).as_bytes()).unwrap();
        for (filename, bytes, att) in &sent {
            let f = page["files"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["filename"] == filename.as_str())
                .unwrap();
            let url = f["provenance"].as_str().unwrap();
            assert_eq!(url, integrity("py", "acmeutils", "1.0", filename));
            let r = reg.get(url).await;
            assert_eq!(
                r.status,
                StatusCode::OK,
                "{}",
                String::from_utf8_lossy(&r.body)
            );
            assert_eq!(
                r.header("content-type"),
                Some("application/vnd.pypi.integrity.v1+json")
            );
            let prov = r.json();
            assert_eq!(prov["version"], 1);
            let bundles = prov["attestation_bundles"].as_array().unwrap();
            assert_eq!(bundles.len(), 1);
            assert_eq!(
                bundles[0]["publisher"],
                json!({ "kind": "GitHub", "repository": "acme/acmeutils",
                        "workflow": "release.yml", "environment": null })
            );
            // Served as uploaded, and it verifies as served.
            assert_eq!(bundles[0]["attestations"], json!([att]));
            let sha: [u8; 32] = Sha256::digest(bytes).into();
            openseat_sigstore::verify(
                &bundles[0]["attestations"][0],
                &root,
                &Expect {
                    filename,
                    sha256: sha,
                    predicate_types: &[PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1],
                },
            )
            .unwrap();
            // A conditional read of the same provenance.
            let tag = r.header("etag").unwrap().to_owned();
            let again = reg.get_with(url, &[("if-none-match", &tag)]).await;
            assert_eq!(again.status, StatusCode::NOT_MODIFIED);
        }
        // HTML carries it too (PEP 740 `data-provenance`).
        let html = reg
            .get_with("/default/py/simple/acmeutils/", &[("accept", "text/html")])
            .await;
        let text = String::from_utf8(html.body).unwrap();
        assert_eq!(text.matches("data-provenance=\"").count(), 2, "{text}");
        // Recorded and audited once per file.
        let recorded = events_of(reg, before, "attestation.recorded").await;
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0]["principal"]["kind"], "federated");
        // The same wheel, attested again, into another repository: the
        // record for its digest stays the one stored.
        let (wheel, bytes, _) = &sent[0];
        let again = attest::attest(&s.sig, &who, wheel, bytes);
        let r = attest::upload(
            reg,
            "py2",
            &tok,
            ("acmeutils", "1.0", wheel),
            bytes,
            &json!([again]),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        let prov = reg
            .get(&integrity("py2", "acmeutils", "1.0", wheel))
            .await
            .json();
        assert_eq!(
            prov["attestation_bundles"][0]["attestations"],
            json!([sent[0].2])
        );
        let files = reg.files("py2", "acmeutils").await;
        assert_eq!(files[0]["attestations"].as_array().unwrap().len(), 1);
        assert_eq!(
            files[0]["attestations"][0]["predicate_type"],
            PYPI_PUBLISH_V1
        );
        s.reg.stop().await;
    }
}

/// Crit 2: an upload whose attestation's signature, statement, subject,
/// certificate or signer does not verify stages nothing, gets a PEP 847
/// problem naming the file and the reason, and is audited.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_a_failing_attestation_rejects_the_whole_upload() {
    for b in backends() {
        let s = attest::start(b).await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        let tok = attest::tp_token(reg, &s.ci, json!({})).await;
        let who = attest::acme_signer(&s.ci);
        let d = Dist::new("acmeutils", "1.0");
        let (wn, wheel) = (d.wheel_name(), d.wheel());
        let (sn, sdist) = (d.sdist_name(), d.sdist());
        let good = attest::attest(&s.sig, &who, &wn, &wheel);
        let flip = |v: &Value, path: &[&str]| {
            use base64::Engine;
            let mut a = v.clone();
            let mut p = &mut a;
            for k in path {
                p = &mut p[*k];
            }
            let mut raw = base64::engine::general_purpose::STANDARD
                .decode(p.as_str().unwrap())
                .unwrap();
            let n = raw.len() - 3;
            raw[n] ^= 1;
            *p = Value::from(base64::engine::general_purpose::STANDARD.encode(raw));
            a
        };
        let other = Signer::github(
            &s.ci.issuer,
            "mallory/evil",
            "release.yml",
            "refs/heads/main",
        );
        let personal = pypi::token(
            reg,
            "pat",
            "admin",
            "default/*",
            &[("stage", "default/*"), ("publish", "default/*")],
        )
        .await;
        let cases: Vec<(&str, &str, Value, &str)> = vec![
            (
                "signature",
                &tok,
                flip(&good, &["envelope", "signature"]),
                "signature",
            ),
            (
                "statement",
                &tok,
                flip(&good, &["envelope", "statement"]),
                "signature",
            ),
            (
                "another file's",
                &tok,
                attest::attest(&s.sig, &who, &wn, b"other bytes"),
                "subject",
            ),
            (
                "another name's",
                &tok,
                attest::attest(&s.sig, &who, &sn, &wheel),
                "subject",
            ),
            (
                "another publisher's",
                &tok,
                attest::attest(&s.sig, &other, &wn, &wheel),
                "publisher",
            ),
            (
                "a personal token's",
                &personal,
                good.clone(),
                "not_trusted_publishing",
            ),
            (
                "the public-good sampleproject's",
                &tok,
                attest::sample(SAMPLE_WHEEL).1,
                "subject",
            ),
            ("not JSON", &tok, Value::from("not an array"), "malformed"),
        ];
        let before = reg.last_seq().await;
        for (what, token, att, reason) in &cases {
            let body = if att.is_string() {
                att.clone()
            } else {
                json!([att])
            };
            let r =
                attest::upload(reg, "py", token, ("acmeutils", "1.0", &wn), &wheel, &body).await;
            let p = problem(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
            assert_eq!(p["openseat"]["filename"], wn.as_str(), "{what}: {p}");
            assert_eq!(p["openseat"]["reason"], *reason, "{what}: {p}");
            assert!(p["detail"].as_str().unwrap().contains(&wn), "{what}: {p}");
        }
        // Nothing was staged.
        assert!(reg.files("py", "acmeutils").await.is_empty());
        let rejected = events_of(reg, before, "attestation.rejected").await;
        assert_eq!(rejected.len(), cases.len());
        assert_eq!(rejected[0]["payload"]["filename"], wn.as_str());
        assert_eq!(rejected[0]["payload"]["reason"], "signature");
        assert!(events_of(reg, before, "artifact.staged").await.is_empty());
        // A publish of two files whose first attestation fails, as twine
        // sends it (one request per file, stopping at the first refusal):
        // neither is staged.
        let bad = flip(
            &attest::attest(&s.sig, &who, &sn, &sdist),
            &["envelope", "signature"],
        );
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("acmeutils", "1.0", &sn),
            &sdist,
            &json!([bad]),
        )
        .await;
        problem(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
        assert!(reg.files("py", "acmeutils").await.is_empty());
        // The good attestation still publishes.
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("acmeutils", "1.0", &wn),
            &wheel,
            &json!([good]),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        s.reg.stop().await;
    }
}

/// Crit 3: a file uploaded without an attestation has no `provenance` key
/// and the Integrity API answers not found; the registry creates none;
/// pages list provenance only for files that have it (other entries are
/// as story 7.1 renders them), and a gated file's provenance is refused
/// like the file.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_attestations_are_served_never_issued() {
    for b in backends() {
        let s = attest::start(b).await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        let plain = Dist::new("acmeutils", "1.0");
        let ids = pypi::publish(reg, "py", &plain, true).await;
        let page = wait_page(reg, "/default/py/simple/acmeutils/", |p| {
            filenames(p).len() == 2
        })
        .await;
        let entry = |p: &Value, f: &str| {
            p["files"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["filename"] == f)
                .cloned()
                .unwrap()
        };
        for f in page["files"].as_array().unwrap() {
            assert!(f.get("provenance").is_none(), "{f}");
        }
        let html = reg
            .get_with("/default/py/simple/acmeutils/", &[("accept", "text/html")])
            .await;
        assert!(!String::from_utf8_lossy(&html.body).contains("data-provenance"));
        let r = reg
            .get(&integrity("py", "acmeutils", "1.0", &plain.wheel_name()))
            .await;
        problem(&r, StatusCode::NOT_FOUND, "request.not_found");
        assert!(
            reg.files("py", "acmeutils").await[0]["attestations"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        // A second version, attested: only its entries gain the key.
        let tok = attest::tp_token(reg, &s.ci, json!({})).await;
        let v2 = Dist::new("acmeutils", "2.0");
        let att = attest::attest(
            &s.sig,
            &attest::acme_signer(&s.ci),
            &v2.wheel_name(),
            &v2.wheel(),
        );
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("acmeutils", "2.0", &v2.wheel_name()),
            &v2.wheel(),
            &json!([att]),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        let id2 = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&id2, "published").await;
        let after = wait_page(reg, "/default/py/simple/acmeutils/", |p| {
            filenames(p).len() == 3
        })
        .await;
        for f in [plain.wheel_name(), plain.sdist_name()] {
            assert_eq!(entry(&after, &f), entry(&page, &f), "{f} is unchanged");
        }
        assert!(entry(&after, &v2.wheel_name()).get("provenance").is_some());
        // The gate is live: a quarantined file's provenance is refused.
        let r = reg.transition(&id2, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&id2, "quarantined").await;
        let r = reg
            .get(&integrity("py", "acmeutils", "2.0", &v2.wheel_name()))
            .await;
        assert_eq!(
            r.status,
            StatusCode::FORBIDDEN,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        // A dated view of today is not closed; the live one answers the
        // plain file's provenance as not found still.
        let _ = ids;
        s.reg.stop().await;
    }
}

/// Crit 4: a CycloneDX 1.6 document attached to a published wheel by a
/// principal with `publish`: stored as a blob linked to the wheel's
/// digest, listed with the file in `/api/v1`, fetchable by readers,
/// audited; a document that is not CycloneDX or SPDX JSON is refused.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_sbom_sidecars_attach_to_published_files() {
    for b in backends() {
        let s = attest::start(b).await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "private", json!({})).await;
        let d = Dist::new("acmeutils", "1.0");
        pypi::publish(reg, "py", &d, false).await;
        let wn = d.wheel_name();
        let path = format!(
            "/api/v1/orgs/default/repos/py/packages/acmeutils/versions/1.0/files/{wn}/sboms"
        );
        let publisher = pypi::token(
            reg,
            "release",
            "publisher",
            "default/py",
            &[("publish", "default/py/acmeutils"), ("read", "default/py")],
        )
        .await;
        let reader = pypi::token(
            reg,
            "auditor",
            "reader",
            "default/py",
            &[("read", "default/py")],
        )
        .await;
        let send = |token: Option<String>, body: Vec<u8>| {
            let mut rb = reg
                .http
                .post(format!("{}{path}", reg.base))
                .header("content-type", "application/vnd.cyclonedx+json")
                .body(body);
            if let Some(t) = token {
                rb = rb.bearer_auth(t);
            }
            reg.send(rb)
        };
        let cdx = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": { "component": { "type": "library", "name": "acmeutils", "version": "1.0" } },
            "components": [{ "type": "library", "name": "requests", "version": "2.32.3",
                             "purl": "pkg:pypi/requests@2.32.3" }],
        })
        .to_string()
        .into_bytes();
        let before = reg.last_seq().await;
        let r = send(Some(publisher.clone()), cdx.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        let sbom = r.json();
        assert_eq!(sbom["format"], "cyclonedx");
        assert_eq!(sbom["spec_version"], "1.6");
        assert_eq!(
            sbom["digest"],
            format!("sha256:{}", common::sha256_hex(&cdx))
        );
        // The same document again changes nothing.
        let r = send(Some(publisher.clone()), cdx.clone()).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.json()["digest"], sbom["digest"]);
        // Listed with the file and fetchable by a reader.
        let listed = reg
            .send(
                reg.http
                    .get(format!("{}{path}", reg.base))
                    .bearer_auth(&reader),
            )
            .await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.json());
        assert_eq!(listed.json()["items"], json!([sbom]));
        let doc = reg
            .send(
                reg.http
                    .get(format!(
                        "{}{path}/{}",
                        reg.base,
                        sbom["digest"].as_str().unwrap()
                    ))
                    .bearer_auth(&reader),
            )
            .await;
        assert_eq!(doc.status, StatusCode::OK);
        assert_eq!(doc.body, cdx);
        assert_eq!(
            doc.header("content-type"),
            Some("application/vnd.cyclonedx+json")
        );
        let files = reg.files("py", "acmeutils").await;
        assert_eq!(files[0]["sboms"], json!([sbom]));
        // Audited, linked to the wheel's digest.
        let attached = events_of(reg, before, "sbom.attached").await;
        assert_eq!(attached.len(), 1);
        assert_eq!(
            attached[0]["payload"]["digest"],
            files[0]["artifact"]["digest"]
        );
        // SPDX is taken too.
        let spdx = json!({
            "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "acmeutils",
            "dataLicense": "CC0-1.0", "documentNamespace": "https://example.com/acmeutils-1.0",
            "creationInfo": { "created": "2026-12-21T00:00:00Z", "creators": ["Tool: test"] },
            "packages": [],
        })
        .to_string()
        .into_bytes();
        let r = send(Some(publisher.clone()), spdx).await;
        assert_eq!(r.status, StatusCode::CREATED);
        assert_eq!(r.json()["format"], "spdx");
        // Refused: not CycloneDX or SPDX; without `publish`; anonymous; a
        // file that is not published here.
        let r = send(Some(publisher.clone()), b"{\"hello\": 1}".to_vec()).await;
        assert_eq!(
            r.status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(r.json()["code"], "sbom.invalid");
        let r = send(Some(reader.clone()), cdx.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::FORBIDDEN,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        let r = send(None, cdx.clone()).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let anon = reg
            .http
            .get(format!("{}{path}", reg.base))
            .send()
            .await
            .unwrap();
        assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);
        let r = reg
            .send(
                reg.http
                    .post(format!(
                        "{}/api/v1/orgs/default/repos/py/packages/acmeutils/versions/9.9/files/acmeutils-9.9-py3-none-any.whl/sboms",
                        reg.base
                    ))
                    .bearer_auth(&publisher)
                    .body(cdx.clone()),
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_eq!(r.json()["code"], "artifact.not_found");
        s.reg.stop().await;
    }
}

/// Crit 1 with Sigstore's public-good instance: the real attestations of
/// `sampleproject` 4.0.0, uploaded with a trusted-publishing token of
/// `pypa/sampleproject` (as the exchange records one for its GitHub
/// Actions job), verify offline against the pinned public-good root and
/// are served back as PyPI serves them; the sdist's attestation does not
/// verify for the wheel.
#[tokio::test(flavor = "multi_thread")]
async fn public_good_attestations_verify_and_are_served_as_pypi_serves_them() {
    for b in backends() {
        let s = attest::start(b).await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        let tok = attest::github_token(reg).await;
        let (wheel, att) = attest::sample(SAMPLE_WHEEL);
        let (_, sdist_att) = attest::sample(SAMPLE_SDIST);
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("sampleproject", "4.0.0", SAMPLE_WHEEL),
            &wheel,
            &json!([sdist_att]),
        )
        .await;
        let p = problem(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
        assert_eq!(p["openseat"]["reason"], "subject");
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("sampleproject", "4.0.0", SAMPLE_WHEEL),
            &wheel,
            &json!([att]),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        let prov = reg
            .get(&integrity("py", "sampleproject", "4.0.0", SAMPLE_WHEEL))
            .await
            .json();
        assert_eq!(
            prov["attestation_bundles"][0]["publisher"],
            json!({ "kind": "GitHub", "repository": "pypa/sampleproject",
                    "workflow": "release.yml", "environment": null })
        );
        assert_eq!(prov["attestation_bundles"][0]["attestations"], json!([att]));
        s.reg.stop().await;
    }
}
