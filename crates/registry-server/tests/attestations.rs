//! E07 story 7.2 (R6, R7; AD-22): PEP 740 attestations are verified at
//! upload against the trust root (offline), bound to the trusted
//! publisher, stored with the file they are about (its repository, name
//! and bytes) in the transaction that stages it, and served through the
//! Integrity API and the Simple API `provenance` key; a failing one
//! stages nothing; files without one have no provenance, also when other
//! repositories hold the same bytes attested; SBOM sidecars attach to
//! published files. On SQLite and (with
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
            // A preview surface in 1.0 (owner decision D1).
            assert_eq!(r.header("x-openseat-preview"), Some("pep740-attestations"));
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
                    digest: openseat_sigstore::SubjectDigest::Sha256(sha),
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
        // A render stores the page's formats one after the other, the JSON
        // first, so the HTML can be one render behind for a moment.
        let mut text = String::new();
        for _ in 0..400 {
            let html = reg
                .get_with("/default/py/simple/acmeutils/", &[("accept", "text/html")])
                .await;
            text = String::from_utf8(html.body).unwrap();
            if text.matches(".whl</a>").count() + text.matches(".tar.gz</a>").count() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(text.matches("data-provenance=\"").count(), 2, "{text}");
        // Recorded and audited once per file.
        let recorded = events_of(reg, before, "attestation.recorded").await;
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0]["principal"]["kind"], "federated");
        // The same wheel, attested again, into another repository: that
        // file's own record (code review F1, F2: one repository's never
        // shadows or stands in for another's).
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
        let prov_of = async |repo: &str| {
            reg.get(&integrity(repo, "acmeutils", "1.0", wheel))
                .await
                .json()["attestation_bundles"][0]["attestations"]
                .clone()
        };
        assert_eq!(prov_of("py2").await, json!([again]));
        assert_eq!(prov_of("py").await, json!([sent[0].2]));
        let files = reg.files("py2", "acmeutils").await;
        assert_eq!(files[0]["attestations"].as_array().unwrap().len(), 1);
        assert_eq!(
            files[0]["attestations"][0]["predicate_type"],
            PYPI_PUBLISH_V1
        );
        assert_eq!(
            events_of(reg, before, "attestation.recorded").await.len(),
            3
        );
        // The published wheel uploaded again into `py`, attested anew: the
        // file exists (200), its provenance is its first upload's, and no
        // recording is audited (review F3, F8).
        let anew = attest::attest(&s.sig, &who, wheel, bytes);
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("acmeutils", "1.0", wheel),
            bytes,
            &json!([anew]),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(prov_of("py").await, json!([sent[0].2]));
        assert_eq!(
            events_of(reg, before, "attestation.recorded").await.len(),
            3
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
        let with_note = {
            let mut a = good.clone();
            a["verification_material"]["note"] = json!("trust me");
            a
        };
        let unpinned = Signer::github(
            &s.ci.issuer,
            "acme/acmeutils",
            "unprotected.yml",
            "refs/heads/main",
        );
        let mut namesake = attest::acme_signer(&s.ci);
        namesake.source_repository_identifier = "9999".into();
        let one = |a: Value| json!([a]);
        let cases: Vec<(&str, &str, Value, &str)> = vec![
            (
                "signature",
                &tok,
                one(flip(&good, &["envelope", "signature"])),
                "transparency_log",
            ),
            (
                "statement",
                &tok,
                one(flip(&good, &["envelope", "statement"])),
                "transparency_log",
            ),
            (
                "another file's",
                &tok,
                one(attest::attest(&s.sig, &who, &wn, b"other bytes")),
                "subject",
            ),
            (
                "another name's",
                &tok,
                one(attest::attest(&s.sig, &who, &sn, &wheel)),
                "subject",
            ),
            (
                "another publisher's",
                &tok,
                one(attest::attest(&s.sig, &other, &wn, &wheel)),
                "publisher",
            ),
            // Review F5: another workflow of the same repository.
            (
                "another workflow's",
                &tok,
                one(attest::attest(&s.sig, &unpinned, &wn, &wheel)),
                "publisher",
            ),
            // Review F6: a namesake repository (other ids).
            (
                "a namesake repository's",
                &tok,
                one(attest::attest(&s.sig, &namesake, &wn, &wheel)),
                "publisher",
            ),
            (
                "a personal token's",
                &personal,
                one(good.clone()),
                "not_trusted_publishing",
            ),
            (
                "the public-good sampleproject's",
                &tok,
                one(attest::sample(SAMPLE_WHEEL).1),
                "subject",
            ),
            ("not JSON", &tok, Value::from("not an array"), "malformed"),
            // Review F10: a field no verification covers.
            ("an unknown field", &tok, one(with_note), "malformed"),
            // G7: one good and one bad; two of a type; more than eight.
            (
                "a good one and a bad one",
                &tok,
                json!([good, flip(&good, &["envelope", "signature"])]),
                "transparency_log",
            ),
            (
                "two of one predicate type",
                &tok,
                json!([good, attest::attest(&s.sig, &who, &wn, &wheel)]),
                "malformed",
            ),
            (
                "nine",
                &tok,
                Value::from(vec![good.clone(); 9]),
                "malformed",
            ),
        ];
        let before = reg.last_seq().await;
        for (what, token, body, reason) in &cases {
            let r = attest::upload(reg, "py", token, ("acmeutils", "1.0", &wn), &wheel, body).await;
            let p = problem(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
            assert_eq!(p["openseat"]["filename"], wn.as_str(), "{what}: {p}");
            assert_eq!(p["openseat"]["reason"], *reason, "{what}: {p}");
            assert!(p["detail"].as_str().unwrap().contains(&wn), "{what}: {p}");
        }
        // G7: attestations without the file's declared digest.
        let (ct, form) = pypi::form_with(
            "acmeutils",
            "1.0",
            &wn,
            &wheel,
            None,
            &[("attestations", &json!([good]).to_string())],
        );
        let r = attest::send_form(reg, "py", &tok, ct, form).await;
        let p = problem(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
        assert_eq!(p["openseat"]["reason"], "malformed", "{p}");
        // Nothing was staged.
        assert!(reg.files("py", "acmeutils").await.is_empty());
        let rejected = events_of(reg, before, "attestation.rejected").await;
        assert_eq!(rejected.len(), cases.len() + 1);
        assert_eq!(rejected[0]["payload"]["filename"], wn.as_str());
        assert_eq!(rejected[0]["payload"]["reason"], "transparency_log");
        // Review F32: the subject is the declared digest, as a recording's
        // is; without one, the repository.
        let digest = format!("sha256:{}", common::sha256_hex(&wheel));
        assert_eq!(
            rejected[0]["subject"],
            json!({ "kind": "artifact", "id": digest })
        );
        assert_eq!(rejected[cases.len()]["subject"]["kind"], "repository");
        assert!(events_of(reg, before, "artifact.staged").await.is_empty());
        assert!(
            events_of(reg, before, "attestation.recorded")
                .await
                .is_empty()
        );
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
        // The plain file's provenance is still not found.
        let r = reg
            .get(&integrity("py", "acmeutils", "1.0", &plain.wheel_name()))
            .await;
        problem(&r, StatusCode::NOT_FOUND, "request.not_found");
        assert_eq!(ids.len(), 2);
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

/// Code review F3, F20 (G8): an attested upload that verifies but is then
/// refused (another file holds the name; the type refuses the bytes)
/// stores no attestation and audits no recording; an `attestations` part
/// after the content refuses the upload and stages nothing.
#[tokio::test(flavor = "multi_thread")]
async fn refused_uploads_store_no_attestation() {
    for b in backends() {
        let s = attest::start(b).await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        let tok = attest::tp_token(reg, &s.ci, json!({})).await;
        let who = attest::acme_signer(&s.ci);
        let d = Dist::new("acmeutils", "1.0");
        pypi::publish(reg, "py", &d, false).await;
        let before = reg.last_seq().await;
        // Other bytes under the published wheel's name, attested.
        let wn = d.wheel_name();
        let other = Dist {
            payload: "other bytes".into(),
            ..Dist::new("acmeutils", "1.0")
        }
        .wheel();
        assert_ne!(other, d.wheel());
        let att = attest::attest(&s.sig, &who, &wn, &other);
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("acmeutils", "1.0", &wn),
            &other,
            &json!([att]),
        )
        .await;
        assert!(
            r.status.is_client_error(),
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        // Bytes the type refuses (not a wheel), attested.
        let junk = b"not a wheel".to_vec();
        let jn = "acmeutils-2.0-py3-none-any.whl";
        let att = attest::attest(&s.sig, &who, jn, &junk);
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("acmeutils", "2.0", jn),
            &junk,
            &json!([att]),
        )
        .await;
        assert!(
            r.status.is_client_error(),
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert!(
            events_of(reg, before, "attestation.recorded")
                .await
                .is_empty()
        );
        let r = reg.get(&integrity("py", "acmeutils", "1.0", &wn)).await;
        problem(&r, StatusCode::NOT_FOUND, "request.not_found");
        // The attestations field after the content part.
        let v3 = Dist::new("acmeutils", "3.0");
        let att = attest::attest(&s.sig, &who, &v3.wheel_name(), &v3.wheel());
        let (ct, form) = attest::form_with_late(
            ("acmeutils", "3.0", &v3.wheel_name()),
            &v3.wheel(),
            &[
                ("comment", "late"),
                ("attestations", &json!([att]).to_string()),
            ],
        );
        let late = reg.last_seq().await;
        let r = attest::send_form(reg, "py", &tok, ct, form).await;
        let p = problem(&r, StatusCode::BAD_REQUEST, "request.invalid");
        assert_eq!(p["openseat"]["field"], "attestations", "{p}");
        assert!(events_of(reg, late, "artifact.staged").await.is_empty());
        // Another late field does not refuse the upload.
        let (ct, form) = attest::form_with_late(
            ("acmeutils", "3.0", &v3.wheel_name()),
            &v3.wheel(),
            &[("comment", "late")],
        );
        let r = attest::send_form(reg, "py", &tok, ct, form).await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        s.reg.stop().await;
    }
}

/// Code review F1 (G9, G10, G11): the same bytes elsewhere have no
/// provenance: uploaded plainly into another repository, or cached by a
/// proxy; a virtual lists a hosted member's provenance under its own path
/// and serves it.
#[tokio::test(flavor = "multi_thread")]
async fn provenance_is_the_files_own_never_the_bytes() {
    for b in backends() {
        let s = attest::start(b).await;
        let reg = &s.reg;
        let up = pypi::FakePypi::start().await;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        pypi::repo(reg, "py2", "hosted", "public", json!({})).await;
        pypi::repo(
            reg,
            "prox",
            "proxy",
            "public",
            json!({ "upstream": { "url": up.url } }),
        )
        .await;
        for (name, members) in [
            ("all", json!(["py", "prox"])),
            ("other", json!(["py2", "prox"])),
        ] {
            let r = reg
                .post(
                    "/api/v1/orgs/default/repos",
                    json!({ "name": name, "kind": "virtual", "repo_type": "pypi",
                            "config": { "members": members } }),
                )
                .await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        }
        let tok = attest::tp_token(reg, &s.ci, json!({})).await;
        let who = attest::acme_signer(&s.ci);
        let d = Dist::new("acmeutils", "1.0");
        let (wn, wheel) = (d.wheel_name(), d.wheel());
        let att = attest::attest(&s.sig, &who, &wn, &wheel);
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("acmeutils", "1.0", &wn),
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
        // The same bytes, plainly, into py2.
        pypi::publish(reg, "py2", &d, false).await;
        let has_key = |p: &Value| {
            p["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.get("provenance").is_some())
        };
        let page = wait_page(reg, "/default/py2/simple/acmeutils/", |p| {
            filenames(p).len() == 1
        })
        .await;
        assert!(!has_key(&page), "{page}");
        let r = reg.get(&integrity("py2", "acmeutils", "1.0", &wn)).await;
        problem(&r, StatusCode::NOT_FOUND, "request.not_found");
        let files = reg.files("py2", "acmeutils").await;
        assert!(
            files[0]["attestations"].as_array().unwrap().is_empty(),
            "{}",
            files[0]
        );
        // A proxy caching the same bytes from upstream lists none and
        // serves none; nor does a virtual through it.
        up.add(&d);
        let r = reg
            .get(&format!("/default/prox/files/acmeutils/1.0/{wn}"))
            .await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        let page = wait_page(reg, "/default/prox/simple/acmeutils/", |p| {
            !filenames(p).is_empty()
        })
        .await;
        assert!(!has_key(&page), "{page}");
        let r = reg.get(&integrity("prox", "acmeutils", "1.0", &wn)).await;
        problem(&r, StatusCode::NOT_FOUND, "request.not_found");
        let page = wait_page(reg, "/default/other/simple/acmeutils/", |p| {
            !filenames(p).is_empty()
        })
        .await;
        assert!(!has_key(&page), "{page}");
        // The virtual over the hosted member: its own path, served.
        let page = wait_page(reg, "/default/all/simple/acmeutils/", has_key).await;
        let url = page["files"][0]["provenance"].as_str().unwrap().to_owned();
        assert_eq!(url, integrity("all", "acmeutils", "1.0", &wn));
        let via = reg.get(&url).await;
        assert_eq!(
            via.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&via.body)
        );
        assert_eq!(
            via.json()["attestation_bundles"][0]["attestations"],
            json!([att])
        );
        // The Integrity API writes nothing to the blob store (review F16):
        // the same read twice, the same ETag.
        let again = reg.get(&url).await;
        assert_eq!(again.header("etag"), via.header("etag"));
        s.reg.stop().await;
    }
}

/// G11 (ADR-005): a dated view lists the provenance its day had: a file
/// attested on the day lists it under the dated path, which serves it; a
/// file attested the next day is not on that day's page, and its dated
/// provenance is not found.
#[tokio::test(flavor = "multi_thread")]
async fn dated_views_serve_the_days_provenance() {
    use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date};
    const DAY: &str = "2030-03-10";
    const HOUR: i64 = 3_600_000;
    for b in backends() {
        let midnight = parse_utc_date(DAY).unwrap();
        let clock = std::sync::Arc::new(OffsetClock::at(midnight + 22 * HOUR));
        let s = attest::start_clocked(b, clock.clone()).await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        let who = attest::acme_signer(&s.ci);
        let send = async |d: &Dist| {
            let tok = attest::tp_token_at(
                reg,
                &s.ci,
                json!({}),
                registry_types::time::Clock::now(&*clock) / 1000,
            )
            .await;
            let (wn, wheel) = (d.wheel_name(), d.wheel());
            let att = attest::attest(&s.sig, &who, &wn, &wheel);
            let r = attest::upload(
                reg,
                "py",
                &tok,
                ("acmeutils", &d.version, &wn),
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
            att
        };
        let v1 = Dist::new("acmeutils", "1.0");
        let att = send(&v1).await;
        clock.set(midnight + DAY_MS + HOUR);
        let v2 = Dist::new("acmeutils", "2.0");
        send(&v2).await;
        reg.wait_closed(DAY).await;
        let page = wait_page(reg, &format!("/default/py@{DAY}/simple/acmeutils/"), |p| {
            !filenames(p).is_empty()
        })
        .await;
        assert_eq!(filenames(&page), [v1.wheel_name()]);
        let url = page["files"][0]["provenance"].as_str().unwrap().to_owned();
        assert_eq!(
            url,
            format!(
                "/default/py@{DAY}/integrity/acmeutils/1.0/{}/provenance",
                v1.wheel_name()
            )
        );
        let r = reg.get(&url).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(
            r.json()["attestation_bundles"][0]["attestations"],
            json!([att])
        );
        let r = reg
            .get(&format!(
                "/default/py@{DAY}/integrity/acmeutils/2.0/{}/provenance",
                v2.wheel_name()
            ))
            .await;
        assert!(
            r.status.is_client_error(),
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        s.reg.stop().await;
    }
}

/// G17: an SBOM over 8 MiB is refused; a quarantined file takes and
/// serves none, like the file.
#[tokio::test(flavor = "multi_thread")]
async fn sbom_limits_and_file_state_gate_attachments() {
    for b in backends() {
        let s = attest::start(b).await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        let d = Dist::new("acmeutils", "1.0");
        let ids = pypi::publish(reg, "py", &d, false).await;
        let path = format!(
            "/api/v1/orgs/default/repos/py/packages/acmeutils/versions/1.0/files/{}/sboms",
            d.wheel_name()
        );
        let send = |body: Vec<u8>| {
            reg.send(
                reg.http
                    .post(format!("{}{path}", reg.base))
                    .bearer_auth(&reg.token)
                    .header("content-type", "application/vnd.cyclonedx+json")
                    .body(body),
            )
        };
        let mut big =
            br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[],"x":""#
                .to_vec();
        big.resize(registry_repo::sbom::MAX_SBOM + 1 - 2, b'a');
        big.extend_from_slice(b"\"}");
        let r = send(big).await;
        assert!(
            r.status == StatusCode::PAYLOAD_TOO_LARGE || r.status == StatusCode::BAD_REQUEST,
            "{}",
            r.status
        );
        let cdx = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}"#
            .to_vec();
        let r = send(cdx.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        let digest = r.json()["digest"].as_str().unwrap().to_owned();
        let r = reg.transition(&ids[0], "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&ids[0], "quarantined").await;
        let r = send(cdx).await;
        assert_eq!(
            r.status,
            StatusCode::NOT_FOUND,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        let r = reg.admin_get(&format!("{path}/{digest}")).await;
        assert_eq!(
            r.status,
            StatusCode::NOT_FOUND,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        s.reg.stop().await;
    }
}

/// G15: when a refusal's audit cannot be written, the upload is still
/// refused (a 5xx, the store's), and nothing is staged.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_whose_audit_fails_still_refuses() {
    use sqlx::Executor;
    for b in backends() {
        let s = attest::start(b).await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        let tok = attest::tp_token(reg, &s.ci, json!({})).await;
        // The audit of refusals fails from here on.
        let mut db = common::writable_db(reg).await;
        match b {
            common::Backend::Sqlite => {
                db.execute(
                    "CREATE TRIGGER audit_down BEFORE INSERT ON events \
                     WHEN NEW.type = 'attestation.rejected' \
                     BEGIN SELECT RAISE(ABORT, 'audit down'); END",
                )
                .await
                .unwrap();
            }
            common::Backend::Postgres => {
                db.execute(
                    "CREATE FUNCTION audit_down() RETURNS trigger AS $$ \
                     BEGIN RAISE EXCEPTION 'audit down'; END $$ LANGUAGE plpgsql",
                )
                .await
                .unwrap();
                db.execute(
                    "CREATE TRIGGER audit_down BEFORE INSERT ON events FOR EACH ROW \
                     WHEN (NEW.type = 'attestation.rejected') EXECUTE FUNCTION audit_down()",
                )
                .await
                .unwrap();
            }
        }
        let d = Dist::new("acmeutils", "1.0");
        let (wn, wheel) = (d.wheel_name(), d.wheel());
        let bad = attest::attest(&s.sig, &attest::acme_signer(&s.ci), &wn, b"other bytes");
        let before = reg.last_seq().await;
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("acmeutils", "1.0", &wn),
            &wheel,
            &json!([bad]),
        )
        .await;
        assert!(
            r.status.is_server_error(),
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert!(reg.files("py", "acmeutils").await.is_empty());
        assert!(events_of(reg, before, "artifact.staged").await.is_empty());
        s.reg.stop().await;
    }
}

/// Owner decision D1: attestations are a preview an operator may turn off
/// (`[attestations] enabled = false`): uploads carrying them are refused
/// (`disabled`), and stored ones are neither listed nor served.
#[tokio::test(flavor = "multi_thread")]
async fn attestations_are_a_preview_an_operator_can_turn_off() {
    use registry_store::{Attestation, FileKey, LifecycleRepo, Outbox, TrustWrite};
    for b in backends() {
        let s = attest::start_cfg(b, "enabled = false").await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        let tok = attest::tp_token(reg, &s.ci, json!({})).await;
        let d = Dist::new("acmeutils", "1.0");
        let (wn, wheel) = (d.wheel_name(), d.wheel());
        let att = attest::attest(&s.sig, &attest::acme_signer(&s.ci), &wn, &wheel);
        let r = attest::upload(
            reg,
            "py",
            &tok,
            ("acmeutils", "1.0", &wn),
            &wheel,
            &json!([att]),
        )
        .await;
        let p = problem(&r, StatusCode::BAD_REQUEST, "attestation.invalid");
        assert_eq!(p["openseat"]["reason"], "disabled", "{p}");
        // A record stored for a published file (as one taken while the
        // preview was on) is not served, and a later render lists none.
        pypi::publish(reg, "py", &d, false).await;
        let files = reg.files("py", "acmeutils").await;
        let f = files
            .iter()
            .find(|f| f["filename"] == wn.as_str() || f["artifact"]["filename"] == wn.as_str())
            .unwrap_or_else(|| panic!("{files:?}"));
        let repo = reg.admin_get("/api/v1/orgs/default/repos/py").await.json();
        let mut ob = Outbox::new();
        ob.trust(TrustWrite::Attestation(Attestation {
            id: registry_types::id::RowId::new(),
            created_at: 1,
            file: FileKey {
                repo_id: repo["id"].as_str().unwrap().parse().unwrap(),
                package: "acmeutils".into(),
                version: "1.0".into(),
                filename: wn.clone(),
                digest: f["artifact"]["digest"].as_str().unwrap().parse().unwrap(),
            },
            predicate_type: PYPI_PUBLISH_V1.into(),
            bundle_digest: f["artifact"]["digest"].as_str().unwrap().parse().unwrap(),
            publisher: json!({ "kind": "GitHub" }),
            verified_at: 1,
            integrated_time: 1,
            log_index: 1,
            created_by_kind: "system".into(),
            created_by_id: None,
        }));
        reg.state().store.write_outbox(ob, 1).await.unwrap();
        let r = reg.get(&integrity("py", "acmeutils", "1.0", &wn)).await;
        problem(&r, StatusCode::NOT_FOUND, "request.not_found");
        pypi::publish(reg, "py", &Dist::new("acmeutils", "2.0"), false).await;
        let page = wait_page(reg, "/default/py/simple/acmeutils/", |p| {
            filenames(p).len() == 2
        })
        .await;
        for f in page["files"].as_array().unwrap() {
            assert!(f.get("provenance").is_none(), "{f}");
        }
        s.reg.stop().await;
    }
}
