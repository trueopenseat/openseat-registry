//! E07 story 7.2 (AD-22): PEP 740 attestations uploaded with a file.
//!
//! Each attestation is verified offline against the configured Sigstore
//! trust root (`openseat-sigstore`) for the declared digest and file name,
//! off the async runtime, and its signer is bound to the trusted publisher
//! of the upload: only a trusted-publishing token uploads attestations (as
//! on PyPI), and the certificate must name the token's OIDC issuer, the
//! repository the token's subject names, and the very workflow, ref and
//! repository and owner ids the token was issued for (its binding claims;
//! code review F5, F6), and agree with every matched claim it records. A
//! claim the token has and the certificate lacks fails (review F4). One
//! that fails refuses the upload before any byte is staged.

use openseat_sigstore::{Expect, Failure, Identity, PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1, reason};
use registry_auth::{Caller, CallerKind};
use registry_repo::PendingAttestation;
use registry_store::{IdentityRepo, TokenRow};
use registry_types::{Digest, Error};
use serde_json::{Map, Value, json};

/// PEP 740's predicate types (PyPI accepts these two).
pub(super) const PREDICATE_TYPES: &[&str] = &[PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1];

/// The reason of an attestation uploaded with a token that is not a
/// trusted-publishing one (as on PyPI, only trusted publishers attest).
pub(super) const NOT_TRUSTED_PUBLISHING: &str = "not_trusted_publishing";

/// The reason of an attestation uploaded while `[attestations] enabled`
/// is off (story 7.2, preview).
pub(super) const DISABLED: &str = "disabled";

/// The header that marks a preview surface (story 7.2: the Integrity API).
pub(super) const PREVIEW_HEADER: &str = "x-openseat-preview";

/// More attestations than predicate types cannot be one each.
const MAX_ATTESTATIONS: usize = 8;

/// Why attestations were not taken: the upload's fault (audited, 400), or
/// the registry's (a store that failed: not audited, 5xx; review F18).
#[derive(Debug)]
pub(super) enum Refusal {
    Attestation(Failure),
    Unavailable(Error),
}

impl From<Failure> for Refusal {
    fn from(f: Failure) -> Self {
        Refusal::Attestation(f)
    }
}

fn fail(r: &'static str, detail: impl Into<String>) -> Failure {
    Failure {
        reason: r,
        detail: detail.into(),
    }
}

/// The part of a URI after `prefix` (ASCII case-insensitive), case kept.
/// Compares bytes: a multibyte character never panics (review F9).
fn after<'a>(uri: Option<&'a str>, prefix: &str) -> Option<&'a str> {
    let u = uri?;
    let head = u.as_bytes().get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix.as_bytes()) {
        return None;
    }
    u.get(prefix.len()..)
}

/// One claim the certificate must agree with: the token's value (its
/// binding or matched claims), the certificate's, and whether the token
/// must have it.
struct Check<'a> {
    claim: &'static str,
    token: Option<String>,
    cert: Option<&'a str>,
    required: bool,
    ignore_case: bool,
}

fn check(c: &Check<'_>) -> Result<(), Failure> {
    let pubfail = |d: String| fail(reason::PUBLISHER, d);
    let k = c.claim;
    match (&c.token, c.cert) {
        (None, _) if c.required => Err(pubfail(format!(
            "the upload's token records no `{k}` to bind the signer to"
        ))),
        (None, _) => Ok(()),
        // Review F4: a claim the token has and the certificate does not
        // record fails, never passes.
        (Some(want), None) => Err(pubfail(format!(
            "the certificate records no `{k}`; the upload's token's is `{want}`"
        ))),
        (Some(want), Some(got)) => {
            let same = if c.ignore_case {
                want.eq_ignore_ascii_case(got)
            } else {
                want == got
            };
            if same {
                Ok(())
            } else {
                Err(pubfail(format!(
                    "the certificate's `{k}` is `{got}`, the upload's token's `{want}`"
                )))
            }
        }
    }
}

/// The publisher object (PEP 740 `publisher`) of a signer bound to the
/// trusted-publishing token `tok`, or why the signer is not its
/// publisher.
pub(super) fn bind(id: &Identity, tok: &TokenRow) -> Result<Value, Failure> {
    let pubfail = |d: &str| fail(reason::PUBLISHER, d);
    let issuer = tok.fed_issuer.as_deref().unwrap_or_default();
    if id.issuer != issuer {
        return Err(pubfail(
            "the attestation was signed with an identity from another OIDC issuer than the upload's token",
        ));
    }
    let sub = tok.fed_subject.as_deref().unwrap_or_default();
    let object = |v: &Option<Value>| -> Map<String, Value> {
        v.as_ref()
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    };
    let (matched, binding) = (object(&tok.fed_claims), object(&tok.fed_binding));
    // The token's own value of a claim: recorded for binding, or matched.
    let claim = |k: &str| -> Option<String> {
        binding
            .get(k)
            .or_else(|| matched.get(k))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let (kind, host, repository) = if let Some(rest) = sub.strip_prefix("repo:") {
        // GitHub Actions: `repo:<owner>/<repo>:…`.
        (
            "GitHub",
            "https://github.com/",
            rest.split(':').next().unwrap_or_default(),
        )
    } else if let Some(rest) = sub.strip_prefix("project_path:") {
        // GitLab CI: `project_path:<group>/<project>:…`.
        (
            "GitLab",
            "https://gitlab.com/",
            rest.split(':').next().unwrap_or_default(),
        )
    } else {
        return Err(pubfail(
            "attestations are taken from GitHub Actions and GitLab CI trusted publishers only",
        ));
    };
    if repository.is_empty() {
        return Err(pubfail("the upload's token names no repository"));
    }
    let src = after(id.source_repository_uri.as_deref(), host)
        .ok_or_else(|| pubfail("the certificate names no source repository"))?;
    if !src.eq_ignore_ascii_case(repository) {
        return Err(pubfail(&format!(
            "the attestation was signed by `{src}`, the upload by `{repository}`"
        )));
    }
    let signer = after(id.build_signer_uri.as_deref(), host)
        .ok_or_else(|| pubfail("the certificate names no build signer"))?;
    let config = after(id.build_config_uri.as_deref(), host);
    let cert_ref = id.source_repository_ref.as_deref();
    let repo_id = id.source_repository_identifier.as_deref();
    let owner_id = id.source_repository_owner_identifier.as_deref();
    let mk = |name: &'static str, cert, required, ignore_case| Check {
        claim: name,
        token: claim(name),
        cert,
        required,
        ignore_case,
    };
    let checks: Vec<Check<'_>> = if kind == "GitHub" {
        vec![
            mk("repository", Some(src), false, true),
            // Review F5: the workflow and ref the token was issued to,
            // not only what the rule matched.
            mk("job_workflow_ref", Some(signer), true, false),
            mk("workflow_ref", config, false, false),
            mk("ref", cert_ref, true, false),
            // Review F6: the same repository and owner, not a namesake.
            mk("repository_id", repo_id, true, false),
            mk("repository_owner_id", owner_id, true, false),
        ]
    } else {
        // GitLab's `ref` is a bare name; Fulcio records `refs/heads/…` or
        // `refs/tags/…` by `ref_type`.
        let full_ref = match (claim("ref"), claim("ref_type").as_deref()) {
            (Some(r), Some("tag")) => Some(format!("refs/tags/{r}")),
            (Some(r), _) => Some(format!("refs/heads/{r}")),
            (None, _) => None,
        };
        vec![
            mk("project_path", Some(src), false, true),
            mk(
                "ci_config_ref_uri",
                id.build_signer_uri
                    .as_deref()
                    .and_then(|u| u.strip_prefix("https://")),
                true,
                false,
            ),
            Check {
                claim: "ref",
                token: full_ref,
                cert: cert_ref,
                required: true,
                ignore_case: false,
            },
            mk("project_id", repo_id, true, false),
            mk("namespace_id", owner_id, true, false),
        ]
    };
    for c in &checks {
        check(c)?;
    }
    // The workflow file, as PEP 740's publisher names it: the caller's
    // own workflow, also when the signer is a reusable workflow of
    // another repository (review F19).
    let path_of = |u: &str| u.split('@').next().unwrap_or_default().to_owned();
    let env = claim("environment").filter(|e| !e.is_empty());
    Ok(match kind {
        "GitHub" => {
            let in_src = |p: &str| {
                p.get(..src.len())
                    .is_some_and(|h| h.eq_ignore_ascii_case(src))
                    .then(|| p.get(src.len()..).unwrap_or_default())
                    .and_then(|r| r.strip_prefix("/.github/workflows/"))
                    .map(str::to_owned)
            };
            let workflow = in_src(&path_of(signer))
                .or_else(|| config.and_then(|c| in_src(&path_of(c))))
                .or_else(|| path_of(signer).rsplit('/').next().map(str::to_owned))
                .unwrap_or_default();
            json!({ "kind": "GitHub", "repository": src, "workflow": workflow, "environment": env })
        }
        _ => {
            let path = path_of(signer);
            let file = path
                .strip_prefix(&format!("{src}//"))
                .map(str::to_owned)
                .unwrap_or_else(|| path.rsplit('/').next().unwrap_or_default().to_owned());
            json!({ "kind": "GitLab", "repository": src, "workflow_filepath": file, "environment": env })
        }
    })
}

/// The attestations of an upload's `attestations` field: an empty array,
/// `null` or an empty field is none (review F33).
fn parse(raw: &str) -> Result<Vec<Value>, Failure> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Array(list)) => Ok(list),
        Ok(Value::Null) => Ok(Vec::new()),
        Ok(_) => Err(fail(
            reason::MALFORMED,
            "`attestations` is JSON, but not an array",
        )),
        Err(_) => Err(fail(reason::MALFORMED, "`attestations` is not JSON")),
    }
}

/// Whether `raw` says "no attestations" without being parsed.
fn is_none(raw: &str) -> bool {
    let t = raw.trim();
    t.is_empty()
        || t == "null"
        || t.strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .is_some_and(|r| r.trim().is_empty())
}

/// Whether `c` may attest at all: the registry takes attestations
/// (preview, owner decision D1) and the caller is a trusted publisher
/// (review F31: decided before anything is parsed).
fn may_attest(state: &super::State, c: &Caller, what: &str) -> Result<(), Failure> {
    if !state.config.attestations.enabled {
        return Err(fail(
            DISABLED,
            format!("this registry does not take {what} (`[attestations] enabled = false`)"),
        ));
    }
    if c.kind != CallerKind::Federated {
        return Err(fail(
            NOT_TRUSTED_PUBLISHING,
            "attestations are taken only from trusted-publishing uploads",
        ));
    }
    Ok(())
}

/// Verifies the `attestations` field of an upload of `filename` with the
/// declared `sha256`; an empty array is no attestation.
pub(super) async fn verify(
    state: &super::State,
    c: &Caller,
    raw: &str,
    filename: &str,
    declared: Option<Digest>,
) -> Result<Vec<PendingAttestation>, Refusal> {
    if is_none(raw) {
        return Ok(Vec::new());
    }
    may_attest(state, c, "PEP 740 attestations")?;
    let list = parse(raw)?;
    if list.is_empty() {
        return Ok(Vec::new());
    }
    if list.len() > MAX_ATTESTATIONS {
        return Err(fail(reason::MALFORMED, "too many attestations").into());
    }
    let Some(digest) = declared else {
        return Err(fail(
            reason::MALFORMED,
            "attestations need the file's `sha256_digest`",
        )
        .into());
    };
    let sha256 = *digest.bytes();
    let name = filename.to_owned();
    verify_all(state, c, list, move |att, root| {
        let expect = Expect {
            filename: &name,
            digest: openseat_sigstore::SubjectDigest::Sha256(sha256),
            predicate_types: PREDICATE_TYPES,
        };
        let v = openseat_sigstore::verify(att, root, &expect)?;
        let stored = v.attestation.clone();
        Ok((v, stored))
    })
    .await
}

/// E08 story 8.2 (preview, ADR-006): the Sigstore provenance bundles of
/// an npm publish, about the package URL `subject` and the tarball's
/// `sha512`, through the same verifier and publisher binding; each is
/// stored as the bundle rebuilt from its verified fields.
pub(super) async fn verify_npm(
    state: &super::State,
    c: &Caller,
    bundles: Vec<Value>,
    subject: &str,
    sha512: [u8; 64],
) -> Result<Vec<PendingAttestation>, Refusal> {
    if bundles.is_empty() {
        return Ok(Vec::new());
    }
    may_attest(state, c, "npm provenance")?;
    if bundles.len() > MAX_ATTESTATIONS {
        return Err(fail(reason::MALFORMED, "too many attestations").into());
    }
    let name = subject.to_owned();
    verify_all(state, c, bundles, move |b, root| {
        let att = openseat_sigstore::bundle::to_attestation(b)?;
        let expect = Expect {
            filename: &name,
            digest: openseat_sigstore::SubjectDigest::Sha512(sha512),
            predicate_types: NPM_PREDICATE_TYPES,
        };
        let v = openseat_sigstore::verify(&att, root, &expect)?;
        let stored = openseat_sigstore::bundle::to_bundle(&v.attestation);
        Ok((v, stored))
    })
    .await
}

/// What a refusal of npm 9.5–10.x provenance says to do (code review
/// 8.2 F105): those clients sign with Rekor `intoto` entries, which this
/// release does not verify.
pub(super) const NPM_INTOTO_HINT: &str = "provenance signed by npm older than 11 (Rekor intoto entries) is not verified by this release; upgrade npm to 11 or later, or publish without --provenance";

/// The hint a refusal `f` of `bundles` carries: [`NPM_INTOTO_HINT`] when
/// it is `unsupported` and a bundle's transparency entry is `intoto`.
pub(super) fn npm_hint(bundles: &[Value], f: &Failure) -> Option<&'static str> {
    let intoto = bundles.iter().any(|b| {
        b["verificationMaterial"]["tlogEntries"]
            .as_array()
            .is_some_and(|es| es.iter().any(|e| e["kindVersion"]["kind"] == "intoto"))
    });
    (f.reason == reason::UNSUPPORTED && intoto).then_some(NPM_INTOTO_HINT)
}

/// npm provenance's predicate type (npm 9.5 and later).
pub(super) const NPM_PREDICATE_TYPES: &[&str] = &[SLSA_PROVENANCE_V1];

/// Verifies each of `list` with `check` (which also says what to store)
/// off the async runtime, then binds each signer to the caller's
/// trusted-publishing token; one predicate type once.
async fn verify_all<F>(
    state: &super::State,
    c: &Caller,
    list: Vec<Value>,
    check: F,
) -> Result<Vec<PendingAttestation>, Refusal>
where
    F: Fn(
            &Value,
            &openseat_sigstore::TrustRoot,
        ) -> Result<(openseat_sigstore::Verified, Value), Failure>
        + Send
        + 'static,
{
    let unreadable = || fail(reason::PUBLISHER, "the upload's token cannot be read");
    let tok = match c.principal.token_id.as_deref().and_then(|t| t.parse().ok()) {
        // Review F18: a store that fails is the registry's, not the
        // publisher's.
        Some(id) => state
            .store
            .token(id)
            .await
            .map_err(|e| Refusal::Unavailable(e.into()))?,
        None => None,
    }
    .ok_or_else(unreadable)?;
    // Off the async runtime, a core each at most (review F15).
    let permit = state
        .attest_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| {
            Refusal::Unavailable(Error::new(
                registry_types::RegistryCode::RequestBusy,
                "attestation verification is shutting down",
            ))
        })?;
    let root = state.trust_root.clone();
    let verified = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        list.iter()
            .map(|att| check(att, &root))
            .collect::<Result<Vec<_>, Failure>>()
    })
    .await
    .map_err(|e| {
        Refusal::Unavailable(Error::new(
            registry_types::RegistryCode::StoreUnavailable,
            format!("attestation verification stopped: {e}"),
        ))
    })??;
    let mut out: Vec<PendingAttestation> = Vec::with_capacity(verified.len());
    for (v, stored) in verified {
        if out.iter().any(|o| o.predicate_type == v.predicate_type) {
            return Err(fail(
                reason::MALFORMED,
                format!(
                    "two attestations of the predicate type `{}`",
                    v.predicate_type
                ),
            )
            .into());
        }
        let publisher = bind(&v.identity, &tok)?;
        out.push(PendingAttestation {
            predicate_type: v.predicate_type,
            // Review F7: the verified fields only, never the upload's JSON.
            bundle: stored,
            publisher,
            integrated_time: v.integrated_time,
            log_index: v.log_index,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GH: &str = "https://token.actions.githubusercontent.com";
    const WF: &str = "pypa/sampleproject/.github/workflows/release.yml@refs/heads/main";

    fn token(sub: &str, claims: Value) -> TokenRow {
        TokenRow {
            id: registry_types::id::RowId::new(),
            created_at: 0,
            kind: "trusted_publishing".into(),
            name: "t".into(),
            hash: String::new(),
            hint: String::new(),
            grants: json!([]),
            owner_kind: "federation_rule".into(),
            owner_id: None,
            expires_at: None,
            revoked_at: None,
            revoked_by_kind: None,
            revoked_by_id: None,
            created_by_kind: "federated".into(),
            created_by_id: None,
            fed_issuer: Some(GH.into()),
            fed_subject: Some(sub.into()),
            fed_jti: None,
            fed_claims: Some(claims),
            fed_binding: Some(json!({
                "job_workflow_ref": WF,
                "workflow_ref": WF,
                "ref": "refs/heads/main",
                "repository_id": "14899596",
                "repository_owner_id": "647025",
            })),
        }
    }

    fn sampleproject() -> Identity {
        let wf = format!("https://github.com/{WF}");
        Identity {
            issuer: GH.into(),
            san: vec![wf.clone()],
            source_repository_uri: Some("https://github.com/pypa/sampleproject".into()),
            build_signer_uri: Some(wf.clone()),
            build_config_uri: Some(wf),
            source_repository_ref: Some("refs/heads/main".into()),
            source_repository_identifier: Some("14899596".into()),
            source_repository_owner_identifier: Some("647025".into()),
        }
    }

    fn refused(id: &Identity, tok: &TokenRow) -> String {
        let f = bind(id, tok).unwrap_err();
        assert_eq!(f.reason, reason::PUBLISHER);
        f.detail
    }

    #[test]
    fn a_github_signer_binds_to_its_own_repository_and_matched_claims() {
        let id = sampleproject();
        let tok = token(
            "repo:pypa/sampleproject:environment:pypi",
            json!({ "repository": "pypa/sampleproject", "environment": "pypi" }),
        );
        assert_eq!(
            bind(&id, &tok).unwrap(),
            json!({ "kind": "GitHub", "repository": "pypa/sampleproject",
                    "workflow": "release.yml", "environment": "pypi" })
        );
        // Another repository's token.
        let other = token("repo:acme/acmeutils:ref:refs/heads/main", json!({}));
        refused(&id, &other);
        // Another issuer.
        let mut gl = token("repo:pypa/sampleproject:ref:refs/heads/main", json!({}));
        gl.fed_issuer = Some("https://gitlab.com".into());
        refused(&id, &gl);
        // A subject that is neither GitHub's nor GitLab's.
        let odd = token("user:someone", json!({}));
        refused(&id, &odd);
    }

    /// Review F5: the certificate's workflow and ref are the very ones the
    /// upload's token was issued to (its binding claims), not only what
    /// the rule matched.
    #[test]
    fn the_signer_is_the_tokens_own_workflow_and_ref() {
        let id = sampleproject();
        let sub = "repo:pypa/sampleproject:ref:refs/heads/main";
        let mut other_wf = token(sub, json!({ "repository": "pypa/sampleproject" }));
        other_wf.fed_binding.as_mut().unwrap()["job_workflow_ref"] =
            json!("pypa/sampleproject/.github/workflows/unprotected.yml@refs/heads/main");
        assert!(refused(&id, &other_wf).contains("job_workflow_ref"));
        let mut other_ref = token(sub, json!({}));
        other_ref.fed_binding.as_mut().unwrap()["ref"] = json!("refs/heads/fork-pr");
        assert!(refused(&id, &other_ref).contains("`ref`"));
        // A token that records no binding claims binds nothing.
        let mut none = token(sub, json!({}));
        none.fed_binding = None;
        assert!(refused(&id, &none).contains("records no `job_workflow_ref`"));
    }

    /// Review F6: a namesake repository (deleted and recreated, other
    /// ids) does not bind.
    #[test]
    fn a_resurrected_repository_does_not_bind() {
        let sub = "repo:pypa/sampleproject:ref:refs/heads/main";
        let tok = token(sub, json!({}));
        let mut id = sampleproject();
        id.source_repository_identifier = Some("99999999".into());
        assert!(refused(&id, &tok).contains("repository_id"));
        let mut id = sampleproject();
        id.source_repository_owner_identifier = Some("1".into());
        assert!(refused(&id, &tok).contains("repository_owner_id"));
    }

    /// Review F4: a claim the token has and the certificate lacks fails.
    #[test]
    fn a_claim_the_certificate_lacks_fails() {
        let sub = "repo:pypa/sampleproject:ref:refs/heads/main";
        let tok = token(sub, json!({}));
        for strip in [
            |i: &mut Identity| i.source_repository_ref = None,
            |i: &mut Identity| i.build_config_uri = None,
            |i: &mut Identity| i.source_repository_identifier = None,
            |i: &mut Identity| i.source_repository_owner_identifier = None,
        ] {
            let mut id = sampleproject();
            strip(&mut id);
            assert!(refused(&id, &tok).contains("records no"), "{id:?}");
        }
    }

    /// Review F9: a certificate URI with a multibyte character where the
    /// host prefix ends does not panic.
    #[test]
    fn multibyte_uris_do_not_panic() {
        assert_eq!(
            after(Some("https://github.co\u{e9}/x"), "https://github.com/"),
            None
        );
        assert_eq!(after(Some("\u{e9}"), "https://github.com/"), None);
        assert_eq!(
            after(Some("HTTPS://GitHub.com/a/b"), "https://github.com/"),
            Some("a/b")
        );
        let mut id = sampleproject();
        id.source_repository_uri = Some("https://github.co\u{e9}/pypa/sampleproject".into());
        let tok = token("repo:pypa/sampleproject:ref:refs/heads/main", json!({}));
        assert!(refused(&id, &tok).contains("no source repository"));
    }

    /// Review F34: the repository claim compares as the subject does,
    /// ignoring ASCII case.
    #[test]
    fn repository_case_is_compared_consistently() {
        let tok = token(
            "repo:PyPA/SampleProject:ref:refs/heads/main",
            json!({ "repository": "PyPA/SampleProject" }),
        );
        bind(&sampleproject(), &tok).unwrap();
    }

    /// Review F19: a reusable workflow of another repository signs; the
    /// publisher names the caller's own workflow.
    #[test]
    fn a_reusable_workflow_names_the_callers_workflow() {
        let reusable = "octo/shared/.github/workflows/publish.yml@refs/tags/v1";
        let mut id = sampleproject();
        id.build_signer_uri = Some(format!("https://github.com/{reusable}"));
        let mut tok = token("repo:pypa/sampleproject:ref:refs/heads/main", json!({}));
        tok.fed_binding.as_mut().unwrap()["job_workflow_ref"] = json!(reusable);
        assert_eq!(bind(&id, &tok).unwrap()["workflow"], "release.yml");
    }

    fn gitlab() -> (Identity, TokenRow) {
        let cfg = "gitlab.com/acme/tools//.gitlab-ci.yml@refs/heads/main";
        let id = Identity {
            issuer: "https://gitlab.com".into(),
            san: vec![format!("https://{cfg}")],
            source_repository_uri: Some("https://gitlab.com/acme/tools".into()),
            build_signer_uri: Some(format!("https://{cfg}")),
            build_config_uri: Some(format!("https://{cfg}")),
            source_repository_ref: Some("refs/heads/main".into()),
            source_repository_identifier: Some("4242".into()),
            source_repository_owner_identifier: Some("42".into()),
        };
        let mut tok = token(
            "project_path:acme/tools:ref_type:branch:ref:main",
            json!({ "project_path": "acme/tools" }),
        );
        tok.fed_issuer = Some("https://gitlab.com".into());
        tok.fed_binding = Some(json!({
            "ci_config_ref_uri": cfg,
            "ref": "main",
            "ref_type": "branch",
            "project_id": "4242",
            "namespace_id": "42",
        }));
        (id, tok)
    }

    /// G13: GitLab CI signers bind to their project, pipeline file, ref
    /// and ids.
    #[test]
    fn a_gitlab_signer_binds_to_its_project_and_pipeline() {
        let (id, tok) = gitlab();
        assert_eq!(
            bind(&id, &tok).unwrap(),
            json!({ "kind": "GitLab", "repository": "acme/tools",
                    "workflow_filepath": ".gitlab-ci.yml", "environment": null })
        );
        let (id, mut t) = gitlab();
        t.fed_binding.as_mut().unwrap()["ci_config_ref_uri"] =
            json!("gitlab.com/acme/tools//other.yml@refs/heads/main");
        assert!(refused(&id, &t).contains("ci_config_ref_uri"));
        let (id, mut t) = gitlab();
        t.fed_binding.as_mut().unwrap()["ref_type"] = json!("tag");
        assert!(refused(&id, &t).contains("`ref`"));
        let (id, mut t) = gitlab();
        t.fed_binding.as_mut().unwrap()["project_id"] = json!("1");
        assert!(refused(&id, &t).contains("project_id"));
        // A self-managed GitLab's certificate does not name gitlab.com.
        let (mut id, t) = gitlab();
        id.source_repository_uri = Some("https://gitlab.acme.test/acme/tools".into());
        assert!(refused(&id, &t).contains("no source repository"));
    }

    /// Review F33: `null`, an empty field and `[]` are no attestations; a
    /// JSON value that is not an array says so.
    #[test]
    fn the_field_is_an_array_or_nothing() {
        for none in ["", "  ", "null", "[]", "[ ]"] {
            assert!(is_none(none), "{none:?}");
        }
        assert!(!is_none("[{}]"));
        assert_eq!(parse("null").unwrap(), Vec::<Value>::new());
        assert!(parse("{}").unwrap_err().detail.contains("not an array"));
        assert!(parse("\"x\"").unwrap_err().detail.contains("not an array"));
        assert!(parse("nope").unwrap_err().detail.contains("not JSON"));
    }
}
