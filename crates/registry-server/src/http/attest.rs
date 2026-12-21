//! E07 story 7.2 (AD-22): PEP 740 attestations uploaded with a file.
//!
//! Each attestation is verified offline against the configured Sigstore
//! trust root (`openseat-sigstore`) for the declared digest and file name,
//! and its signer is bound to the trusted publisher of the upload: only a
//! trusted-publishing token uploads attestations (as on PyPI), and the
//! certificate must name the token's OIDC issuer, the repository the
//! token's subject names, and agree with every claim the token's rule
//! matched that the certificate also records. One that fails refuses the
//! upload before any byte is staged.

use openseat_sigstore::{Expect, Failure, Identity, PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1, reason};
use registry_auth::{Caller, CallerKind};
use registry_repo::PendingAttestation;
use registry_store::{IdentityRepo, TokenRow};
use registry_types::Digest;
use serde_json::{Value, json};

/// PEP 740's predicate types (PyPI accepts these two).
pub(super) const PREDICATE_TYPES: &[&str] = &[PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1];

/// The reason of an attestation uploaded with a token that is not a
/// trusted-publishing one (as on PyPI, only trusted publishers attest).
pub(super) const NOT_TRUSTED_PUBLISHING: &str = "not_trusted_publishing";

/// More attestations than predicate types cannot be one each.
const MAX_ATTESTATIONS: usize = 8;

fn fail(r: &'static str, detail: impl Into<String>) -> Failure {
    Failure {
        reason: r,
        detail: detail.into(),
    }
}

/// The part of a URI after `prefix`, ASCII case kept.
fn after<'a>(uri: Option<&'a str>, prefix: &str) -> Option<&'a str> {
    let u = uri?;
    (u.len() >= prefix.len() && u[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &u[prefix.len()..])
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
    let claims = tok
        .fed_claims
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let claim = |k: &str| claims.get(k).and_then(Value::as_str);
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
    // Every claim the token's rule matched that the certificate records
    // must say the same.
    let recorded: Vec<(&str, Option<&str>)> = if kind == "GitHub" {
        vec![
            ("repository", Some(src)),
            ("job_workflow_ref", Some(signer)),
            ("workflow_ref", config),
            ("ref", id.source_repository_ref.as_deref()),
        ]
    } else {
        vec![
            ("project_path", Some(src)),
            (
                "ci_config_ref_uri",
                id.build_signer_uri
                    .as_deref()
                    .and_then(|u| u.strip_prefix("https://")),
            ),
        ]
    };
    for (k, cert) in recorded {
        if let (Some(want), Some(got)) = (claim(k), cert)
            && want != got
        {
            return Err(pubfail(&format!(
                "the certificate's `{k}` is `{got}`, the upload's token's `{want}`"
            )));
        }
    }
    // The workflow file, as PEP 740's publisher names it.
    let path = signer.split('@').next().unwrap_or_default();
    let env = claim("environment").filter(|e| !e.is_empty());
    Ok(match kind {
        "GitHub" => {
            let workflow = path
                .strip_prefix(&format!("{src}/.github/workflows/"))
                .or_else(|| path.rsplit('/').next())
                .unwrap_or_default();
            json!({ "kind": "GitHub", "repository": src, "workflow": workflow, "environment": env })
        }
        _ => {
            let file = path
                .strip_prefix(&format!("{src}//"))
                .unwrap_or_else(|| path.rsplit('/').next().unwrap_or_default());
            json!({ "kind": "GitLab", "repository": src, "workflow_filepath": file, "environment": env })
        }
    })
}

/// Verifies the `attestations` field of an upload of `filename` with the
/// declared `sha256`; an empty array is no attestation.
pub(super) async fn verify(
    state: &super::State,
    c: &Caller,
    raw: &str,
    filename: &str,
    declared: Option<Digest>,
) -> Result<Vec<PendingAttestation>, Failure> {
    let list: Vec<Value> = serde_json::from_str(raw)
        .map_err(|_| fail(reason::MALFORMED, "`attestations` is not a JSON array"))?;
    if list.is_empty() {
        return Ok(Vec::new());
    }
    if list.len() > MAX_ATTESTATIONS {
        return Err(fail(reason::MALFORMED, "too many attestations"));
    }
    if c.kind != CallerKind::Federated {
        return Err(fail(
            NOT_TRUSTED_PUBLISHING,
            "attestations are taken only from trusted-publishing uploads",
        ));
    }
    let Some(digest) = declared else {
        return Err(fail(
            reason::MALFORMED,
            "attestations need the file's `sha256_digest`",
        ));
    };
    let tok = match c.principal.token_id.as_deref().and_then(|t| t.parse().ok()) {
        Some(id) => state
            .store
            .token(id)
            .await
            .map_err(|_| fail(reason::PUBLISHER, "the upload's token cannot be read"))?,
        None => None,
    }
    .ok_or_else(|| fail(reason::PUBLISHER, "the upload's token cannot be read"))?;
    let sha256: [u8; 32] = hex::decode(digest.hex())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| fail(reason::MALFORMED, "the declared digest"))?;
    let expect = Expect {
        filename,
        sha256,
        predicate_types: PREDICATE_TYPES,
    };
    let mut out: Vec<PendingAttestation> = Vec::with_capacity(list.len());
    for att in list {
        let v = openseat_sigstore::verify(&att, &state.trust_root, &expect)?;
        if out.iter().any(|o| o.predicate_type == v.predicate_type) {
            return Err(fail(
                reason::MALFORMED,
                format!(
                    "two attestations of the predicate type `{}`",
                    v.predicate_type
                ),
            ));
        }
        let publisher = bind(&v.identity, &tok)?;
        out.push(PendingAttestation {
            predicate_type: v.predicate_type,
            bundle: att,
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
            fed_issuer: Some("https://token.actions.githubusercontent.com".into()),
            fed_subject: Some(sub.into()),
            fed_jti: None,
            fed_claims: Some(claims),
        }
    }

    fn sampleproject() -> Identity {
        let wf =
            "https://github.com/pypa/sampleproject/.github/workflows/release.yml@refs/heads/main";
        Identity {
            issuer: "https://token.actions.githubusercontent.com".into(),
            san: vec![wf.into()],
            source_repository_uri: Some("https://github.com/pypa/sampleproject".into()),
            build_signer_uri: Some(wf.into()),
            build_config_uri: Some(wf.into()),
            source_repository_ref: Some("refs/heads/main".into()),
        }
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
        assert_eq!(bind(&id, &other).unwrap_err().reason, reason::PUBLISHER);
        // A matched claim the certificate contradicts.
        let tag = token(
            "repo:pypa/sampleproject:ref:refs/tags/v1",
            json!({ "ref": "refs/tags/v1" }),
        );
        assert_eq!(bind(&id, &tag).unwrap_err().reason, reason::PUBLISHER);
        let wf = token(
            "repo:pypa/sampleproject:ref:refs/heads/main",
            json!({ "job_workflow_ref": "pypa/sampleproject/.github/workflows/other.yml@refs/heads/main" }),
        );
        assert_eq!(bind(&id, &wf).unwrap_err().reason, reason::PUBLISHER);
        // Another issuer.
        let mut gl = token("repo:pypa/sampleproject:ref:refs/heads/main", json!({}));
        gl.fed_issuer = Some("https://gitlab.com".into());
        assert_eq!(bind(&id, &gl).unwrap_err().reason, reason::PUBLISHER);
        // A subject that is neither GitHub's nor GitLab's.
        let odd = token("user:someone", json!({}));
        assert_eq!(bind(&id, &odd).unwrap_err().reason, reason::PUBLISHER);
    }
}
