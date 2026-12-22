//! E08 story 8.2: what clients write about a hosted package of a type
//! that takes package documents (npm): `npm publish` (`PUT {package}`),
//! the raw tarball `PUT` of story 8.1, `npm deprecate`, `npm dist-tag`,
//! and the unpublish requests refused (INV-3).
//!
//! Both upload routes enter one publish implementation ([`publish_file`];
//! code review 8.1 F48): rights (AD-57), the trusted-publishing gate, a
//! version is published once whatever its bytes (`artifact.version_exists`),
//! a new name may not differ from another only by case (F50), provenance
//! verified before any byte is staged, and the shared upload path (F51
//! and F52 are checked there).

use super::State;
use super::eco::trusted_publishing_gate;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use registry_auth::{Action, Caller, Target};
use registry_blob::ByteStream;
use registry_repo::types::{Matched, PackageWrite, RepoType, RouteKind};
use registry_store::{Organisation, Repository};
use registry_types::{Digest, Error, OrgState, RegistryCode, RepoKind, RepoState, Visibility};
use serde_json::json;
use std::sync::Arc;

/// Whether `t` takes package documents: its uploads are published by
/// [`publish_file`].
pub(super) fn takes_package_docs(t: &dyn RepoType) -> bool {
    t.routes().iter().any(|r| r.kind == RouteKind::PackageDoc)
}

/// The most bytes of a dist-tag `PUT` (a JSON string naming a version).
const MAX_TAG_BODY: usize = 1024;

fn target<'a>(o: &'a Organisation, r: &'a Repository, package: &'a str) -> Target<'a> {
    Target::Package {
        org: &o.name,
        repo: &r.name,
        public: r.visibility == Visibility::Public,
        package,
    }
}

/// The type-normalised name of the path's package; a name the type
/// refuses is that refusal, after the anonymous 401.
fn package_of(c: &Caller, t: &dyn RepoType, m: &Matched) -> Result<String, Error> {
    match t.normalise_name(m.param("package")) {
        Ok(n) => Ok(n),
        Err(_) if c.is_anonymous() => Err(super::unauthorized()),
        Err(e) => Err(e.into_error()),
    }
}

fn org_writable(o: &Organisation) -> Result<(), Error> {
    if o.state == OrgState::Disabled {
        return Err(Error::new(
            RegistryCode::OrgDisabled,
            "the organisation is disabled; its repositories take no writes",
        ));
    }
    Ok(())
}

fn hosted(r: &Repository) -> Result<(), Error> {
    if r.kind != RepoKind::Hosted {
        return Err(Error::new(
            RegistryCode::RepoKindMismatch,
            "only a hosted repository takes uploads",
        )
        .with_detail(json!({ "kind": r.kind.as_str() })));
    }
    Ok(())
}

fn repo_writable(r: &Repository) -> Result<(), Error> {
    if r.state != RepoState::Active {
        return Err(
            Error::new(RegistryCode::RepoReadOnly, "the repository takes no writes")
                .with_detail(json!({ "state": r.state.as_str() })),
        );
    }
    Ok(())
}

/// The most bytes of a package document: its tarball of at most
/// `max_upload` bytes in base64 (rounded up), and the rest of the
/// document, whose manifest `max_package_doc` bounds (code review 8.2
/// F112).
fn doc_limit(max_upload: u64, max_package_doc: u64) -> usize {
    usize::try_from(
        max_upload
            .div_ceil(3)
            .saturating_mul(4)
            .saturating_add(max_package_doc),
    )
    .unwrap_or(usize::MAX)
}

/// The body, at most `limit` bytes.
async fn body_of(req: Request, limit: usize) -> Result<bytes::Bytes, Error> {
    axum::body::to_bytes(req.into_body(), limit)
        .await
        .map_err(|_| {
            Error::new(RegistryCode::RequestTooLarge, "the document is too large")
                .with_detail(json!({ "limit_bytes": limit }))
        })
}

/// One version's file to publish.
pub(super) struct FileUp {
    pub version: String,
    pub filename: String,
    pub body: ByteStream,
    pub declared: Option<Digest>,
    /// `Some` for a package document (`npm publish`): the tags it names,
    /// its attestation bundles, their subject and the tarball's sha512.
    pub document: Option<DocumentUp>,
    /// The upload permit a document took before its body was read.
    pub permit: Option<registry_repo::UploadPermit>,
}

pub(super) struct DocumentUp {
    pub tags: Vec<String>,
    pub attestations: Vec<serde_json::Value>,
    pub subject: String,
    pub sha512: [u8; 64],
}

/// The one publish implementation of both upload routes (F48).
pub(super) async fn publish_file(
    state: &State,
    c: &Caller,
    (o, r): (&Organisation, &Repository),
    t: &dyn RepoType,
    m: &Matched,
    up: FileUp,
) -> Result<Response, Error> {
    let package = package_of(c, t, m)?;
    let tgt = target(o, r, &package);
    c.require(Action::Stage, &tgt)?;
    trusted_publishing_gate(c, o, r)?;
    let publish_allowed = c.can(Action::Publish, &tgt);
    org_writable(o)?;
    hosted(r)?;
    // F48: a repository that takes trusted publishing only takes it
    // through the package document, which carries provenance.
    if up.document.is_none() {
        let settings = registry_repo::settings::RepoSettings::parse(r.kind, &r.config)?;
        if settings.enforce_trusted_publishing {
            return Err(Error::new(
                RegistryCode::RequestMethodNotAllowed,
                "this repository takes trusted publishing through `npm publish` only, not a tarball upload",
            )
            .with_detail(json!({ "reason": "trusted_publishing" })));
        }
    }
    // INV-3: a version is published once, whatever its bytes.
    if state.repos.version_taken(r, &package, &up.version).await? {
        return Err(Error::new(
            RegistryCode::ArtifactVersionExists,
            format!(
                "`{package}@{}` is published already; a version is never replaced",
                up.version
            ),
        )
        .with_detail(json!({ "version": up.version })));
    }
    // F50: a new name may not differ from a held one only by case.
    if state.repos.case_variant(r, &package).await? {
        return Err(Error::new(
            RegistryCode::ConflictNameTaken,
            format!("`{package}` is taken by a name that differs only by case"),
        )
        .with_detail(json!({ "name": package })));
    }
    let attestations = match &up.document {
        Some(d) if !d.attestations.is_empty() => {
            match super::attest::verify_npm(state, c, d.attestations.clone(), &d.subject, d.sha512)
                .await
            {
                Ok(a) => a,
                Err(super::attest::Refusal::Attestation(f)) => {
                    return Err(super::eco::attestation_rejected(
                        state,
                        c,
                        r,
                        &package,
                        &up.version,
                        &up.filename,
                        up.declared,
                        (&f, super::attest::npm_hint(&d.attestations, &f)),
                    )
                    .await);
                }
                Err(super::attest::Refusal::Unavailable(e)) => return Err(e),
            }
        }
        _ => Vec::new(),
    };
    let uploaded = state
        .repos
        .upload_permitted(
            &c.principal,
            r,
            (&package, &up.version, &up.filename),
            up.body,
            up.declared,
            publish_allowed,
            attestations,
            up.permit,
        )
        .await?;
    // The document's tags name the version once it is listed (code
    // review 8.2 F93): while it is held, scanned, refused or
    // quarantined they keep naming what they named. A raw upload moves
    // no tag: the computed `latest` applies until a client sets one.
    if let Some(d) = &up.document {
        for tag in &d.tags {
            state
                .repos
                .set_tag(&c.principal, r, &package, (tag, &up.version), true)
                .await?;
        }
    }
    let d = &uploaded.decision;
    let body = json!({
        "ok": true,
        "decision_id": d.id.to_string(),
        "state": d.state.as_str(),
        "revision": d.revision,
        "package": d.package,
        "version": d.version,
        "filename": d.filename,
        "digest": uploaded.digest.to_string(),
    });
    let status = if uploaded.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, axum::Json(body)).into_response())
}

/// The raw tarball `PUT` of a type taking package documents.
pub(super) async fn raw_upload(
    state: &State,
    c: &Caller,
    (o, r): (&Organisation, &Repository),
    t: &dyn RepoType,
    m: &Matched,
    req: Request,
) -> Result<Response, Error> {
    let declared = super::eco::declared_digest(req.headers())?;
    let body = req
        .into_body()
        .into_data_stream()
        .map(|c| c.map_err(std::io::Error::other))
        .boxed();
    let up = FileUp {
        version: m.param("version").to_owned(),
        filename: m.filename(),
        body,
        declared,
        document: None,
        permit: None,
    };
    publish_file(state, c, (o, r), t, m, up).await
}

/// `PUT {package}`: a client's package document (`npm publish`, `npm
/// deprecate`), read by the type.
pub(super) async fn package_doc(
    state: &State,
    c: &Caller,
    (o, r): (&Organisation, &Repository),
    t: Arc<dyn RepoType>,
    m: &Matched,
    req: Request,
) -> Result<Response, Error> {
    if c.is_anonymous() {
        return Err(super::unauthorized());
    }
    let package = package_of(c, t.as_ref(), m)?;
    let tgt = target(o, r, &package);
    // Nothing is read for a caller who may neither stage nor publish.
    if !c.can(Action::Stage, &tgt) && !c.can(Action::Publish, &tgt) {
        c.require(Action::Stage, &tgt)?;
    }
    hosted(r)?;
    // Both a publish and a deprecation pass these: refused before the
    // body is read (a repository taking no writes too: code review 8.2
    // F113).
    trusted_publishing_gate(c, o, r)?;
    org_writable(o)?;
    repo_writable(r)?;
    // The document holds its tarball in memory (base64, then decoded):
    // it takes its upload's permit first, or is told to come back (503
    // with Retry-After), as a raw upload is.
    let permit = state.repos.upload_permit()?;
    let limit = doc_limit(
        state.config.limits.max_upload.0,
        state.config.limits.max_package_doc.0,
    );
    let body = body_of(req, limit).await?;
    let current = state.repos.listed_files(r, &package).await?;
    let (tt, pkg) = (t.clone(), package.clone());
    let write = tokio::task::spawn_blocking(move || tt.package_write(&pkg, &body, &current))
        .await
        .map_err(|e| Error::new(RegistryCode::RequestBusy, e.to_string()))?
        .map_err(registry_repo::types::TypeError::into_error)?;
    match write {
        PackageWrite::Publish(v) => {
            // Code review 8.2 F93: a publish names `latest` (npm's
            // default) under its own grants; any other tag is a tag
            // move, under `dist_tag`, refused before anything is staged.
            if v.tags.iter().any(|t| t != "latest") {
                c.require(Action::DistTag, &tgt)?;
            }
            use sha2::Digest as _;
            let sha256 = Digest::from_bytes(sha2::Sha256::digest(&v.bytes).into());
            let sha512: [u8; 64] = sha2::Sha512::digest(&v.bytes).into();
            let bytes = bytes::Bytes::from(v.bytes);
            let up = FileUp {
                version: v.version,
                filename: v.filename,
                body: futures_util::stream::once(async move { Ok(bytes) }).boxed(),
                declared: Some(sha256),
                document: Some(DocumentUp {
                    tags: v.tags,
                    attestations: v.attestations,
                    subject: v.subject,
                    sha512,
                }),
                permit: Some(permit),
            };
            publish_file(state, c, (o, r), t.as_ref(), m, up).await
        }
        PackageWrite::Deprecate(changes) => {
            drop(permit);
            // A message is the publisher's (as on npmjs).
            c.require(Action::Publish, &tgt)?;
            let n = state
                .repos
                .deprecate(&c.principal, r, &package, &changes)
                .await?;
            Ok((
                StatusCode::OK,
                axum::Json(json!({ "ok": true, "changed": n })),
            )
                .into_response())
        }
        PackageWrite::Unpublish => Err(unpublish_refused(&package)),
    }
}

fn unpublish_refused(package: &str) -> Error {
    Error::new(
        RegistryCode::ArtifactUnpublishUnsupported,
        "this registry never unpublishes: a published version stays (deprecate it instead)",
    )
    .with_detail(json!({ "package": package }))
}

/// An unpublish request (`npm unpublish`): refused (INV-3). A `PUT` of a
/// packument revision is also what `npm owner` and `npm access` send: the
/// refusal says that owners are managed by grants (code review 8.2
/// F111).
pub(super) fn unpublish(
    c: &Caller,
    t: &dyn RepoType,
    m: &Matched,
    method: &axum::http::Method,
) -> Result<Response, Error> {
    if c.is_anonymous() {
        return Err(super::unauthorized());
    }
    let package = package_of(c, t, m)?;
    let mut e = unpublish_refused(&package);
    if method == axum::http::Method::PUT {
        e = Error::new(
            RegistryCode::ArtifactUnpublishUnsupported,
            "this registry takes no packument revisions: it never unpublishes (deprecate instead), and a package's owners and access are its grants",
        )
        .with_detail(json!({ "package": package }));
    }
    Err(e)
}

/// `PUT` or `DELETE` of `-/package/{package}/dist-tags/{tag}` under the
/// `dist_tag` grant (`npm dist-tag add`, `rm`).
pub(super) async fn dist_tag(
    state: &State,
    c: &Caller,
    (o, r): (&Organisation, &Repository),
    t: &dyn RepoType,
    m: &Matched,
    req: Request,
) -> Result<Response, Error> {
    let package = package_of(c, t, m)?;
    let tgt = target(o, r, &package);
    c.require(Action::DistTag, &tgt)?;
    // Code review 8.2 F96: moving a tag changes what every
    // unpinned install gets, as a publish does.
    trusted_publishing_gate(c, o, r)?;
    org_writable(o)?;
    hosted(r)?;
    let tag = m.param("tag").to_owned();
    t.check_tag(&tag)
        .map_err(registry_repo::types::TypeError::into_error)?;
    if req.method() == axum::http::Method::DELETE {
        if tag == "latest" {
            return Err(Error::new(
                RegistryCode::RequestInvalid,
                "`latest` is never removed; point it at another version instead",
            )
            .with_detail(json!({ "tag": tag })));
        }
        return match state
            .repos
            .remove_tag(&c.principal, r, &package, &tag)
            .await?
        {
            Some(_) => Ok((
                StatusCode::OK,
                axum::Json(json!({ "ok": true, "tag": tag })),
            )
                .into_response()),
            None => Err(Error::new(
                RegistryCode::RequestNotFound,
                format!("`{package}` has no dist-tag `{tag}`"),
            )
            .with_detail(json!({ "tag": tag }))),
        };
    }
    let body = body_of(req, MAX_TAG_BODY).await?;
    let version = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or_else(|| {
            Error::new(
                RegistryCode::RequestInvalid,
                "the body names the version as a JSON string",
            )
        })?;
    let listed = state.repos.listed_files(r, &package).await?;
    if !listed.iter().any(|f| f.version == version && !f.yanked) {
        return Err(Error::new(
            RegistryCode::ArtifactNotFound,
            format!("`{package}@{version}` is not a published version"),
        )
        .with_detail(json!({ "version": version })));
    }
    let changed = state
        .repos
        .set_tag(&c.principal, r, &package, (&tag, &version), false)
        .await?;
    let status = if changed {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        axum::Json(json!({ "ok": true, "tag": tag, "version": version })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::doc_limit;

    /// Code review 8.2 F112: a tarball of `max_upload` bytes fits in
    /// base64 (rounded up, never down), beside a manifest the package
    /// budget would take.
    #[test]
    fn a_document_fits_its_largest_tarball_and_manifest() {
        use base64::Engine as _;
        for max in [1u64, 2, 3, 4, 1000, 1001, 1 << 20] {
            let encoded = base64::engine::general_purpose::STANDARD
                .encode(vec![0u8; usize::try_from(max).unwrap()])
                .len() as u64;
            assert_eq!(doc_limit(max, 0) as u64, encoded, "{max}");
            assert_eq!(doc_limit(max, 64 << 20) as u64, encoded + (64 << 20));
        }
        assert_eq!(doc_limit(u64::MAX, u64::MAX), usize::MAX);
    }
}
