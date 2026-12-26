//! SBOM sidecars (E07 story 7.2, R7; spine AD-22): a CycloneDX or SPDX
//! JSON document attached to a published file, stored as a
//! content-addressed blob linked to that file of that repository and its
//! digest, never to the bytes alone (code review F2; the table is shared
//! with every ecosystem: E08 reuses it). Attached by a principal with `publish` on
//! the package through `/api/v1`; read by those who may read the package,
//! while the file itself is served (a quarantined file's SBOMs are not).

use crate::{IndexResponse, Repos, Result};
use bytes::Bytes;
use registry_store::{FileKey, Repository, Sbom, Store, StoreError};
use registry_types::id::RowId;
use registry_types::{DecisionState, Digest, Error, Principal, RegistryCode};
use serde_json::{Value, json};

/// The largest SBOM document taken (8 MiB).
pub const MAX_SBOM: usize = 8 << 20;

pub const CYCLONEDX_MEDIA_TYPE: &str = "application/vnd.cyclonedx+json";
pub const SPDX_MEDIA_TYPE: &str = "application/spdx+json";

fn sbom_invalid(problem: &str) -> Error {
    Error::new(
        RegistryCode::SbomInvalid,
        format!("not a CycloneDX or SPDX JSON document: {problem}"),
    )
    .with_detail(json!({ "problem": problem }))
}

/// A spec version `<prefix><major>.<minor>` with numeric parts.
fn versioned<'a>(v: &'a Value, prefix: &str, major: &str) -> Option<&'a str> {
    let s = v.as_str()?;
    let rest = s.strip_prefix(prefix)?;
    let (ma, mi) = rest.split_once('.')?;
    (ma == major && !mi.is_empty() && mi.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

/// The format, spec version and media type of an SBOM document, or why it
/// is neither CycloneDX (1.x JSON) nor SPDX (2.x JSON). The check is
/// structural: the fields each format requires, with their types.
pub fn classify(bytes: &[u8]) -> Result<(&'static str, String, &'static str)> {
    if bytes.len() > MAX_SBOM {
        return Err(sbom_invalid("larger than 8 MiB"));
    }
    if !crate::weight::json_fits(bytes) {
        return Err(sbom_invalid(
            "it holds too many values for its size (`[limits] max_parsed_doc`)",
        ));
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| sbom_invalid("not JSON"))?;
    let Some(o) = v.as_object() else {
        return Err(sbom_invalid("not a JSON object"));
    };
    let array_or_absent = |k: &str| o.get(k).is_none_or(Value::is_array);
    let object_or_absent = |k: &str| o.get(k).is_none_or(Value::is_object);
    if o.contains_key("bomFormat") {
        if o["bomFormat"] != "CycloneDX" {
            return Err(sbom_invalid("`bomFormat` is not `CycloneDX`"));
        }
        let ver = versioned(&o["specVersion"], "", "1")
            .ok_or_else(|| sbom_invalid("`specVersion` is not a CycloneDX 1.x version"))?;
        if o.get("version")
            .is_some_and(|n| !n.as_u64().is_some_and(|n| n >= 1))
        {
            return Err(sbom_invalid("`version` is not a positive integer"));
        }
        if !object_or_absent("metadata")
            || !array_or_absent("components")
            || !array_or_absent("dependencies")
        {
            return Err(sbom_invalid(
                "`metadata` must be an object, `components` and `dependencies` arrays",
            ));
        }
        return Ok(("cyclonedx", ver.to_owned(), CYCLONEDX_MEDIA_TYPE));
    }
    if o.contains_key("spdxVersion") {
        let ver = versioned(&o["spdxVersion"], "SPDX-", "2")
            .ok_or_else(|| sbom_invalid("`spdxVersion` is not an SPDX 2.x version"))?;
        if o["SPDXID"] != "SPDXRef-DOCUMENT" {
            return Err(sbom_invalid("`SPDXID` is not `SPDXRef-DOCUMENT`"));
        }
        for k in ["name", "dataLicense", "documentNamespace"] {
            if !o.get(k).is_some_and(Value::is_string) {
                return Err(sbom_invalid(&format!("`{k}` is missing")));
            }
        }
        let ci = &o["creationInfo"];
        if !ci["created"].is_string() || !ci["creators"].is_array() {
            return Err(sbom_invalid(
                "`creationInfo` needs `created` and `creators`",
            ));
        }
        if !array_or_absent("packages") || !array_or_absent("relationships") {
            return Err(sbom_invalid(
                "`packages` and `relationships` must be arrays",
            ));
        }
        return Ok((
            "spdx",
            ver.trim_start_matches("SPDX-").to_owned(),
            SPDX_MEDIA_TYPE,
        ));
    }
    Err(sbom_invalid("neither `bomFormat` nor `spdxVersion`"))
}

/// The JSON a listing shows of an SBOM.
pub fn sbom_json(s: &Sbom) -> Value {
    json!({
        "digest": s.digest.to_string(),
        "format": s.format,
        "spec_version": s.spec_version,
        "media_type": s.media_type,
        "size": s.size,
        "created_at": registry_types::time::rfc3339(s.created_at),
    })
}

fn no_file() -> Error {
    Error::new(RegistryCode::ArtifactNotFound, "no such published file")
}

impl<S: Store + Send + Sync> Repos<S> {
    /// The file this repository serves now (published or yanked), with
    /// its digest; anything else is not found.
    async fn served_file(
        &self,
        repo: &Repository,
        package: &str,
        version: &str,
        filename: &str,
    ) -> Result<FileKey> {
        let t = self.repo_type(repo)?;
        let package = t
            .normalise_name(package)
            .map_err(crate::types::TypeError::into_error)?;
        let d = self
            .store
            .current_decision_for_file(repo.id, &package, version, filename)
            .await?
            .filter(|d| matches!(d.state, DecisionState::Published | DecisionState::Yanked))
            .ok_or_else(no_file)?;
        let a = self
            .store
            .artifact(d.artifact_id)
            .await?
            .ok_or_else(no_file)?;
        Ok(FileKey {
            repo_id: repo.id,
            package: d.package,
            version: d.version,
            filename: d.filename,
            digest: a.digest,
        })
    }

    /// Attaches an SBOM to a served file; `true` when it is new (the same
    /// document again for the same file changes nothing, and is not
    /// audited again even when two attaches race: code review F38).
    pub async fn attach_sbom(
        &self,
        p: &Principal,
        repo: &Repository,
        (package, version, filename): (&str, &str, &str),
        doc: Bytes,
    ) -> Result<(Sbom, bool)> {
        let (format, spec_version, media_type) = classify(&doc)?;
        let file = self.served_file(repo, package, version, filename).await?;
        let blob = self.blobs.put_doc(doc).await?;
        let stored = |file: FileKey, digest: Digest| async move {
            Ok::<_, Error>(
                self.store
                    .sboms(std::slice::from_ref(&file))
                    .await?
                    .into_iter()
                    .find(|s| s.digest == digest),
            )
        };
        if let Some(s) = stored(file.clone(), blob.digest()).await? {
            return Ok((s, false));
        }
        let now = self.clock.now();
        let s = Sbom {
            id: RowId::new(),
            created_at: now,
            file: file.clone(),
            digest: blob.digest(),
            format: format.to_owned(),
            spec_version,
            media_type: media_type.to_owned(),
            size: i64::try_from(blob.size()).unwrap_or(i64::MAX),
            created_by_kind: p.kind.as_str().to_owned(),
            created_by_id: p.id.clone(),
        };
        let mut ob = registry_store::Outbox::new();
        ob.trust(registry_store::TrustWrite::Sbom(s.clone()));
        ob.event(
            registry_store::NewEvent::new(
                registry_types::event::SBOM_ATTACHED,
                p,
                registry_types::event::subject::ARTIFACT,
                file.digest,
                json!({
                    "package": file.package,
                    "version": file.version,
                    "filename": file.filename,
                    "digest": file.digest.to_string(),
                    "sbom": sbom_json(&s),
                }),
            )
            .repo(repo.org_id, repo.id)
            .digest(file.digest)
            .package(&file.package),
        );
        match self.store.write_outbox(ob, now).await {
            Ok(_) => Ok((s, true)),
            // Another attach of the same document won: its row stands.
            Err(StoreError::Conflict) => match stored(file, blob.digest()).await? {
                Some(s) => Ok((s, false)),
                None => Err(StoreError::Conflict.into()),
            },
            Err(e) => Err(e.into()),
        }
    }

    /// The SBOMs attached to a served file.
    pub async fn file_sboms(
        &self,
        repo: &Repository,
        (package, version, filename): (&str, &str, &str),
    ) -> Result<Vec<Sbom>> {
        let file = self.served_file(repo, package, version, filename).await?;
        Ok(self.store.sboms(std::slice::from_ref(&file)).await?)
    }

    /// The SBOMs attached to `files` (listings of files; one query per
    /// 500 files, never another repository's: code review F1, F2).
    pub async fn sboms_of(&self, files: &[FileKey]) -> Result<Vec<Sbom>> {
        Ok(self.store.sboms(files).await?)
    }

    /// The attestations about `files` (listings of files).
    pub async fn attestations_of(
        &self,
        files: &[FileKey],
    ) -> Result<Vec<registry_store::Attestation>> {
        Ok(self.store.attestations(files).await?)
    }

    /// One SBOM of a served file, by its digest.
    pub async fn sbom_document(
        &self,
        repo: &Repository,
        file: (&str, &str, &str),
        digest: Digest,
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
        let s = self
            .file_sboms(repo, file)
            .await?
            .into_iter()
            .find(|s| s.digest == digest)
            .ok_or_else(|| Error::new(RegistryCode::RequestNotFound, "no such SBOM"))?;
        self.serve_stored(s.digest, s.media_type, if_none_match)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_of_more_values_than_its_size_allows_is_refused() {
        let v = "{\"a\":0},".repeat(500_000);
        let doc = format!(r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{v}0]}}"#);
        let e = classify(doc.as_bytes()).unwrap_err();
        assert!(e.message.contains("too many values"), "{e:?}");
    }

    #[test]
    fn cyclonedx_and_spdx_documents_are_told_apart_and_others_refused() {
        let cdx = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}"#;
        assert_eq!(
            classify(cdx).unwrap(),
            ("cyclonedx", "1.6".to_owned(), CYCLONEDX_MEDIA_TYPE)
        );
        let spdx = br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"x",
            "dataLicense":"CC0-1.0","documentNamespace":"https://example.com/x",
            "creationInfo":{"created":"2026-12-21T00:00:00Z","creators":["Tool: t"]},"packages":[]}"#;
        assert_eq!(
            classify(spdx).unwrap(),
            ("spdx", "2.3".to_owned(), SPDX_MEDIA_TYPE)
        );
        for bad in [
            &b"not json"[..],
            b"[]",
            b"{}",
            br#"{"bomFormat":"SPDX","specVersion":"1.6"}"#,
            br#"{"bomFormat":"CycloneDX","specVersion":"2.0"}"#,
            br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":{}}"#,
            br#"{"spdxVersion":"SPDX-3.0","SPDXID":"SPDXRef-DOCUMENT"}"#,
            br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"x"}"#,
        ] {
            assert_eq!(
                classify(bad).unwrap_err().code,
                RegistryCode::SbomInvalid,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
