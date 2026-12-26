//! The registry's error codes: the table of `error-codes.md` (E01 owns
//! every row below except `auth.*` and `ext.*`, which it uses; E02
//! owns the `auth.*` rows; E03 owns `policy.*` and `jobs.egress_refused`).

openseat_error::codes! {
    /// A stable `<area>.<reason>` error code of the registry.
    pub enum RegistryCode {
        RequestInvalid => "request.invalid", Some(400), Caller;
        RequestNotFound => "request.not_found", Some(404), Caller;
        RequestNotAcceptable => "request.not_acceptable", Some(406), Caller;
        RequestTooLarge => "request.too_large", Some(413), Caller;
        RequestMethodNotAllowed => "request.method_not_allowed", Some(405), Caller;
        RequestBusy => "request.busy", Some(503), Registry;
        RequestRateLimited => "request.rate_limited", Some(429), Caller;
        RequestRangeNotSatisfiable => "request.range_not_satisfiable", Some(416), Caller;
        ConflictRevision => "conflict.revision", Some(409), Caller;
        ConflictNameTaken => "conflict.name_taken", Some(409), Caller;
        OrgInvalidName => "org.invalid_name", Some(400), Caller;
        OrgDisabled => "org.disabled", Some(403), Operator;
        RepoInvalidName => "repo.invalid_name", Some(400), Caller;
        RepoTypeUnknown => "repo.type_unknown", Some(400), Caller;
        RepoKindMismatch => "repo.kind_mismatch", Some(409), Caller;
        RepoReadOnly => "repo.read_only", Some(409), Caller;
        RepoMemberTypeMismatch => "repo.member_type_mismatch", Some(400), Caller;
        RepoMemberParamsMismatch => "repo.member_params_mismatch", Some(400), Caller;
        RepoMemberNotFound => "repo.member_not_found", Some(400), Caller;
        RepoNestedVirtual => "repo.nested_virtual", Some(400), Caller;
        RepoPrivateMemberInPublicVirtual => "repo.private_member_in_public_virtual", Some(400), Caller;
        RepoNoRequiredScanner => "repo.no_required_scanner", Some(400), Operator;
        RepoUpstreamInvalid => "repo.upstream_invalid", Some(400), Caller;
        RepoAllowlistNotNormalised => "repo.allowlist_not_normalised", Some(400), Caller;
        ArtifactInvalid => "artifact.invalid", Some(400), Publisher;
        ArtifactVersionExists => "artifact.version_exists", Some(409), Publisher;
        ArtifactDigestMismatch => "artifact.digest_mismatch", Some(400), Publisher;
        ArtifactNotFound => "artifact.not_found", Some(404), Caller;
        ArtifactQuarantined => "artifact.quarantined", Some(403), Publisher;
        ArtifactAwaitingReview => "artifact.awaiting_review", Some(403), Caller;
        ArtifactPurged => "artifact.purged", Some(410), Operator;
        // E08 story 8.2 (INV-3): a client asked to remove a published
        // version or package (`npm unpublish`); versions are immutable.
        ArtifactUnpublishUnsupported => "artifact.unpublish_unsupported", Some(405), Caller;
        // E07 story 7.2 (AD-22): an attestation uploaded with a file did
        // not verify (detail: filename, reason); nothing is staged.
        AttestationInvalid => "attestation.invalid", Some(400), Publisher;
        // E07 story 7.2: a document attached as an SBOM is not CycloneDX
        // or SPDX JSON.
        SbomInvalid => "sbom.invalid", Some(400), Caller;
        LifecycleInvalidTransition => "lifecycle.invalid_transition", Some(409), Caller;
        LifecycleScannerUnavailable => "lifecycle.scanner_unavailable", None, Registry;
        LifecyclePolicyDenied => "lifecycle.policy_denied", None, Publisher;
        LifecycleAdminQuarantine => "lifecycle.admin_quarantine", None, Operator;
        ProxyFirstFetchPending => "proxy.first_fetch_pending", Some(503), Registry;
        ProxyUpstreamUnreachable => "proxy.upstream_unreachable", Some(502), Upstream;
        ProxyUpstreamDigestMismatch => "proxy.upstream_digest_mismatch", Some(502), Upstream;
        JobsLeaseLost => "jobs.lease_lost", Some(409), Caller;
        JobsNotFound => "jobs.not_found", Some(404), Caller;
        JobsUnknownKind => "jobs.unknown_kind", Some(400), Caller;
        JobsResultInvalid => "jobs.result_invalid", Some(400), Caller;
        BlobUrlInvalid => "blob.url_invalid", Some(403), Caller;
        BlobUrlExpired => "blob.url_expired", Some(403), Caller;
        BlobUnavailable => "blob.unavailable", Some(503), Operator;
        BlobNoSpace => "blob.no_space", Some(503), Operator;
        StoreUnavailable => "store.unavailable", Some(503), Operator;
        // E09 story 3: the data directory cannot take a temporary file now.
        // The log names it, the message does not: a client can be anyone.
        DataUnavailable => "data.unavailable", Some(503), Operator;
        StoreNoSpace => "store.no_space", Some(503), Operator;
        // E06 story 6.7: a running node answers it too, once the fleet
        // floor rose past it.
        StoreSchemaTooNew => "store.schema_too_new", Some(503), Operator;
        // E06 story 6.7 (F536): a write that older nodes would misread, and
        // the fleet floor cannot rise to it now (detail: needs, floor, why,
        // blocked_by). Nothing is written.
        FleetNotFinalized => "fleet.not_finalized", Some(409), Operator;
        // E06 story 6.7 (F535): this node has not read the fleet floor for
        // too long and cannot now; it answers again once it can.
        FleetNodeStale => "fleet.node_stale", Some(503), Operator;
        StoreFencedOut => "store.fenced_out", None, Registry;
        ConfigInvalid => "config.invalid", None, Operator;
        ConfigUnknownKey => "config.unknown_key", None, Operator;
        // E06 story 6.4 (OQ-6): an import source enabled with no passed
        // terms check recorded (detail: source, check).
        ConfigTermsCheckMissing => "config.terms_check_missing", Some(409), Operator;
        SnapshotBeforeObservation => "snapshot.before_observation", Some(404), Caller;
        SnapshotNotClosed => "snapshot.not_closed", Some(404), Caller;
        SnapshotInvalidDate => "snapshot.invalid_date", Some(400), Caller;
        SnapshotRenderPending => "snapshot.render_pending", Some(503), Registry;
        AuthUnauthorized => "auth.unauthorized", Some(401), Caller;
        AuthForbidden => "auth.forbidden", Some(403), Caller;
        AuthInvalidGrant => "auth.invalid_grant", Some(400), Caller;
        AuthGrantExceedsRights => "auth.grant_exceeds_rights", Some(403), Caller;
        AuthIssuerUnreachable => "auth.issuer_unreachable", Some(400), Upstream;
        AuthTrustedPublishingRequired => "auth.trusted_publishing_required", Some(403), Caller;
        AuthPublishRequired => "auth.publish_required", None, Publisher;
        AuthInvalidRule => "auth.invalid_rule", Some(400), Caller;
        AuthInvalidRequest => "auth.invalid_request", Some(400), Caller;
        AuthFederationExpired => "auth.federation_expired", Some(400), Caller;
        AuthFederationReplay => "auth.federation_replay", Some(400), Caller;
        AuthFederationBadSignature => "auth.federation_bad_signature", Some(400), Caller;
        AuthFederationWrongAudience => "auth.federation_wrong_audience", Some(400), Caller;
        AuthFederationNoRule => "auth.federation_no_rule", Some(400), Caller;
        AuthFederationUntrustedIssuer => "auth.federation_untrusted_issuer", Some(400), Caller;
        AuthFederationActorUnsupported => "auth.federation_actor_unsupported", Some(400), Caller;
        // E04 story 4.2 (host-api-v1 Error codes, ADR-003 ruling 9): as a
        // top-level code, a wall-clock breach (machine-dependent); a tick,
        // heap, result or read breach is a refusal carried in
        // `artifact.invalid` `detail.type_code`.
        ExtLimitExceeded => "ext.limit_exceeded", Some(503), Registry;
        ExtScriptError => "ext.script_error", Some(500), Operator;
        ExtBadResult => "ext.bad_result", Some(500), Operator;
        // E04 story 4.4: a policy script declaring an api the host does
        // not run, refused at save (policy-api-v1.md).
        ExtApiUnsupported => "ext.api_unsupported", Some(400), Caller;
        PolicyMalicious => "policy.malicious", None, Publisher;
        PolicyInvalid => "policy.invalid", Some(400), Caller;
        PolicyWidensDefault => "policy.widens_default", Some(400), Caller;
        PolicyUnknownAdapter => "policy.unknown_adapter", Some(400), Caller;
        PolicyApprovalBlocked => "policy.approval_blocked", Some(409), Caller;
        PolicyDeniedFinding => "policy.denied_finding", None, Publisher;
        PolicyExemptionRequired => "policy.exemption_required", Some(409), Caller;
        PolicyEvaluationFailed => "policy.evaluation_failed", None, Registry;
        // E03 story 3.3 (AD-67): exemptions.
        PolicyExemptionTooLong => "policy.exemption_too_long", Some(400), Caller;
        PolicyFindingUnknown => "policy.finding_unknown", Some(400), Caller;
        JobsEgressRefused => "jobs.egress_refused", None, Registry;
        // E06 story 6.1 (code review F69): a build job's inputs are no
        // longer published where its source is.
        BuildInputsUnpublished => "build.inputs_unpublished", None, Registry;
        // E06 story 6.5: a queued build job's target, R minor or image left
        // the configuration (cancelled: no key, not a failure).
        BuildOutOfScope => "build.out_of_scope", None, Operator;
        // E06 story 6.7 (7B-F795): every rebuild of a held binary so far is
        // held too, or built with what the repository does not publish.
        BuildRebuildsExhausted => "build.rebuilds_exhausted", None, Operator;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_error::Fault;

    #[test]
    fn codes_are_unique_well_formed_and_round_trip() {
        assert_eq!(openseat_error::check_table::<RegistryCode>(), Ok(96));
    }

    #[test]
    fn status_and_fault_follow_error_codes_md() {
        use RegistryCode::*;
        assert_eq!(RepoInvalidName.http_status(), Some(400));
        assert_eq!(ArtifactVersionExists.http_status(), Some(409));
        assert_eq!(ArtifactVersionExists.fault(), Fault::Publisher);
        // Story 8.2.
        assert_eq!(ArtifactUnpublishUnsupported.http_status(), Some(405));
        assert_eq!(ArtifactUnpublishUnsupported.fault(), Fault::Caller);
        // Story 7.2.
        assert_eq!(AttestationInvalid.http_status(), Some(400));
        assert_eq!(AttestationInvalid.fault(), Fault::Publisher);
        assert_eq!(SbomInvalid.as_str(), "sbom.invalid");
        assert_eq!(LifecycleInvalidTransition.http_status(), Some(409));
        assert_eq!(ConfigUnknownKey.http_status(), None);
        assert_eq!(ConfigUnknownKey.fault(), Fault::Operator);
        assert_eq!(ProxyUpstreamUnreachable.fault(), Fault::Upstream);
        assert_eq!(AuthUnauthorized.http_status(), Some(401));
        assert_eq!(RequestBusy.http_status(), Some(503));
        // Story 6.7: the fleet floor.
        assert_eq!(StoreSchemaTooNew.http_status(), Some(503));
        assert_eq!(FleetNodeStale.http_status(), Some(503));
        assert_eq!(FleetNotFinalized.http_status(), Some(409));
        assert_eq!(RequestBusy.fault(), Fault::Registry);
        // E04 story 4.2 (host-api-v1 Error codes).
        assert_eq!(ExtLimitExceeded.http_status(), Some(503));
        assert_eq!(ExtLimitExceeded.fault(), Fault::Registry);
        assert_eq!(ExtScriptError.http_status(), Some(500));
        assert_eq!(ExtScriptError.fault(), Fault::Operator);
        assert_eq!(ExtBadResult.http_status(), Some(500));
        assert_eq!(ExtApiUnsupported.http_status(), Some(400));
        assert_eq!(ExtApiUnsupported.fault(), Fault::Caller);
        assert_eq!(LifecycleAdminQuarantine.http_status(), None);
        assert_eq!(RequestRangeNotSatisfiable.http_status(), Some(416));
        // E07 story 7.1: Simple API content negotiation.
        assert_eq!(RequestNotAcceptable.http_status(), Some(406));
        assert_eq!(RequestNotAcceptable.fault(), Fault::Caller);
        // E05 story 5.2: a virtual mixing Bioconductor releases.
        assert_eq!(RepoMemberParamsMismatch.http_status(), Some(400));
        assert_eq!(RepoMemberParamsMismatch.fault(), Fault::Caller);
    }
}
