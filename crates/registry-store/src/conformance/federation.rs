//! Federation rules, the `jti` replay guard, federated tokens and publish
//! holds (E02 story 2.3; AD-54, AD-55, AD-57).

use super::{T0, digest, event, org_and_repo, outbox, stage_write, step};
use crate::model::*;
use crate::repo::{Store, StoreError};
use registry_types::id::RowId;
use registry_types::{DecisionState, Principal};
use serde_json::json;

const ISSUER: &str = "https://token.actions.githubusercontent.com";

fn rule(name: &str, org: Option<registry_types::id::OrgId>, priority: i64) -> FederationRule {
    FederationRule {
        id: RowId::new(),
        created_at: T0,
        updated_at: T0,
        revision: 1,
        name: name.to_owned(),
        kind: "ci".to_owned(),
        issuer: ISSUER.to_owned(),
        audience: "openseat-registry".to_owned(),
        matchers: json!([{ "claim": "repository", "equals": "acme/acmeutils" }]),
        grants: json!([{ "action": "stage", "resource": "acme/internal/acmeutils" }]),
        max_ttl_ms: 900_000,
        scope_org_id: org,
        priority,
        enabled: true,
        created_by_kind: "bootstrap_admin".to_owned(),
        created_by_id: Some("bootstrap".to_owned()),
        jwks_checked_at: T0,
    }
}

fn keys(kid: &str) -> IssuerJwks {
    IssuerJwks {
        issuer: ISSUER.to_owned(),
        discovery: json!({ "issuer": ISSUER, "jwks_uri": format!("{ISSUER}/.well-known/jwks") }),
        jwks: json!({ "keys": [{ "kid": kid }] }),
        fetched_at: T0,
    }
}

fn minted(rule: &FederationRule, hash: &str, jti: &str) -> TokenRow {
    TokenRow {
        id: RowId::new(),
        created_at: T0,
        kind: "trusted_publishing".to_owned(),
        name: format!("{} {jti}", rule.name),
        hash: hash.to_owned(),
        hint: "osr_…wxyz".to_owned(),
        grants: rule.grants.clone(),
        owner_kind: "federation_rule".to_owned(),
        owner_id: Some(rule.id.to_string()),
        expires_at: Some(T0 + 900_000),
        revoked_at: None,
        revoked_by_kind: None,
        revoked_by_id: None,
        created_by_kind: "federated".to_owned(),
        created_by_id: Some(rule.id.to_string()),
        fed_issuer: Some(ISSUER.to_owned()),
        fed_subject: Some("repo:acme/acmeutils:ref:refs/heads/main".to_owned()),
        fed_jti: Some(jti.to_owned()),
        fed_claims: Some(json!({ "repository": "acme/acmeutils" })),
        // Story 7.2: the binding claims round-trip beside the matched ones.
        fed_binding: Some(json!({
            "job_workflow_ref": "acme/acmeutils/.github/workflows/release.yml@refs/heads/main",
            "ref": "refs/heads/main",
            "repository_id": "1001",
            "repository_owner_id": "1000",
        })),
    }
}

pub async fn rules_tokens_and_replays<S: Store>(s: &S) {
    let (o, _) = org_and_repo(s, "internal").await;
    let a = rule("ci-main", Some(o.id), 100);
    s.insert_federation_rule(
        &a,
        &keys("k1"),
        outbox(vec![event("federation_rule.created", a.id)]),
        T0,
    )
    .await
    .unwrap();
    assert_eq!(s.federation_rule(a.id).await.unwrap().as_ref(), Some(&a));
    assert_eq!(s.issuer_jwks(ISSUER).await.unwrap(), Some(keys("k1")));
    // A name is unique per scope: the same name at installation scope is
    // another rule.
    let dup = rule("ci-main", Some(o.id), 5);
    assert_eq!(
        s.insert_federation_rule(&dup, &keys("k1"), outbox(vec![]), T0)
            .await,
        Err(StoreError::NameTaken)
    );
    let wide = rule("ci-main", None, 5);
    s.insert_federation_rule(&wide, &keys("k2"), outbox(vec![]), T0)
        .await
        .unwrap();
    let wide2 = rule("ci-main", None, 6);
    assert_eq!(
        s.insert_federation_rule(&wide2, &keys("k2"), outbox(vec![]), T0)
            .await,
        Err(StoreError::NameTaken)
    );
    // Lowest priority first; disabled rules are not candidates.
    let ids: Vec<RowId> = s
        .federation_rules_for_issuer(ISSUER)
        .await
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(ids, [wide.id, a.id]);
    let mut off = wide.clone();
    off.enabled = false;
    off.revision = 2;
    off.updated_at = T0 + 1;
    let stored = s
        .update_federation_rule(&off, Some(&keys("k3")), None, outbox(vec![]), T0 + 1)
        .await
        .unwrap();
    assert_eq!(stored, off);
    assert_eq!(s.issuer_jwks(ISSUER).await.unwrap(), Some(keys("k3")));
    assert_eq!(
        s.update_federation_rule(&off, Some(&keys("k3")), None, outbox(vec![]), T0 + 2)
            .await,
        Err(StoreError::Conflict),
        "a stale revision"
    );
    // Without keys (a disable needs no fetch) the cached JWKS stays.
    let mut off3 = off.clone();
    off3.revision = 3;
    off3.updated_at = T0 + 3;
    s.update_federation_rule(&off3, None, None, outbox(vec![]), T0 + 3)
        .await
        .unwrap();
    assert_eq!(s.issuer_jwks(ISSUER).await.unwrap(), Some(keys("k3")));
    let ids: Vec<RowId> = s
        .federation_rules_for_issuer(ISSUER)
        .await
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(ids, [a.id]);
    assert!(
        s.federation_rules_for_issuer("https://other")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(s.list_federation_rules().await.unwrap().len(), 2);

    // Minting: the jti and the token in one transaction; a replay writes
    // nothing.
    let before = s.last_seq().await.unwrap();
    let jti = FederationJti {
        issuer: ISSUER.to_owned(),
        jti: "j-1".to_owned(),
        expires_at: T0 + 300_000,
    };
    let t = minted(&a, &"d".repeat(64), "j-1");
    s.mint_federated_token(&jti, &t, outbox(vec![event("token.issued", t.id)]), T0)
        .await
        .unwrap();
    assert_eq!(s.token(t.id).await.unwrap().as_ref(), Some(&t));
    let again = minted(&a, &"e".repeat(64), "j-1");
    assert_eq!(
        s.mint_federated_token(
            &jti,
            &again,
            outbox(vec![event("token.issued", again.id)]),
            T0
        )
        .await,
        Err(StoreError::NameTaken)
    );
    assert!(s.token(again.id).await.unwrap().is_none());
    assert_eq!(
        s.events_after(before, 10, None, None).await.unwrap().len(),
        1
    );
    // Another issuer may use the same jti.
    let other = FederationJti {
        issuer: "https://gitlab.example".to_owned(),
        ..jti.clone()
    };
    s.mint_federated_token(&other, &again, outbox(vec![]), T0)
        .await
        .unwrap();
    // Swept once expired: only then may the jti come again.
    assert_eq!(s.sweep_federation_jti(T0 + 300_000).await.unwrap(), 0);
    assert_eq!(s.sweep_federation_jti(T0 + 300_001).await.unwrap(), 2);

    // Deleting the rule revokes what it minted, in the same transaction.
    s.delete_federation_rule(
        a.id,
        &Principal::bootstrap_admin(),
        outbox(vec![event("federation_rule.deleted", a.id)]),
        T0 + 5,
    )
    .await
    .unwrap();
    assert!(s.federation_rule(a.id).await.unwrap().is_none());
    let gone = s.token(t.id).await.unwrap().unwrap();
    assert_eq!(gone.revoked_at, Some(T0 + 5));
    assert_eq!(gone.revoked_by_kind.as_deref(), Some("bootstrap_admin"));
    assert_eq!(
        s.delete_federation_rule(a.id, &Principal::bootstrap_admin(), outbox(vec![]), T0)
            .await,
        Err(StoreError::NotFound)
    );
}

pub async fn publish_holds_are_written_with_the_decision<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "held").await;
    let mut w = stage_write(&r, "pkg", "1.0", digest(40));
    w.hold = Some(PublishHold {
        decision_id: w.decision.id,
        repo_id: r.id,
        artifact_id: w.artifact.id,
        created_at: T0,
        staged_by_kind: "federated".to_owned(),
        staged_by_id: Some("rule-1".to_owned()),
        released_at: None,
        released_by_kind: None,
        released_by_id: None,
    });
    let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("a new decision");
    };
    let h = s.publish_hold(d.id).await.unwrap().unwrap();
    assert_eq!(Some(&h), w.hold.as_ref());
    // Without a hold there is none.
    let plain = stage_write(&r, "pkg", "2.0", digest(41));
    let StageOutcome::Created(p) = s.stage(&plain, Outbox::new(), T0).await.unwrap() else {
        panic!("a new decision");
    };
    assert!(s.publish_hold(p.id).await.unwrap().is_none());
    // A release writes the transition with it, once.
    for (from, to) in [
        (DecisionState::Staged, DecisionState::Scanning),
        (DecisionState::Scanning, DecisionState::AwaitingReview),
    ] {
        s.transition(&[step(&d, from, to, MembershipOp::None)], Outbox::new(), T0)
            .await
            .unwrap();
    }
    let by = Principal::user("u1", Some("t1"));
    let release = step(
        &d,
        DecisionState::AwaitingReview,
        DecisionState::Published,
        MembershipOp::None,
    );
    let out = s
        .release_publish_hold(
            d.id,
            &by,
            std::slice::from_ref(&release),
            outbox(vec![event("decision.published", d.id)]),
            T0 + 1,
        )
        .await
        .unwrap();
    assert_eq!(out[0].state, DecisionState::Published);
    let h = s.publish_hold(d.id).await.unwrap().unwrap();
    assert_eq!(h.released_at, Some(T0 + 1));
    assert_eq!(h.released_by_kind.as_deref(), Some("user"));
    assert_eq!(h.released_by_id.as_deref(), Some("u1"));
    let seq = s.last_seq().await.unwrap();
    assert_eq!(
        s.release_publish_hold(d.id, &by, &[], outbox(vec![event("x", d.id)]), T0 + 2)
            .await,
        Err(StoreError::Conflict),
        "released once"
    );
    assert_eq!(s.last_seq().await.unwrap(), seq, "nothing written");
    assert_eq!(
        s.release_publish_hold(p.id, &by, &[], Outbox::new(), T0)
            .await,
        Err(StoreError::Conflict),
        "no hold"
    );
}
