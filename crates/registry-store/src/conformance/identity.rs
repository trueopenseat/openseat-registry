//! Users, role bindings, tokens and pool-scoped leasing (E02 story 2.1;
//! AD-47, AD-50, AD-56).

use super::{T0, enqueue, lease_query, new_job, outbox};
use crate::model::*;
use crate::repo::{Store, StoreError};
use registry_types::id::RowId;
use registry_types::{Principal, PrincipalKind};
use serde_json::json;

fn user(login: &str) -> User {
    User {
        id: RowId::new(),
        created_at: T0,
        updated_at: T0,
        revision: 1,
        login: login.to_owned(),
        display_name: None,
        email: Some(format!("{login}@example.test")),
        state: "active".to_owned(),
        idp_issuer: None,
        idp_subject: None,
        last_login_at: None,
    }
}

fn token(owner: &User, hash: &str) -> TokenRow {
    TokenRow {
        id: RowId::new(),
        created_at: T0,
        kind: "personal".to_owned(),
        name: "laptop".to_owned(),
        hash: hash.to_owned(),
        hint: "osr_…abcd".to_owned(),
        grants: json!([{ "action": "read", "resource": "acme/internal" }]),
        owner_kind: "user".to_owned(),
        owner_id: Some(owner.id.to_string()),
        expires_at: Some(T0 + 60_000),
        revoked_at: None,
        revoked_by_kind: None,
        revoked_by_id: None,
        created_by_kind: "bootstrap_admin".to_owned(),
        created_by_id: Some("bootstrap".to_owned()),
        fed_issuer: None,
        fed_subject: None,
        fed_jti: None,
        fed_claims: None,
        fed_binding: None,
    }
}

fn token_event(t: &TokenRow, ty: &str) -> NewEvent {
    let mut p = Principal::bootstrap_admin();
    p.token_id = Some(t.id.to_string());
    NewEvent::new(ty, &p, "token", t.id, json!({ "hint": t.hint }))
}

pub async fn users_bindings_and_tokens<S: Store>(s: &S) {
    let alice = user("alice");
    s.insert_user(&alice, outbox(vec![]), T0).await.unwrap();
    assert_eq!(
        s.insert_user(&user("alice"), outbox(vec![]), T0).await,
        Err(StoreError::NameTaken),
        "a login is unique"
    );
    s.insert_user(&user("bob"), outbox(vec![]), T0)
        .await
        .unwrap();
    assert_eq!(s.user(alice.id).await.unwrap().as_ref(), Some(&alice));
    let all: Vec<String> = s
        .list_users(None, None, 10)
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.login)
        .collect();
    assert_eq!(all, ["alice", "bob"]);
    let after: Vec<String> = s
        .list_users(None, Some("alice"), 10)
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.login)
        .collect();
    assert_eq!(after, ["bob"]);
    assert_eq!(s.list_users(Some("bo"), None, 10).await.unwrap().len(), 1);

    let binding = RoleBinding {
        id: RowId::new(),
        created_at: T0,
        user_id: alice.id,
        role: "reader".to_owned(),
        resource: "acme/internal".to_owned(),
        source: "api".to_owned(),
        granted_by_kind: "bootstrap_admin".to_owned(),
        granted_by_id: Some("bootstrap".to_owned()),
    };
    s.insert_role_binding(&binding, outbox(vec![]), T0)
        .await
        .unwrap();
    let again = RoleBinding {
        id: RowId::new(),
        ..binding.clone()
    };
    assert_eq!(
        s.insert_role_binding(&again, outbox(vec![]), T0).await,
        Err(StoreError::NameTaken),
        "the same binding twice"
    );
    let nobody = RoleBinding {
        id: RowId::new(),
        user_id: RowId::new(),
        ..binding.clone()
    };
    assert_eq!(
        s.insert_role_binding(&nobody, outbox(vec![]), T0).await,
        Err(StoreError::InUse),
        "a binding needs its user"
    );
    assert_eq!(
        s.role_bindings(alice.id).await.unwrap(),
        std::slice::from_ref(&binding)
    );
    assert_eq!(
        s.role_binding(binding.id).await.unwrap().as_ref(),
        Some(&binding)
    );
    s.delete_role_binding(binding.id, outbox(vec![]), T0)
        .await
        .unwrap();
    assert!(s.role_bindings(alice.id).await.unwrap().is_empty());
    assert_eq!(
        s.delete_role_binding(binding.id, outbox(vec![]), T0).await,
        Err(StoreError::NotFound)
    );

    let t = token(&alice, &"a".repeat(64));
    let before = s.last_seq().await.unwrap();
    s.insert_token(&t, outbox(vec![token_event(&t, "token.issued")]), T0)
        .await
        .unwrap();
    assert_eq!(s.token(t.id).await.unwrap().as_ref(), Some(&t));
    assert_eq!(s.token_by_hash(&t.hash).await.unwrap().as_ref(), Some(&t));
    assert!(s.token_by_hash(&"b".repeat(64)).await.unwrap().is_none());
    let dup = TokenRow {
        id: RowId::new(),
        ..t.clone()
    };
    assert_eq!(
        s.insert_token(&dup, outbox(vec![]), T0).await,
        Err(StoreError::NameTaken),
        "a hash is unique"
    );
    let ev = s.events_after(before, 10, None, None).await.unwrap();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].principal.kind, PrincipalKind::BootstrapAdmin);
    assert_eq!(
        ev[0].principal.token_id.as_deref(),
        Some(t.id.to_string().as_str()),
        "the token used is recorded on the event"
    );

    let worker = TokenRow {
        id: RowId::new(),
        kind: "worker".to_owned(),
        hash: "c".repeat(64),
        owner_kind: "installation".to_owned(),
        owner_id: None,
        ..t.clone()
    };
    s.insert_token(&worker, outbox(vec![]), T0).await.unwrap();
    let mine = s
        .list_tokens(
            &TokenFilter {
                owner_kind: Some("user".to_owned()),
                owner_id: Some(alice.id.to_string()),
                kind: None,
            },
            None,
            10,
        )
        .await
        .unwrap();
    assert_eq!(mine, std::slice::from_ref(&t));
    let workers = s
        .list_tokens(
            &TokenFilter {
                kind: Some("worker".to_owned()),
                ..TokenFilter::default()
            },
            None,
            10,
        )
        .await
        .unwrap();
    assert_eq!(workers, std::slice::from_ref(&worker));
    assert_eq!(
        s.list_tokens(&TokenFilter::default(), None, 10)
            .await
            .unwrap()
            .len(),
        2
    );

    let seq = s.last_seq().await.unwrap();
    assert!(
        s.revoke_token(
            t.id,
            &Principal::bootstrap_admin(),
            outbox(vec![token_event(&t, "token.revoked")]),
            T0 + 5
        )
        .await
        .unwrap()
    );
    let revoked = s.token(t.id).await.unwrap().unwrap();
    assert_eq!(revoked.revoked_at, Some(T0 + 5));
    assert_eq!(revoked.revoked_by_kind.as_deref(), Some("bootstrap_admin"));
    assert!(
        !s.revoke_token(
            t.id,
            &Principal::bootstrap_admin(),
            outbox(vec![token_event(&t, "token.revoked")]),
            T0 + 6
        )
        .await
        .unwrap(),
        "revoking twice changes nothing"
    );
    assert_eq!(s.last_seq().await.unwrap(), seq + 1, "one revocation event");
    assert_eq!(
        s.token(t.id).await.unwrap().unwrap().revoked_at,
        Some(T0 + 5)
    );
    assert_eq!(
        s.revoke_token(RowId::new(), &Principal::system(), outbox(vec![]), T0)
            .await,
        Err(StoreError::NotFound)
    );
}

pub async fn leases_filter_by_pool<S: Store>(s: &S) {
    let mut scan = new_job("scan", "scan:pooled", 10, Dedupe::Forever);
    scan.pool = Some("scanners".to_owned());
    let mut build = new_job("scan", "scan:builders", 0, Dedupe::Forever);
    build.pool = Some("builders".to_owned());
    let legacy = new_job("scan", "scan:legacy", 5, Dedupe::Forever);
    enqueue(s, vec![scan, build, legacy], T0).await;
    let pooled = |pools: Option<Vec<&str>>| {
        let mut q = lease_query(&["scan"], &[], 5);
        q.pools = pools.map(|p| p.into_iter().map(str::to_owned).collect());
        q
    };
    assert!(
        s.lease_jobs(&pooled(Some(vec![])), T0)
            .await
            .unwrap()
            .is_empty(),
        "no pool, no job"
    );
    let got = s
        .lease_jobs(&pooled(Some(vec!["scanners"])), T0)
        .await
        .unwrap();
    let keys: Vec<&str> = got.iter().map(|j| j.idempotency_key.as_str()).collect();
    assert_eq!(keys, ["scan:pooled"], "only the caller's pool");
    assert_eq!(got[0].pool.as_deref(), Some("scanners"));
    let got = s.lease_jobs(&pooled(None), T0).await.unwrap();
    let keys: Vec<&str> = got.iter().map(|j| j.idempotency_key.as_str()).collect();
    assert_eq!(
        keys,
        ["scan:builders", "scan:legacy"],
        "an admin leases every pool and pool-less rows"
    );
    assert_eq!(
        s.job_by_key("scan", "scan:legacy")
            .await
            .unwrap()
            .unwrap()
            .pool,
        None
    );
}

/// Story 9.2 (code review 9.1 F152): tokens of the swept kinds that
/// expired before the cut-off go, revoked or not; younger ones, other
/// kinds and tokens without an expiry stay, and so do their events.
pub async fn expired_tokens_are_swept_by_kind<S: Store>(s: &S) {
    let alice = user("alice");
    s.insert_user(&alice, outbox(vec![]), T0).await.unwrap();
    let mk = |kind: &str, hash: &str, expires: Option<i64>| {
        let mut t = token(&alice, hash);
        t.kind = kind.to_owned();
        t.expires_at = expires;
        t
    };
    let old = mk("julia_access", "h-old", Some(T0 + 10));
    let young = mk("julia_access", "h-young", Some(T0 + 1_000));
    let personal = mk("personal", "h-personal", Some(T0 + 10));
    let forever = mk("hub_job", "h-forever", None);
    let tp = mk("trusted_publishing", "h-tp", Some(T0 + 20));
    for t in [&old, &young, &personal, &forever, &tp] {
        s.insert_token(t, outbox(vec![token_event(t, "token.issued")]), T0)
            .await
            .unwrap();
    }
    s.revoke_token(tp.id, &Principal::bootstrap_admin(), outbox(vec![]), T0 + 1)
        .await
        .unwrap();
    let kinds = ["julia_access", "trusted_publishing", "hub_job"];
    assert_eq!(s.sweep_expired_tokens(&kinds, T0 + 500).await.unwrap(), 2);
    assert!(s.token(old.id).await.unwrap().is_none());
    assert!(s.token(tp.id).await.unwrap().is_none());
    for kept in [&young, &personal, &forever] {
        assert!(s.token(kept.id).await.unwrap().is_some(), "{}", kept.kind);
    }
    assert_eq!(s.sweep_expired_tokens(&kinds, T0 + 500).await.unwrap(), 0);
    assert_eq!(s.sweep_expired_tokens(&[], T0 + 5_000).await.unwrap(), 0);
    let events = s.events_after(0, 100, None, None).await.unwrap();
    assert!(
        events.iter().any(|e| e.subject_id == old.id.to_string()),
        "the swept token's events stay"
    );
}
