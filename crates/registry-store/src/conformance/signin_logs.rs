//! Console sign-in, the download log and the audit view (E02 story 2.2;
//! AD-49, AD-51, AD-52, AD-53).

use super::{T0, digest, event, org_and_repo, outbox};
use crate::model::*;
use crate::repo::{Store, StoreError};
use registry_types::id::{DecisionId, RowId};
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
        idp_issuer: Some("https://idp.test".to_owned()),
        idp_subject: Some(format!("sub-{login}")),
        last_login_at: Some(T0),
    }
}

fn idp_binding(u: &User, role: &str, on: &str) -> RoleBinding {
    RoleBinding {
        id: RowId::new(),
        created_at: T0,
        user_id: u.id,
        role: role.to_owned(),
        resource: on.to_owned(),
        source: "idp".to_owned(),
        granted_by_kind: "user".to_owned(),
        granted_by_id: Some(u.id.to_string()),
    }
}

fn session(u: &User, hash: &str) -> SessionRow {
    SessionRow {
        id: RowId::new(),
        hash: hash.to_owned(),
        user_id: u.id,
        created_at: T0,
        expires_at: T0 + 3_600_000,
        ended_at: None,
        idp_issuer: "https://idp.test".to_owned(),
    }
}

fn session_event(s: &SessionRow) -> NewEvent {
    NewEvent::new(
        "session.created",
        &Principal::user(&s.user_id.to_string(), None),
        "session",
        s.id,
        json!({}),
    )
}

pub async fn sign_in_writes_user_bindings_and_session_together<S: Store>(s: &S) {
    // A first sign-in creates the user, its idp bindings and a session.
    let ana = user("ana");
    let admin = idp_binding(&ana, "admin", "acme/*");
    let s1 = session(&ana, &"1".repeat(64));
    s.sign_in(
        &SignInWrite {
            user: SignInUser::Create(ana.clone()),
            add: vec![admin.clone()],
            remove: vec![],
            session: s1.clone(),
        },
        outbox(vec![session_event(&s1)]),
        T0,
    )
    .await
    .unwrap();
    assert_eq!(
        s.user_by_idp("https://idp.test", "sub-ana")
            .await
            .unwrap()
            .map(|u| u.id),
        Some(ana.id)
    );
    assert_eq!(
        s.user_by_login("ana").await.unwrap().map(|u| u.id),
        Some(ana.id)
    );
    assert_eq!(s.users_by_email("ana@example.test").await.unwrap().len(), 1);
    // ASCII case is ignored (story 2.2 review F11).
    assert_eq!(s.users_by_email("Ana@Example.TEST").await.unwrap().len(), 1);
    assert!(
        s.users_by_email("ana@example.tes")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(s.session_by_hash(&s1.hash).await.unwrap(), Some(s1.clone()));
    assert_eq!(s.role_bindings(ana.id).await.unwrap(), vec![admin.clone()]);

    // The next sign-in replaces the idp set; a lost race writes nothing.
    let seq = s.last_seq().await.unwrap();
    let s2 = session(&ana, &"2".repeat(64));
    let stale = SignInWrite {
        user: SignInUser::Existing(ana.id),
        add: vec![],
        remove: vec![RowId::new()],
        session: s2.clone(),
    };
    assert_eq!(
        s.sign_in(&stale, outbox(vec![session_event(&s2)]), T0 + 1)
            .await,
        Err(StoreError::Conflict)
    );
    assert!(s.session_by_hash(&s2.hash).await.unwrap().is_none());
    assert_eq!(
        s.last_seq().await.unwrap(),
        seq,
        "no event from a lost race"
    );
    let reader = idp_binding(&ana, "reader", "acme/internal");
    s.sign_in(
        &SignInWrite {
            user: SignInUser::Existing(ana.id),
            add: vec![reader.clone()],
            remove: vec![admin.id],
            session: s2.clone(),
        },
        outbox(vec![session_event(&s2)]),
        T0 + 2,
    )
    .await
    .unwrap();
    assert_eq!(s.role_bindings(ana.id).await.unwrap(), vec![reader]);
    assert_eq!(
        s.user(ana.id).await.unwrap().unwrap().last_login_at,
        Some(T0 + 2)
    );

    // Linking needs a local user without a link.
    let mut bo = user("bo");
    bo.idp_issuer = None;
    bo.idp_subject = None;
    s.insert_user(&bo, Outbox::new(), T0).await.unwrap();
    let link = |id| SignInWrite {
        user: SignInUser::Link {
            id,
            issuer: "https://idp.test".to_owned(),
            subject: "sub-bo".to_owned(),
        },
        add: vec![],
        remove: vec![],
        session: session(&bo, &RowId::new().to_string()),
    };
    s.sign_in(&link(bo.id), Outbox::new(), T0 + 3)
        .await
        .unwrap();
    let linked = s.user(bo.id).await.unwrap().unwrap();
    assert_eq!(linked.idp_subject.as_deref(), Some("sub-bo"));
    assert_eq!(linked.revision, 2);
    assert_eq!(
        s.sign_in(&link(bo.id), Outbox::new(), T0 + 4).await,
        Err(StoreError::Conflict),
        "already linked"
    );
    // A second user with a taken login is a lost race too.
    let dup = SignInWrite {
        user: SignInUser::Create(User {
            id: RowId::new(),
            idp_subject: Some("sub-other".to_owned()),
            ..user("ana")
        }),
        add: vec![],
        remove: vec![],
        session: session(&ana, &"3".repeat(64)),
    };
    assert_eq!(
        s.sign_in(&dup, Outbox::new(), T0).await,
        Err(StoreError::Conflict)
    );

    // Sessions end once.
    let mut ob = Outbox::new();
    ob.event(event("session.ended", s1.id));
    assert!(s.end_session(s1.id, ob, T0 + 5).await.unwrap());
    let mut ob = Outbox::new();
    ob.event(event("session.ended", s1.id));
    let seq = s.last_seq().await.unwrap();
    assert!(!s.end_session(s1.id, ob, T0 + 6).await.unwrap());
    assert_eq!(s.last_seq().await.unwrap(), seq);
    assert_eq!(
        s.session_by_hash(&s1.hash).await.unwrap().unwrap().ended_at,
        Some(T0 + 5)
    );
    // Ended long ago: swept; live: kept.
    s.sweep_sign_ins(T0, T0 + 10).await.unwrap();
    assert!(s.session_by_hash(&s1.hash).await.unwrap().is_none());
    assert!(s.session_by_hash(&s2.hash).await.unwrap().is_some());
}

pub async fn pending_sign_ins_are_single_use_and_expire<S: Store>(s: &S) {
    let login = |state: &str, expires_at| OidcLogin {
        state_hash: state.to_owned(),
        created_at: T0,
        expires_at,
        nonce_hash: "n".repeat(64),
        code_verifier: "v".repeat(43),
        return_to: Some("/ui/".to_owned()),
    };
    let a = login(&"a".repeat(64), T0 + 600_000);
    s.insert_oidc_login(&a).await.unwrap();
    assert_eq!(
        s.take_oidc_login(&a.state_hash, T0).await.unwrap(),
        Some(a.clone())
    );
    assert_eq!(
        s.take_oidc_login(&a.state_hash, T0).await.unwrap(),
        None,
        "single use"
    );
    let b = login(&"b".repeat(64), T0 + 10);
    s.insert_oidc_login(&b).await.unwrap();
    assert_eq!(
        s.take_oidc_login(&b.state_hash, T0 + 10).await.unwrap(),
        None,
        "expired"
    );
    let c = login(&"c".repeat(64), T0 + 10);
    s.insert_oidc_login(&c).await.unwrap();
    // Pending = unexpired, swept or not (story 2.2 review F10).
    let d = login(&"d".repeat(64), T0 + 600_000);
    s.insert_oidc_login(&d).await.unwrap();
    assert_eq!(s.pending_oidc_logins(T0).await.unwrap(), 2);
    assert_eq!(s.pending_oidc_logins(T0 + 10).await.unwrap(), 1);
    s.sweep_sign_ins(T0 + 10, T0).await.unwrap();
    assert_eq!(
        s.take_oidc_login(&c.state_hash, T0).await.unwrap(),
        None,
        "swept"
    );
}

fn row(
    at: i64,
    who: Option<&str>,
    (org, repo): (&Organisation, &Repository),
    d: u8,
) -> DownloadRow {
    DownloadRow {
        id: RowId::new(),
        at,
        principal: match who {
            Some(u) => Principal::user(u, Some("tok-1")),
            None => Principal::anonymous(),
        },
        org_id: org.id,
        repo_id: repo.id,
        served_repo_id: repo.id,
        view: None,
        digest: Some(digest(d)),
        path: "files/pkg/1.0/pkg-1.0.tar.gz".to_owned(),
        decision_id: Some(DecisionId::new()),
        client: "pip/25.0".to_owned(),
        source_ip: "127.0.0.1".to_owned(),
        ranged: false,
    }
}

pub async fn download_rows_and_aggregates<S: Store>(s: &S) {
    let (o, r) = org_and_repo(s, "internal").await;
    let (_, p) = org_and_repo(s, "public").await;
    let rows = [
        row(T0, Some("ana"), (&o, &r), 1),
        row(T0 + 1, Some("bo"), (&o, &p), 1),
        row(T0 + 2, Some("ana"), (&o, &r), 2),
        row(T0 + 2, None, (&o, &p), 1),
    ];
    s.insert_downloads(&rows[..2]).await.unwrap();
    s.insert_downloads(&rows[2..]).await.unwrap();
    let ids = |v: Vec<DownloadRow>| v.into_iter().map(|d| d.id).collect::<Vec<_>>();
    let by_digest = DownloadFilter {
        digest: Some(digest(1)),
        ..DownloadFilter::default()
    };
    let found = s.search_downloads(&by_digest, None, 10).await.unwrap();
    assert_eq!(found[0], rows[0], "rows come back as written");
    assert_eq!(ids(found), vec![rows[0].id, rows[1].id, rows[3].id]);
    let ana = DownloadFilter {
        principal_id: Some("ana".to_owned()),
        ..DownloadFilter::default()
    };
    assert_eq!(
        ids(s.search_downloads(&ana, None, 10).await.unwrap()),
        vec![rows[0].id, rows[2].id]
    );
    let in_repo = DownloadFilter {
        repo_id: Some(p.id),
        from: Some(T0 + 1),
        to: Some(T0 + 2),
        ..DownloadFilter::default()
    };
    assert_eq!(
        ids(s.search_downloads(&in_repo, None, 10).await.unwrap()),
        vec![rows[1].id]
    );
    // Paging by (at, id), whatever the ids' text order.
    let all = s
        .search_downloads(&DownloadFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(all.len(), 4);
    let mut paged = Vec::new();
    let mut after = None;
    loop {
        let page = s
            .search_downloads(&DownloadFilter::default(), after, 1)
            .await
            .unwrap();
        let Some(last) = page.last() else { break };
        after = Some((last.at, last.id));
        paged.extend(page);
    }
    assert_eq!(paged, all);
    assert_eq!(all[0].principal.kind, PrincipalKind::User);
    assert_eq!(all[3].principal.kind, PrincipalKind::Anonymous);

    let agg = |day: &str, d: u8, n| DownloadAgg {
        day: day.to_owned(),
        repo_id: p.id,
        digest: digest(d),
        decision_id: None,
        count: n,
    };
    s.add_download_counts(&[agg("2027-01-15", 1, 2), agg("2027-01-16", 1, 1)])
        .await
        .unwrap();
    s.add_download_counts(&[agg("2027-01-15", 1, 1), agg("2027-01-15", 2, 5)])
        .await
        .unwrap();
    let counts = s.search_download_counts(&by_digest).await.unwrap();
    assert_eq!(
        counts,
        vec![agg("2027-01-15", 1, 3), agg("2027-01-16", 1, 1)]
    );
    let by_org = DownloadFilter {
        org_id: Some(o.id),
        ..DownloadFilter::default()
    };
    assert_eq!(s.search_download_counts(&by_org).await.unwrap().len(), 3);
    assert!(s.search_download_counts(&ana).await.unwrap().is_empty());
    let day = DownloadFilter {
        from: registry_types::time::parse_utc_date("2027-01-16"),
        ..by_digest.clone()
    };
    assert_eq!(
        s.search_download_counts(&day).await.unwrap(),
        vec![agg("2027-01-16", 1, 1)]
    );
}

pub async fn audit_search_filters_the_event_log<S: Store>(s: &S) {
    let (o, r) = org_and_repo(s, "internal").await;
    let alice = Principal::user("alice", Some("tok-a"));
    let mut ob = Outbox::new();
    let mut e1 = NewEvent::new("repository.updated", &alice, "repository", r.id, json!({}));
    e1.org_id = Some(o.id);
    e1.repo_id = Some(r.id);
    ob.event(e1);
    let mut e2 = NewEvent::new("decision.quarantined", &alice, "decision", "d1", json!({}));
    e2.digest = Some(digest(7));
    e2.repo_id = Some(r.id);
    ob.event(e2);
    ob.event(NewEvent::new(
        "token.issued",
        &Principal::bootstrap_admin(),
        "token",
        "t1",
        json!({}),
    ));
    let seqs = s.write_outbox(ob, T0 + 100).await.unwrap();
    let mut ob = Outbox::new();
    ob.event(NewEvent::new(
        "token.revoked",
        &Principal::bootstrap_admin(),
        "token",
        "t1",
        json!({}),
    ));
    let later = s.write_outbox(ob, T0 + 200).await.unwrap();
    let find = |f: AuditFilter| async move {
        s.search_events(&f, 0, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.seq)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        find(AuditFilter {
            principal_kind: Some("user".into()),
            principal_id: Some("alice".into()),
            ..AuditFilter::default()
        })
        .await,
        seqs[..2]
    );
    assert_eq!(
        find(AuditFilter {
            token_id: Some("tok-a".into()),
            ..AuditFilter::default()
        })
        .await,
        seqs[..2]
    );
    assert_eq!(
        find(AuditFilter {
            subject_kind: Some("token".into()),
            subject_id: Some("t1".into()),
            ..AuditFilter::default()
        })
        .await,
        vec![seqs[2], later[0]]
    );
    assert_eq!(
        find(AuditFilter {
            type_prefix: Some("token.".into()),
            ..AuditFilter::default()
        })
        .await,
        vec![seqs[2], later[0]]
    );
    assert_eq!(
        find(AuditFilter {
            event_type: Some("token.revoked".into()),
            ..AuditFilter::default()
        })
        .await,
        later
    );
    assert_eq!(
        find(AuditFilter {
            org_id: Some(o.id),
            ..AuditFilter::default()
        })
        .await,
        seqs[..1]
    );
    assert_eq!(
        find(AuditFilter {
            repo_id: Some(r.id),
            digest: Some(digest(7)),
            ..AuditFilter::default()
        })
        .await,
        seqs[1..2]
    );
    assert_eq!(
        find(AuditFilter {
            from: Some(T0 + 150),
            to: Some(T0 + 201),
            ..AuditFilter::default()
        })
        .await,
        later
    );
    assert_eq!(
        find(AuditFilter {
            to: Some(T0 + 150),
            type_prefix: Some("token.".into()),
            ..AuditFilter::default()
        })
        .await,
        vec![seqs[2]]
    );
    // The cursor and the limit.
    let page = s
        .search_events(&AuditFilter::default(), seqs[0], 2)
        .await
        .unwrap();
    assert_eq!(
        page.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![seqs[1], seqs[2]]
    );
}
