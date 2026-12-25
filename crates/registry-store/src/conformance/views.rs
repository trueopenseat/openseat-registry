//! Virtual members, memberships at a past `seq`, the view cache and the
//! close of UTC days (story 1.3; AD-17, AD-37, AD-39, AD-40, AD-45).

use super::*;
use crate::repo::StoreError;
use registry_types::id::{MembershipId, RowId};
use registry_types::time::{DAY_MS, utc_date, utc_midnight};

/// A virtual's members keep their order, are replaced with its row in one
/// transaction, a stale revision changes neither, and members know which
/// virtuals list them.
pub async fn virtual_members<S: Store>(s: &S) {
    let (o, a) = org_and_repo(s, "a").await;
    let b = repo(&o, "b");
    s.insert_repository(&b, Outbox::new(), T0).await.unwrap();
    let mut v = repo(&o, "v");
    v.kind = RepoKind::Virtual;
    let mut ob = Outbox::new();
    ob.event(event("repository.created", v.id));
    s.insert_virtual(&v, &[b.id, a.id], ob, T0).await.unwrap();
    assert_eq!(s.virtual_members(v.id).await.unwrap(), vec![b.id, a.id]);
    assert_eq!(s.virtuals_with_member(a.id).await.unwrap(), vec![v.id]);
    assert_eq!(s.virtuals_with_member(v.id).await.unwrap(), vec![]);
    assert_eq!(s.last_seq().await.unwrap(), 1, "outbox committed with it");

    let mut next = s.repository(v.id).await.unwrap().unwrap();
    next.config = serde_json::json!({ "members": ["a"] });
    let stored = s
        .update_virtual(&next, &[a.id], Outbox::new(), T0 + 1)
        .await
        .unwrap();
    assert_eq!(stored.revision, 2);
    assert_eq!(s.virtual_members(v.id).await.unwrap(), vec![a.id]);
    assert_eq!(s.virtuals_with_member(b.id).await.unwrap(), vec![]);

    // A stale revision, or the same member twice, changes nothing.
    assert_eq!(
        s.update_virtual(&next, &[b.id], Outbox::new(), T0 + 2)
            .await
            .unwrap_err(),
        StoreError::Conflict
    );
    let mut cur = s.repository(v.id).await.unwrap().unwrap();
    cur.config = serde_json::json!({ "members": ["a", "a"] });
    assert!(
        s.update_virtual(&cur, &[a.id, a.id], Outbox::new(), T0 + 2)
            .await
            .is_err()
    );
    assert_eq!(s.virtual_members(v.id).await.unwrap(), vec![a.id]);
    assert_eq!(s.repository(v.id).await.unwrap().unwrap().revision, 2);
}

/// A dated view sees exactly the memberships open at its `seq`: later
/// additions are absent, a later close (quarantine) still shows, and a yank
/// shows from its own seq on (AD-17, AD-29).
pub async fn memberships_at_a_seq<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "hist").await;
    let one = publish(s, &r, "pkg", "1.0", digest(1)).await;
    let s1 = s.last_seq().await.unwrap();
    let two = publish(s, &r, "pkg", "2.0", digest(2)).await;
    publish(s, &r, "other", "1.0", digest(3)).await;
    let s2 = s.last_seq().await.unwrap();

    // Yank 1.0 (close + reopen) and quarantine 2.0 (close).
    let mut ob = Outbox::new();
    ob.event(event("decision.yanked", one.id));
    let close = ob.event(event("membership.removed", one.id));
    let open = ob.event(event("membership.added", one.id));
    ob.event(event("decision.quarantined", two.id));
    let gone = ob.event(event("membership.removed", two.id));
    s.transition(
        &[
            TransitionWrite {
                decision_id: one.id,
                from: DecisionState::Published,
                to: DecisionState::Yanked,
                reason: None,
                expected_revision: None,
                membership: MembershipOp::Reopen {
                    close_event: close,
                    id: MembershipId::new(),
                    open_event: open,
                    yanked: true,
                },
                extra: Default::default(),
            },
            step(
                &two,
                DecisionState::Published,
                DecisionState::Quarantined,
                MembershipOp::Close { event: gone },
            ),
        ],
        ob,
        T0 + 1,
    )
    .await
    .unwrap();
    let s3 = s.last_seq().await.unwrap();

    // Story 6.4 follow-up review (R1): the yank kept the file's place in its
    // key, now and as of any seq; `added_seq` is the new row's.
    let before = s.member_files_at(r.id, "pkg", s1).await.unwrap()[0]
        .membership
        .clone();
    let after = s.member_files_at(r.id, "pkg", s3).await.unwrap()[0]
        .membership
        .clone();
    assert_eq!(before.key_seq, before.added_seq);
    assert_eq!(after.key_seq, before.added_seq);
    assert!(after.added_seq > before.added_seq);

    let names = |v: Vec<MemberFile>| -> Vec<(String, bool)> {
        v.into_iter()
            .map(|f| (f.membership.version, f.membership.yanked))
            .collect()
    };
    assert_eq!(s.member_files_at(r.id, "pkg", 0).await.unwrap(), vec![]);
    assert_eq!(
        names(s.member_files_at(r.id, "pkg", s1).await.unwrap()),
        vec![("1.0".to_owned(), false)]
    );
    assert_eq!(
        names(s.member_files_at(r.id, "pkg", s2).await.unwrap()),
        vec![("1.0".to_owned(), false), ("2.0".to_owned(), false)]
    );
    assert_eq!(
        names(s.member_files_at(r.id, "pkg", s3).await.unwrap()),
        vec![("1.0".to_owned(), true)]
    );
    assert_eq!(
        s.packages_at(r.id, s1, None, 10).await.unwrap(),
        vec![("pkg".to_owned(), 1)]
    );
    assert_eq!(
        s.packages_at(r.id, s2, None, 10).await.unwrap(),
        vec![("other".to_owned(), 1), ("pkg".to_owned(), 2)]
    );
    assert_eq!(
        s.packages_at(r.id, s2, Some("other"), 10).await.unwrap(),
        vec![("pkg".to_owned(), 2)]
    );
    let at = |seq| s.member_file_at(r.id, "pkg", "2.0", "pkg-2.0.tar.gz", seq);
    assert!(at(s1).await.unwrap().is_none());
    let f = at(s2).await.unwrap().unwrap();
    assert_eq!((f.digest, f.membership.decision_id), (digest(2), two.id));
    assert!(at(s3).await.unwrap().is_none(), "closed by the quarantine");
    let y = s
        .member_file_at(r.id, "pkg", "1.0", "pkg-1.0.tar.gz", s3)
        .await
        .unwrap()
        .unwrap();
    assert!(y.membership.yanked);

    // Claims (F2): a quarantined file keeps its name claimed, now and at
    // any seq from its first membership on; a name never added is not.
    let solo = publish(s, &r, "solo", "1.0", digest(9)).await;
    let s4 = s.last_seq().await.unwrap();
    let mut ob = Outbox::new();
    let gone = ob.event(event("membership.removed", solo.id));
    s.transition(
        &[step(
            &solo,
            DecisionState::Published,
            DecisionState::Quarantined,
            MembershipOp::Close { event: gone },
        )],
        ob,
        T0 + 2,
    )
    .await
    .unwrap();
    let s5 = s.last_seq().await.unwrap();
    assert_eq!(
        s.packages_at(r.id, s5, Some("pkg"), 10).await.unwrap(),
        vec![]
    );
    for (p, at, want) in [
        ("solo", None, true),
        ("solo", Some(s5), true),
        ("solo", Some(s4), true),
        ("solo", Some(s3), false),
        ("pkg", Some(0), false),
        ("pkg", Some(s1), true),
        ("none", None, false),
    ] {
        assert_eq!(
            s.claims_package(r.id, p, at).await.unwrap(),
            want,
            "{p} at {at:?}"
        );
    }
    assert_eq!(
        s.claimed_packages(r.id, None, None, 10).await.unwrap(),
        vec!["other", "pkg", "solo"]
    );
    assert_eq!(
        s.claimed_packages(r.id, Some(s1), Some("other"), 10)
            .await
            .unwrap(),
        vec!["pkg"]
    );
}

/// A view doc is stored once per key: a key names fixed content.
pub async fn view_cache<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "views").await;
    let doc = |d: Digest| ViewDoc {
        id: RowId::new(),
        repo_id: r.id,
        view_key: "d:2027-01-15".to_owned(),
        doc_key: "simple/".to_owned(),
        variant: "default".to_owned(),
        digest: d,
        media_type: "application/json".to_owned(),
        created_at: T0,
        last_used_at: T0,
    };
    let blob = |d: Digest| Blob {
        digest: d,
        size: 2,
        created_at: T0,
    };
    assert_eq!(
        s.view_doc(r.id, "d:2027-01-15", "simple/", "default")
            .await
            .unwrap(),
        None
    );
    s.put_view_doc(&doc(digest(5)), &blob(digest(5)))
        .await
        .unwrap();
    s.put_view_doc(&doc(digest(6)), &blob(digest(6)))
        .await
        .unwrap();
    let got = s
        .view_doc(r.id, "d:2027-01-15", "simple/", "default")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.digest, digest(5), "the first stays");
    assert!(s.blob(digest(5)).await.unwrap().is_some());
    assert_eq!(
        s.view_doc(r.id, "d:2027-01-16", "simple/", "default")
            .await
            .unwrap(),
        None
    );

    // Hits and eviction (review F5): a touch moves last_used_at forward
    // only; eviction removes live (`v:`) docs unused before the cutoff,
    // oldest first and at most `limit`, and keeps dated ones.
    for (key, used) in [
        ("v:old", T0),
        ("v:older", T0 - 10),
        ("v:hot", T0),
        ("d:2027-01-14", T0 - 20),
        // Of an import's render that never ended: no import names it.
        ("i:gone:7.5:t", T0 - 30),
    ] {
        let mut d = doc(digest(7));
        d.view_key = key.to_owned();
        d.last_used_at = used;
        s.put_view_doc(&d, &blob(digest(7))).await.unwrap();
    }
    let key_of = |key: &'static str| s.view_doc(r.id, key, "simple/", "default");
    let hot = key_of("v:hot").await.unwrap().unwrap();
    s.touch_view_doc(hot.id, T0 + 100).await.unwrap();
    s.touch_view_doc(hot.id, T0 + 50).await.unwrap();
    assert_eq!(
        key_of("v:hot").await.unwrap().unwrap().last_used_at,
        T0 + 100
    );
    assert_eq!(s.evict_view_docs(T0 + 1, 1).await.unwrap(), 1);
    assert_eq!(key_of("i:gone:7.5:t").await.unwrap(), None);
    assert_eq!(s.evict_view_docs(T0 + 1, 1).await.unwrap(), 1);
    assert_eq!(key_of("v:older").await.unwrap(), None, "oldest first");
    assert!(key_of("v:old").await.unwrap().is_some());
    assert_eq!(s.evict_view_docs(T0 + 1, 100).await.unwrap(), 1);
    let left: Vec<String> = s
        .list_view_docs(r.id)
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.view_key)
        .collect();
    assert_eq!(left, ["d:2027-01-14", "d:2027-01-15", "v:hot"]);
    assert_eq!(s.evict_view_docs(T0 + 1, 100).await.unwrap(), 0);
    assert!(s.blob(digest(7)).await.unwrap().is_some(), "blobs stay");
}

/// A day closes once, with `last_seq` the highest event before its next
/// midnight, appending `snapshot.closed`; again it changes nothing; a stale
/// fencing number writes nothing (AD-39, AD-40).
pub async fn days_close_once_and_exactly<S: Store>(s: &S) {
    let day = utc_date(T0);
    let midnight = utc_midnight(T0) + DAY_MS;
    assert_eq!(s.first_event_at().await.unwrap(), None);
    for at in [T0, midnight - 1] {
        s.write_outbox(outbox(vec![event("repository.created", "x")]), at)
            .await
            .unwrap();
    }
    let before = s.last_seq().await.unwrap();
    s.write_outbox(outbox(vec![event("repository.created", "y")]), midnight)
        .await
        .unwrap();
    assert_eq!(s.first_event_at().await.unwrap(), Some(T0));
    let now = midnight + 3_600_000;
    let lease = s
        .acquire_lease("scheduler", "h1", 60_000, now)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        s.close_snapshot_day(&day, midnight, "scheduler", lease.fencing + 1, now)
            .await
            .unwrap_err(),
        StoreError::FencedOut
    );
    assert_eq!(s.snapshot_day(&day).await.unwrap(), None);

    let closed = s
        .close_snapshot_day(&day, midnight, "scheduler", lease.fencing, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(closed.last_seq, before);
    assert_eq!((closed.closed_at, closed.fencing), (now, lease.fencing));
    // The renders of its views are queued with it, once.
    let renders = || async {
        let jobs = s.list_jobs(None, Some("index.render"), None, 10).await;
        let jobs = jobs.unwrap().into_iter();
        jobs.map(|j| j.idempotency_key).collect::<Vec<_>>()
    };
    assert_eq!(renders().await, [format!("render:@{day}")]);
    let ev = s.events_after(0, 100, None, None).await.unwrap();
    let last = ev.last().unwrap();
    assert_eq!(last.event_type, "snapshot.closed");
    assert_eq!(last.payload["last_seq"], before);
    assert_eq!(last.payload["date"], day.as_str());
    assert!(last.at >= midnight);
    let seq = s.last_seq().await.unwrap();

    assert_eq!(
        s.close_snapshot_day(&day, midnight, "scheduler", lease.fencing, now + 1)
            .await
            .unwrap(),
        None
    );
    assert_eq!(renders().await.len(), 1);
    assert_eq!(s.last_seq().await.unwrap(), seq, "no second event");
    assert_eq!(s.snapshot_day(&day).await.unwrap(), Some(closed.clone()));
    assert_eq!(s.last_snapshot_day().await.unwrap(), Some(closed.clone()));
    assert_eq!(
        s.list_snapshot_days(Some(&day), Some(&day), 10)
            .await
            .unwrap(),
        vec![closed.clone()]
    );
    assert_eq!(
        s.list_snapshot_days(None, Some("2000-01-01"), 10)
            .await
            .unwrap(),
        vec![]
    );
    // Open bounds list the day under any database collation.
    for (from, to) in [
        (None, None),
        (Some(day.as_str()), None),
        (None, Some(day.as_str())),
    ] {
        assert_eq!(
            s.list_snapshot_days(from, to, 10).await.unwrap(),
            vec![closed.clone()],
            "from {from:?} to {to:?}"
        );
    }
    // An expired lease is fenced out too.
    assert_eq!(
        s.close_snapshot_day(
            "2027-01-16",
            midnight + DAY_MS,
            "scheduler",
            lease.fencing,
            now + 120_000
        )
        .await
        .unwrap_err(),
        StoreError::FencedOut
    );
}

/// Spine AD-12 inside the write transaction (review F3): a public virtual
/// over a private member is refused by the store itself, whichever save
/// comes second, and nothing is written.
pub async fn a_public_virtual_lists_no_private_member<S: Store>(s: &S) {
    let (o, a) = org_and_repo(s, "pa").await;
    let mut hidden = repo(&o, "hidden");
    hidden.visibility = Visibility::Private;
    s.insert_repository(&hidden, Outbox::new(), T0)
        .await
        .unwrap();
    let mut v = repo(&o, "pv");
    v.kind = RepoKind::Virtual;
    let refused =
        |member: &str, virtual_repo: Option<&str>| StoreError::PrivateMemberInPublicVirtual {
            member: member.to_owned(),
            virtual_repo: virtual_repo.map(str::to_owned),
        };
    let seq = s.last_seq().await.unwrap();
    let mut ob = Outbox::new();
    ob.event(event("repository.created", v.id));
    assert_eq!(
        s.insert_virtual(&v, &[a.id, hidden.id], ob, T0)
            .await
            .unwrap_err(),
        refused("hidden", None)
    );
    assert_eq!(s.repository(v.id).await.unwrap(), None);
    assert_eq!(s.last_seq().await.unwrap(), seq, "no event");
    let e = registry_types::Error::from(refused("hidden", Some("pv")));
    assert_eq!(
        e.code,
        registry_types::RegistryCode::RepoPrivateMemberInPublicVirtual
    );
    assert_eq!(
        e.detail.unwrap(),
        serde_json::json!({ "member": "hidden", "virtual": "pv" })
    );

    s.insert_virtual(&v, &[a.id], Outbox::new(), T0)
        .await
        .unwrap();
    let mut next = s.repository(v.id).await.unwrap().unwrap();
    assert_eq!(
        s.update_virtual(&next, &[a.id, hidden.id], Outbox::new(), T0 + 1)
            .await
            .unwrap_err(),
        refused("hidden", None)
    );
    assert_eq!(s.virtual_members(v.id).await.unwrap(), vec![a.id]);
    // A private virtual may list it.
    next.visibility = Visibility::Private;
    s.update_virtual(&next, &[a.id, hidden.id], Outbox::new(), T0 + 1)
        .await
        .unwrap();
    // The member side: a member turning private while a public virtual
    // lists it.
    let mut pub_v = repo(&o, "pub");
    pub_v.kind = RepoKind::Virtual;
    s.insert_virtual(&pub_v, &[a.id], Outbox::new(), T0)
        .await
        .unwrap();
    let mut private_a = s.repository(a.id).await.unwrap().unwrap();
    private_a.visibility = Visibility::Private;
    assert_eq!(
        s.update_repository(&private_a, Outbox::new(), T0 + 2)
            .await
            .unwrap_err(),
        refused("pa", Some("pub"))
    );
    assert_eq!(
        s.repository(a.id).await.unwrap().unwrap().visibility,
        Visibility::Public
    );
}

/// A virtual's configuration is recorded by `seq` with each save of it or
/// of a member (review F4), and read back as of any `seq`.
pub async fn virtual_config_history<S: Store>(s: &S) {
    let (o, a) = org_and_repo(s, "ha").await;
    let b = repo(&o, "hb");
    s.insert_repository(&b, Outbox::new(), T0).await.unwrap();
    let mut v = repo(&o, "hv");
    v.kind = RepoKind::Virtual;
    v.config = serde_json::json!({ "members": ["hb", "ha"], "allowlist": ["p*"] });
    let mut ob = Outbox::new();
    ob.event(event("repository.created", v.id));
    let created = s.insert_virtual(&v, &[b.id, a.id], ob, T0).await.unwrap()[0];
    assert_eq!(s.virtual_config_at(v.id, created - 1).await.unwrap(), None);
    let at = |seq| s.virtual_config_at(v.id, seq);
    let first = at(created).await.unwrap().unwrap();
    assert_eq!(first.seq, created);
    assert_eq!(first.config, v.config);
    assert_eq!(
        first.members,
        vec![(b.id, serde_json::json!({})), (a.id, serde_json::json!({}))]
    );

    let mut next = s.repository(v.id).await.unwrap().unwrap();
    next.config = serde_json::json!({ "members": ["ha"] });
    let mut ob = Outbox::new();
    ob.event(event("repository.updated", v.id));
    s.update_virtual(&next, &[a.id], ob, T0 + 1).await.unwrap();
    let edited = s.last_seq().await.unwrap();
    let mut member = s.repository(a.id).await.unwrap().unwrap();
    member.config = serde_json::json!({ "allowlist": ["q"] });
    let mut ob = Outbox::new();
    ob.event(event("repository.updated", a.id));
    s.update_repository(&member, ob, T0 + 2).await.unwrap();
    let narrowed = s.last_seq().await.unwrap();

    assert_eq!(
        at(edited - 1).await.unwrap().unwrap(),
        first,
        "still the first"
    );
    let second = at(edited).await.unwrap().unwrap();
    assert_eq!(second.config, next.config);
    assert_eq!(second.members, vec![(a.id, serde_json::json!({}))]);
    let third = at(narrowed + 10).await.unwrap().unwrap();
    assert_eq!(third.seq, narrowed);
    assert_eq!(
        third.members,
        vec![(a.id, serde_json::json!({ "allowlist": ["q"] }))]
    );
}
