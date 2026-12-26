//! Observations written many packages at a time, and an observed file
//! found by its URL (E09 story 3).

use super::*;
use registry_types::JobState;
use registry_types::id::JobId;
use std::collections::BTreeSet;

const T1: i64 = T0 + 60_000;

fn seen(version: &str, filename: &str) -> ObservedFile {
    ObservedFile {
        version: version.to_owned(),
        filename: filename.to_owned(),
        url: format!("http://upstream.invalid/{filename}"),
        upstream_sha256: None,
        meta: serde_json::Value::Null,
        announced: UpstreamMeta::default(),
    }
}

async fn proxy<S: Store>(s: &S, org: &Organisation, name: &str) -> Repository {
    let mut r = repo(org, name);
    r.kind = RepoKind::Proxy;
    r.observed_from = None;
    s.insert_repository(&r, Outbox::new(), T0).await.unwrap();
    r
}

/// A render of `package`, asked for with `payload`: another one is asked
/// for with another pool, other capabilities and another timeout too.
fn render(repo: &Repository, package: &str, priority: i64, payload: i64) -> NewJob {
    let mut j = new_job(
        "index.render",
        &format!("render:{}:{package}", repo.id),
        priority,
        Dedupe::Rearm,
    );
    j.repo_id = Some(repo.id);
    j.payload = serde_json::json!({ "n": payload, "package": package });
    j.pool = Some(format!("pool-{payload}"));
    j.capabilities_required = (1..payload).map(|n| format!("cap-{n}")).collect();
    j.timeout_ms = 1_000 * payload;
    j
}

/// Everything stored of the repository's observations, but their ids and
/// whose they are.
async fn rows<S: Store>(s: &S, repo: &Repository) -> Vec<UpstreamFile> {
    let mut all = s.all_upstream_files(repo.id).await.unwrap();
    let ids: std::collections::BTreeSet<_> = all.iter().map(|f| f.id).collect();
    assert_eq!(ids.len(), all.len(), "an id each");
    let nil = "00000000-0000-0000-0000-000000000000";
    for f in &mut all {
        f.id = nil.parse().unwrap();
        f.repo_id = nil.parse().unwrap();
    }
    all
}

/// Packages with everything an index can say, text a statement could trip
/// over, and more rows than one statement of either backend takes.
fn many(repo: &Repository) -> Vec<NewUpstream> {
    let mut out = Vec::new();
    for (i, n) in [1, 124, 125, 126, 0, 2_100, 3].into_iter().enumerate() {
        let package = format!("pkg{i}");
        let files = (0..n)
            .map(|v| {
                let mut f = seen(&format!("{v}.0"), &format!("{package}-{v}.0.tar.gz"));
                match v % 4 {
                    0 => {
                        f.upstream_sha256 = Some("ab".repeat(32));
                        f.meta = serde_json::json!({
                            "deps": { "Ünï": "'; DROP TABLE x; --", "q": "a \"b\" \\ $1 ? :c" },
                            "n": [1, null, "\n\t\u{1}"],
                        });
                    }
                    1 => {
                        f.announced = UpstreamMeta {
                            size: Some(i64::MAX),
                            yanked: Some("broken \"build\"".to_owned()),
                            upload_time: Some(T0 - 1_000),
                            prerelease: true,
                            facts_extra: [("requires_python".to_owned(), ">=3.9".to_owned())]
                                .into(),
                        };
                    }
                    2 => f.announced.yanked = Some(String::new()),
                    _ => {}
                }
                f
            })
            .collect();
        let jobs = vec![render(repo, &package, 20, 1)];
        out.push(NewUpstream {
            package,
            files,
            jobs,
        });
    }
    // Listed twice: the last is what is known, as when written in turn.
    let mut twice = seen("0.0", "pkg0-0.0.tar.gz");
    twice.url = "http://upstream.invalid/second".to_owned();
    out[0].files.push(twice);
    out
}

/// Files added to what is known of a package are written as any others; the
/// rest stays as it was. The package is checked, and found when anything of
/// it is known.
pub async fn an_added_observation_removes_nothing<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let r = proxy(s, &o, "proxy").await;
    let add = async |files: &[ObservedFile], at: i64| {
        let mut ob = Outbox::new();
        ob.job(render(&r, "pkg", 20, 1));
        s.observe_upstream_added(r.id, "pkg", files, ob, at)
            .await
            .unwrap()
    };
    assert!(!add(&[], T0).await, "nothing is known of it");
    assert_eq!(
        s.upstream_checked_at(r.id, "pkg").await.unwrap(),
        Some(T0),
        "found or not"
    );
    assert_eq!(s.queue_depth("index.render").await.unwrap(), 1, "outbox");
    let listed = [seen("1", "pkg-1.tar.gz"), seen("2", "pkg-2.tar.gz")];
    s.observe_upstream_listed(r.id, "pkg", &listed, Outbox::new(), T0)
        .await
        .unwrap();
    assert!(add(&[], T1).await, "known, though nothing is added");
    let mut moved = seen("1", "pkg-1.tar.gz");
    moved.url = "http://upstream.invalid/moved".to_owned();
    assert!(add(&[moved.clone(), seen("0", "pkg-0.tar.gz")], T1).await);
    let got: Vec<(String, String, i64, i64)> = s
        .upstream_files(r.id, "pkg")
        .await
        .unwrap()
        .into_iter()
        .map(|f| (f.version, f.url, f.observed_at, f.refreshed_at))
        .collect();
    let row = |f: &ObservedFile, seen: i64, refreshed: i64| {
        (f.version.clone(), f.url.clone(), seen, refreshed)
    };
    assert_eq!(
        got,
        [
            row(&seen("0", "pkg-0.tar.gz"), T1, T1),
            row(&moved, T0, T1),
            row(&listed[1], T0, T0)
        ]
    );
    assert_eq!(s.upstream_checked_at(r.id, "pkg").await.unwrap(), Some(T1));
}

/// Of a package with many files, those the upstream lists no more are gone,
/// and only they: also the one whose name and version two others have.
pub async fn files_no_longer_listed_are_gone<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let (r, other) = (proxy(s, &o, "proxy").await, proxy(s, &o, "other").await);
    let all: Vec<ObservedFile> = (0..1_300)
        .map(|i| seen(&(i % 2).to_string(), &format!("f{}", i / 2)))
        .collect();
    for (repo, package) in [(r.id, "pkg"), (r.id, "beside"), (other.id, "pkg")] {
        s.observe_upstream(repo, package, &all, Outbox::new(), T0)
            .await
            .unwrap();
    }
    let names = async |repo, package: &str| -> BTreeSet<(String, String)> {
        let files = s.upstream_files(repo, package).await.unwrap();
        files.into_iter().map(|f| (f.version, f.filename)).collect()
    };
    for keep in [1_299, 90, 1, 0] {
        let listed = &all[1_300 - keep..];
        s.observe_upstream(r.id, "pkg", listed, Outbox::new(), T1)
            .await
            .unwrap();
        let want = listed
            .iter()
            .map(|f| (f.version.clone(), f.filename.clone()));
        assert_eq!(names(r.id, "pkg").await, want.collect(), "{keep}");
    }
    assert_eq!(names(r.id, "beside").await.len(), 1_300);
    assert_eq!(names(other.id, "pkg").await.len(), 1_300);
}

/// Written together, packages leave what they leave written one by one:
/// their rows, the repository's first observation day, their jobs, and no
/// check of the package itself.
pub async fn bulk_observations_equal_single_ones<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let (one, bulk) = (proxy(s, &o, "one").await, proxy(s, &o, "bulk").await);
    for p in many(&one) {
        let mut ob = Outbox::new();
        for j in p.jobs {
            ob.job(j);
        }
        s.observe_upstream_listed(one.id, &p.package, &p.files, ob, T1)
            .await
            .unwrap();
    }
    let packages = many(&bulk);
    let there = s
        .observe_new_upstream(bulk.id, &packages, T1)
        .await
        .unwrap();
    assert_eq!(there, vec![], "none was observed before");
    let want = rows(s, &one).await;
    assert_eq!(want.len(), 1 + 124 + 125 + 126 + 2_100 + 3);
    let got = rows(s, &bulk).await;
    assert_eq!(got.len(), want.len());
    for (g, w) in got.iter().zip(&want) {
        assert_eq!(g, w);
    }
    let day = Some(registry_types::time::utc_date(T1));
    for r in [&one, &bulk] {
        let r = s.repository(r.id).await.unwrap().unwrap();
        assert_eq!(r.observed_from, day, "{}", r.name);
        assert_eq!(s.upstream_checked_at(r.id, "pkg1").await.unwrap(), None);
    }
    for p in &packages {
        same_job(s, &one, &bulk, &p.package).await;
    }

    // Again, later: nothing is new. What is there comes back, unchanged.
    let there = s
        .observe_new_upstream(bulk.id, &packages, T1 + 5)
        .await
        .unwrap();
    let names: Vec<&str> = there.iter().map(|(n, _)| n.as_str()).collect();
    // `pkg4` lists nothing, so nothing of it is known.
    assert_eq!(names, ["pkg0", "pkg1", "pkg2", "pkg3", "pkg5", "pkg6"]);
    for (name, files) in &there {
        assert_eq!(files, &s.upstream_files(bulk.id, name).await.unwrap());
    }
    assert_eq!(rows(s, &bulk).await, want, "not even refreshed");
    assert_eq!(
        s.observe_new_upstream(bulk.id, &[], T1).await.unwrap(),
        vec![]
    );
}

/// A package observed since its caller looked is left alone, its job not
/// queued, and handed back with its files; the others of the batch are
/// written, and only for the repository asked for.
pub async fn bulk_observations_leave_known_packages_alone<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let (r, other) = (proxy(s, &o, "proxy").await, proxy(s, &o, "other").await);
    s.observe_upstream(r.id, "b", &[seen("0.1", "b-0.1.tar.gz")], Outbox::new(), T0)
        .await
        .unwrap();
    s.observe_upstream(other.id, "a", &[seen("9", "a-9.tar.gz")], Outbox::new(), T0)
        .await
        .unwrap();
    let new: Vec<NewUpstream> = ["a", "b", "c"]
        .iter()
        .map(|p| NewUpstream {
            package: (*p).to_owned(),
            files: vec![seen("1.0", &format!("{p}-1.0.tar.gz"))],
            jobs: vec![render(&r, p, 20, 1)],
        })
        .collect();
    let there = s.observe_new_upstream(r.id, &new, T1).await.unwrap();
    let kept = s.upstream_files(r.id, "b").await.unwrap();
    assert_eq!(there, vec![("b".to_owned(), kept.clone())]);
    assert_eq!((kept.len(), kept[0].version.as_str()), (1, "0.1"));
    for (p, queued) in [("a", true), ("b", false), ("c", true)] {
        let j = s
            .job_by_key("index.render", &format!("render:{}:{p}", r.id))
            .await
            .unwrap();
        assert_eq!(j.is_some(), queued, "{p}");
        assert_eq!(s.upstream_files(r.id, p).await.unwrap().len(), 1, "{p}");
    }
    let theirs = s.all_upstream_files(other.id).await.unwrap();
    assert_eq!(theirs.len(), 1, "another repository's is untouched");
}

async fn job_of<S: Store>(s: &S, repo: &Repository, package: &str) -> Job {
    s.job_by_key("index.render", &format!("render:{}:{package}", repo.id))
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("{}: a job for {package}", repo.name))
}

/// The two repositories' render jobs of `package` differ in nothing but
/// whose they are.
async fn same_job<S: Store>(s: &S, a: &Repository, b: &Repository, package: &str) -> JobState {
    let (a, mut b) = (job_of(s, a, package).await, job_of(s, b, package).await);
    assert_ne!(a.id, b.id);
    b.id = a.id;
    b.repo_id = a.repo_id;
    b.idempotency_key.clone_from(&a.idempotency_key);
    assert_eq!(a, b, "{package}");
    a.state
}

/// Jobs queued with observations written together follow the rules of any
/// other enqueue, whatever state each job is in.
pub async fn bulk_observations_queue_jobs_as_any_change<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let (one, bulk) = (proxy(s, &o, "one").await, proxy(s, &o, "bulk").await);
    // Named by what becomes of each job; `raised`: asked for at a priority
    // above its new one.
    let leased = [
        "leased",
        "raised-leased",
        "waits",
        "raised-waits",
        "due",
        "done",
        "raised-done",
        "forever",
        "dead",
    ];
    let queued = ["queued", "raised-queued"];
    let priority = |p: &str| if p.starts_with("raised") { 60 } else { 20 };
    let first = |names: &[&str]| -> Vec<NewJob> {
        [&one, &bulk]
            .into_iter()
            .flat_map(|r| {
                names.iter().map(|p| {
                    let mut j = render(r, p, priority(p), 1);
                    j.max_attempts = if *p == "dead" { 1 } else { 5 };
                    j
                })
            })
            .collect()
    };
    enqueue(s, first(&leased), T0).await;
    let mut taken = s
        .lease_jobs(&lease_query(&["index.render"], &[], 32), T0 + 1)
        .await
        .unwrap();
    assert_eq!(taken.len(), 2 * leased.len());
    taken.sort_by_key(|j| j.id);
    for j in taken {
        let end = |id: JobId, backoff| s.fail_job(id, j.fencing, "boom", backoff, T0 + 2);
        match j.payload["package"].as_str().unwrap() {
            "leased" | "raised-leased" => {}
            "waits" | "raised-waits" => drop(end(j.id, 3_600_000).await.unwrap()),
            "due" | "dead" => drop(end(j.id, 0).await.unwrap()),
            _ => drop(
                s.complete_job(
                    j.id,
                    j.fencing,
                    &j.idempotency_key,
                    Some(serde_json::json!({ "r": 1 })),
                    Outbox::new(),
                    T0 + 2,
                )
                .await
                .unwrap(),
            ),
        }
    }
    enqueue(s, first(&queued), T0).await;

    let mut names: Vec<&str> = leased.iter().chain(&queued).copied().collect();
    // One with no job yet, one asked for later than now, and one asked for
    // twice. `forever` is not re-armed by a change.
    names.extend(["none", "later", "twice"]);
    let new = |r: &Repository| -> Vec<NewUpstream> {
        names
            .iter()
            .map(|p| {
                let mut jobs = vec![render(r, p, 40, 2)];
                jobs[0].max_attempts = 9;
                match *p {
                    "later" | "raised-done" => jobs[0].not_before = Some(T1 + 500),
                    "twice" => jobs.push(render(r, p, 30, 3)),
                    "forever" => jobs[0].dedupe = Dedupe::Forever,
                    _ => {}
                }
                NewUpstream {
                    package: (*p).to_owned(),
                    files: vec![seen("1", &format!("{p}-1.tar.gz"))],
                    jobs,
                }
            })
            .collect()
    };
    for round in 0..2 {
        for p in new(&one) {
            let mut ob = Outbox::new();
            for j in p.jobs {
                ob.job(j);
            }
            s.observe_upstream_listed(one.id, &p.package, &p.files, ob, T1 + round)
                .await
                .unwrap();
        }
        if round == 1 {
            // Nothing observed, so that the second round is written too.
            s.forget_upstream(bulk.id, Outbox::new(), T1).await.unwrap();
        }
        let there = s
            .observe_new_upstream(bulk.id, &new(&bulk), T1 + round)
            .await
            .unwrap();
        assert_eq!(there, vec![]);
        for p in &names {
            let state = same_job(s, &one, &bulk, p).await;
            let want = match *p {
                "leased" | "raised-leased" => JobState::Leased,
                "waits" | "raised-waits" | "due" => JobState::Failed,
                "forever" => JobState::Done,
                _ => JobState::Queued,
            };
            assert_eq!(state, want, "{p}");
        }
    }
    let rearmed = job_of(s, &bulk, "leased").await;
    assert!(rearmed.rearm, "it runs once more");
    let waited = job_of(s, &bulk, "waits").await;
    assert_eq!(waited.not_before, T1, "it waits out no backoff");
    assert_eq!(waited.payload["n"], 2);
    let done = job_of(s, &bulk, "raised-done").await;
    assert_eq!((done.priority, done.not_before), (40, T1 + 500));
    // Queued again it is the job asked for now; a job not over keeps who
    // may lease it and for how long.
    let who = |j: &Job| (j.pool.clone(), j.capabilities_required.len(), j.timeout_ms);
    assert_eq!(who(&done), (Some("pool-2".to_owned()), 1, 2_000));
    for p in ["leased", "waits", "due", "queued", "forever"] {
        let kept = who(&job_of(s, &bulk, p).await);
        assert_eq!(kept, (Some("pool-1".to_owned()), 0, 1_000), "{p}");
    }
}

/// Two replicas writing one index at once: every package is written by one
/// of them, whole, and handed back to the other.
pub async fn concurrent_bulk_observations_write_each_package_once<S>(s: &S)
where
    S: Store + Send + Sync,
{
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let r = proxy(s, &o, "proxy").await;
    let batch = |b: usize| -> Vec<NewUpstream> {
        (0..40)
            .map(|p| {
                let package = format!("p{b}-{p:02}");
                NewUpstream {
                    files: (0..5)
                        .map(|v| seen(&format!("{v}"), &format!("{package}-{v}.tar.gz")))
                        .collect(),
                    jobs: vec![render(&r, &package, 20, 1)],
                    package,
                }
            })
            .collect()
    };
    let start = std::sync::Arc::new(tokio::sync::Barrier::new(3));
    let mut writers = Vec::new();
    for w in 0..3 {
        let (s, id, start) = (s.clone(), r.id, start.clone());
        let batches: Vec<_> = (0..6).map(batch).collect();
        writers.push(tokio::spawn(async move {
            start.wait().await;
            let mut wrote = 0;
            for b in &batches {
                let there = s.observe_new_upstream(id, b, T1 + w).await.unwrap();
                assert!(there.iter().all(|(_, f)| f.len() == 5), "written whole");
                wrote += b.len() - there.len();
            }
            wrote
        }));
    }
    let mut wrote = 0;
    for w in writers {
        wrote += w.await.unwrap();
    }
    assert_eq!(wrote, 240, "each package by one writer");
    let all = s.all_upstream_files(r.id).await.unwrap();
    assert_eq!(all.len(), 1_200);
    for files in all.chunks(5) {
        assert!(
            files.iter().all(|f| f.package == files[0].package
                && f.observed_at == files[0].observed_at
                && f.refreshed_at == f.observed_at),
            "one writer's: {files:?}"
        );
    }
    assert_eq!(s.queue_depth("index.render").await.unwrap(), 240);
}

/// The observed files of a URL are found by its place beside the index the
/// last sync read, in their repository: every one, up to the number asked
/// for.
pub async fn an_observed_file_is_found_by_its_url<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let (r, other) = (proxy(s, &o, "proxy").await, proxy(s, &o, "other").await);
    const AT: &str = "http://upstream.invalid/pkg/";
    // Longer than Postgres lets an index entry be, and nothing it could
    // compress; and two that differ only past what the index holds.
    let mut n: u64 = 7;
    let long: String = (0..9_000)
        .map(|_| {
            n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            char::from(b'a' + u8::try_from((n >> 33) % 26).unwrap())
        })
        .collect();
    let near = "é".repeat(600);
    let at = |v: &str, path: &str| {
        let mut f = seen(v, &format!("pkg-{v}.tar.gz"));
        f.url = format!("{AT}{path}");
        f
    };
    // The record of a sync that read its index there.
    let record = |url: &str| {
        let mut f = seen("", "");
        f.url = url.to_owned();
        [f]
    };
    let paths = [
        "package/u/t1".to_owned(),
        "shared".to_owned(),
        "shared".to_owned(),
        long.clone(),
        format!("{near}/a"),
        format!("{near}/b"),
    ];
    let files: Vec<_> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| at(&(i + 1).to_string(), p))
        .collect();
    let find = |repo: RepoId, path: &str, most: usize| {
        let path = path.to_owned();
        async move {
            s.upstream_files_by_url(repo, &path, most)
                .await
                .unwrap()
                .into_iter()
                .map(|f| {
                    assert_eq!(f.repo_id, repo);
                    format!("{} {}", f.package, f.version)
                })
                .collect::<Vec<_>>()
        }
    };
    s.observe_upstream(r.id, "pkg", &files, Outbox::new(), T0)
        .await
        .unwrap();
    assert!(find(r.id, "shared", 9).await.is_empty(), "never synced");
    let index = record(&format!("{AT}registries"));
    for repo in [r.id, other.id] {
        s.observe_upstream(repo, "", &index, Outbox::new(), T0)
            .await
            .unwrap();
    }
    s.observe_upstream(other.id, "pkg", &files[..2], Outbox::new(), T0)
        .await
        .unwrap();
    for (i, path) in paths
        .iter()
        .enumerate()
        .filter(|(i, _)| ![1, 2].contains(i))
    {
        assert_eq!(find(r.id, path, 9).await, [format!("pkg {}", i + 1)]);
    }
    for (package, there) in [("pkg", true), ("pk", false), ("none", false)] {
        let any = s.has_upstream_files(r.id, package).await.unwrap();
        assert_eq!(any, there, "{package}");
    }
    // One tree in two versions, then in another package too.
    assert_eq!(find(r.id, "shared", 9).await, ["pkg 2", "pkg 3"]);
    assert_eq!(find(other.id, "shared", 9).await, ["pkg 2"]);
    s.observe_upstream(r.id, "a", &[at("9", "shared")], Outbox::new(), T0)
        .await
        .unwrap();
    assert_eq!(find(r.id, "shared", 9).await, ["a 9", "pkg 2", "pkg 3"]);
    assert_eq!(find(r.id, "shared", 2).await.len(), 2, "any two");
    assert!(find(other.id, &long, 9).await.is_empty());
    for no in [near.as_str(), "", "registries", "ared"] {
        assert!(find(r.id, no, 9).await.is_empty(), "{no}");
    }
    // It follows the observation: moved, then gone; and the index's place.
    s.observe_upstream(r.id, "pkg", &[at("1", "x")], Outbox::new(), T1)
        .await
        .unwrap();
    assert!(find(r.id, &paths[0], 9).await.is_empty());
    assert_eq!(find(r.id, "x", 9).await, ["pkg 1"]);
    let moved = record("http://elsewhere.invalid/registries");
    s.observe_upstream(r.id, "", &moved, Outbox::new(), T1)
        .await
        .unwrap();
    assert!(find(r.id, "x", 9).await.is_empty());
    s.observe_upstream(r.id, "", &index, Outbox::new(), T1)
        .await
        .unwrap();
    s.forget_upstream(r.id, Outbox::new(), T1).await.unwrap();
    assert!(find(r.id, "x", 9).await.is_empty());
}
