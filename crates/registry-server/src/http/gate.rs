//! E03 story 3.3 routes of `/api/v1` that prove what was served
//! (api-v1.openapi.yaml E03 copy; AD-68, AD-69): the digest view, the
//! UJ-4 evidence export, the OKR-4 gate audit and the false-quarantine
//! rate.

use super::api::{ApiResult, decision_json, event_json, invalid, json_response};
use super::audit::{Names, is_installation_admin, line, ndjson, time_param};
use super::trust::exemption_json;
use super::{State, caller, not_found};
use axum::body::Body;
use axum::extract::{Path, Query, State as St};
use axum::http::{HeaderMap, StatusCode};
use registry_auth::{Action, Caller, Target};
use registry_store::{
    Artifact, AuditFilter, Decision, DownloadFilter, DownloadRepo, EventRepo, Exemption,
    LifecycleRepo, OrgRepo, PolicyRepo, Repository, RepositoryRepo, TrustRepo, Verdict,
};
use registry_types::id::{DecisionId, RepoId};
use registry_types::time::{parse_utc_date, rfc3339};
use registry_types::{Digest, Error, Millis};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

fn digest_of(text: &str) -> Result<Digest, Error> {
    text.parse().map_err(|_| not_found("digest"))
}

/// The current decisions of `digest` in repositories the caller
/// administers; none is `404 request.not_found` (no oracle).
async fn administered(
    state: &State,
    c: &Caller,
    names: &mut Names,
    digest: Digest,
) -> Result<Vec<(Decision, Artifact, (String, String))>, Error> {
    if c.is_anonymous() {
        return Err(super::unauthorized());
    }
    let mut out = Vec::new();
    for (d, a) in state.store.current_for_digest(digest).await? {
        if let Some(n) = names.visible(state, c, d.repo_id).await? {
            out.push((d, a, n));
        }
    }
    if out.is_empty() {
        return Err(not_found("digest"));
    }
    Ok(out)
}

/// The exemptions of `digest` in the repositories `held` names.
async fn exemptions_of(
    state: &State,
    digest: Digest,
    held: &[(Decision, Artifact, (String, String))],
) -> Result<Vec<Exemption>, Error> {
    let repos: BTreeSet<String> = held.iter().map(|(d, _, _)| d.repo_id.to_string()).collect();
    Ok(state
        .store
        .exemptions(None, Some(digest), None)
        .await?
        .into_iter()
        .filter(|e| repos.contains(&e.repo_id.to_string()))
        .collect())
}

fn verdict_json(v: &Verdict) -> Value {
    json!({
        "adapter": v.adapter,
        "adapter_version": v.adapter_version,
        "db_epoch": v.db_epoch,
        "status": v.status,
        "verdict": v.verdict,
        "job_id": v.job_id.map(|j| j.to_string()),
        "envelope": v.envelope,
        "at": rfc3339(v.created_at),
    })
}

/// `GET /digests/{digest}`: every current decision of the digest in a
/// repository the caller administers, its verdicts and exemptions.
pub(super) async fn digest_view(
    St(state): St<State>,
    headers: HeaderMap,
    Path(digest): Path<String>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let digest = digest_of(&digest)?;
    let mut names = Names::default();
    let held = administered(&state, &c, &mut names, digest).await?;
    let mut decisions = Vec::new();
    for (d, _, (org, repo)) in &held {
        let mut v = decision_json(&state, d, false).await?;
        v["org"] = json!(org);
        v["repo_name"] = json!(repo);
        decisions.push(v);
    }
    let verdicts: Vec<Value> = state
        .store
        .verdicts_for_digest(digest)
        .await?
        .iter()
        .map(verdict_json)
        .collect();
    let exemptions: Vec<Value> = exemptions_of(&state, digest, &held)
        .await?
        .iter()
        .map(exemption_json)
        .collect();
    Ok(json_response(
        StatusCode::OK,
        json!({
            "digest": digest.to_string(),
            "decisions": decisions,
            "verdicts": verdicts,
            "exemptions": exemptions,
        }),
    ))
}

/// Every event matching `f`, in seq order.
async fn all_events(state: &State, f: &AuditFilter) -> Result<Vec<registry_store::Event>, Error> {
    let mut out = Vec::new();
    let mut after = 0;
    loop {
        let page = state.store.search_events(f, after, 1000).await?;
        let Some(last) = page.last() else {
            return Ok(out);
        };
        after = last.seq;
        out.extend(page);
    }
}

/// `GET /digests/{digest}/evidence` (UJ-4): JSONL, in this order — the
/// digest header with its decisions, its verdicts, every event of the
/// digest and of its decisions (verdicts, transitions, re-evaluations,
/// exemptions) in seq order, the policy revisions they cite, its
/// exemptions, then the download rows and anonymous aggregates. Limited
/// to repositories the caller administers.
pub(super) async fn evidence(
    St(state): St<State>,
    headers: HeaderMap,
    Path(digest): Path<String>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let digest = digest_of(&digest)?;
    let mut names = Names::default();
    let held = administered(&state, &c, &mut names, digest).await?;
    let mut out = Vec::new();
    let mut header = Vec::new();
    for (d, _, (org, repo)) in &held {
        header.push(json!({
            "org": org,
            "repo": repo,
            "decision_id": d.id.to_string(),
            "state": d.state.as_str(),
            "reason": d.reason,
            "policy_revision": d.policy_revision,
            "publish_basis": d.publish_basis,
        }));
    }
    out.extend(line(&json!({
        "kind": "digest",
        "digest": digest.to_string(),
        "decisions": header,
    })));
    for v in state.store.verdicts_for_digest(digest).await? {
        let mut j = verdict_json(&v);
        j["kind"] = json!("verdict");
        out.extend(line(&j));
    }
    // The digest's own events, and every event of its decisions (an
    // admin's transition, a re-evaluation), once each, in seq order.
    let mut events: BTreeMap<i64, registry_store::Event> = BTreeMap::new();
    let by_digest = AuditFilter {
        digest: Some(digest),
        ..AuditFilter::default()
    };
    for e in all_events(&state, &by_digest).await? {
        events.insert(e.seq, e);
    }
    for (d, _, _) in &held {
        let f = AuditFilter {
            subject_kind: Some(registry_types::event::subject::DECISION.to_owned()),
            subject_id: Some(d.id.to_string()),
            ..AuditFilter::default()
        };
        for e in all_events(&state, &f).await? {
            events.insert(e.seq, e);
        }
    }
    let mut revisions: BTreeSet<String> = held
        .iter()
        .map(|(d, _, _)| d.policy_revision.clone())
        .collect();
    for e in events.values() {
        let shown = match e.repo_id {
            Some(r) => names.visible(&state, &c, r).await?.is_some(),
            None => true,
        };
        if !shown {
            continue;
        }
        if let Some(r) = e.payload["policy_revision"].as_str() {
            revisions.insert(r.to_owned());
        }
        out.extend(line(&json!({ "kind": "event", "event": event_json(e) })));
    }
    // The effective sets the decisions were made under: as stored, or the
    // built-in default (never stored), or none known (an E01 revision).
    let default = registry_lifecycle::Effective::of(None, None).set;
    for r in &revisions {
        let normalised = match state.store.policy_revision(r).await? {
            Some(row) => serde_json::from_str::<Value>(&row.normalised).unwrap_or(Value::Null),
            None if r == default.revision() => default.normalised().clone(),
            None => Value::Null,
        };
        out.extend(line(&json!({
            "kind": "policy_revision",
            "revision": r,
            "normalised": normalised,
        })));
    }
    for e in exemptions_of(&state, digest, &held).await? {
        let mut j = exemption_json(&e);
        j["kind"] = json!("exemption");
        out.extend(line(&j));
    }
    let f = DownloadFilter {
        digest: Some(digest),
        ..DownloadFilter::default()
    };
    let mut cursor = None;
    loop {
        let batch = state.store.search_downloads(&f, cursor, 500).await?;
        let Some(last) = batch.last() else { break };
        cursor = Some((last.at, last.id));
        for d in &batch {
            if let Some(v) = names.row_json(&state, &c, d).await? {
                out.extend(line(&v));
            }
        }
    }
    for a in state.store.search_download_counts(&f).await? {
        if let Some(v) = names.agg_json(&state, &c, &a).await? {
            out.extend(line(&v));
        }
    }
    Ok(ndjson(Body::from(out)))
}

/// How a download is backed (AD-69 classes).
const BACKED: &str = "backed";
const EXEMPTED: &str = "exempted";
const DERIVED_BACKED: &str = "derived_backed";
const FAIL_OPEN: &str = "fail_open";
const UNBACKED: &str = "unbacked";

/// The gate audit's reads, cached for one request.
struct Audit<'s> {
    state: &'s State,
    decisions: HashMap<DecisionId, Option<Decision>>,
    artifacts: HashMap<String, Option<Artifact>>,
    verdicts: HashMap<Digest, Vec<Verdict>>,
    exemptions: HashMap<Digest, Vec<Exemption>>,
    revisions: HashMap<String, Vec<String>>,
}

impl<'s> Audit<'s> {
    fn new(state: &'s State) -> Self {
        Self {
            state,
            decisions: HashMap::new(),
            artifacts: HashMap::new(),
            verdicts: HashMap::new(),
            exemptions: HashMap::new(),
            revisions: HashMap::new(),
        }
    }

    async fn decision(&mut self, id: DecisionId) -> Result<Option<Decision>, Error> {
        if let Some(d) = self.decisions.get(&id) {
            return Ok(d.clone());
        }
        let d = self.state.store.decision(id).await?;
        self.decisions.insert(id, d.clone());
        Ok(d)
    }

    async fn artifact(&mut self, d: &Decision) -> Result<Option<Artifact>, Error> {
        let key = d.artifact_id.to_string();
        if let Some(a) = self.artifacts.get(&key) {
            return Ok(a.clone());
        }
        let a = self.state.store.artifact(d.artifact_id).await?;
        self.artifacts.insert(key, a.clone());
        Ok(a)
    }

    async fn verdicts(&mut self, digest: Digest) -> Result<Vec<Verdict>, Error> {
        if let Some(v) = self.verdicts.get(&digest) {
            return Ok(v.clone());
        }
        let v = self.state.store.verdicts_for_digest(digest).await?;
        self.verdicts.insert(digest, v.clone());
        Ok(v)
    }

    async fn exemptions(&mut self, digest: Digest) -> Result<Vec<Exemption>, Error> {
        if let Some(e) = self.exemptions.get(&digest) {
            return Ok(e.clone());
        }
        let e = self
            .state
            .store
            .exemptions(None, Some(digest), None)
            .await?;
        self.exemptions.insert(digest, e.clone());
        Ok(e)
    }

    /// The adapters a policy revision requires by name (`required_adapters`
    /// of its normalised set; none for a built-in revision).
    async fn named(&mut self, revision: &str) -> Result<Vec<String>, Error> {
        if let Some(r) = self.revisions.get(revision) {
            return Ok(r.clone());
        }
        let named: Vec<String> = match self.state.store.policy_revision(revision).await? {
            Some(row) => serde_json::from_str::<Value>(&row.normalised)
                .ok()
                .and_then(|v| v["required_adapters"].as_array().cloned())
                .unwrap_or_default()
                .iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect(),
            None => Vec::new(),
        };
        self.revisions.insert(revision.to_owned(), named.clone());
        Ok(named)
    }

    /// The class of a download of decision `id` at `at`, and the
    /// fail-open reason when it is one (AD-69).
    async fn classify(
        &mut self,
        id: Option<DecisionId>,
        at: Millis,
    ) -> Result<(&'static str, Option<&'static str>), Error> {
        self.classify_at_depth(id, at, 0).await
    }

    /// [`Self::classify`]; a derived artifact is backed through its source
    /// (OQ-21), followed a few links at most.
    async fn classify_at_depth(
        &mut self,
        id: Option<DecisionId>,
        at: Millis,
        depth: u8,
    ) -> Result<(&'static str, Option<&'static str>), Error> {
        let Some(did) = id else {
            return Ok((FAIL_OPEN, Some("serve_then_scan")));
        };
        let Some(d) = self.decision(did).await? else {
            return Ok((UNBACKED, None));
        };
        if d.publish_basis.as_deref() == Some(registry_lifecycle::BASIS_UNSCANNED) {
            return Ok((FAIL_OPEN, Some("allow_unscanned")));
        }
        if let Some(src) = d.derived_from {
            if depth >= 3 {
                return Ok((UNBACKED, None));
            }
            let (class, _) = Box::pin(self.classify_at_depth(Some(src), at, depth + 1)).await?;
            return Ok(if matches!(class, BACKED | EXEMPTED | DERIVED_BACKED) {
                (DERIVED_BACKED, None)
            } else {
                (UNBACKED, None)
            });
        }
        let Some(a) = self.artifact(&d).await? else {
            return Ok((UNBACKED, None));
        };
        let verdicts = self.verdicts(a.digest).await?;
        let mut required: Vec<String> = self
            .state
            .lifecycle()
            .required_for(&a.media_type)
            .iter()
            .map(|s| s.name.clone())
            .collect();
        for n in self.named(&d.policy_revision).await? {
            let covers = self
                .state
                .lifecycle()
                .scanner(&n)
                .is_some_and(|s| s.media_types.contains(&a.media_type));
            if covers && !required.contains(&n) {
                required.push(n);
            }
        }
        let answered = required.iter().all(|r| {
            verdicts
                .iter()
                .any(|v| &v.adapter == r && v.status == "completed" && v.created_at <= at)
        });
        let exempted = self
            .exemptions(a.digest)
            .await?
            .iter()
            .any(|e| e.repo_id == d.repo_id && e.active_at(at));
        let by_exemption = d.publish_basis.as_deref() == Some(registry_lifecycle::BASIS_EXEMPTION);
        Ok(match (answered, by_exemption, exempted) {
            (true, false, _) => (BACKED, None),
            (true, true, true) => (EXEMPTED, None),
            _ => (UNBACKED, None),
        })
    }
}

/// Every repository of the installation.
async fn all_repositories(state: &State) -> Result<Vec<Repository>, Error> {
    let mut out = Vec::new();
    let mut after_org: Option<String> = None;
    loop {
        let orgs = state.store.list_orgs(after_org.as_deref(), 200).await?;
        let Some(last) = orgs.last() else {
            return Ok(out);
        };
        after_org = Some(last.name.clone());
        for o in &orgs {
            let mut after: Option<String> = None;
            loop {
                let page = state
                    .store
                    .list_repositories(o.id, after.as_deref(), 200)
                    .await?;
                let Some(l) = page.last() else { break };
                after = Some(l.name.clone());
                out.extend(page);
            }
        }
    }
}

/// `GET /gate-audit` (OKR-4, AD-69): every logged download and anonymous
/// aggregate in [from, to) classified backed, exempted, derived_backed,
/// fail_open or unbacked from its decision; fail-open repositories listed
/// with their downloads apart. Needs `admin` on `*`.
pub(super) async fn gate_audit(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    c.require(Action::Admin, &Target::Installation)?;
    let from = time_param(&q, "from")?.ok_or_else(|| invalid("from", "required"))?;
    let to = time_param(&q, "to")?.ok_or_else(|| invalid("to", "required"))?;
    let detail = match q.get("detail").map(String::as_str) {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(invalid("detail", "true or false").into()),
    };
    let f = DownloadFilter {
        from: Some(from),
        to: Some(to),
        ..DownloadFilter::default()
    };
    let mut audit = Audit::new(&state);
    let mut by: BTreeMap<&'static str, i64> =
        [BACKED, EXEMPTED, DERIVED_BACKED, FAIL_OPEN, UNBACKED]
            .into_iter()
            .map(|k| (k, 0))
            .collect();
    let mut per_repo: HashMap<RepoId, i64> = HashMap::new();
    let mut open_reasons: HashMap<RepoId, BTreeSet<&'static str>> = HashMap::new();
    let mut listed = Vec::new();
    let mut total = 0_i64;
    let mut cursor = None;
    loop {
        let batch = state.store.search_downloads(&f, cursor, 500).await?;
        let Some(last) = batch.last() else { break };
        cursor = Some((last.at, last.id));
        for d in &batch {
            let (class, why) = audit.classify(d.decision_id, d.at).await?;
            total += 1;
            *by.entry(class).or_default() += 1;
            *per_repo.entry(d.served_repo_id).or_default() += 1;
            if let Some(w) = why {
                open_reasons.entry(d.served_repo_id).or_default().insert(w);
            }
            if detail && matches!(class, FAIL_OPEN | UNBACKED) {
                listed.push(json!({
                    "kind": "download",
                    "class": class,
                    "at": rfc3339(d.at),
                    "repo_id": d.served_repo_id.to_string(),
                    "digest": d.digest.map(|x| x.to_string()),
                    "decision_id": d.decision_id.map(|x| x.to_string()),
                    "path": d.path,
                }));
            }
        }
    }
    for a in state.store.search_download_counts(&f).await? {
        // A day's aggregate is judged at the day's end (lenient: a file
        // published that day counts as backed all day).
        let end = parse_utc_date(&a.day).map_or(to, |day| day + 86_400_000 - 1);
        let (class, why) = audit.classify(a.decision_id, end).await?;
        total += a.count;
        *by.entry(class).or_default() += a.count;
        *per_repo.entry(a.repo_id).or_default() += a.count;
        if let Some(w) = why {
            open_reasons.entry(a.repo_id).or_default().insert(w);
        }
        if detail && matches!(class, FAIL_OPEN | UNBACKED) {
            listed.push(json!({
                "kind": "aggregate",
                "class": class,
                "day": a.day,
                "repo_id": a.repo_id.to_string(),
                "digest": a.digest.to_string(),
                "decision_id": a.decision_id.map(|x| x.to_string()),
                "count": a.count,
            }));
        }
    }
    // Repositories declared fail-open, whether or not they served.
    let mut fail_open = Vec::new();
    let mut names = Names::default();
    for r in all_repositories(&state).await? {
        let s = registry_repo::settings::RepoSettings::parse(r.kind, &r.config).ok();
        let mut reasons: BTreeSet<&'static str> = open_reasons.remove(&r.id).unwrap_or_default();
        if let Some(s) = &s {
            if s.allow_unscanned {
                reasons.insert("allow_unscanned");
            }
            if s.serve_then_scan {
                reasons.insert("serve_then_scan");
            }
        }
        if reasons.is_empty() {
            continue;
        }
        let org = names
            .org(&state, r.org_id)
            .await?
            .map_or_else(String::new, |o| o.name);
        fail_open.push(json!({
            "repo": format!("{org}/{}", r.name),
            "reasons": reasons.into_iter().collect::<Vec<_>>(),
            "downloads": per_repo.get(&r.id).copied().unwrap_or(0),
        }));
    }
    let open = by[FAIL_OPEN];
    let gated = total - open;
    let backed = by[BACKED] + by[EXEMPTED] + by[DERIVED_BACKED];
    #[allow(clippy::cast_precision_loss)]
    let share = if gated == 0 {
        1.0
    } else {
        backed as f64 / gated as f64
    };
    let mut out = json!({
        "from": rfc3339(from),
        "to": rfc3339(to),
        "downloads": total,
        "backed_share": share,
        "by_basis": by,
        "unbacked_downloads": by[UNBACKED],
        "fail_open_repositories": fail_open,
    });
    if detail {
        out["unbacked"] = json!(listed);
    }
    Ok(json_response(StatusCode::OK, out))
}

/// `GET /stats/quarantine` (AD-68): the false-quarantine rate over a
/// window (`<int>d`, default 30d). Needs `admin` on `*`.
pub(super) async fn quarantine_stats(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if !is_installation_admin(&c) {
        c.require(Action::Admin, &Target::Installation)?;
    }
    let window = q.get("window").map_or("30d", String::as_str);
    let days: i64 = window
        .strip_suffix('d')
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse().ok())
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("window", "<int>d"))?;
    let st = state
        .lifecycle()
        .quarantine_stats(days.saturating_mul(86_400_000))
        .await?;
    state.lease.metrics.false_quarantine_rate(st.rate());
    Ok(json_response(
        StatusCode::OK,
        json!({
            "window": window,
            "quarantined": st.quarantined,
            "released_clean": st.released_clean,
            "released_exempted": st.released_exempted,
            "rate": st.rate(),
        }),
    ))
}
