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
    // Bounded (story 3.3 review F14): at most `gate_audit.evidence_max_rows`
    // download rows and aggregates, then a last line saying the export is
    // incomplete (streaming is E12 story 2's).
    let max_rows = u64::from(state.config.gate_audit.evidence_max_rows);
    let mut rows = 0_u64;
    let mut truncated = false;
    let mut cursor = None;
    'rows: loop {
        let batch = state.store.search_downloads(&f, cursor, 500).await?;
        let Some(last) = batch.last() else { break };
        cursor = Some((last.at, last.id));
        for d in &batch {
            if let Some(v) = names.row_json(&state, &c, d).await? {
                if rows >= max_rows {
                    truncated = true;
                    break 'rows;
                }
                rows += 1;
                out.extend(line(&v));
            }
        }
    }
    if !truncated {
        for a in state.store.search_download_counts(&f).await? {
            if let Some(v) = names.agg_json(&state, &c, &a).await? {
                if rows >= max_rows {
                    truncated = true;
                    break;
                }
                rows += 1;
                out.extend(line(&v));
            }
        }
    }
    if truncated {
        out.extend(line(&json!({
            "kind": "incomplete",
            "rows": rows,
            "max_rows": max_rows,
        })));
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
    sets: HashMap<String, registry_lifecycle::policy::PolicySet>,
    repos: HashMap<RepoId, Option<Repository>>,
    served: HashMap<DecisionId, Vec<(Millis, Millis)>>,
    committed: HashMap<Digest, HashMap<String, Millis>>,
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
            sets: HashMap::new(),
            repos: HashMap::new(),
            served: HashMap::new(),
            committed: HashMap::new(),
        }
    }

    /// The effective set a decision's revision holds: as stored, or the
    /// built-in default (never stored).
    async fn set(
        &mut self,
        revision: &str,
    ) -> Result<registry_lifecycle::policy::PolicySet, Error> {
        use registry_lifecycle::policy::PolicySet;
        if let Some(s) = self.sets.get(revision) {
            return Ok(s.clone());
        }
        let set = match self.state.store.policy_revision(revision).await? {
            Some(row) => serde_json::from_str::<Value>(&row.normalised)
                .map_or_else(|_| PolicySet::builtin(), |v| PolicySet::from_normalised(&v)),
            None => PolicySet::builtin(),
        };
        self.sets.insert(revision.to_owned(), set.clone());
        Ok(set)
    }

    /// Whether `repo` declares `allow_unscanned`.
    async fn allows_unscanned(&mut self, repo: RepoId) -> Result<bool, Error> {
        if !self.repos.contains_key(&repo) {
            let r = self.state.store.repository(repo).await?;
            self.repos.insert(repo, r);
        }
        Ok(self.repos[&repo].as_ref().is_some_and(|r| {
            registry_repo::settings::RepoSettings::parse(r.kind, &r.config)
                .is_ok_and(|s| s.allow_unscanned)
        }))
    }

    /// When decision `id` was served: the spans `[from, until)` from each
    /// `decision.published` to the `decision.quarantined` or
    /// `decision.rejected` that ended it (a yank keeps it served to pins),
    /// read from its events.
    async fn served(&mut self, id: DecisionId) -> Result<Vec<(Millis, Millis)>, Error> {
        if let Some(s) = self.served.get(&id) {
            return Ok(s.clone());
        }
        let f = AuditFilter {
            subject_kind: Some(registry_types::event::subject::DECISION.to_owned()),
            subject_id: Some(id.to_string()),
            type_prefix: Some("decision.".to_owned()),
            ..AuditFilter::default()
        };
        let mut spans = Vec::new();
        let mut open: Option<Millis> = None;
        for e in all_events(self.state, &f).await? {
            match e.event_type.as_str() {
                registry_types::event::DECISION_PUBLISHED => {
                    open.get_or_insert(e.at);
                }
                registry_types::event::DECISION_QUARANTINED
                | registry_types::event::DECISION_REJECTED => {
                    if let Some(from) = open.take() {
                        spans.push((from, e.at));
                    }
                }
                _ => {}
            }
        }
        if let Some(from) = open {
            spans.push((from, Millis::MAX));
        }
        self.served.insert(id, spans.clone());
        Ok(spans)
    }

    /// When each verdict of `digest` was committed: its `verdict.recorded`
    /// event's time, by verdict id.
    async fn committed(&mut self, digest: Digest) -> Result<HashMap<String, Millis>, Error> {
        if let Some(c) = self.committed.get(&digest) {
            return Ok(c.clone());
        }
        let f = AuditFilter {
            event_type: Some(registry_types::event::VERDICT_RECORDED.to_owned()),
            digest: Some(digest),
            ..AuditFilter::default()
        };
        let c: HashMap<String, Millis> = all_events(self.state, &f)
            .await?
            .into_iter()
            .map(|e| (e.subject_id, e.at))
            .collect();
        self.committed.insert(digest, c.clone());
        Ok(c)
    }

    /// The moments of a day `[start, end]` at which decision `id` was
    /// served and its backing may have changed: the start of each span it
    /// was published in, and each verdict and exemption change within
    /// one (story 3.3 review F10).
    async fn moments(
        &mut self,
        id: DecisionId,
        start: Millis,
        end: Millis,
    ) -> Result<Vec<Millis>, Error> {
        let spans: Vec<(Millis, Millis)> = self
            .served(id)
            .await?
            .into_iter()
            .filter(|(from, until)| *from <= end && *until > start)
            .map(|(from, until)| (from.max(start), until.min(end.saturating_add(1))))
            .collect();
        let mut out: Vec<Millis> = spans.iter().map(|(from, _)| *from).collect();
        let mut changes = Vec::new();
        if let Some(d) = self.decision(id).await?
            && let Some(a) = self.artifact(&d).await?
        {
            for v in self.verdicts(a.digest).await? {
                changes.extend([v.created_at, v.created_at - 1]);
            }
            for e in self.exemptions(a.digest).await? {
                let ended = e.ended_at.unwrap_or(e.expires_at).min(e.expires_at);
                changes.extend([e.created_at, ended - 1]);
            }
        }
        out.extend(changes.into_iter().filter(|t| {
            spans
                .iter()
                .any(|(from, until)| (*from..*until).contains(t))
        }));
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    /// The class of an aggregate of a day `[start, end]` (strict, story
    /// 3.3 review F10): an aggregate carries a day, not a time, so it is
    /// judged by the worst class the decision had at any moment of the
    /// day it was served. A decision never served that day backs none of
    /// it. Hourly aggregates are E12 story 3's.
    async fn classify_day(
        &mut self,
        id: Option<DecisionId>,
        start: Millis,
        end: Millis,
    ) -> Result<(&'static str, Option<&'static str>), Error> {
        let Some(did) = id else {
            return self.classify(None, end).await;
        };
        let rank = |c: &str| {
            [BACKED, EXEMPTED, DERIVED_BACKED, FAIL_OPEN, UNBACKED]
                .iter()
                .position(|x| *x == c)
                .unwrap_or(usize::MAX)
        };
        let mut worst: Option<(&'static str, Option<&'static str>)> = None;
        for t in self.moments(did, start, end).await? {
            let c = self.classify(id, t).await?;
            if worst.is_none_or(|w| rank(c.0) > rank(w.0)) {
                worst = Some(c);
            }
        }
        Ok(worst.unwrap_or((UNBACKED, None)))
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
        let mut v = self.state.store.verdicts_for_digest(digest).await?;
        // A verdict counts from the commit that recorded it (its
        // `verdict.recorded` event), not from when it was built: nothing
        // served saw it earlier, and a verdict that quarantined the
        // decision in that commit was never served on (story 3.3 review
        // F10).
        let committed = self.committed(digest).await?;
        for x in &mut v {
            if let Some(at) = committed.get(&x.id.to_string()) {
                x.created_at = x.created_at.max(*at);
            }
        }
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

    /// Today's required adapters of a decision's file: the registrations
    /// plus its revision's `required_adapters` that cover the type.
    async fn required_today(&mut self, d: &Decision, a: &Artifact) -> Result<Vec<String>, Error> {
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
        Ok(required)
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
        // The required adapters the decision was published under (story
        // 3.3 review F9); a decision published before E03 recorded none,
        // and is judged by today's registrations and its revision's
        // `required_adapters`.
        let required = match &d.published_required {
            Some(r) => r.clone(),
            None => self.required_today(&d, &a).await?,
        };
        // No adapter covers the type: no verdict backs it. A repository
        // that declares allow_unscanned served it fail-open (an E01
        // publish without a recorded basis included); otherwise nothing
        // backs it (INV-6; story 3.3 review F8).
        if required.is_empty() {
            return Ok(if self.allows_unscanned(d.repo_id).await? {
                (FAIL_OPEN, Some("allow_unscanned"))
            } else {
                (UNBACKED, None)
            });
        }
        // Judged as it stood at `at`: the verdicts recorded by then under
        // the decision's revision, with the exemptions then active, never
        // the decision's current state or basis (story 3.3 review F8).
        let set = self.set(&d.policy_revision).await?;
        let exemptions = self.exemptions(a.digest).await?;
        let backing =
            self.state
                .lifecycle()
                .backing_at(&set, &d, &a, &required, &verdicts, &exemptions, at);
        Ok(match backing {
            registry_lifecycle::Backing::Verdicts => (BACKED, None),
            registry_lifecycle::Backing::Exemption => (EXEMPTED, None),
            registry_lifecycle::Backing::None => (UNBACKED, None),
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
    // An empty or inverted window is a mistake, not a 100% backed share
    // (story 3.3 review F38).
    if from >= to {
        return Err(invalid("to", "after from").into());
    }
    // Bounded (story 3.3 review F14): a window of at most
    // `gate_audit.max_window_days`, at most `max_rows` rows classified.
    let caps = state.config.gate_audit.clone();
    let max_window = i64::from(caps.max_window_days).saturating_mul(86_400_000);
    if to - from > max_window {
        return Err(invalid(
            "to",
            &format!("at most {} days after from", caps.max_window_days),
        )
        .into());
    }
    let max_rows = i64::from(caps.max_rows);
    let max_detail = usize::try_from(caps.max_detail).unwrap_or(usize::MAX);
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
    // Rows read: a download row is one, an aggregate one however many
    // downloads it counts.
    let mut rows = 0_i64;
    let mut truncated = false;
    let mut detail_truncated = false;
    let mut cursor = None;
    'rows: loop {
        let batch = state.store.search_downloads(&f, cursor, 500).await?;
        let Some(last) = batch.last() else { break };
        cursor = Some((last.at, last.id));
        for d in &batch {
            if rows >= max_rows {
                truncated = true;
                break 'rows;
            }
            rows += 1;
            let (class, why) = audit.classify(d.decision_id, d.at).await?;
            total += 1;
            *by.entry(class).or_default() += 1;
            *per_repo.entry(d.served_repo_id).or_default() += 1;
            if let Some(w) = why {
                open_reasons.entry(d.served_repo_id).or_default().insert(w);
            }
            if detail && matches!(class, FAIL_OPEN | UNBACKED) {
                if listed.len() >= max_detail {
                    detail_truncated = true;
                    continue;
                }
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
        if rows >= max_rows {
            truncated = true;
            break;
        }
        rows += 1;
        // A day's aggregate is judged at each moment of the day it was
        // served and its backing may have changed, the worst class
        // counting (strict; story 3.3 review F10).
        let (start, end) =
            parse_utc_date(&a.day).map_or((from, to), |day| (day, day + 86_400_000 - 1));
        let (class, why) = audit.classify_day(a.decision_id, start, end).await?;
        total += a.count;
        *by.entry(class).or_default() += a.count;
        *per_repo.entry(a.repo_id).or_default() += a.count;
        if let Some(w) = why {
            open_reasons.entry(a.repo_id).or_default().insert(w);
        }
        if detail && matches!(class, FAIL_OPEN | UNBACKED) {
            if listed.len() >= max_detail {
                detail_truncated = true;
                continue;
            }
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
    // A truncated audit proves nothing about the whole window: it is
    // marked incomplete, and its share is no coverage figure (null), only
    // the share of what it read (story 3.3 review F14).
    let mut out = json!({
        "from": rfc3339(from),
        "to": rfc3339(to),
        "complete": !truncated,
        "downloads": total,
        "backed_share": if truncated { Value::Null } else { json!(share) },
        "by_basis": by,
        "unbacked_downloads": by[UNBACKED],
        "fail_open_repositories": fail_open,
    });
    if truncated {
        out["read_share"] = json!(share);
        out["rows_read"] = json!(rows);
    }
    if detail {
        out["unbacked"] = json!(listed);
        out["unbacked_truncated"] = json!(detail_truncated);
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
    // The gauge is the 30-day rate the housekeeping sweep sets: a request
    // for another window never overwrites it (story 3.3 review F37).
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
