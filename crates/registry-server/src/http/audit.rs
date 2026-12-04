//! The audit log and the download log under `/api/v1` (api-v1 E02 copy
//! `searchAudit`, `searchDownloads`; arch-epic-e02 AD-52, AD-53).
//!
//! The audit log is the event table read as audit: every row is an
//! events.yaml envelope with its own `seq`. "Who downloaded this digest"
//! is `/downloads?digest=…`, with the anonymous aggregates; both export
//! JSONL (`format=jsonl`, one JSON object per line, streamed).

use super::api::event_json_for;
use super::{ApiError, State, caller};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Query, State as St};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use registry_auth::{Action, Caller, CallerKind, Target};
use registry_store::{
    AuditFilter, DownloadAgg, DownloadFilter, DownloadRepo, DownloadRow, EventRepo, OrgRepo,
    Organisation, Repository, RepositoryRepo,
};
use registry_types::id::{OrgId, RepoId, RowId};
use registry_types::time::{parse_utc_date, rfc3339};
use registry_types::{Digest, Error, Millis, RegistryCode, Visibility};
use serde_json::{Value, json};
use std::collections::HashMap;

type ApiResult = Result<Response, ApiError>;

pub fn router() -> Router<State> {
    Router::new()
        .route("/audit", get(search_audit))
        .route("/downloads", get(search_downloads))
        .route("/notifications", get(notifications))
        .route("/digests/{digest}", get(super::gate::digest_view))
        .route("/digests/{digest}/evidence", get(super::gate::evidence))
        .route("/gate-audit", get(super::gate::gate_audit))
        .route("/stats/quarantine", get(super::gate::quarantine_stats))
}

/// The event types of the admin notification feed (api-v1 E03
/// `/notifications`, AD-68).
const NOTIFY: &[&str] = &[
    "decision.quarantined",
    "decision.flagged",
    "decision.unflagged",
    "decision.review_requested",
    // A served file no policy judges while its decide() script fails, and
    // an upload retried after a machine fault (story 4.4 review F6, F7).
    "policy.evaluation_failed",
    "exemption.expired",
    "scanner.epoch_changed",
    "job.dead",
    "rescan.finished",
];

/// `GET /notifications`: a view over the event log (no store of its
/// own): the notification types for repositories the caller
/// administers, in seq order with an event cursor. Events of no
/// repository (scanners, jobs) are shown to admins of the installation.
/// Delivery channels are OQ-41's.
async fn notifications(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if c.is_anonymous() || c.kind == CallerKind::Worker {
        return Err(super::unauthorized().into());
    }
    let after = match q.get("after") {
        None => 0,
        Some(a) => a
            .parse::<i64>()
            .ok()
            .filter(|n| *n >= 0)
            .ok_or_else(|| invalid("after", "a seq"))?,
    };
    let limit = match q.get("limit") {
        None => 200,
        Some(l) => l
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=1000).contains(n))
            .ok_or_else(|| invalid("limit", "an integer from 1 to 1000"))?,
    };
    let scripts = is_installation_admin(&c);
    let mut names = Names::default();
    let mut items = Vec::new();
    let mut cursor = after;
    // A bounded scan per request: at most 10 pages of the log.
    for _ in 0..10 {
        let page = state.store.events_after(cursor, 1000, None, None).await?;
        let Some(last) = page.last() else { break };
        let end = last.seq;
        for e in &page {
            cursor = e.seq;
            if !NOTIFY.contains(&e.event_type.as_str()) {
                continue;
            }
            let shown = match e.repo_id {
                Some(r) => names.visible(&state, &c, r).await?.is_some(),
                None => is_installation_admin(&c),
            };
            if shown {
                items.push(event_json_for(e, scripts));
                if items.len() == limit {
                    break;
                }
            }
        }
        if items.len() == limit || cursor < end {
            break;
        }
    }
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "items": items, "last_seq": cursor })),
    )
        .into_response())
}

fn invalid(field: &str, problem: &str) -> Error {
    Error::new(RegistryCode::RequestInvalid, "the request is not valid")
        .with_detail(json!({ "field": field, "problem": problem }))
}

/// RFC 3339 date-time (`Z` or `±hh:mm`, optional fraction) in ms.
pub fn parse_rfc3339(text: &str) -> Option<Millis> {
    let (date, rest) = text.split_once(['T', 't'])?;
    let day = parse_utc_date(date)?;
    let (clock, offset) = if let Some(c) = rest.strip_suffix(['Z', 'z']) {
        (c, 0)
    } else {
        let i = rest.rfind(['+', '-'])?;
        let (c, off) = rest.split_at(i);
        let sign = if off.starts_with('-') { -1 } else { 1 };
        let (h, m) = off[1..].split_once(':')?;
        let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
        if h > 23 || m > 59 {
            return None;
        }
        (c, sign * (h * 60 + m) * 60_000)
    };
    let (hms, frac) = match clock.split_once('.') {
        Some((a, f)) => (a, Some(f)),
        None => (clock, None),
    };
    let mut p = hms.split(':');
    let (h, m, s) = (p.next()?, p.next()?, p.next()?);
    if p.next().is_some() || h.len() != 2 || m.len() != 2 || s.len() != 2 {
        return None;
    }
    let (h, m, s): (i64, i64, i64) = (h.parse().ok()?, m.parse().ok()?, s.parse().ok()?);
    if h > 23 || m > 59 || s > 60 {
        return None;
    }
    let ms = match frac {
        None => 0,
        Some(f) if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) => {
            let digits: String = f.chars().chain("000".chars()).take(3).collect();
            digits.parse().ok()?
        }
        Some(_) => return None,
    };
    Some(day + ((h * 60 + m) * 60 + s) * 1000 + ms - offset)
}

pub(super) fn time_param(q: &HashMap<String, String>, name: &str) -> Result<Option<Millis>, Error> {
    q.get(name)
        .map(|t| parse_rfc3339(t).ok_or_else(|| invalid(name, "an RFC 3339 date-time")))
        .transpose()
}

pub(super) fn digest_param(q: &HashMap<String, String>) -> Result<Option<Digest>, Error> {
    q.get("digest")
        .map(|d| {
            d.parse::<Digest>()
                .map_err(|_| invalid("digest", "sha256:<64 hex>"))
        })
        .transpose()
}

fn text_param(q: &HashMap<String, String>, name: &str) -> Option<String> {
    q.get(name).filter(|v| !v.is_empty()).cloned()
}

fn jsonl(format: Option<&String>) -> Result<bool, Error> {
    match format.map(String::as_str) {
        None | Some("json") => Ok(false),
        Some("jsonl") => Ok(true),
        Some(_) => Err(invalid("format", "json or jsonl")),
    }
}

pub(super) fn ndjson(body: Body) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    resp
}

pub(super) fn line(v: &Value) -> Vec<u8> {
    let mut b = serde_json::to_vec(v).unwrap_or_default();
    b.push(b'\n');
    b
}

pub(super) fn is_installation_admin(c: &Caller) -> bool {
    c.kind != CallerKind::Worker && c.can(Action::Admin, &Target::Installation)
}

/// `GET /audit`: events filtered as audit (AD-52), in `seq` order.
/// Without `org` it needs `admin` on `*`; with `org=<name>`, `admin` on
/// that organisation, and only its events are shown.
async fn search_audit(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let scripts = is_installation_admin(&c);
    let org_name = text_param(&q, "org");
    let mut f = AuditFilter::default();
    let mut none = false;
    match &org_name {
        Some(o) => {
            c.require(Action::Admin, &Target::Org(o))?;
            match state.store.org_by_name(o).await? {
                Some(org) => f.org_id = Some(org.id),
                None => none = true,
            }
        }
        None => c.require(Action::Admin, &Target::Installation)?,
    }
    if let Some(r) = text_param(&q, "repo") {
        let (org, repo) = match (r.split_once('/'), &org_name) {
            (Some((o, r)), _) => (o.to_owned(), r.to_owned()),
            (None, Some(o)) => (o.clone(), r.clone()),
            (None, None) => return Err(invalid("repo", "<org>/<repo>, or a name with org").into()),
        };
        if org_name.as_ref().is_some_and(|o| *o != org) {
            return Err(invalid("repo", "a repository of org").into());
        }
        match state.store.org_by_name(&org).await? {
            Some(o) => match state.store.repository_by_name(o.id, &repo).await? {
                Some(r) => f.repo_id = Some(r.id),
                None => none = true,
            },
            None => none = true,
        }
    }
    f.principal_kind = text_param(&q, "principal_kind");
    f.principal_id = text_param(&q, "principal_id");
    f.token_id = text_param(&q, "token_id");
    f.subject_kind = text_param(&q, "subject_kind");
    f.subject_id = text_param(&q, "subject_id");
    if let Some(t) = text_param(&q, "type") {
        match t.strip_suffix(".*") {
            Some(noun) if !noun.is_empty() && !noun.contains('.') => {
                f.type_prefix = Some(format!("{noun}."));
            }
            Some(_) => return Err(invalid("type", "a type or <noun>.*").into()),
            None => f.event_type = Some(t),
        }
    }
    f.digest = digest_param(&q)?;
    f.from = time_param(&q, "from")?;
    f.to = time_param(&q, "to")?;
    let after = match q.get("after") {
        None => 0,
        Some(a) => a
            .parse::<i64>()
            .ok()
            .filter(|n| *n >= 0)
            .ok_or_else(|| invalid("after", "a seq"))?,
    };
    let limit = match q.get("limit") {
        None => 200,
        Some(l) => l
            .parse::<i64>()
            .ok()
            .filter(|n| (1..=1000).contains(n))
            .ok_or_else(|| invalid("limit", "an integer from 1 to 1000"))?,
    };
    if jsonl(q.get("format"))? {
        // Every matching event, one envelope per line, paged from the
        // store as the body streams.
        let start = if none { None } else { Some(after) };
        let stream = futures_util::stream::unfold(start, move |cursor| {
            let (state, f) = (state.clone(), f.clone());
            async move {
                let after = cursor?;
                match state.store.search_events(&f, after, 1000).await {
                    Ok(events) if events.is_empty() => None,
                    Ok(events) => {
                        let next = events.last().map(|e| e.seq);
                        let mut out = Vec::new();
                        for e in &events {
                            out.extend(line(&event_json_for(e, scripts)));
                        }
                        Some((Ok::<_, std::io::Error>(Bytes::from(out)), next))
                    }
                    Err(e) => Some((Err(std::io::Error::other(e.to_string())), None)),
                }
            }
        });
        return Ok(ndjson(Body::from_stream(stream)));
    }
    let events = if none {
        Vec::new()
    } else {
        state.store.search_events(&f, after, limit).await?
    };
    let last_seq = events.last().map_or(after, |e| e.seq);
    let items: Vec<Value> = events.iter().map(|e| event_json_for(e, scripts)).collect();
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "items": items, "last_seq": last_seq })),
    )
        .into_response())
}

/// Names of organisations and repositories, read once per request.
#[derive(Default)]
pub(super) struct Names {
    orgs: HashMap<OrgId, Option<Organisation>>,
    repos: HashMap<RepoId, Option<Repository>>,
}

impl Names {
    pub(super) async fn repo(
        &mut self,
        state: &State,
        id: RepoId,
    ) -> Result<Option<Repository>, Error> {
        if let Some(r) = self.repos.get(&id) {
            return Ok(r.clone());
        }
        let r = state.store.repository(id).await?;
        self.repos.insert(id, r.clone());
        Ok(r)
    }

    pub(super) async fn org(
        &mut self,
        state: &State,
        id: OrgId,
    ) -> Result<Option<Organisation>, Error> {
        if let Some(o) = self.orgs.get(&id) {
            return Ok(o.clone());
        }
        let o = state.store.org(id).await?;
        self.orgs.insert(id, o.clone());
        Ok(o)
    }

    /// The (org, repo) names of a repository when the caller administers
    /// it (or the installation); `None` hides the row.
    pub(super) async fn visible(
        &mut self,
        state: &State,
        c: &Caller,
        repo: RepoId,
    ) -> Result<Option<(String, String)>, Error> {
        let Some(r) = self.repo(state, repo).await? else {
            return Ok(None);
        };
        let Some(o) = self.org(state, r.org_id).await? else {
            return Ok(None);
        };
        let t = Target::Repo {
            org: &o.name,
            repo: &r.name,
            public: r.visibility == Visibility::Public,
        };
        let ok =
            is_installation_admin(c) || (c.kind != CallerKind::Worker && c.can(Action::Admin, &t));
        Ok(ok.then(|| (o.name.clone(), r.name.clone())))
    }

    pub(super) async fn row_json(
        &mut self,
        state: &State,
        c: &Caller,
        d: &DownloadRow,
    ) -> Result<Option<Value>, Error> {
        let Some((org, repo)) = self.visible(state, c, d.repo_id).await? else {
            return Ok(None);
        };
        let served = self
            .repo(state, d.served_repo_id)
            .await?
            .map_or_else(|| d.served_repo_id.to_string(), |r| r.name);
        Ok(Some(json!({
            "kind": "download",
            "at": rfc3339(d.at),
            "principal": {
                "kind": d.principal.kind.as_str(),
                "id": d.principal.id,
                "token_id": d.principal.token_id,
            },
            "org": org,
            "repo": repo,
            "served_repo": served,
            "view": d.view,
            "digest": d.digest.map(|x| x.to_string()),
            "path": d.path,
            "decision_id": d.decision_id.map(|x| x.to_string()),
            "client": d.client,
            "source_ip": d.source_ip,
            "range": d.ranged,
        })))
    }

    pub(super) async fn agg_json(
        &mut self,
        state: &State,
        c: &Caller,
        a: &DownloadAgg,
    ) -> Result<Option<Value>, Error> {
        let Some((org, repo)) = self.visible(state, c, a.repo_id).await? else {
            return Ok(None);
        };
        Ok(Some(json!({
            "kind": "aggregate",
            "day": a.day,
            "org": org,
            "repo": repo,
            "digest": a.digest.to_string(),
            "decision_id": a.decision_id.map(|x| x.to_string()),
            "count": a.count,
        })))
    }
}

fn encode_cursor((at, id): (Millis, RowId)) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{at}:{id}"))
}

fn decode_cursor(text: &str) -> Option<(Millis, RowId)> {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (at, id) = s.split_once(':')?;
    Some((at.parse().ok()?, id.parse().ok()?))
}

/// Rows read from the store per query of a `/downloads` page.
const PAGE: usize = 501;

/// The most rows one `/downloads` page reads, visible or not.
pub(crate) const MAX_EXAMINED: usize = 5000;

/// The most aggregates on a `/downloads` JSON page, by day then
/// repository; past it the page says `aggregates_truncated` and the JSONL
/// export holds them all (story 2.2 review F8).
pub(crate) const MAX_AGGREGATES: usize = 1000;

/// `GET /downloads`: download-log rows (and anonymous aggregates) of the
/// repositories the caller administers, or all for `admin` on `*`.
async fn search_downloads(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    let admin_somewhere = c.kind != CallerKind::Worker
        && c.effective_grants()
            .iter()
            .any(|g| g.action == Action::Admin);
    if !admin_somewhere {
        return Err(
            Error::new(RegistryCode::AuthForbidden, "this needs admin rights")
                .with_detail(json!({ "action": "admin", "resource": "*" }))
                .into(),
        );
    }
    let mut f = DownloadFilter {
        digest: digest_param(&q)?,
        principal_id: text_param(&q, "principal_id"),
        token_id: text_param(&q, "token_id"),
        from: time_param(&q, "from")?,
        to: time_param(&q, "to")?,
        ..DownloadFilter::default()
    };
    let mut none = false;
    let org_name = text_param(&q, "org");
    if let Some(o) = &org_name {
        match state.store.org_by_name(o).await? {
            Some(org) => f.org_id = Some(org.id),
            None => none = true,
        }
    }
    if let Some(r) = text_param(&q, "repo") {
        let (org, repo) = match (r.split_once('/'), &org_name) {
            (Some((o, r)), _) => (o.to_owned(), r.to_owned()),
            (None, Some(o)) => (o.clone(), r.clone()),
            (None, None) => return Err(invalid("repo", "<org>/<repo>, or a name with org").into()),
        };
        match state.store.org_by_name(&org).await? {
            Some(o) => match state.store.repository_by_name(o.id, &repo).await? {
                Some(r) => f.repo_id = Some(r.id),
                None => none = true,
            },
            None => none = true,
        }
    }
    let aggregates = match q.get("aggregates").map(String::as_str) {
        None | Some("true") => true,
        Some("false") => false,
        Some(_) => return Err(invalid("aggregates", "true or false").into()),
    };
    let limit = match q.get("limit") {
        None => 100,
        Some(l) => l
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=500).contains(n))
            .ok_or_else(|| invalid("limit", "an integer from 1 to 500"))?,
    };
    let after = match q.get("cursor").filter(|c| !c.is_empty()) {
        None => None,
        Some(t) => {
            Some(decode_cursor(t).ok_or_else(|| invalid("cursor", "not a cursor this API gave"))?)
        }
    };
    if jsonl(q.get("format"))? {
        return Ok(ndjson(export(state, c, f, after, aggregates, none)));
    }
    let mut names = Names::default();
    let mut items = Vec::new();
    let mut next = None;
    if !none {
        // Rows the caller cannot see are skipped, so a page reads on until
        // `limit` visible rows, the end, or `MAX_EXAMINED` rows read: then
        // the cursor stops at the last row read (the page may be short).
        let mut cursor = after;
        let mut examined = 0;
        'pages: loop {
            let batch = state
                .store
                .search_downloads(&f, cursor, i64::try_from(PAGE).unwrap_or(i64::MAX))
                .await?;
            let exhausted = batch.len() < PAGE;
            for d in &batch {
                if items.len() == limit || examined == MAX_EXAMINED {
                    next = cursor.map(encode_cursor);
                    break 'pages;
                }
                examined += 1;
                cursor = Some((d.at, d.id));
                if let Some(v) = names.row_json(&state, &c, d).await? {
                    items.push(v);
                }
            }
            if exhausted {
                break;
            }
        }
    }
    let mut aggs = Vec::new();
    let mut truncated = false;
    // The aggregates come with the first page only, at most
    // `MAX_AGGREGATES` of them.
    if aggregates && after.is_none() && !none {
        for a in state.store.search_download_counts(&f).await? {
            if let Some(v) = names.agg_json(&state, &c, &a).await? {
                if aggs.len() == MAX_AGGREGATES {
                    truncated = true;
                    break;
                }
                aggs.push(v);
            }
        }
    }
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "items": items, "aggregates": aggs,
                           "aggregates_truncated": truncated, "next_cursor": next })),
    )
        .into_response())
}

/// The JSONL export: every visible row from `after` on, then the
/// aggregates, one object per line, paged from the store as it streams.
fn export(
    state: State,
    c: Caller,
    f: DownloadFilter,
    after: Option<(Millis, RowId)>,
    aggregates: bool,
    none: bool,
) -> Body {
    enum Step {
        Rows(Option<(Millis, RowId)>),
        Aggregates,
        Done,
    }
    let first = if none { Step::Done } else { Step::Rows(after) };
    let ctx = std::sync::Arc::new(tokio::sync::Mutex::new(Names::default()));
    let stream = futures_util::stream::unfold(first, move |step| {
        let (state, c, f, ctx) = (state.clone(), c.clone(), f.clone(), ctx.clone());
        async move {
            let mut names = ctx.lock().await;
            let fail = |e: Error| Some((Err(std::io::Error::other(e.message)), Step::Done));
            match step {
                Step::Done => None,
                Step::Rows(cursor) => {
                    let batch = match state.store.search_downloads(&f, cursor, 500).await {
                        Ok(b) => b,
                        Err(e) => return fail(e.into()),
                    };
                    let next = match batch.last() {
                        Some(d) => Step::Rows(Some((d.at, d.id))),
                        None if aggregates => Step::Aggregates,
                        None => Step::Done,
                    };
                    let mut out = Vec::new();
                    for d in &batch {
                        match names.row_json(&state, &c, d).await {
                            Ok(Some(v)) => out.extend(line(&v)),
                            Ok(None) => {}
                            Err(e) => return fail(e),
                        }
                    }
                    Some((Ok(Bytes::from(out)), next))
                }
                Step::Aggregates => {
                    let all = match state.store.search_download_counts(&f).await {
                        Ok(a) => a,
                        Err(e) => return fail(e.into()),
                    };
                    let mut out = Vec::new();
                    for a in &all {
                        match names.agg_json(&state, &c, a).await {
                            Ok(Some(v)) => out.extend(line(&v)),
                            Ok(None) => {}
                            Err(e) => return fail(e),
                        }
                    }
                    Some((Ok(Bytes::from(out)), Step::Done))
                }
            }
        }
    });
    Body::from_stream(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_times() {
        let day = parse_utc_date("2027-01-15").unwrap();
        assert_eq!(parse_rfc3339("2027-01-15T00:00:00Z"), Some(day));
        assert_eq!(
            parse_rfc3339("2027-01-15T01:02:03.5Z"),
            Some(day + 3_723_500)
        );
        assert_eq!(parse_rfc3339("2027-01-15T01:00:00+01:00"), Some(day));
        assert_eq!(
            parse_rfc3339("2027-01-15T00:00:00-00:30"),
            Some(day + 1_800_000)
        );
        assert_eq!(
            parse_rfc3339(&rfc3339(day + 123_456)),
            Some(day + 123_456),
            "the API's own format reads back"
        );
        for bad in [
            "",
            "2027-01-15",
            "2027-01-15T1:00:00Z",
            "2027-01-15T25:00:00Z",
            "x",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }

    #[test]
    fn cursors_round_trip() {
        let id = RowId::new();
        assert_eq!(decode_cursor(&encode_cursor((42, id))), Some((42, id)));
        assert_eq!(decode_cursor("!!"), None);
    }
}
