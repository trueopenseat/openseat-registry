//! The OSV and malicious-packages feed adapter (arch-epic E03 AD-71;
//! spine AD-9, AD-23): a lease worker that answers each scan job with the
//! v1 result envelope from a local copy of OSV data. It matches the job's
//! purl (package identity), so its egress class is `metadata`: package
//! bytes never leave the host, and the data is refreshed from the feed
//! URLs an operator configures. It reads a job's bytes only through the
//! signed blob URL, to check they are the digest it reports on, and never
//! unpacks or runs them (INV-2), so the server may embed it.

pub mod db;
pub mod feed;

use db::OsvDb;
use registry_worker_kit::envelope::{Envelope, Report};
use registry_worker_kit::{
    BlobLimits, JobError, JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob,
};
use sha2::Digest as _;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::watch;

/// The adapter's version, reported as `scanner.version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The media type of the raw report: the matched OSV entries.
pub const REPORT_MEDIA_TYPE: &str = "application/vnd.osv+json";

/// purl types and the OSV ecosystems they file packages under.
pub const DEFAULT_ECOSYSTEMS: &[(&str, &str)] = &[
    ("pypi", "PyPI"),
    ("npm", "npm"),
    ("cargo", "crates.io"),
    ("maven", "Maven"),
    ("golang", "Go"),
    ("gem", "RubyGems"),
    ("nuget", "NuGet"),
    ("composer", "Packagist"),
    ("pub", "Pub"),
    ("hex", "Hex"),
    ("cran", "CRAN"),
    ("bioconductor", "Bioconductor"),
];

/// The adapter's settings: `[scanners.osv.settings]` when embedded, flags
/// when run as its own process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Where the data lives: operator-managed `*.json` entries, plus the
    /// `feeds/` directory that refreshes own.
    pub db_dir: PathBuf,
    /// Feed URLs (empty: no refresh; nothing is fetched).
    pub feeds: Vec<String>,
    /// How often the feeds are fetched again.
    pub refresh: Duration,
    /// purl type → OSV ecosystem, over [`DEFAULT_ECOSYSTEMS`].
    pub ecosystems: BTreeMap<String, String>,
    /// `feed.max_age`: data older than this pauses leasing, as empty data
    /// does ([`DataState::Stale`]). `None` (the default): no bound.
    pub max_age: Option<Duration>,
    /// How often a paused adapter fetches or reloads its data again (not
    /// a setting: tests shorten it).
    pub retry: Duration,
}

/// Whether the adapter's data lets it answer scans (review F1, F14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataState {
    /// Data is loaded and within `feed.max_age`: the adapter leases.
    Ready,
    /// No OSV entry is loaded (nothing fetched yet, a missing or empty
    /// `db_dir`): the adapter leases nothing, so the gate waits.
    Empty,
    /// The data is older than `feed.max_age`: the adapter leases nothing
    /// until a refresh brings newer data.
    Stale,
}

impl DataState {
    pub fn as_str(self) -> &'static str {
        match self {
            DataState::Ready => "ready",
            DataState::Empty => "empty",
            DataState::Stale => "stale",
        }
    }
}

/// The adapter's data, as operators see it: its state, how many entries,
/// its epoch and its age (time since its newest entry file was written).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataStatus {
    pub state: DataState,
    pub entries: usize,
    pub epoch: String,
    pub age: Option<Duration>,
    pub max_age: Option<Duration>,
}

/// Called with the adapter's name and its data status on every turn of
/// the lease loop (about once a second): the server records it as the
/// `registry.scan.db_age` and `registry.scan.db_ready` gauges.
pub type Observer = Arc<dyn Fn(&str, &DataStatus) + Send + Sync>;

impl Settings {
    /// Defaults under `db_dir`: no feeds, refresh every 6 h, the default
    /// ecosystem map.
    pub fn new(db_dir: PathBuf) -> Self {
        Self {
            db_dir,
            feeds: Vec::new(),
            refresh: Duration::from_secs(6 * 3600),
            ecosystems: DEFAULT_ECOSYSTEMS
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            max_age: None,
            retry: Duration::from_secs(60),
        }
    }

    /// Reads `[scanners.<name>.settings]` strictly: `db_dir` (default
    /// `default_dir`), `feeds`, `refresh` (`<int>(s|m|h)`), `ecosystems`
    /// (a table of purl type → ecosystem), and `feed.max_age`
    /// (`<int>(s|m|h)`, at least 1m; unset: no bound). `Err` is
    /// `(key, problem)` with the key relative to the settings table.
    pub fn from_toml(
        table: Option<&toml::Table>,
        default_dir: PathBuf,
    ) -> Result<Self, (String, String)> {
        let mut s = Settings::new(default_dir);
        let Some(t) = table else {
            return Ok(s);
        };
        let bad = |k: &str, p: &str| Err((k.to_owned(), p.to_owned()));
        for (k, v) in t {
            match (k.as_str(), v) {
                ("db_dir", toml::Value::String(p)) if !p.is_empty() => {
                    s.db_dir = PathBuf::from(p);
                }
                ("feeds", toml::Value::Array(list)) => {
                    s.feeds.clear();
                    for f in list {
                        match f.as_str() {
                            Some(u) if !u.is_empty() => {
                                if let Err(p) = feed::check_source(u) {
                                    return bad("feeds", &p);
                                }
                                s.feeds.push(u.to_owned());
                            }
                            _ => return bad("feeds", "a list of feed URLs"),
                        }
                    }
                }
                ("refresh", toml::Value::String(d)) => match parse_duration(d) {
                    Some(d) if d >= Duration::from_secs(60) => s.refresh = d,
                    _ => return bad("refresh", "a duration of at least 1m, like 30m or 6h"),
                },
                ("ecosystems", toml::Value::Table(map)) => {
                    for (purl_type, eco) in map {
                        let set = eco
                            .as_str()
                            .ok_or_else(|| "purl type = \"OSV ecosystem\"".to_owned())
                            .and_then(|e| s.set_ecosystem(purl_type, e));
                        if let Err(p) = set {
                            return bad("ecosystems", &p);
                        }
                    }
                }
                ("feed", toml::Value::Table(f)) => {
                    for (fk, fv) in f {
                        let key = format!("feed.{fk}");
                        match (fk.as_str(), fv) {
                            ("max_age", toml::Value::String(d)) => match parse_duration(d) {
                                Some(d) if d >= Duration::from_secs(60) => s.max_age = Some(d),
                                _ => {
                                    return bad(&key, "a duration of at least 1m, like 72h");
                                }
                            },
                            ("max_age", _) => return bad(&key, "not the right type"),
                            _ => return bad(&key, "not a setting of the osv adapter"),
                        }
                    }
                }
                ("db_dir" | "feeds" | "refresh" | "ecosystems" | "feed", _) => {
                    return bad(k, "not the right type");
                }
                _ => return bad(k, "not a setting of the osv adapter"),
            }
        }
        Ok(s)
    }
}

impl Settings {
    /// Maps purl type `purl_type` to OSV ecosystem `ecosystem` (both
    /// non-empty; the type is matched lowercase, as purls write it).
    pub fn set_ecosystem(&mut self, purl_type: &str, ecosystem: &str) -> Result<(), String> {
        let (ty, eco) = (purl_type.trim(), ecosystem.trim());
        if ty.is_empty() || eco.is_empty() {
            return Err("purl type = \"OSV ecosystem\", neither empty".to_owned());
        }
        self.ecosystems
            .insert(ty.to_ascii_lowercase(), eco.to_owned());
        Ok(())
    }
}

/// The name and version OSV files `name@version` under in `ecosystem`:
/// Maven names are `group:artifact`; Go versions have no leading `v`.
pub fn osv_coordinates(ecosystem: &str, name: &str, version: &str) -> (String, String) {
    match ecosystem {
        "Maven" => match name.rsplit_once('/') {
            Some((group, artifact)) => (format!("{group}:{artifact}"), version.to_owned()),
            None => (name.to_owned(), version.to_owned()),
        },
        "Go" => (
            name.to_owned(),
            version.strip_prefix('v').unwrap_or(version).to_owned(),
        ),
        _ => (name.to_owned(), version.to_owned()),
    }
}

/// `<int>(ms|s|m|h)`.
pub fn parse_duration(text: &str) -> Option<Duration> {
    registry_types::time::parse_duration(text)
}

/// A parsed purl: type, name (namespace joined with `/`), version.
pub fn parse_purl(purl: &str) -> Option<(String, String, String)> {
    let rest = purl.strip_prefix("pkg:")?;
    let rest = rest.split(['?', '#']).next()?;
    let (ty, path) = rest.split_once('/')?;
    let (path, version) = path.rsplit_once('@')?;
    let decode = |s: &str| {
        let mut out = Vec::new();
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%'
                && i + 2 < b.len()
                && let Some(v) = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(v);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let name = path
        .split('/')
        .filter(|p| !p.is_empty())
        .map(decode)
        .collect::<Vec<_>>()
        .join("/");
    if ty.is_empty() || name.is_empty() || version.is_empty() {
        return None;
    }
    Some((ty.to_ascii_lowercase(), name, decode(version)))
}

/// The adapter.
#[derive(Clone)]
pub struct OsvAdapter {
    client: Arc<dyn LeaseClient>,
    name: String,
    worker: String,
    settings: Settings,
    db: Arc<RwLock<Arc<OsvDb>>>,
    observer: Option<Observer>,
    gate: Option<Gate>,
}

/// Whether this adapter may announce and lease now: one replica's embedded
/// adapter does, the holder of the adapter's lease (story 3.3 review F4).
pub type Gate = Arc<dyn Fn() -> bool + Send + Sync>;

impl OsvAdapter {
    /// An adapter serving registration `name`, its data read now from
    /// `settings.db_dir` (refreshed from the feeds once [`Self::run`]
    /// starts).
    pub fn new(
        client: Arc<dyn LeaseClient>,
        name: &str,
        worker: &str,
        settings: Settings,
    ) -> Result<Self, String> {
        // A refresh cut short between its two renames left the previous
        // data aside: put it back before reading (review F2).
        feed::recover(&settings.db_dir)?;
        let db = OsvDb::load(&settings.db_dir)?;
        tracing::info!(adapter = %name, entries = db.entries(), epoch = %db.epoch(), "OSV data loaded");
        Ok(Self {
            client,
            name: name.to_owned(),
            worker: worker.to_owned(),
            settings,
            db: Arc::new(RwLock::new(Arc::new(db))),
            observer: None,
            gate: None,
        })
    }

    /// Calls `observer` with the data status on every turn of the lease
    /// loop.
    #[must_use]
    pub fn with_observer(mut self, observer: Observer) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Announces and leases only while `gate` answers true (story 3.3
    /// review F4: replicas' embedded adapters hold data of their own, so
    /// one of them, the holder of the adapter's lease, answers for all;
    /// the others keep their data fresh and stand by). On losing the gate
    /// it forgets its announcement, so whoever holds it next announces
    /// its own epoch.
    #[must_use]
    pub fn with_gate(mut self, gate: Gate) -> Self {
        self.gate = Some(gate);
        self
    }

    /// The data's status now: [`DataState::Empty`] with no entries,
    /// [`DataState::Stale`] when older than `feed.max_age`, else ready.
    pub fn status(&self) -> DataStatus {
        let db = self.db();
        let age = db.age_at(std::time::SystemTime::now());
        let state = if db.entries() == 0 {
            DataState::Empty
        } else if let (Some(max), Some(age)) = (self.settings.max_age, age)
            && age > max
        {
            DataState::Stale
        } else {
            DataState::Ready
        };
        DataStatus {
            state,
            entries: db.entries(),
            epoch: db.epoch().to_owned(),
            age,
            max_age: self.settings.max_age,
        }
    }

    /// Logs a status that keeps the adapter from leasing, at warn level.
    fn warn_paused(&self, st: &DataStatus) {
        tracing::warn!(
            adapter = %self.name,
            state = st.state.as_str(),
            entries = st.entries,
            age_s = st.age.map(|a| a.as_secs()),
            max_age_s = st.max_age.map(|a| a.as_secs()),
            "OSV data is {}: no scan job is leased until it loads (the gate waits; it resumes by itself)",
            st.state.as_str()
        );
    }

    /// [`Self::refresh`] off the runtime, logging the outcome.
    async fn refresh_logged(&self) {
        let r = self.clone();
        match tokio::task::spawn_blocking(move || r.refresh()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(adapter = %self.name, error = %e, "OSV feed refresh failed; the previous data stays");
            }
            Err(e) => tracing::warn!(error = %e, "OSV feed refresh panicked"),
        }
    }

    /// The data in use.
    pub fn db(&self) -> Arc<OsvDb> {
        self.db
            .read()
            .map(|d| d.clone())
            .unwrap_or_else(|p| p.into_inner().clone())
    }

    /// Fetches the feeds and reloads the data (blocking: network and
    /// disk). With no feeds it only reloads.
    pub fn refresh(&self) -> Result<(), String> {
        if !self.settings.feeds.is_empty() {
            let n = feed::refresh(&self.settings.db_dir, &self.settings.feeds)?;
            tracing::info!(adapter = %self.name, entries = n, "OSV feeds fetched");
        }
        let db = OsvDb::load(&self.settings.db_dir)?;
        tracing::info!(adapter = %self.name, entries = db.entries(), epoch = %db.epoch(), "OSV data reloaded");
        match self.db.write() {
            Ok(mut d) => *d = Arc::new(db),
            Err(p) => *p.into_inner() = Arc::new(db),
        }
        Ok(())
    }

    /// The envelope for `job` from the data in use: the job's purl looked
    /// up in its ecosystem; `unsupported` when the purl's type maps to no
    /// ecosystem. Deterministic for equal data and job, apart from the
    /// job id and the times.
    pub fn scan(&self, job: &LeasedJob) -> Envelope {
        let db = self.db();
        let base = Envelope::for_job(job, &self.name, VERSION, db.epoch());
        let purl = job.payload["purl"].as_str().unwrap_or_default();
        let Some((ty, name, version)) = parse_purl(purl) else {
            return base.unsupported("the job names no package URL");
        };
        let Some(ecosystem) = self.settings.ecosystems.get(&ty) else {
            return base.unsupported(&format!("no OSV ecosystem for purl type `{ty}`"));
        };
        let (name, version) = osv_coordinates(ecosystem, &name, &version);
        let matched = db.matches(ecosystem, &name, &version);
        let findings = matched.iter().map(|a| a.finding(&name, &version)).collect();
        let report = serde_json::json!({
            "purl": purl,
            "ecosystem": ecosystem,
            "name": name,
            "version": version,
            "db_epoch": db.epoch(),
            "matches": matched.iter().map(|a| a.raw.as_ref().clone()).collect::<Vec<_>>(),
        });
        base.completed(findings).with_report(Report::of(
            REPORT_MEDIA_TYPE,
            &serde_json::to_vec(&report).unwrap_or_default(),
        ))
    }

    fn failed(job: &LeasedJob, code: &str, message: String) -> JobResult {
        JobResult {
            fencing: job.fencing,
            idempotency_key: job.idempotency_key.clone(),
            outcome: JobOutcome::Failed,
            result: None,
            error: Some(JobError {
                code: code.to_owned(),
                message,
            }),
        }
    }

    /// Reads the job's bytes by its signed URL and checks they are its
    /// digest (a wrong or expired URL is a failed attempt). `Err` is
    /// `(code, message)`: `osv.blob_unreadable`, or `osv.digest_mismatch`
    /// when the bytes are not the job's digest.
    async fn check_bytes(&self, job: &LeasedJob) -> Result<(), (&'static str, String)> {
        const UNREADABLE: &str = "osv.blob_unreadable";
        let Some(url) = job.payload["blob_url"].as_str() else {
            return Err((UNREADABLE, "the job carries no blob URL".to_owned()));
        };
        let want = job.payload["digest"].as_str().unwrap_or_default();
        let file = self
            .client
            .read_blob(url, BlobLimits::for_job(job))
            .await
            .map_err(|e| (UNREADABLE, e.to_string()))?;
        let got = tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut h = sha2::Sha256::new();
            let mut f = file;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok::<_, std::io::Error>(format!("sha256:{}", hex::encode(h.finalize())))
        })
        .await
        .map_err(|e| (UNREADABLE, e.to_string()))?
        .map_err(|e| (UNREADABLE, e.to_string()))?;
        if got != want {
            return Err((
                "osv.digest_mismatch",
                format!("the blob URL gave {got}, not {want}"),
            ));
        }
        Ok(())
    }

    /// Answers one leased job, within its timeout.
    pub async fn answer(&self, job: &LeasedJob) -> JobResult {
        let timeout = Duration::from_millis(u64::try_from(job.timeout_ms).unwrap_or(0).max(1));
        let work = async {
            self.check_bytes(job).await?;
            Ok::<_, (&str, String)>(self.scan(job))
        };
        match tokio::time::timeout(timeout, work).await {
            Ok(Ok(env)) => env.into_result(job),
            Ok(Err((code, e))) => Self::failed(job, code, e),
            Err(_) => Self::failed(
                job,
                "osv.timeout",
                "the scan ran past its timeout".to_owned(),
            ),
        }
    }

    /// Answers one leased job while keeping its lease: a heartbeat every
    /// third of the lease TTL (job-lease.yaml), so a slow read or a
    /// queue of jobs never outlives the lease. A heartbeat answering
    /// `cancel` ends the work with outcome `cancelled`.
    pub async fn work(&self, job: &LeasedJob) -> JobResult {
        let ttl = u64::try_from(job.lease_ttl_ms).unwrap_or(0);
        let every = Duration::from_millis((ttl / 3).max(50));
        let answer = self.answer(job);
        tokio::pin!(answer);
        loop {
            tokio::select! {
                r = &mut answer => return r,
                () = tokio::time::sleep(every) => {
                    match self.client.heartbeat(&job.id, job.fencing).await {
                        Ok(h) if h.cancel => {
                            return JobResult {
                                fencing: job.fencing,
                                idempotency_key: job.idempotency_key.clone(),
                                outcome: JobOutcome::Cancelled,
                                result: None,
                                error: None,
                            };
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::warn!(adapter = %self.name, job = %job.id, error = %e, "heartbeat failed");
                        }
                    }
                }
            }
        }
    }

    /// Leases and answers scan jobs until `stop` turns true, refreshing
    /// the feeds every `refresh` when there are any. The first refresh
    /// ends before the first lease. While the data is empty or older
    /// than `feed.max_age` nothing is leased (jobs wait, the gate fails
    /// closed), the state is logged at warn level, and the data is
    /// fetched or reloaded every `retry` until it is ready (review F1,
    /// F14). The jobs of one lease are answered together, each under its
    /// own heartbeat.
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        if !self.settings.feeds.is_empty() {
            tokio::select! {
                () = self.refresh_logged() => {}
                _ = stop.changed() => return,
            }
        }
        {
            let me = self.clone();
            let mut stop_refresh = stop.clone();
            tokio::spawn(async move {
                let tick = me.settings.retry.min(me.settings.refresh);
                let mut next = tokio::time::Instant::now() + me.settings.refresh;
                loop {
                    tokio::select! {
                        () = tokio::time::sleep(tick) => {}
                        _ = stop_refresh.changed() => return,
                    }
                    let paused = me.status().state != DataState::Ready;
                    let due = tokio::time::Instant::now() >= next;
                    // Without feeds there is nothing to fetch: the data is
                    // only read again while it keeps the adapter paused.
                    if !(paused || (due && !me.settings.feeds.is_empty())) {
                        continue;
                    }
                    me.refresh_logged().await;
                    next = tokio::time::Instant::now() + me.settings.refresh;
                    let st = me.status();
                    if st.state != DataState::Ready {
                        me.warn_paused(&st);
                    }
                }
            });
        }
        let mut paused = false;
        // The epoch last announced (scanner-adapter.yaml `epochs`): at
        // start and whenever the data changes, the registry is told, and
        // it fans out rescans of what it published (AD-62).
        let mut announced: Option<String> = None;
        while !*stop.borrow() {
            let st = self.status();
            if self.gate.as_ref().is_some_and(|g| !g()) {
                announced = None;
                if let Some(o) = &self.observer {
                    o(&self.name, &st);
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(250)) => {}
                    _ = stop.changed() => break,
                }
                continue;
            }
            if st.state == DataState::Ready && announced.as_deref() != Some(st.epoch.as_str()) {
                match self.client.announce(&self.name, VERSION, &st.epoch).await {
                    Ok(a) => {
                        tracing::info!(adapter = %self.name, epoch = %st.epoch, changed = a.changed, "OSV data epoch announced");
                        announced = Some(st.epoch.clone());
                    }
                    Err(e) => {
                        tracing::warn!(adapter = %self.name, error = %e, "could not announce the data epoch; trying again");
                    }
                }
            }
            if let Some(o) = &self.observer {
                o(&self.name, &st);
            }
            if st.state != DataState::Ready {
                if !paused {
                    self.warn_paused(&st);
                    paused = true;
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(250)) => {}
                    _ = stop.changed() => break,
                }
                continue;
            }
            if paused {
                tracing::info!(adapter = %self.name, entries = st.entries, epoch = %st.epoch, "OSV data ready: leasing resumes");
                paused = false;
            }
            let req = LeaseRequest {
                kinds: vec!["scan".to_owned()],
                capabilities: vec![format!("adapter:{}", self.name)],
                max: 8,
                wait: "1s".to_owned(),
                worker: self.worker.clone(),
            };
            let jobs = tokio::select! {
                r = self.client.lease(req) => r,
                _ = stop.changed() => break,
            };
            let jobs = match jobs {
                Ok(j) => j,
                Err(e) => {
                    tracing::warn!(adapter = %self.name, error = %e, "could not lease");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    continue;
                }
            };
            let mut batch = tokio::task::JoinSet::new();
            for job in jobs {
                let me = self.clone();
                batch.spawn(async move {
                    let result = me.work(&job).await;
                    if let Err(e) = me.client.result(&job.id, result).await {
                        // A lost lease or a refused result: the job is
                        // someone else's now (or retried); never re-posted
                        // as new work.
                        tracing::warn!(adapter = %me.name, job = %job.id, error = %e, "the result was not taken");
                    }
                });
            }
            while batch.join_next().await.is_some() {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purls_parse() {
        assert_eq!(
            parse_purl("pkg:npm/%40scope/name@1.0.0"),
            Some(("npm".into(), "@scope/name".into(), "1.0.0".into()))
        );
        assert_eq!(
            parse_purl("pkg:generic/demo@1.0?x=y"),
            Some(("generic".into(), "demo".into(), "1.0".into()))
        );
        assert_eq!(parse_purl("pkg:pypi/demo"), None);
        assert_eq!(parse_purl("nope"), None);
    }

    #[test]
    fn settings_are_strict() {
        let t: toml::Table = toml::from_str(
            "db_dir = \"/d\"\nfeeds = [\"https://x/all.zip\"]\nrefresh = \"30m\"\n[ecosystems]\ngeneric = \"OpenSeat-Stub\"\n",
        )
        .unwrap();
        let s = Settings::from_toml(Some(&t), PathBuf::from("/default")).unwrap();
        assert_eq!(s.db_dir, PathBuf::from("/d"));
        assert_eq!(s.refresh, Duration::from_secs(1800));
        assert_eq!(s.ecosystems["generic"], "OpenSeat-Stub");
        assert_eq!(s.ecosystems["pypi"], "PyPI");
        let bad: toml::Table = toml::from_str("colour = 1\n").unwrap();
        assert_eq!(
            Settings::from_toml(Some(&bad), PathBuf::new())
                .unwrap_err()
                .0,
            "colour"
        );
        let short: toml::Table = toml::from_str("refresh = \"5s\"\n").unwrap();
        assert_eq!(
            Settings::from_toml(Some(&short), PathBuf::new())
                .unwrap_err()
                .0,
            "refresh"
        );
        let d = Settings::from_toml(None, PathBuf::from("/x")).unwrap();
        assert!(d.feeds.is_empty(), "no feed unless an operator sets one");
        assert_eq!(d.max_age, None, "feed.max_age is off by default");
        // Review F14: `feed.max_age`, strictly.
        let aged: toml::Table = toml::from_str("feed.max_age = \"72h\"\n").unwrap();
        assert_eq!(
            Settings::from_toml(Some(&aged), PathBuf::new())
                .unwrap()
                .max_age,
            Some(Duration::from_secs(72 * 3600))
        );
        for (bad, key) in [
            ("feed.max_age = \"5s\"\n", "feed.max_age"),
            ("feed.max_age = 3\n", "feed.max_age"),
            ("feed.colour = \"1h\"\n", "feed.colour"),
            ("feed = \"1h\"\n", "feed"),
        ] {
            let t: toml::Table = toml::from_str(bad).unwrap();
            assert_eq!(
                Settings::from_toml(Some(&t), PathBuf::new()).unwrap_err().0,
                key,
                "{bad}"
            );
        }
        // Review F10, F32: purl types are matched lowercase; empty sides
        // and unreadable feed sources are refused.
        let upper: toml::Table =
            toml::from_str("[ecosystems]\nGeneric = \"OpenSeat-Stub\"\n").unwrap();
        let s = Settings::from_toml(Some(&upper), PathBuf::new()).unwrap();
        assert_eq!(s.ecosystems["generic"], "OpenSeat-Stub");
        let mut s = Settings::new(PathBuf::new());
        assert!(s.set_ecosystem("generic", " ").is_err());
        assert!(s.set_ecosystem("", "PyPI").is_err());
        for bad in [
            "feeds = [\"htps://x/all.zip\"]\n",
            "feeds = [\"https://x/all.rar\"]\n",
        ] {
            let t: toml::Table = toml::from_str(bad).unwrap();
            assert_eq!(
                Settings::from_toml(Some(&t), PathBuf::new()).unwrap_err().0,
                "feeds"
            );
        }
    }

    /// Review F5, F6: Maven names are `group:artifact` and Go versions
    /// lose their `v`, as OSV files them.
    #[test]
    fn purls_map_to_osv_coordinates() {
        let (ty, name, version) = parse_purl("pkg:maven/org.example/evil@1.0").unwrap();
        assert_eq!(ty, "maven");
        assert_eq!(
            osv_coordinates("Maven", &name, &version),
            ("org.example:evil".to_owned(), "1.0".to_owned())
        );
        let (_, name, version) = parse_purl("pkg:golang/github.com/x/y@v1.2.3").unwrap();
        assert_eq!(
            osv_coordinates("Go", &name, &version),
            ("github.com/x/y".to_owned(), "1.2.3".to_owned())
        );
        assert_eq!(
            osv_coordinates("npm", "@s/n", "v1"),
            ("@s/n".to_owned(), "v1".to_owned())
        );
    }

    /// A lease client whose blob reads take `delay`, counting heartbeats.
    struct Slow {
        delay: Duration,
        beats: std::sync::atomic::AtomicUsize,
        cancel: bool,
    }

    impl LeaseClient for Slow {
        fn lease(
            &self,
            _: LeaseRequest,
        ) -> registry_worker_kit::BoxFuture<'_, registry_types::Result<Vec<LeasedJob>>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn heartbeat(
            &self,
            _: &str,
            _: i64,
        ) -> registry_worker_kit::BoxFuture<
            '_,
            registry_types::Result<registry_worker_kit::Heartbeat>,
        > {
            self.beats.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let cancel = self.cancel;
            Box::pin(async move {
                Ok(registry_worker_kit::Heartbeat {
                    lease_expires_at: String::new(),
                    cancel,
                })
            })
        }
        fn result(
            &self,
            _: &str,
            _: JobResult,
        ) -> registry_worker_kit::BoxFuture<
            '_,
            registry_types::Result<registry_worker_kit::ResultStatus>,
        > {
            Box::pin(async { Ok(registry_worker_kit::ResultStatus::Recorded) })
        }
        fn read_blob(
            &self,
            _: &str,
            _: BlobLimits,
        ) -> registry_worker_kit::BoxFuture<'_, registry_types::Result<std::fs::File>> {
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                Ok(tempfile::tempfile().unwrap())
            })
        }

        fn announce(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> registry_worker_kit::BoxFuture<
            '_,
            registry_types::Result<registry_worker_kit::Announced>,
        > {
            Box::pin(async {
                Ok(registry_worker_kit::Announced {
                    changed: false,
                    rescan_run: None,
                })
            })
        }
    }

    fn slow_job() -> LeasedJob {
        serde_json::from_value(serde_json::json!({
            "id": "00000000-0000-4000-8000-000000000001", "kind": "scan", "pool": "scanners",
            "payload": { "blob_url": "x", "purl": "pkg:npm/a@1",
                         "digest": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
            "fencing": 1, "attempt": 1, "lease_expires_at": "", "lease_ttl_ms": 150,
            "timeout_ms": 5000, "idempotency_key": "k"
        }))
        .unwrap()
    }

    /// A lease client that counts leases and records, at each, whether
    /// `probe` exists; it never hands out a job.
    #[derive(Default)]
    struct Leases {
        count: std::sync::atomic::AtomicUsize,
        announced: std::sync::atomic::AtomicUsize,
        probe: Option<PathBuf>,
        saw: std::sync::Mutex<Vec<bool>>,
    }

    impl Leases {
        fn count(&self) -> usize {
            self.count.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl LeaseClient for Leases {
        fn lease(
            &self,
            _: LeaseRequest,
        ) -> registry_worker_kit::BoxFuture<'_, registry_types::Result<Vec<LeasedJob>>> {
            self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(p) = &self.probe {
                self.saw.lock().unwrap().push(p.exists());
            }
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(Vec::new())
            })
        }
        fn heartbeat(
            &self,
            _: &str,
            _: i64,
        ) -> registry_worker_kit::BoxFuture<
            '_,
            registry_types::Result<registry_worker_kit::Heartbeat>,
        > {
            unreachable!("no job is leased")
        }
        fn result(
            &self,
            _: &str,
            _: JobResult,
        ) -> registry_worker_kit::BoxFuture<
            '_,
            registry_types::Result<registry_worker_kit::ResultStatus>,
        > {
            unreachable!("no job is leased")
        }
        fn read_blob(
            &self,
            _: &str,
            _: BlobLimits,
        ) -> registry_worker_kit::BoxFuture<'_, registry_types::Result<std::fs::File>> {
            unreachable!("no job is leased")
        }

        fn announce(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> registry_worker_kit::BoxFuture<
            '_,
            registry_types::Result<registry_worker_kit::Announced>,
        > {
            self.announced
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(registry_worker_kit::Announced {
                    changed: false,
                    rescan_run: None,
                })
            })
        }
    }

    fn entry(dir: &std::path::Path, id: &str) -> PathBuf {
        let path = dir.join(format!("{id}.json"));
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "id": id,
                "affected": [{ "package": { "ecosystem": "npm", "name": "evil" }, "versions": ["1"] }]
            }))
            .unwrap(),
        )
        .unwrap();
        path
    }

    async fn until(what: &str, mut f: impl FnMut() -> bool) {
        for _ in 0..200 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for {what}");
    }

    /// Story 3.3 review F4: an embedded adapter that does not hold its
    /// adapter's lease neither announces nor leases; once it does, it
    /// announces its own epoch, and again after losing and regaining it.
    #[tokio::test]
    async fn only_the_gate_holder_announces_and_leases() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        entry(dir.path(), "MAL-1");
        let leases = Arc::new(Leases::default());
        let held = Arc::new(AtomicBool::new(false));
        let h = held.clone();
        let a = OsvAdapter::new(leases.clone(), "osv", "w", Settings::new(dir.path().into()))
            .unwrap()
            .with_gate(Arc::new(move || h.load(Ordering::SeqCst)));
        let (stop, rx) = watch::channel(false);
        let run = tokio::spawn(a.run(rx));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(leases.count(), 0, "a standby leases nothing");
        assert_eq!(leases.announced.load(Ordering::SeqCst), 0, "nor announces");
        held.store(true, Ordering::SeqCst);
        until("leasing", || leases.count() > 0).await;
        assert_eq!(leases.announced.load(Ordering::SeqCst), 1);
        held.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(400)).await;
        let leased = leases.count();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(leases.count(), leased, "no lease once the gate is lost");
        held.store(true, Ordering::SeqCst);
        until("announced again", || {
            leases.announced.load(Ordering::SeqCst) == 2
        })
        .await;
        stop.send(true).unwrap();
        run.await.unwrap();
    }

    /// Review F1 (decided): with no data the adapter leases nothing and
    /// says so (status and observer); once entries appear it loads them
    /// by itself and starts leasing.
    #[tokio::test]
    async fn empty_data_leases_nothing_until_it_loads() {
        let dir = tempfile::tempdir().unwrap();
        let leases = Arc::new(Leases::default());
        let seen = Arc::new(std::sync::Mutex::new(Vec::<DataStatus>::new()));
        let mut settings = Settings::new(dir.path().into());
        settings.retry = Duration::from_millis(100);
        let s2 = seen.clone();
        let a = OsvAdapter::new(leases.clone(), "osv", "w", settings)
            .unwrap()
            .with_observer(Arc::new(move |name, st| {
                assert_eq!(name, "osv");
                s2.lock().unwrap().push(st.clone());
            }));
        assert_eq!(a.status().state, DataState::Empty);
        assert_eq!(a.status().age, None);
        let (stop, rx) = watch::channel(false);
        let run = tokio::spawn(a.clone().run(rx));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(leases.count(), 0, "nothing leased while empty");
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .any(|s| s.state == DataState::Empty)
        );
        entry(dir.path(), "MAL-1");
        until("leasing", || leases.count() > 0).await;
        let st = a.status();
        assert_eq!((st.state, st.entries), (DataState::Ready, 1));
        assert!(st.age.is_some());
        until("a ready observation", || {
            seen.lock()
                .unwrap()
                .iter()
                .any(|s| s.state == DataState::Ready)
        })
        .await;
        stop.send(true).unwrap();
        run.await.unwrap();
    }

    /// Review F1 (decided): the first feed refresh ends before the first
    /// lease, so no job is answered from not-yet-fetched data.
    #[tokio::test]
    async fn the_first_refresh_ends_before_leasing() {
        let dir = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let feed = entry(src.path(), "MAL-feed");
        let db = dir.path().join("db");
        let leases = Arc::new(Leases {
            probe: Some(db.join(feed::FEEDS_DIR)),
            ..Leases::default()
        });
        let mut settings = Settings::new(db.clone());
        settings.feeds = vec![feed.display().to_string()];
        let a = OsvAdapter::new(leases.clone(), "osv", "w", settings).unwrap();
        assert_eq!(a.status().state, DataState::Empty);
        let (stop, rx) = watch::channel(false);
        let run = tokio::spawn(a.clone().run(rx));
        until("leasing", || leases.count() > 0).await;
        assert!(
            leases.saw.lock().unwrap().iter().all(|s| *s),
            "every lease came after the feed was in place"
        );
        assert_eq!(a.status().state, DataState::Ready);
        stop.send(true).unwrap();
        run.await.unwrap();
    }

    /// Review F14 (decided): data older than `feed.max_age` pauses leasing
    /// like empty data (it never answers `failed`); newer data resumes it.
    /// Without `feed.max_age` old data is used.
    #[tokio::test]
    async fn stale_data_pauses_leasing_until_newer_data_loads() {
        let dir = tempfile::tempdir().unwrap();
        let old = entry(dir.path(), "MAL-old");
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(7200))
            .unwrap();

        let unbounded = Arc::new(Leases::default());
        let a = OsvAdapter::new(
            unbounded.clone(),
            "osv",
            "w",
            Settings::new(dir.path().into()),
        )
        .unwrap();
        let st = a.status();
        assert_eq!(st.state, DataState::Ready, "feed.max_age is off by default");
        assert!(st.age.unwrap() >= Duration::from_secs(7200));

        let leases = Arc::new(Leases::default());
        let mut settings = Settings::new(dir.path().into());
        settings.max_age = Some(Duration::from_secs(3600));
        settings.retry = Duration::from_millis(100);
        let a = OsvAdapter::new(leases.clone(), "osv", "w", settings).unwrap();
        assert_eq!(a.status().state, DataState::Stale);
        let (stop, rx) = watch::channel(false);
        let run = tokio::spawn(a.clone().run(rx));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(leases.count(), 0, "nothing leased while stale");
        entry(dir.path(), "MAL-new");
        until("leasing", || leases.count() > 0).await;
        let st = a.status();
        assert_eq!((st.state, st.entries), (DataState::Ready, 2));
        assert!(st.age.unwrap() < Duration::from_secs(3600));
        stop.send(true).unwrap();
        run.await.unwrap();
    }

    /// Review F11: a scan longer than its lease heartbeats meanwhile, and a
    /// heartbeat answering `cancel` ends it as `cancelled`.
    #[tokio::test]
    async fn long_scans_heartbeat_and_stop_on_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let slow = Arc::new(Slow {
            delay: Duration::from_millis(400),
            beats: Default::default(),
            cancel: false,
        });
        let a =
            OsvAdapter::new(slow.clone(), "osv", "w", Settings::new(dir.path().into())).unwrap();
        let r = a.work(&slow_job()).await;
        assert_eq!(r.outcome, JobOutcome::Done, "{:?}", r.error);
        assert!(slow.beats.load(std::sync::atomic::Ordering::SeqCst) >= 3);
        let cancelling = Arc::new(Slow {
            delay: Duration::from_millis(400),
            beats: Default::default(),
            cancel: true,
        });
        let a = OsvAdapter::new(cancelling, "osv", "w", Settings::new(dir.path().into())).unwrap();
        assert_eq!(a.work(&slow_job()).await.outcome, JobOutcome::Cancelled);
    }
}
