//! OpenTelemetry set-up, metric names and logging (spine AD-21).
//!
//! [`init`] is called once by the server. Without an OTLP endpoint nothing
//! is exported and the instruments are no-ops; with one, metrics are pushed
//! over OTLP/HTTP. Logs are `tracing` lines (JSON by default) on stdout.
//! Tokens never reach a log: callers log [`redact_token`] only.

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Histogram, Meter, MeterProvider as _};
use opentelemetry_otlp::{MetricExporter, WithExportConfig};
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

/// Metric names (spine AD-21; E01 owns the first four, E02 the auth
/// instruments of arch-epic-e02 AD-58).
pub mod names {
    pub const FIRST_FETCH_DURATION: &str = "registry.first_fetch.duration";
    pub const INDEX_SERVE_DURATION: &str = "registry.index.serve.duration";
    pub const JOBS_QUEUE_DEPTH: &str = "registry.jobs.queue_depth";
    pub const JOBS_LEASE_AGE: &str = "registry.jobs.lease_age";
    /// Credential resolution, end to end (token row and owner rights).
    pub const AUTH_LOOKUP_DURATION: &str = "registry.auth.lookup.duration";
    /// Refused credentials, by reason.
    pub const AUTH_FAILURES: &str = "registry.auth.failures";
    /// E04 R8: one Starlark function call, by function.
    pub const EXT_CALL_DURATION: &str = "registry.ext.call.duration";
    /// E04 R8: Starlark calls stopped by a limit, by function and limit.
    pub const EXT_LIMIT_EXCEEDED: &str = "registry.ext.limit_exceeded";
    /// E03 (AD-72, R14): a scan from enqueue to its verdict recorded,
    /// by adapter, egress class and priority band.
    pub const SCAN_DURATION: &str = "registry.scan.duration";
    /// E03 (story 3.1 review F14): an adapter's data age, in seconds since
    /// its newest entry was written, by adapter.
    pub const SCAN_DB_AGE: &str = "registry.scan.db_age";
    /// E03 (story 3.1 review F1, F14): 1 when an adapter's data lets it
    /// lease, 0 while it is paused (data empty or older than
    /// `feed.max_age`), by adapter and state.
    pub const SCAN_DB_READY: &str = "registry.scan.db_ready";
    /// A download-log row from enqueue to its commit (AD-53; the AD-19
    /// budget is a p95 of 50 ms).
    pub const DOWNLOAD_LOG_COMMIT_DURATION: &str = "registry.download_log.commit.duration";
    /// Rows written per download-log transaction.
    pub const DOWNLOAD_LOG_BATCH_SIZE: &str = "registry.download_log.batch_size";
    /// E03 (AD-72): a scan's execution, from its lease to its result, by
    /// adapter and egress class.
    pub const SCAN_EXEC_DURATION: &str = "registry.scan.exec.duration";
    /// E03 (AD-68, R13): policy quarantines a newer verdict released.
    pub const QUARANTINE_RELEASED_CLEAN: &str = "registry.quarantine.released_clean";
    /// E03 (AD-68, R13): released clean over policy quarantines in the
    /// last 30 days (the false-quarantine rate, target below 0.05).
    pub const QUARANTINE_FALSE_RATE: &str = "registry.quarantine.false_rate";
    /// E03 (AD-69, OKR-4): downloads served without a backing decision,
    /// by reason (`fail_open` or `unbacked`).
    pub const GATE_UNBACKED_DOWNLOADS: &str = "registry.gate.unbacked_downloads";
    /// E07 story 7.2 (decision D5): seconds since the Sigstore trust root
    /// in use was pinned (the embedded root's pin date, or the
    /// `[attestations] trusted_root` file's modification time).
    pub const ATTESTATIONS_ROOT_AGE: &str = "registry.attestations.root_age";
    /// E06 story 6.7 (F538): the lowest level that may have the store open.
    pub const FLEET_FLOOR: &str = "registry.fleet.floor";
    /// This node's level: the newest migration it knows.
    pub const FLEET_NODE_LEVEL: &str = "registry.fleet.node_level";
    /// Features that wait for the fleet floor to rise.
    pub const FLEET_FEATURES_WAITING: &str = "registry.fleet.features_waiting";
    /// Code review 10.2 F295: jobs that ended dead (every attempt failed),
    /// by kind: a dead `index.render` is a package whose documents stay
    /// as they were (its `job.dead` event names the repository and the
    /// package).
    pub const JOBS_DEAD: &str = "registry.jobs.dead";
    /// Code review 10.2 F298: outbound upstream requests attempted, counted
    /// before the URL guard, so a refused one counts too.
    pub const UPSTREAM_ATTEMPTS: &str = "registry.upstream.attempts";
    /// Story 10.3 (code review 10.1 F283): aggregate assemblies that
    /// would pass their type's `max_bytes` (a live one is written without
    /// the packages that do not fit, code review 10.3 F1; a dated one is
    /// not written), by repository type.
    pub const AGGREGATE_OVERSIZE: &str = "registry.index.aggregate_oversize";
    /// E09 story 3: packages that no repository's root lists because they
    /// never rendered, now, by repository type.
    pub const PACKAGES_NOT_RENDERED: &str = "registry.index.packages_not_rendered";
    /// E06 story 6.3 (R7, OKR-2; AD-21): the share of the imported top-N
    /// CRAN packages plus closure with a binary for R's current minor, by
    /// target (0 when the target has no image for it; review F424).
    pub const BUILD_COVERAGE: &str = "registry.build.coverage";
    /// E06 story 6.3 (review F424, additive): the same share for each R
    /// minor the target has an image for, by target and R minor.
    pub const BUILD_MINOR_COVERAGE: &str = "registry.build.minor_coverage";
    /// E06 story 6.3 (R8, PRD counter-metric): untriaged failed builds
    /// over attempted builds (blocked ones are neither), by target.
    pub const BUILD_UNTRIAGED_FAILURES: &str = "registry.build.untriaged_failures";
    /// E06 story 6.3: failed builds now, by target, class and triage state.
    pub const BUILD_FAILURES: &str = "registry.build.failures";
    /// E06 story 6.3: build attempts of the last 24 hours that ended for
    /// infrastructure, by target and reason (`lease_lost`: the lease ran
    /// out; `runner`: the runner posted an infrastructure failure), even
    /// when a retry then built: a retry never hides them.
    pub const BUILD_INFRASTRUCTURE_ATTEMPTS: &str = "registry.build.infrastructure_attempts";

    pub const ALL: &[&str] = &[
        FIRST_FETCH_DURATION,
        INDEX_SERVE_DURATION,
        JOBS_QUEUE_DEPTH,
        JOBS_LEASE_AGE,
        AUTH_LOOKUP_DURATION,
        AUTH_FAILURES,
        EXT_CALL_DURATION,
        EXT_LIMIT_EXCEEDED,
        SCAN_DURATION,
        SCAN_DB_AGE,
        SCAN_DB_READY,
        DOWNLOAD_LOG_COMMIT_DURATION,
        DOWNLOAD_LOG_BATCH_SIZE,
        SCAN_EXEC_DURATION,
        QUARANTINE_RELEASED_CLEAN,
        QUARANTINE_FALSE_RATE,
        GATE_UNBACKED_DOWNLOADS,
        ATTESTATIONS_ROOT_AGE,
        FLEET_FLOOR,
        FLEET_NODE_LEVEL,
        FLEET_FEATURES_WAITING,
        JOBS_DEAD,
        UPSTREAM_ATTEMPTS,
        AGGREGATE_OVERSIZE,
        BUILD_COVERAGE,
        BUILD_MINOR_COVERAGE,
        BUILD_UNTRIAGED_FAILURES,
        BUILD_FAILURES,
        BUILD_INFRASTRUCTURE_ATTEMPTS,
    ];
}

/// Attribute names.
pub mod attr {
    pub const REPO_TYPE: &str = "repo_type";
    pub const OUTCOME: &str = "outcome";
    pub const KIND: &str = "kind";
    pub const STATUS: &str = "status";
    pub const RESULT: &str = "result";
    pub const REASON: &str = "reason";
    pub const FUNCTION: &str = "function";
    pub const LIMIT: &str = "limit";
    pub const ADAPTER: &str = "adapter";
    pub const EGRESS: &str = "egress";
    pub const PRIORITY_BAND: &str = "priority_band";
    pub const STATE: &str = "state";
    pub const TARGET: &str = "target";
    pub const R_MINOR: &str = "r_minor";
    pub const CLASS: &str = "class";
}

/// Second buckets; 12 and 15 resolve the PyPI first-fetch hold (12 s, inside
/// pip's 15 s timeout), so a p95 past it shows on the server's clock too
/// (story 7.1 review F27).
const SECONDS: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 12.0, 15.0, 30.0,
    60.0,
];

/// Finer buckets for the auth lookup: the spine's token-cache trigger is a
/// p95 above 5 ms.
const AUTH_SECONDS: &[f64] = &[
    0.0001, 0.00025, 0.0005, 0.001, 0.002, 0.003, 0.005, 0.0075, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0,
];

/// The download-log commit, around AD-19's 50 ms budget.
const COMMIT_SECONDS: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.015, 0.02, 0.025, 0.03, 0.04, 0.05, 0.075, 0.1, 0.25, 1.0,
];

const BATCH_ROWS: &[f64] = &[1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0];

/// The instruments, created once on a meter.
#[derive(Clone, Debug)]
pub struct Metrics {
    pub first_fetch_duration: Histogram<f64>,
    pub index_serve_duration: Histogram<f64>,
    pub jobs_queue_depth: Gauge<i64>,
    pub jobs_lease_age: Histogram<f64>,
    pub auth_lookup_duration: Histogram<f64>,
    pub auth_failures: Counter<u64>,
    pub ext_call_duration: Histogram<f64>,
    pub ext_limit_exceeded: Counter<u64>,
    pub scan_duration: Histogram<f64>,
    pub scan_db_age: Gauge<f64>,
    pub scan_db_ready: Gauge<i64>,
    pub attestations_root_age: Gauge<f64>,
    pub fleet_floor: Gauge<i64>,
    pub fleet_node_level: Gauge<i64>,
    pub fleet_features_waiting: Gauge<i64>,
    pub download_log_commit_duration: Histogram<f64>,
    pub download_log_batch_size: Histogram<f64>,
    pub scan_exec_duration: Histogram<f64>,
    pub quarantine_released_clean: Counter<u64>,
    pub quarantine_false_rate: Gauge<f64>,
    pub gate_unbacked_downloads: Counter<u64>,
    pub jobs_dead: Counter<u64>,
    pub upstream_attempts: Counter<u64>,
    pub aggregate_oversize: Counter<u64>,
    pub packages_not_rendered: Gauge<i64>,
    pub build_coverage: Gauge<f64>,
    pub build_minor_coverage: Gauge<f64>,
    pub build_untriaged_failures: Gauge<f64>,
    pub build_failures: Gauge<i64>,
    pub build_infrastructure_attempts: Gauge<i64>,
}

impl Metrics {
    pub fn new(meter: &Meter) -> Self {
        let seconds = |name: &'static str, description: &'static str| {
            meter
                .f64_histogram(name)
                .with_unit("s")
                .with_description(description)
                .with_boundaries(SECONDS.to_vec())
                .build()
        };
        Metrics {
            first_fetch_duration: seconds(
                names::FIRST_FETCH_DURATION,
                "Time from a first request for an undecided proxied file to its outcome.",
            ),
            index_serve_duration: seconds(
                names::INDEX_SERVE_DURATION,
                "Time to serve a pre-rendered index document.",
            ),
            jobs_queue_depth: meter
                .i64_gauge(names::JOBS_QUEUE_DEPTH)
                .with_description("Jobs waiting to be leased, by kind.")
                .build(),
            jobs_lease_age: seconds(
                names::JOBS_LEASE_AGE,
                "Age of a lease when its job finished.",
            ),
            auth_lookup_duration: meter
                .f64_histogram(names::AUTH_LOOKUP_DURATION)
                .with_unit("s")
                .with_description(
                    "Time to resolve a credential: token row and owner rights (AD-58).",
                )
                .with_boundaries(AUTH_SECONDS.to_vec())
                .build(),
            auth_failures: meter
                .u64_counter(names::AUTH_FAILURES)
                .with_description("Refused credentials, by reason.")
                .build(),
            ext_call_duration: seconds(
                names::EXT_CALL_DURATION,
                "Time of one Starlark function call of an extension, by function.",
            ),
            ext_limit_exceeded: meter
                .u64_counter(names::EXT_LIMIT_EXCEEDED)
                .with_description("Starlark calls stopped by a limit, by function and limit.")
                .build(),
            scan_duration: seconds(
                names::SCAN_DURATION,
                "Time from a scan's enqueue to its verdict recorded (queue wait and execution).",
            ),
            scan_db_age: meter
                .f64_gauge(names::SCAN_DB_AGE)
                .with_unit("s")
                .with_description(
                    "Age of an adapter's data: time since its newest entry was written.",
                )
                .build(),
            scan_db_ready: meter
                .i64_gauge(names::SCAN_DB_READY)
                .with_description(
                    "1 when an adapter's data lets it lease scan jobs; 0 while empty or stale.",
                )
                .build(),
            fleet_floor: meter
                .i64_gauge(names::FLEET_FLOOR)
                .with_description("The lowest level a node may have and open the store.")
                .build(),
            fleet_node_level: meter
                .i64_gauge(names::FLEET_NODE_LEVEL)
                .with_description("This node's level: the newest migration it knows.")
                .build(),
            fleet_features_waiting: meter
                .i64_gauge(names::FLEET_FEATURES_WAITING)
                .with_description("Features that wait for older nodes to go.")
                .build(),
            attestations_root_age: meter
                .f64_gauge(names::ATTESTATIONS_ROOT_AGE)
                .with_unit("s")
                .with_description(
                    "Age of the Sigstore trust root attestations are verified against: time since it was pinned.",
                )
                .build(),
            download_log_commit_duration: meter
                .f64_histogram(names::DOWNLOAD_LOG_COMMIT_DURATION)
                .with_unit("s")
                .with_description(
                    "Time from a download's log row being queued to its commit (AD-53).",
                )
                .with_boundaries(COMMIT_SECONDS.to_vec())
                .build(),
            download_log_batch_size: meter
                .f64_histogram(names::DOWNLOAD_LOG_BATCH_SIZE)
                .with_description("Download-log rows per committed transaction.")
                .with_boundaries(BATCH_ROWS.to_vec())
                .build(),
            scan_exec_duration: seconds(
                names::SCAN_EXEC_DURATION,
                "Time from a scan's lease to its verdict recorded (execution only).",
            ),
            quarantine_released_clean: meter
                .u64_counter(names::QUARANTINE_RELEASED_CLEAN)
                .with_description(
                    "Policy quarantines released because a newer verdict withdrew the finding.",
                )
                .build(),
            quarantine_false_rate: meter
                .f64_gauge(names::QUARANTINE_FALSE_RATE)
                .with_description(
                    "Policy quarantines released clean over policy quarantines, last 30 days.",
                )
                .build(),
            gate_unbacked_downloads: meter
                .u64_counter(names::GATE_UNBACKED_DOWNLOADS)
                .with_description(
                    "Downloads served without a backing decision, by reason (fail_open, unbacked).",
                )
                .build(),
            jobs_dead: meter
                .u64_counter(names::JOBS_DEAD)
                .with_description("Jobs that ended dead after their last attempt failed, by kind.")
                .build(),
            upstream_attempts: meter
                .u64_counter(names::UPSTREAM_ATTEMPTS)
                .with_description(
                    "Outbound upstream requests attempted, refused by the URL guard included.",
                )
                .build(),
            aggregate_oversize: meter
                .u64_counter(names::AGGREGATE_OVERSIZE)
                .with_description(
                    "Aggregate documents not written because they would pass their type's max_bytes, by repository type.",
                )
                .build(),
            packages_not_rendered: meter
                .i64_gauge(names::PACKAGES_NOT_RENDERED)
                .with_description(
                    "Packages left out of their repository's root because they fail to render, by repository type.",
                )
                .build(),
            build_coverage: meter
                .f64_gauge(names::BUILD_COVERAGE)
                .with_description(
                    "Share of the imported top-N CRAN packages plus closure with a binary for the current R minor, by target.",
                )
                .build(),
            build_minor_coverage: meter
                .f64_gauge(names::BUILD_MINOR_COVERAGE)
                .with_description(
                    "Share of the imported top-N CRAN packages plus closure with a binary, by target and configured R minor.",
                )
                .build(),
            build_untriaged_failures: meter
                .f64_gauge(names::BUILD_UNTRIAGED_FAILURES)
                .with_description("Untriaged failed builds over attempted builds, by target.")
                .build(),
            build_failures: meter
                .i64_gauge(names::BUILD_FAILURES)
                .with_description("Failed builds, by target, class and triage state.")
                .build(),
            build_infrastructure_attempts: meter
                .i64_gauge(names::BUILD_INFRASTRUCTURE_ATTEMPTS)
                .with_description(
                    "Build attempts of the last 24 hours that ended for infrastructure, by target and reason.",
                )
                .build(),
        }
    }

    /// Instruments on the global meter provider.
    pub fn global() -> Self {
        Self::new(&opentelemetry::global::meter(SCOPE))
    }

    /// One served index document.
    pub fn index_served(&self, duration: Duration, repo_type: &str, status: u16) {
        self.index_serve_duration.record(
            duration.as_secs_f64(),
            &[
                KeyValue::new(attr::REPO_TYPE, repo_type.to_owned()),
                KeyValue::new(attr::STATUS, i64::from(status)),
            ],
        );
    }

    /// One first fetch through a proxy: from the request that found the
    /// file undecided to its outcome (`served`, `pending_503`, …).
    pub fn first_fetch(&self, duration: Duration, repo_type: &str, outcome: &str) {
        self.first_fetch_duration.record(
            duration.as_secs_f64(),
            &[
                KeyValue::new(attr::REPO_TYPE, repo_type.to_owned()),
                KeyValue::new(attr::OUTCOME, outcome.to_owned()),
            ],
        );
    }

    /// One finished lease.
    pub fn lease_finished(&self, age: Duration, kind: &str) {
        self.jobs_lease_age.record(
            age.as_secs_f64(),
            &[KeyValue::new(attr::KIND, kind.to_owned())],
        );
    }

    /// One credential resolved (`result`: `ok`, or the failure reason).
    pub fn auth_lookup(&self, duration: Duration, result: &str) {
        self.auth_lookup_duration.record(
            duration.as_secs_f64(),
            &[KeyValue::new(attr::RESULT, result.to_owned())],
        );
    }

    /// One refused credential: `malformed`, `unknown`, `expired`,
    /// `revoked` or `disabled`.
    pub fn auth_failed(&self, reason: &str) {
        self.auth_failures
            .add(1, &[KeyValue::new(attr::REASON, reason.to_owned())]);
    }

    /// One Starlark call of an extension (`validate`, `facts`, …).
    pub fn ext_call(&self, duration: Duration, function: &str) {
        self.ext_call_duration.record(
            duration.as_secs_f64(),
            &[KeyValue::new(attr::FUNCTION, function.to_owned())],
        );
    }

    /// One Starlark call stopped by `limit` (`ticks`, `heap`,
    /// `wall_clock`, `result`, `read`).
    pub fn ext_limit_exceeded(&self, function: &str, limit: &str) {
        self.ext_limit_exceeded.add(
            1,
            &[
                KeyValue::new(attr::FUNCTION, function.to_owned()),
                KeyValue::new(attr::LIMIT, limit.to_owned()),
            ],
        );
    }

    /// One scan verdict recorded, `duration` after its job was enqueued.
    pub fn scan_finished(&self, duration: Duration, adapter: &str, egress: &str, band: &str) {
        self.scan_duration.record(
            duration.as_secs_f64(),
            &[
                KeyValue::new(attr::ADAPTER, adapter.to_owned()),
                KeyValue::new(attr::EGRESS, egress.to_owned()),
                KeyValue::new(attr::PRIORITY_BAND, band.to_owned()),
            ],
        );
    }

    /// The fleet floor, this node's level and how many features wait (E06
    /// story 6.7).
    pub fn fleet(&self, floor: i64, level: i64, waiting: usize) {
        self.fleet_floor.record(floor, &[]);
        self.fleet_node_level.record(level, &[]);
        self.fleet_features_waiting
            .record(i64::try_from(waiting).unwrap_or(i64::MAX), &[]);
    }

    /// The Sigstore trust root's age (story 7.2, decision D5).
    pub fn attestations_root_age(&self, age: Duration) {
        self.attestations_root_age.record(age.as_secs_f64(), &[]);
    }

    /// An adapter's data status: its age (`None`: no data, not recorded)
    /// and whether it leases (`state`: `ready`, `empty` or `stale`).
    pub fn scan_data(&self, adapter: &str, age: Option<Duration>, state: &str) {
        let by = [KeyValue::new(attr::ADAPTER, adapter.to_owned())];
        if let Some(age) = age {
            self.scan_db_age.record(age.as_secs_f64(), &by);
        }
        self.scan_db_ready.record(
            i64::from(state == "ready"),
            &[
                KeyValue::new(attr::ADAPTER, adapter.to_owned()),
                KeyValue::new(attr::STATE, state.to_owned()),
            ],
        );
    }

    /// One download-log row committed (`result`: `ok` or `error`).
    pub fn download_logged(&self, duration: Duration, result: &str) {
        self.download_log_commit_duration.record(
            duration.as_secs_f64(),
            &[KeyValue::new(attr::RESULT, result.to_owned())],
        );
    }

    /// One download-log transaction of `rows` rows.
    pub fn download_batch(&self, rows: usize) {
        self.download_log_batch_size.record(rows as f64, &[]);
    }

    /// One scan's execution (lease to result).
    pub fn scan_executed(&self, duration: Duration, adapter: &str, egress: &str) {
        self.scan_exec_duration.record(
            duration.as_secs_f64(),
            &[
                KeyValue::new(attr::ADAPTER, adapter.to_owned()),
                KeyValue::new(attr::EGRESS, egress.to_owned()),
            ],
        );
    }

    /// `n` policy quarantines released clean.
    pub fn released_clean(&self, n: u64) {
        self.quarantine_released_clean.add(n, &[]);
    }

    /// Packages of `repo_type` repositories left out of their roots now.
    pub fn packages_not_rendered(&self, repo_type: &str, n: i64) {
        self.packages_not_rendered
            .record(n, &[KeyValue::new(attr::REPO_TYPE, repo_type.to_owned())]);
    }

    /// The false-quarantine rate now.
    pub fn false_quarantine_rate(&self, rate: f64) {
        self.quarantine_false_rate.record(rate, &[]);
    }

    /// One download served without a backing decision.
    pub fn unbacked_download(&self, reason: &str) {
        self.gate_unbacked_downloads
            .add(1, &[KeyValue::new(attr::REASON, reason.to_owned())]);
    }

    pub fn queue_depth(&self, kind: &str, depth: i64) {
        self.jobs_queue_depth
            .record(depth, &[KeyValue::new(attr::KIND, kind.to_owned())]);
    }

    /// One job of `kind` ended dead (code review 10.2 F295).
    pub fn job_dead(&self, kind: &str) {
        self.jobs_dead
            .add(1, &[KeyValue::new(attr::KIND, kind.to_owned())]);
    }

    /// E06 story 6.3: the coverage share of `target` on R's current minor.
    pub fn build_coverage(&self, target: &str, share: f64) {
        self.build_coverage
            .record(share, &[KeyValue::new(attr::TARGET, target.to_owned())]);
    }

    /// E06 story 6.3 (review F424): the coverage share of `target` on
    /// `r_minor`, an R minor it has an image for.
    pub fn build_minor_coverage(&self, target: &str, r_minor: &str, share: f64) {
        self.build_minor_coverage.record(
            share,
            &[
                KeyValue::new(attr::TARGET, target.to_owned()),
                KeyValue::new(attr::R_MINOR, r_minor.to_owned()),
            ],
        );
    }

    /// E06 story 6.3: untriaged failures over attempted builds of `target`.
    pub fn build_untriaged_failures(&self, target: &str, share: f64) {
        self.build_untriaged_failures
            .record(share, &[KeyValue::new(attr::TARGET, target.to_owned())]);
    }

    /// E06 story 6.3: the failed builds of `target` in `class` and `state`
    /// (`untriaged` or `triaged`).
    pub fn build_failures(&self, target: &str, class: &str, state: &str, n: i64) {
        self.build_failures.record(
            n,
            &[
                KeyValue::new(attr::TARGET, target.to_owned()),
                KeyValue::new(attr::CLASS, class.to_owned()),
                KeyValue::new(attr::STATE, state.to_owned()),
            ],
        );
    }

    /// E06 story 6.3: build attempts of `target` that ended for
    /// infrastructure in the last 24 hours, by `reason`.
    pub fn build_infrastructure_attempts(&self, target: &str, reason: &str, n: i64) {
        self.build_infrastructure_attempts.record(
            n,
            &[
                KeyValue::new(attr::TARGET, target.to_owned()),
                KeyValue::new(attr::REASON, reason.to_owned()),
            ],
        );
    }

    /// One outbound upstream request attempted (code review 10.2 F298).
    pub fn upstream_attempt(&self) {
        self.upstream_attempts.add(1, &[]);
    }

    /// An aggregate document of a repository served by `repo_type` (its
    /// format's type for a family's repository) would pass the type's
    /// `max_bytes`: written without its growth, or not at all (story
    /// 10.3).
    pub fn aggregate_oversize(&self, repo_type: &str) {
        self.aggregate_oversize
            .add(1, &[KeyValue::new(attr::REPO_TYPE, repo_type.to_owned())]);
    }
}

/// The instrumentation scope name.
pub const SCOPE: &str = "openseat-registry";

/// How to set up telemetry.
#[derive(Clone, Debug, Default)]
pub struct TelemetryConfig {
    /// OTLP/HTTP endpoint; no export when `None`.
    pub otlp_endpoint: Option<String>,
    pub service_name: String,
    /// JSON lines (default) or human text.
    pub json_logs: bool,
    /// Count the store's statements and transactions for
    /// [`store_counts`] (measurement runs only).
    pub count_store: bool,
}

/// What the store asked of its database so far in this process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreCounts {
    /// Statements run, inside transactions and outside. Not counted:
    /// `BEGIN`, `COMMIT`, and the pool's liveness ping before a connection
    /// is used again.
    pub statements: u64,
    /// Transactions begun.
    pub transactions: u64,
    /// The longest time one transaction of bulk writes kept the store's
    /// other writers waiting, in ms, since the process began.
    pub longest_bulk_write_ms: u64,
}

static COUNTING: AtomicBool = AtomicBool::new(false);
static STATEMENTS: AtomicU64 = AtomicU64::new(0);
static TRANSACTIONS: AtomicU64 = AtomicU64::new(0);
static LONGEST_BULK_WRITE_MS: AtomicU64 = AtomicU64::new(0);

/// The store's counts, when this process counts them
/// ([`TelemetryConfig::count_store`]); never a zero that was not counted.
pub fn store_counts() -> Option<StoreCounts> {
    COUNTING.load(Relaxed).then(|| StoreCounts {
        statements: STATEMENTS.load(Relaxed),
        transactions: TRANSACTIONS.load(Relaxed),
        longest_bulk_write_ms: LONGEST_BULK_WRITE_MS.load(Relaxed),
    })
}

/// The store began a transaction (sqlx emits no event for `BEGIN`).
pub fn store_transaction() {
    if COUNTING.load(Relaxed) {
        TRANSACTIONS.fetch_add(1, Relaxed);
    }
}

/// A transaction of bulk writes ended, having kept the store's other
/// writers waiting for `held`.
pub fn store_bulk_write(held: Duration) {
    if COUNTING.load(Relaxed) {
        let ms = u64::try_from(held.as_millis()).unwrap_or(u64::MAX);
        LONGEST_BULK_WRITE_MS.fetch_max(ms, Relaxed);
    }
}

/// Counts the event sqlx emits per statement, whatever the logs show.
struct CountStore;

impl<S: tracing::Subscriber> Layer<S> for CountStore {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        if event.metadata().target() == "sqlx::query" {
            STATEMENTS.fetch_add(1, Relaxed);
        }
    }
}

/// Why set-up failed.
#[derive(Debug)]
pub struct SetupError(pub String);

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "telemetry set-up failed: {}", self.0)
    }
}

impl std::error::Error for SetupError {}

/// Live telemetry; shut down before the process ends.
pub struct Telemetry {
    provider: Option<SdkMeterProvider>,
    pub metrics: Metrics,
}

impl Telemetry {
    pub fn shutdown(&self) {
        if let Some(p) = &self.provider {
            let _ = p.shutdown();
        }
    }
}

/// Sets up logging and, with an endpoint, metric export; installs the
/// meter provider globally. Logging set-up is skipped if a subscriber is
/// already installed (tests).
pub fn init(config: &TelemetryConfig) -> Result<Telemetry, SetupError> {
    let filter = tracing_subscriber::EnvFilter::try_from_env("OPENSEAT_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let _ = if config.count_store {
        // Each layer has a filter of its own: what is counted does not
        // depend on what is logged, and is not logged for being counted.
        let logs = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
        let logs = if config.json_logs {
            logs.json().with_filter(filter).boxed()
        } else {
            logs.with_ansi(ansi).with_filter(filter).boxed()
        };
        let counted = Targets::new().with_target("sqlx::query", LevelFilter::TRACE);
        let done = tracing_subscriber::registry()
            .with(logs)
            .with(CountStore.with_filter(counted))
            .try_init();
        COUNTING.store(done.is_ok(), Relaxed);
        done.is_ok()
    } else {
        let builder = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr);
        if config.json_logs {
            builder.json().try_init().is_ok()
        } else {
            builder.with_ansi(ansi).try_init().is_ok()
        }
    };
    let provider = match &config.otlp_endpoint {
        None => None,
        Some(endpoint) => {
            let exporter = MetricExporter::builder()
                .with_http()
                .with_endpoint(endpoint.clone())
                .build()
                .map_err(|e| SetupError(e.to_string()))?;
            let reader = PeriodicReader::builder(exporter)
                .with_interval(Duration::from_secs(10))
                .build();
            let resource = opentelemetry_sdk::Resource::builder()
                .with_service_name(config.service_name.clone())
                .build();
            let provider = SdkMeterProvider::builder()
                .with_reader(reader)
                .with_resource(resource)
                .build();
            opentelemetry::global::set_meter_provider(provider.clone());
            Some(provider)
        }
    };
    let metrics = match &provider {
        Some(p) => Metrics::new(&p.meter(SCOPE)),
        None => Metrics::global(),
    };
    Ok(Telemetry { provider, metrics })
}

/// A token as logs may show it: its prefix and last four characters.
pub fn redact_token(token: &str) -> String {
    let prefix = token.split_once('_').map_or("", |(p, _)| p);
    let tail: String = token
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if prefix.is_empty() {
        format!("…{tail}")
    } else {
        format!("{prefix}_…{tail}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_sdk::metrics::InMemoryMetricExporter;

    #[test]
    fn index_serve_duration_is_exported() {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let metrics = Metrics::new(&provider.meter(SCOPE));
        metrics.index_served(Duration::from_millis(3), "stub", 200);
        provider.force_flush().unwrap();
        let names: Vec<String> = exporter
            .get_finished_metrics()
            .unwrap()
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .map(|m| m.name().to_owned())
            .collect();
        assert!(
            names.contains(&names::INDEX_SERVE_DURATION.to_owned()),
            "{names:?}"
        );
    }

    /// Story 3.1 review F14: the data-age and readiness gauges export.
    #[test]
    fn scan_data_gauges_are_exported() {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let metrics = Metrics::new(&provider.meter(SCOPE));
        metrics.scan_data("osv", Some(Duration::from_secs(90)), "ready");
        provider.force_flush().unwrap();
        let names: Vec<String> = exporter
            .get_finished_metrics()
            .unwrap()
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .map(|m| m.name().to_owned())
            .collect();
        for n in [names::SCAN_DB_AGE, names::SCAN_DB_READY] {
            assert!(names.contains(&n.to_owned()), "{n}: {names:?}");
        }
    }

    /// Story 7.2 decision D5: the trust-root age gauge exports.
    #[test]
    fn the_trust_root_age_gauge_is_exported() {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let metrics = Metrics::new(&provider.meter(SCOPE));
        metrics.attestations_root_age(Duration::from_secs(86_400));
        provider.force_flush().unwrap();
        let names: Vec<String> = exporter
            .get_finished_metrics()
            .unwrap()
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .map(|m| m.name().to_owned())
            .collect();
        assert!(
            names.contains(&names::ATTESTATIONS_ROOT_AGE.to_owned()),
            "{names:?}"
        );
    }

    #[test]
    fn tokens_show_prefix_and_last_four() {
        assert_eq!(redact_token("osr_abcdefgh1234"), "osr_…1234");
        assert_eq!(redact_token("xyz9"), "…xyz9");
    }
}
