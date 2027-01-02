//! Metrics, the OpenTelemetry way: instruments on the global meter, read by
//! the exporter `[metrics]` chose. Pushed over OTLP/gRPC ([`init`]) to a
//! collector, with the standard variables (`OTEL_EXPORTER_OTLP_ENDPOINT` or
//! `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`; also `OTEL_METRIC_EXPORT_INTERVAL`,
//! default 60 s, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_SERVICE_NAME`, default
//! `ferritor-server`), or scraped by Prometheus ([`init_prometheus`], see
//! [`crate::prometheus`] for the names there). With neither no provider is
//! installed, and every instrument is a no-op.
//!
//! `https://` (or an endpoint without a scheme, per the OTLP spec, unless
//! `OTEL_EXPORTER_OTLP_INSECURE=true`) uses TLS with the web PKI roots,
//! plus `OTEL_EXPORTER_OTLP_CERTIFICATE` for a private CA and
//! `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`/`_CLIENT_KEY` for mTLS (see
//! [`Export`]); `http://` is plaintext, fine for a local agent.
//!
//! Attributes are small fixed sets (operation, result, action, decision,
//! reason, limit): never secret paths, caller identities, certificate
//! fingerprints or values, which would
//! leak names and make the number of series unbounded.
//!
//! | Instrument | Kind | Attributes |
//! |---|---|---|
//! | `ferritor.secret.requests` | counter | `operation` (get, put, delete, list), `result` |
//! | `ferritor.secret.request.duration` | histogram (s) | `operation`, `result` |
//! | `ferritor.admin.outcomes` | counter | `operation`, `result` (succeeded, failed, unknown) |
//! | `ferritor.authorization.decisions` | counter | `action`, `decision` |
//! | `ferritor.audit.failures` | counter | `kind` (refused: a request refused unaudited; lost: an entry not written) |
//! | `ferritor.versions.trimmed` | counter | |
//! | `ferritor.versions.purged` | counter | |
//! | `ferritor.deks.rewrapped` | counter | |
//! | `ferritor.tls.handshake.failures` | counter | `listener` (api, exchange, metrics), `reason` (failed, timed_out) |
//! | `ferritor.rate_limit.refused` | counter | `limit` (rate, in_flight, denied, unauthenticated; server: no slot under the server-wide cap in time) |
//! | `ferritor.quota.refused` | counter | `limit` (paths: a write that would make one more path live in a namespace at its limit) |
//! | `ferritor.identity.exchanges` | counter | `issuer` (a configured issuer's name, or unknown), `result` (issued, refused, unavailable, rate_limited) |
//! | `ferritor.rate_limit.waited` | histogram (s) | (the wait for a slot under the server-wide cap) |
//! | `ferritor.reloads` | counter | `kind` (policy, certificate, crl, keyring), `result` (succeeded, failed, skipped; keyring: changed, unchanged, failed) |
//! | `ferritor.audit.queue.depth` | gauge | (entries waiting for the writer) |
//! | `ferritor.in_flight` | gauge | (calls in flight, every one: exempt admin calls too) |
//! | `ferritor.config.refused` | gauge | (1 while the last settings reload was refused; 0 normally) |
//! | `ferritor.sealed` | gauge | (1 sealed, 0 unsealed) |
//! | `ferritor.namespaces` | gauge | (namespaces this server holds KEKs of; absent while sealed) |
//! | `ferritor.policy.revision` | gauge | (the stored policies' verified revision in force; absent unless one is: compare it across servers to catch a rollback) |
//! | `ferritor.policies` | gauge | (stored policies in force; absent unless verified) |
//! | `ferritor.seal.auto_unseal` | counter | `result` (ok, kms_unavailable, denied, mismatch, root_commitment, below_floor, no_wrap, held, failed) |
//! | `ferritor.seal.hold_pending` | gauge | (auto-unseal hold writes being retried; 0 normally) |
//! | `ferritor.seal.floor_pending` | gauge | (root-generation floor raises being retried; 0 normally) |
//! | `ferritor.kek.vanished` | gauge | (KEKs held for reading only that the keys database lost; 0 normally, absent while sealed) |
//! | `ferritor.server_certificate.expiry` | gauge (unix s) | (secured mode only) |
//! | `ferritor.tls.crl.next_update` | gauge (unix s) | (the earliest `nextUpdate` of the CRLs in force; absent without) |
//! | `ferritor.watch.streams` | gauge | (watch streams open) |
//! | `ferritor.watch.feed.live` | gauge | (1 while the change feed polls the data database, 0 while it can't) |
//! | `ferritor.watch.feed.held_back` | gauge (s) | (how long one transaction, open on the data database's Postgres server, has held the change feed back; 0 normally) |
//! | `ferritor.watch.resyncs` | counter | `reason` (too_many, restarted: every stream told; lagged: one stream behind) |
//! | `ferritor.dynamic.operations` | counter | `operation` (issue, renew, revoke, list; expire: a login this server dropped, or tried to, at its lease's end), `result` |
//! | `ferritor.dynamic.leases` | gauge | (dynamic credentials' leases, on every target; every server reports the same) |
//! | `ferritor.dynamic.leases.overdue` | gauge | (those that ended over a minute ago with their login not known to be gone; 0 normally) |
//! | `ferritor.schedule.runs` | counter | `task` (purge, rewrap), `result` (ok, failed, interrupted, lost): the runs this server made |
//! | `ferritor.schedule.run.duration` | histogram (s) | `task` |
//! | `ferritor.schedule.last_success` | gauge (unix s) | `task` (when a run, on any server, last finished everything: the shared schedule's, so every server reports the same; absent before the first) |
//! | `ferritor.schedule.paused` | gauge | `task` (1 paused for every server, 0 not) |
//!
//! A secret request's `result` is `ok` or the error's category (`denied`,
//! `sealed`, `not_found`, `version_mismatch`, …: see `secrets`).

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use opentelemetry::metrics::{Counter, Gauge, Histogram, Meter, ObservableGauge};
use opentelemetry::{KeyValue, global};
use opentelemetry_sdk::metrics::SdkMeterProvider;

use crate::audit::Gate;
use crate::policy_store::PolicyView;
use crate::prometheus::Scrape;
use crate::ratelimit;
use crate::seal::Seal;
use crate::tls::ServerTls;
use crate::watch::Watch;

pub use ferritor_metrics::{
    Chosen, Export, Exporting, MetricsError, StartError, check, otlp_endpoint_set,
};

/// The service name the exporters report unless `OTEL_SERVICE_NAME` says
/// otherwise.
const SERVICE: &str = "ferritor-server";

/// Starts exporting over OTLP as `export` says ([`ferritor_metrics::init`]);
/// `None` when there's nothing to export to (metrics off). Before anything
/// records ([`metrics`]); the provider must be shut down at exit to flush.
pub fn init(export: Option<Export>) -> Result<Option<SdkMeterProvider>, MetricsError> {
    ferritor_metrics::init(export, SERVICE)
}

/// Installs the exporter `chosen` names ([`ferritor_metrics::start`]).
pub fn start(chosen: Chosen) -> Result<Exporting, StartError> {
    ferritor_metrics::start(chosen, SERVICE)
}

/// Serves the instruments for Prometheus to scrape instead
/// ([`ferritor_metrics::init_prometheus`]).
pub fn init_prometheus() -> (SdkMeterProvider, Scrape) {
    ferritor_metrics::init_prometheus(SERVICE)
}

/// The instruments that record events, created on first use from the
/// global meter (so after [`init`]).
pub struct Metrics {
    secret_requests: Counter<u64>,
    secret_duration: Histogram<f64>,
    admin_outcomes: Counter<u64>,
    decisions: Counter<u64>,
    audit_failures: Counter<u64>,
    trimmed: Counter<u64>,
    purged: Counter<u64>,
    rewrapped: Counter<u64>,
    handshake_failures: Counter<u64>,
    reloads: Counter<u64>,
    config_refused: Gauge<u64>,
    rate_limited: Counter<u64>,
    quota_refused: Counter<u64>,
    rate_limit_waited: Histogram<f64>,
    exchanges: Counter<u64>,
    watch_resyncs: Counter<u64>,
    scheduled_runs: Counter<u64>,
    scheduled_run_duration: Histogram<f64>,
    auto_unseals: Counter<u64>,
    dynamic_operations: Counter<u64>,
}

static METRICS: LazyLock<Metrics> = LazyLock::new(|| Metrics::new(&meter()));

/// The process's instruments. Created on first use from the global meter,
/// and bound to whatever provider it has then, for the life of the process:
/// anything that records before [`init`] runs leaves every instrument a
/// no-op for good. So `main` calls `init` before anything else, and nothing
/// may record during startup ahead of it.
pub fn metrics() -> &'static Metrics {
    &METRICS
}

fn meter() -> Meter {
    global::meter("ferritor-server")
}

impl Metrics {
    fn new(meter: &Meter) -> Self {
        Self {
            secret_requests: meter
                .u64_counter("ferritor.secret.requests")
                .with_description("Secret operations, by operation and result")
                .build(),
            secret_duration: meter
                .f64_histogram("ferritor.secret.request.duration")
                .with_unit("s")
                .with_description("Time to answer a secret operation")
                .with_boundaries(vec![
                    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
                ])
                .build(),
            admin_outcomes: meter
                .u64_counter("ferritor.admin.outcomes")
                .with_description("Admin calls that change state, by operation and result")
                .build(),
            decisions: meter
                .u64_counter("ferritor.authorization.decisions")
                .with_description("Authorization decisions, by action and decision")
                .build(),
            audit_failures: meter
                .u64_counter("ferritor.audit.failures")
                .with_description("Audit log failures: requests refused unaudited, entries lost")
                .build(),
            trimmed: meter
                .u64_counter("ferritor.versions.trimmed")
                .with_description("Versions a put marked deleted to stay within max_versions")
                .build(),
            purged: meter
                .u64_counter("ferritor.versions.purged")
                .with_description("Deleted versions removed for good")
                .build(),
            rewrapped: meter
                .u64_counter("ferritor.deks.rewrapped")
                .with_description("DEKs moved to the active KEK")
                .build(),
            handshake_failures: meter
                .u64_counter("ferritor.tls.handshake.failures")
                .with_description("TLS handshakes that failed or timed out")
                .build(),
            reloads: meter
                .u64_counter("ferritor.reloads")
                .with_description("SIGHUP reloads of the policy and the server certificate")
                .build(),
            config_refused: meter
                .u64_gauge("ferritor.config.refused")
                .with_description(
                    "1 while the last settings reload was refused (the server runs on the ones \
                     before); 0 normally",
                )
                .build(),
            rate_limited: meter
                .u64_counter("ferritor.rate_limit.refused")
                .with_description("Requests refused by a rate limit, by limit (never the caller)")
                .build(),
            quota_refused: meter
                .u64_counter("ferritor.quota.refused")
                .with_description(
                    "Writes refused by a namespace's quota, by limit (never the namespace)",
                )
                .build(),
            exchanges: meter
                .u64_counter("ferritor.identity.exchanges")
                .with_description(
                    "Workload token exchanges, by issuer (as configured; never an identity) and result",
                )
                .build(),
            rate_limit_waited: meter
                .f64_histogram("ferritor.rate_limit.waited")
                .with_unit("s")
                .with_description("Time a call waited for a slot under the server-wide cap")
                .with_boundaries(vec![
                    0.0, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 2.5, 5.0, 10.0,
                ])
                .build(),
            auto_unseals: meter
                .u64_counter("ferritor.seal.auto_unseal")
                .with_description(
                    "Auto-unseal attempts, by result (ok, kms_unavailable, denied, mismatch, \
                     root_commitment, below_floor, no_wrap, held, failed)",
                )
                .build(),
            dynamic_operations: meter
                .u64_counter("ferritor.dynamic.operations")
                .with_description(
                    "Dynamic credentials issued, renewed, revoked, listed and expired, by result",
                )
                .build(),
            watch_resyncs: meter
                .u64_counter("ferritor.watch.resyncs")
                .with_description(
                    "Watch streams told to read everything again, by reason: too_many and \
                     restarted count once for every stream, lagged once per stream",
                )
                .build(),
            scheduled_runs: meter
                .u64_counter("ferritor.schedule.runs")
                .with_description("Scheduled runs this server made, by task and result")
                .build(),
            scheduled_run_duration: meter
                .f64_histogram("ferritor.schedule.run.duration")
                .with_unit("s")
                .with_description("How long a scheduled run took, by task")
                .with_boundaries(vec![
                    0.01, 0.1, 1.0, 10.0, 60.0, 300.0, 900.0, 3600.0, 14_400.0,
                ])
                .build(),
        }
    }

    /// `limit`: rate, in_flight, denied, unauthenticated, or server (no slot
    /// under the server-wide cap in time).
    pub fn rate_limited(&self, limit: &'static str) {
        self.rate_limited.add(1, &[KeyValue::new("limit", limit)]);
    }

    /// A write refused by a namespace's quota: `limit` is which (`paths`).
    pub fn quota_refused(&self, limit: &'static str) {
        self.quota_refused.add(1, &[KeyValue::new("limit", limit)]);
    }

    /// `issuer`: a configured issuer's name, or `unknown`; `result`:
    /// issued, refused, unavailable.
    pub fn exchange(&self, issuer: &str, result: &'static str) {
        self.exchanges.add(
            1,
            &[
                KeyValue::new("issuer", issuer.to_owned()),
                KeyValue::new("result", result),
            ],
        );
    }

    pub fn rate_limit_waited(&self, took: Duration) {
        self.rate_limit_waited.record(took.as_secs_f64(), &[]);
    }

    pub fn secret_request(&self, operation: &'static str, result: &'static str, took: Duration) {
        let attributes = [
            KeyValue::new("operation", operation),
            KeyValue::new("result", result),
        ];
        self.secret_requests.add(1, &attributes);
        self.secret_duration.record(took.as_secs_f64(), &attributes);
    }

    pub fn admin_outcome(&self, operation: &'static str, result: &'static str) {
        self.admin_outcomes.add(
            1,
            &[
                KeyValue::new("operation", operation),
                KeyValue::new("result", result),
            ],
        );
    }

    pub fn decision(&self, action: &'static str, decision: &'static str) {
        self.decisions.add(
            1,
            &[
                KeyValue::new("action", action),
                KeyValue::new("decision", decision),
            ],
        );
    }

    pub fn audit_failure(&self, kind: &'static str) {
        self.audit_failures.add(1, &[KeyValue::new("kind", kind)]);
    }

    pub fn trimmed(&self, count: u64) {
        self.trimmed.add(count, &[]);
    }

    pub fn purged(&self, count: u64) {
        self.purged.add(count, &[]);
    }

    pub fn rewrapped(&self, count: u64) {
        self.rewrapped.add(count, &[]);
    }

    /// `kind`: policy or certificate; `result`: succeeded, failed, skipped.
    pub fn reload(&self, kind: &'static str, result: &'static str) {
        self.reloads.add(
            1,
            &[KeyValue::new("kind", kind), KeyValue::new("result", result)],
        );
    }

    /// Whether the last settings reload was refused (`false` at startup).
    pub fn config_refused(&self, refused: bool) {
        self.config_refused.record(u64::from(refused), &[]);
    }

    /// `listener`: api, exchange or metrics (a scraper without the right
    /// certificate isn't a failing API client); `reason`: failed, timed_out.
    pub fn handshake_failure(&self, listener: &'static str, reason: &'static str) {
        self.handshake_failures.add(
            1,
            &[
                KeyValue::new("listener", listener),
                KeyValue::new("reason", reason),
            ],
        );
    }

    /// `reason`: too_many, restarted (the feed's, for every stream) or
    /// lagged (one stream's).
    pub fn watch_resync(&self, reason: &'static str) {
        self.watch_resyncs
            .add(1, &[KeyValue::new("reason", reason)]);
    }

    /// A scheduled run ended (see `schedule`): `result` is ok, failed,
    /// interrupted or lost.
    pub fn scheduled_run(&self, task: &'static str, result: &'static str, took: Duration) {
        self.scheduled_runs.add(
            1,
            &[KeyValue::new("task", task), KeyValue::new("result", result)],
        );
        self.scheduled_run_duration
            .record(took.as_secs_f64(), &[KeyValue::new("task", task)]);
    }

    /// `operation`: issue, renew, revoke, list or expire (see `dynamic`);
    /// `result`: ok, or the error's category.
    pub fn dynamic_operation(&self, operation: &'static str, result: &'static str) {
        self.dynamic_operations.add(
            1,
            &[
                KeyValue::new("operation", operation),
                KeyValue::new("result", result),
            ],
        );
    }

    /// `result`: the auto-unseal attempt's (see [`crate::seal::AutoReport`]).
    pub fn auto_unseal(&self, result: &'static str) {
        self.auto_unseals.add(1, &[KeyValue::new("result", result)]);
    }
}

/// The watch hub's gauges: streams open, and whether its change feed is
/// live. Keep the returned handles for as long as they should report.
pub fn observe_watch(watch: Arc<Watch>) -> Vec<ObservableGauge<u64>> {
    let meter = meter();
    let streams = {
        let watch = Arc::clone(&watch);
        meter
            .u64_observable_gauge("ferritor.watch.streams")
            .with_description("Watch streams open on this server")
            .with_callback(move |gauge| {
                gauge.observe(u64::try_from(watch.streams()).unwrap_or(u64::MAX), &[]);
            })
            .build()
    };
    let live = meter
        .u64_observable_gauge("ferritor.watch.feed.live")
        .with_description(
            "1 while the change feed polls the data database; 0 while it can't (no new \
             watch streams, open ones hear of changes once it's back)",
        )
        .with_callback({
            let watch = Arc::clone(&watch);
            move |gauge| gauge.observe(u64::from(watch.is_live()), &[])
        })
        .build();
    let held_back = meter
        .u64_observable_gauge("ferritor.watch.feed.held_back")
        .with_unit("s")
        .with_description(
            "How long the oldest transaction running on the data database's Postgres server has \
             held the change feed back (each poll reads every change since it began); 0 normally",
        )
        .with_callback(move |gauge| gauge.observe(watch.held_back().as_secs(), &[]))
        .build();
    vec![streams, live, held_back]
}

/// The dynamic credentials' gauges (see [`crate::dynamic::Revoker`]), absent
/// until counted. Keep the handles for as long as they should report.
pub fn observe_leases(gauges: Arc<crate::dynamic::LeaseGauges>) -> Vec<ObservableGauge<u64>> {
    let meter = meter();
    let overdue = Arc::clone(&gauges);
    vec![
        meter
            .u64_observable_gauge("ferritor.dynamic.leases")
            .with_description("Dynamic credentials' leases, on every target")
            .with_callback(move |gauge| {
                if let Some(leases) = gauges.leases() {
                    gauge.observe(leases, &[]);
                }
            })
            .build(),
        meter
            .u64_observable_gauge("ferritor.dynamic.leases.overdue")
            .with_description(
                "Leases that ended over a minute ago, their login not known to be gone; 0 normally",
            )
            .with_callback(move |gauge| {
                if let Some(leases) = overdue.overdue() {
                    gauge.observe(leases, &[]);
                }
            })
            .build(),
    ]
}

/// The rotation reminders' gauges (see `rotation`): how many flagged
/// secrets, active KEKs and root keys (0 or 1) are overdue and due soon,
/// server-wide, with no attribute (never a path or a namespace). Each is
/// absent until counted once. Every server counts the same, so alerts take
/// the `max()` across them. Keep the returned handles for as long as they
/// should report.
/// The shared schedule's gauges, from the rows each tick reads (see
/// [`crate::schedule::ScheduleStates`]): every server reports the same
/// values, so an alert works whichever is scraped. Absent until the first
/// read. Keep the handles for as long as they should report.
pub fn observe_schedule(states: Arc<crate::schedule::ScheduleStates>) -> Vec<ObservableGauge<u64>> {
    let meter = meter();
    let last_success = {
        let states = Arc::clone(&states);
        meter
            .u64_observable_gauge("ferritor.schedule.last_success")
            .with_unit("s")
            .with_description(
                "When a scheduled run of the task, on any server, last finished everything \
                 (unix time)",
            )
            .with_callback(move |gauge| {
                for state in states.get() {
                    if let Some(at) = state
                        .last_success
                        .and_then(|at| u64::try_from(at.as_second()).ok())
                    {
                        gauge.observe(at, &[KeyValue::new("task", state.task.name())]);
                    }
                }
            })
            .build()
    };
    let paused = meter
        .u64_observable_gauge("ferritor.schedule.paused")
        .with_description("1 if the scheduled task is paused for every server, 0 if not")
        .with_callback(move |gauge| {
            for state in states.get() {
                gauge.observe(
                    u64::from(state.paused),
                    &[KeyValue::new("task", state.task.name())],
                );
            }
        })
        .build();
    vec![last_success, paused]
}

pub fn observe_rotation(counts: Arc<crate::rotation::RotationCounts>) -> Vec<ObservableGauge<u64>> {
    use crate::rotation::{RotationCounts, Tally};
    let meter = meter();
    let gauge = |name: &'static str,
                 description: &'static str,
                 read: fn(&RotationCounts) -> Option<Tally>,
                 field: fn(Tally) -> u64| {
        let counts = Arc::clone(&counts);
        meter
            .u64_observable_gauge(name)
            .with_description(description)
            .with_callback(move |gauge| {
                if let Some(tally) = read(&counts) {
                    gauge.observe(field(tally), &[]);
                }
            })
            .build()
    };
    // The secrets', by class: the config's names, `default` and `unknown`,
    // a set as small as the config.
    let by_class = |name: &'static str, description: &'static str, field: fn(Tally) -> u64| {
        let counts = Arc::clone(&counts);
        meter
            .u64_observable_gauge(name)
            .with_description(description)
            .with_callback(move |gauge| {
                if let Some(tallies) = counts.secrets() {
                    for (class, tally) in tallies.by_class {
                        gauge.observe(field(tally), &[KeyValue::new("class", class)]);
                    }
                }
            })
            .build()
    };
    let unknown_class = {
        let counts = Arc::clone(&counts);
        meter
            .u64_observable_gauge("ferritor.secrets.rotation_unknown_class")
            .with_description(
                "Secrets flagged with a rotation class the config doesn't have (counted by the \
                 shortest age)",
            )
            .with_callback(move |gauge| {
                if let Some(tallies) = counts.secrets() {
                    gauge.observe(tallies.unknown_class, &[]);
                }
            })
            .build()
    };
    let overdue = |tally: Tally| tally.overdue;
    let due_soon = |tally: Tally| tally.due_soon;
    vec![
        by_class(
            "ferritor.secrets.rotation_overdue",
            "Secrets with the rotation flag whose current version is past their class's maximum age",
            overdue,
        ),
        by_class(
            "ferritor.secrets.rotation_due_soon",
            "Secrets with the rotation flag within rotation_warn_days of their class's maximum age",
            due_soon,
        ),
        unknown_class,
        gauge(
            "ferritor.keks.rotation_overdue",
            "Namespaces whose active KEK is past kek_max_age_days",
            RotationCounts::keks,
            overdue,
        ),
        gauge(
            "ferritor.keks.rotation_due_soon",
            "Namespaces whose active KEK is within rotation_warn_days of kek_max_age_days",
            RotationCounts::keks,
            due_soon,
        ),
        gauge(
            "ferritor.root_key.rotation_overdue",
            "1 if the root key is past root_key_max_age_days since its last rekey",
            RotationCounts::root_key,
            overdue,
        ),
        gauge(
            "ferritor.root_key.rotation_due_soon",
            "1 if the root key is within rotation_warn_days of root_key_max_age_days",
            RotationCounts::root_key,
            due_soon,
        ),
    ]
}

/// Gauges read at collection time from the server's state: whether it's
/// sealed, the active KEK version, and (secured mode) when the server
/// certificate expires. Keep the returned handles for as long as they
/// should report.
pub fn observe(
    seal: Arc<Seal>,
    tls: Option<ServerTls>,
    gate: Arc<Gate>,
) -> Vec<ObservableGauge<u64>> {
    let meter = meter();
    let audit_queue = meter
        .u64_observable_gauge("ferritor.audit.queue.depth")
        .with_description(
            "Audit entries waiting for the writer: rising means the audit log is stalling, \
             before requests start being refused",
        )
        .with_callback(move |gauge| gauge.observe(gate.audit_queue_depth(), &[]))
        .build();
    let in_flight = meter
        .u64_observable_gauge("ferritor.in_flight")
        .with_description(
            "Calls in flight, every one (exempt admin calls included); the server-wide cap \
             counts only the limited ones",
        )
        .with_callback(|gauge| gauge.observe(ratelimit::calls_in_flight(), &[]))
        .build();
    let sealed = {
        let seal = Arc::clone(&seal);
        meter
            .u64_observable_gauge("ferritor.sealed")
            .with_description("1 while sealed, 0 while unsealed")
            .with_callback(move |gauge| gauge.observe(u64::from(seal.is_sealed()), &[]))
            .build()
    };
    let vanished = {
        let seal = Arc::clone(&seal);
        meter
            .u64_observable_gauge("ferritor.kek.vanished")
            .with_description(
                "KEKs this server holds for reading only because the keys database lost them \
                 (absent while sealed): above 0, rewrap against this server before it seals",
            )
            .with_callback(move |gauge| {
                if let Some(count) = seal.vanished_kek_count() {
                    gauge.observe(count, &[]);
                }
            })
            .build()
    };
    let hold_pending = {
        let seal = Arc::clone(&seal);
        meter
            .u64_observable_gauge("ferritor.seal.hold_pending")
            .with_description(
                "Auto-unseal hold (or release) writes being retried after a seal (0 normally): \
                 until one lands, a restart could auto-unseal a server meant to stay sealed",
            )
            .with_callback(move |gauge| gauge.observe(seal.hold_pending(), &[]))
            .build()
    };
    let floor_pending = {
        let seal = Arc::clone(&seal);
        meter
            .u64_observable_gauge("ferritor.seal.floor_pending")
            .with_description(
                "Root-generation floor raises being retried after an init or a rekey (0 \
                 normally): until one lands, an older keys database could be put back",
            )
            .with_callback(move |gauge| gauge.observe(seal.root_floor_pending(), &[]))
            .build()
    };
    // A count, not one series per namespace: names never go into
    // attributes.
    let namespaces = {
        let seal = Arc::clone(&seal);
        meter
            .u64_observable_gauge("ferritor.namespaces")
            .with_description("Namespaces this server holds KEKs of (absent while sealed)")
            .with_callback(move |gauge| {
                if let Some(count) = seal.namespace_count() {
                    gauge.observe(count, &[]);
                }
            })
            .build()
    };
    let revision = {
        let seal = Arc::clone(&seal);
        meter
            .u64_observable_gauge("ferritor.policy.revision")
            .with_description(
                "The stored policies' verified revision in force (absent unless one is): a \
                 server lower than another for longer than the refresh interval saw a rollback",
            )
            .with_callback(move |gauge| {
                if let PolicyView::Loaded(set) = seal.policy_view() {
                    gauge.observe(set.revision, &[]);
                }
            })
            .build()
    };
    let stored_policies = {
        let seal = Arc::clone(&seal);
        meter
            .u64_observable_gauge("ferritor.policies")
            .with_description("Stored policies in force (absent unless verified)")
            .with_callback(move |gauge| {
                if let PolicyView::Loaded(set) = seal.policy_view() {
                    gauge.observe(u64::try_from(set.policies.len()).unwrap_or(u64::MAX), &[]);
                }
            })
            .build()
    };
    let mut gauges = vec![
        audit_queue,
        in_flight,
        sealed,
        vanished,
        floor_pending,
        hold_pending,
        namespaces,
        revision,
        stored_policies,
    ];
    if let Some(tls) = tls {
        let crl_tls = tls.clone();
        gauges.push(
            meter
                .u64_observable_gauge("ferritor.tls.crl.next_update")
                .with_unit("s")
                .with_description(
                    "When the first CRL in force is due for renewal (unix time): past it, it \
                     may be missing revocations",
                )
                .with_callback(move |gauge| {
                    if let Some(next_update) = crl_tls.crl_next_update() {
                        gauge.observe(next_update, &[]);
                    }
                })
                .build(),
        );
        gauges.push(
            meter
                .u64_observable_gauge("ferritor.server_certificate.expiry")
                .with_unit("s")
                .with_description("When the server certificate expires (unix time)")
                .with_callback(move |gauge| {
                    if let Some(expiry) = tls.certificate_expiry() {
                        gauge.observe(expiry, &[]);
                    }
                })
                .build(),
        );
    }
    gauges
}
