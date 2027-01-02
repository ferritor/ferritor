use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use ferritor_core::audit_chain;
use ferritor_core::proto::v1::system_service_server::SystemServiceServer;
use ferritor_datastore::Datastore;
use ferritor_keystore::Keystore;
use ferritor_server::audit::{AuditLog, Drain, Gate, PolicyReload};
use ferritor_server::authz::{Action, StoredPolicies};
use ferritor_server::config::{
    self, AlsoWatch, CertificatePem, FileSettings, PrometheusListener, ReloadError, ReloadedPolicy,
    Settings, SettingsLookup, TlsSettings, WatchedFiles,
};
use ferritor_server::crl::StaleWatch;
use ferritor_server::destroy::Destroy;
use ferritor_server::dynamic::{Dynamic, Revoker, Roles};
use ferritor_server::generate::Profiles;
use ferritor_server::health::Readiness;
use ferritor_server::identity::Identity;
use ferritor_server::identity::exchange::{self, Exchange};
use ferritor_server::identity::trust::Admitted;
use ferritor_server::metrics::{Chosen, Exporting};
use ferritor_server::namespaces::Namespaces;
use ferritor_server::policies::Policies;
use ferritor_server::purge::Purge;
use ferritor_server::quota::{PathLimits, Quotas};
use ferritor_server::rewrap::Rewrap;
use ferritor_server::rotation::{Kind, Rotation, RotationCounts, SecretTallies, Tally};
use ferritor_server::schedule::{Schedule, Scheduler};
use ferritor_server::seal::{Seal, SealError};
use ferritor_server::secrets::Secrets;
use ferritor_server::tls;
use ferritor_server::tls::{CrlChange, PreparedCertificate, PreparedCrls, ServerTls};
use ferritor_server::watch::Watch;
use ferritor_server::{error_chain, grpc, http, keyring, metrics};
use jiff::Timestamp;
use secrecy::{ExposeSecret, SecretString};
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgConnection, PgPool};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tonic::service::Routes;
use tracing_subscriber::EnvFilter;

/// The ferritor server: gRPC and the JSON API on one port, the audit log in
/// its file or at a collector (stdout in dev mode), logs on stderr. Configured by `ferritor.toml` in the working
/// directory and `FERRITOR_*` environment variables
/// (https://ferritor.dev/reference/configuration), never by arguments.
#[derive(Parser)]
#[command(version)]
struct Args {}

// The images' static builds link musl, whose allocator made reads 2.8 times
// slower than glibc's (docs/src/content/docs/operations/performance.md).
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// A pool whose connections give up on their own: acquiring one is bounded,
/// and `statement_timeout` makes Postgres abandon a statement the client has
/// stopped waiting for. (The stores also bound every call client side, which
/// covers what Postgres can't see, like a network partition.)
async fn connect(
    url: &SecretString,
    timeout: Duration,
    max_connections: u32,
) -> anyhow::Result<PgPool> {
    let options = url.expose_secret().parse::<PgConnectOptions>()?.options([
        ("statement_timeout", timeout.as_millis()),
        // Safety net: a transaction left idle (say, a staged put held
        // across an unrelated await by future code) is rolled back.
        ("idle_in_transaction_session_timeout", timeout.as_millis()),
    ]);
    Ok(PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(timeout)
        .connect_with(options)
        .await?)
}

/// Generous: only reaching the database is bounded, not the migration.
const MIGRATION_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs migrations over a one-off connection without `statement_timeout`:
/// a large migration may legitimately take longer than any query should. Only
/// connecting is bounded, so an unreachable host fails startup instead of
/// hanging until the OS gives up on the TCP connect.
async fn migrate(url: &SecretString, migrator: &Migrator) -> anyhow::Result<()> {
    let mut connection = tokio::time::timeout(
        MIGRATION_CONNECT_TIMEOUT,
        PgConnection::connect(url.expose_secret()),
    )
    .await
    .context("timed out connecting")??;
    migrator.run(&mut connection).await?;
    connection.close().await?;
    Ok(())
}

/// Watches for SIGINT (Ctrl-C) and SIGTERM (how systemd, Docker and
/// Kubernetes stop a process) from the start, so a failure to install the
/// handlers stops startup rather than leaving a server that can't be
/// stopped gracefully. Catching them replaces the default "exit at once",
/// so this task must provide every way out:
///
/// - Before `serving` is set (migrating, connecting: possibly a 30 s wait
///   on an unreachable database), a signal exits at once: nothing is in
///   flight.
/// - While serving, the first signal starts a graceful drain (the returned
///   receiver resolves), because a call cut off midway is exactly when an
///   outcome becomes unclear to its caller (a put, or a rekey verify that
///   commits unseen). The drain is bounded by [`DRAIN_LIMIT`].
/// - A second signal exits almost at once, whatever is still running: it
///   only waits (at most [`SECOND_SIGNAL_FLUSH`]) for the audit log to
///   write what's queued, set in `audit` once the log exists. "Seal, then
///   stop" is exactly when a seal's entry may still be queued.
fn watch_signals(
    serving: Arc<AtomicBool>,
    audit: Arc<OnceLock<Drain>>,
) -> anyhow::Result<oneshot::Receiver<&'static str>> {
    let mut interrupt = signal(SignalKind::interrupt()).context("installing the SIGINT handler")?;
    let mut terminate =
        signal(SignalKind::terminate()).context("installing the SIGTERM handler")?;
    let (first, received) = oneshot::channel();
    tokio::spawn(async move {
        // 128 + the signal number, as if it had killed the process.
        let mut next = async || -> (&'static str, i32) {
            tokio::select! {
                _ = interrupt.recv() => ("SIGINT", 130),
                _ = terminate.recv() => ("SIGTERM", 143),
            }
        };
        let (signal, code) = next().await;
        if !serving.load(Ordering::SeqCst) {
            tracing::info!(signal, "stopped during startup");
            std::process::exit(code);
        }
        first.send(signal).ok();
        let (signal, code) = next().await;
        tracing::warn!(
            signal,
            "second signal: exiting now, without waiting for in-flight calls"
        );
        if let Some(drain) = audit.get()
            && !drain.clone().wait(SECOND_SIGNAL_FLUSH).await
        {
            tracing::error!("AUDIT LOG NOT FLUSHED before exiting: queued entries may be lost");
        }
        std::process::exit(code);
    });
    Ok(received)
}

/// How long a graceful shutdown waits for in-flight calls (the connections,
/// then the calls whose client left: `tls::Detach`): a client that stalls
/// mid-request (headers never finished) would otherwise hold the drain open
/// forever. After it, `main` stops waiting, but doesn't stop them: each
/// connection and each call runs in its own task, which ends only when the
/// process exits, after the audit drain. So an abandoned call can
/// still finish meanwhile (a put included), and its audit entry can land
/// after the drain's marker and be lost. A small window, and logged. With
/// the audit drain, well inside the 30 s Kubernetes allows before SIGKILL
/// (with `shutdown_delay_secs` on top: see [`KUBERNETES_GRACE`]).
const DRAIN_LIMIT: Duration = Duration::from_secs(15);

/// Kubernetes' default `terminationGracePeriodSeconds`: the time from
/// SIGTERM to SIGKILL. Startup warns if the shutdown delay, the drain and
/// the audit drain could together take longer.
const KUBERNETES_GRACE: Duration = Duration::from_secs(30);

/// How long shutdown waits for the last scrape (the last export:
/// `ferritor_metrics::FLUSH_LIMIT`).
const METRICS_FLUSH_LIMIT: Duration = ferritor_metrics::FLUSH_LIMIT;

/// Installs the exporter `[metrics]` chose (see `config::MetricsSettings`),
/// with the Prometheus listener's settings if that's the one.
fn start_metrics(
    chosen: &config::Metrics,
) -> anyhow::Result<(Exporting, Option<PrometheusListener>)> {
    let (exporter, listener) = match chosen {
        config::Metrics::OtlpIfConfigured => (Chosen::OtlpIfConfigured, None),
        config::Metrics::Otlp => (Chosen::Otlp, None),
        config::Metrics::Prometheus(listener) => (Chosen::Prometheus, Some(listener.clone())),
        config::Metrics::Off => (Chosen::Off, None),
    };
    let exporting = metrics::start(exporter).context("starting the metrics exporter")?;
    Ok((exporting, listener))
}

/// Warns if others than its owner may read the audit log's file: it names
/// every caller, path and decision.
fn warn_if_shared(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(metadata) = std::fs::metadata(path) {
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %path.display(),
                mode = format!("{mode:o}"),
                "the audit log file is readable by group or others (chmod 600 it)"
            );
        }
    }
}

/// How long a second signal waits for the audit log before exiting.
const SECOND_SIGNAL_FLUSH: Duration = Duration::from_secs(1);

/// What a SIGHUP reloads into besides the policies, the limits and the
/// certificates: each swapped whole when its settings check out.
struct Reloaded {
    rotation: Arc<Rotation>,
    schedule: Arc<Schedule>,
    profiles: Arc<Profiles>,
    quotas: Arc<Quotas>,
    roles: Arc<Roles>,
}

/// How often the settings file and the files it names are looked at.
const SETTINGS_CHECK: Duration = Duration::from_secs(5);

/// What a reload starts from: the files to watch, which settings file is
/// in force (`None`: none, the environment alone), and its settings in
/// force, which a reload whose file doesn't load whole falls back to,
/// setting by setting (what the server runs with, never a setting it
/// refused), and the `[tls]` table it runs with.
struct Watching {
    files: WatchedFiles,
    settings_file: Option<PathBuf>,
    in_force: FileSettings,
    tls: Option<TlsSettings>,
}

/// On every SIGHUP, and whenever the settings file or a file it names
/// changes (looked at every `SETTINGS_CHECK`: a ConfigMap's or a Secret's
/// update lands in the file without a signal), re-reads the settings and
/// reloads what can change while serving: the `[[policy]]` (swapped into
/// the gate) and, in secured mode, the server certificate and key (new
/// handshakes present them), so renewing a short-lived certificate needs
/// no restart, and the CRLs (for every request from now on, open
/// connections too). SIGHUP alone also reopens the audit log's file
/// (logrotate's signal) and refreshes the keyring and the stored policies.
/// Everything else takes effect on restart. Whatever fails to reload keeps
/// running as it was, and says so loudly; every attempt is audited, with
/// fingerprints.
async fn keep_reloading(
    mut hangup: Signal,
    watching: Watching,
    tls: Option<ServerTls>,
    seal: Arc<Seal>,
    gate: Arc<Gate>,
    exchange: Option<Arc<Exchange>>,
    reloaded: Reloaded,
) {
    let Reloaded {
        rotation,
        schedule,
        profiles,
        quotas,
        roles,
    } = reloaded;
    let Watching {
        files: mut watched,
        settings_file: mut settings_in_use,
        in_force: mut file_in_force,
        tls: mut tls_in_force,
    } = watching;
    // SIGHUP's own work in a task of its own, so a reload held up by a
    // file (a stuck network file system) never holds up the next signal's.
    let hangups = Arc::new(tokio::sync::Notify::new());
    tokio::spawn({
        let (seal, gate, hangups) = (Arc::clone(&seal), Arc::clone(&gate), Arc::clone(&hangups));
        async move {
            while hangup.recv().await.is_some() {
                // First, so everything the reload records lands in the new
                // file.
                gate.reopen_audit_log();
                // The keyring too: independent of the settings file. In its
                // own task, so the policy reload (how access is revoked in a
                // hurry) doesn't wait behind the admin lock or a slow keys
                // database.
                tokio::spawn({
                    let (seal, gate) = (Arc::clone(&seal), Arc::clone(&gate));
                    async move {
                        keyring::refresh(&seal, &gate, "sighup", None, true)
                            .await
                            .ok();
                        refresh_policies(&seal, &gate, "sighup", true).await;
                    }
                });
                // Then the reload: signals while one runs make one more.
                hangups.notify_one();
            }
        }
    });
    let mut ticks =
        tokio::time::interval_at(tokio::time::Instant::now() + SETTINGS_CHECK, SETTINGS_CHECK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The files looked at aside, with what they were looked at against: a
    // read that hangs never holds up a SIGHUP. One that hangs on files a
    // reload has replaced since is left to finish (it can't be cancelled)
    // while the new ones are looked at, never more than one so left.
    let mut looking: Option<(WatchedFiles, tokio::task::JoinHandle<WatchedFiles>)> = None;
    // A SIGHUP's look for the settings file that hasn't loaded yet (a
    // malformed new file, say): the reloads on a change go on looking, so
    // fixing that file brings it in, until one loads.
    let mut finding = false;
    let mut left: Option<tokio::task::JoinHandle<WatchedFiles>> = None;
    loop {
        let may_look = match &looking {
            None => true,
            Some((against, _)) => {
                *against != watched && left.as_ref().is_none_or(|task| task.is_finished())
            }
        };
        // The files as they are now, or `None` for a SIGHUP.
        let looked = tokio::select! {
            () = hangups.notified() => None,
            _ = ticks.tick(), if may_look => {
                if let Some((_, stale)) = looking.take() {
                    left = Some(stale);
                }
                let before = watched.clone();
                looking = Some((watched.clone(), tokio::task::spawn_blocking(move || before.again())));
                continue;
            }
            looked = async {
                match &mut looking {
                    Some((_, task)) => task.await,
                    None => std::future::pending().await,
                }
            } => {
                let Some((against, _)) = looking.take() else {
                    continue;
                };
                match looked {
                    // Looked at against what a reload has replaced since:
                    // the next tick looks again.
                    Ok(current) if against == watched => Some(current),
                    Ok(_) => continue,
                    Err(error) => {
                        tracing::error!(%error, "looking at the settings files failed");
                        continue;
                    }
                }
            }
        };
        // On SIGHUP, the audit log was reopened before any file is looked at.
        let current = match looked {
            Some(current) if current == watched => continue,
            Some(current) => {
                tracing::info!("the settings file, or a file it names, changed: reloading");
                Some(current)
            }
            None => None,
        };
        // Every file this reload reads, as a digest of the very bytes it
        // used: one changed while it's read (even changed and changed back)
        // is a change at the next check.
        let mut read = WatchedFiles::default();
        // A reload on a change reads the settings file in force alone:
        // which it is changes only at SIGHUP (or a restart), so one being
        // replaced (removed, then written) never hands the server to the
        // next name, nor another appearing stops its reloads.
        finding |= current.is_none();
        let lookup = if finding {
            SettingsLookup::Find
        } else {
            SettingsLookup::InForce(settings_in_use.as_deref())
        };
        let loaded = Settings::load_for_reload(lookup, &mut read, &file_in_force)
            .map_err(|e| error_chain(&ReloadError::Load(e)));
        // Only a file that loaded whole ends a SIGHUP's look: one whose own
        // settings were partly kept (a policy refused, say) mustn't take
        // over the reloads, so the look goes on, and taking that file away
        // finds the one before it again.
        if loaded.as_ref().is_ok_and(|reload| reload.kept.is_empty()) {
            settings_in_use = read.settings_file_used();
            finding = false;
        }
        let reload = match loaded {
            Ok(reload) => reload,
            Err(error) => {
                // Waits for the next change, not the next tick; the files it
                // didn't read as last looked at (looking again here could
                // hang on one: the check does it, aside).
                watched = read.or(current.unwrap_or_else(|| watched.clone()));
                tracing::error!(%error, "NOTHING RELOADED: still running as before");
                gate.reload_policy(PolicyReload::Failed(error.clone()));
                if tls.is_some() {
                    gate.certificate_reloaded(Err(error.clone()));
                    gate.revocation_reloaded(Err(error));
                }
                continue;
            }
        };
        // Each top-level setting that didn't load, as it was: the rest
        // went in without it.
        for (key, error) in &reload.kept {
            tracing::error!(%error, "`{key}` NOT RELOADED: still running the previous one");
        }
        let settings = &reload.settings;
        match settings.limits() {
            Ok(limits) => {
                tracing::info!("reloaded the rate limits");
                gate.reload_limits(limits);
            }
            Err(error) => {
                tracing::error!(%error, "RATE LIMITS NOT RELOADED: still running the previous ones");
            }
        }
        match settings.rotation() {
            Ok(policy) => {
                tracing::info!(
                    secret_days = policy.secret_max_age_days,
                    kek_days = policy.kek_max_age_days,
                    root_key_days = policy.root_key_max_age_days,
                    warn_days = policy.warn_days,
                    classes = ?policy.classes(),
                    "reloaded the rotation reminders' ages"
                );
                rotation.reload(policy);
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    "ROTATION AGES NOT RELOADED: still running the previous ones"
                );
            }
        }
        match settings.schedule() {
            Ok(intervals) => {
                tracing::info!(
                    purge_minutes = intervals.purge_minutes,
                    rewrap_minutes = intervals.rewrap_minutes,
                    "reloaded the scheduled tasks' intervals"
                );
                schedule.reload(intervals);
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    "SCHEDULE NOT RELOADED: still running the previous intervals"
                );
            }
        }
        let quotas_in = match settings.quotas() {
            Ok(limits) => {
                log_quotas(settings, "reloaded the quotas");
                quotas.reload(limits);
                true
            }
            Err(error) => {
                tracing::error!(%error, "QUOTAS NOT RELOADED: still running the previous ones");
                false
            }
        };
        match settings.generate_profiles() {
            Ok(loaded) => {
                tracing::info!(
                    profiles = ?loaded.keys().collect::<Vec<_>>(),
                    "reloaded the generate profiles"
                );
                profiles.reload(loaded);
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    "GENERATE PROFILES NOT RELOADED: still running the previous ones"
                );
            }
        }
        // The [[policy]] and [identity] together or neither: a rule written
        // for the new issuers (or their mappings) never in force with the
        // old ones, nor the reverse. [identity] is checked and its files
        // read first; what's left to apply can't fail. One exception: a
        // [[policy]] that only takes grants away goes in at once, before
        // [identity]'s files are read (one may hang, or not load): nothing
        // it allows needs the new [identity], and a revocation never waits.
        let policy = match reload.kept("policy") {
            Some(error) => Err(format!("[[policy]] didn't load: {error}")),
            None => settings
                .authz_for_reload(tls.is_some())
                .map_err(|e| error_chain(&e)),
        };
        // A new `issue` grant may be meant for the roles that didn't load
        // (one given another group): it never meets the ones in force. Any
        // other [[policy]] change goes in all the same.
        let policy = match (policy, reload.kept("dynamic")) {
            (Ok(Some(reloaded)), Some(error)) if adds_issue(&reloaded, &gate) => Err(format!(
                "not reloaded: it gives `issue` where the [[policy]] in force doesn't, and the \
                 [dynamic] it came with didn't load: {error}"
            )),
            (policy, _) => policy,
        };
        let policy = match policy {
            Ok(Some(reloaded)) if narrows(&reloaded, &gate) && !in_force(&reloaded, &gate) => {
                tracing::info!(
                    "the [[policy]] only takes grants away: in force before [identity] is read"
                );
                apply_policy(Some(reloaded), None, &gate);
                Ok(PolicyStep::InForce)
            }
            Ok(reloaded) => Ok(PolicyStep::Pending(reloaded)),
            Err(error) => Err(error),
        };
        let identity = match (&tls, reload.kept("identity")) {
            (Some(_), Some(error)) => Err(format!("[identity] didn't load: {error}")),
            (Some(_), None) => prepare_identity(settings, exchange.as_deref(), &mut read),
            (None, _) => Ok(IdentityReload::Nothing),
        };
        // Whether the [[policy]] is to go in (or is in already), decided
        // before anything is put in force: a [tls] change waits for it.
        let policy_goes_in = match &policy {
            Err(_) => false,
            Ok(PolicyStep::InForce | PolicyStep::Pending(None)) => true,
            Ok(PolicyStep::Pending(Some(reloaded))) => {
                in_force(reloaded, &gate)
                    || matches!(
                        identity,
                        Ok(IdentityReload::Nothing | IdentityReload::Prepared(..))
                    )
                    || narrows(reloaded, &gate)
            }
        };
        // Whether this reload's [[policy]] only gives grants: one that waits
        // took nothing away that CRLs refusing less might lean on.
        let policy_only_gives = matches!(
            &policy,
            Ok(PolicyStep::Pending(Some(reloaded))) if widens(reloaded, &gate)
        );
        if tls.is_some()
            && let Some(error) = reload.kept("tls")
        {
            report_tls_held(&format!("[tls] didn't load: {error}"), &gate);
        }
        // The [tls] files read and checked, nothing in force yet.
        let mut tls_plan = tls.as_ref().map(|tls| {
            stage_reload_tls(
                settings.tls.as_ref(),
                tls_in_force.as_ref(),
                policy_goes_in,
                tls,
                &gate,
                &mut read,
            )
        });
        // A [[policy]] giving grants waits for this reload's CRLs: the
        // [tls] it asked for (not one the load kept back), its CRLs loaded;
        // and its [identity] with it. One taking grants away, or the one in
        // force, never waits.
        let tls_table_in =
            reload.kept("tls").is_none() && tls_plan.as_ref().is_none_or(|plan| plan.asked_in);
        let mut policy = match policy {
            Ok(PolicyStep::Pending(Some(reloaded)))
                if policy_goes_in && !tls_table_in && !in_force(&reloaded, &gate) =>
            {
                Err(
                    "not reloaded: this reload's [tls] didn't go in whole, and it allows what \
                     the [[policy]] in force doesn't"
                        .to_owned(),
                )
            }
            policy => policy,
        };
        // The CRLs and the grants in the order that never, even for a
        // moment, lets in what neither the old pair nor the new allows:
        // refusals added before grants, grants taken away before refusals
        // dropped. A [[policy]] both giving and taking grants away with
        // CRLs both adding and dropping refusals has no such order: it
        // waits, and so does a new [tls] table it came with.
        let mut policy_first = false;
        if policy_goes_in
            && let Ok(PolicyStep::Pending(Some(reloaded))) = &policy
            && !in_force(reloaded, &gate)
            && let (Some(tls), Some(plan)) = (&tls, &mut tls_plan)
            && let Some(crls) = &plan.crls
        {
            match crls.change_from(tls) {
                CrlChange::Tightens => {}
                _ if widens(reloaded, &gate) => {}
                CrlChange::Relaxes => policy_first = true,
                CrlChange::Both => {
                    policy = Err(
                        "not reloaded: it gives some grants and takes others away, and \
                         this reload's CRLs refuse some certificates and let others in, so \
                         neither can go in first; change them in reloads of their own"
                            .to_owned(),
                    );
                    if plan.table.as_ref() != tls_in_force.as_ref() {
                        tracing::error!(
                            "[tls] NOT RELOADED: it waits for the [[policy]] it came with; the \
                             files of the [tls] in force read again"
                        );
                        report_tls_held(
                            "the [[policy]] it came with gives some grants and takes others \
                             away, and its CRLs refuse some certificates and let others in",
                            &gate,
                        );
                        *plan = stage_in_force(tls_in_force.as_ref(), tls, &gate, &mut read);
                    }
                }
            }
        }
        // A new table's certificate first, before anything else of this
        // reload, whichever order the CRLs and the grants take: one that
        // expired as it went in leaves the table in force, its CRLs too,
        // and a [[policy]] giving grants waits for them, as above.
        let whole = tls.is_some()
            && tls_plan
                .as_ref()
                .is_some_and(|plan| plan.table != tls_in_force);
        let table_in = match (&tls, &mut tls_plan) {
            (Some(tls), Some(plan)) if whole => commit_new_certificate(plan, tls, &gate),
            _ => true,
        };
        if !table_in {
            policy_first = false;
            if let Ok(PolicyStep::Pending(Some(reloaded))) = &policy
                && !in_force(reloaded, &gate)
            {
                policy = Err(
                    "not reloaded: this reload's [tls] didn't go in whole, and it allows what \
                     the [[policy]] in force doesn't"
                        .to_owned(),
                );
            }
            // The table in force stays: its files read again, so a
            // revocation published there (a CRL file both tables name, say)
            // still goes in, under the hold below.
            if let (Some(tls), Some(plan)) = (&tls, &mut tls_plan) {
                *plan = stage_in_force(tls_in_force.as_ref(), tls, &gate, &mut read);
            }
        }
        // While this reload's [[policy]] doesn't go in, its CRLs never let
        // in a certificate refused now: the grants it took away may be what
        // made that safe (one only giving grants took none). Refusing more
        // goes in whatever the policy does.
        if (!policy_goes_in || policy.is_err())
            && !policy_only_gives
            && let (Some(tls), Some(plan)) = (&tls, &mut tls_plan)
            && plan
                .crls
                .take_if(|crls| crls.change_from(tls) != CrlChange::Tightens)
                .is_some()
        {
            let error = "not reloaded: it would let in client certificates refused now, and \
                         the [[policy]] it came with didn't go in"
                .to_owned();
            tracing::error!(%error, "CRL NOT RELOADED: still checking against the previous one");
            gate.revocation_reloaded(Err(error));
        }
        let commit_rest = |plan: &mut Option<TlsPlan>| {
            if let (Some(tls), Some(plan)) = (&tls, plan) {
                commit_tls(plan, tls, &gate);
            }
        };
        if !policy_first {
            commit_rest(&mut tls_plan);
        }
        // What went in: the [[policy]] (or was in already), and [identity].
        let (fetch, policy_in, identity_in) = match (policy, identity) {
            (Ok(policy), Ok(IdentityReload::Added)) => {
                let policy_in = match policy {
                    PolicyStep::Pending(policy) => apply_policy_alone(
                        policy,
                        "[identity] was added: it takes effect on restart",
                        &gate,
                    ),
                    PolicyStep::InForce => true,
                };
                (
                    apply_identity(IdentityReload::Added, &gate),
                    policy_in,
                    false,
                )
            }
            (Ok(policy), Ok(identity)) => {
                // What [identity] admits goes in with the [[policy]], in one
                // write: no request is admitted by one reload and decided
                // by the other.
                let admitted = match &identity {
                    IdentityReload::Prepared(_, prepared) => Some(prepared.0.admitted()),
                    IdentityReload::Nothing | IdentityReload::Added => None,
                };
                match policy {
                    PolicyStep::Pending(policy) => apply_policy(policy, admitted, &gate),
                    // Already in force: what [identity] admits goes in with
                    // it now, in one write all the same.
                    PolicyStep::InForce => {
                        if admitted.is_some() {
                            gate.reload_policy_with(
                                PolicyReload::Skipped(
                                    "in force already, before [identity]: it only takes \
                                     grants away",
                                ),
                                admitted,
                            );
                        }
                    }
                }
                (apply_identity(identity, &gate), true, true)
            }
            (Err(error), identity) => {
                tracing::error!(%error, "POLICY NOT RELOADED: still running the previous one");
                gate.reload_policy(PolicyReload::Failed(error.clone()));
                let identity_in = match identity {
                    Ok(IdentityReload::Prepared(..)) => {
                        let error = format!(
                            "not reloaded without the [[policy]], which didn't go in: {error}"
                        );
                        tracing::error!(%error, "[identity] NOT RELOADED: still running the previous one");
                        gate.identity_reloaded(Err(error));
                        false
                    }
                    Err(error) => {
                        tracing::error!(%error, "[identity] NOT RELOADED: still running the previous one");
                        gate.identity_reloaded(Err(error));
                        false
                    }
                    // Nothing to put in force, or added: it takes a restart.
                    Ok(identity) => {
                        let nothing = matches!(identity, IdentityReload::Nothing);
                        apply_identity(identity, &gate);
                        nothing
                    }
                };
                (false, false, identity_in)
            }
            (Ok(policy), Err(error)) => {
                tracing::error!(%error, "[identity] NOT RELOADED: still running the previous one");
                gate.identity_reloaded(Err(error.clone()));
                let policy_in = match policy {
                    PolicyStep::Pending(policy) => apply_policy_alone(
                        policy,
                        &format!("[identity] didn't load: {error}"),
                        &gate,
                    ),
                    PolicyStep::InForce => true,
                };
                (false, policy_in, false)
            }
        };
        if policy_first {
            commit_rest(&mut tls_plan);
        }
        // After the [[policy]] they came with, and never without it: a role
        // given another group may lean on a grant taken away.
        let dynamic_in = match settings.dynamic() {
            Ok(definitions) if policy_in => {
                tracing::info!(roles = ?definitions.role_paths(), "reloaded the dynamic roles");
                roles.reload(definitions);
                true
            }
            Ok(_) => {
                tracing::error!(
                    "DYNAMIC ROLES NOT RELOADED: they wait for the [[policy]], which didn't go \
                     in; still running the previous ones"
                );
                false
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    "DYNAMIC ROLES NOT RELOADED: still running the previous ones"
                );
                false
            }
        };
        if table_in && let Some(plan) = &tls_plan {
            tls_in_force = plan.table.clone();
        }
        // In a task of its own: a slow issuer holds up neither this
        // reload nor the next.
        if fetch && let Some(exchange) = &exchange {
            let exchange = Arc::clone(exchange);
            tokio::spawn(async move { exchange.fetch_keys().await });
        }
        // An [identity] that didn't go in leaves the one in force, its JWKS
        // files read again where they are (a rotation there still lands).
        if !identity_in && let Some(exchange) = &exchange {
            for error in exchange.reread_files(&mut read) {
                tracing::error!(
                    %error,
                    "the [identity] in force: a JWKS file didn't load, its keys as they were"
                );
            }
        }
        // The settings in force are what the server runs with: a setting
        // it refused stays as it was there, so a later reload falling back
        // to them never takes it for in force (a CRL's removal held back,
        // say, never comes in with another edit).
        let mut running = reload.file.clone();
        if !policy_in {
            running.keep("policy", &file_in_force);
        }
        if !identity_in {
            running.keep("identity", &file_in_force);
        }
        if tls.is_some() && tls_in_force.as_ref() != settings.tls.as_ref() {
            running.keep("tls", &file_in_force);
        }
        if !quotas_in {
            running.keep("quota", &file_in_force);
        }
        if !dynamic_in {
            running.keep("dynamic", &file_in_force);
        }
        // Unless that doesn't load (a mode change refused, say, its other
        // settings in with the old [tls] and [[policy]]): then the previous
        // ones, moved toward it setting by setting as far as they load, so a
        // setting that went in (a quota) is never taken for one that didn't.
        file_in_force = if running.loads() {
            running
        } else {
            file_in_force.toward(&running)
        };
        // The files of the [tls] and [identity] in force too, read again
        // above while a new one waits.
        let mut in_force_files: Vec<PathBuf> =
            tls_in_force.iter().flat_map(TlsSettings::files).collect();
        if let Some(exchange) = &exchange {
            in_force_files.extend(exchange.identity_in_force().jwks_files());
        }
        watched = read.for_settings(
            settings,
            &AlsoWatch {
                in_force: &in_force_files,
                every_settings_file: finding,
            },
        );
    }
}

/// A reload's `[tls]`: the table to run with, its certificate and CRLs
/// staged (`None`: that part didn't load, and the one in force stays), and
/// whether it's the table this reload asked for, its CRLs loaded.
struct TlsPlan {
    table: Option<TlsSettings>,
    certificate: Option<PreparedCertificate>,
    crls: Option<PreparedCrls>,
    asked_in: bool,
}

/// The `[tls]` table to run with after a reload, its files staged. `new`
/// (the settings') only if this reload's `[[policy]]` goes in (`policy_in`:
/// dropping a CRL may lean on rules taking the revoked identities' grants
/// away, which mustn't be left out while the CRL goes) and its files all
/// load: a new table goes in whole or not at all. Else the table in force,
/// its files read again where they are, each part on its own (a renewed
/// certificate never waits for a broken CRL file, nor a revocation for a
/// broken certificate file), and the next reload tries the new table again.
/// Every failure is logged and audited here.
fn stage_reload_tls(
    new: Option<&TlsSettings>,
    in_force: Option<&TlsSettings>,
    policy_in: bool,
    tls: &ServerTls,
    gate: &Gate,
    files: &mut WatchedFiles,
) -> TlsPlan {
    let asked = match (new, in_force) {
        (None, _) => {
            tracing::error!(
                "[tls] NOT RELOADED: the settings no longer have it, and changing modes needs a \
                 restart; the files of the [tls] in force read again"
            );
            None
        }
        (Some(new), Some(old)) if new != old && !policy_in => {
            tracing::error!(
                "[tls] NOT RELOADED: it waits for the [[policy]] it came with, which didn't go \
                 in; the files of the [tls] in force read again"
            );
            None
        }
        (Some(new), _) => Some(new),
    };
    let Some(new) = asked else {
        report_tls_held(
            if new.is_none() {
                "the settings no longer have it: changing modes needs a restart"
            } else {
                "it waits for the [[policy]] it came with, which didn't go in"
            },
            gate,
        );
        return stage_in_force(in_force, tls, gate, files);
    };
    let staged = stage_tls(new, tls, files);
    if in_force.is_none_or(|old| old == new) {
        return plan_from(staged, Some(new.clone()), true, gate);
    }
    match staged {
        StagedTls {
            certificate: Ok(certificate),
            crls: Ok(crls),
        } => TlsPlan {
            table: Some(new.clone()),
            certificate: Some(certificate),
            crls: Some(crls),
            asked_in: true,
        },
        StagedTls { certificate, crls } => {
            tracing::error!(
                "[tls] NOT RELOADED: its files didn't load; the files of the [tls] in force read \
                 again"
            );
            let certificate = certificate.err().unwrap_or_else(|| {
                "not reloaded: the new [tls] table's CRL file didn't load".to_owned()
            });
            let crl = crls.err().unwrap_or_else(|| {
                "not reloaded: the new [tls] table's certificate didn't load".to_owned()
            });
            report_certificate(Err(certificate), gate);
            report_crls(Err(crl), gate);
            stage_in_force(in_force, tls, gate, files)
        }
    }
}

/// The `[tls]` table in force, its files read again where they are and
/// staged, each part on its own.
fn stage_in_force(
    in_force: Option<&TlsSettings>,
    tls: &ServerTls,
    gate: &Gate,
    files: &mut WatchedFiles,
) -> TlsPlan {
    match in_force {
        Some(table) => plan_from(
            stage_tls(table, tls, files),
            Some(table.clone()),
            false,
            gate,
        ),
        None => TlsPlan {
            table: None,
            certificate: None,
            crls: None,
            asked_in: false,
        },
    }
}

/// A plan of `table`'s staged parts, each failure logged and audited.
fn plan_from(staged: StagedTls, table: Option<TlsSettings>, asked: bool, gate: &Gate) -> TlsPlan {
    let certificate = staged
        .certificate
        .map_err(|error| report_certificate(Err(error), gate))
        .ok();
    let crls = staged
        .crls
        .map_err(|error| report_crls(Err(error), gate))
        .ok();
    TlsPlan {
        table,
        certificate,
        asked_in: asked && crls.is_some(),
        crls,
    }
}

/// A `[tls]` table's certificate and CRLs, read and checked, not yet in
/// force: each, or why it didn't load.
struct StagedTls {
    certificate: Result<PreparedCertificate, String>,
    crls: Result<PreparedCrls, String>,
}

/// The server certificate and key, and the CRLs, of `table`, read through
/// `files` and checked, nothing put in force. Every file is read before
/// anything is checked, the certificate's validity last (and again when it
/// goes in).
fn stage_tls(table: &TlsSettings, tls: &ServerTls, files: &mut WatchedFiles) -> StagedTls {
    let pem = table.certificate(files).map_err(|e| error_chain(&e));
    let crl_pem = table.crl_pem(files).map_err(|e| error_chain(&e));
    let crls = crl_pem.and_then(|pem| {
        tls.prepare_crls(pem.as_deref())
            .map_err(|e| error_chain(&e))
    });
    let certificate = pem.and_then(|CertificatePem { cert, key }| {
        tls.prepare_certificate(&cert, &key)
            .map_err(|e| error_chain(&e))
    });
    StagedTls { certificate, crls }
}

/// Presents a new table's certificate, before the rest of the reload:
/// whether it went in. One that expired since it was read takes nothing of
/// the table in (its CRLs dropped from the plan, audited as not reloaded):
/// the caller stages the table in force again in its place.
fn commit_new_certificate(plan: &mut TlsPlan, tls: &ServerTls, gate: &Gate) -> bool {
    let Some(certificate) = plan.certificate.take() else {
        plan.crls = None;
        return false;
    };
    match tls.commit_certificate(certificate) {
        Ok(fingerprint) => {
            report_certificate(Ok(fingerprint), gate);
            true
        }
        Err(error) => {
            tracing::error!("[tls] NOT RELOADED: its certificate expired as it went in");
            report_certificate(
                Err(format!(
                    "expired since it was read: {}",
                    error_chain(&error)
                )),
                gate,
            );
            plan.crls = None;
            report_crls(
                Err("not reloaded: the new [tls] table's certificate expired".to_owned()),
                gate,
            );
            false
        }
    }
}

/// Puts a plan's staged parts left in force (the CRLs first), and logs and
/// audits each.
fn commit_tls(plan: &mut TlsPlan, tls: &ServerTls, gate: &Gate) {
    if let Some(crls) = plan.crls.take() {
        report_crls(Ok(tls.commit_crls(crls)), gate);
    }
    if let Some(certificate) = plan.certificate.take() {
        report_certificate(
            tls.commit_certificate(certificate)
                .map_err(|e| format!("expired since it was read: {}", error_chain(&e))),
            gate,
        );
    }
}

/// Audits a new `[tls]` table held back (`why`), the one in force kept:
/// its own files' reload is audited after.
fn report_tls_held(why: &str, gate: &Gate) {
    let error = format!("the new [tls] not reloaded: {why}");
    gate.certificate_reloaded(Err(error.clone()));
    gate.revocation_reloaded(Err(error));
}

/// Logs and audits a certificate reload.
fn report_certificate(reloaded: Result<String, String>, gate: &Gate) {
    match &reloaded {
        Ok(fingerprint) => tracing::info!(fingerprint, "reloaded the server certificate"),
        Err(error) => {
            tracing::error!(%error, "CERTIFICATE NOT RELOADED: still presenting the previous one");
        }
    }
    gate.certificate_reloaded(reloaded);
}

/// Logs and audits a CRL reload.
fn report_crls(reloaded: Result<Option<Vec<ferritor_server::crl::CrlInfo>>, String>, gate: &Gate) {
    match &reloaded {
        Ok(Some(crls)) => tracing::info!(
            crls = crls.len(),
            revoked = crls.iter().map(|crl| crl.revoked).sum::<usize>(),
            "reloaded the CRLs"
        ),
        Ok(None) => tracing::info!("reloaded: no CRL file, no client certificate revoked"),
        Err(error) => {
            tracing::error!(%error, "CRL NOT RELOADED: still checking against the previous one");
        }
    }
    gate.revocation_reloaded(reloaded);
}

/// Logs the quotas in force: the default, and how many namespaces have
/// their own (never which).
fn log_quotas(settings: &Settings, message: &'static str) {
    tracing::info!(
        max_paths_per_namespace = settings.quota.max_paths_per_namespace,
        namespaces_with_their_own = settings.quota.namespace.len(),
        "{message}"
    );
}

/// The `[[policy]]` reloaded, put in force, with what `[identity]` now
/// admits (`None`: as it is).
fn apply_policy(policy: Option<ReloadedPolicy>, admitted: Option<Arc<Admitted>>, gate: &Gate) {
    match policy {
        Some(ReloadedPolicy { authz, info }) => {
            tracing::info!(
                rules = info.rules,
                fingerprint = info.fingerprint,
                "reloaded the [[policy]]"
            );
            gate.reload_policy_with(PolicyReload::Reloaded(authz, info), admitted);
        }
        None => {
            tracing::info!("dev mode: no policy to reload");
            gate.reload_policy_with(PolicyReload::Skipped("dev mode: no policy"), admitted);
        }
    }
}

/// Where a reload's `[[policy]]` is: to put in force (with `[identity]`,
/// or alone), or in force already (it only took grants away).
enum PolicyStep {
    Pending(Option<ReloadedPolicy>),
    InForce,
}

/// Whether `reloaded` only takes grants away from the `[[policy]]` in force
/// (`Policy::only_narrows`): it allows nothing new whatever `[identity]`
/// admits.
fn narrows(reloaded: &ReloadedPolicy, gate: &Gate) -> bool {
    reloaded.authz.as_policy().is_some_and(|new| {
        gate.in_force()
            .current()
            .authz
            .as_policy()
            .is_some_and(|before| new.only_narrows(before))
    })
}

/// Whether `reloaded` gives `issue` where the `[[policy]]` in force
/// doesn't (`Policy::adds`).
fn adds_issue(reloaded: &ReloadedPolicy, gate: &Gate) -> bool {
    reloaded.authz.as_policy().is_some_and(|new| {
        gate.in_force()
            .current()
            .authz
            .as_policy()
            .is_some_and(|before| new.adds(Action::Issue, before))
    })
}

/// Whether `reloaded` only gives grants: the `[[policy]]` in force takes
/// none away from it (`Policy::only_narrows`, the other way round).
fn widens(reloaded: &ReloadedPolicy, gate: &Gate) -> bool {
    reloaded.authz.as_policy().is_some_and(|new| {
        gate.in_force()
            .current()
            .authz
            .as_policy()
            .is_some_and(|before| before.only_narrows(new))
    })
}

/// Whether `reloaded` is the `[[policy]]` in force, by its fingerprint.
fn in_force(reloaded: &ReloadedPolicy, gate: &Gate) -> bool {
    gate.in_force()
        .current()
        .authz
        .as_policy()
        .and_then(|policy| policy.info().ok())
        .is_some_and(|info| info.fingerprint == reloaded.info.fingerprint)
}

/// A reloaded `[[policy]]` whose `[identity]` can't go in with it (`why`):
/// put in force only if it takes grants away from the one in force
/// (`Policy::only_narrows`), which allows nothing new whatever `[identity]`
/// admits, so a revocation never waits for a broken `[identity]`; else not
/// reloaded. Whether it went in.
fn apply_policy_alone(policy: Option<ReloadedPolicy>, why: &str, gate: &Gate) -> bool {
    let Some(reloaded) = &policy else {
        // Dev mode: no rules to compare.
        apply_policy(policy, None, gate);
        return true;
    };
    if narrows(reloaded, gate) {
        tracing::warn!(
            why,
            "the [[policy]] goes in without [identity]: it only takes grants away"
        );
        apply_policy(policy, None, gate);
        true
    } else {
        let error = format!(
            "not reloaded without [identity] ({why}): it allows what the [[policy]] in force \
             doesn't"
        );
        tracing::error!(%error, "POLICY NOT RELOADED: still running the previous one");
        gate.reload_policy(PolicyReload::Failed(error));
        false
    }
}

/// What a reload does with `[identity]`, decided before anything is put in
/// force.
enum IdentityReload<'a> {
    /// No section, before or after.
    Nothing,
    /// Added to a server started without it: it takes a restart.
    Added,
    /// Checked and its files' keys loaded (`None`: the section removed).
    Prepared(&'a Exchange, Box<(exchange::Prepared, Option<Identity>)>),
}

/// The `[identity]` part of a reload, up to what can fail: issuers,
/// mappings, cutoffs and their files' keys (see `Exchange::prepare`). Its
/// listener needs a restart, as does adding the section to a server
/// started without it.
fn prepare_identity<'a>(
    settings: &Settings,
    exchange: Option<&'a Exchange>,
    files: &mut WatchedFiles,
) -> Result<IdentityReload<'a>, String> {
    let identity = settings.identity()?;
    let Some(exchange) = exchange else {
        return Ok(if identity.is_some() {
            IdentityReload::Added
        } else {
            IdentityReload::Nothing
        });
    };
    let prepared = exchange.prepare(identity.clone(), files)?;
    Ok(IdentityReload::Prepared(
        exchange,
        Box::new((prepared, identity)),
    ))
}

/// Puts a prepared `[identity]` in force; whether its URL issuers' keys
/// are then to be fetched.
fn apply_identity(identity: IdentityReload<'_>, gate: &Gate) -> bool {
    match identity {
        IdentityReload::Nothing => false,
        IdentityReload::Added => {
            tracing::warn!("[identity] was added: it takes effect on restart");
            gate.identity_reloaded(Ok(Err("[identity] was added: it takes effect on restart")));
            false
        }
        IdentityReload::Prepared(exchange, prepared) => {
            let (prepared, identity) = *prepared;
            exchange.apply(prepared);
            if identity.is_none() {
                tracing::warn!(
                    "[identity] was removed: nothing is exchanged, and no certificate it issued \
                     is accepted any more (its listener stays open until restart)"
                );
            } else {
                tracing::info!("reloaded [identity]");
            }
            gate.identity_reloaded(Ok(Ok(identity.as_ref())));
            true
        }
    }
}

/// Fetches the URL issuers' keys again every [`exchange::REFRESH`].
async fn refresh_issuer_keys_periodically(exchange: Arc<Exchange>) {
    let mut ticks = tokio::time::interval(exchange::REFRESH);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick is immediate; the keys were just loaded.
    ticks.tick().await;
    loop {
        ticks.tick().await;
        exchange.refresh().await;
    }
}

/// How often the CRLs in force are checked for going stale.
const CRL_STALE_CHECK: Duration = Duration::from_secs(60);

/// Warns once when a CRL in force passes its `nextUpdate` while serving
/// (one already stale at load was warned about then): it's still used, but
/// may be missing revocations. Checked every [`CRL_STALE_CHECK`].
async fn warn_when_crls_go_stale(tls: ServerTls) {
    let mut ticks = tokio::time::interval(CRL_STALE_CHECK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut watch = StaleWatch::default();
    loop {
        ticks.tick().await;
        let crls = tls.crls().unwrap_or_default();
        let now = Timestamp::now().as_second();
        for stale in watch.check(&crls, now) {
            tracing::warn!(
                issuer = stale.issuer,
                next_update = stale.next_update,
                "a CRL in force went past its nextUpdate: still used, but it may be missing \
                 revocations (renew it: the server picks the new file up)"
            );
        }
    }
}

/// The auto-unseal provider `config` names, in a build that has it.
async fn auto_unseal_provider(
    config: &ferritor_server::auto_unseal::ProviderConfig,
) -> anyhow::Result<Arc<dyn ferritor_server::auto_unseal::AutoUnseal>> {
    match config {
        #[cfg(feature = "aws-kms")]
        ferritor_server::auto_unseal::ProviderConfig::AwsKms(aws) => {
            Ok(Arc::new(ferritor_server::aws_kms::AwsKms::new(aws).await))
        }
        #[cfg(feature = "gcp-kms")]
        ferritor_server::auto_unseal::ProviderConfig::GcpKms(gcp) => Ok(Arc::new(
            ferritor_server::gcp_kms::GcpKms::new(gcp)
                .context("auto-unseal with Google Cloud KMS")?,
        )),
        #[cfg_attr(
            all(feature = "aws-kms", feature = "gcp-kms"),
            expect(unreachable_patterns, reason = "a build with every provider")
        )]
        other => anyhow::bail!(
            "seal.provider = \"{}\", but this build has no support for it (built without \
             its feature: `aws-kms`, `gcp-kms`)",
            other.provider()
        ),
    }
}

/// Refreshes the keyring every `every` while unsealed (see
/// `ferritor_server::keyring`), so a rotation by another server is picked up
/// even by a server that only writes (it would otherwise keep wrapping new
/// DEKs with its old active KEK). A run of failures (a rekey elsewhere, say)
/// is audited once, at its start; each is logged.
async fn refresh_keyring_periodically(seal: Arc<Seal>, gate: Arc<Gate>, every: Duration) {
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick is immediate; the keyring was just loaded (or isn't).
    ticks.tick().await;
    let mut failing = false;
    loop {
        ticks.tick().await;
        match keyring::refresh(&seal, &gate, "periodic", None, !failing).await {
            Ok(_) => failing = false,
            Err(SealError::Sealed) => {}
            Err(_) => failing = true,
        }
    }
}

/// How often the whole stored set is re-read and re-verified even if its
/// revision didn't change, so a row edited behind the server's back is
/// caught within this, independent of the revision poll and the keyring
/// refresh (either may be turned off).
const POLICY_REVERIFY: Duration = Duration::from_secs(60);

async fn reverify_policies_periodically(seal: Arc<Seal>, gate: Arc<Gate>) {
    let mut ticks = tokio::time::interval(POLICY_REVERIFY);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick is immediate; the set was just loaded (or isn't).
    ticks.tick().await;
    loop {
        ticks.tick().await;
        refresh_policies(&seal, &gate, "periodic", true).await;
    }
}

/// Ends rate-limit episodes that went quiet, reporting them, and forgets
/// idle callers (see `ratelimit`).
/// How often the rotation reminders are counted: their gauges move by the
/// day, so a coarse interval costs the databases almost nothing.
const ROTATION_COUNT_EVERY: Duration = Duration::from_secs(300);

/// Counts the rotation reminders for their gauges (`metrics::observe_rotation`),
/// at once and every [`ROTATION_COUNT_EVERY`], under the policy in force at
/// each count. A count that fails keeps the last one and says so.
async fn count_rotation_periodically(
    store: Datastore,
    keys: Keystore,
    rotation: Arc<Rotation>,
    counts: Arc<RotationCounts>,
) {
    let mut every = tokio::time::interval(ROTATION_COUNT_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // How many secrets were flagged with a class the config lacks at the
    // last count: warned of when it changes, not every count.
    let mut unknown_before = 0;
    loop {
        every.tick().await;
        let policy = rotation.policy();
        let now = jiff::Timestamp::now();
        match count_secrets(&store, &policy, now).await {
            Ok(tallies) => {
                if tallies.unknown_class != unknown_before && tallies.unknown_class > 0 {
                    tracing::warn!(
                        secrets = tallies.unknown_class,
                        "secrets are flagged with a rotation class this server's config doesn't \
                         have ([rotation_class]): they count by the shortest age; add the class \
                         back, or flag them again (`ferritor list --flagged`)"
                    );
                }
                unknown_before = tallies.unknown_class;
                counts.set_secrets(tallies);
            }
            Err(error) => tracing::warn!(
                error = %error_chain(&error),
                "the rotation reminders' secrets count failed: the gauges keep the last one"
            ),
        }
        match keys.rotation_ages().await {
            Ok(ages) => {
                counts.set_keks(Tally::of(
                    &policy,
                    Kind::Kek,
                    ages.keks.iter().map(|kek| kek.created_at),
                    now,
                ));
                counts.set_root_key(Tally::of(&policy, Kind::RootKey, ages.root_key, now));
            }
            Err(error) => tracing::warn!(
                error = %error_chain(&error),
                "the rotation reminders' KEK and root key count failed: the gauges keep the last one"
            ),
        }
    }
}

/// The secrets' rotation count, by class (`rotation::class_name`): every
/// class the policy has, `default` included, even at 0, so a gauge drops
/// to 0 rather than stop reporting; `unknown` only when some are.
async fn count_secrets(
    store: &Datastore,
    policy: &ferritor_server::rotation::Policy,
    now: jiff::Timestamp,
) -> Result<SecretTallies, ferritor_datastore::DatastoreError> {
    let cutoffs = ferritor_server::rotation::secret_cutoffs(policy, now);
    let known: Vec<_> = cutoffs
        .known
        .iter()
        .map(|(class, c)| (class.clone(), c.overdue_at, c.due_soon_at))
        .collect();
    let rows = store
        .rotation_counts(
            &known,
            (cutoffs.unknown.overdue_at, cutoffs.unknown.due_soon_at),
        )
        .await?;
    let mut tallies = SecretTallies::default();
    for (class, _) in &cutoffs.known {
        tallies.by_class.insert(
            ferritor_server::rotation::class_name(Some(class)).to_owned(),
            Tally::default(),
        );
    }
    for row in rows {
        if row.class.is_none() {
            tallies.unknown_class = row.flagged;
        }
        tallies.by_class.insert(
            ferritor_server::rotation::class_name(row.class.as_deref()).to_owned(),
            Tally {
                overdue: row.overdue,
                due_soon: row.due_soon,
            },
        );
    }
    Ok(tallies)
}

async fn end_quiet_limits(gate: Arc<Gate>) {
    let mut ticks = tokio::time::interval(Duration::from_secs(2));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        gate.end_quiet_limits(std::time::Instant::now());
    }
}

/// Polls the stored policies' revision, reloading them on a change: the
/// longest a change through another server takes to reach this one.
async fn poll_policies(seal: Arc<Seal>, gate: Arc<Gate>, every: Duration) {
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        refresh_policies(&seal, &gate, "poll", false).await;
    }
}

/// Reloads the stored policies (see `Seal::refresh_policies`) and records
/// what happened.
async fn refresh_policies(seal: &Seal, gate: &Gate, trigger: &'static str, full: bool) {
    match seal.refresh_policies(full).await {
        Ok(refresh) => gate.stored_policies_reloaded(trigger, &refresh),
        Err(e) => {
            // The keys database didn't answer: the set in force stays.
            tracing::warn!(trigger, error = %error_chain(&e), "couldn't check the stored policies");
            metrics::metrics().reload("policy_store", "failed");
        }
    }
}

/// How long a request waits for its audit entry to be written before it's
/// refused as unaudited. Writing a line takes microseconds; this only fires
/// when the audit log's file (or stdout) is stalled.
const AUDIT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long shutdown waits for the audit writer to finish its queue.
const AUDIT_DRAIN_LIMIT: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // First of all, before anything secret is read (the `.env` below may
    // hold database passwords): no core dumps, no same-user ptrace or
    // /proc/<pid>/mem. The environment is in memory from the start, so this
    // covers it too.
    ferritor_server::forbid_memory_access()
        .context("making the process undumpable (PR_SET_DUMPABLE)")?;
    // Before anything else is read: `--version` and `--help` print and exit
    // (to stdout, which carries the audit log only once the server runs),
    // and any other argument is refused, never silently ignored.
    Args::parse();
    // Development convenience: the workspace `.env`, if any, in debug builds
    // only. dotenvy searches the working directory and every parent, so a
    // release build run from /srv/ferritor would otherwise quietly load
    // /srv/.env, another application's, and any FERRITOR_* lines in it.
    if cfg!(debug_assertions) {
        dotenvy::dotenv().ok();
    }
    // Stderr. Stdout carries the audit log in dev mode without an audit
    // device, and nothing at all otherwise.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        // No colour codes in a file or the journal.
        .with_ansi(std::io::stderr().is_terminal())
        .with_env_filter(
            // sqlx logs routine migration notices at INFO, tokio-postgres a
            // target's.
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn,tokio_postgres=warn")),
        )
        .init();
    let serving = Arc::new(AtomicBool::new(false));
    let audit_for_signals = Arc::new(OnceLock::new());
    let first_signal = watch_signals(Arc::clone(&serving), Arc::clone(&audit_for_signals))?;
    // Installed now: SIGHUP's default action would end the process.
    let hangup = signal(SignalKind::hangup()).context("installing the SIGHUP handler")?;
    // Every file a reload reads again, as a digest of the bytes read now.
    let mut read = WatchedFiles::default();
    let (settings, file_settings) = Settings::load(&mut read).context("loading settings")?;
    let security = settings
        .security(&mut read)
        .context("setting up TLS and the policy")?;
    // Before anything records (nothing above does): instruments bind to the
    // provider in place when they're created.
    let (exporting, prometheus) = start_metrics(&settings.metrics().map_err(anyhow::Error::msg)?)?;
    let (database_timeout, lock_timeout) = (settings.database_timeout(), settings.lock_timeout());
    migrate(&settings.keys_database_url, &ferritor_keystore::MIGRATOR)
        .await
        .context("migrating the keys database")?;
    migrate(&settings.data_database_url, &ferritor_datastore::MIGRATOR)
        .await
        .context("migrating the data database")?;
    let keys_pool = connect(
        &settings.keys_database_url,
        database_timeout,
        settings.keys_database_max_connections,
    )
    .await
    .context("connecting to the keys database")?;
    let data_pool = connect(
        &settings.data_database_url,
        database_timeout,
        settings.data_database_max_connections,
    )
    .await
    .context("connecting to the data database")?;

    // The revision floors (stored policies, issuing keys) and the root
    // commitments live in the data database, out of a keys-database
    // writer's reach (see `policy_store::RevisionFloor`, `root_ledger`).
    let floors = Datastore::new(data_pool.clone()).with_timeout(database_timeout);
    // For the rotation reminders' count: metadata only, sealed or not.
    let rotation_keys = Keystore::new(keys_pool.clone()).with_timeout(database_timeout);
    let seal = Seal::new(Keystore::new(keys_pool).with_timeout(database_timeout))
        .with_commit_check_timeout(lock_timeout)
        .with_revision_floor(Arc::new(floors.clone()))
        .with_root_ledger(Arc::new(floors));
    // Auto-unseal ([seal]): the provider's client now; its first call when
    // the loop below starts.
    let seal = Arc::new(match settings.auto_unseal().map_err(anyhow::Error::msg)? {
        Some(config) => {
            let region = match &config {
                ferritor_server::auto_unseal::ProviderConfig::AwsKms(aws) => Some(&aws.region),
                ferritor_server::auto_unseal::ProviderConfig::GcpKms(_) => None,
            };
            tracing::info!(
                provider = config.provider(),
                region,
                "auto-unseal: the server unseals itself at start (the shares stay the recovery \
                 path)"
            );
            seal.with_auto_unseal(auto_unseal_provider(&config).await?)
        }
        None => seal,
    });
    // The policy (secured mode) or allow-everything (dev mode, loopback
    // only), each decision recorded in the audit log.
    match &security.audit_key {
        Some(key) => tracing::info!(
            key = audit_chain::key_fingerprint(&key.verifying_key()),
            "audit log checkpoints signed (verify with `ferritor audit verify --public-key`)"
        ),
        None => tracing::warn!(
            "dev mode without audit_signing_key: the audit log is chained but unsigned, so edits \
             to it can't be proven"
        ),
    }
    let audit_otlp = settings
        .audit_otlp()
        .context("reading [audit_otlp]'s files")?;
    let audit_syslog = settings
        .audit_syslog()
        .context("reading [audit_syslog]'s files")?;
    if settings.audit_file.is_none() && audit_otlp.is_none() && audit_syslog.is_none() {
        tracing::info!(
            "dev mode without audit_file, [audit_otlp] or [audit_syslog]: the audit log goes to \
             stdout"
        );
    }
    let syslog_target = settings.audit_syslog.as_ref().map(|syslog| {
        syslog
            .socket
            .as_ref()
            .map(|socket| socket.display().to_string())
            .or_else(|| syslog.endpoint.clone())
            .unwrap_or_default()
    });
    let collector = audit_otlp.as_ref().map(|otlp| otlp.endpoint.clone());
    let file_options = settings.audit_file_options().map_err(anyhow::Error::msg)?;
    let rotation = file_options.rotation;
    let (audit, audit_drain) = AuditLog::open(
        settings
            .audit_file
            .as_deref()
            .map(|path| (path, file_options)),
        audit_otlp,
        audit_syslog,
        AUDIT_TIMEOUT,
        security.audit_key.clone(),
    )
    .context("starting the audit log")?;
    if let Some(path) = &settings.audit_file {
        warn_if_shared(path);
        tracing::info!(
            path = %path.display(),
            max_bytes = rotation.map(|r| r.max_bytes),
            keep = rotation.map(|r| r.keep),
            sync = file_options.sync,
            "audit log to its file (reopened on SIGHUP)"
        );
    }
    if let Some(target) = syslog_target {
        tracing::info!(
            target,
            "audit log to syslog: requests are refused while it can't be sent there (syslog \
             acknowledges nothing: what the daemon drops isn't known)"
        );
    }
    if let Some(endpoint) = collector {
        tracing::info!(
            endpoint,
            "audit log to the collector over OTLP: requests are refused while it doesn't \
             acknowledge their entries"
        );
    }
    audit_for_signals.set(audit_drain.clone()).ok();
    let gate = Arc::new(Gate::new(security.authz, audit));
    gate.policy_loaded(security.policy.as_ref());
    // Workload identity (secured mode only, checked when the settings
    // loaded): the exchange, and the TLS layer's trust in what it issues.
    let identity = settings.identity().map_err(anyhow::Error::msg)?;
    let exchange = match identity {
        Some(identity) => {
            let addr = identity.listen_addr;
            let exchange =
                Exchange::new_watched(Arc::clone(&seal), Arc::clone(&gate), identity, &mut read)
                    .await
                    .map_err(anyhow::Error::msg)
                    .context("loading [identity]")?;
            Some((addr, Arc::new(exchange)))
        }
        None => None,
    };
    // Rate limits (see `ratelimit`), checked when the settings loaded.
    let limits = settings.limits().map_err(anyhow::Error::msg)?;
    // The rotation reminders' ages, swapped on SIGHUP.
    let policy = settings.rotation().map_err(anyhow::Error::msg)?;
    tracing::info!(
        secret_days = policy.secret_max_age_days,
        kek_days = policy.kek_max_age_days,
        root_key_days = policy.root_key_max_age_days,
        warn_days = policy.warn_days,
        classes = ?policy.classes(),
        "rotation reminders (reloaded with the settings; a reminder, never a refusal)"
    );
    let rotation = Arc::new(Rotation::new(policy));
    // The scheduled tasks' intervals, swapped on SIGHUP.
    let intervals = settings.schedule().map_err(anyhow::Error::msg)?;
    tracing::info!(
        purge_minutes = intervals.purge_minutes,
        rewrap_minutes = intervals.rewrap_minutes,
        "scheduled tasks (reloaded with the settings; one schedule shared by every server)"
    );
    let schedule = Arc::new(Schedule::new(intervals));
    // The generate profiles, swapped on SIGHUP.
    let loaded = settings.generate_profiles().map_err(anyhow::Error::msg)?;
    tracing::info!(
        profiles = ?loaded.keys().collect::<Vec<_>>(),
        "generate profiles (reloaded with the settings)"
    );
    let profiles = Arc::new(Profiles::new(loaded));
    // Dynamic credentials' targets and roles, swapped on SIGHUP.
    let definitions = settings.dynamic().map_err(anyhow::Error::msg)?;
    tracing::info!(
        roles = ?definitions.role_paths(),
        "dynamic roles (reloaded with the settings)"
    );
    let roles = Arc::new(Roles::new(definitions));
    // The quotas per namespace, swapped on SIGHUP.
    let limits_per_namespace: PathLimits = settings.quotas().map_err(anyhow::Error::msg)?;
    log_quotas(&settings, "quotas (reloaded with the settings)");
    let quotas = Arc::new(Quotas::new(limits_per_namespace));
    tracing::info!(
        server_max_in_flight = limits.server_max_in_flight.get(),
        "rate limits in force (reloaded with the settings; the server-wide cap at restart)"
    );
    gate.use_limits(limits, database_timeout);
    tokio::spawn(end_quiet_limits(Arc::clone(&gate)));
    let _gauges = metrics::observe(Arc::clone(&seal), security.tls.clone(), Arc::clone(&gate));
    if let Some(tls) = &security.tls {
        gate.certificate_loaded(&tls.certificate_fingerprint());
        let crls = tls.crls();
        match &crls {
            Some(crls) => tracing::info!(
                crls = crls.len(),
                revoked = crls.iter().map(|crl| crl.revoked).sum::<usize>(),
                "client certificates checked against CRLs (reloaded when their files change)"
            ),
            None => tracing::info!(
                "no [tls] crl: client certificates can't be revoked, only expire (keep them short-lived)"
            ),
        }
        gate.revocation_loaded(crls);
    }
    if let Some(tls) = &security.tls {
        tokio::spawn(warn_when_crls_go_stale(tls.clone()));
    }
    // The exchange's own listener: TLS, no client certificate (the token is
    // the credential), the same server certificate.
    let exchange_serving = match (&exchange, &security.tls) {
        (Some((addr, exchange)), Some(tls)) => {
            tls.use_workload_trust(exchange.trust());
            tokio::spawn(refresh_issuer_keys_periodically(Arc::clone(exchange)));
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("listening on {addr} ([identity] listen_addr)"))?;
            let tls = tls
                .without_client_auth()
                .context("setting up the [identity] listener's TLS")?;
            tracing::info!(%addr, "serving the workload token exchange");
            Some((
                listener,
                tls,
                Routes::new(grpc::identity_service(Arc::clone(exchange))),
            ))
        }
        _ => None,
    };
    // The Prometheus scrape's own listener (see `tls::serve_metrics`).
    let metrics_serving = match (exporting.scrape(), &prometheus) {
        (Some(scrape), Some(listener)) => {
            let addr = listener.addr;
            let tls = if listener.tls {
                let server_tls = security
                    .tls
                    .as_ref()
                    .context("metrics over TLS without [tls] (refused when loading)")?;
                let client_ca = listener
                    .client_ca
                    .as_deref()
                    .map(|path| {
                        std::fs::read(path).with_context(|| {
                            format!("reading metrics.client_ca {}", path.display())
                        })
                    })
                    .transpose()?;
                Some(
                    server_tls
                        .for_metrics(client_ca.as_deref())
                        .context("setting up the [metrics] listener's TLS")?,
                )
            } else {
                None
            };
            let bound = TcpListener::bind(addr)
                .await
                .with_context(|| format!("listening on {addr} ([metrics] listen_addr)"))?;
            if tls.is_none() && !ferritor_server::config::is_loopback(addr.ip()) {
                tracing::warn!(
                    %addr,
                    "serving metrics in plaintext off loopback (metrics.tls = false): anyone who \
                     reaches the port reads them, the sealed state and request rates included"
                );
            }
            tracing::info!(
                %addr,
                tls = tls.is_some(),
                client_certificates = listener.client_ca.is_some(),
                "serving metrics for Prometheus (GET /metrics)"
            );
            Some((bound, tls, scrape.clone().router()))
        }
        _ => None,
    };
    let settings_file = read.settings_file_used();
    tokio::spawn(keep_reloading(
        hangup,
        Watching {
            settings_file,
            files: read.for_settings(&settings, &AlsoWatch::default()),
            in_force: file_settings,
            tls: settings.tls.clone(),
        },
        security.tls.clone(),
        Arc::clone(&seal),
        Arc::clone(&gate),
        exchange.as_ref().map(|(_, exchange)| Arc::clone(exchange)),
        Reloaded {
            rotation: Arc::clone(&rotation),
            schedule: Arc::clone(&schedule),
            profiles: Arc::clone(&profiles),
            quotas: Arc::clone(&quotas),
            roles: Arc::clone(&roles),
        },
    ));
    if settings.keyring_refresh_secs > 0 {
        tokio::spawn(refresh_keyring_periodically(
            Arc::clone(&seal),
            Arc::clone(&gate),
            Duration::from_secs(settings.keyring_refresh_secs),
        ));
    }
    let datastore = Datastore::new(data_pool)
        .with_timeout(database_timeout)
        .with_lock_timeout(lock_timeout)
        .with_max_versions(settings.max_versions);
    let rewrap = Arc::new(Rewrap::new(Arc::clone(&seal), datastore.clone()));
    tracing::info!(
        max_versions = settings.max_versions,
        purge_deleted_after_days = settings.purge_deleted_after_days,
        "retention: live versions kept per secret (0: all), days a deleted version is kept"
    );
    if settings.purge_deleted_after_days == 0 {
        tracing::warn!(
            "purge_deleted_after_days is 0: every deleted secret version can be purged at once, \
             leaving no window to restore one"
        );
    }
    let purge = Arc::new(Purge::new(
        Arc::clone(&seal),
        datastore.clone(),
        settings.purge_retention(),
    ));
    let destroy = Arc::new(Destroy::new(Arc::clone(&seal), datastore.clone()));
    // Purge and rewrap on the shared schedule (see `schedule`), stopped when
    // the drain starts: a run under way ends at its next pass.
    let scheduler_stop = CancellationToken::new();
    let scheduler = Arc::new(Scheduler::new(
        Arc::clone(&seal),
        datastore.clone(),
        Arc::clone(&purge),
        Arc::clone(&rewrap),
        Arc::clone(&gate),
        Arc::clone(&schedule),
    ));
    let _schedule_gauges = metrics::observe_schedule(scheduler.states());
    let scheduler_ended = tokio::spawn(scheduler.keep_running(scheduler_stop.clone()));
    // Serving that ends for any reason (a listener failing, not only a
    // signal) stops it too, or the wait for it below would never end.
    let stop_scheduler = scheduler_stop.clone();
    let namespaces = Arc::new(Namespaces::new(Arc::clone(&seal), datastore.clone()));
    // WatchSecrets' change feed (see `watch`).
    let watch = Watch::new();
    let _watch_gauges = metrics::observe_watch(Arc::clone(&watch));
    let rotation_counts = Arc::new(RotationCounts::default());
    let _rotation_gauges = metrics::observe_rotation(Arc::clone(&rotation_counts));
    tokio::spawn(count_rotation_periodically(
        datastore.clone(),
        rotation_keys,
        Arc::clone(&rotation),
        rotation_counts,
    ));
    tokio::spawn(Arc::clone(&watch).run(datastore.clone()));
    let secrets = Arc::new(
        Secrets::new(Arc::clone(&seal), datastore.clone(), Arc::clone(&gate))
            .with_watch(Arc::clone(&watch))
            .with_rotation(Arc::clone(&rotation))
            .with_profiles(profiles)
            .with_quotas(quotas),
    );
    let dynamic = Arc::new(
        Dynamic::new(
            Arc::clone(&secrets),
            datastore.clone(),
            Arc::clone(&gate),
            roles,
        )
        .map_err(anyhow::Error::msg)?,
    );
    // Drops the logins of leases that ended, until the drain starts.
    let revoker = Revoker::new(Arc::clone(&dynamic));
    let _lease_gauges = metrics::observe_leases(revoker.gauges());
    let revoker_ended = tokio::spawn(revoker.keep_running(scheduler_stop.clone()));
    let revoker_stopped = scheduler_stop.clone();
    // The stored policies decide what the config rules don't (secret
    // actions only), once unsealed and verified.
    gate.use_stored_policies(Arc::clone(&seal) as Arc<dyn StoredPolicies>);
    // Unseals through the configured service whenever sealed, unless held.
    tokio::spawn(ferritor_server::auto_unseal::keep_unsealed(
        Arc::clone(&seal),
        Arc::clone(&gate),
        datastore.clone(),
    ));
    let policies = Arc::new(Policies::new(Arc::clone(&seal), Arc::clone(&gate)));
    tokio::spawn(reverify_policies_periodically(
        Arc::clone(&seal),
        Arc::clone(&gate),
    ));
    if settings.policy_refresh_secs > 0 {
        tokio::spawn(poll_policies(
            Arc::clone(&seal),
            Arc::clone(&gate),
            Duration::from_secs(settings.policy_refresh_secs),
        ));
    }
    if security.tls.is_none()
        && let Ok(stored) = seal.keystore().policy_snapshot().await
        && !stored.policies.is_empty()
    {
        tracing::warn!(
            count = stored.policies.len(),
            "stored policies exist, but dev mode doesn't enforce them (everyone may do \
             everything); `ferritor policy check` evaluates them as secured mode would"
        );
    }

    let mode = if security.tls.is_some() {
        "TLS with client certificates and the [[policy]]"
    } else {
        "dev mode: plaintext, everyone allowed, loopback only"
    };
    let listener = TcpListener::bind(settings.listen_addr)
        .await
        .with_context(|| format!("listening on {}", settings.listen_addr))?;
    // One port: the JSON API's routes, plus gRPC's services.
    let readiness = Readiness::new(Arc::clone(&seal));
    let routes = Routes::from(http::router(
        Arc::clone(&secrets),
        Arc::clone(&readiness),
        Arc::clone(&policies),
        Arc::clone(&dynamic),
    ))
    .add_service(readiness.grpc().await)
    .add_service(SystemServiceServer::new(
        grpc::System::new(seal, rewrap, purge, destroy, namespaces, datastore, gate)
            .with_rotation(rotation),
    ))
    .add_service(grpc::secrets_service(secrets))
    .add_service(grpc::policy_service(policies))
    .add_service(grpc::dynamic_service(dynamic));
    tracing::info!(addr = %settings.listen_addr, mode, "serving gRPC and the JSON API; sealed");
    let shutdown_delay = Duration::from_secs(settings.shutdown_delay_secs);
    if shutdown_delay + DRAIN_LIMIT + AUDIT_DRAIN_LIMIT > KUBERNETES_GRACE {
        tracing::warn!(
            shutdown_delay_secs = settings.shutdown_delay_secs,
            "the shutdown delay, the drain ({DRAIN_LIMIT:?}) and the audit drain \
             ({AUDIT_DRAIN_LIMIT:?}) can take longer than Kubernetes' default 30 s before \
             SIGKILL: raise terminationGracePeriodSeconds to match"
        );
    }
    let (draining, drain_started) = oneshot::channel::<()>();
    // Both listeners drain together.
    let drain = CancellationToken::new();
    let exchange_drain = drain.clone().cancelled_owned();
    let shutdown = async move {
        let Ok(signal) = first_signal.await else {
            // The watcher is gone (it only ever ends the process).
            return std::future::pending().await;
        };
        // First of all: the readiness check says NOT_SERVING (503). The
        // drain itself tells connected clients to stop (GOAWAY, closed
        // keep-alives) and accepts no new connection; the delay keeps
        // serving meanwhile, for load balancers still routing here.
        readiness.shutting_down();
        if !shutdown_delay.is_zero() {
            tracing::info!(
                signal,
                "shutting down: not ready any more; still serving for {shutdown_delay:?} so \
                 load balancers stop routing here, then draining (a second signal exits at \
                 once)"
            );
            tokio::time::sleep(shutdown_delay).await;
        }
        tracing::info!(
            signal,
            "shutting down: not ready any more, draining in-flight calls (at most \
             {DRAIN_LIMIT:?}; a second signal exits at once)"
        );
        draining.send(()).ok();
        drain.cancel();
        scheduler_stop.cancel();
        // Watch streams last as long as their clients: ended now, or they'd
        // hold the drain open to its limit.
        watch.close();
    };
    let deadline = async {
        if drain_started.await.is_ok() {
            tokio::time::sleep(DRAIN_LIMIT).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    serving.store(true, Ordering::SeqCst);
    let served = tls::serve(
        tls::server(security.max_connection_age, security.connection_age_grace),
        routes,
        listener,
        security.tls,
        shutdown,
    );
    let exchange_served = async {
        match exchange_serving {
            Some((listener, tls, routes)) => {
                tls::serve(
                    tls::server(security.max_connection_age, security.connection_age_grace),
                    routes,
                    listener,
                    Some(tls),
                    exchange_drain,
                )
                .await
            }
            None => Ok(()),
        }
    };
    // The scrape keeps answering through the drain, when in-flight calls and
    // the audit queue matter most: stopped only once the rest has ended.
    let metrics_stop = CancellationToken::new();
    let metrics_served = metrics_serving.map(|(listener, tls, routes)| {
        let stop = metrics_stop.clone().cancelled_owned();
        tokio::spawn(async move {
            let served = tls::serve_metrics(routes, listener, tls, stop).await;
            if let Err(e) = &served {
                tracing::error!(error = %error_chain(e), "the metrics listener stopped");
            }
        })
    });
    // A scheduled run under way ends at its next pass (stopped when the
    // drain starts), recording its end and queuing its outcome before the
    // audit drain below: waited for with the calls, under the same limit.
    // Bounded on its own (a listener that fails sends no drain signal, so
    // the deadline below never starts), from when it's told to stop, never
    // before: it runs for as long as the server serves.
    let scheduler_stopped = stop_scheduler.clone();
    let revoker_ended = async {
        revoker_stopped.cancelled().await;
        match tokio::time::timeout(DRAIN_LIMIT, revoker_ended).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::error!(error = %e, "revoking leases stopped abnormally"),
            Err(_) => tracing::warn!(
                "leases still being revoked after {DRAIN_LIMIT:?}: no longer waiting; another \
                 server, or this one's next start, tries them again"
            ),
        }
    };
    let scheduler_ended = async {
        let mut scheduler_ended = scheduler_ended;
        tokio::select! {
            ended = &mut scheduler_ended => {
                if let Err(e) = ended {
                    tracing::error!(error = %e, "the scheduler stopped abnormally");
                }
                return;
            }
            () = scheduler_stopped.cancelled() => {}
        }
        match tokio::time::timeout(DRAIN_LIMIT, scheduler_ended).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::error!(error = %e, "the scheduler stopped abnormally"),
            Err(_) => tracing::warn!(
                "a scheduled run still under way after {DRAIN_LIMIT:?}: no longer waiting for \
                 it; its lease runs out, and the task is retried later"
            ),
        }
    };
    tokio::select! {
        (served, (), ()) = async {
            tokio::join!(
                async {
                    let served = tokio::try_join!(served, exchange_served);
                    stop_scheduler.cancel();
                    served
                },
                scheduler_ended,
                revoker_ended
            )
        } => {
            served.context("serving")?;
        }
        () = deadline => tracing::warn!(
            "calls still open after {DRAIN_LIMIT:?} (a client stalled mid-request?): no longer \
             waiting for them; they end when the process exits"
        ),
    }
    // Everything queued so far gets written (a last seal's entry may be in
    // it), even if a connection abandoned at the deadline still holds a gate.
    if !audit_drain.wait(AUDIT_DRAIN_LIMIT).await {
        tracing::error!(
            "AUDIT LOG NOT FLUSHED: the writer didn't finish within {AUDIT_DRAIN_LIMIT:?}; \
             queued entries (a seal's, possibly) are lost"
        );
    }
    metrics_stop.cancel();
    if let Some(metrics_served) = metrics_served
        && tokio::time::timeout(METRICS_FLUSH_LIMIT, metrics_served)
            .await
            .is_err()
    {
        tracing::warn!("a scrape still open after {METRICS_FLUSH_LIMIT:?}: not waiting for it");
    }
    exporting.finish().await;
    tracing::info!("shut down");
    Ok(())
}
