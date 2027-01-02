//! Reloading the settings while serving, and checking them without serving.
//!
//! A reload goes in whole or not at all: [`Running::prepare`] checks every
//! part of the new settings and reads every file a reload reads, changing
//! nothing; [`Running::apply`] then puts all of it in force. Anything wrong
//! (a typo, a certificate that isn't its key's, a CRL from another CA, a
//! JWKS file that doesn't parse) and the server keeps running as it was,
//! [`Running::refused`] saying so in the log, the audit log and the
//! `ferritor.config.refused` gauge. An identity provider that can't be
//! reached is no mistake of the settings': its keys are fetched after.
//!
//! [`check`] is `ferritor-server --check-config`: what startup would refuse,
//! without a database, a listener or a key service.

use std::path::Path;
use std::sync::Arc;

use crate::audit::{Gate, PolicyReload, parent_directory};
use crate::audit_syslog::{SyslogSettings, SyslogTarget, client_config};
use crate::config::{
    self, CertificatePem, Metrics, ReloadedPolicy, Settings, TlsSettings, WatchedFiles,
};
use crate::crl::CrlInfo;
use crate::dynamic::{Definitions, Roles};
use crate::error_chain;
use crate::generate::{Profile, Profiles};
use crate::identity::Identity;
use crate::identity::exchange::{self, Exchange};
use crate::metrics::metrics;
use crate::quota::{PathLimits, Quotas};
use crate::ratelimit::Limits;
use crate::rotation::{self, Rotation};
use crate::schedule::{Intervals, Schedule};
use crate::tls::{PreparedCertificate, PreparedCrls, ServerTls};

/// What a reload reloads into.
pub struct Running {
    pub gate: Arc<Gate>,
    /// `None`: dev mode.
    pub tls: Option<ServerTls>,
    /// `None`: started without `[identity]`.
    pub exchange: Option<Arc<Exchange>>,
    pub rotation: Arc<Rotation>,
    pub schedule: Arc<Schedule>,
    pub profiles: Arc<Profiles>,
    pub quotas: Arc<Quotas>,
    pub roles: Arc<Roles>,
}

/// New settings, all of them checked and their files read, nothing in force
/// yet.
pub struct Prepared {
    limits: Limits,
    rotation: rotation::Policy,
    intervals: Intervals,
    profiles: std::collections::BTreeMap<String, Profile>,
    quotas: PathLimits,
    definitions: Definitions,
    /// `None`: dev mode.
    policy: Option<ReloadedPolicy>,
    tls: Option<(PreparedCertificate, PreparedCrls)>,
    identity: PreparedIdentity,
}

enum PreparedIdentity {
    /// No section, before or after.
    Nothing,
    /// Added to a server started without it: it takes a restart.
    Added,
    /// `None`: the section removed.
    Reloaded(Box<(exchange::Prepared, Option<Identity>)>),
}

impl Running {
    /// `settings` checked against this server and the files they name read
    /// (through `files`), nothing changed; or everything found wrong.
    pub fn prepare(
        &self,
        settings: &Settings,
        files: &mut WatchedFiles,
    ) -> Result<Prepared, String> {
        // First: with the mode changed, the rest would only add noise.
        let policy = settings
            .authz_for_reload(self.tls.is_some())
            .map_err(|e| error_chain(&e))?;
        // Every file is read whatever another did, so all of them are
        // watched for the fix, and named in one go.
        let tls = match (&self.tls, &settings.tls) {
            (Some(tls), Some(table)) => Some(prepare_tls(table, tls, files)),
            _ => None,
        }
        .transpose();
        let identity = self.prepare_identity(settings, files);
        let (tls, identity) = match (tls, identity) {
            (Ok(tls), Ok(identity)) => (tls, identity),
            (Err(tls), Err(identity)) => return Err(format!("{tls}; {identity}")),
            (Err(error), _) | (_, Err(error)) => return Err(error),
        };
        Ok(Prepared {
            limits: settings.limits()?,
            rotation: settings.rotation()?,
            intervals: settings.schedule()?,
            profiles: settings.generate_profiles()?,
            quotas: settings.quotas()?,
            definitions: settings.dynamic()?,
            policy,
            tls,
            identity,
        })
    }

    /// Its listener needs a restart, as does adding the section to a server
    /// started without it.
    fn prepare_identity(
        &self,
        settings: &Settings,
        files: &mut WatchedFiles,
    ) -> Result<PreparedIdentity, String> {
        let identity = settings.identity()?;
        match &self.exchange {
            None if identity.is_some() => Ok(PreparedIdentity::Added),
            None => Ok(PreparedIdentity::Nothing),
            Some(exchange) => exchange
                .prepare(identity.clone(), files)
                .map(|prepared| PreparedIdentity::Reloaded(Box::new((prepared, identity)))),
        }
    }

    /// Puts `prepared` in force, each part logged and audited. The server
    /// certificate first, the one part that can still be refused (it
    /// expired since it was read), with nothing in force then. The CRLs
    /// next, then the `[[policy]]` with what `[identity]` admits, in one
    /// write, then the dynamic roles (a role given another group is never
    /// met by a grant taken away) and the exchange; only then the log.
    pub fn apply(&self, prepared: Prepared) -> Result<(), String> {
        let Prepared {
            limits,
            rotation,
            intervals,
            profiles,
            quotas,
            definitions,
            policy,
            tls,
            identity,
        } = prepared;
        let admitted = match &identity {
            PreparedIdentity::Reloaded(reloaded) => Some(reloaded.0.admitted()),
            PreparedIdentity::Nothing | PreparedIdentity::Added => None,
        };
        let reloaded = policy.as_ref().map(|policy| policy.info.clone());
        let policy = match policy {
            Some(ReloadedPolicy { authz, info }) => PolicyReload::Reloaded(authz, info),
            None => PolicyReload::Skipped("dev mode: no policy"),
        };
        // Everything that decides access, back to back: a log line between
        // two parts could block on a stalled stderr and hold one's new state
        // beside the other's old one.
        let tls = match (&self.tls, tls) {
            (Some(tls), Some((certificate, crls))) => {
                let fingerprint = tls
                    .commit_certificate(certificate)
                    .map_err(|e| error_chain(&e))?;
                Some((fingerprint, tls.commit_crls(crls)))
            }
            _ => None,
        };
        self.gate.reload_policy_with(policy, admitted);
        self.roles.reload(definitions);
        self.apply_identity(identity);
        if let Some((fingerprint, crls)) = tls {
            self.tls_reloaded(fingerprint, crls);
        }
        if let Some(info) = reloaded {
            tracing::info!(
                rules = info.rules,
                fingerprint = info.fingerprint,
                "reloaded the [[policy]]"
            );
        }
        tracing::info!(roles = ?self.roles.get().role_paths(), "reloaded the dynamic roles");
        self.gate.reload_limits(limits);
        tracing::info!(
            secret_days = rotation.secret_max_age_days,
            kek_days = rotation.kek_max_age_days,
            root_key_days = rotation.root_key_max_age_days,
            warn_days = rotation.warn_days,
            classes = ?rotation.classes(),
            "reloaded the rotation reminders' ages"
        );
        self.rotation.reload(rotation);
        tracing::info!(
            purge_minutes = intervals.purge_minutes,
            rewrap_minutes = intervals.rewrap_minutes,
            "reloaded the scheduled tasks' intervals"
        );
        self.schedule.reload(intervals);
        tracing::info!(
            profiles = ?profiles.keys().collect::<Vec<_>>(),
            "reloaded the generate profiles"
        );
        self.profiles.reload(profiles);
        self.quotas.reload(quotas);
        tracing::info!("reloaded the rate limits and the quotas");
        metrics().config_refused(false);
        Ok(())
    }

    /// Logs and audits the certificate and the CRLs now in force.
    fn tls_reloaded(&self, fingerprint: String, crls: Option<Vec<CrlInfo>>) {
        tracing::info!(fingerprint, "reloaded the server certificate");
        self.gate.certificate_reloaded(Ok(fingerprint));
        match &crls {
            Some(crls) => tracing::info!(
                crls = crls.len(),
                revoked = crls.iter().map(|crl| crl.revoked).sum::<usize>(),
                "reloaded the CRLs"
            ),
            None => tracing::info!("reloaded: no CRL file, no client certificate revoked"),
        }
        self.gate.revocation_reloaded(Ok(crls));
    }

    /// Puts `[identity]` in force for the exchange first, then logs.
    fn apply_identity(&self, identity: PreparedIdentity) {
        match (identity, &self.exchange) {
            (PreparedIdentity::Reloaded(reloaded), Some(exchange)) => {
                let (prepared, identity) = *reloaded;
                exchange.apply(prepared);
                if identity.is_none() {
                    tracing::warn!(
                        "[identity] was removed: nothing is exchanged, and no certificate it \
                         issued is accepted any more (its listener stays open until restart)"
                    );
                } else {
                    tracing::info!("reloaded [identity]");
                }
                self.gate.identity_reloaded(Ok(Ok(identity.as_ref())));
                // In a task of its own: a slow issuer holds up neither this
                // reload nor the next.
                let exchange = Arc::clone(exchange);
                tokio::spawn(async move { exchange.fetch_keys().await });
            }
            (PreparedIdentity::Added, _) => {
                let why = "[identity] was added: it takes effect on restart";
                tracing::warn!("{why}");
                self.gate.identity_reloaded(Ok(Err(why)));
            }
            (PreparedIdentity::Nothing | PreparedIdentity::Reloaded(..), _) => {}
        }
    }

    /// A reload refused, `error` saying why: everything stays as it was.
    /// Logged, audited as a failed reload of each part whose reload is
    /// audited, and shown by `ferritor.config.refused` until one goes in.
    pub fn refused(&self, error: &str) {
        tracing::error!(
            %error,
            "CONFIG NOT RELOADED: nothing of it is in force, still running as before; \
             `ferritor-server --check-config` says whether it would start with it"
        );
        metrics().config_refused(true);
        self.gate
            .reload_policy(PolicyReload::Failed(error.to_owned()));
        if self.tls.is_some() {
            self.gate.certificate_reloaded(Err(error.to_owned()));
            self.gate.revocation_reloaded(Err(error.to_owned()));
        }
        if self.exchange.is_some() {
            self.gate.identity_reloaded(Err(error.to_owned()));
        }
    }
}

/// The server certificate and key, and the CRLs, of `table`, read through
/// `files` and checked.
fn prepare_tls(
    table: &TlsSettings,
    tls: &ServerTls,
    files: &mut WatchedFiles,
) -> Result<(PreparedCertificate, PreparedCrls), String> {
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
    match (certificate, crls) {
        (Ok(certificate), Ok(crls)) => Ok((certificate, crls)),
        (Err(certificate), Err(crls)) => Err(format!("{certificate}; {crls}")),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

/// Everything startup would refuse in `settings` (loaded, so valid by
/// themselves) and the files they name, each mistake found: none if it's
/// empty. Opens no database, no listener and no audit log, and asks no
/// identity provider or key service. Inside the tokio runtime.
pub fn check(settings: &Settings, files: &mut WatchedFiles) -> Vec<String> {
    let mut wrong = Vec::new();
    match settings.security(files) {
        Ok(security) => {
            if let (Some(tls), Ok(Metrics::Prometheus(listener))) =
                (&security.tls, settings.metrics())
                && let Some(path) = &listener.client_ca
                && let Err(error) = config::read_named(path)
                    .map_err(|e| error_chain(&e))
                    .and_then(|pem| {
                        tls.for_metrics(Some(&pem))
                            .map(drop)
                            .map_err(|e| format!("metrics.client_ca: {}", error_chain(&e)))
                    })
            {
                wrong.push(error);
            }
        }
        Err(error) => wrong.push(error_chain(&error)),
    }
    wrong.extend(
        settings
            .audit_file
            .as_deref()
            .and_then(|path| check_audit_file(path).err()),
    );
    wrong.extend(check_audit_collectors(settings).err());
    if let Ok(chosen) = settings.metrics()
        && let Err(error) = crate::metrics::check(chosen.exporter())
    {
        wrong.push(format!("the metrics exporter: {}", error_chain(&error)));
    }
    if let Ok(Some(provider)) = settings.auto_unseal()
        && let Err(error) = provider.ensure_built()
    {
        wrong.push(error);
    }
    if let Ok(Some(identity)) = settings.identity()
        && let Err(error) = exchange::check_files(&identity, files)
    {
        wrong.push(error);
    }
    wrong
}

/// What would keep the audit log's file from being opened, as far as
/// looking tells: nothing is opened or created.
fn check_audit_file(path: &Path) -> Result<(), String> {
    if path.is_dir() {
        return Err(format!("audit_file: {} is a directory", path.display()));
    }
    let directory = parent_directory(path);
    if directory.is_dir() {
        return Ok(());
    }
    Err(format!(
        "audit_file: {} is no directory to put it in",
        directory.display()
    ))
}

/// The certificates `[audit_otlp]` and `[audit_syslog]` reach their
/// collectors with, read and used as the audit log would.
fn check_audit_collectors(settings: &Settings) -> Result<(), String> {
    let wrong = |section: &str, error: &(dyn std::error::Error + 'static)| {
        format!("{section}: {}", error_chain(error))
    };
    let mut errors = Vec::new();
    match settings.audit_otlp() {
        Ok(Some(otlp)) => errors.extend(otlp.collector().err().map(|e| wrong("audit_otlp", &e))),
        Ok(None) => {}
        Err(error) => errors.push(wrong("audit_otlp", &error)),
    }
    match settings.audit_syslog() {
        Ok(Some(SyslogSettings {
            target: SyslogTarget::Tcp { tls: Some(tls), .. },
            ..
        })) => errors.extend(client_config(&tls).err().map(|e| wrong("audit_syslog", &e))),
        Ok(_) => {}
        Err(error) => errors.push(wrong("audit_syslog", &error)),
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}
