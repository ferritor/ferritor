//! Settings: optional `ferritor.toml` in the working directory, overridden by
//! `FERRITOR_*` environment variables (e.g. `FERRITOR_KEYS_DATABASE_URL`; nested
//! keys with `__`, e.g. `FERRITOR_TLS__CERT`). Policies are TOML only.
//!
//! Two modes, and nothing in between:
//! - **dev**: no `[tls]` and no `[[policy]]`. Plaintext (gRPC and the JSON
//!   API), everyone allowed, so only on loopback (`ensure_loopback`).
//! - **secured**: `[tls]` (client certificates required), at least one
//!   `[[policy]]`, `audit_signing_key` (the audit log's checkpoints are
//!   signed) and `audit_file` (the audit log's own file). Any address. The allow-everything authorizer is never built
//!   in this mode.
//!
//! Anything else (TLS without a policy, a policy without TLS) refuses to
//! start.
//!
//! Misspelled settings: an unknown top-level key in `ferritor.toml` refuses to
//! start ([`KNOWN_KEYS`]), as do unknown keys inside `[tls]`,
//! `[[policy]]` and `[quota]`. Environment variables get no such check: the CLI's
//! `FERRITOR_ADDR`, `FERRITOR_CA`, `FERRITOR_CERT` and `FERRITOR_KEY` share the prefix
//! and may well be set in the same shell or `.env`, so a misspelled
//! `FERRITOR_…` variable is silently ignored.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::DecodePrivateKey;
use secrecy::SecretString;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::authz::{AllowAll, Authorizer};
use crate::policy::{self, Policy, PolicyInfo};
use crate::{identity, ratelimit, tls};

#[derive(Debug, Deserialize)]
pub struct Settings {
    /// Where gRPC and the JSON API listen (one port). Loopback only in dev
    /// mode. Defaults to 127.0.0.1:7070.
    pub listen_addr: SocketAddr,
    /// Database URLs can carry a password; `SecretString` redacts them in
    /// `Debug`.
    pub keys_database_url: SecretString,
    pub data_database_url: SecretString,
    /// The most connections each pool opens to its database. A put holds a
    /// data-database connection for its whole transaction, so
    /// `data_database_max_connections` caps the writes in flight; past it,
    /// requests wait for a connection (up to `database_timeout_ms`, then
    /// `UNAVAILABLE`). Every server opens its own pools: keep the sum over
    /// all servers below Postgres's `max_connections`. Default 10 each; at
    /// least 1.
    pub keys_database_max_connections: u32,
    pub data_database_max_connections: u32,
    /// Upper bound on any one database call, client side, plus the pool's
    /// connection-acquire timeout and Postgres's `statement_timeout`.
    /// Default 5000.
    pub database_timeout_ms: u64,
    /// How long to wait for a lock held by another transaction: another put
    /// to the same path, or an unconfirmed rekey commit. Must be below
    /// `database_timeout_ms`, so a busy lock is reported as such rather than
    /// as an unresponsive database. Default 2000.
    pub lock_timeout_ms: u64,
    /// How long a deleted secret version is kept before `Purge` may remove
    /// it for good. Default 30. Until then it can be restored (`ferritor
    /// restore`): this is the window to undo a delete or a trim. 0 makes
    /// every deletion purgeable at once (logged as a warning at startup, in
    /// case it's a mistake).
    pub purge_deleted_after_days: u32,
    /// Live versions kept per secret path: each put marks the older ones
    /// deleted (they're purged after `purge_deleted_after_days`, like any
    /// deletion). 0 keeps every version. Default 10: old secret values
    /// shouldn't linger forever.
    ///
    /// It applies to existing secrets too, on each path's next put: after
    /// lowering it (or upgrading to a version that has it), the first put to
    /// a path with more live versions trims the excess, and a client pinned
    /// to an old version then gets "not found", which can mean "trimmed".
    /// Read at startup (logged there); not reloaded on SIGHUP.
    pub max_versions: u32,
    /// How often an unsealed server reloads its KEKs, to pick up a rotation
    /// or retirement done by another server (see `keyring`). 0 turns the
    /// periodic refresh off; reads still refresh on meeting an unknown KEK,
    /// and SIGHUP refreshes too. Default 60.
    pub keyring_refresh_secs: u64,
    /// How often an unsealed server checks whether the stored policies
    /// changed (one tiny read), reloading them if so: the longest a
    /// revocation through the API takes to reach this server. 0 turns the
    /// poll off (writes through this server, SIGHUP, unseal and the keyring
    /// refresh still reload). Default 5.
    pub policy_refresh_secs: u64,
    /// On the first SIGINT/SIGTERM, how long to keep accepting and serving
    /// while reporting not ready (see `health`) before draining, so a load
    /// balancer stops routing here first: on Kubernetes, a few seconds
    /// (endpoint removal reaches the proxies about when SIGTERM arrives).
    /// A second signal still exits at once. Default 0: drain at once; at
    /// most [`MAX_SHUTDOWN_DELAY_SECS`].
    pub shutdown_delay_secs: u64,
    /// Rotation reminders (see `rotation`): how many days a secret with the
    /// rotation flag (`ferritor.rotation=true`) may go without a new
    /// version. Default 90. A reminder only: nothing is refused for age.
    /// From 1 to 3650; reloaded on SIGHUP.
    pub rotation_max_age_days: u32,
    /// How many days a namespace's active KEK may live before a rotation is
    /// due. Default 365.
    pub kek_max_age_days: u32,
    /// How many days the root key may go without a rekey (which needs the
    /// share holders). Default 365.
    pub root_key_max_age_days: u32,
    /// How many days before its maximum something counts as due soon:
    /// below the shortest of the three and of every class. Default 14.
    pub rotation_warn_days: u32,
    /// Rotation classes (`[rotation_class]`, `pci = 30`): a secret flagged
    /// `ferritor.rotation=<class>` may go that many days without a new
    /// version, instead of `rotation_max_age_days`. Each from 1 to 3650;
    /// none by default; reloaded on SIGHUP. A flag naming a class missing
    /// here is refused when written; one written before its class was
    /// taken out counts by the shortest age.
    #[serde(default)]
    pub rotation_class: std::collections::BTreeMap<String, u32>,
    /// Scheduled tasks (see `schedule`): how often purge runs, in minutes.
    /// Default 1440 (daily). From 1 to 43200 (30 days); reloaded on
    /// SIGHUP. Every server shares one schedule: keep it alike on all of
    /// them (the server claiming a run sets the next one from its own).
    pub purge_interval_minutes: u32,
    /// How often rewrap runs, in minutes. Default 60.
    pub rewrap_interval_minutes: u32,
    /// Generated secrets' profiles (see `generate`): how `ferritor
    /// generate` makes a value. Each a name, a
    /// length and character sets with minimums, checked whole at load; a
    /// built-in `default` unless one has that name. Reloaded on SIGHUP.
    #[serde(default)]
    pub generate_profile: Vec<crate::generate::ProfileSettings>,
    /// The Ed25519 private key (PKCS#8 PEM, e.g. `openssl genpkey
    /// -algorithm ed25519`) that signs the audit log's checkpoints (see
    /// `audit`), so edits to the log can be detected with the public key
    /// alone (`ferritor audit verify`). Required in secured mode; optional in
    /// dev mode (unsigned there: chained, no checkpoints). Read at startup,
    /// never logged; its fingerprint is in every chain's `chain_start`.
    /// Keep it readable by the server's user only (startup warns
    /// otherwise): whoever can read it can sign forged checkpoints.
    pub audit_signing_key: Option<PathBuf>,
    /// The file the audit log is appended to (see `audit`), created `0600`
    /// if missing, reopened on SIGHUP (for logrotate: rename it, then send
    /// SIGHUP). Secured mode needs it or `[audit_otlp]` (or both), and never
    /// writes the audit log to stdout; dev mode without either writes it to
    /// stdout (the server logs to stderr). The
    /// server refuses to start if it can't open it, and refuses requests
    /// while it can't write to it. Read at startup; a SIGHUP reopens the
    /// same path.
    pub audit_file: Option<PathBuf>,
    /// Rotate `audit_file` by size: once it holds this many bytes it's
    /// renamed `<audit_file>.1` (older ones moving up) and a new file
    /// starts, each holding whole chains; at least 1 MiB. Unset, never
    /// (logrotate and SIGHUP can still rotate it). For where nothing else
    /// rotates it, such as a pod.
    pub audit_file_max_bytes: Option<u64>,
    /// With `audit_file_max_bytes`: rotated files kept (`.1` to `.N`), the
    /// oldest dropped. Default 5, from 1 to 1000. The file then takes at
    /// most about `(audit_file_keep + 1) * audit_file_max_bytes` of disk.
    pub audit_file_keep: Option<u32>,
    /// `fsync` `audit_file` after every batch of entries, before they count
    /// as recorded, so a host crash or power loss loses none of them. Off
    /// by default: reads become several times slower (`performance.md`).
    /// Read at startup.
    pub audit_file_sync: Option<bool>,
    /// The audit log to an OpenTelemetry collector ([`AuditOtlpSettings`]),
    /// instead of `audit_file` or with it. Secured mode needs one of them
    /// (or `[audit_syslog]`).
    pub audit_otlp: Option<AuditOtlpSettings>,
    /// The audit log to syslog ([`AuditSyslogSettings`]), instead of the
    /// others or with them.
    pub audit_syslog: Option<AuditSyslogSettings>,
    pub tls: Option<TlsSettings>,
    #[serde(default)]
    pub policy: Vec<policy::Rule>,
    /// Rate limits (see [`RateLimitSettings`]); absent, the defaults.
    #[serde(default)]
    pub rate_limit: RateLimitSettings,
    /// Quotas per namespace (see `quota`); absent, none. Reloaded.
    #[serde(default)]
    pub quota: crate::quota::QuotaSettings,
    /// Dynamic credentials' targets and roles (see `dynamic`); absent, none.
    /// Reloaded.
    #[serde(default)]
    pub dynamic: crate::dynamic::DynamicSettings,
    /// Workload identity (see [`IdentitySettings`]); absent, off.
    pub identity: Option<IdentitySettings>,
    /// How the root key is opened at start ([`SealSettings`]); absent, the
    /// shares alone. Read at startup only.
    #[serde(default)]
    pub seal: SealSettings,
    /// How metrics leave the server ([`MetricsSettings`]); absent, OTLP if
    /// its endpoint variable is set. Read at startup only.
    #[serde(default)]
    pub metrics: MetricsSettings,
}

/// `[metrics]`: `exporter = "otlp"` (pushed to a collector, configured by
/// the standard `OTEL_EXPORTER_OTLP_*` variables, which must name an
/// endpoint), `"prometheus"` (scraped from a listener of its own) or
/// `"none"`. Without `exporter`, OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT`
/// (or its metrics variant) is set, off otherwise. One exporter at a time.
/// Resolved and checked by [`Settings::metrics`].
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MetricsSettings {
    pub exporter: Option<MetricsExporter>,
    /// Prometheus only: where `GET /metrics` is served. Default
    /// [`DEFAULT_METRICS_ADDR`]; never the main listener's or the
    /// exchange's address.
    pub listen_addr: Option<SocketAddr>,
    /// Prometheus only: TLS with the server's certificate (secured mode).
    /// Default: off on a loopback address, on anywhere else, so plaintext
    /// off loopback is only ever asked for.
    pub tls: Option<bool>,
    /// Prometheus over TLS only: the CA (PEM) whose client certificates a
    /// scraper must present. Without it, any scraper that reaches the port
    /// may read the metrics.
    pub client_ca: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MetricsExporter {
    Otlp,
    Prometheus,
    None,
}

/// Where the Prometheus endpoint listens by default: loopback, and OpenTelemetry's
/// usual Prometheus port.
pub const DEFAULT_METRICS_ADDR: &str = ferritor_metrics::DEFAULT_SERVER_ADDR;

/// `[metrics]` resolved by [`Settings::metrics`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Metrics {
    /// No `exporter`: OTLP if the endpoint variable is set, off otherwise.
    OtlpIfConfigured,
    /// `exporter = "otlp"`: the endpoint variable is required.
    Otlp,
    Prometheus(PrometheusListener),
    Off,
}

/// The Prometheus endpoint's listener, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrometheusListener {
    pub addr: SocketAddr,
    /// With the server's certificate; `false`: plaintext.
    pub tls: bool,
    /// Scrapers must present a certificate from this CA (TLS only).
    pub client_ca: Option<PathBuf>,
}

/// `[audit_otlp]`: every audit line a log record sent over OTLP (gRPC) to
/// a collector, its body the line as written (see `audit_otlp`). An entry
/// counts as recorded only once the collector has acknowledged it (and,
/// with `audit_file` too, it's in the file): a collector down or refusing
/// refuses requests. Read at startup.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditOtlpSettings {
    /// The collector's OTLP gRPC endpoint: `https://…:4317`, or `http://`
    /// on loopback only (a collector on the same host): the log names
    /// every caller and path.
    pub endpoint: String,
    /// A CA (PEM) to trust for the collector's certificate, besides the
    /// public roots.
    pub ca: Option<PathBuf>,
    /// A client certificate and key (PEM) to present (mTLS): both or
    /// neither.
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
}

/// `[audit_syslog]`: every audit line a syslog message, its text the line
/// as written (see `audit_syslog`): to the local daemon's socket
/// (`socket`), or a collector over TCP (`endpoint`), one of them. An entry
/// counts as recorded once it's sent (and in the other outputs): a send
/// that fails refuses requests. Syslog has no acknowledgement: what the
/// daemon or collector drops (its rate or size limits, a broken connection
/// in flight) isn't known. Read at startup.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditSyslogSettings {
    /// The local daemon's datagram socket, `/dev/log` usually.
    pub socket: Option<PathBuf>,
    /// A collector: `tls://host:6514` (RFC 5425), or `tcp://` on loopback
    /// only.
    pub endpoint: Option<String>,
    /// With `tls://`: a CA (PEM) to trust besides the public roots.
    pub ca: Option<PathBuf>,
    /// With `tls://`: a client certificate and key (PEM) to present
    /// (mTLS), both or neither.
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// The facility, by name (`authpriv` by default).
    pub facility: Option<String>,
}

/// `[seal]`: `provider = "shamir"` (the default: operators' shares),
/// `"awskms"` or `"gcpkms"` (auto-unseal: the root key wrapped by AWS KMS
/// or Google Cloud KMS, the shares kept as recovery shares), with the
/// provider's own section (`[seal.awskms]`, `[seal.gcpkms]`). One provider
/// at a time: a section for another is refused.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SealSettings {
    pub provider: Option<String>,
    pub awskms: Option<AwsKmsSettings>,
    pub gcpkms: Option<GcpKmsSettings>,
}

/// `[seal.awskms]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AwsKmsSettings {
    /// The key: its ARN (recommended in production), or an alias ARN.
    pub key_id: String,
    /// Default: the ARN's.
    pub region: Option<String>,
    /// `https://` (a VPC endpoint), or loopback for a test double.
    pub endpoint: Option<String>,
}

/// `[seal.gcpkms]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GcpKmsSettings {
    /// The key's resource name:
    /// `projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`.
    pub key_name: String,
    /// `https://` (Private Service Connect), or loopback for a test double.
    pub endpoint: Option<String>,
}

/// `[identity]`: short-lived client certificates in exchange for a token
/// from a trusted issuer (a Kubernetes cluster, a CI system). Resolved and
/// checked by [`Settings::identity`]. Secured mode only.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentitySettings {
    /// The exchange's own listener (TLS, no client certificate asked).
    pub listen_addr: SocketAddr,
    /// How long an issued certificate lives (never past its token's
    /// `exp`). Default 3600, at least 60, at most 86400.
    pub lifetime_secs: Option<u64>,
    #[serde(default)]
    pub issuer: Vec<IssuerSettings>,
    /// Cutoffs for single identities: their certificates issued before
    /// `not_before` are refused (an emergency; rotate whatever leaked).
    #[serde(default)]
    pub revoke: Vec<RevokeSettings>,
}

/// One `[[identity.revoke]]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RevokeSettings {
    pub identity: String,
    /// RFC 3339.
    pub not_before: String,
}

/// One `[[identity.issuer]]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IssuerSettings {
    /// Also the first segment of every identity it maps to.
    pub name: String,
    /// The `iss` of its tokens, exactly.
    pub issuer: String,
    /// What its tokens' `aud` must contain: minted for ferritor.
    pub audience: String,
    /// Its public keys (a JWKS): a file, or an `https://` URL.
    pub jwks_file: Option<PathBuf>,
    pub jwks_url: Option<String>,
    /// The CA (PEM) to verify `jwks_url` with, for a private one; without
    /// it, the public web PKI roots.
    pub jwks_ca: Option<PathBuf>,
    /// Refuse its certificates issued before this (RFC 3339): an
    /// emergency cutoff, applied to open connections on SIGHUP.
    pub not_before: Option<String>,
    /// The oldest a token may be (by `iat`). Default 86400.
    pub max_token_age_secs: Option<u64>,
    /// Exchanges per identity at once (refilled at one a second): raise it
    /// for a deployment of many replicas sharing an identity. Default 10.
    pub exchange_burst: Option<u32>,
    /// People logging in (`ferritor login --oidc`), not workloads: config
    /// rules (`[[policy]]`) may name its identities, admin actions
    /// included, and its certificates live `lifetime_secs` whatever the
    /// token's `exp`. Default false.
    #[serde(default)]
    pub login: bool,
    /// How long its certificates live. Default `[identity] lifetime_secs`,
    /// or 7200 for a `login` issuer; at least 60, at most 86400.
    pub lifetime_secs: Option<u64>,
    #[serde(default)]
    pub map: Vec<MapSettings>,
}

/// One `[[identity.issuer.map]]`: a template and the claims it requires.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MapSettings {
    pub identity: String,
    #[serde(default)]
    pub require: Vec<RequireSettings>,
}

/// A claim that must hold one of the values. A list of these, not a table
/// keyed by claim name: claim names are case-sensitive and may contain
/// dots (`kubernetes.io.namespace`), which config keys can't keep.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RequireSettings {
    pub claim: String,
    pub one_of: Vec<String>,
}

/// `[rate_limit]`: the default limits per identity, the server-wide cap on
/// calls in flight, and identities' own limits (`[[rate_limit.identity]]`),
/// taking priority over the default. Resolved by [`Settings::limits`];
/// every limit but `server_max_in_flight` reloads on SIGHUP.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RateLimitSettings {
    /// Calls in flight, all identities together. Default: twice
    /// `data_database_max_connections`, plus 16. Read at startup.
    pub server_max_in_flight: Option<u32>,
    /// Calls in flight per identity. Default: a quarter of the server-wide
    /// cap (at least 1); 0: no limit.
    pub max_in_flight: Option<u32>,
    /// Requests per second per identity. Default 0: no rate limit.
    #[serde(default)]
    pub requests_per_second: u32,
    /// Requests an identity may send at once above its rate. Default:
    /// twice the rate.
    pub burst: Option<u32>,
    /// Watch streams open at once per identity. Default
    /// `watch::DEFAULT_MAX_PER_IDENTITY`; 0: no limit but the server's.
    pub max_watch_streams: Option<u32>,
    #[serde(default)]
    pub identity: Vec<IdentityLimitSettings>,
}

/// One `[[rate_limit.identity]]`: an identity's own limits, exact or by
/// prefix (whole segments); a field left out is the default's.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentityLimitSettings {
    pub identity: String,
    pub max_in_flight: Option<u32>,
    pub requests_per_second: Option<u32>,
    pub burst: Option<u32>,
    pub max_watch_streams: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsSettings {
    /// The server's certificate and key (PEM).
    pub cert: PathBuf,
    pub key: PathBuf,
    /// The CA (PEM) whose client certificates are accepted.
    pub client_ca: PathBuf,
    /// Optional: a CRL (PEM) from each client CA, revoking client
    /// certificates (see `crl`). Reloaded on SIGHUP. Without it nothing is
    /// revoked.
    pub crl: Option<PathBuf>,
    /// Connections are closed after this long (plus the grace period).
    /// Hygiene only: certificate expiry is enforced on every request, not by
    /// this. Default 3600.
    #[serde(default = "default_max_connection_age_secs")]
    pub max_connection_age_secs: u64,
    /// How long a connection past its age may finish in-flight calls.
    /// Default 30.
    #[serde(default = "default_connection_age_grace_secs")]
    pub connection_age_grace_secs: u64,
}

impl TlsSettings {
    /// The files a reload reads: certificate, key and the CRL file.
    pub fn files(&self) -> Vec<PathBuf> {
        let mut files = vec![self.cert.clone(), self.key.clone()];
        files.extend(self.crl.clone());
        files
    }

    /// The server certificate chain and key (PEM), read again for a
    /// reload (through `files`).
    pub fn certificate(&self, files: &mut WatchedFiles) -> Result<CertificatePem, SecurityError> {
        // Both read whatever happens, so both are watched as read.
        let cert = read_watched(files, &self.cert);
        let key = read_watched(files, &self.key).map(Zeroizing::new);
        Ok(CertificatePem {
            cert: cert?,
            key: key?,
        })
    }

    /// The CRL file's contents, if one is set (read through `files`); read
    /// again for a reload.
    pub fn crl_pem(&self, files: &mut WatchedFiles) -> Result<Option<Vec<u8>>, SecurityError> {
        self.crl
            .as_deref()
            .map(|path| read_watched(files, path))
            .transpose()
    }
}

fn default_max_connection_age_secs() -> u64 {
    3600
}

fn default_connection_age_grace_secs() -> u64 {
    30
}

/// What `main` serves with: who decides access, and TLS if any.
pub struct Security {
    pub authz: Arc<dyn Authorizer>,
    /// The policy's rule count and fingerprint, for the audit log; `None`
    /// in dev mode (allow everything, no policy).
    pub policy: Option<PolicyInfo>,
    pub tls: Option<tls::ServerTls>,
    pub max_connection_age: Duration,
    pub connection_age_grace: Duration,
    /// Signs the audit log's checkpoints; `None` (dev mode only) leaves it
    /// unsigned.
    pub audit_key: Option<SigningKey>,
}

#[derive(Debug, thiserror::Error)]
pub enum SecurityError {
    #[error(
        "{} is not an Ed25519 private key in PKCS#8 PEM (make one with \
         `openssl genpkey -algorithm ed25519`)",
        .path.display()
    )]
    AuditKey {
        path: PathBuf,
        #[source]
        source: ed25519_dalek::pkcs8::Error,
    },
    #[error(transparent)]
    Policy(#[from] policy::PolicyError),
    #[error("reading {}", .path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("setting up TLS")]
    Tls(#[from] tls::TlsSetupError),
    #[error("{0}")]
    Config(String),
}

/// The settings file's top-level settings as a load read them, before the
/// environment goes over them: what a reload that doesn't load whole falls
/// back to, setting by setting ([`Settings::load_for_reload`]). Empty
/// without a settings file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileSettings(config::Map<String, config::Value>);

impl FileSettings {
    /// These settings moved toward `target` setting by setting, each
    /// top-level setting that differs taken from it if they still load
    /// with it, in passes until one takes nothing new: for a reload whose
    /// settings in force, as the server runs them, don't load whole.
    #[must_use]
    pub fn toward(&self, target: &FileSettings) -> FileSettings {
        let mut moved = self.clone();
        loop {
            let mut took = false;
            let differing: Vec<String> = target
                .0
                .keys()
                .chain(moved.0.keys())
                .filter(|key| target.0.get(*key) != moved.0.get(*key))
                .cloned()
                .collect();
            for key in differing {
                let mut candidate = moved.clone();
                candidate.keep(&key, target);
                if candidate.0 != moved.0 && candidate.loads() {
                    moved = candidate;
                    took = true;
                }
            }
            if !took {
                return moved;
            }
        }
    }

    /// Whether these settings load (the environment over them), every
    /// check made but those a reload makes itself.
    pub fn loads(&self) -> bool {
        Settings::from_file_settings(self).is_ok()
    }

    /// `key` (a top-level setting, any case) as `from` has it, set or
    /// taken out: a reload puts back, in the settings it counts as in
    /// force, what the server didn't put in force.
    pub fn keep(&mut self, key: &str, from: &FileSettings) {
        self.0.retain(|k, _| !k.eq_ignore_ascii_case(key));
        for (k, value) in &from.0 {
            if k.eq_ignore_ascii_case(key) {
                self.0.insert(k.clone(), value.clone());
            }
        }
    }
}

impl config::Source for FileSettings {
    fn clone_into_box(&self) -> Box<dyn config::Source + Send + Sync> {
        Box::new(self.clone())
    }

    fn collect(&self) -> Result<config::Map<String, config::Value>, config::ConfigError> {
        Ok(self.0.clone())
    }
}

/// A reload's load: the settings, the file's settings they're made of, and
/// the top-level settings left as they were (each with why: it didn't
/// load).
#[derive(Debug)]
pub struct Reload {
    pub settings: Settings,
    pub file: FileSettings,
    pub kept: Vec<(String, String)>,
}

impl Reload {
    /// Why `key` (`policy`, `tls`, `identity`, …) was left as it was, if
    /// it was.
    pub fn kept(&self, key: &str) -> Option<&str> {
        self.kept
            .iter()
            .find(|(kept, _)| kept.eq_ignore_ascii_case(key))
            .map(|(_, why)| why.as_str())
    }
}

/// The top-level settings a reload whose load failed tries first, in this
/// order: revoking access, then renewing certificates and CRLs, never wait
/// for another setting's mistake.
const RELOAD_FIRST: [&str; 3] = ["policy", "tls", "identity"];

impl Settings {
    /// The settings file (read through `files`), then the environment
    /// over it, every check made: any mistake refuses. Also returns the
    /// file's settings, what a reload falls back to.
    pub fn load(files: &mut WatchedFiles) -> Result<(Self, FileSettings), config::ConfigError> {
        let file = file_settings(SettingsLookup::Find, files)?;
        ensure_known_keys(&file)?;
        let settings = Self::from_file_settings(&file)?;
        settings.checks_a_reload_makes_itself()?;
        Ok((settings, file))
    }

    /// What a reload checks section by section, keeping the previous one
    /// in force for a section that fails, rather than refusing the whole
    /// load: `[identity]` and `[quota]`. At startup, before any database.
    fn checks_a_reload_makes_itself(&self) -> Result<(), config::ConfigError> {
        self.identity().map_err(config::ConfigError::Message)?;
        self.quotas().map_err(config::ConfigError::Message)?;
        Ok(())
    }

    /// [`Settings::load`] for a reload, the settings file as `lookup`
    /// says, without the checks a reload makes itself, setting by setting
    /// (`[identity]`'s, `[quota]`'s: [`Settings::identity`],
    /// [`Settings::quotas`]). If the file doesn't load whole, each top-level
    /// setting that changed from `in_force` (the file's settings in force)
    /// goes in on its own if the settings still load with it, the
    /// `[[policy]]`, `[tls]` and `[identity]` first, and the others are
    /// kept as they were ([`Reload::kept`]): a mistake in one setting never
    /// holds up another's reload, a revocation above all. A file that
    /// can't be read or parsed at all, or settings in force that no longer
    /// load, change nothing.
    pub fn load_for_reload(
        lookup: SettingsLookup<'_>,
        files: &mut WatchedFiles,
        in_force: &FileSettings,
    ) -> Result<Reload, config::ConfigError> {
        Self::reload_from(file_settings(lookup, files)?, in_force)
    }

    /// [`Settings::load_for_reload`] of the file's settings `file`.
    fn reload_from(
        file: FileSettings,
        in_force: &FileSettings,
    ) -> Result<Reload, config::ConfigError> {
        match ensure_known_keys(&file).and_then(|()| Self::from_file_settings(&file)) {
            Ok(settings) => Ok(Reload {
                settings,
                file,
                kept: Vec::new(),
            }),
            Err(error) => Self::setting_by_setting(&file, in_force).ok_or(error),
        }
    }

    /// `file`'s top-level settings that changed from `in_force`, each put
    /// in on its own if the settings still load with it, none taken out;
    /// `None` if `in_force` itself doesn't load any more. Passes until one
    /// takes nothing new, so a setting refused next to another's old value
    /// (a rotation class's age, longer than the old warning) is tried again
    /// next to its new one. Settings valid only together, each refused
    /// alone (two listeners swapping addresses), aren't tried together
    /// (but for the `[[policy]]` and `[tls]`): they wait for a file that
    /// loads whole. A `[tls]` change goes in only with the `[[policy]]`
    /// change it came with (or after it), the policy taken out of the file
    /// included: dropping a CRL may lean on rules that take the revoked
    /// identities' grants away, which mustn't be left out while the CRL
    /// goes. `main` holds it too until that policy is in force, not just
    /// loaded. A CRL or certificate file changed in place isn't a setting
    /// change: it reloads whatever the policy does.
    fn setting_by_setting(file: &FileSettings, in_force: &FileSettings) -> Option<Reload> {
        let mut merged = in_force.clone();
        let mut settings = Self::from_file_settings(&merged).ok()?;
        let mut changed: Vec<&String> = file
            .0
            .keys()
            .chain(in_force.0.keys())
            .filter(|key| file.0.get(*key) != in_force.0.get(*key))
            .collect();
        changed.sort_by_key(|key| {
            let first = RELOAD_FIRST
                .iter()
                .position(|first| key.eq_ignore_ascii_case(first));
            (first.unwrap_or(RELOAD_FIRST.len()), key.to_lowercase())
        });
        changed.dedup();
        let mut kept = Vec::new();
        let mut pending: Vec<(&String, &config::Value)> = Vec::new();
        for key in changed {
            if !KNOWN_KEYS.contains(&key.to_lowercase().as_str()) {
                kept.push((key.clone(), format!("unknown setting `{key}`")));
                continue;
            }
            // A setting the file no longer has stays until the file loads
            // whole: it may be there misspelled (`[qouta]`, an unknown
            // setting above), or the file unreadable and so empty, and
            // taking it away would put back its default (no quotas, say).
            match file.0.get(key) {
                Some(value) => pending.push((key, value)),
                None => kept.push((
                    key.clone(),
                    "taken out of a file that doesn't load whole: kept until it does".to_owned(),
                )),
            }
        }
        let is = |key: &str, name: &str| key.eq_ignore_ascii_case(name);
        let policy_taken_out = kept.iter().any(|(k, _): &(String, String)| is(k, "policy"));
        let mut why: Vec<(String, String)> = Vec::new();
        loop {
            let mut took = false;
            let mut index = 0;
            while let Some(&(key, value)) = pending.get(index) {
                let pending_has = |name: &str| pending.iter().any(|(k, _)| is(k, name));
                if is(key, "tls") && (policy_taken_out || pending_has("policy")) {
                    index += 1;
                    continue;
                }
                let mut candidate = merged.clone();
                candidate.0.insert(key.clone(), value.clone());
                let mut together = vec![key];
                let mut loaded = Self::from_file_settings(&candidate);
                // A `[[policy]]` that needs its `[tls]` change (or the
                // reverse) goes in with it.
                if loaded.is_err()
                    && is(key, "policy")
                    && let Some(&(tls, tls_value)) = pending.iter().find(|(k, _)| is(k, "tls"))
                {
                    let mut both = candidate.clone();
                    both.0.insert(tls.clone(), tls_value.clone());
                    if let Ok(settings) = Self::from_file_settings(&both) {
                        candidate = both;
                        together.push(tls);
                        loaded = Ok(settings);
                    }
                }
                match loaded {
                    Ok(loaded) => {
                        merged = candidate;
                        settings = loaded;
                        took = true;
                        pending.retain(|(k, _)| !together.contains(k));
                        why.retain(|(k, _)| !together.contains(&k));
                    }
                    Err(error) => {
                        why.retain(|(k, _)| k != key);
                        why.push((key.clone(), crate::error_chain(&error)));
                        index += 1;
                    }
                }
            }
            if !took {
                break;
            }
        }
        for (key, _) in pending {
            let reason = why
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, why)| why.clone())
                .unwrap_or_else(|| {
                    "kept with the [[policy]] change it came with, which didn't load".to_owned()
                });
            kept.push((key.clone(), reason));
        }
        Some(Reload {
            settings,
            file: merged,
            kept,
        })
    }

    /// `file`'s settings with the environment over them, every check made
    /// but those a reload makes itself.
    fn from_file_settings(file: &FileSettings) -> Result<Self, config::ConfigError> {
        Self::from_builder_but_reload_checks(
            config::Config::builder()
                .add_source(file.clone())
                .add_source(environment()),
        )
    }

    /// Defaults, the given sources, then every check that can fail without
    /// touching the filesystem.
    #[cfg(test)]
    fn from_builder(
        builder: config::ConfigBuilder<config::builder::DefaultState>,
    ) -> Result<Self, config::ConfigError> {
        let settings = Self::from_builder_but_reload_checks(builder)?;
        settings.checks_a_reload_makes_itself()?;
        Ok(settings)
    }

    /// [`Settings::from_builder`] but for the checks a reload makes itself
    /// (`[identity]`'s, `[quota]`'s).
    fn from_builder_but_reload_checks(
        builder: config::ConfigBuilder<config::builder::DefaultState>,
    ) -> Result<Self, config::ConfigError> {
        let settings: Self = builder
            .set_default("listen_addr", "127.0.0.1:7070")?
            .set_default("keys_database_max_connections", 10)?
            .set_default("data_database_max_connections", 10)?
            .set_default("database_timeout_ms", 5000)?
            .set_default("lock_timeout_ms", 2000)?
            .set_default("purge_deleted_after_days", 30)?
            .set_default("max_versions", 10)?
            .set_default("keyring_refresh_secs", 60)?
            .set_default("policy_refresh_secs", 5)?
            .set_default("shutdown_delay_secs", 0)?
            .set_default(
                "rotation_max_age_days",
                crate::rotation::DEFAULT.secret_max_age_days,
            )?
            .set_default(
                "kek_max_age_days",
                crate::rotation::DEFAULT.kek_max_age_days,
            )?
            .set_default(
                "root_key_max_age_days",
                crate::rotation::DEFAULT.root_key_max_age_days,
            )?
            .set_default("rotation_warn_days", crate::rotation::DEFAULT.warn_days)?
            .set_default(
                "purge_interval_minutes",
                crate::schedule::DEFAULT.purge_minutes,
            )?
            .set_default(
                "rewrap_interval_minutes",
                crate::schedule::DEFAULT.rewrap_minutes,
            )?
            .build()?
            .try_deserialize()?;
        ensure_timeouts(settings.database_timeout_ms, settings.lock_timeout_ms)?;
        ensure_pool_sizes(
            settings.keys_database_max_connections,
            settings.data_database_max_connections,
        )?;
        ensure_shutdown_delay(settings.shutdown_delay_secs)?;
        settings.limits().map_err(config::ConfigError::Message)?;
        settings.rotation().map_err(config::ConfigError::Message)?;
        settings.schedule().map_err(config::ConfigError::Message)?;
        settings
            .generate_profiles()
            .map_err(config::ConfigError::Message)?;
        settings.dynamic().map_err(config::ConfigError::Message)?;
        settings.metrics().map_err(config::ConfigError::Message)?;
        if let Some(otlp) = &settings.audit_otlp {
            audit_otlp_endpoint(otlp).map_err(config::ConfigError::Message)?;
        }
        if let Some(syslog) = &settings.audit_syslog {
            audit_syslog_target(syslog).map_err(config::ConfigError::Message)?;
        }
        settings
            .audit_file_options()
            .map_err(config::ConfigError::Message)?;
        match (&settings.tls, settings.policy.is_empty()) {
            (None, true) => ensure_loopback(settings.listen_addr)?,
            (Some(tls), false) => {
                if settings.audit_signing_key.is_none() {
                    return Err(config::ConfigError::Message(
                        "secured mode needs audit_signing_key: the audit log's checkpoints are \
                         signed, so edits to it can be detected"
                            .to_owned(),
                    ));
                }
                if settings.audit_file.is_none()
                    && settings.audit_otlp.is_none()
                    && settings.audit_syslog.is_none()
                {
                    return Err(config::ConfigError::Message(
                        "secured mode needs audit_file, [audit_otlp] or [audit_syslog] (or \
                         several): the audit log goes to a file, a collector or syslog, never \
                         stdout"
                            .to_owned(),
                    ));
                }
                if tls.max_connection_age_secs == 0 || tls.connection_age_grace_secs == 0 {
                    return Err(config::ConfigError::Message(
                        "tls.max_connection_age_secs and tls.connection_age_grace_secs must be \
                         above 0"
                            .to_owned(),
                    ));
                }
                Policy::new(&settings.policy)
                    .map_err(|e| config::ConfigError::Message(crate::error_chain(&e)))?;
            }
            (Some(_), true) => {
                return Err(config::ConfigError::Message(
                    "[tls] is set but there is no [[policy]]: with client certificates required, \
                     a policy must say who may do what"
                        .to_owned(),
                ));
            }
            (None, false) => {
                return Err(config::ConfigError::Message(
                    "[[policy]] needs [tls]: without client certificates there are no identities \
                     to match"
                        .to_owned(),
                ));
            }
        }
        Ok(settings)
    }

    pub fn database_timeout(&self) -> Duration {
        Duration::from_millis(self.database_timeout_ms)
    }

    pub fn lock_timeout(&self) -> Duration {
        Duration::from_millis(self.lock_timeout_ms)
    }

    pub fn purge_retention(&self) -> Duration {
        Duration::from_secs(u64::from(self.purge_deleted_after_days) * 24 * 60 * 60)
    }

    /// The authorizer and TLS setup for the mode these settings describe
    /// (already validated by [`Settings::load`]); reads the PEM files, the
    /// ones a reload reads again through `files`.
    pub fn security(&self, files: &mut WatchedFiles) -> Result<Security, SecurityError> {
        let audit_key = self
            .audit_signing_key
            .as_deref()
            .map(audit_key)
            .transpose()?;
        let Some(tls_settings) = &self.tls else {
            // Dev mode: loopback only, enforced by `load`.
            return Ok(Security {
                authz: Arc::new(AllowAll),
                policy: None,
                tls: None,
                max_connection_age: Duration::from_secs(default_max_connection_age_secs()),
                connection_age_grace: Duration::from_secs(default_connection_age_grace_secs()),
                audit_key,
            });
        };
        let policy = Policy::new(&self.policy)?;
        let cert = read_watched(files, &tls_settings.cert)?;
        let key = Zeroizing::new(read_watched(files, &tls_settings.key)?);
        Ok(Security {
            authz: Arc::new(policy),
            policy: Some(PolicyInfo::of(&self.policy)?),
            tls: Some(tls::server_tls(
                &cert,
                &key,
                &read(&tls_settings.client_ca)?,
                tls_settings.crl_pem(files)?.as_deref(),
            )?),
            max_connection_age: Duration::from_secs(tls_settings.max_connection_age_secs),
            connection_age_grace: Duration::from_secs(tls_settings.connection_age_grace_secs),
            audit_key,
        })
    }
}

impl Settings {
    /// The rotation reminders' ages, checked (see [`crate::rotation`]).
    pub fn rotation(&self) -> Result<crate::rotation::Policy, String> {
        crate::rotation::Policy::new(
            self.rotation_max_age_days,
            self.kek_max_age_days,
            self.root_key_max_age_days,
            self.rotation_warn_days,
        )?
        .with_classes(self.rotation_class.clone())
    }

    /// The scheduled tasks' intervals, checked (see [`crate::schedule`]).
    pub fn schedule(&self) -> Result<crate::schedule::Intervals, String> {
        crate::schedule::Intervals::new(self.purge_interval_minutes, self.rewrap_interval_minutes)
    }

    /// The path limits per namespace, checked (see [`crate::quota`]).
    pub fn quotas(&self) -> Result<crate::quota::PathLimits, String> {
        crate::quota::PathLimits::new(&self.quota)
    }

    /// The dynamic credentials' roles, checked (see [`crate::dynamic`]).
    pub fn dynamic(&self) -> Result<crate::dynamic::Definitions, String> {
        crate::dynamic::Definitions::new(&self.dynamic)
    }

    /// The generated secrets' profiles, checked, `default` included (see
    /// [`crate::generate`]).
    pub fn generate_profiles(
        &self,
    ) -> Result<std::collections::BTreeMap<String, crate::generate::Profile>, String> {
        crate::generate::profiles(&self.generate_profile)
    }
}

/// The smallest `audit_file_max_bytes`: a line may be up to 1 MiB.
const MIN_AUDIT_FILE_BYTES: u64 = 1024 * 1024;
/// `audit_file_keep` without a value.
const DEFAULT_AUDIT_FILE_KEEP: u32 = 5;
/// `audit_file_sync` without a value.
const DEFAULT_AUDIT_FILE_SYNC: bool = false;

impl Settings {
    /// How `audit_file` is kept: its rotation and whether it's synced,
    /// checked.
    pub fn audit_file_options(&self) -> Result<crate::audit::FileOptions, String> {
        // `false`, the default, said anywhere; `true` only with a file.
        if self.audit_file.is_none() && self.audit_file_sync == Some(true) {
            return Err("audit_file_sync = true needs audit_file".to_owned());
        }
        Ok(crate::audit::FileOptions {
            rotation: self.audit_file_rotation()?,
            sync: self.audit_file_sync.unwrap_or(DEFAULT_AUDIT_FILE_SYNC),
        })
    }

    /// `audit_file_max_bytes` and `audit_file_keep`, checked; `None`: no
    /// rotation by size.
    pub fn audit_file_rotation(&self) -> Result<Option<crate::audit::Rotation>, String> {
        let Some(max_bytes) = self.audit_file_max_bytes else {
            if self.audit_file_keep.is_some() {
                return Err("audit_file_keep needs audit_file_max_bytes".to_owned());
            }
            return Ok(None);
        };
        if self.audit_file.is_none() {
            return Err("audit_file_max_bytes needs audit_file".to_owned());
        }
        if max_bytes < MIN_AUDIT_FILE_BYTES {
            return Err(format!(
                "audit_file_max_bytes ({max_bytes}) must be at least {MIN_AUDIT_FILE_BYTES} (1 MiB)"
            ));
        }
        let keep = self.audit_file_keep.unwrap_or(DEFAULT_AUDIT_FILE_KEEP);
        if !(1..=1000).contains(&keep) {
            return Err(format!("audit_file_keep ({keep}) must be from 1 to 1000"));
        }
        Ok(Some(crate::audit::Rotation { max_bytes, keep }))
    }

    /// `[audit_otlp]`, its files read; `None` without the section.
    pub fn audit_otlp(&self) -> Result<Option<crate::audit_otlp::OtlpSettings>, SecurityError> {
        let Some(otlp) = &self.audit_otlp else {
            return Ok(None);
        };
        let client = match (&otlp.cert, &otlp.key) {
            (Some(cert), Some(key)) => Some((read(cert)?, Zeroizing::new(read(key)?))),
            _ => None,
        };
        Ok(Some(crate::audit_otlp::OtlpSettings {
            endpoint: otlp.endpoint.clone(),
            ca_pem: otlp.ca.as_deref().map(read).transpose()?,
            client,
        }))
    }

    /// `[audit_syslog]`, its files read; `None` without the section.
    pub fn audit_syslog(
        &self,
    ) -> Result<Option<crate::audit_syslog::SyslogSettings>, SecurityError> {
        let Some(syslog) = &self.audit_syslog else {
            return Ok(None);
        };
        let (target, facility) = audit_syslog_target(syslog).map_err(SecurityError::Config)?;
        let target = match target {
            Target::Socket(path) => crate::audit_syslog::SyslogTarget::Socket(path),
            Target::Tcp { host, port, tls } => crate::audit_syslog::SyslogTarget::Tcp {
                host,
                port,
                tls: tls
                    .then(|| -> Result<_, SecurityError> {
                        Ok(crate::audit_syslog::SyslogTls {
                            ca_pem: syslog.ca.as_deref().map(read).transpose()?,
                            client: match (&syslog.cert, &syslog.key) {
                                (Some(cert), Some(key)) => {
                                    Some((read(cert)?, Zeroizing::new(read(key)?)))
                                }
                                _ => None,
                            },
                        })
                    })
                    .transpose()?,
            },
        };
        Ok(Some(crate::audit_syslog::SyslogSettings {
            target,
            facility,
        }))
    }
}

/// The audit signing key at `path`. Warns if others than its owner may
/// read it: whoever can read it can sign forged checkpoints.
fn audit_key(path: &Path) -> Result<SigningKey, SecurityError> {
    let pem = Zeroizing::new(read(path)?);
    if let Some(mode) = shared_mode(path) {
        tracing::warn!(
            path = %path.display(),
            mode = format!("{mode:o}"),
            "the audit signing key is readable by group or others: anyone who can read it can \
             sign forged audit checkpoints (chmod 600 it)"
        );
    }
    // Not UTF-8 can't be PEM: lossy turns it into text that fails to parse.
    let pem = Zeroizing::new(String::from_utf8_lossy(&pem).into_owned());
    SigningKey::from_pkcs8_pem(&pem).map_err(|source| SecurityError::AuditKey {
        path: path.to_owned(),
        source,
    })
}

/// A policy re-read for a reload, ready to swap in.
pub struct ReloadedPolicy {
    pub authz: Arc<dyn Authorizer>,
    pub info: PolicyInfo,
}

/// The server certificate chain and key, as read (PEM).
pub struct CertificatePem {
    pub cert: Vec<u8>,
    pub key: Zeroizing<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    #[error("the settings no longer load")]
    Load(#[source] config::ConfigError),
    /// Adding or removing `[tls]` switches between dev and secured mode,
    /// which needs a restart.
    #[error(
        "the settings now describe {now} mode, but the server runs in {running} mode: \
         changing modes needs a restart"
    )]
    ModeChanged {
        running: &'static str,
        now: &'static str,
    },
    #[error("the policy is invalid")]
    Policy(#[from] policy::PolicyError),
}

impl Settings {
    /// The authorizer to switch to after re-reading the settings (on
    /// SIGHUP): these settings' `[[policy]]`, with its rule count and
    /// fingerprint, or `None` in dev mode (allow everything: nothing to
    /// reload). Other settings take effect on restart, except the server
    /// certificate ([`Settings::certificate`]). `secured` is the mode the
    /// server is running in: a change of mode is refused, since TLS can't be
    /// switched on or off while serving.
    pub fn authz_for_reload(&self, secured: bool) -> Result<Option<ReloadedPolicy>, ReloadError> {
        let mode = |secured| if secured { "secured" } else { "dev" };
        if self.tls.is_some() != secured {
            return Err(ReloadError::ModeChanged {
                running: mode(secured),
                now: mode(self.tls.is_some()),
            });
        }
        if !secured {
            return Ok(None);
        }
        Ok(Some(ReloadedPolicy {
            authz: Arc::new(Policy::new(&self.policy)?),
            info: PolicyInfo::of(&self.policy)?,
        }))
    }

    /// The server certificate chain and key (PEM), read again for a reload;
    /// `None` in dev mode.
    pub fn certificate(
        &self,
        files: &mut WatchedFiles,
    ) -> Result<Option<CertificatePem>, SecurityError> {
        self.tls
            .as_ref()
            .map(|tls| tls.certificate(files))
            .transpose()
    }
}

/// An RFC 3339 cutoff, as unix seconds.
fn cutoff(text: &str) -> Result<i64, String> {
    text.parse::<jiff::Timestamp>()
        .map(jiff::Timestamp::as_second)
        .map_err(|_| format!("not_before {text:?} isn't an RFC 3339 time (2026-10-24T12:00:00Z)"))
}

/// `[seal.awskms]`, checked.
fn aws_kms(raw: &AwsKmsSettings) -> Result<crate::auto_unseal::AwsKmsConfig, String> {
    if raw.key_id.is_empty() {
        return Err("seal.awskms.key_id must be set (the key's ARN)".to_owned());
    }
    // arn:aws:kms:<region>:<account>:key/<id> (or alias/<name>).
    let arn_region = raw
        .key_id
        .strip_prefix("arn:")
        .and_then(|rest| rest.split(':').nth(2))
        .filter(|region| !region.is_empty());
    let region = match (&raw.region, arn_region) {
        (Some(region), _) => region.clone(),
        (None, Some(region)) => region.to_owned(),
        (None, None) => {
            return Err(
                "seal.awskms.region must be set when key_id isn't an ARN naming one".to_owned(),
            );
        }
    };
    if let Some(endpoint) = &raw.endpoint {
        kms_endpoint("awskms", endpoint)?;
    }
    Ok(crate::auto_unseal::AwsKmsConfig {
        key_id: raw.key_id.clone(),
        region,
        endpoint: raw.endpoint.clone(),
    })
}

/// `[seal.gcpkms]`, checked: the key's full resource name, each part
/// non-empty and in the characters Cloud KMS allows (it goes into the
/// request's URL), never a version.
fn gcp_kms(raw: &GcpKmsSettings) -> Result<crate::auto_unseal::GcpKmsConfig, String> {
    // Letters, digits, `-` and `_`, starting with a letter or digit; a
    // project id may also be domain-scoped (`example.com:p`). Never `/`,
    // `?`, `#`, a `:` elsewhere (`key:encrypt` is a method) or a `..`.
    fn id(part: &str, scoped: bool) -> bool {
        part.starts_with(|c: char| c.is_ascii_alphanumeric())
            && part.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '-' | '_')
                    || (scoped && matches!(c, '.' | ':'))
            })
    }
    let parts: Vec<&str> = raw.key_name.split('/').collect();
    let shaped = matches!(
        parts.as_slice(),
        ["projects", project, "locations", location, "keyRings", ring, "cryptoKeys", key]
            if id(project, true) && [location, ring, key].iter().all(|part| id(part, false))
    );
    if !shaped {
        let version = if raw.key_name.contains("/cryptoKeyVersions/") {
            " (the key, not a version: decrypt finds the version itself)"
        } else {
            ""
        };
        return Err(format!(
            "seal.gcpkms.key_name {:?} must be the key's resource name, \
             projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>{version}",
            raw.key_name
        ));
    }
    if let Some(endpoint) = &raw.endpoint {
        kms_endpoint("gcpkms", endpoint)?;
    }
    Ok(crate::auto_unseal::GcpKmsConfig {
        key_name: raw.key_name.clone(),
        endpoint: raw.endpoint.clone(),
    })
}

/// `[audit_otlp]`'s endpoint and client identity, checked: never the log
/// in the clear off this host (loopback as plaintext serving decides it,
/// never by DNS).
fn audit_otlp_endpoint(otlp: &AuditOtlpSettings) -> Result<(), String> {
    let endpoint = &otlp.endpoint;
    let uri: axum::http::Uri = endpoint
        .parse()
        .map_err(|_| format!("audit_otlp.endpoint {endpoint:?} isn't a URL"))?;
    let host = uri.host().unwrap_or_default();
    let https = uri.scheme_str() == Some("https");
    if !(https || (uri.scheme_str() == Some("http") && crate::http::is_loopback_host(host))) {
        return Err(format!(
            "audit_otlp.endpoint {endpoint:?} must be https:// (http:// only on loopback: the \
             audit log names every caller and path)"
        ));
    }
    if otlp.cert.is_some() != otlp.key.is_some() {
        return Err("audit_otlp.cert and audit_otlp.key go together".to_owned());
    }
    if !https && (otlp.ca.is_some() || otlp.cert.is_some()) {
        return Err(format!(
            "audit_otlp.ca, cert and key need an https:// endpoint, not {endpoint:?}"
        ));
    }
    Ok(())
}

/// Where `[audit_syslog]` sends, checked.
enum Target {
    Socket(PathBuf),
    Tcp { host: String, port: u16, tls: bool },
}

/// `[audit_syslog]` checked: a socket or an endpoint, one of them; the
/// endpoint `tls://`, or `tcp://` on loopback only (never the log in the
/// clear off this host, loopback decided as plaintext serving decides it,
/// never by DNS); TLS files with `tls://` only; a facility syslog knows.
fn audit_syslog_target(syslog: &AuditSyslogSettings) -> Result<(Target, u8), String> {
    let facility = match &syslog.facility {
        None => crate::audit_syslog::facility(crate::audit_syslog::DEFAULT_FACILITY),
        Some(name) => crate::audit_syslog::facility(name),
    }
    .ok_or_else(|| {
        let names: Vec<&str> = crate::audit_syslog::FACILITIES
            .iter()
            .map(|(name, _)| *name)
            .collect();
        format!(
            "audit_syslog.facility {:?} isn't one the audit log can use: one of {}",
            syslog.facility.as_deref().unwrap_or_default(),
            names.join(", ")
        )
    })?;
    if syslog.cert.is_some() != syslog.key.is_some() {
        return Err("audit_syslog.cert and audit_syslog.key go together".to_owned());
    }
    let target = match (&syslog.socket, &syslog.endpoint) {
        (Some(_), Some(_)) | (None, None) => {
            return Err(
                "[audit_syslog] needs socket (the local daemon's, /dev/log) or endpoint (a \
                 collector, tls://host:6514), one of them"
                    .to_owned(),
            );
        }
        (Some(socket), None) => {
            if syslog.ca.is_some() || syslog.cert.is_some() {
                return Err(
                    "audit_syslog.ca, cert and key are for a tls:// endpoint, not a socket"
                        .to_owned(),
                );
            }
            Target::Socket(socket.clone())
        }
        (None, Some(endpoint)) => {
            let uri: axum::http::Uri = endpoint
                .parse()
                .map_err(|_| format!("audit_syslog.endpoint {endpoint:?} isn't a URL"))?;
            let tls = match uri.scheme_str() {
                Some("tls") => true,
                Some("tcp") => false,
                _ => {
                    return Err(format!(
                        "audit_syslog.endpoint {endpoint:?} must be tls://host:port (tcp:// \
                         only on loopback)"
                    ));
                }
            };
            let (Some(host), Some(port)) = (uri.host(), uri.port_u16()) else {
                return Err(format!(
                    "audit_syslog.endpoint {endpoint:?} needs a host and a port \
                     (tls://host:6514)"
                ));
            };
            if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
                return Err(format!(
                    "audit_syslog.endpoint {endpoint:?} is a host and a port, no path"
                ));
            }
            if !tls && !crate::http::is_loopback_host(host) {
                return Err(format!(
                    "audit_syslog.endpoint {endpoint:?} must be tls:// (tcp:// only on loopback: \
                     the audit log names every caller and path)"
                ));
            }
            if !tls && (syslog.ca.is_some() || syslog.cert.is_some()) {
                return Err(format!(
                    "audit_syslog.ca, cert and key need a tls:// endpoint, not {endpoint:?}"
                ));
            }
            // An IPv6 address comes bracketed: connected to without them.
            let host = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            Target::Tcp { host, port, tls }
        }
    };
    Ok((target, facility))
}

/// A KMS endpoint, checked: the root key goes in the wrap's request body,
/// so never in the clear off this host. Loopback as plaintext serving
/// decides it, never by DNS.
fn kms_endpoint(section: &str, endpoint: &str) -> Result<(), String> {
    let uri: axum::http::Uri = endpoint
        .parse()
        .map_err(|_| format!("seal.{section}.endpoint {endpoint:?} isn't a URL"))?;
    let host = uri.host().unwrap_or_default();
    let https = uri.scheme_str() == Some("https");
    if https || (uri.scheme_str() == Some("http") && crate::http::is_loopback_host(host)) {
        Ok(())
    } else {
        Err(format!(
            "seal.{section}.endpoint {endpoint:?} must be https:// (http:// only on loopback: \
             the root key is in the request)"
        ))
    }
}

/// One `[[identity.issuer]]`, checked.
fn issuer(raw: &IssuerSettings) -> Result<identity::Issuer, String> {
    ferritor_core::path::Namespace::parse(&raw.name)
        .map_err(|_| "name must be one path segment (letters, digits, '.', '_', '-')".to_owned())?;
    if raw.issuer.is_empty() || raw.audience.is_empty() {
        return Err("issuer and audience must be set".to_owned());
    }
    let jwks = match (&raw.jwks_file, &raw.jwks_url) {
        (Some(file), None) => identity::JwksSource::File(file.clone()),
        (None, Some(url)) if url.starts_with("https://") => identity::JwksSource::Url {
            url: url.clone(),
            ca: raw.jwks_ca.clone(),
        },
        (None, Some(_)) => return Err("jwks_url must be https://".to_owned()),
        _ => return Err("exactly one of jwks_file and jwks_url".to_owned()),
    };
    if raw.jwks_ca.is_some() && raw.jwks_url.is_none() {
        return Err("jwks_ca is for jwks_url".to_owned());
    }
    let not_before = raw.not_before.as_deref().map(cutoff).transpose()?;
    let max_token_age = raw.max_token_age_secs.map_or(
        identity::DEFAULT_MAX_TOKEN_AGE,
        std::time::Duration::from_secs,
    );
    if max_token_age.is_zero() || max_token_age > identity::MAX_TOKEN_AGE {
        return Err(format!(
            "max_token_age_secs must be between 1 and {}",
            identity::MAX_TOKEN_AGE.as_secs()
        ));
    }
    let exchange_burst = match raw.exchange_burst {
        None => identity::DEFAULT_EXCHANGE_BURST,
        Some(burst) => std::num::NonZeroU32::new(burst)
            .filter(|burst| burst.get() <= identity::MAX_EXCHANGE_BURST)
            .ok_or_else(|| {
                format!(
                    "exchange_burst must be between 1 and {}",
                    identity::MAX_EXCHANGE_BURST
                )
            })?,
    };
    let lifetime = raw
        .lifetime_secs
        .map(std::time::Duration::from_secs)
        .map(|lifetime| {
            if (identity::MIN_LIFETIME..=identity::MAX_LIFETIME).contains(&lifetime) {
                Ok(lifetime)
            } else {
                Err(format!(
                    "lifetime_secs must be between {} and {}",
                    identity::MIN_LIFETIME.as_secs(),
                    identity::MAX_LIFETIME.as_secs()
                ))
            }
        })
        .transpose()?;
    if raw.map.is_empty() {
        return Err("no [[identity.issuer.map]]: its tokens would map to nothing".to_owned());
    }
    let mut mappings = Vec::with_capacity(raw.map.len());
    for map in &raw.map {
        let template = identity::mapping::Template::parse(&map.identity, &raw.name)?;
        let mut require: Vec<(String, Vec<String>)> = Vec::with_capacity(map.require.len());
        for r in &map.require {
            if r.claim.is_empty() || r.one_of.is_empty() {
                return Err(format!(
                    "{:?}: a require needs a claim and at least one value",
                    map.identity
                ));
            }
            // The audit entry records one value per claim: a second
            // require on it (two groups) would leave one unrecorded.
            if require.iter().any(|(claim, _)| *claim == r.claim) {
                return Err(format!(
                    "{:?}: claim {:?} is required twice: one require per claim (its one_of \
                     lists every value that will do)",
                    map.identity, r.claim
                ));
            }
            require.push((r.claim.clone(), r.one_of.clone()));
        }
        mappings.push(identity::mapping::Mapping { template, require });
    }
    Ok(identity::Issuer {
        name: raw.name.clone(),
        iss: raw.issuer.clone(),
        audience: raw.audience.clone(),
        max_token_age,
        exchange_burst,
        login: raw.login,
        lifetime,
        jwks,
        mappings,
        not_before,
    })
}

/// The top-level keys of [`Settings`], as written in `ferritor.toml`. Keep in
/// sync with its fields; a test parses a file setting all of them.
pub const KNOWN_KEYS: &[&str] = &[
    "listen_addr",
    "keys_database_url",
    "data_database_url",
    "keys_database_max_connections",
    "data_database_max_connections",
    "database_timeout_ms",
    "lock_timeout_ms",
    "purge_deleted_after_days",
    "max_versions",
    "keyring_refresh_secs",
    "policy_refresh_secs",
    "shutdown_delay_secs",
    "rotation_max_age_days",
    "kek_max_age_days",
    "root_key_max_age_days",
    "rotation_warn_days",
    "rotation_class",
    "purge_interval_minutes",
    "rewrap_interval_minutes",
    "generate_profile",
    "audit_signing_key",
    "audit_file",
    "audit_file_max_bytes",
    "audit_file_keep",
    "audit_file_sync",
    "audit_otlp",
    "audit_syslog",
    "tls",
    "policy",
    "rate_limit",
    "quota",
    "dynamic",
    "identity",
    "seal",
    "metrics",
];

/// The names the settings file may have, in the order
/// `config::File::with_name("ferritor")` looks for them, with their formats.
const SETTINGS_FILES: &[(&str, config::FileFormat)] = &[
    ("ferritor.toml", config::FileFormat::Toml),
    ("ferritor.json", config::FileFormat::Json),
    ("ferritor.yaml", config::FileFormat::Yaml),
    ("ferritor.yml", config::FileFormat::Yaml),
    ("ferritor.ini", config::FileFormat::Ini),
    ("ferritor.ron", config::FileFormat::Ron),
    ("ferritor.json5", config::FileFormat::Json5),
];

/// The name `config::File::with_name("ferritor")` took first: having no
/// format's extension, it silently dropped the whole file layer. So still,
/// loudly: none of the names is read.
const NO_EXTENSION: &str = "ferritor";

/// A file as a load read it, or as it was looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    /// Absent, or not a regular file.
    Missing,
    /// There, but unreadable (its permissions, say, or a read that hangs:
    /// [`READ_LIMIT`]): removing it is a change too.
    Unreadable,
    /// A digest of its content.
    Content([u8; 32]),
    /// Read twice by one load, different each time: never the same as the
    /// file looked at again, so the next check reloads.
    Torn,
}

/// The files a load reads (the settings file and the files it names that a
/// reload reads again: the server certificate and key, the CRLs,
/// `[identity]`'s JWKS files), each as a digest of the very bytes the load
/// used, so a file changed while it's read (even changed and changed back)
/// differs from it when looked at again, and the next check reloads.
/// Digests, never the bytes: the key isn't kept a moment longer than it's
/// read for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchedFiles(Vec<(PathBuf, Seen)>);

impl WatchedFiles {
    /// Reads a file for a load (a regular file only, opened without
    /// blocking), keeping a digest of exactly what it returns.
    pub fn read(&mut self, path: &Path) -> std::io::Result<Vec<u8>> {
        let read = read_regular_within_limit(path);
        let seen = match &read {
            Ok(bytes) => Seen::Content(digest(bytes)),
            Err(error) => seen_failing(error),
        };
        match self.0.iter_mut().find(|(held, _)| held == path) {
            Some((_, held)) if *held != seen => *held = Seen::Torn,
            Some(_) => {}
            None => self.0.push((path.to_owned(), seen)),
        }
        read
    }

    /// These files looked at again.
    #[must_use]
    pub fn again(&self) -> Self {
        Self(
            self.0
                .iter()
                .map(|(path, _)| (path.clone(), look_at(path)))
                .collect(),
        )
    }

    /// These files, and `others`' that these don't hold: for a load that
    /// stopped before reading everything.
    #[must_use]
    pub fn or(mut self, others: Self) -> Self {
        for (path, seen) in others.0 {
            if !self.0.iter().any(|(held, _)| *held == path) {
                self.0.push((path, seen));
            }
        }
        self
    }

    /// The settings file a load that read these found (`None`: none, the
    /// environment alone), unreadable or not: the one in force.
    pub fn settings_file_used(&self) -> Option<PathBuf> {
        self.settings_file_in(Path::new(""))
    }

    /// [`WatchedFiles::settings_file_used`], looked for in `dir`: the one
    /// name read, since a load stops there.
    fn settings_file_in(&self, dir: &Path) -> Option<PathBuf> {
        self.0
            .iter()
            .find(|(path, seen)| {
                matches!(seen, Seen::Content(_) | Seen::Torn | Seen::Unreadable)
                    && SETTINGS_FILES
                        .iter()
                        .any(|(name, _)| *path == dir.join(name))
            })
            .map(|(path, _)| path.clone())
    }

    /// What to watch after a load of `settings` that read these files: the
    /// files `settings` makes a reload read, as they were read, any it
    /// didn't read looked at now, and `also`'s; a file none names is
    /// dropped.
    #[must_use]
    pub fn for_settings(mut self, settings: &Settings, also: &AlsoWatch<'_>) -> Self {
        let mut named: Vec<PathBuf> = settings.tls.iter().flat_map(TlsSettings::files).collect();
        named.extend(settings.jwks_files());
        named.extend(also.in_force.iter().cloned());
        // Of the settings file's names, the one in force alone: a reload on
        // a change reads no other (only SIGHUP looks them up again).
        let settings_file = self.settings_file_used();
        let looking = also.every_settings_file;
        self.0.retain(|(path, _)| {
            settings_file.as_deref() == Some(path.as_path())
                || named.contains(path)
                || (looking
                    && SETTINGS_FILES
                        .iter()
                        .any(|(name, _)| path.as_path() == Path::new(name)))
        });
        for path in named {
            if !self.0.iter().any(|(held, _)| *held == path) {
                let seen = look_at(&path);
                self.0.push((path, seen));
            }
        }
        self
    }
}

/// What [`WatchedFiles::for_settings`] watches besides the settings' own
/// files.
#[derive(Default)]
pub struct AlsoWatch<'a> {
    /// The files of the `[tls]` and `[identity]` the server runs with,
    /// which the settings may no longer name (a new one waiting).
    pub in_force: &'a [PathBuf],
    /// Every settings file name the load looked at, not only the one used:
    /// while a `SIGHUP`'s look goes on, a file that disappeared, or one
    /// appearing under an earlier name, is a change.
    pub every_settings_file: bool,
}

fn look_at(path: &Path) -> Seen {
    match read_regular_within_limit(path) {
        Ok(bytes) => Seen::Content(digest(&Zeroizing::new(bytes))),
        Err(error) => seen_failing(&error),
    }
}

/// How long a read of a watched file may take: one on a network file
/// system that stopped answering would otherwise hold a reload, and every
/// reload after it (a revocation's too), for as long as it hangs.
const READ_LIMIT: Duration = Duration::from_secs(5);

/// The reads past their limit still running, by path and read: a read
/// can't be cancelled, so its thread is left to finish, and until it does
/// that path's reads fail at once rather than leave another behind.
static HANGING: std::sync::Mutex<Vec<(PathBuf, u64)>> = std::sync::Mutex::new(Vec::new());

/// `read(path)` in a thread of its own, waited for `limit` at most:
/// `TimedOut` past it, and at once while a read of `path` left past its
/// limit hasn't finished. What a read left behind returns is zeroized.
fn read_bounded<F>(path: &Path, limit: Duration, read: F) -> std::io::Result<Vec<u8>>
where
    F: FnOnce(&Path) -> std::io::Result<Vec<u8>> + Send + 'static,
{
    use std::sync::PoisonError;
    use std::sync::atomic::{AtomicU64, Ordering};
    static READS: AtomicU64 = AtomicU64::new(0);
    let timed_out = || {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "a read of it is still hanging",
        )
    };
    if HANGING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|(held, _)| held == path)
    {
        return Err(timed_out());
    }
    let id = READS.fetch_add(1, Ordering::Relaxed);
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let thread = {
        let (path, done) = (path.to_owned(), Arc::clone(&done));
        move || {
            let read = read(&path).map(Zeroizing::new);
            let mut hanging = HANGING.lock().unwrap_or_else(PoisonError::into_inner);
            done.store(true, Ordering::Relaxed);
            hanging.retain(|(_, held)| *held != id);
            drop(hanging);
            // Nobody waiting any more: dropped, zeroized.
            send.send(read).ok();
        }
    };
    std::thread::Builder::new()
        .name("ferritor-read".to_owned())
        .spawn(thread)?;
    match receive.recv_timeout(limit) {
        Ok(read) => read.map(|mut bytes| std::mem::take(&mut *bytes)),
        Err(_) => {
            // Marked under the lock the thread ends under: one that ended
            // meanwhile isn't left marked.
            let mut hanging = HANGING.lock().unwrap_or_else(PoisonError::into_inner);
            if !done.load(Ordering::Relaxed) {
                hanging.push((path.to_owned(), id));
            }
            Err(timed_out())
        }
    }
}

/// [`read_regular`] given up on past [`READ_LIMIT`] ([`read_bounded`]): for
/// a file a reload reads without watching it (a `jwks_ca`), which mustn't
/// hold the reload either.
pub(crate) fn read_regular_within_limit(path: &Path) -> std::io::Result<Vec<u8>> {
    read_bounded(path, READ_LIMIT, read_regular)
}

/// A file that couldn't be read: absent (or not a regular file), or there
/// but unreadable, told apart so going from one to the other is a change.
fn seen_failing(error: &std::io::Error) -> Seen {
    match error.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput => Seen::Missing,
        _ => Seen::Unreadable,
    }
}

/// A regular file's content; anything else (a FIFO, a directory, a device)
/// is an error, `InvalidInput`. The open never waits: a FIFO with no writer
/// would hold startup or the settings check until one came along. The type
/// is checked on what was opened, so a swap after a check can't either.
pub(crate) fn read_regular(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    let mut file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

/// The settings file in `dir` (`""`: the working directory) that
/// `config::File::with_name("ferritor")` would find, read through `files`
/// with the names before it; `None` if there's none.
fn settings_file(
    dir: &Path,
    lookup: SettingsLookup<'_>,
    files: &mut WatchedFiles,
) -> Result<Option<config::File<config::FileSourceString, config::FileFormat>>, config::ConfigError>
{
    let names: Vec<&(&str, config::FileFormat)> = match lookup {
        SettingsLookup::Find => {
            // `config` took an extensionless `ferritor` first, and without
            // a format dropped the whole file layer, the environment alone
            // in force: so still, an upgrade mustn't start reading a file
            // behind it that never was (an old ferritor.toml next to the
            // CLI binary, say). Never read; said loudly.
            if std::fs::metadata(dir.join(NO_EXTENSION)).is_ok_and(|meta| meta.is_file()) {
                tracing::warn!(
                    "A FILE \"ferritor\" HAS NO FORMAT'S EXTENSION: no settings file read, \
                     running on the environment's settings alone (remove or rename it to use \
                     ferritor.toml, say)"
                );
                return Ok(None);
            }
            SETTINGS_FILES.iter().collect()
        }
        SettingsLookup::InForce(None) => return Ok(None),
        SettingsLookup::InForce(Some(path)) => SETTINGS_FILES
            .iter()
            .filter(|(name, _)| dir.join(name) == path)
            .collect(),
    };
    let in_force = matches!(lookup, SettingsLookup::InForce(_));
    // Read up to the first one found: what comes after it changes nothing,
    // and isn't read (a stalled mount there mustn't hold startup).
    for (name, format) in names {
        match files.read(&dir.join(name)) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                // A leading byte order mark skipped, as `config` does.
                let text = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
                let text = std::str::from_utf8(text)
                    .map_err(|_| config::ConfigError::Message(format!("{name} isn't UTF-8")))?;
                return Ok(Some(config::File::from_str(text, *format)));
            }
            // Absent, or not a regular file: the next name, as `config`,
            // which takes only a file; the one in force, though, isn't
            // replaced by another but at SIGHUP (it may be being written).
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput
                ) =>
            {
                if in_force {
                    return Err(config::ConfigError::Message(format!(
                        "the settings file in force, {name}, is gone or not a regular file: \
                         only SIGHUP or a restart changes which settings file is used"
                    )));
                }
            }
            // A read that hangs: the load fails, and what's in force stays
            // (never the environment alone in its place).
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                return Err(config::ConfigError::Message(format!(
                    "reading the settings file, {name}, took over {}s: {error}",
                    READ_LIMIT.as_secs()
                )));
            }
            // The one in force unreadable (its permissions changed, say):
            // the load fails, and what's in force stays, never the
            // environment alone in its place (its defaults: no quotas).
            Err(error) if in_force => {
                return Err(config::ConfigError::Message(format!(
                    "the settings file in force, {name}, can't be read: {error}"
                )));
            }
            // Found but unreadable (its permissions, say): no settings
            // file, the environment alone, as `config` had it; said loudly,
            // and watched, so it's read once it can be.
            Err(error) => {
                tracing::warn!(
                    file = name,
                    %error,
                    "THE SETTINGS FILE CAN'T BE READ: running on the environment's settings alone"
                );
                return Ok(None);
            }
        }
    }
    Ok(None)
}

/// The settings file's top-level settings, read through `files` as
/// `lookup` says (none: empty); a file that doesn't parse is an error.
fn file_settings(
    lookup: SettingsLookup<'_>,
    files: &mut WatchedFiles,
) -> Result<FileSettings, config::ConfigError> {
    use config::Source as _;
    let file = settings_file(Path::new(""), lookup, files)?;
    Ok(FileSettings(match file {
        Some(file) => file.collect()?,
        None => config::Map::new(),
    }))
}

/// Which settings file a load reads.
#[derive(Clone, Copy, Debug)]
pub enum SettingsLookup<'a> {
    /// The first of the names found (`ferritor.toml`, `ferritor.json`, …),
    /// as at startup and SIGHUP.
    Find,
    /// Only the one in force (`None`: none, the environment alone), as a
    /// reload on a change reads: it never switches to another, so one
    /// being replaced (removed, then written) never hands the server to
    /// the next name, nor an unrelated file appearing stop its reloads.
    InForce(Option<&'a Path>),
}

/// Refuses a settings file with a top-level key [`Settings`] doesn't have:
/// otherwise a typo like `listen_adress` would silently fall back to the
/// default. (Serde's
/// `deny_unknown_fields` can't do this on `Settings`: it would also see
/// every `FERRITOR_*` variable, the CLI's included.)
fn ensure_known_keys(file: &impl config::Source) -> Result<(), config::ConfigError> {
    let keys = file.collect()?;
    let mut unknown: Vec<&String> = keys
        .keys()
        .filter(|key| !KNOWN_KEYS.contains(&key.to_lowercase().as_str()))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    unknown.sort();
    let unknown = unknown
        .iter()
        .map(|k| format!("`{k}`"))
        .collect::<Vec<_>>()
        .join(", ");
    Err(config::ConfigError::Message(format!(
        "unknown setting {unknown} in the settings file; known: {}",
        KNOWN_KEYS.join(", ")
    )))
}

/// `FERRITOR_<KEY>` variables, nested keys joined with `__`
/// (`FERRITOR_TLS__CERT`). The prefix separator must be set too: it defaults to
/// the nesting separator, which would make every plain variable like
/// `FERRITOR_KEYS_DATABASE_URL` silently ignored.
fn environment() -> config::Environment {
    let environment = config::Environment::with_prefix("FERRITOR")
        .prefix_separator("_")
        .separator("__");
    // The tests' own: a variable set where they run never changes what
    // they load (a test giving variables gives them with `source`).
    #[cfg(test)]
    let environment = environment.source(Some(config::Map::new()));
    environment
}

fn read_watched(files: &mut WatchedFiles, path: &Path) -> Result<Vec<u8>, SecurityError> {
    files.read(path).map_err(|source| SecurityError::Read {
        path: path.to_owned(),
        source,
    })
}

fn read(path: &Path) -> Result<Vec<u8>, SecurityError> {
    std::fs::read(path).map_err(|source| SecurityError::Read {
        path: path.to_owned(),
        source,
    })
}

/// The file's permission bits if its group or others have any access to it.
fn shared_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

fn ensure_timeouts(database_ms: u64, lock_ms: u64) -> Result<(), config::ConfigError> {
    if lock_ms == 0 || lock_ms >= database_ms {
        return Err(config::ConfigError::Message(format!(
            "lock_timeout_ms ({lock_ms}) must be above 0 and below \
             database_timeout_ms ({database_ms})"
        )));
    }
    Ok(())
}

impl Settings {
    /// `[metrics]`, checked (see [`MetricsSettings`]). The Prometheus
    /// listener is the scrape's alone: on another address than the main
    /// listener and the exchange; over TLS (by default off loopback) only in
    /// secured mode, whose certificate it presents; a client CA only with TLS.
    pub fn metrics(&self) -> Result<Metrics, String> {
        let raw = &self.metrics;
        let listener_set =
            raw.listen_addr.is_some() || raw.tls.is_some() || raw.client_ca.is_some();
        match raw.exporter {
            Some(MetricsExporter::Prometheus) => {}
            _ if listener_set => {
                return Err(
                    "metrics.listen_addr, metrics.tls and metrics.client_ca are for exporter = \
                     \"prometheus\""
                        .to_owned(),
                );
            }
            None => return Ok(Metrics::OtlpIfConfigured),
            Some(MetricsExporter::Otlp) => return Ok(Metrics::Otlp),
            Some(MetricsExporter::None) => return Ok(Metrics::Off),
        }
        let addr = match raw.listen_addr {
            Some(addr) => addr,
            None => DEFAULT_METRICS_ADDR
                .parse()
                .map_err(|e| format!("the default metrics address: {e}"))?,
        };
        if addr == self.listen_addr {
            return Err(
                "metrics.listen_addr must differ from listen_addr: the scrape has a listener of \
                 its own"
                    .to_owned(),
            );
        }
        if self
            .identity
            .as_ref()
            .is_some_and(|identity| identity.listen_addr == addr)
        {
            return Err("metrics.listen_addr must differ from identity.listen_addr".to_owned());
        }
        let tls = raw.tls.unwrap_or(!is_loopback(addr.ip()));
        if tls && self.tls.is_none() {
            return Err(format!(
                "metrics.listen_addr {addr} is served over TLS with the server's certificate, \
                 which needs secured mode ([tls]); listen on a loopback address, or set \
                 metrics.tls = false to serve plaintext there on purpose"
            ));
        }
        if raw.client_ca.is_some() && !tls {
            return Err(
                "metrics.client_ca needs TLS: client certificates are part of the handshake"
                    .to_owned(),
            );
        }
        Ok(Metrics::Prometheus(PrometheusListener {
            addr,
            tls,
            client_ca: raw.client_ca.clone(),
        }))
    }

    /// The `[identity]` issuers' JWKS files, which a reload reads.
    pub fn jwks_files(&self) -> Vec<PathBuf> {
        self.identity
            .iter()
            .flat_map(|identity| identity.issuer.iter().filter_map(|i| i.jwks_file.clone()))
            .collect()
    }

    /// `[identity]`, checked: `None` if it's absent. Secured mode only. Each
    /// issuer's name is the first segment of every identity it maps to, so
    /// names are unique and none may be the first segment of a config
    /// rule's identity (an operator's) unless it's a `login` issuer, whose
    /// people the config rules are for: a workload issuer can't mint an
    /// operator's name, and no issuer another issuer's.
    pub fn identity(&self) -> Result<Option<identity::Identity>, String> {
        let Some(raw) = &self.identity else {
            return Ok(None);
        };
        if self.tls.is_none() {
            return Err(
                "[identity] needs secured mode ([tls]): it issues client certificates".to_owned(),
            );
        }
        if raw.listen_addr == self.listen_addr {
            return Err("identity.listen_addr must differ from listen_addr: the exchange has a listener of its own".to_owned());
        }
        let lifetime = raw
            .lifetime_secs
            .map_or(identity::DEFAULT_LIFETIME, std::time::Duration::from_secs);
        if !(identity::MIN_LIFETIME..=identity::MAX_LIFETIME).contains(&lifetime) {
            return Err(format!(
                "identity.lifetime_secs must be between {} and {}",
                identity::MIN_LIFETIME.as_secs(),
                identity::MAX_LIFETIME.as_secs()
            ));
        }
        if raw.issuer.is_empty() {
            return Err("[identity] without an [[identity.issuer]]: nobody to trust".to_owned());
        }
        let operators: Vec<&str> = self
            .policy
            .iter()
            .map(|rule| rule.identity.split('/').next().unwrap_or_default())
            .collect();
        let mut issuers: Vec<identity::Issuer> = Vec::with_capacity(raw.issuer.len());
        for issuer in &raw.issuer {
            let issuer = self::issuer(issuer)
                .map_err(|e| format!("identity.issuer {:?}: {e}", issuer.name))?;
            if !issuer.login && operators.contains(&issuer.name.as_str()) {
                return Err(format!(
                    "identity.issuer {:?}: a config rule ([[policy]]) names an identity under {:?}: \
                     an issuer's name is reserved for the identities it maps, so it could \
                     mint an operator's (unless it's a `login` issuer, for people)",
                    issuer.name, issuer.name
                ));
            }
            if let Some(other) = issuers
                .iter()
                .find(|o| o.name == issuer.name || o.iss == issuer.iss)
            {
                return Err(format!(
                    "identity.issuer {:?}: the same name or iss as {:?}",
                    issuer.name, other.name
                ));
            }
            issuers.push(issuer);
        }
        let mut revoked = Vec::with_capacity(raw.revoke.len());
        for revoke in &raw.revoke {
            let path = ferritor_core::path::SecretPath::parse(&revoke.identity)
                .map_err(|e| format!("identity.revoke {:?}: {e}", revoke.identity))?;
            let first = path.as_str().split('/').next().unwrap_or_default();
            if !issuers.iter().any(|i| i.name == first) {
                return Err(format!(
                    "identity.revoke {:?}: not under any issuer's name",
                    revoke.identity
                ));
            }
            revoked.push((path, cutoff(&revoke.not_before)?));
        }
        Ok(Some(identity::Identity {
            listen_addr: raw.listen_addr,
            lifetime,
            issuers,
            revoked,
        }))
    }

    /// The auto-unseal provider `[seal]` names, checked: `None` for the
    /// shares alone. Only the named provider's section may be set.
    pub fn auto_unseal(&self) -> Result<Option<crate::auto_unseal::ProviderConfig>, String> {
        use crate::auto_unseal::ProviderConfig;
        let provider = self.seal.provider.as_deref().unwrap_or("shamir");
        let sections = [
            ("awskms", self.seal.awskms.is_some()),
            ("gcpkms", self.seal.gcpkms.is_some()),
        ];
        if let Some((section, _)) = sections
            .iter()
            .find(|(section, set)| *set && *section != provider)
        {
            return Err(format!(
                "[seal.{section}] is set, but seal.provider isn't \"{section}\": set it, or \
                 remove the section (one provider at a time)"
            ));
        }
        let needs = |key: &str| {
            format!("seal.provider = \"{provider}\" needs [seal.{provider}] with {key}")
        };
        match provider {
            "shamir" => Ok(None),
            "awskms" => match &self.seal.awskms {
                Some(aws) => aws_kms(aws).map(|c| Some(ProviderConfig::AwsKms(c))),
                None => Err(needs("key_id")),
            },
            "gcpkms" => match &self.seal.gcpkms {
                Some(gcp) => gcp_kms(gcp).map(|c| Some(ProviderConfig::GcpKms(c))),
                None => Err(needs("key_name")),
            },
            other => Err(format!(
                "seal.provider {other:?} isn't known: \"shamir\" (the default), \"awskms\" or \
                 \"gcpkms\""
            )),
        }
    }

    /// The rate limits as configured, the defaults filled in (see
    /// [`RateLimitSettings`]), or why they're invalid.
    pub fn limits(&self) -> Result<ratelimit::Limits, String> {
        let r = &self.rate_limit;
        let cap = r.server_max_in_flight.unwrap_or_else(|| {
            self.data_database_max_connections
                .saturating_mul(2)
                .saturating_add(16)
        });
        let cap =
            NonZeroU32::new(cap).ok_or("rate_limit.server_max_in_flight must be at least 1")?;
        let max_in_flight = |max: u32, whose: &str| -> Result<Option<NonZeroU32>, String> {
            if max > cap.get() {
                return Err(format!(
                    "{whose} max_in_flight ({max}) is above rate_limit.server_max_in_flight \
                     ({cap})"
                ));
            }
            Ok(NonZeroU32::new(max))
        };
        let rate = |per_second: u32, burst: Option<u32>, whose: &str| -> Result<_, String> {
            let Some(per_second) = NonZeroU32::new(per_second) else {
                return Ok(None);
            };
            if per_second.get() > ratelimit::MAX_RATE {
                return Err(format!(
                    "{whose} requests_per_second must be at most {} (0: no rate limit)",
                    ratelimit::MAX_RATE
                ));
            }
            let burst = burst.unwrap_or_else(|| per_second.get().saturating_mul(2));
            let burst = NonZeroU32::new(burst)
                .ok_or_else(|| format!("{whose} burst must be at least 1 with a rate"))?;
            Ok(Some(ratelimit::Rate::new(per_second, burst)))
        };
        let max_watch_streams = |max: u32, whose: &str| -> Result<Option<NonZeroU32>, String> {
            if usize::try_from(max).is_ok_and(|max| max > crate::watch::MAX_STREAMS) {
                return Err(format!(
                    "{whose} max_watch_streams ({max}) is above the {} a server serves",
                    crate::watch::MAX_STREAMS
                ));
            }
            Ok(NonZeroU32::new(max))
        };
        let default_max = r.max_in_flight.unwrap_or_else(|| (cap.get() / 4).max(1));
        let default = ratelimit::Quota {
            rate: rate(r.requests_per_second, r.burst, "rate_limit")?,
            max_in_flight: max_in_flight(default_max, "rate_limit")?,
            max_watch_streams: max_watch_streams(
                r.max_watch_streams
                    .unwrap_or(crate::watch::DEFAULT_MAX_PER_IDENTITY),
                "rate_limit",
            )?,
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut overrides = Vec::with_capacity(r.identity.len());
        for entry in &r.identity {
            let whose = format!("rate_limit.identity `{}`", entry.identity);
            let identity = ferritor_core::path::SecretPath::parse(&entry.identity)
                .map_err(|e| format!("{whose}: not a valid identity: {e}"))?;
            if !seen.insert(identity.clone()) {
                return Err(format!("{whose} is given twice"));
            }
            // A rate of its own brings a burst of its own (twice the rate
            // unless given); otherwise the default's rate and burst.
            let quota = ratelimit::Quota {
                rate: match entry.requests_per_second {
                    Some(per_second) => rate(per_second, entry.burst, &whose)?,
                    None => match (default.rate, entry.burst) {
                        (Some(_), Some(burst)) => rate(r.requests_per_second, Some(burst), &whose)?,
                        (rate, _) => rate,
                    },
                },
                max_in_flight: match entry.max_in_flight {
                    Some(max) => max_in_flight(max, &whose)?,
                    None => default.max_in_flight,
                },
                max_watch_streams: match entry.max_watch_streams {
                    Some(max) => max_watch_streams(max, &whose)?,
                    None => default.max_watch_streams,
                },
            };
            overrides.push((identity, quota));
        }
        Ok(ratelimit::Limits::new(cap, default, overrides))
    }
}

fn ensure_pool_sizes(keys: u32, data: u32) -> Result<(), config::ConfigError> {
    if keys == 0 || data == 0 {
        return Err(config::ConfigError::Message(format!(
            "keys_database_max_connections ({keys}) and data_database_max_connections ({data}) \
             must be at least 1"
        )));
    }
    Ok(())
}

/// The longest `shutdown_delay_secs` accepted: load balancers notice within
/// seconds, so anything longer is a mistake (a typo, a script's
/// "infinity"), refused at startup rather than holding every shutdown.
pub const MAX_SHUTDOWN_DELAY_SECS: u64 = 300;

fn ensure_shutdown_delay(secs: u64) -> Result<(), config::ConfigError> {
    if secs > MAX_SHUTDOWN_DELAY_SECS {
        return Err(config::ConfigError::Message(format!(
            "shutdown_delay_secs ({secs}) must be at most {MAX_SHUTDOWN_DELAY_SECS}: a load \
             balancer notices a server that isn't ready within seconds"
        )));
    }
    Ok(())
}

/// Dev mode has no authentication and no TLS: anyone who can reach it can
/// seal the server, rotate the KEK, start a rekey (blocking others from
/// starting one) or submit fake shares (resetting everyone's unseal
/// progress), and real shares cross it in plaintext. So it may only listen
/// on loopback; anything else needs the secured mode.
fn ensure_loopback(addr: SocketAddr) -> Result<(), config::ConfigError> {
    if is_loopback(addr.ip()) {
        return Ok(());
    }
    Err(config::ConfigError::Message(format!(
        "listen_addr {addr} is not loopback: without [tls] and [[policy]] there is no \
         authentication, so it may only listen on 127.0.0.0/8 or ::1"
    )))
}

/// The one loopback rule, for where dev mode may listen and for the hosts
/// it answers (`http::loopback_hosts_only`), so a server can't bind to an
/// address its own requests are then refused for. 127.0.0.0/8, `::1`, and
/// either as an IPv4-mapped IPv6 address (`::ffff:127.0.0.1`): every
/// ferritor binary's (`ferritor_core::net`).
pub use ferritor_core::net::is_loopback;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::{Action, Caller, Target};
    use ferritor_testkit::TestResult;

    const DATABASES: &str = r#"
        keys_database_url = "postgres://k"
        data_database_url = "postgres://d"
    "#;

    /// With the audit signing key and file secured mode needs: top-level,
    /// so before the table.
    const TLS: &str = r#"
        audit_signing_key = "audit-key.pem"
        audit_file = "audit.log"
        [tls]
        cert = "server.pem"
        key = "server-key.pem"
        client_ca = "client-ca.pem"
    "#;

    const POLICY: &str = r#"
        [[policy]]
        identity = "ops/alice"
        actions = ["status", "seal"]
    "#;

    const IDENTITY: &str = r#"
        [identity]
        listen_addr = "127.0.0.1:7071"
        lifetime_secs = 1800
        [[identity.issuer]]
        name = "k8s"
        issuer = "https://kubernetes.default.svc.cluster.local"
        audience = "ferritor"
        jwks_file = "/etc/ferritor/k8s-jwks.json"
        max_token_age_secs = 3600
        [[identity.issuer.map]]
        identity = "k8s/{kubernetes.io.namespace}/{kubernetes.io.serviceaccount.name}"
        require = [{ claim = "kubernetes.io.namespace", one_of = ["billing"] }]
    "#;

    /// `[identity]` resolves: the defaults, the claim names kept as written
    /// (dots and case: they're claims, not config keys); and every mistake
    /// that would let an issuer reach past its own names is refused.
    #[test]
    fn identity_resolves_and_keeps_issuers_to_their_names() {
        let settings = parse(&format!("{TLS}\n{POLICY}\n{IDENTITY}")).unwrap();
        let identity = settings.identity().unwrap().unwrap();
        assert_eq!(identity.lifetime, Duration::from_secs(1800));
        let issuer = &identity.issuers[0];
        assert_eq!(issuer.max_token_age, Duration::from_secs(3600));
        assert_eq!(issuer.exchange_burst.get(), 10);
        let large = parse(&format!(
            "{TLS}\n{POLICY}\n{}",
            IDENTITY.replace(
                "max_token_age_secs = 3600",
                "max_token_age_secs = 3600\nexchange_burst = 200"
            )
        ))
        .unwrap();
        assert_eq!(
            large.identity().unwrap().unwrap().issuers[0]
                .exchange_burst
                .get(),
            200
        );
        assert_eq!(
            issuer.jwks,
            crate::identity::JwksSource::File("/etc/ferritor/k8s-jwks.json".into())
        );
        assert_eq!(
            issuer.mappings[0].require,
            [(
                "kubernetes.io.namespace".to_owned(),
                vec!["billing".to_owned()]
            )]
        );
        // A claim name with capitals survives the config layer as written.
        let cased = parse(&format!(
            "{TLS}\n{POLICY}\n{}",
            IDENTITY.replace(
                "claim = \"kubernetes.io.namespace\"",
                "claim = \"Repository_Owner\""
            )
        ))
        .unwrap();
        assert_eq!(
            cased.identity().unwrap().unwrap().issuers[0].mappings[0].require[0].0,
            "Repository_Owner"
        );
        assert!(parse("").unwrap().identity().unwrap().is_none());

        // Cutoffs: per issuer and per identity, in RFC 3339.
        let cut = parse(&format!(
            "{TLS}\n{POLICY}\n{}\n[[identity.revoke]]\nidentity = \"k8s/billing/api\"\nnot_before = \"2026-10-24T12:00:00Z\"\n",
            IDENTITY.replace(
                "max_token_age_secs = 3600",
                "max_token_age_secs = 3600\nnot_before = \"2026-10-24T00:00:00Z\"",
            )
        ))
        .unwrap()
        .identity()
        .unwrap()
        .unwrap();
        assert_eq!(cut.issuers[0].not_before, Some(1_792_800_000));
        assert_eq!(cut.revoked[0].0.as_str(), "k8s/billing/api");
        assert_eq!(cut.revoked[0].1, 1_792_843_200);

        let base = format!("{TLS}\n{POLICY}\n{IDENTITY}");
        for (text, says) in [
            (IDENTITY.to_owned(), "needs secured mode"),
            (
                base.replace("name = \"k8s\"", "name = \"ops\"")
                    .replace("identity = \"k8s/", "identity = \"ops/"),
                "reserved",
            ),
            (
                base.replace("identity = \"k8s/{", "identity = \"ops/{"),
                "the issuer's name",
            ),
            (
                base.replace("lifetime_secs = 1800", "lifetime_secs = 10"),
                "between 60 and 86400",
            ),
            (
                base.replace("lifetime_secs = 1800", "lifetime_secs = 100000"),
                "between 60 and 86400",
            ),
            (
                base.replace(
                    "jwks_file = \"/etc/ferritor/k8s-jwks.json\"",
                    "jwks_url = \"http://k8s/jwks\"",
                ),
                "https://",
            ),
            (
                base.replace("jwks_file = \"/etc/ferritor/k8s-jwks.json\"", ""),
                "exactly one of",
            ),
            (
                base.replace("max_token_age_secs = 3600", "max_token_age_secs = 0"),
                "max_token_age_secs",
            ),
            (
                base.replace(
                    "max_token_age_secs = 3600",
                    "max_token_age_secs = 3600\nexchange_burst = 0",
                ),
                "exchange_burst must be between 1 and 10000",
            ),
            (
                base.replace(
                    "max_token_age_secs = 3600",
                    "max_token_age_secs = 3600\nexchange_burst = 10001",
                ),
                "exchange_burst must be between 1 and 10000",
            ),
            (
                base.replace(
                    "listen_addr = \"127.0.0.1:7071\"",
                    "listen_addr = \"127.0.0.1:7070\"",
                ),
                "must differ",
            ),
            (
                base.replace("name = \"k8s\"", "name = \"k8s/x\""),
                "one path segment",
            ),
            (
                base.replace(
                    "{kubernetes.io.namespace}/{kubernetes.io.serviceaccount.name}",
                    "{kubernetes.io.namespace}-{kubernetes.io.serviceaccount.name}",
                ),
                "must fill a whole segment",
            ),
            (
                base.replace("one_of = [\"billing\"]", "one_of = []"),
                "at least one value",
            ),
            (
                base.replace(
                    "require = [{ claim = \"kubernetes.io.namespace\", one_of = [\"billing\"] }]",
                    "require = [{ claim = \"groups\", one_of = [\"a\"] }, { claim = \"groups\", one_of = [\"b\"] }]",
                ),
                "required twice",
            ),
            (
                base.replace("audience = \"ferritor\"", "audience = \"\""),
                "must be set",
            ),
            (
                format!(
                    "{base}\n[[identity.issuer]]\nname = \"k8s\"\nissuer = \"https://other\"\naudience = \"ferritor\"\njwks_file = \"/x\"\n[[identity.issuer.map]]\nidentity = \"k8s/{{sub}}\"\n"
                ),
                "the same name or iss",
            ),
            (format!("{base}\nunknown = 1"), "unknown"),
            (
                base.replace(
                    "max_token_age_secs = 3600",
                    "max_token_age_secs = 3600\nnot_before = \"yesterday\"",
                ),
                "RFC 3339",
            ),
            (
                base.replace(
                    "max_token_age_secs = 3600",
                    "max_token_age_secs = 3600\njwks_ca = \"/ca.pem\"",
                ),
                "jwks_ca is for jwks_url",
            ),
            (
                format!(
                    "{base}\n[[identity.revoke]]\nidentity = \"ops/alice\"\nnot_before = \"2026-10-24T12:00:00Z\"\n"
                ),
                "not under any issuer",
            ),
        ] {
            let error = parse(&text).map(drop).unwrap_err();
            assert!(error.contains(says), "{says}: {error}");
        }
    }

    /// A `login` issuer is for people: a config rule may name its
    /// identities (by a pattern too), its lifetime defaults to two hours,
    /// and its own `lifetime_secs` holds to the same bounds. A workload
    /// issuer's prefix stays out of the config rules.
    #[test]
    fn a_login_issuers_people_may_be_operators() {
        let login = IDENTITY
            .replace("name = \"k8s\"", "name = \"sso\"")
            .replace("identity = \"k8s/", "identity = \"sso/")
            .replace(
                "max_token_age_secs = 3600",
                "max_token_age_secs = 3600\nlogin = true",
            );
        let admins = "[[policy]]\nidentity = \"sso/admins/*\"\nactions = [\"seal\", \"policy\"]\n";
        let settings = parse(&format!("{TLS}\n{POLICY}\n{admins}\n{login}")).unwrap();
        let identity = settings.identity().unwrap().unwrap();
        let issuer = &identity.issuers[0];
        assert!(issuer.login);
        assert_eq!(issuer.lifetime, None);
        assert_eq!(
            issuer.lifetime(identity.lifetime),
            Duration::from_secs(7200)
        );

        let own = login.replace("login = true", "login = true\nlifetime_secs = 900");
        let settings = parse(&format!("{TLS}\n{POLICY}\n{admins}\n{own}")).unwrap();
        let identity = settings.identity().unwrap().unwrap();
        assert_eq!(
            identity.issuers[0].lifetime(identity.lifetime),
            Duration::from_secs(900)
        );
        // A workload issuer's own lifetime, `[identity]`'s by default.
        let workload = IDENTITY.replace(
            "max_token_age_secs = 3600",
            "max_token_age_secs = 3600\nlifetime_secs = 600",
        );
        let settings = parse(&format!("{TLS}\n{POLICY}\n{workload}")).unwrap();
        let identity = settings.identity().unwrap().unwrap();
        assert_eq!(
            identity.issuers[0].lifetime(identity.lifetime),
            Duration::from_secs(600)
        );

        for (text, says) in [
            (
                format!(
                    "{TLS}\n{POLICY}\n{admins}\n{}",
                    login.replace("\nlogin = true", "")
                ),
                "reserved",
            ),
            (
                format!(
                    "{TLS}\n{POLICY}\n{admins}\n{}",
                    login.replace("login = true", "login = true\nlifetime_secs = 59")
                ),
                "lifetime_secs must be between 60 and 86400",
            ),
            (
                format!(
                    "{TLS}\n{POLICY}\n{admins}\n{}",
                    login.replace("login = true", "login = true\nlifetime_secs = 86401")
                ),
                "lifetime_secs must be between 60 and 86400",
            ),
        ] {
            let error = parse(&text).map(drop).unwrap_err();
            assert!(error.contains(says), "{says}: {error}");
        }
    }

    fn parse(toml: &str) -> Result<Settings, String> {
        let toml = format!("{DATABASES}\n{toml}");
        ensure_known_keys(&config::File::from_str(&toml, config::FileFormat::Toml))
            .map_err(|e| e.to_string())?;
        Settings::from_builder(
            config::Config::builder()
                .add_source(config::File::from_str(&toml, config::FileFormat::Toml)),
        )
        .map_err(|e| e.to_string())
    }

    /// Through the same environment source `load` uses, with a fake
    /// environment.
    fn from_env(vars: &[(&str, &str)]) -> Result<Settings, String> {
        let vars = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Settings::from_builder(
            config::Config::builder().add_source(environment().source(Some(vars))),
        )
        .map_err(|e| e.to_string())
    }

    fn scratch(name: &str) -> TestResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!("ferritor-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn seen(watched: &WatchedFiles, path: &Path) -> Option<Seen> {
        watched
            .0
            .iter()
            .find(|(held, _)| held == path)
            .map(|(_, seen)| *seen)
    }

    /// A read that hangs gives up at its limit, and while it's left hanging
    /// that path's reads fail at once, leaving no other behind; another
    /// path's go on, and once it ends, reads of its path do too.
    #[test]
    fn a_read_that_hangs_gives_up_and_leaves_one_behind_at_most() {
        let path = Path::new("/ferritor-test/hanging");
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (ended, end) = std::sync::mpsc::channel::<()>();
        let error = read_bounded(path, Duration::from_millis(50), move |_| {
            released.recv().ok();
            ended.send(()).ok();
            Ok(b"late".to_vec())
        })
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(seen_failing(&error), Seen::Unreadable);

        let tried = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let error = read_bounded(path, Duration::from_secs(5), {
            let tried = Arc::clone(&tried);
            move |_| {
                tried.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(Vec::new())
            }
        })
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            !tried.load(std::sync::atomic::Ordering::Relaxed),
            "not read again while one hangs"
        );
        let other = read_bounded(
            Path::new("/ferritor-test/other"),
            Duration::from_secs(5),
            |_| Ok(b"other".to_vec()),
        );
        assert_eq!(other.unwrap(), b"other");

        release.send(()).unwrap();
        end.recv().unwrap();
        // Unmarked just before its thread sends; give it the moment.
        let mut read = Err(std::io::ErrorKind::TimedOut.into());
        for _ in 0..100 {
            read = read_bounded(path, Duration::from_secs(5), |_| Ok(b"again".to_vec()));
            if read.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(read.unwrap(), b"again");
    }

    /// A load's files are watched as it read them: one changed after the
    /// read is a change even before anything else looks at it, and one
    /// changed back to what was read isn't; a file the settings no longer
    /// name is dropped, one they name but the load didn't read is looked
    /// at then.
    #[test]
    fn the_watched_files_are_what_the_load_read() {
        let dir = scratch("watch").unwrap();
        let file = |name: &str, text: &str| {
            let path = dir.join(name);
            std::fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_owned()
        };
        let (cert, key, crl) = (
            file("s.pem", "c1"),
            file("s-key.pem", "k1"),
            file("c.crl", "r1"),
        );
        let secured = |cert: &str, key: &str, crl: Option<&str>| {
            let tls = TLS
                .replace("\"server.pem\"", &format!("{cert:?}"))
                .replace("\"server-key.pem\"", &format!("{key:?}"));
            let crl = crl.map(|c| format!("crl = {c:?}")).unwrap_or_default();
            parse(&format!("{tls}\n{crl}\n{POLICY}")).unwrap()
        };

        let settings = secured(&cert, &key, None);
        let mut read = WatchedFiles::default();
        let pem = settings.certificate(&mut read).unwrap().unwrap();
        assert_eq!(
            (pem.cert.as_slice(), pem.key.as_slice()),
            (&b"c1"[..], &b"k1"[..])
        );
        // Renewed right after the read, before the reload is done.
        std::fs::write(&key, "k2").unwrap();
        let watched = read.for_settings(&settings, &AlsoWatch::default());
        assert_ne!(
            watched.again(),
            watched,
            "the key as read, not as it is now"
        );
        // Back to what was read: nothing to reload.
        std::fs::write(&key, "k1").unwrap();
        assert_eq!(watched.again(), watched);
        assert_eq!(seen(&watched, Path::new(&crl)), None);

        // A CRL named but not read: looked at then; the key no longer
        // named, dropped.
        let watched = WatchedFiles::default()
            .for_settings(&secured(&cert, &cert, Some(&crl)), &AlsoWatch::default());
        assert!(matches!(
            seen(&watched, Path::new(&crl)),
            Some(Seen::Content(_))
        ));
        assert_eq!(seen(&watched, Path::new(&key)), None);
        std::fs::write(&crl, "r2").unwrap();
        assert_ne!(watched.again(), watched);
        // While a SIGHUP's look goes on, every settings file name it looked
        // at stays watched, a missing one too.
        let looked = WatchedFiles(vec![(PathBuf::from("ferritor.toml"), Seen::Missing)]);
        let held = |every_settings_file| {
            looked
                .clone()
                .for_settings(
                    &secured(&cert, &cert, None),
                    &AlsoWatch {
                        every_settings_file,
                        ..AlsoWatch::default()
                    },
                )
                .0
                .iter()
                .any(|(path, _)| path == Path::new("ferritor.toml"))
        };
        assert!(held(true));
        assert!(!held(false));
        // A file the server runs with that the settings no longer name (a
        // [tls] or [identity] held back): watched all the same.
        let watched = WatchedFiles::default().for_settings(
            &secured(&cert, &cert, None),
            &AlsoWatch {
                in_force: &[PathBuf::from(&crl)],
                ..AlsoWatch::default()
            },
        );
        assert!(matches!(
            seen(&watched, Path::new(&crl)),
            Some(Seen::Content(_))
        ));

        // Read twice by one load, different each time: a change whatever
        // the file holds next.
        let mut read = WatchedFiles::default();
        read.read(Path::new(&cert)).unwrap();
        std::fs::write(&cert, "c2").unwrap();
        read.read(Path::new(&cert)).unwrap();
        assert_ne!(read.again(), read);
        std::fs::write(&cert, "c1").unwrap();
        assert_ne!(read.again(), read);

        // One that couldn't be read is watched for coming back.
        let mut read = WatchedFiles::default();
        let gone = dir.join("gone.pem");
        assert!(read.read(&gone).is_err());
        assert_eq!(read.again(), read);
        std::fs::write(&gone, "c3").unwrap();
        assert_ne!(read.again(), read);

        // A load that stopped early: what it read, the rest as given.
        let others = WatchedFiles::default()
            .for_settings(&secured(&cert, &key, None), &AlsoWatch::default());
        let mut partial = WatchedFiles::default();
        partial.read(Path::new(&cert)).unwrap();
        std::fs::write(&cert, "c4").unwrap();
        let merged = partial.or(others.again());
        assert_eq!(
            seen(&merged, Path::new(&cert)),
            Some(Seen::Content(digest(b"c1")))
        );
        assert!(seen(&merged, Path::new(&key)).is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The settings file is found as `config::File::with_name` finds it,
    /// read once, the names before it watched, none after it; anything but
    /// a regular file is passed over without waiting on it; an
    /// extensionless one is no settings file (never read), as before, and
    /// so is one that can't be read, but watched.
    #[test]
    fn the_settings_file_is_read_once_and_the_names_before_it_watched() {
        let dir = scratch("settings-file").unwrap();
        let collect = |dir: &Path| {
            let mut read = WatchedFiles::default();
            let file = settings_file(dir, SettingsLookup::Find, &mut read)
                .map(|file| file.map(|file| config::Source::collect(&file).unwrap()));
            (file, read)
        };
        let names = |read: &WatchedFiles| {
            read.0
                .iter()
                .map(|(path, _)| path.file_name().unwrap().to_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };

        let (file, read) = collect(&dir);
        assert!(file.unwrap().is_none());
        assert_eq!(read.0.len(), SETTINGS_FILES.len());
        assert!(read.0.iter().all(|(_, seen)| *seen == Seen::Missing));

        // A FIFO under an earlier name: passed over, never waited on.
        let fifo = dir.join("ferritor.json");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        std::fs::write(dir.join("ferritor.yaml"), "listen_addr: 127.0.0.1:1\n").unwrap();
        let (file, read) = collect(&dir);
        assert!(file.unwrap().unwrap().contains_key("listen_addr"));
        assert_eq!(
            names(&read),
            ["ferritor.toml", "ferritor.json", "ferritor.yaml"]
        );
        assert_eq!(seen(&read, &fifo), Some(Seen::Missing));
        assert_eq!(read.again(), read, "looking again doesn't wait either");
        std::fs::remove_file(&fifo).unwrap();

        // TOML first, whatever else is there, which isn't read.
        std::fs::write(dir.join("ferritor.toml"), "max_versions = 3\n").unwrap();
        let (file, read_toml) = collect(&dir);
        let file = file.unwrap().unwrap();
        assert!(file.contains_key("max_versions") && !file.contains_key("listen_addr"));
        assert_eq!(names(&read_toml), ["ferritor.toml"]);
        assert_eq!(
            read_toml.settings_file_in(&dir),
            Some(dir.join("ferritor.toml"))
        );
        assert_eq!(read.settings_file_in(&dir), Some(dir.join("ferritor.yaml")));
        assert_eq!(
            seen(&read_toml, &dir.join("ferritor.toml")),
            Some(Seen::Content(digest(b"max_versions = 3\n")))
        );
        assert_ne!(read_toml.again(), read, "the TOML appearing is a change");

        // A byte order mark, as an editor may write one (JSON's parser
        // would refuse it); the JSON found before the YAML.
        std::fs::remove_file(dir.join("ferritor.toml")).unwrap();
        std::fs::write(
            dir.join("ferritor.json"),
            b"\xef\xbb\xbf{\"max_versions\": 4}",
        )
        .unwrap();
        assert!(
            collect(&dir)
                .0
                .unwrap()
                .unwrap()
                .contains_key("max_versions")
        );
        std::fs::remove_file(dir.join("ferritor.json")).unwrap();

        std::fs::write(dir.join("ferritor.toml"), [0xff, 0xfe]).unwrap();
        let error = collect(&dir).0.unwrap_err().to_string();
        assert!(error.contains("isn't UTF-8"), "{error}");

        // An extensionless one: no settings file, as `config` had it, none
        // of the names read (a malformed one behind it never stops
        // startup), and itself never read.
        std::fs::write(dir.join("ferritor.toml"), "not = [settings\n").unwrap();
        std::fs::write(dir.join("ferritor"), "not settings").unwrap();
        let (file, read) = collect(&dir);
        assert!(file.unwrap().is_none());
        assert!(names(&read).is_empty());
        std::fs::remove_file(dir.join("ferritor")).unwrap();
        std::fs::write(dir.join("ferritor.toml"), "max_versions = 5\n").unwrap();

        // One that can't be read: none, as `config` had it, and watched.
        let toml = dir.join("ferritor.toml");
        std::fs::set_permissions(&toml, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .unwrap();
        if std::fs::read(&toml).is_err() {
            let (file, read) = collect(&dir);
            assert!(file.unwrap().is_none());
            assert_eq!(names(&read), ["ferritor.toml"]);
            assert_eq!(read.settings_file_in(&dir), Some(toml.clone()));
            std::fs::set_permissions(&toml, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .unwrap();
            assert_ne!(read.again(), read, "readable again: a change");
            // Unreadable, then removed: a change too.
            std::fs::set_permissions(&toml, std::os::unix::fs::PermissionsExt::from_mode(0o000))
                .unwrap();
            let (_, read) = collect(&dir);
            std::fs::remove_file(&toml).unwrap();
            assert_ne!(read.again(), read, "removed: a change");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A reload on a change reads the settings file in force alone: not
    /// one appearing before it in the order, nor any when none is; one
    /// gone is refused (only SIGHUP switches), and watched for coming back.
    #[test]
    fn a_reload_on_a_change_reads_only_the_settings_file_in_force() {
        let dir = scratch("in-force").unwrap();
        let load = |lookup: SettingsLookup<'_>| {
            let mut read = WatchedFiles::default();
            let file = settings_file(&dir, lookup, &mut read)
                .map(|file| file.map(|file| config::Source::collect(&file).unwrap()));
            (file, read)
        };
        let json = dir.join("ferritor.json");
        std::fs::write(&json, r#"{"max_versions": 4}"#).unwrap();
        std::fs::write(dir.join("ferritor.toml"), "max_versions = 3\n").unwrap();

        let (file, read) = load(SettingsLookup::InForce(Some(&json)));
        let versions = file.unwrap().unwrap()["max_versions"].clone();
        assert_eq!(versions.into_int().unwrap(), 4);
        assert_eq!(read.0.len(), 1);
        assert_eq!(read.settings_file_in(&dir), Some(json.clone()));

        let (file, read) = load(SettingsLookup::InForce(None));
        assert!(file.unwrap().is_none());
        assert!(read.0.is_empty());

        std::fs::remove_file(&json).unwrap();
        let (file, read) = load(SettingsLookup::InForce(Some(&json)));
        let error = file.unwrap_err().to_string();
        assert!(error.contains("is gone"), "{error}");
        std::fs::write(&json, r#"{"max_versions": 5}"#).unwrap();
        assert_ne!(read.again(), read, "back: a change");
        // Unreadable, it fails the load too: never the environment alone.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&json, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(&json).is_err() {
                let (file, _) = load(SettingsLookup::InForce(Some(&json)));
                let error = file.unwrap_err().to_string();
                assert!(error.contains("can't be read"), "{error}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plain_and_nested_variables_are_both_read() {
        let base = [
            ("FERRITOR_KEYS_DATABASE_URL", "postgres://k"),
            ("FERRITOR_DATA_DATABASE_URL", "postgres://d"),
            ("FERRITOR_DATABASE_TIMEOUT_MS", "7000"),
        ];
        let settings = from_env(&base).unwrap();
        assert_eq!(settings.database_timeout_ms, 7000);
        assert!(settings.tls.is_none());

        // A section's key, as a pod's spec sets what takes a restart.
        let mut with_metrics = base.to_vec();
        with_metrics.push(("FERRITOR_METRICS__EXPORTER", "none"));
        let settings = from_env(&with_metrics).unwrap();
        assert!(matches!(
            settings.metrics.exporter,
            Some(MetricsExporter::None)
        ));

        // [tls] from variables; a policy can only come from the file.
        let mut with_tls = base.to_vec();
        with_tls.extend([
            ("FERRITOR_TLS__CERT", "s.pem"),
            ("FERRITOR_TLS__KEY", "s-key.pem"),
            ("FERRITOR_TLS__CLIENT_CA", "ca.pem"),
        ]);
        let error = from_env(&with_tls).unwrap_err();
        assert!(error.contains("no [[policy]]"), "{error}");
    }

    /// A misspelled key inside `[quota]` or `[[quota.namespace]]` refuses
    /// to load, as one at the top: dropped, it would leave the namespace
    /// without a limit; so does a bad name or limit. The environment sets
    /// it too.
    #[test]
    fn a_misspelled_quota_setting_refuses_to_load() {
        let base = "keys_database_url = \"postgres://k\"\ndata_database_url = \"postgres://d\"\n";
        let error = from_toml(&format!("{base}[quota]\nmax_path = 100\n")).unwrap_err();
        assert!(error.contains("max_path"), "{error}");
        let error = from_toml(&format!(
            "{base}[[quota.namespace]]\nname = \"app\"\nmax_path = 100\n"
        ))
        .unwrap_err();
        assert!(error.contains("max_path"), "{error}");
        let loaded = from_toml(&format!(
            "{base}[quota]\nmax_paths_per_namespace = 5\n[[quota.namespace]]\nname = \"app\"\nmax_paths = 0\n"
        ))
        .unwrap();
        let limits = loaded.quotas().unwrap();
        let namespace = |name| ferritor_core::path::Namespace::parse(name).unwrap();
        assert_eq!(limits.max_paths(&namespace("app")), None);
        assert_eq!(limits.max_paths(&namespace("b")), Some(5));
        // A bad name or limit refuses at load, before any database is
        // reached, never later at startup.
        let error = from_toml(&format!(
            "{base}[[quota.namespace]]\nname = \"a/b\"\nmax_paths = 1\n"
        ))
        .unwrap_err();
        assert!(error.contains("a/b"), "{error}");
        let error =
            from_toml(&format!("{base}[quota]\nmax_paths_per_namespace = 50001\n")).unwrap_err();
        assert!(error.contains("at most 50000"), "{error}");
        let error = from_toml(&format!(
            "{base}[[quota.namespace]]\nname = \"app\"\nmax_paths = 1\n\
             [[quota.namespace]]\nname = \"app\"\nmax_paths = 2\n"
        ))
        .unwrap_err();
        assert!(error.contains("twice"), "{error}");

        let from_env = from_env(&[
            ("FERRITOR_KEYS_DATABASE_URL", "postgres://k"),
            ("FERRITOR_DATA_DATABASE_URL", "postgres://d"),
            ("FERRITOR_QUOTA__MAX_PATHS_PER_NAMESPACE", "7"),
        ])
        .unwrap();
        assert_eq!(
            from_env.quotas().unwrap().max_paths(&namespace("app")),
            Some(7)
        );
    }

    /// A bad `[quota]` refuses a startup, but a reload loads past it and
    /// keeps the quotas in force itself: a `[[policy]]` taking grants away
    /// must never wait for it.
    #[test]
    fn a_bad_quota_never_holds_a_reloads_policy() {
        let toml = "keys_database_url = \"postgres://k\"\ndata_database_url = \"postgres://d\"\n\
                    [quota]\nmax_paths_per_namespace = 50001\n";
        let source = || {
            config::Config::builder()
                .add_source(config::File::from_str(toml, config::FileFormat::Toml))
        };
        let error = Settings::from_builder(source()).unwrap_err().to_string();
        assert!(error.contains("at most 50000"), "{error}");
        let reloaded = Settings::from_builder_but_reload_checks(source()).unwrap();
        assert!(reloaded.quotas().is_err());
    }

    fn file_of(toml: &str) -> TestResult<FileSettings> {
        Ok(FileSettings(config::Source::collect(
            &config::File::from_str(toml, config::FileFormat::Toml),
        )?))
    }

    /// A reload whose file doesn't load whole takes in each changed
    /// setting that loads on its own, and keeps the others as they were: a
    /// value of the wrong type, a misspelled key inside a section, a value
    /// a check refuses, an unknown setting. A `[[policy]]` taking grants
    /// away and a new certificate go in regardless, which is the point.
    #[test]
    fn a_reload_keeps_a_broken_setting_and_takes_the_rest() -> TestResult<()> {
        let in_force = file_of(&format!(
            "{DATABASES}max_versions = 10\nshutdown_delay_secs = 5\n{TLS}\
             [quota]\nmax_paths_per_namespace = 100\n{POLICY}"
        ))?;
        let broken = file_of(&format!(
            "{DATABASES}max_versions = \"ten\"\nshutdown_delay_secs = 100000\n\
             listen_adress = \"0.0.0.0:7070\"\npurge_deleted_after_days = 7\n\
             {}\
             [quota]\nmax_path = 50\n\
             [[policy]]\nidentity = \"ops/alice\"\nactions = [\"status\"]\n",
            TLS.replace("server.pem", "renewed.pem")
        ))?;
        let reload = Settings::reload_from(broken.clone(), &in_force).unwrap();
        let mut kept: Vec<&str> = reload.kept.iter().map(|(key, _)| key.as_str()).collect();
        kept.sort_unstable();
        assert_eq!(
            kept,
            [
                "listen_adress",
                "max_versions",
                "quota",
                "shutdown_delay_secs"
            ],
            "{:?}",
            reload.kept
        );
        assert!(reload.kept("policy").is_none() && reload.kept("tls").is_none());
        let settings = &reload.settings;
        assert_eq!(
            settings.policy[0].actions,
            [Action::Status],
            "the narrower policy"
        );
        assert_eq!(
            settings.tls.as_ref().unwrap().cert,
            PathBuf::from("renewed.pem"),
            "the new certificate's path"
        );
        assert_eq!(
            settings.purge_deleted_after_days, 7,
            "a good change goes in"
        );
        assert_eq!(settings.max_versions, 10, "kept as it was");
        assert_eq!(settings.shutdown_delay_secs, 5, "kept as it was");
        assert_eq!(
            settings.quota.max_paths_per_namespace, 100,
            "kept as it was"
        );
        assert!(
            reload
                .kept("max_versions")
                .unwrap()
                .contains("max_versions")
        );
        assert!(
            reload
                .kept("shutdown_delay_secs")
                .unwrap()
                .contains("at most")
        );
        assert!(reload.kept("quota").unwrap().contains("max_path"));
        // What's in force now: the next reload starts from it, so the same
        // broken file keeps the same settings, the good ones in.
        let again = Settings::reload_from(broken, &reload.file).unwrap();
        assert_eq!(again.kept.len(), 4);
        assert_eq!(again.settings.policy[0].actions, [Action::Status]);
        // A table's name misspelled: the misspelling is unknown, and the
        // setting it was meant to be, gone from the file, stays as it was
        // rather than back to its default (no quotas).
        let misspelled = file_of(&format!(
            "{DATABASES}max_versions = 10\nshutdown_delay_secs = 5\n{TLS}\
             [qouta]\nmax_paths_per_namespace = 100\n{POLICY}"
        ))?;
        let reload = Settings::reload_from(misspelled, &in_force).unwrap();
        assert!(reload.kept("qouta").is_some() && reload.kept("quota").is_some());
        assert_eq!(reload.settings.quota.max_paths_per_namespace, 100);
        // An unreadable file reads as none: with the environment alone not
        // loading, nothing is taken out.
        let reload = Settings::reload_from(FileSettings::default(), &in_force).unwrap();
        assert_eq!(reload.file, in_force);
        assert_eq!(reload.settings.policy.len(), 1);
        // A file that loads whole is taken whole.
        let fixed = file_of(&format!("{DATABASES}max_versions = 3\n{TLS}{POLICY}"))?;
        let reload = Settings::reload_from(fixed.clone(), &in_force).unwrap();
        assert!(reload.kept.is_empty());
        assert_eq!(reload.file, fixed);
        assert_eq!(reload.settings.max_versions, 3);
        Ok(())
    }

    /// A broken `[[policy]]` is kept as it was (main then reloads neither
    /// it nor `[identity]`), the rest going in; and a file whose every
    /// change fails is an error only if the settings in force no longer
    /// load either.
    #[test]
    fn a_broken_policy_is_kept_and_the_rest_goes_in() -> TestResult<()> {
        let in_force = file_of(&format!("{DATABASES}max_versions = 10\n{TLS}{POLICY}"))?;
        let broken = file_of(&format!(
            "{DATABASES}max_versions = 4\n{TLS}[[policy]]\nidentity = \"ops/alice\"\nactions = [\"fly\"]\n"
        ))?;
        let reload = Settings::reload_from(broken, &in_force).unwrap();
        assert!(reload.kept("policy").is_some(), "{:?}", reload.kept);
        assert_eq!(reload.settings.max_versions, 4);
        assert_eq!(
            reload.settings.policy[0].actions,
            [Action::Status, Action::Seal]
        );
        // In force no longer loading (its environment changed under it,
        // say): the file's own error, nothing reloaded.
        let gone = file_of("max_versions = 1\n")?;
        let error = Settings::reload_from(file_of("max_versions = \"x\"\n")?, &gone).unwrap_err();
        assert!(error.to_string().contains("max_versions"), "{error}");
        Ok(())
    }

    /// A `[tls]` change goes in only with the `[[policy]]` change it came
    /// with: a CRL dropped while the rules taking grants away are kept
    /// would let revoked certificates back in. With the policy loading,
    /// both go in, whatever else is broken.
    #[test]
    fn a_tls_change_waits_for_its_policy() -> TestResult<()> {
        let with_crl = TLS.replace("[tls]", "[tls]\ncrl = \"crl.pem\"");
        let in_force = file_of(&format!("{DATABASES}max_versions = 10\n{with_crl}{POLICY}"))?;
        let broken_policy = "[[policy]]\nidentity = \"ops/alice\"\nactions = [\"fly\"]\n";
        let crl_dropped = file_of(&format!(
            "{DATABASES}max_versions = 4\n{TLS}{broken_policy}"
        ))?;
        let reload = Settings::reload_from(crl_dropped, &in_force).unwrap();
        assert!(reload.kept("policy").is_some(), "{:?}", reload.kept);
        assert!(
            reload.kept("tls").unwrap().contains("[[policy]]"),
            "{:?}",
            reload.kept
        );
        assert_eq!(
            reload.settings.tls.as_ref().unwrap().crl,
            Some(PathBuf::from("crl.pem")),
            "the CRL stays"
        );
        assert_eq!(reload.settings.max_versions, 4, "the rest goes in");
        // The policy taken out of the file (misspelled, here) holds it too.
        let misspelled = file_of(&format!(
            "{DATABASES}max_versions = 4\n{TLS}[[polciy]]\nidentity = \"ops/alice\"\nactions = [\"status\"]\n"
        ))?;
        let reload = Settings::reload_from(misspelled, &in_force).unwrap();
        assert!(reload.kept("tls").is_some(), "{:?}", reload.kept);
        assert_eq!(
            reload.settings.tls.as_ref().unwrap().crl,
            Some(PathBuf::from("crl.pem"))
        );
        // The policy loading, the CRL goes with it, a mistake elsewhere
        // notwithstanding.
        let narrower = "[[policy]]\nidentity = \"ops/alice\"\nactions = [\"status\"]\n";
        let both = file_of(&format!("{DATABASES}max_versions = \"x\"\n{TLS}{narrower}"))?;
        let reload = Settings::reload_from(both, &in_force).unwrap();
        assert!(reload.kept("tls").is_none() && reload.kept("policy").is_none());
        assert_eq!(reload.settings.tls.as_ref().unwrap().crl, None);
        assert_eq!(reload.settings.policy[0].actions, [Action::Status]);
        assert!(reload.kept("max_versions").is_some());
        Ok(())
    }

    /// What the server didn't put in force goes back into the settings in
    /// force (`keep`: set or taken out as it was, any case), so a later
    /// reload falling back to them holds it back again: a CRL's removal the
    /// server refused never comes in with the next edit.
    #[test]
    fn keep_puts_back_what_the_server_refused() -> TestResult<()> {
        let with_crl = TLS.replace("[tls]", "[tls]\ncrl = \"crl.pem\"");
        let before = file_of(&format!("{DATABASES}max_versions = 10\n{with_crl}{POLICY}"))?;
        let wider = "[[policy]]\nidentity = \"ops/bob\"\nactions = [\"status\"]\n";
        let loaded = file_of(&format!(
            "{DATABASES}max_versions = 10\n{TLS}{wider}[quota]\nmax_paths_per_namespace = 5\n"
        ))?;
        let mut running = loaded.clone();
        running.keep("policy", &before);
        running.keep("TLS", &before);
        running.keep("quota", &before);
        assert_eq!(running.0.get("policy"), before.0.get("policy"));
        assert_eq!(running.0.get("tls"), before.0.get("tls"));
        assert!(!running.0.contains_key("quota"), "taken out, as it was");
        let broken_policy = "[[policy]]\nidentity = \"ops/bob\"\nactions = [\"fly\"]\n";
        let edited = file_of(&format!(
            "{DATABASES}max_versions = 4\n{TLS}{broken_policy}"
        ))?;
        let reload = Settings::reload_from(edited, &running).unwrap();
        assert!(reload.kept("tls").is_some(), "{:?}", reload.kept);
        assert_eq!(
            reload.settings.tls.as_ref().unwrap().crl,
            Some(PathBuf::from("crl.pem")),
            "the CRL stays"
        );
        Ok(())
    }

    /// Settings in force that don't load whole (a refused mode change put
    /// back beside the rest) move toward them setting by setting, as far
    /// as they load: a quota that went in is in them, never the older one.
    #[test]
    fn the_settings_in_force_move_toward_what_went_in_as_far_as_they_load() -> TestResult<()> {
        let before = file_of(&format!(
            "{DATABASES}{TLS}{POLICY}[quota]\nmax_paths_per_namespace = 100\n"
        ))?;
        let mut running = file_of(&format!(
            "{DATABASES}[quota]\nmax_paths_per_namespace = 5\n"
        ))?;
        running.keep("tls", &before);
        running.keep("policy", &before);
        assert!(!running.loads(), "[tls] without its audit settings");
        let moved = before.toward(&running);
        assert!(moved.loads());
        let quota = moved.0.get("quota").unwrap().clone().into_table()?;
        assert_eq!(quota["max_paths_per_namespace"].clone().into_int()?, 5);
        assert_eq!(moved.0.get("tls"), before.0.get("tls"));
        Ok(())
    }

    /// Settings checked against each other go in whatever their order: a
    /// rotation class's age refused next to the old (longer) warning is
    /// tried again once the new warning is in.
    #[test]
    fn settings_checked_together_go_in_whatever_their_order() -> TestResult<()> {
        let in_force = file_of(&format!(
            "{DATABASES}max_versions = 10\nrotation_warn_days = 10\n{TLS}[rotation_class]\npci = 30\n{POLICY}"
        ))?;
        let tighter = file_of(&format!(
            "{DATABASES}max_versions = \"x\"\nrotation_warn_days = 5\n{TLS}[rotation_class]\npci = 7\n{POLICY}"
        ))?;
        let reload = Settings::reload_from(tighter, &in_force).unwrap();
        assert_eq!(reload.settings.rotation_warn_days, 5);
        assert_eq!(reload.settings.rotation_class.get("pci"), Some(&7));
        assert_eq!(
            reload
                .kept
                .iter()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            ["max_versions"]
        );
        Ok(())
    }

    #[test]
    fn a_misspelled_setting_refuses_to_start() {
        let typo = parse("listen_adress = \"0.0.0.0:7070\"").unwrap_err();
        assert!(typo.contains("unknown setting `listen_adress`"), "{typo}");
    }

    /// The documented example config, `ferritor.example.toml`. Outside the
    /// crate, which `cargo package` would refuse; nothing is published.
    const EXAMPLE: &str = include_str!("../../../ferritor.example.toml");

    fn from_toml(toml: &str) -> Result<Settings, String> {
        ensure_known_keys(&config::File::from_str(toml, config::FileFormat::Toml))
            .map_err(|e| e.to_string())?;
        Settings::from_builder(
            config::Config::builder()
                .add_source(config::File::from_str(toml, config::FileFormat::Toml)),
        )
        .map_err(|e| e.to_string())
    }

    /// The example as shipped is a working dev-mode config, and with every
    /// setting uncommented (a line starting `#` and then no space: prose
    /// comments start `# `) a working secured one with the defaults, so it
    /// can't drift from what the server accepts. It mentions every key.
    #[test]
    fn the_example_config_loads_in_both_modes() {
        let dev = from_toml(EXAMPLE).unwrap();
        assert!(dev.tls.is_none() && dev.policy.is_empty());
        assert_eq!(dev.listen_addr, "127.0.0.1:7070".parse().unwrap());

        let all: String = EXAMPLE
            .lines()
            .map(|line| match line.strip_prefix('#') {
                Some(rest) if !rest.is_empty() && !rest.starts_with(' ') => rest,
                _ => line,
            })
            .map(|line| format!("{line}\n"))
            .collect();
        // One provider's section at a time: the example's AWS one, and its
        // Google one with the provider switched to it.
        let (before_gcp, gcp_section) = all.split_at(all.find("[seal.gcpkms]").unwrap());
        let before_aws = &all[..all.find("[seal.awskms]").unwrap()];
        let gcp = format!(
            "{}{gcp_section}",
            before_aws.replace("provider = \"awskms\"", "provider = \"gcpkms\"")
        );
        assert!(matches!(
            from_toml(&gcp).unwrap().auto_unseal().unwrap(),
            Some(crate::auto_unseal::ProviderConfig::GcpKms(_))
        ));
        let all = before_gcp.to_owned();
        let secured = from_toml(&all).unwrap();
        let limits = secured.limits().unwrap();
        assert_eq!(limits.server_max_in_flight.get(), 36);
        let batch = ferritor_core::path::SecretPath::parse("apps/batch/nightly").unwrap();
        assert_eq!(
            limits.quota(&batch).max_in_flight.map(|m| m.get()),
            Some(18)
        );
        let tls = secured.tls.as_ref().unwrap();
        assert_eq!(tls.crl, Some(PathBuf::from("/etc/ferritor/client-ca.crl")));
        let identity = secured.identity().unwrap().unwrap();
        assert_eq!(identity.lifetime, crate::identity::DEFAULT_LIFETIME);
        assert_eq!(
            identity.issuers[0].max_token_age,
            crate::identity::DEFAULT_MAX_TOKEN_AGE
        );
        assert_eq!(secured.policy.len(), 3);
        // The example operator can do every admin action: a fresh secured
        // deployment from it needs someone allowed to init.
        use crate::authz::Action;
        let operator = &secured.policy[0].actions;
        for action in [
            Action::Status,
            Action::Init,
            Action::Unseal,
            Action::Seal,
            Action::Rekey,
            Action::Rotate,
            Action::Rewrap,
            Action::Purge,
            Action::DestroyKek,
            Action::Namespace,
            Action::Policy,
            Action::Identity,
            Action::Schedule,
            Action::ForgetLease,
        ] {
            assert!(action.is_admin());
            assert!(
                operator.contains(&action),
                "the example operator lacks {action:?}"
            );
        }
        // The commented values are the defaults.
        let defaults =
            from_toml("keys_database_url = \"postgres://k\"\ndata_database_url = \"postgres://d\"")
                .unwrap();
        assert_eq!(
            (
                secured.database_timeout_ms,
                secured.lock_timeout_ms,
                secured.purge_deleted_after_days,
                secured.max_versions,
                secured.keyring_refresh_secs,
                secured.policy_refresh_secs,
                secured.shutdown_delay_secs,
            ),
            (
                defaults.database_timeout_ms,
                defaults.lock_timeout_ms,
                defaults.purge_deleted_after_days,
                defaults.max_versions,
                defaults.keyring_refresh_secs,
                defaults.policy_refresh_secs,
                defaults.shutdown_delay_secs,
            )
        );
        assert_eq!(
            (tls.max_connection_age_secs, tls.connection_age_grace_secs),
            (
                default_max_connection_age_secs(),
                default_connection_age_grace_secs()
            )
        );
        for key in KNOWN_KEYS.iter().filter(|key| {
            ![
                "tls",
                "policy",
                "generate_profile",
                "rotation_class",
                "rate_limit",
                "quota",
                "dynamic",
                "identity",
                "seal",
                "metrics",
                "audit_otlp",
                "audit_syslog",
            ]
            .contains(key)
        }) {
            assert!(
                EXAMPLE.contains(&format!("{key} = ")),
                "{key} isn't in the example"
            );
        }
        // Its own section, commented out as a whole (the uncommented form
        // has audit_file, and both are allowed).
        assert!(EXAMPLE.contains("#[audit_otlp]"));
        assert!(secured.audit_otlp.is_some());
        assert!(EXAMPLE.contains("#[audit_syslog]"));
        assert!(secured.audit_syslog.is_some());
        let role = ferritor_core::path::SecretPath::parse("orders/db/app").unwrap();
        let dynamic = secured.dynamic().unwrap();
        let role = dynamic.role(&role).unwrap();
        assert_eq!(role.ttl, Duration::from_secs(3600));
        assert_eq!(role.max_ttl, Duration::from_secs(86_400));
        assert_eq!((role.max_leases, role.connection.address.port), (100, 5432));
        assert!(EXAMPLE.contains("#[quota]") && EXAMPLE.contains("max_paths_per_namespace = "));
        let quotas = secured.quotas().unwrap();
        let namespace = |name| ferritor_core::path::Namespace::parse(name).unwrap();
        assert_eq!(quotas.max_paths(&namespace("billing")), Some(10_000));
        assert_eq!(quotas.max_paths(&namespace("other")), None);
        assert_eq!(
            defaults.quotas().unwrap(),
            crate::quota::PathLimits::default()
        );
        assert!(EXAMPLE.contains("#[seal.awskms]") && EXAMPLE.contains("#[seal.gcpkms]"));
        // An array of tables, commented out as a whole.
        assert!(EXAMPLE.contains("#[[generate_profile]]"));
        // A table of names, commented out.
        assert!(EXAMPLE.contains("#[rotation_class]"));
        assert_eq!(dev.metrics().unwrap(), Metrics::OtlpIfConfigured);
        assert_eq!(
            secured.metrics().unwrap(),
            Metrics::Prometheus(PrometheusListener {
                addr: "0.0.0.0:9464".parse().unwrap(),
                tls: true,
                client_ca: Some(PathBuf::from("/etc/ferritor/metrics-ca.pem")),
            })
        );
        assert!(matches!(
            secured.auto_unseal().unwrap(),
            Some(crate::auto_unseal::ProviderConfig::AwsKms(_))
        ));
    }

    /// Every known key, so `KNOWN_KEYS` can't lag behind `Settings`
    /// unnoticed in the other direction (a known key it doesn't parse).
    #[test]
    fn every_known_key_is_accepted() {
        let all = format!(
            "listen_addr = \"127.0.0.1:7070\"\ndatabase_timeout_ms = 5000\nlock_timeout_ms = 2000\n\
             keys_database_max_connections = 4\ndata_database_max_connections = 32\n\
             purge_deleted_after_days = 7\nmax_versions = 3\nkeyring_refresh_secs = 30\npolicy_refresh_secs = 2\nshutdown_delay_secs = 5\n\
             rotation_max_age_days = 60\nkek_max_age_days = 180\nroot_key_max_age_days = 400\nrotation_warn_days = 10\n\
             purge_interval_minutes = 720\nrewrap_interval_minutes = 30\n\
             {TLS}\n{POLICY}\n\
             [rate_limit]\nserver_max_in_flight = 40\nmax_in_flight = 8\nrequests_per_second = 50\nburst = 60\n\
             [[rate_limit.identity]]\nidentity = \"apps/a\"\nmax_in_flight = 4\nrequests_per_second = 5\nburst = 6\n\
             [quota]\nmax_paths_per_namespace = 100\n\
             [[quota.namespace]]\nname = \"app\"\nmax_paths = 10\n\
             {IDENTITY}\n\
             [seal]\nprovider = \"shamir\"\n\
             [metrics]\nexporter = \"prometheus\"\nlisten_addr = \"0.0.0.0:9464\"\ntls = true\nclient_ca = \"ca.pem\"\n\
             [rotation_class]\npci = 30\nsox = 90\n\
             [audit_syslog]\nendpoint = \"tls://syslog:6514\"\nca = \"ca.pem\"\ncert = \"c.pem\"\nkey = \"k.pem\"\nfacility = \"local0\"\n\
             [[generate_profile]]\nname = \"pin\"\nlength = 30\ncharsets = [{{ chars = \"0123456789\", min = 0 }}]\n\
             [[dynamic.postgres]]\nname = \"o\"\nhost = \"db\"\ndatabase = \"o\"\nusername = \"f\"\npassword_secret = \"o/admin\"\n\
             [[dynamic.postgres.role]]\npath = \"o/app\"\nmember_of = \"o_app\"\n\
             [[generate_profile]]\nname = \"key\"\nbytes = 32\nencoding = \"base64url\"\n"
        );
        let all = parse(&all).unwrap();
        assert_eq!(all.rate_limit.identity.len(), 1);
        assert_eq!((all.purge_deleted_after_days, all.max_versions), (7, 3));
        assert_eq!(all.keyring_refresh_secs, 30);
        assert_eq!(all.policy_refresh_secs, 2);
        assert_eq!(parse("").unwrap().policy_refresh_secs, 5);
        assert_eq!(all.shutdown_delay_secs, 5);
        assert_eq!(parse("").unwrap().shutdown_delay_secs, 0);
        assert_eq!(KNOWN_KEYS.len(), 35);
        assert_eq!(all.quota.namespace.len(), 1);
        assert_eq!(all.dynamic().unwrap().role_paths(), ["o/app"]);
        assert!(all.audit_syslog.is_some());
        assert_eq!(all.schedule(), crate::schedule::Intervals::new(720, 30));
        let profiles = all.generate_profiles().unwrap();
        assert_eq!(
            profiles.keys().collect::<Vec<_>>(),
            ["default", "key", "pin"],
            "the config's profiles and the built-in default"
        );
        assert_eq!(parse("").unwrap().schedule(), Ok(crate::schedule::DEFAULT));
        assert_eq!(
            all.rotation(),
            crate::rotation::Policy::new(60, 180, 400, 10).and_then(
                |p| p.with_classes([("pci".to_owned(), 30), ("sox".to_owned(), 90)].into())
            )
        );
        assert_eq!(parse("").unwrap().rotation(), Ok(crate::rotation::DEFAULT));
        // Checked at load: out of range, or a warning no shorter than a
        // maximum, refuses to start.
        for (bad, says) in [
            ("rotation_max_age_days = 0", "rotation_max_age_days (0)"),
            ("kek_max_age_days = 4000", "kek_max_age_days (4000)"),
            ("rotation_warn_days = 90", "below the shortest"),
            (
                "rotation_warn_days = 10\n[rotation_class]\npci = 7",
                "below rotation_class `pci` (7 days)",
            ),
            (
                "[rotation_class]\nPCI-DSS = 30",
                "rotation_class \"PCI-DSS\"",
            ),
            ("purge_interval_minutes = 0", "purge_interval_minutes (0)"),
            (
                "rewrap_interval_minutes = 50000",
                "rewrap_interval_minutes (50000)",
            ),
            (
                "[[generate_profile]]\nname = \"short\"\nlength = 8\ncharsets = [{ chars = \"0123456789\" }]",
                "27 bits",
            ),
            (
                "[[generate_profile]]\nname = \"key\"\nbytes = 32\nencoding = \"base32\"",
                "generate_profile `key`: encoding \"base32\": \"hex\", \"base64\" or \"base64url\"",
            ),
        ] {
            let error = parse(bad).unwrap_err();
            assert!(error.contains(says), "{bad}: {error}");
        }
        assert!(matches!(all.metrics().unwrap(), Metrics::Prometheus(_)));
        assert_eq!(all.identity().unwrap().unwrap().issuers.len(), 1);
        assert_eq!(
            (
                all.keys_database_max_connections,
                all.data_database_max_connections
            ),
            (4, 32)
        );
        let defaults = parse("").unwrap();
        assert_eq!(
            (
                defaults.keys_database_max_connections,
                defaults.data_database_max_connections
            ),
            (10, 10)
        );
        assert_eq!(all.audit_signing_key, Some(PathBuf::from("audit-key.pem")));
        assert_eq!(all.audit_file, Some(PathBuf::from("audit.log")));
        assert_eq!(parse("").unwrap().max_versions, 10);
        // Unset: deletions are kept 30 days.
        assert_eq!(
            parse("").unwrap().purge_retention(),
            Duration::from_secs(30 * 24 * 3600)
        );
    }

    /// `[metrics]`: the exporter as chosen; the Prometheus listener on
    /// loopback by default, plaintext there, TLS elsewhere (secured mode
    /// only) unless plaintext is asked for, and never on another listener's
    /// address.
    #[test]
    fn the_metrics_exporter_and_its_listener() {
        let metrics = |toml: &str| parse(toml).map(|s| s.metrics().unwrap());
        assert_eq!(metrics("").unwrap(), Metrics::OtlpIfConfigured);
        assert_eq!(
            metrics("[metrics]\nexporter = \"otlp\"").unwrap(),
            Metrics::Otlp
        );
        assert_eq!(
            metrics("[metrics]\nexporter = \"none\"").unwrap(),
            Metrics::Off
        );
        let prometheus = |addr: &str, tls| {
            Metrics::Prometheus(PrometheusListener {
                addr: addr.parse().unwrap(),
                tls,
                client_ca: None,
            })
        };
        assert_eq!(
            metrics("[metrics]\nexporter = \"prometheus\"").unwrap(),
            prometheus(DEFAULT_METRICS_ADDR, false)
        );
        // Off loopback: TLS, which dev mode doesn't have, unless plaintext
        // is asked for.
        let anywhere = "[metrics]\nexporter = \"prometheus\"\nlisten_addr = \"0.0.0.0:9464\"";
        assert!(
            parse(anywhere)
                .unwrap_err()
                .contains("needs secured mode ([tls])")
        );
        assert_eq!(
            metrics(&format!("{anywhere}\ntls = false")).unwrap(),
            prometheus("0.0.0.0:9464", false)
        );
        assert_eq!(
            metrics(&format!("{TLS}\n{POLICY}\n{anywhere}")).unwrap(),
            prometheus("0.0.0.0:9464", true)
        );
        // TLS on loopback too, when asked, in secured mode only.
        let loopback_tls = "[metrics]\nexporter = \"prometheus\"\ntls = true";
        assert!(parse(loopback_tls).is_err());
        assert_eq!(
            metrics(&format!("{TLS}\n{POLICY}\n{loopback_tls}")).unwrap(),
            prometheus(DEFAULT_METRICS_ADDR, true)
        );
        assert!(
            parse("[metrics]\nexporter = \"prometheus\"\nclient_ca = \"ca.pem\"")
                .unwrap_err()
                .contains("metrics.client_ca needs TLS")
        );
        for refused in [
            "[metrics]\nlisten_addr = \"127.0.0.1:9464\"",
            "[metrics]\nexporter = \"otlp\"\ntls = false",
            "[metrics]\nexporter = \"none\"\nclient_ca = \"ca.pem\"",
        ] {
            assert!(
                parse(refused).unwrap_err().contains("are for exporter"),
                "{refused}"
            );
        }
        assert!(
            parse("[metrics]\nexporter = \"prometheus\"\nlisten_addr = \"127.0.0.1:7070\"")
                .unwrap_err()
                .contains("must differ from listen_addr")
        );
        assert!(
            parse(&format!(
                "{TLS}\n{POLICY}\n{IDENTITY}\n[metrics]\nexporter = \"prometheus\"\n\
                 listen_addr = \"127.0.0.1:7071\""
            ))
            .unwrap_err()
            .contains("must differ from identity.listen_addr")
        );
        assert!(parse("[metrics]\nexporter = \"statsd\"").is_err());
        assert!(parse("[metrics]\nexporter = \"prometheus\"\nport = 9464").is_err());
    }

    /// The audit key loads from PKCS#8 PEM (what `openssl genpkey
    /// -algorithm ed25519` writes); anything else refuses to start, naming
    /// the file but never its contents.
    #[test]
    fn the_audit_signing_key_is_pkcs8_pem() {
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;

        let dir = std::env::temp_dir().join(format!("ferritor-config-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let good = dir.join("audit-key.pem");
        std::fs::write(&good, key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes()).unwrap();
        assert_eq!(
            audit_key(&good).unwrap().verifying_key(),
            key.verifying_key()
        );

        let bad = dir.join("not-a-key.pem");
        std::fs::write(
            &bad,
            "-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let error = crate::error_chain(&audit_key(&bad).unwrap_err());
        assert!(
            error.contains("not-a-key.pem is not an Ed25519 private key"),
            "{error}"
        );
        assert!(!error.contains("c2VjcmV0"), "{error}");
        assert!(matches!(
            audit_key(&dir.join("missing.pem")),
            Err(SecurityError::Read { .. })
        ));

        // Readable beyond its owner: loaded, with a warning.
        use std::os::unix::fs::PermissionsExt;
        let mode = |m| std::fs::set_permissions(&good, std::fs::Permissions::from_mode(m));
        mode(0o600).unwrap();
        assert_eq!(shared_mode(&good), None);
        mode(0o640).unwrap();
        assert_eq!(shared_mode(&good), Some(0o640));
        mode(0o604).unwrap();
        assert_eq!(shared_mode(&good), Some(0o604));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dev_mode_is_loopback_only() {
        assert!(parse("").is_ok());
        let wide = parse("listen_addr = \"0.0.0.0:7070\"").unwrap_err();
        assert!(wide.contains("is not loopback"), "{wide}");
    }

    #[test]
    fn secured_mode_may_listen_anywhere() {
        let settings = parse(&format!("listen_addr = \"0.0.0.0:7443\"\n{TLS}\n{POLICY}")).unwrap();
        let tls = settings.tls.unwrap();
        assert_eq!(
            (tls.max_connection_age_secs, tls.connection_age_grace_secs),
            (3600, 30)
        );
    }

    #[test]
    fn half_secured_refuses_to_start() {
        let tls_only = parse(&format!("listen_addr = \"0.0.0.0:7443\"\n{TLS}")).unwrap_err();
        assert!(tls_only.contains("no [[policy]]"), "{tls_only}");
        // Even on loopback: TLS without a policy would let nobody in.
        assert!(parse(TLS).unwrap_err().contains("no [[policy]]"));
        let policy_only = parse(POLICY).unwrap_err();
        assert!(policy_only.contains("needs [tls]"), "{policy_only}");
        // TLS and a policy, but nothing to sign the audit log with.
        let unsigned = TLS.replace("audit_signing_key = \"audit-key.pem\"", "");
        let unsigned = parse(&format!("{unsigned}\n{POLICY}")).unwrap_err();
        assert!(unsigned.contains("needs audit_signing_key"), "{unsigned}");
        // Nor a file of its own: secured mode never writes it to stdout.
        let to_stdout = TLS.replace("audit_file = \"audit.log\"", "");
        let to_stdout = parse(&format!("{to_stdout}\n{POLICY}")).unwrap_err();
        assert!(to_stdout.contains("needs audit_file"), "{to_stdout}");
        // Dev mode may have one, or not.
        assert!(parse("audit_file = \"audit.log\"").is_ok());
        assert!(parse("").unwrap().audit_file.is_none());
        // A collector instead of the file is enough.
        let no_file = TLS.replace("audit_file = \"audit.log\"", "");
        let (top, table) = no_file.split_at(no_file.find("[tls]").unwrap());
        let otlp = parse(&format!(
            "{top}\n[audit_otlp]\nendpoint = \"https://collector:4317\"\n{table}\n{POLICY}"
        ))
        .unwrap();
        assert!(otlp.audit_file.is_none() && otlp.audit_otlp.is_some());
        // Syslog alone too.
        let syslog = parse(&format!(
            "{top}\n[audit_syslog]\nsocket = \"/dev/log\"\n{table}\n{POLICY}"
        ))
        .unwrap();
        assert!(syslog.audit_file.is_none() && syslog.audit_syslog.is_some());
    }

    /// Rotation by size: both settings with `audit_file`, at least 1 MiB,
    /// keep from 1 to 1000 (5 by default).
    #[test]
    fn the_audit_file_rotates_by_size_when_told() {
        let file = "audit_file = \"a.log\"\n";
        let rotation = |body: &str| parse(body).map(|s| s.audit_file_rotation().unwrap());
        assert_eq!(rotation(file).unwrap(), None);
        assert_eq!(
            rotation(&format!("{file}audit_file_max_bytes = 104857600")).unwrap(),
            Some(crate::audit::Rotation {
                max_bytes: 104_857_600,
                keep: 5
            })
        );
        assert_eq!(
            rotation(&format!(
                "{file}audit_file_max_bytes = 1048576\naudit_file_keep = 2"
            ))
            .unwrap()
            .map(|r| r.keep),
            Some(2)
        );
        for (bad, says) in [
            ("audit_file_max_bytes = 104857600", "needs audit_file"),
            (
                "audit_file = \"a.log\"\naudit_file_keep = 3",
                "needs audit_file_max_bytes",
            ),
            (
                "audit_file = \"a.log\"\naudit_file_max_bytes = 1000",
                "at least",
            ),
            (
                "audit_file = \"a.log\"\naudit_file_max_bytes = 1048576\naudit_file_keep = 0",
                "from 1 to 1000",
            ),
        ] {
            let error = parse(bad).unwrap_err();
            assert!(error.contains(says), "{bad}: {error}");
        }
    }

    /// Syncing the audit file: off by default, on when told, and on only
    /// with `audit_file`.
    #[test]
    fn the_audit_file_is_synced_only_when_told() {
        let file = "audit_file = \"a.log\"\n";
        let sync = |body: &str| parse(body).map(|s| s.audit_file_options().unwrap().sync);
        assert!(!sync(file).unwrap());
        assert!(sync(&format!("{file}audit_file_sync = true")).unwrap());
        let error = parse("audit_file_sync = true").unwrap_err();
        assert!(error.contains("needs audit_file"), "{error}");
        assert!(
            parse("audit_file_sync = false").is_ok(),
            "the default, said"
        );
    }

    /// `[audit_otlp]`'s endpoint: https, or http on loopback; TLS files only
    /// with https; a client certificate with its key.
    #[test]
    fn the_audit_collector_is_reached_safely() {
        let otlp = |body: &str| parse(&format!("[audit_otlp]\n{body}\n"));
        for ok in [
            "endpoint = \"https://collector.internal:4317\"",
            "endpoint = \"http://localhost:4317\"",
            "endpoint = \"http://127.0.0.1:4317\"",
            "endpoint = \"https://c:4317\"\nca = \"ca.pem\"\ncert = \"c.pem\"\nkey = \"k.pem\"",
        ] {
            assert!(otlp(ok).is_ok(), "{ok}");
        }
        for (bad, says) in [
            (
                "endpoint = \"http://collector.internal:4317\"",
                "must be https://",
            ),
            (
                "endpoint = \"https://c:4317\"\ncert = \"c.pem\"",
                "go together",
            ),
            (
                "endpoint = \"http://localhost:4317\"\nca = \"ca.pem\"",
                "need an https://",
            ),
            (
                "endpoint = \"https://c:4317\"\nheaders = \"x\"",
                "unknown field",
            ),
        ] {
            let error = otlp(bad).unwrap_err();
            assert!(error.contains(says), "{bad}: {error}");
        }
    }

    /// `[audit_syslog]`: a socket or an endpoint, one of them; `tls://`, or
    /// `tcp://` on loopback; TLS files only with `tls://`, a certificate
    /// with its key; a facility syslog knows.
    #[test]
    fn audit_syslog_is_reached_safely() {
        let syslog = |body: &str| parse(&format!("[audit_syslog]\n{body}\n"));
        for ok in [
            "socket = \"/dev/log\"",
            "socket = \"/dev/log\"\nfacility = \"local3\"",
            "endpoint = \"tls://logs.internal:6514\"",
            "endpoint = \"tcp://127.0.0.1:514\"",
            "endpoint = \"tcp://[::1]:514\"",
            "endpoint = \"tls://l:6514\"\nca = \"ca.pem\"\ncert = \"c.pem\"\nkey = \"k.pem\"",
        ] {
            assert!(syslog(ok).is_ok(), "{ok}");
        }
        let settings = syslog("endpoint = \"tcp://[::1]:514\"").unwrap();
        let Some(crate::audit_syslog::SyslogSettings {
            target: crate::audit_syslog::SyslogTarget::Tcp { host, port, tls },
            facility,
        }) = settings.audit_syslog().unwrap()
        else {
            panic!("not tcp");
        };
        assert_eq!(
            (host.as_str(), port, tls.is_none(), facility),
            ("::1", 514, true, 10)
        );
        for (bad, says) in [
            ("", "needs socket"),
            (
                "socket = \"/dev/log\"\nendpoint = \"tls://l:6514\"",
                "one of them",
            ),
            ("endpoint = \"tcp://logs.internal:514\"", "must be tls://"),
            ("endpoint = \"udp://127.0.0.1:514\"", "must be tls://"),
            ("endpoint = \"tls://logs.internal\"", "a host and a port"),
            ("endpoint = \"tls://l:6514/x\"", "no path"),
            (
                "endpoint = \"tls://l:6514\"\ncert = \"c.pem\"",
                "go together",
            ),
            (
                "endpoint = \"tcp://localhost:514\"\nca = \"ca.pem\"",
                "need a tls://",
            ),
            ("socket = \"/dev/log\"\nca = \"ca.pem\"", "not a socket"),
            ("socket = \"/dev/log\"\nfacility = \"security\"", "authpriv"),
            ("socket = \"/dev/log\"\nformat = \"json\"", "unknown field"),
        ] {
            let error = syslog(bad).unwrap_err();
            assert!(error.contains(says), "{bad:?}: {error}");
        }
    }

    #[test]
    fn a_bad_policy_refuses_to_start() {
        let unknown = parse(&format!(
            "{TLS}\n[[policy]]\nidentity = \"ops/a\"\nactions = [\"sael\"]"
        ))
        .unwrap_err();
        assert!(unknown.contains("sael"), "{unknown}");
        let no_actions = parse(&format!(
            "{TLS}\n[[policy]]\nidentity = \"ops/a\"\nactions = []"
        ))
        .unwrap_err();
        assert!(no_actions.contains("no actions"), "{no_actions}");
    }

    /// SIGHUP reloads the policy, in the mode the server runs in; switching
    /// modes needs a restart.
    #[test]
    fn a_reload_keeps_the_mode() {
        let secured = parse(&format!("{TLS}\n{POLICY}\n{POLICY}")).unwrap();
        let ReloadedPolicy { authz, info } = secured.authz_for_reload(true).unwrap().unwrap();
        assert_eq!(info, PolicyInfo::of(&secured.policy).unwrap());
        assert_eq!(info.rules, 2);
        let alice = Caller::Identity(ferritor_core::path::SecretPath::parse("ops/alice").unwrap());
        assert!(
            authz
                .authorize(&alice, Action::Seal, Target::System)
                .is_ok()
        );
        assert!(
            authz
                .authorize(&alice, Action::Rotate, Target::System)
                .is_err()
        );

        let dev = parse("").unwrap();
        // Dev mode: nothing to reload.
        assert!(dev.authz_for_reload(false).unwrap().is_none());

        for (settings, running) in [(&secured, false), (&dev, true)] {
            let refused = settings.authz_for_reload(running).err().unwrap();
            assert!(
                matches!(refused, ReloadError::ModeChanged { .. }),
                "{refused}"
            );
        }
        assert_eq!(
            dev.authz_for_reload(true).err().unwrap().to_string(),
            "the settings now describe dev mode, but the server runs in secured mode: \
             changing modes needs a restart"
        );
    }

    /// A huge delay (a typo, `u64::MAX` for "infinity") is a config error,
    /// not an overflow panic when startup adds it to the drain limits.
    #[test]
    fn the_shutdown_delay_is_capped() {
        assert_eq!(
            parse("shutdown_delay_secs = 300")
                .unwrap()
                .shutdown_delay_secs,
            300
        );
        // TOML integers are i64, so its largest; the environment can say
        // u64::MAX, which was the overflow.
        for huge in ["301", "9223372036854775807"] {
            let error = parse(&format!("shutdown_delay_secs = {huge}")).unwrap_err();
            assert!(error.contains("must be at most 300"), "{error}");
        }
        let error = from_env(&[
            ("FERRITOR_KEYS_DATABASE_URL", "postgres://k"),
            ("FERRITOR_DATA_DATABASE_URL", "postgres://d"),
            ("FERRITOR_SHUTDOWN_DELAY_SECS", "18446744073709551615"),
        ])
        .unwrap_err();
        assert!(error.contains("must be at most 300"), "{error}");
    }

    /// A misspelled top-level variable is no setting (the CLI's share the
    /// prefix); one naming a key inside a table is that table's unknown
    /// key, refused as in the file.
    #[test]
    fn a_misspelled_key_inside_a_table_is_refused_from_the_environment_too() {
        let databases = [
            ("FERRITOR_KEYS_DATABASE_URL", "postgres://k"),
            ("FERRITOR_DATA_DATABASE_URL", "postgres://d"),
        ];
        let with = |var: (&'static str, &'static str)| {
            let mut vars = databases.to_vec();
            vars.push(var);
            from_env(&vars)
        };
        with(("FERRITOR_MAX_VERSION", "3")).unwrap();
        let error = with(("FERRITOR_RATE_LIMIT__SPEED", "1")).unwrap_err();
        assert!(error.contains("speed"), "{error}");
    }

    /// `[seal]`: the shares by default; AWS KMS with the region from the key's
    /// ARN; an endpoint over plain http only on loopback (the root key is in
    /// the request), decided without DNS.
    #[test]
    fn seal_settings_resolve_and_refuse_what_they_must() {
        let get = |toml: &str| parse(toml).unwrap().auto_unseal();
        assert_eq!(get("").unwrap(), None);
        assert_eq!(get("[seal]\nprovider = \"shamir\"").unwrap(), None);
        let arn = "arn:aws:kms:ap-southeast-1:111122223333:key/k";
        let kms = get(&format!(
            "[seal]\nprovider = \"awskms\"\n[seal.awskms]\nkey_id = \"{arn}\""
        ))
        .unwrap();
        let Some(crate::auto_unseal::ProviderConfig::AwsKms(kms)) = kms else {
            panic!("{kms:?}");
        };
        assert_eq!(
            (kms.key_id.as_str(), kms.region.as_str()),
            (arn, "ap-southeast-1")
        );
        for endpoint in [
            "https://kms.example",
            "http://127.0.0.1:4566",
            "http://[::1]:4566",
            "http://localhost:4566",
        ] {
            let toml = format!(
                "[seal]\nprovider = \"awskms\"\n[seal.awskms]\nkey_id = \"{arn}\"\n\
                 endpoint = \"{endpoint}\""
            );
            assert!(get(&toml).is_ok(), "{endpoint}");
        }
        for (toml, says) in [
            (
                format!(
                    "[seal]\nprovider = \"awskms\"\n[seal.awskms]\nkey_id = \"{arn}\"\n\
                     endpoint = \"http://kms.internal\""
                ),
                "https",
            ),
            (
                "[seal]\nprovider = \"awskms\"\n[seal.awskms]\nkey_id = \"alias/x\"".to_owned(),
                "region",
            ),
            ("[seal]\nprovider = \"awskms\"".to_owned(), "key_id"),
            ("[seal]\nprovider = \"vault\"".to_owned(), "isn't known"),
            (format!("[seal.awskms]\nkey_id = \"{arn}\""), "provider"),
        ] {
            let error = get(&toml).unwrap_err();
            assert!(error.contains(says), "{toml}: {error}");
        }
    }

    /// Every seal mode's provider is one `[seal] provider` knows, with a
    /// section of its own.
    #[test]
    fn every_seal_mode_is_a_known_provider() {
        for provider in crate::seal::SealMode::ALL
            .iter()
            .filter_map(|mode| mode.provider())
        {
            let error = parse(&format!("[seal]\nprovider = \"{provider}\""))
                .unwrap()
                .auto_unseal()
                .unwrap_err();
            assert!(
                error.contains(&format!("needs [seal.{provider}]")),
                "{error}"
            );
        }
    }

    /// `[seal.gcpkms]`: the key's full resource name, never a version or
    /// anything that would change the request's URL; the endpoint as for
    /// AWS; one provider's section at a time.
    #[test]
    fn gcp_kms_settings_resolve_and_refuse_what_they_must() {
        let get = |toml: &str| parse(toml).unwrap().auto_unseal();
        let gcp = |key: &str, extra: &str| {
            get(&format!(
                "[seal]\nprovider = \"gcpkms\"\n[seal.gcpkms]\nkey_name = \"{key}\"\n{extra}"
            ))
        };
        let name = "projects/p-1/locations/asia-southeast1/keyRings/ferritor/cryptoKeys/root-key";
        assert_eq!(
            gcp(name, "").unwrap(),
            Some(crate::auto_unseal::ProviderConfig::GcpKms(
                crate::auto_unseal::GcpKmsConfig {
                    key_name: name.to_owned(),
                    endpoint: None,
                }
            ))
        );
        let scoped = "projects/example.com:p/locations/global/keyRings/r_1/cryptoKeys/k";
        assert!(gcp(scoped, "").is_ok());
        for endpoint in [
            "https://cloudkms-x.p.googleapis.com",
            "http://127.0.0.1:8080",
        ] {
            assert!(
                gcp(name, &format!("endpoint = \"{endpoint}\"")).is_ok(),
                "{endpoint}"
            );
        }
        for (key, says) in [
            (format!("{name}/cryptoKeyVersions/1"), "not a version"),
            ("root-key".to_owned(), "resource name"),
            (format!("{name}/"), "resource name"),
            (
                "projects//locations/l/keyRings/r/cryptoKeys/k".to_owned(),
                "resource name",
            ),
            (
                "projects/p/locations/l/keyRings/r/cryptoKeys/k?x=1".to_owned(),
                "resource name",
            ),
            (
                "projects/p/locations/l/keyRings/r/cryptoKeys/k:encrypt".to_owned(),
                "resource name",
            ),
            (
                "projects/p/locations/l/keyRings/../cryptoKeys/k".to_owned(),
                "resource name",
            ),
            (
                "projects/../locations/l/keyRings/r/cryptoKeys/k".to_owned(),
                "resource name",
            ),
        ] {
            let error = gcp(&key, "").unwrap_err();
            assert!(error.contains(says), "{key}: {error}");
        }
        for (toml, says) in [
            (
                format!(
                    "[seal]\nprovider = \"gcpkms\"\n[seal.gcpkms]\nkey_name = \"{name}\"\n\
                     endpoint = \"http://kms.internal\""
                ),
                "https",
            ),
            ("[seal]\nprovider = \"gcpkms\"".to_owned(), "key_name"),
            (format!("[seal.gcpkms]\nkey_name = \"{name}\""), "provider"),
            (
                format!(
                    "[seal]\nprovider = \"awskms\"\n[seal.awskms]\n\
                     key_id = \"arn:aws:kms:ap-southeast-1:111122223333:key/k\"\n\
                     [seal.gcpkms]\nkey_name = \"{name}\""
                ),
                "one provider at a time",
            ),
        ] {
            let error = get(&toml).unwrap_err();
            assert!(error.contains(says), "{toml}: {error}");
        }
    }

    /// The defaults, each identity entry's fallbacks, and what's refused.
    #[test]
    fn rate_limits_resolve_with_their_defaults_and_fallbacks() {
        use ferritor_core::path::SecretPath;
        let path = |p: &str| SecretPath::parse(p).unwrap();
        let get = |toml: &str| parse(toml).unwrap().limits().unwrap();
        let max = |q: crate::ratelimit::Quota| q.max_in_flight.map(|m| m.get());

        // Nothing configured: the cap from the pool (2 × 10 + 16), a quarter
        // of it per identity, no rate.
        let defaults = get("");
        assert_eq!(defaults.server_max_in_flight.get(), 36);
        assert_eq!(max(defaults.default), Some(9));
        assert_eq!(defaults.default.rate, None);
        // A small cap still leaves each identity 1, never "none".
        assert_eq!(
            max(get("[rate_limit]\nserver_max_in_flight = 3").default),
            Some(1)
        );
        // 0: no per-identity limit.
        assert_eq!(max(get("[rate_limit]\nmax_in_flight = 0").default), None);

        // An entry replaces the default field by field; a rate brings a
        // burst of its own (twice the rate unless given).
        let limits = get(
            "[rate_limit]\nmax_in_flight = 8\nrequests_per_second = 10\n\
             [[rate_limit.identity]]\nidentity = \"apps/batch\"\nmax_in_flight = 32\n\
             [[rate_limit.identity]]\nidentity = \"apps/fast\"\nrequests_per_second = 100\n\
             [[rate_limit.identity]]\nidentity = \"apps/free\"\nrequests_per_second = 0\n",
        );
        let batch = limits.quota(&path("apps/batch/nightly"));
        assert_eq!(max(batch), Some(32));
        assert_eq!(batch.rate, limits.default.rate);
        let fast = limits.quota(&path("apps/fast"));
        assert_eq!(max(fast), Some(8));
        assert_eq!(
            fast.rate,
            Some(crate::ratelimit::Rate::new(
                NonZeroU32::new(100).unwrap(),
                NonZeroU32::new(200).unwrap()
            ))
        );
        assert_eq!(limits.quota(&path("apps/free")).rate, None);

        // Watch streams: 256 per identity by default, an entry's own, or none.
        let streams = |q: crate::ratelimit::Quota| q.max_watch_streams.map(|m| m.get());
        assert_eq!(streams(defaults.default), Some(256));
        let limits = get("[rate_limit]\nmax_watch_streams = 0\n\
             [[rate_limit.identity]]\nidentity = \"k8s/billing\"\nmax_watch_streams = 1000\n");
        assert_eq!(streams(limits.default), None);
        assert_eq!(streams(limits.quota(&path("k8s/billing/api"))), Some(1000));

        for (toml, says) in [
            ("[rate_limit]\nserver_max_in_flight = 0", "at least 1"),
            ("[rate_limit]\nmax_in_flight = 50", "above"),
            ("[rate_limit]\nmax_watch_streams = 5000", "above"),
            ("[rate_limit]\nrequests_per_second = 5\nburst = 0", "burst"),
            (
                "[rate_limit]\nrequests_per_second = 1000001",
                "at most 1000000",
            ),
            (
                "[[rate_limit.identity]]\nidentity = \"a\"\nrequests_per_second = 4000000000",
                "at most 1000000",
            ),
            ("[rate_limit]\nspeed = 5", "unknown field"),
            (
                "[[rate_limit.identity]]\nidentity = \"/bad\"\nmax_in_flight = 1",
                "not a valid identity",
            ),
            (
                "[[rate_limit.identity]]\nidentity = \"a\"\n[[rate_limit.identity]]\nidentity = \"a\"",
                "twice",
            ),
        ] {
            let error = parse(toml).unwrap_err();
            assert!(error.contains(says), "{toml}: {error}");
        }
    }

    #[test]
    fn a_pool_has_at_least_one_connection() {
        let error = parse("data_database_max_connections = 0")
            .unwrap_err()
            .to_string();
        assert!(error.contains("must be at least 1"), "{error}");
        assert!(parse("keys_database_max_connections = 0").is_err());
    }

    #[test]
    fn the_lock_timeout_must_be_below_the_database_timeout() {
        assert!(ensure_timeouts(5000, 2000).is_ok());
        for (database, lock) in [(5000, 5000), (5000, 6000), (5000, 0)] {
            assert!(
                ensure_timeouts(database, lock).is_err(),
                "{database}/{lock}"
            );
        }
    }

    #[test]
    fn only_loopback_addresses_are_allowed_in_dev_mode() {
        for ok in [
            "127.0.0.1:7070",
            "127.0.0.2:1",
            "[::1]:7070",
            "[::ffff:127.0.0.1]:7070",
        ] {
            assert!(ensure_loopback(ok.parse().unwrap()).is_ok(), "{ok}");
        }
        for bad in [
            "0.0.0.0:7070",
            "[::]:7070",
            "10.0.0.5:7070",
            "[2001:db8::1]:7070",
            "[::ffff:10.0.0.5]:7070",
        ] {
            assert!(ensure_loopback(bad.parse().unwrap()).is_err(), "{bad}");
        }
    }
}
