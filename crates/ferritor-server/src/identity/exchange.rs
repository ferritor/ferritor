//! The token exchange: a workload's platform token and a CSR in, a
//! short-lived client certificate out (`IdentityService.ExchangeToken`,
//! served on its own listener). Verified ([`token`]), mapped
//! ([`mapping`]), issued by the issuing CA in the keyring ([`ca`]), and
//! recorded in the audit log before the certificate is handed out.
//!
//! Each issuer's keys come from a file (read at startup and on SIGHUP) or
//! an `https://` URL (fetched at startup, every [`REFRESH`], and once more,
//! at most every [`MIN_REFETCH`], when a token names a key the set lacks:
//! an issuer's key rotation). An issuer whose keys aren't there has its
//! tokens refused: the exchange fails closed and never waits on an issuer
//! beyond [`FETCH_TIMEOUT`].
//!
//! [`token`]: super::token
//! [`mapping`]: super::mapping
//! [`ca`]: super::ca

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt as _, Empty, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use jiff::Timestamp;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};

use super::jwk::{Jwks, MAX_JWKS_BYTES};
use super::mapping::{self, MapError};
use super::token::{self, IssuerKeys as Checked, TokenError};
use super::trust::{Admitted, Trust, admitted};
use super::{Identity, Issuer, JwksSource};
use crate::audit::{Exchanged, Gate};
use crate::config::{WatchedFiles, digest, read_regular_within_limit};
use crate::identity::ca::CaError;
use crate::metrics::metrics;
use crate::seal::Seal;

/// How often URL keys are fetched again.
pub const REFRESH: Duration = Duration::from_secs(600);
/// The least time between two fetches of one issuer's keys.
pub const MIN_REFETCH: Duration = Duration::from_secs(60);
/// How long a fetch may take.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Why an exchange gave no certificate. Never carries the token. The
/// refusals carry their cause in the message (sent to the caller), not as a
/// source.
#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    #[error("the token was refused: {0}")]
    Token(TokenError),
    #[error("the token was refused: {0}")]
    Map(MapError),
    /// A `login` issuer's token issued before a cutoff for its identity or
    /// its issuer: a person cut off can't sign in again with a token from
    /// before it.
    #[error("the token was refused: it was issued before a cutoff for its identity or issuer")]
    Cutoff,
    #[error("the token's issuer's keys aren't available (its JWKS didn't load); retry later")]
    KeysUnavailable,
    #[error("{}", ferritor_core::messages::SEALED)]
    Sealed,
    #[error("there is no workload-identity issuing CA (an operator runs `ferritor identity init`)")]
    NoIssuingKey,
    #[error("the CSR was refused: {0}")]
    Csr(CaError),
    #[error("issuing the certificate failed")]
    Issue(#[source] CaError),
    #[error("the exchange couldn't be recorded in the audit log, so nothing was issued")]
    Unaudited,
    /// Too many exchanges for this identity ([`crate::ratelimit::exchanges`]).
    #[error("too many token exchanges for this identity: retry later")]
    RateLimited(crate::ratelimit::Refused),
}

impl ExchangeError {
    /// A stable name, for the audit log and metrics.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Token(e) => match e {
                TokenError::Malformed(_) | TokenError::Missing(_) | TokenError::Critical => {
                    "malformed"
                }
                TokenError::Algorithm(_) | TokenError::KeyMismatch { .. } => "algorithm",
                TokenError::UnknownIssuer => "unknown_issuer",
                TokenError::UnknownKey { .. } => "unknown_key",
                TokenError::Signature => "signature",
                TokenError::Audience => "audience",
                TokenError::Expired | TokenError::TooOld => "expired",
                TokenError::NotYetValid | TokenError::IssuedInFuture => "not_yet_valid",
            },
            Self::Map(MapError::NoMapping) => "no_mapping",
            Self::Map(_) => "mapping",
            Self::Cutoff => "revoked",
            Self::KeysUnavailable => "keys_unavailable",
            Self::Sealed => "sealed",
            Self::NoIssuingKey => "no_issuing_key",
            Self::Csr(_) => "csr",
            Self::Issue(_) => "internal",
            Self::Unaudited => "unaudited",
            Self::RateLimited(_) => "rate_limited",
        }
    }
}

/// Keys as a load published them.
#[derive(Clone)]
struct Loaded {
    jwks: Arc<Jwks>,
    /// A digest of the CA file a URL source's fetch was verified with.
    ca: Option<[u8; 32]>,
    /// The look at the CA file that found it still that one after the
    /// fetch ([`IssuerKeys::look`]; 0 for a file source).
    seen: u64,
}

/// What the latest load to publish left: its keys, or none.
struct Published {
    /// When that load started, in this cache's order: a load never
    /// replaces what one that started after it published.
    started: u64,
    loaded: Option<Loaded>,
    /// The latest failed URL load: when it started, and the CA it saw
    /// after (`None`: unreadable). A load that started before it publishes
    /// keys only if that CA verified them.
    failed: Option<(u64, Option<Option<[u8; 32]>>)>,
    /// The CA a reload kept this cache with ([`IssuerKeys::keep_only`]),
    /// the look that read it, and the last load started by then: such a
    /// load publishes keys another CA verified only if it read that CA
    /// after the reload's look (a fetch still running under a CA replaced
    /// since mustn't land after the reload; one that saw the CA that
    /// replaced the reload's must).
    accepted: Option<(u64, Option<[u8; 32]>, u64)>,
}

/// One issuer's keys, as currently loaded. Shared by a reload that keeps
/// them (see [`keys_to_keep`]), so a refresh running then lands in it too.
struct IssuerKeys {
    source: JwksSource,
    current: RwLock<Published>,
    loads: AtomicU64,
    /// The order of the looks at the CA file, after a load's fetch and at
    /// a reload's check: of two that disagree, the later one is the CA.
    /// Held over each read, so the order is the reads' own.
    looks: Mutex<u64>,
    fetched: Mutex<Option<Instant>>,
}

impl IssuerKeys {
    fn new(source: JwksSource) -> Self {
        Self {
            source,
            current: RwLock::new(Published {
                started: 0,
                loaded: None,
                failed: None,
                accepted: None,
            }),
            loads: AtomicU64::new(0),
            looks: Mutex::new(0),
            fetched: Mutex::new(None),
        }
    }

    fn current(&self) -> Option<Arc<Jwks>> {
        self.loaded().map(|loaded| loaded.jwks)
    }

    fn loaded(&self) -> Option<Loaded> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .loaded
            .clone()
    }

    /// Takes what a load that started `started` found (`None`: drops the
    /// keys), unless one that started after it already published (a slow
    /// fetch mustn't bring back a key a newer one dropped), or it's keys a
    /// CA verified that a failed load that started after it didn't see, or
    /// that a reload's later look at the CA file found replaced.
    fn publish(&self, started: u64, loaded: Option<Loaded>) {
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        let shut_out = current.failed.is_some_and(|(failed, ca)| {
            started < failed && loaded.as_ref().is_some_and(|loaded| Some(loaded.ca) != ca)
        }) || current.accepted.is_some_and(|(by, ca, seen)| {
            started <= by
                && loaded
                    .as_ref()
                    .is_some_and(|loaded| loaded.ca != ca && loaded.seen < seen)
        });
        if current.started < started && !shut_out {
            current.started = started;
            current.loaded = loaded;
        }
    }

    /// Drops the keys unless the CA with digest `ca`, read at look `seen`,
    /// verified them or a later look found theirs, and shuts out any load
    /// already started that would publish keys another verified, unless
    /// it read its CA after `seen`: a reload kept this cache having checked
    /// that CA, and a load under another may have published since, or be
    /// about to. The later look at the CA file is the CA, either way.
    fn keep_only(&self, ca: Option<[u8; 32]>, seen: u64) {
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        current.accepted = Some((self.loads.load(Ordering::SeqCst), ca, seen));
        if current
            .loaded
            .as_ref()
            .is_some_and(|loaded| loaded.ca != ca && loaded.seen < seen)
        {
            current.loaded = None;
        }
    }

    /// Looks at the CA file with `read`, and the look's order, from 1:
    /// one look at a time, so of two looks the later-numbered read the
    /// file last. Never a fetch inside: only the file's bounded read.
    fn look<T>(&self, read: impl FnOnce() -> T) -> (T, u64) {
        let mut looks = self.looks.lock().unwrap_or_else(PoisonError::into_inner);
        let found = read();
        *looks = looks.saturating_add(1);
        (found, *looks)
    }

    /// The order of a load starting now, from 1.
    fn start(&self) -> u64 {
        self.loads.fetch_add(1, Ordering::SeqCst).saturating_add(1)
    }

    /// Loads the keys from their file, read through `files`; on failure
    /// the current ones stay.
    fn load_file(&self, path: &Path, files: &mut WatchedFiles) -> Result<usize, String> {
        let started = self.start();
        let bytes = files
            .read(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        self.take(&bytes, started, None, 0)
    }

    /// Loads the keys from their source; on failure the current ones stay
    /// (a URL's, only if verified with the CA as it is now: see
    /// [`IssuerKeys::failed`]).
    async fn load(&self) -> Result<usize, String> {
        match &self.source {
            JwksSource::File(path) => self.load_file(path, &mut WatchedFiles::default()),
            JwksSource::Url { url, ca } => {
                let started = self.start();
                let pem = ca
                    .as_deref()
                    .map(|path| {
                        read_regular_within_limit(path)
                            .map(|pem| (path, pem))
                            .map_err(|e| format!("reading {}: {e}", path.display()))
                    })
                    .transpose();
                // The CA the keys would be verified with now: `None` if
                // it can't be read.
                let ca_now = match &pem {
                    Ok(pem) => Some(pem.as_ref().map(|(_, pem)| digest(pem))),
                    Err(_) => None,
                };
                let fetched = match &pem {
                    Ok(pem) => {
                        fetch(url, pem.as_ref().map(|(path, pem)| (*path, pem.as_slice()))).await
                    }
                    Err(error) => Err(error.clone()),
                };
                // The CA as it is after the fetch, whatever the fetch did:
                // keys are published only under the CA the config names
                // now (one swapped in and back out during the fetch
                // verified it, not this), and a failure keeps only keys
                // that one verified.
                let (ca_after, seen) = self.look(|| match ca {
                    Some(path) => read_regular_within_limit(path)
                        .ok()
                        .map(|pem| Some(digest(&pem))),
                    None => Some(None),
                });
                let result = fetched.and_then(|bytes| {
                    if ca_after != ca_now {
                        return Err("the CA file changed during the fetch".to_owned());
                    }
                    self.take(&bytes, started, ca_now.flatten(), seen)
                });
                if result.is_err() {
                    self.failed(started, ca_after);
                }
                result
            }
        }
    }

    /// A URL load that started `started` failed, having read the CA
    /// `ca_now` after it (`None`: it couldn't). The keys stay only if that CA
    /// verified them, else they're dropped; and a load that started before
    /// it publishes after it only keys that CA verified (one may have used
    /// another CA; one under the same CA, a key removed say, still lands).
    /// One decision under the lock, so a newer load's keys are never judged
    /// by an older look.
    fn failed(&self, started: u64, ca_now: Option<Option<[u8; 32]>>) {
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        // A failure that started before the latest one changes nothing: that
        // one judged the keys by a newer look.
        let latest = current.failed.is_none_or(|(failed, _)| failed < started);
        if current.started < started && latest {
            let verified = |loaded: &Loaded| Some(loaded.ca) == ca_now;
            current.loaded = current.loaded.take().filter(verified);
            current.failed = Some((started, ca_now));
        }
    }

    /// Publishes the keys in `bytes`, a load's that started `started`,
    /// verified with the CA `ca`, found still in place at look `seen`.
    fn take(
        &self,
        bytes: &[u8],
        started: u64,
        ca: Option<[u8; 32]>,
        seen: u64,
    ) -> Result<usize, String> {
        let jwks = Jwks::parse(bytes).map_err(|e| e.to_string())?;
        let keys = jwks.len();
        self.publish(
            started,
            Some(Loaded {
                jwks: Arc::new(jwks),
                ca,
                seen,
            }),
        );
        Ok(keys)
    }

    /// For a URL source: loads again unless a token's refetch started
    /// within [`MIN_REFETCH`]. Whether it tried, failed or not: either way
    /// the keys may have changed (a failure can drop them). Only a token's
    /// refetch starts the wait over, never a reload's load (at a file's
    /// edit, say), which, failed or found, mustn't put off a token naming a
    /// key the issuer published since.
    async fn refetch(&self) -> bool {
        if !matches!(self.source, JwksSource::Url { .. }) {
            return false;
        }
        {
            // Looked at and started over in one step: two tokens at once
            // make one fetch.
            let mut fetched = self.fetched.lock().unwrap_or_else(PoisonError::into_inner);
            if fetched.is_some_and(|at| at.elapsed() < MIN_REFETCH) {
                return false;
            }
            *fetched = Some(Instant::now());
        }
        if let Err(error) = self.load().await {
            tracing::warn!(error, "fetching a token issuer's keys failed");
        }
        true
    }
}

/// The config in force, with each issuer's keys (same order).
struct State {
    identity: Identity,
    keys: Vec<Arc<IssuerKeys>>,
}

/// An `[identity]` [`Exchange::prepare`]d: `None`, the section removed.
pub struct Prepared(Option<(Identity, PreparedKeys)>);

impl Prepared {
    fn identity(&self) -> Option<&Identity> {
        self.0.as_ref().map(|(identity, _)| identity)
    }

    /// What it admits of the certificates already issued, to put in force
    /// with the `[[policy]]` ([`Gate::reload_policy_with`]) before
    /// [`Exchange::apply`].
    pub fn admitted(&self) -> Arc<Admitted> {
        admitted(self.identity())
    }
}

/// See the module docs.
pub struct Exchange {
    seal: Arc<Seal>,
    gate: Arc<Gate>,
    trust: Arc<Trust>,
    state: RwLock<Arc<State>>,
}

/// A certificate handed out.
#[derive(Clone, Debug)]
pub struct Issued {
    pub certificate: Vec<u8>,
    pub identity: String,
    pub not_after: Timestamp,
}

/// Every issuer's keys (`all`, in order), and the URL issuers' caches kept
/// over a reload with the CA each was checked against and the look that
/// read it (`kept`).
struct PreparedKeys {
    all: Vec<Arc<IssuerKeys>>,
    kept: Vec<(Arc<IssuerKeys>, Option<[u8; 32]>, u64)>,
}

impl PreparedKeys {
    /// Every issuer's keys, put in force: a kept cache keeps its keys only
    /// if they're still the checked CA's (a load under another may have
    /// published into it since the check).
    fn confirmed(self) -> Vec<Arc<IssuerKeys>> {
        for (keys, ca, seen) in &self.kept {
            keys.keep_only(*ca, *seen);
        }
        self.all
    }
}

/// Every issuer's keys, without waiting on the network: each file's
/// loaded, read through `files` (one that doesn't load is an error: the
/// config points at it); each URL's the cache `previous` had for it, with
/// the keys fetched from it before, if it's the same issuer, unchanged,
/// verified with the same CA (a reload while the issuer is down
/// mustn't refuse its tokens until the next fetch succeeds), else a new
/// one, empty until [`fetch_urls`].
fn prepare_keys(
    identity: &Identity,
    previous: Option<&State>,
    files: &mut WatchedFiles,
) -> Result<PreparedKeys, String> {
    let mut all = Vec::with_capacity(identity.issuers.len());
    let mut kept = Vec::new();
    for issuer in &identity.issuers {
        let keys = Arc::new(IssuerKeys::new(issuer.jwks.clone()));
        match &issuer.jwks {
            JwksSource::File(path) => {
                let count = keys
                    .load_file(path, files)
                    .map_err(|error| format!("identity.issuer {:?}: {error}", issuer.name))?;
                tracing::info!(
                    issuer = issuer.name,
                    keys = count,
                    "token issuer's keys loaded"
                );
            }
            JwksSource::Url { ca, .. } => {
                if let Some((keys, ca, seen)) =
                    previous.and_then(|state| keys_to_keep(state, issuer, ca.as_deref()))
                {
                    all.push(Arc::clone(&keys));
                    kept.push((keys, ca, seen));
                    continue;
                }
            }
        }
        all.push(keys);
    }
    Ok(PreparedKeys { all, kept })
}

/// Fetches the URL issuers' keys into `keys` (`identity`'s, in order); one
/// that fails keeps what [`prepare_keys`] started it with.
async fn fetch_urls(identity: &Identity, keys: &[Arc<IssuerKeys>]) {
    for (issuer, keys) in identity.issuers.iter().zip(keys) {
        if !matches!(keys.source, JwksSource::Url { .. }) {
            continue;
        }
        match keys.load().await {
            Ok(count) => tracing::info!(
                issuer = issuer.name,
                keys = count,
                "token issuer's keys loaded"
            ),
            Err(error) if keys.current().is_some() => tracing::warn!(
                issuer = issuer.name,
                error,
                "fetching the token issuer's keys failed: keeping the ones fetched before"
            ),
            Err(error) => tracing::warn!(
                issuer = issuer.name,
                error,
                "fetching the token issuer's keys failed: its tokens are refused until a fetch succeeds"
            ),
        }
    }
}

/// The cache `state` holds for `issuer`, to keep over a reload: its own
/// (never another issuer's at the same URL, which may have none), with
/// keys verified with the CA as it is now, only if the issuer is unchanged (its `iss` and source, and
/// what its tokens may buy: keys the platform just removed mustn't get a
/// certificate under a new mapping or audience before the fetch), and the
/// CA file's content is what they were fetched with; with the digest of
/// that content and the look that read it.
fn keys_to_keep(
    state: &State,
    issuer: &Issuer,
    ca: Option<&Path>,
) -> Option<(Arc<IssuerKeys>, Option<[u8; 32]>, u64)> {
    let (_, keys) = state
        .identity
        .issuers
        .iter()
        .zip(&state.keys)
        .find(|(before, _)| *before == issuer)?;
    let (ca_now, seen) = keys.look(|| match ca {
        Some(path) => read_regular_within_limit(path)
            .ok()
            .map(|pem| Some(digest(&pem))),
        None => Some(None),
    });
    let ca_now = ca_now?;
    match keys.loaded() {
        // Keys verified with another CA only if a look after this one
        // found it in place: then the CA, as [`IssuerKeys::keep_only`] has it.
        Some(loaded) => {
            (loaded.ca == ca_now || loaded.seen > seen).then(|| (Arc::clone(keys), ca_now, seen))
        }
        // None yet: nothing to keep, so a new cache, filled by the
        // reload's own fetch under the CA as it is then. A first fetch
        // still running lands in the old one: its CA file may be replaced
        // after its last look and this one, and nothing it verified may
        // come into the reload's cache.
        None => None,
    }
}

impl Exchange {
    pub async fn new(seal: Arc<Seal>, gate: Arc<Gate>, identity: Identity) -> Result<Self, String> {
        Self::new_watched(seal, gate, identity, &mut WatchedFiles::default()).await
    }

    /// [`Exchange::new`], its JWKS files read through `files`.
    pub async fn new_watched(
        seal: Arc<Seal>,
        gate: Arc<Gate>,
        identity: Identity,
        files: &mut WatchedFiles,
    ) -> Result<Self, String> {
        let keys = prepare_keys(&identity, None, files)?.all;
        fetch_urls(&identity, &keys).await;
        let trust = Arc::new(Trust::new(Arc::clone(&seal), gate.in_force(), &identity));
        Ok(Self {
            seal,
            gate,
            trust,
            state: RwLock::new(Arc::new(State { identity, keys })),
        })
    }

    /// What the TLS layer trusts of what this issues.
    pub fn trust(&self) -> Arc<Trust> {
        Arc::clone(&self.trust)
    }

    /// Takes a reloaded `[identity]` (SIGHUP). Its listener and lifetime
    /// stay as they were started; issuers, mappings, cutoffs and keys
    /// change. On an error the current ones stay. `None`: the section is
    /// gone, so nothing is exchanged and nothing issued is admitted.
    pub async fn reload(&self, identity: Option<Identity>) -> Result<(), String> {
        self.reload_watched(identity, &mut WatchedFiles::default())
            .await
    }

    /// [`Exchange::reload`], its JWKS files read through `files`.
    pub async fn reload_watched(
        &self,
        identity: Option<Identity>,
        files: &mut WatchedFiles,
    ) -> Result<(), String> {
        let prepared = self.prepare(identity, files)?;
        self.trust.reload(prepared.identity());
        self.apply(prepared);
        self.fetch_keys().await;
        Ok(())
    }

    /// A reloaded `[identity]` checked and its files' keys loaded, ready to
    /// [`apply`](Exchange::apply) with nothing left that can fail, so a
    /// reload can put it in force together with the `[[policy]]` or not at
    /// all. A URL issuer's keys come after, with
    /// [`fetch_keys`](Exchange::fetch_keys).
    pub fn prepare(
        &self,
        identity: Option<Identity>,
        files: &mut WatchedFiles,
    ) -> Result<Prepared, String> {
        let Some(identity) = identity else {
            return Ok(Prepared(None));
        };
        let keys = prepare_keys(&identity, Some(&self.state()), files)?;
        Ok(Prepared(Some((identity, keys))))
    }

    /// The `[identity]` in force (its issuers emptied if the section was
    /// removed).
    pub fn identity_in_force(&self) -> Identity {
        self.state().identity.clone()
    }

    /// Reads the JWKS files of the issuers in force again (through
    /// `files`), each issuer's keys replaced in place, kept if its file
    /// doesn't load; the URL issuers' caches, fetches in flight included,
    /// as they are. For a reload whose own `[identity]` didn't go in: a
    /// rotation in a file in force still lands. Each failure, by issuer.
    pub fn reread_files(&self, files: &mut WatchedFiles) -> Vec<String> {
        let state = self.state();
        let mut failed = Vec::new();
        for (issuer, keys) in state.identity.issuers.iter().zip(&state.keys) {
            if let JwksSource::File(path) = &keys.source
                && let Err(error) = keys.load_file(path, files)
            {
                failed.push(format!("identity.issuer {:?}: {error}", issuer.name));
            }
        }
        failed
    }

    /// Puts a prepared `[identity]` in force for the exchange: issuers,
    /// mappings, keys. What it admits of certificates already issued goes
    /// in with the `[[policy]]`, before this ([`Prepared::admitted`]).
    pub fn apply(&self, prepared: Prepared) {
        let current = self.state();
        let Some((mut identity, keys)) = prepared.0 else {
            let mut emptied = current.identity.clone();
            emptied.issuers.clear();
            emptied.revoked.clear();
            *self.state.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(State {
                identity: emptied,
                keys: Vec::new(),
            });
            return;
        };
        identity.listen_addr = current.identity.listen_addr;
        identity.lifetime = current.identity.lifetime;
        let keys = keys.confirmed();
        *self.state.write().unwrap_or_else(PoisonError::into_inner) =
            Arc::new(State { identity, keys });
    }

    /// Fetches the URL issuers' keys of the `[identity]` in force, after an
    /// [`apply`](Exchange::apply).
    pub async fn fetch_keys(&self) {
        let state = self.state();
        fetch_urls(&state.identity, &state.keys).await;
    }

    fn state(&self) -> Arc<State> {
        Arc::clone(&self.state.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Fetches every URL issuer's keys again (on a timer, from `main`).
    pub async fn refresh(&self) {
        let state = self.state();
        for (issuer, keys) in state.identity.issuers.iter().zip(&state.keys) {
            if matches!(keys.source, JwksSource::Url { .. })
                && let Err(error) = keys.load().await
            {
                tracing::warn!(
                    issuer = issuer.name,
                    error,
                    "refreshing a token issuer's keys failed"
                );
            }
        }
    }

    /// The exchange: `token` and `csr` (DER) in, a certificate out, with
    /// every outcome recorded (a refusal per peer at a bounded rate).
    pub async fn exchange(
        &self,
        peer: Option<SocketAddr>,
        token: &str,
        csr: &[u8],
    ) -> Result<Issued, ExchangeError> {
        let state = self.state();
        let result = self.exchange_with(&state, peer, token, csr).await;
        let (issuer, outcome) = match &result {
            Ok((issuer, _)) => (issuer.clone(), "issued"),
            Err((issuer, e)) => {
                // Unaudited: the log is what failed; rate limited: an
                // episode is recorded instead.
                if !matches!(e, ExchangeError::Unaudited | ExchangeError::RateLimited(_)) {
                    self.gate
                        .exchange_refused(peer, issuer.as_deref(), &e.to_string());
                }
                let outcome = match e {
                    ExchangeError::KeysUnavailable
                    | ExchangeError::Sealed
                    | ExchangeError::NoIssuingKey
                    | ExchangeError::Unaudited
                    | ExchangeError::Issue(_) => "unavailable",
                    ExchangeError::RateLimited(_) => "rate_limited",
                    _ => "refused",
                };
                (
                    issuer.clone().unwrap_or_else(|| "unknown".to_owned()),
                    outcome,
                )
            }
        };
        metrics().exchange(&issuer, outcome);
        result.map(|(_, issued)| issued).map_err(|(_, e)| e)
    }

    /// The exchange; the error carries the issuer's name once known.
    async fn exchange_with(
        &self,
        state: &State,
        peer: Option<SocketAddr>,
        token: &str,
        csr: &[u8],
    ) -> Result<(String, Issued), (Option<String>, ExchangeError)> {
        let now = Timestamp::now();
        let verified = verify_refetching(state, token, now.as_second()).await?;
        let issuer = &state.identity.issuers[verified.issuer];
        let name = Some(issuer.name.clone());
        let mapped = mapping::map(&issuer.mappings, &verified.claims)
            .map_err(|e| (name.clone(), ExchangeError::Map(e)))?;
        // A cutoff refuses the certificates issued before it, which a
        // workload's next exchange replaces. A person's certificate outlives
        // the token, so a token from before the cutoff (the groups they had
        // then) mustn't buy a new one: theirs is refused by its `iat`.
        if issuer.login {
            let cut = |cutoff: i64| verified.issued < cutoff;
            let identity_cut = state
                .identity
                .revoked
                .iter()
                .any(|(revoked, cutoff)| *revoked == mapped.identity && cut(*cutoff));
            if identity_cut || issuer.not_before.is_some_and(cut) {
                return Err((name, ExchangeError::Cutoff));
            }
        }
        self.gate
            .exchange_admitted(
                mapped.identity.as_str(),
                crate::ratelimit::exchanges(issuer.exchange_burst),
            )
            .map_err(|refused| (name.clone(), ExchangeError::RateLimited(refused)))?;
        let keyring = self
            .seal
            .keyring()
            .map_err(|_| (name.clone(), ExchangeError::Sealed))?;
        let ca = keyring
            .issuing()
            .active
            .clone()
            .ok_or((name.clone(), ExchangeError::NoIssuingKey))?;
        let lifetime = jiff::SignedDuration::try_from(issuer.lifetime(state.identity.lifetime))
            .unwrap_or(jiff::SignedDuration::from_hours(1));
        let expires = Timestamp::from_second(verified.expires)
            .map_err(|_| (name.clone(), ExchangeError::Token(TokenError::Expired)))?;
        // A workload's certificate never outlives its token; a person's
        // (a `login` issuer's) does: an ID token lives minutes, a working
        // session hours. The token was valid just now (`verify`), and the
        // revocations below apply to it as to any other.
        let lived = now.checked_add(lifetime).unwrap_or(Timestamp::MAX);
        let not_after = if issuer.login {
            lived
        } else {
            lived.min(expires)
        };
        if not_after <= now {
            return Err((name, ExchangeError::Token(TokenError::Expired)));
        }
        let issued = ca
            .issue(csr, &mapped.identity, now, not_after)
            .map_err(|e| match e {
                CaError::Csr(_) | CaError::KeyType(_) => (name.clone(), ExchangeError::Csr(e)),
                e => (name.clone(), ExchangeError::Issue(e)),
            })?;
        self.gate
            .exchanged(&Exchanged {
                peer,
                issuer: &issuer.name,
                identity: mapped.identity.as_str(),
                claims: &mapped.claims,
                serial: &issued.serial,
                not_after,
            })
            .await
            .map_err(|_| (name.clone(), ExchangeError::Unaudited))?;
        tracing::info!(
            issuer = issuer.name,
            identity = %mapped.identity,
            serial = issued.serial,
            "workload certificate issued"
        );
        Ok((
            issuer.name.clone(),
            Issued {
                certificate: issued.certificate,
                identity: mapped.identity.to_string(),
                not_after,
            },
        ))
    }
}

/// Verifies `token` against the issuers' keys, fetching its issuer's again
/// for a key they lack; the error with the issuer's name once known.
async fn verify_refetching(
    state: &State,
    token: &str,
    now: i64,
) -> Result<token::Verified, (Option<String>, ExchangeError)> {
    // Judged by the keys the verification used (`without_keys`, from
    // its snapshot), never as they are after: keys landing in between
    // mustn't turn "not fetched yet" into the token's refusal.
    let (verified, without_keys) = match verify(state, token, now) {
        (Err(TokenError::UnknownKey { issuer }), without_keys) => {
            // Its issuer may have rotated its keys: fetch that one's
            // once more (at most every MIN_REFETCH), then try again,
            // judged by what the fetch left (a failed one may have
            // dropped them: not the token's fault).
            let refetched = match state.keys.get(issuer) {
                Some(keys) => keys.refetch().await,
                None => false,
            };
            if refetched {
                verify(state, token, now)
            } else {
                (Err(TokenError::UnknownKey { issuer }), without_keys)
            }
        }
        other => other,
    };
    verified.map_err(|e| match e {
        // Its issuer had no keys yet (a URL not fetched): not the
        // token's fault, and worth trying again.
        TokenError::UnknownKey { issuer } if without_keys.get(issuer) == Some(&true) => {
            let name = state.identity.issuers.get(issuer).map(|i| i.name.clone());
            (name, ExchangeError::KeysUnavailable)
        }
        e => (None, ExchangeError::Token(e)),
    })
}

/// Verifies `token` against each issuer's keys as they are now; with
/// which issuers had none.
fn verify(
    state: &State,
    token: &str,
    now: i64,
) -> (Result<token::Verified, TokenError>, Vec<bool>) {
    let loaded: Vec<Option<Arc<Jwks>>> = state.keys.iter().map(|k| k.current()).collect();
    // An issuer whose keys aren't loaded takes part with none: its
    // tokens find no key.
    let empty = Jwks::default();
    let issuers: Vec<Checked<'_>> = state
        .identity
        .issuers
        .iter()
        .zip(&loaded)
        .map(|(issuer, keys)| Checked {
            iss: &issuer.iss,
            audience: &issuer.audience,
            max_age: issuer.max_token_age,
            keys: keys.as_deref().unwrap_or(&empty),
        })
        .collect();
    let without_keys = loaded.iter().map(Option::is_none).collect();
    (token::verify(token, &issuers, now), without_keys)
}

/// Fetches a JWKS over https, verified with `ca` (PEM) or the public web
/// PKI roots, within [`FETCH_TIMEOUT`] and [`MAX_JWKS_BYTES`].
async fn fetch(url: &str, ca: Option<(&Path, &[u8])>) -> Result<Vec<u8>, String> {
    tokio::time::timeout(FETCH_TIMEOUT, fetch_unbounded(url, ca))
        .await
        .map_err(|_| format!("{url}: no answer within {} s", FETCH_TIMEOUT.as_secs()))?
}

async fn fetch_unbounded(url: &str, ca: Option<(&Path, &[u8])>) -> Result<Vec<u8>, String> {
    let uri: hyper::Uri = url.parse().map_err(|e| format!("{url}: {e}"))?;
    if uri.scheme_str() != Some("https") {
        return Err(format!("{url}: not https"));
    }
    let host = uri
        .host()
        .ok_or_else(|| format!("{url}: no host"))?
        .to_owned();
    let port = uri.port_u16().unwrap_or(443);
    let mut roots = RootCertStore::empty();
    match ca {
        Some((ca, pem)) => {
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert.map_err(|e| format!("{}: {e}", ca.display()))?;
                roots
                    .add(cert)
                    .map_err(|e| format!("{}: {e}", ca.display()))?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    let name = ServerName::try_from(host.clone()).map_err(|e| format!("{url}: {e}"))?;
    let stream = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    tokio::spawn(connection);
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let request = hyper::Request::get(path)
        .header(hyper::header::HOST, host)
        .header(hyper::header::ACCEPT, "application/json")
        .body(Empty::<Bytes>::new())
        .map_err(|e| format!("{url}: {e}"))?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    if response.status() != hyper::StatusCode::OK {
        return Err(format!("{url}: HTTP {}", response.status()));
    }
    let body = Limited::new(response.into_body(), MAX_JWKS_BYTES)
        .collect()
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    Ok(body.to_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use ferritor_testkit::jwt::TokenIssuer;

    use super::*;
    use crate::identity::{DEFAULT_LIFETIME, DEFAULT_MAX_TOKEN_AGE, Issuer};

    fn identity(jwks: JwksSource) -> Identity {
        issuers(&[("k8s", jwks)])
    }

    fn issuers(issuers: &[(&str, JwksSource)]) -> Identity {
        Identity {
            listen_addr: "127.0.0.1:7071".parse().unwrap(),
            lifetime: DEFAULT_LIFETIME,
            issuers: issuers
                .iter()
                .map(|(name, jwks)| Issuer {
                    name: (*name).to_owned(),
                    iss: "https://k8s.example".to_owned(),
                    audience: "ferritor".to_owned(),
                    max_token_age: DEFAULT_MAX_TOKEN_AGE,
                    exchange_burst: NonZeroU32::new(10).unwrap(),
                    login: false,
                    lifetime: None,
                    jwks: jwks.clone(),
                    mappings: Vec::new(),
                    not_before: None,
                })
                .collect(),
            revoked: Vec::new(),
        }
    }

    /// A JWKS file is watched as the load read it, and a reload that
    /// can't load it keeps the keys in force but still says what it read.
    #[test]
    fn a_jwks_file_is_watched_as_it_was_read() {
        let issuing = TokenIssuer::new(&std::env::temp_dir()).unwrap();
        let source = JwksSource::File(issuing.jwks.clone());
        let mut read = WatchedFiles::default();
        prepare_keys(&identity(source.clone()), None, &mut read).unwrap();
        assert_eq!(read.again(), read);
        let keys = std::fs::read(&issuing.jwks).unwrap();
        std::fs::write(&issuing.jwks, b"not json").unwrap();
        assert_ne!(read.again(), read);

        let mut broken = WatchedFiles::default();
        assert!(prepare_keys(&identity(source), None, &mut broken).is_err());
        assert_eq!(
            broken.again(),
            broken,
            "what it read: no reload every check"
        );
        std::fs::write(&issuing.jwks, keys).unwrap();
        assert_ne!(broken.again(), broken);
        assert_eq!(read.again(), read);
        std::fs::remove_file(&issuing.jwks).unwrap();
    }

    fn loaded(jwks: &Arc<Jwks>, ca: &[u8]) -> Option<Loaded> {
        Some(Loaded {
            jwks: Arc::clone(jwks),
            ca: Some(digest(ca)),
            seen: 0,
        })
    }

    /// A reload while a URL issuer is down keeps the keys fetched from it
    /// before, so its tokens aren't refused until the next fetch succeeds:
    /// its cache, so a refresh landing meanwhile lands for the reload too;
    /// only the same issuer's, at the same source, verified with the same
    /// CA. A first load has nothing to keep.
    #[tokio::test]
    async fn a_reload_keeps_a_url_issuers_keys_its_fetch_cant_get() {
        let issuing = TokenIssuer::new(&std::env::temp_dir()).unwrap();
        let fetched = Arc::new(Jwks::parse(&std::fs::read(&issuing.jwks).unwrap()).unwrap());
        let ca = issuing.jwks.with_extension("ca.pem");
        std::fs::write(&ca, "ca 1").unwrap();
        // Nothing listens there: every fetch fails.
        let down = JwksSource::Url {
            url: "https://127.0.0.1:1/jwks".to_owned(),
            ca: Some(ca.clone()),
        };
        let held = Arc::new(IssuerKeys::new(down.clone()));
        held.publish(1, loaded(&fetched, b"ca 1"));
        let before = State {
            identity: identity(down.clone()),
            keys: vec![Arc::clone(&held)],
        };
        let reload = |identity: Identity| {
            let before = &before;
            async move {
                let keys = prepare_keys(&identity, Some(before), &mut WatchedFiles::default())
                    .unwrap()
                    .confirmed();
                fetch_urls(&identity, &keys).await;
                keys
            }
        };

        let reloaded = reload(identity(down.clone())).await;
        assert!(Arc::ptr_eq(&reloaded[0], &held), "its own cache");
        assert!(Arc::ptr_eq(&held.current().unwrap(), &fetched));

        // Another source, or another `iss`: nothing kept.
        let elsewhere = JwksSource::Url {
            url: "https://127.0.0.1:1/other".to_owned(),
            ca: Some(ca.clone()),
        };
        assert!(reload(identity(elsewhere)).await[0].current().is_none());
        let mut renamed = identity(down.clone());
        renamed.issuers[0].iss = "https://elsewhere.example".to_owned();
        assert!(reload(renamed).await[0].current().is_none());
        // What its tokens may buy changed: not kept either, so a key just
        // removed never gets a certificate under the new rules.
        let mut audience = identity(down.clone());
        audience.issuers[0].audience = "elsewhere".to_owned();
        assert!(reload(audience).await[0].current().is_none());
        let mut mapped = identity(down.clone());
        mapped.issuers[0].mappings = vec![crate::identity::mapping::Mapping {
            template: crate::identity::mapping::Template::parse("k8s/{sub}", "k8s").unwrap(),
            require: Vec::new(),
        }];
        assert!(reload(mapped).await[0].current().is_none());

        // Another CA: not kept, and a fetch under it drops what the old
        // one's verified, whoever holds the cache.
        std::fs::write(&ca, "ca 2").unwrap();
        assert!(reload(identity(down.clone())).await[0].current().is_none());
        assert!(held.current().is_some());
        assert!(held.load().await.is_err(), "a refresh, say");
        assert!(held.current().is_none());
        std::fs::write(&ca, "ca 1").unwrap();
        held.publish(held.start(), loaded(&fetched, b"ca 1"));
        assert!(reload(identity(down.clone())).await[0].current().is_some());
        // Keys a fetch verified with a CA it read after the reload's look
        // (the file replaced in between): kept, that CA being the later.
        let later = Arc::new(IssuerKeys::new(down.clone()));
        later.publish(
            later.start(),
            Some(Loaded {
                jwks: Arc::clone(&fetched),
                ca: Some(digest(b"ca 3")),
                seen: u64::MAX,
            }),
        );
        let after = State {
            identity: identity(down.clone()),
            keys: vec![Arc::clone(&later)],
        };
        let kept = prepare_keys(
            &identity(down.clone()),
            Some(&after),
            &mut WatchedFiles::default(),
        )
        .unwrap()
        .confirmed();
        assert!(Arc::ptr_eq(&kept[0], &later), "its own cache");
        assert!(Arc::ptr_eq(&kept[0].current().unwrap(), &fetched));

        // A load under another CA publishing into the kept cache between
        // the reload's check and its apply: not put in force as the
        // checked CA's.
        let prepared = prepare_keys(
            &identity(down.clone()),
            Some(&before),
            &mut WatchedFiles::default(),
        )
        .unwrap();
        held.publish(held.start(), loaded(&fetched, b"ca 2"));
        let applied = prepared.confirmed();
        assert!(Arc::ptr_eq(&applied[0], &held));
        assert!(held.current().is_none());
        held.publish(held.start(), loaded(&fetched, b"ca 1"));

        let first = identity(down.clone());
        let first = prepare_keys(&first, None, &mut WatchedFiles::default())
            .unwrap()
            .all;
        assert!(first[0].current().is_none());

        // Two issuers at one URL, the first with nothing fetched yet: each
        // keeps its own, the second never gets the first's empty cache.
        let both = issuers(&[("a", down.clone()), ("b", down.clone())]);
        let before = State {
            identity: both.clone(),
            keys: vec![Arc::new(IssuerKeys::new(down.clone())), Arc::clone(&held)],
        };
        let reloaded = prepare_keys(&both, Some(&before), &mut WatchedFiles::default())
            .unwrap()
            .confirmed();
        fetch_urls(&both, &reloaded).await;
        assert!(reloaded[0].current().is_none());
        assert!(Arc::ptr_eq(&reloaded[1], &held));
        std::fs::remove_file(&ca).unwrap();
        std::fs::remove_file(&issuing.jwks).unwrap();
    }

    /// A URL load whose fetch fails judges the keys by the CA as it is
    /// after the fetch: one replaced meanwhile drops what the old one
    /// verified.
    #[tokio::test]
    async fn a_failed_fetch_judges_the_keys_by_the_ca_after_it() {
        let issuing = TokenIssuer::new(&std::env::temp_dir()).unwrap();
        let fetched = Arc::new(Jwks::parse(&std::fs::read(&issuing.jwks).unwrap()).unwrap());
        let ca = issuing.jwks.with_extension("ca.pem");
        std::fs::write(&ca, "ca 1").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = JwksSource::Url {
            url: format!("https://{}/jwks", listener.local_addr().unwrap()),
            ca: Some(ca.clone()),
        };
        let held = Arc::new(IssuerKeys::new(source));
        held.publish(held.start(), loaded(&fetched, b"ca 1"));
        let load = tokio::spawn({
            let held = Arc::clone(&held);
            async move { held.load().await }
        });
        // The fetch is under way: the CA is replaced, then the fetch fails.
        let (connection, _) = listener.accept().await.unwrap();
        std::fs::write(&ca, "ca 2").unwrap();
        drop(connection);
        assert!(load.await.unwrap().is_err());
        assert!(held.current().is_none());
        std::fs::remove_file(&ca).unwrap();
        std::fs::remove_file(&issuing.jwks).unwrap();
    }

    /// A token whose key its issuer's keys lack, after a refetch that
    /// failed and dropped them (the CA replaced): not the token's fault,
    /// `KeysUnavailable` the first time too. Kept, the token's own.
    #[tokio::test]
    async fn a_refetch_that_drops_the_keys_is_no_fault_of_the_token() {
        let issuing = TokenIssuer::new(&std::env::temp_dir()).unwrap();
        let ca = issuing.jwks.with_extension("ca.pem");
        std::fs::write(&ca, "ca 1").unwrap();
        // Nothing listens there: every fetch fails.
        let source = JwksSource::Url {
            url: "https://127.0.0.1:1/jwks".to_owned(),
            ca: Some(ca.clone()),
        };
        let mut config = identity(source.clone());
        config.issuers[0].iss = ferritor_testkit::jwt::ISS.to_owned();
        let keys = Arc::new(IssuerKeys::new(source));
        let state = State {
            identity: config,
            keys: vec![Arc::clone(&keys)],
        };
        let token = issuing.token(&serde_json::json!({"sub": "x"})).unwrap();
        let now = Timestamp::now().as_second();
        // Keys without the token's, the last fetch long enough ago.
        let none_of_its = |keys: &IssuerKeys| {
            keys.publish(keys.start(), loaded(&Arc::new(Jwks::default()), b"ca 1"));
            *keys.fetched.lock().unwrap() = None;
        };

        none_of_its(&keys);
        std::fs::write(&ca, "ca 2").unwrap();
        let (_, refused) = verify_refetching(&state, &token, now).await.unwrap_err();
        assert!(matches!(refused, ExchangeError::KeysUnavailable));
        assert!(keys.current().is_none());

        std::fs::write(&ca, "ca 1").unwrap();
        none_of_its(&keys);
        let (_, refused) = verify_refetching(&state, &token, now).await.unwrap_err();
        assert!(matches!(
            refused,
            ExchangeError::Token(TokenError::UnknownKey { .. })
        ));
        std::fs::remove_file(&ca).unwrap();
        std::fs::remove_file(&issuing.jwks).unwrap();
    }

    /// The refetch's wait starts at a token's refetch and at a load that
    /// found keys, never at another load that failed (a reload's), which
    /// mustn't put off a token's refetch once the issuer is back.
    #[tokio::test]
    async fn only_a_tokens_refetch_puts_off_the_next() {
        // Nothing listens there: every fetch fails.
        let keys = IssuerKeys::new(JwksSource::Url {
            url: "https://127.0.0.1:1/jwks".to_owned(),
            ca: None,
        });
        assert!(keys.load().await.is_err());
        assert!(keys.fetched.lock().unwrap().is_none(), "a failed load");
        assert!(keys.refetch().await, "tried");
        assert!(!keys.refetch().await, "within MIN_REFETCH of the last try");

        let issuing = TokenIssuer::new(&std::env::temp_dir()).unwrap();
        let found = IssuerKeys::new(JwksSource::File(issuing.jwks.clone()));
        found
            .load_file(&issuing.jwks, &mut WatchedFiles::default())
            .unwrap();
        assert!(found.fetched.lock().unwrap().is_none(), "keys found");
        std::fs::remove_file(&issuing.jwks).unwrap();
    }

    /// A load that started before another never replaces what it published,
    /// its keys or their removal.
    #[test]
    fn a_slow_load_never_replaces_a_newer_ones_keys() {
        let keys = IssuerKeys::new(JwksSource::File("unused".into()));
        let newer = Arc::new(Jwks::default());
        keys.publish(2, loaded(&newer, b""));
        keys.publish(1, loaded(&Arc::new(Jwks::default()), b""));
        assert!(Arc::ptr_eq(&keys.current().unwrap(), &newer));
        keys.publish(1, None);
        assert!(keys.current().is_some());
        keys.publish(3, None);
        assert!(keys.current().is_none());
        keys.publish(2, loaded(&newer, b""));
        assert!(keys.current().is_none());
    }

    /// A failed URL load keeps keys only the CA it read verified, and drops
    /// anything else; a load that started before it publishes after it
    /// only keys that CA verified (a key removal under the same CA still
    /// lands), an empty cache's included. Judged under the lock, against
    /// whatever is published then.
    #[test]
    fn a_failed_load_keeps_only_keys_its_ca_verified() {
        let keys = IssuerKeys::new(JwksSource::File("unused".into()));
        let jwks = Arc::new(Jwks::default());
        let ca = |text: &[u8]| Some(Some(digest(text)));
        keys.publish(1, loaded(&jwks, b"a"));

        // The same CA: kept. An older load under another CA shut out (it
        // may have read it before a change); under the same, it lands.
        keys.failed(3, ca(b"a"));
        assert!(Arc::ptr_eq(&keys.current().unwrap(), &jwks));
        keys.publish(2, loaded(&Arc::new(Jwks::default()), b"b"));
        assert!(Arc::ptr_eq(&keys.current().unwrap(), &jwks));
        let removed = Arc::new(Jwks::default());
        keys.publish(2, loaded(&removed, b"a"));
        assert!(Arc::ptr_eq(&keys.current().unwrap(), &removed));

        // Another CA, or none readable: dropped, and older loads under
        // any other shut out.
        keys.failed(5, ca(b"b"));
        assert!(keys.current().is_none());
        keys.publish(4, loaded(&jwks, b"a"));
        assert!(keys.current().is_none());
        keys.failed(7, None);
        keys.publish(6, loaded(&jwks, b"b"));
        assert!(keys.current().is_none(), "recorded on an empty cache too");

        // A newer load's keys, published first, judged as they are.
        keys.publish(8, loaded(&jwks, b"b"));
        keys.failed(9, ca(b"b"));
        assert!(keys.current().is_some());
        // An older failure changes nothing.
        keys.failed(2, None);
        assert!(keys.current().is_some());
        // Nor does one older than the latest failure, which kept the keys.
        keys.failed(11, ca(b"b"));
        keys.failed(10, ca(b"a"));
        assert!(keys.current().is_some());
    }

    /// A reload keeping a cache with no keys yet keeps it for the CA it
    /// checked: a first fetch already running publishes into it only keys
    /// that CA verified; one started after the reload is judged as ever.
    #[test]
    fn a_kept_cache_takes_late_keys_only_from_the_ca_it_was_kept_with() {
        let keys = IssuerKeys::new(JwksSource::File("unused".into()));
        let jwks = Arc::new(Jwks::default());
        let running = keys.start();
        keys.keep_only(Some(digest(b"b")), keys.look(|| ()).1);
        keys.publish(running, loaded(&jwks, b"a"));
        assert!(keys.current().is_none(), "verified with the CA replaced");
        keys.publish(running, loaded(&jwks, b"b"));
        assert!(Arc::ptr_eq(&keys.current().unwrap(), &jwks));
        let after = keys.start();
        let newer = Arc::new(Jwks::default());
        keys.publish(after, loaded(&newer, b"c"));
        assert!(Arc::ptr_eq(&keys.current().unwrap(), &newer));
    }

    /// Of a reload's look at the CA file and a fetch's, the later one is
    /// the CA: a fetch running when the reload kept the cache that found
    /// the CA replaced after the reload's look publishes, before or after
    /// the reload confirms it.
    #[test]
    fn a_fetch_that_saw_the_ca_after_the_reload_keeps_its_keys() {
        let keys = IssuerKeys::new(JwksSource::File("unused".into()));
        let jwks = Arc::new(Jwks::default());
        let running = keys.start();
        let reload = keys.look(|| ()).1;
        let fetch = Loaded {
            jwks: Arc::clone(&jwks),
            ca: Some(digest(b"c")),
            seen: keys.look(|| ()).1,
        };
        keys.keep_only(Some(digest(b"a")), reload);
        keys.publish(running, Some(fetch.clone()));
        assert!(Arc::ptr_eq(&keys.current().unwrap(), &jwks));

        let keys = IssuerKeys::new(JwksSource::File("unused".into()));
        let running = keys.start();
        let reload = keys.look(|| ()).1;
        let fetch = Loaded {
            seen: keys.look(|| ()).1,
            ..fetch
        };
        keys.publish(running, Some(fetch));
        keys.keep_only(Some(digest(b"a")), reload);
        assert!(Arc::ptr_eq(&keys.current().unwrap(), &jwks));
    }
}
