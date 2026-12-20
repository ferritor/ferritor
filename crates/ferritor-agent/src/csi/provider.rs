//! The provider: `Mount` (a volume's files, for the pod whose token came
//! with it) and `Version`, served to the driver on a node-local socket.
//!
//! Per node it keeps, in memory only:
//!
//! - which identity each pod token exchanged to (by the token's SHA-256,
//!   until the token expires), so a pod is served only as the identity its
//!   own token maps to;
//! - a certificate (and a connection) per identity, exchanged again with a
//!   pod's token two thirds into its life;
//! - reads and listings per identity, shared for `share_reads` between the
//!   pods of that identity, never across identities;
//! - authoritative refusals per identity and path (and per token), with
//!   the agent's backoff: from `refusal_backoff`, doubling to ten times it,
//!   during which the kubelet's retries are answered from memory;
//! - each volume's delivered values (its templates' inputs and rendered
//!   files included), for `onRevoked = "keep"` and for the files a refresh
//!   doesn't read again, until the volume hasn't been seen for
//!   `forget_volumes_after` (the driver never says a volume is gone).
//!
//! Every decision is taken against the `now` given to [`Provider::mount_at`],
//! so the tests can run backoffs without waiting.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use ferritor_client::exchange::{self, ExchangeError, Issued};
use ferritor_client::{Server, ServerError, Transport, answer};
use ferritor_core::messages::reason;
use ferritor_core::path::SecretPath;
use ferritor_core::proto::v1 as pb;
use ferritor_core::proto::v1::secrets_service_client::SecretsServiceClient;
use jiff::Timestamp;
use sha2::{Digest as _, Sha256};
use tonic::{Code, Request, Response, Status};
use zeroize::Zeroizing;

use super::config::ProviderConfig;
use super::proto;
use super::request::{self, Source, Volume, VolumeTemplate};
use crate::agent::{Refusal, Revoked, classify, error_chain};
use crate::config::OnRevoked;
use crate::metrics::{self, call_result};
use crate::template;

/// The most a listing page holds (the server's maximum).
const PAGE_SIZE: u32 = 1000;
/// An authoritative refusal's backoff grows to this many first backoffs.
const MAX_REFUSAL_STEPS: u32 = 10;

type Client = SecretsServiceClient<Transport>;

/// A mount's connection, and the server settings it was made under
/// ([`State::servers`]): what it learns is kept only while they hold.
struct Session {
    client: Client,
    servers: u64,
}
type TokenHash = [u8; 32];

/// A value as read, shared (the pods of one identity, a volume's memory)
/// and wiped when the last holder lets go.
#[derive(Clone)]
struct Read {
    version: u32,
    value: Arc<Zeroizing<Vec<u8>>>,
}

/// An authoritative refusal, while it lasts.
#[derive(Clone)]
struct Refused {
    kind: Revoked,
    message: String,
    backoff: Duration,
    next_try: Instant,
}

impl Refused {
    /// The next refusal after `previous` (if any) at `now`.
    fn next(
        previous: Option<&Refused>,
        kind: Revoked,
        message: String,
        now: Instant,
        base: Duration,
    ) -> Self {
        let backoff = previous.map_or(base, |p| (p.backoff * 2).min(base * MAX_REFUSAL_STEPS));
        Self {
            kind,
            message,
            backoff,
            next_try: now + backoff,
        }
    }
}

/// What a pod's token exchanged to.
enum TokenEntry {
    Mapped { identity: String, until: SystemTime },
    Refused(Refused),
}

struct IdentityEntry {
    issued: Arc<Issued>,
    client: Option<Client>,
    /// No renewal before this (one failed).
    retry_renewal: Option<SystemTime>,
}

/// A listing: every live secret below a prefix, with its version.
type Listing = Vec<(SecretPath, u32)>;

/// One volume's files as last delivered, by secret path.
struct VolumeState {
    identity: String,
    delivered: BTreeMap<SecretPath, (String, Read)>,
    /// Its templates' inputs that aren't files of it, by path and pinned
    /// version (`None`: the latest).
    inputs: BTreeMap<Input, Read>,
    /// Its templates' files, by file name.
    rendered: BTreeMap<String, Rendered>,
    seen: Instant,
    /// The server settings each file's value came under (`State::servers`):
    /// a version a listing on another server shows says nothing of it, and
    /// a value kept through a refusal keeps where it came from.
    origin: BTreeMap<SecretPath, u64>,
}

/// A template rendered: its object version (a hash of the template and its
/// inputs' paths and versions, never a value) and its contents.
#[derive(Clone)]
struct Rendered {
    version: String,
    contents: Arc<Zeroizing<Vec<u8>>>,
}

/// A volume's files: its secrets' (by path) and its templates'.
#[derive(Default)]
struct VolumeFiles {
    files: BTreeMap<SecretPath, (String, Read)>,
    /// The server settings each of `files` came under.
    origin: BTreeMap<SecretPath, u64>,
    inputs: BTreeMap<Input, Read>,
    rendered: BTreeMap<String, Rendered>,
}

/// A template's input: a path, at its latest version (`None`) or pinned.
type Input = (SecretPath, Option<u32>);

/// The id of a template's file among the volume's object versions: never a
/// secret path's (a path has no `:`).
fn template_id(file: &str) -> String {
    format!("template:{file}")
}

/// A template's object version: its text and its inputs' paths and
/// versions, hashed.
fn template_version(template: &VolumeTemplate, inputs: &[(&SecretPath, u32)]) -> String {
    let mut hash = Sha256::new();
    hash.update(template.digest);
    for (path, version) in inputs {
        hash.update(path.as_str().as_bytes());
        hash.update([0]);
        hash.update(version.to_be_bytes());
    }
    let digest = hash.finalize();
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// A read or a listing, shared within its identity: valid for
/// `share_reads` from `at`, or, made while the identity's watch was ready
/// (`watch`: its generation) with no change heard during the call, for as
/// long as that watch stays ready and covers it, until a change of it.
struct Cached<T> {
    at: Instant,
    value: T,
    watch: Option<u64>,
}

/// An identity's watch stream: what it covers, and whether it's ready (its
/// generation once `ready` arrived).
struct IdentityWatch {
    paths: BTreeSet<SecretPath>,
    prefixes: BTreeSet<SecretPath>,
    generation: u64,
    ready: bool,
    ended: bool,
    /// When it ended: none is opened again before a refusal backoff, so a
    /// stream the server refuses can't be retried by every mount.
    ended_at: Option<Instant>,
    /// Changes heard so far: a read that saw this move during its call
    /// isn't trusted beyond the window.
    heard: u64,
    task: tokio::task::JoinHandle<()>,
}

impl IdentityWatch {
    fn covers(&self, path: &SecretPath) -> bool {
        self.paths.contains(path) || self.prefixes.iter().any(|p| path == p || path.is_under(p))
    }
}

impl Drop for IdentityWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
struct State {
    tokens: HashMap<TokenHash, TokenEntry>,
    identities: HashMap<String, IdentityEntry>,
    reads: HashMap<(String, SecretPath), Cached<Read>>,
    /// Pinned versions read, by identity, path and version: used within
    /// `share_reads` only, never vouched for by a watch (which follows a
    /// path's live version, not whether an old one is still there).
    pinned: HashMap<(String, SecretPath, u32), Cached<Read>>,
    listings: HashMap<(String, SecretPath), Cached<Listing>>,
    watches: HashMap<String, IdentityWatch>,
    next_generation: u64,
    /// Changes and resyncs heard by every stream, ever: never goes back,
    /// whatever streams end or are removed, so a pinned read can tell
    /// whether any was heard during its call.
    heard_ever: u64,
    /// By identity, path (a listing's: its prefix) and kind: a read
    /// refused and a listing of the same path refused are two refusals,
    /// each with its own backoff, and so are a pinned version's (it may be
    /// deleted while the path isn't). A `PERMISSION_DENIED` read is the
    /// path's, whichever version asked: kept as its `Fetch::Read` too.
    refusals: HashMap<(String, SecretPath, Fetch), Refused>,
    volumes: HashMap<String, VolumeState>,
    /// Reloads that changed the server, its exchange or the CA: what a
    /// call that began before one learned is never kept (it may be the old
    /// server's).
    servers: u64,
}

impl State {
    /// Drops whatever came from the server as configured until now (token
    /// mappings, certificates and their connections, shared reads and
    /// listings, watch streams), refusals and kept values aside, and makes
    /// a reply to a call that began before keep nothing (`servers`).
    fn leave_the_server(&mut self) {
        self.servers += 1;
        self.tokens
            .retain(|_, entry| matches!(entry, TokenEntry::Refused(_)));
        self.identities.clear();
        self.reads.clear();
        self.pinned.clear();
        self.listings.clear();
        self.watches.clear();
    }
}

/// Why a mount gave no files: transient (the volume stays as it is; the
/// kubelet retries a first mount) or authoritative, or a mistake in the
/// `SecretProviderClass`.
#[derive(Debug)]
enum Failed {
    Transient(String),
    Refused(String),
    Invalid(String),
}

/// A transient failure is `FAILED_PRECONDITION`, never `UNAVAILABLE`: the
/// driver's gRPC client retries `UNAVAILABLE` within the call (3 attempts),
/// which stretches a failing first mount until the kubelet's next call
/// overlaps it, finds the volume mounted, has its error masked as a
/// remount's, and the pod starts with an empty volume (seen in a cluster).
/// With a code it doesn't retry, the pod waits in `ContainerCreating`.
impl From<Failed> for Status {
    fn from(failed: Failed) -> Self {
        match failed {
            Failed::Transient(message) => Status::failed_precondition(message),
            Failed::Refused(message) => Status::permission_denied(message),
            Failed::Invalid(message) => Status::invalid_argument(message),
        }
    }
}

/// What [`Provider::reload`] changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reloaded {
    /// The server, its exchange or the CA changed: what came from the old
    /// one is dropped.
    pub reconnected: bool,
    /// `watch` turned off: the streams are closed.
    pub unwatched: bool,
}

/// See the module docs.
pub struct Provider {
    /// As last loaded: a reload swaps it whole ([`Provider::reload`]).
    config: RwLock<Arc<ProviderConfig>>,
    state: Arc<Mutex<State>>,
    /// One exchange at a time per token: a pod's volumes mount together,
    /// with the same token, and must not each exchange it.
    exchanging: Mutex<HashMap<TokenHash, Arc<tokio::sync::Mutex<()>>>>,
    /// One read (and one listing) at a time per identity and path: the
    /// volumes of a pod, and a rollout's pods, mount together, and each
    /// asking the server about a denied path would spend a denial of the
    /// identity's budget. The next one waits, then answers from memory.
    fetching: Mutex<HashMap<(String, SecretPath, Fetch), Turn>>,
    /// Observed from `state` at each collection. Dropping them doesn't
    /// unregister their callbacks: those hold only a `Weak` of the state,
    /// so once the provider is gone they observe nothing.
    _gauges: Vec<opentelemetry::metrics::ObservableGauge<u64>>,
}

/// One identity's turn at fetching one path ([`Provider::fetching`]).
type Turn = Arc<tokio::sync::Mutex<()>>;

/// What [`Provider::fetching`] holds a turn for.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Fetch {
    Read,
    /// A pinned version's read.
    Pinned(u32),
    Listing,
}

/// What reading one secret gave.
enum Outcome {
    Read(Read),
    Refused(Revoked, String),
}

/// The gauges observed from the provider's state: counts only, never who.
fn observe(state: Weak<Mutex<State>>) -> Vec<opentelemetry::metrics::ObservableGauge<u64>> {
    let meter = metrics::provider_meter();
    let gauge = |name: &'static str, description: &'static str, count: fn(&State) -> usize| {
        let state = Weak::clone(&state);
        meter
            .u64_observable_gauge(name)
            .with_description(description)
            .with_callback(move |gauge| {
                if let Some(state) = state.upgrade() {
                    let state = state.lock().unwrap_or_else(PoisonError::into_inner);
                    gauge.observe(u64::try_from(count(&state)).unwrap_or(u64::MAX), &[]);
                }
            })
            .build()
    };
    vec![
        gauge(
            "ferritor.csi.identities",
            "Identities the provider holds a certificate for",
            |state| state.identities.len(),
        ),
        gauge(
            "ferritor.csi.volumes",
            "Volumes remembered (mounted within forget_volumes_after_secs)",
            |state| state.volumes.len(),
        ),
        gauge(
            "ferritor.csi.watch.streams",
            "Identities' watch streams open and ready",
            |state| {
                state
                    .watches
                    .values()
                    .filter(|w| w.ready && !w.ended)
                    .count()
            },
        ),
    ]
}

fn hash(token: &str) -> TokenHash {
    Sha256::digest(token.as_bytes()).into()
}

fn transient(e: &ServerError) -> Failed {
    Failed::Transient(e.to_string())
}

impl Provider {
    pub fn new(config: ProviderConfig) -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        Self {
            config: RwLock::new(Arc::new(config)),
            _gauges: observe(Arc::downgrade(&state)),
            state,
            exchanging: Mutex::new(HashMap::new()),
            fetching: Mutex::new(HashMap::new()),
        }
    }

    /// Puts `config` in force (checked whole as it loaded). What the
    /// provider holds carries over: refusals (a reload never resets a
    /// backoff, or edits would spend identities' denial budgets) and each
    /// volume's kept values. A changed server, exchange or CA drops what
    /// came from the old one (token mappings, certificates and their
    /// connections, shared reads and listings, watch streams), and so does
    /// a reply to a call that began before; `watch` turned off closes the
    /// streams. The socket and `[metrics]` take a restart: kept as they are,
    /// with a warning.
    pub fn reload(&self, mut config: ProviderConfig) -> Reloaded {
        let mut reloaded = Reloaded::default();
        // The state first, then the config: nothing takes the state while
        // holding the config's lock (`config()` lets go at once).
        let mut state = self.state();
        let mut slot = self.config.write().unwrap_or_else(PoisonError::into_inner);
        if config.socket != slot.socket {
            tracing::warn!(
                socket = %slot.socket.display(),
                "socket changed: that takes a restart; the rest of the config is applied"
            );
            config.socket.clone_from(&slot.socket);
        }
        if config.metrics != slot.metrics {
            tracing::warn!(
                "[metrics] changed: that takes a restart; the rest of the config is applied"
            );
            config.metrics = slot.metrics.clone();
        }
        if config.server != slot.server || config.exchange != slot.exchange || config.ca != slot.ca
        {
            tracing::info!(
                server = config.server,
                exchange = config.exchange,
                "the server settings changed: exchanging the pods' tokens again"
            );
            state.leave_the_server();
            reloaded.reconnected = true;
        } else if slot.watch && !config.watch {
            state.watches.clear();
            reloaded.unwatched = true;
        }
        *slot = Arc::new(config);
        reloaded
    }

    /// The CA file's content changed, its path not: as for a changed `ca`,
    /// what came through connections it verified is dropped, so none
    /// outlives a CA no longer trusted (a new connection reads the file).
    /// Refusals and the volumes' kept values carry over.
    pub fn ca_changed(&self) {
        tracing::info!("the CA file changed: exchanging the pods' tokens again");
        self.state().leave_the_server();
    }

    /// The config in force and the server settings' count, together: read
    /// under the state's lock, which a reload holds while it changes both.
    fn settings(&self) -> (Arc<ProviderConfig>, u64) {
        let state = self.state();
        (self.config(), state.servers)
    }

    /// The config in force.
    fn config(&self) -> Arc<ProviderConfig> {
        Arc::clone(&self.config.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A volume's files, for the pod whose token came with the request.
    pub async fn mount_at(
        &self,
        request: &proto::MountRequest,
        now: Instant,
    ) -> Result<proto::MountResponse, Status> {
        // Measured on the clock, for the metric only: nothing is decided by it.
        let started = Instant::now();
        let (volume, expires) = match request::parse(request, &self.config().audience) {
            Ok(parsed) => parsed,
            Err(e) => {
                metrics::provider().mount("invalid", started.elapsed());
                return Err(Failed::Invalid(e).into());
            }
        };
        self.forget_idle(now);
        let result = self.mount_volume(&volume, expires, now).await;
        let outcome = match &result {
            Ok(_) => "ok",
            Err(Failed::Transient(_)) => "failed",
            Err(Failed::Refused(_)) => "refused",
            Err(Failed::Invalid(_)) => "invalid",
        };
        metrics::provider().mount(outcome, started.elapsed());
        match &result {
            Ok(response) => {
                tracing::debug!(pod = volume.pod, files = response.files.len(), "mounted")
            }
            Err(Failed::Transient(error)) => tracing::warn!(
                pod = volume.pod,
                error,
                "mount failed for now; the volume stays as it is"
            ),
            Err(Failed::Refused(error) | Failed::Invalid(error)) => {
                tracing::warn!(pod = volume.pod, error, "mount refused");
            }
        }
        result.map_err(Status::from)
    }

    async fn mount_volume(
        &self,
        volume: &Volume,
        expires: Option<Timestamp>,
        now: Instant,
    ) -> Result<proto::MountResponse, Failed> {
        // The identity and the client from the same server settings: a
        // reload in between may have given the token to another identity
        // (whose client this would be), so the token is looked at again.
        let mut again = false;
        let (identity, mut session) = loop {
            let (identity, resolved) = self.identity(volume, expires, now).await?;
            let session = self.client(&identity, volume).await?;
            if session.servers == resolved {
                break (identity, session);
            }
            if again {
                return Err(Failed::Transient(
                    "the server settings changed during the mount".to_owned(),
                ));
            }
            again = true;
        };
        let mounted = self.read_volume(&identity, volume, &mut session, now).await;
        // After the reads, so what they found refused is left out: a watch
        // needs every permission it names, and asking for one more than
        // the reads have would cost a denial and end the identity's stream.
        // Only for a mount that answered: a failed one may have stopped
        // before reading some of its paths (a first mount's refused input,
        // inputs over the volume's limit), whose refusals aren't known.
        if mounted.is_ok() {
            self.keep_watching(&identity, &session, volume);
        }
        mounted
    }

    /// The volume's files for `identity`, on `client`.
    async fn read_volume(
        &self,
        identity: &str,
        volume: &Volume,
        session: &mut Session,
        now: Instant,
    ) -> Result<proto::MountResponse, Failed> {
        // Kept only for the identity that was given them: a token that maps
        // elsewhere now starts the volume afresh.
        let kept_volume = self
            .state()
            .volumes
            .get(&volume.target)
            .filter(|v| v.identity == identity)
            .map(|v| VolumeFiles {
                files: v.delivered.clone(),
                origin: v.origin.clone(),
                inputs: v.inputs.clone(),
                rendered: v.rendered.clone(),
            })
            .unwrap_or_default();
        let kept = &kept_volume.files;
        // A first mount can't be complete with anything refused: the pod
        // waits.
        let first = kept.is_empty() && kept_volume.rendered.is_empty();
        let template_files: Vec<&str> = volume.templates.iter().map(|t| t.file.as_str()).collect();
        // (path, file, the version a listing showed)
        let wanted: Vec<(SecretPath, String, Option<u32>)> = match &volume.source {
            Source::Objects(objects) => objects
                .iter()
                .map(|o| (o.path.clone(), o.file.clone(), None))
                .collect(),
            Source::Prefix(prefix) => {
                match self.listing(identity, prefix, session, now).await? {
                    Ok(listing) => {
                        // A name the volume can't hold skips that secret,
                        // never the volume: one put under the prefix
                        // mustn't keep every pod mounting it from starting.
                        let mut wanted = Vec::with_capacity(listing.len());
                        for (path, version) in listing {
                            match request::file_below(prefix, &path) {
                                // A template's file is the volume's own
                                // config: the secret yields to it.
                                Some(file)
                                    if template_files.iter().any(|t| {
                                        request::conflict(&[t, file.as_str()]).is_some()
                                    }) =>
                                {
                                    tracing::warn!(
                                        pod = volume.pod,
                                        path = %path,
                                        "skipped: a template's file has its name (or is its \
                                         directory); rename one"
                                    );
                                }
                                Some(file) => wanted.push((path, file, Some(version))),
                                None => tracing::warn!(
                                    pod = volume.pod,
                                    path = %path,
                                    "skipped: no file name for it (a name starting with '..' \
                                     is the driver's); rename the secret"
                                ),
                            }
                        }
                        let wanted = without_conflicts(wanted, kept, &volume.pod);
                        if wanted.is_empty() && volume.templates.is_empty() {
                            // The driver writes nothing for no files, and
                            // treats a missing version list as an error.
                            return Err(Failed::Refused(format!(
                                "nothing is stored below {prefix}"
                            )));
                        }
                        wanted
                    }
                    Err((kind, message)) => {
                        return match (volume.on_revoked, kept.is_empty()) {
                            (OnRevoked::Keep, false) => {
                                tracing::warn!(pod = volume.pod, prefix = %prefix, refused = ?kind, "listing refused; keeping the files delivered");
                                Ok(self.respond(
                                    identity,
                                    volume,
                                    kept_volume,
                                    session.servers,
                                    now,
                                ))
                            }
                            _ => Err(Failed::Refused(message)),
                        };
                    }
                }
            }
        };
        let mut files = BTreeMap::new();
        let mut origin = BTreeMap::new();
        for (path, file, listed) in wanted {
            let kept_here = kept.get(&path).map(|(_, read)| read.clone());
            let kept_from = kept_volume.origin.get(&path).copied();
            let outcome = match (listed, &kept_here) {
                // Listed at the version this volume already has, from the
                // same server (another's version number says nothing of it).
                (Some(version), Some(read))
                    if kept_from == Some(session.servers) && read.version == version =>
                {
                    metrics::provider().answered_from_memory("read");
                    Outcome::Read(read.clone())
                }
                _ => {
                    self.read(identity, &path, None, listed, session, now)
                        .await?
                }
            };
            match outcome {
                Outcome::Read(read) => {
                    origin.insert(path.clone(), session.servers);
                    files.insert(path, (file, read));
                }
                Outcome::Refused(kind, message) => match (volume.on_revoked, kept_here) {
                    (OnRevoked::Keep, Some(read)) => {
                        // e2e/cluster.sh's onRevoked check looks for this line's
                        // text: reword both together.
                        tracing::warn!(pod = volume.pod, path = %path, refused = ?kind, "refused; keeping the value delivered");
                        // Where it came from, not this server: a refusal
                        // says nothing of the value.
                        if let Some(from) = kept_from {
                            origin.insert(path.clone(), from);
                        }
                        files.insert(path, (file, read));
                    }
                    // A first mount can't be complete without it: the pod
                    // waits (the kubelet's retries answered from memory).
                    (_, None) if first => {
                        return Err(Failed::Refused(message));
                    }
                    _ => {
                        tracing::warn!(pod = volume.pod, path = %path, refused = ?kind, "refused; its file goes");
                    }
                },
            }
        }
        let (inputs, rendered) = self
            .render_templates(identity, volume, &files, &kept_volume, first, session, now)
            .await?;
        if files.is_empty() && rendered.is_empty() {
            return Err(Failed::Refused(
                "every secret of the volume is refused: the driver can't empty a volume, so \
                 it stays as it is"
                    .to_owned(),
            ));
        }
        let files = VolumeFiles {
            files,
            origin,
            inputs,
            rendered,
        };
        check_files(&files, self.config().max_volume_bytes)?;
        Ok(self.respond(identity, volume, files, session.servers, now))
    }

    /// The volume's templates, rendered from its files' values and the
    /// other inputs read (as the pod's identity, like every object): with
    /// `onRevoked = "keep"` a refused input's last value, and a template a
    /// filter refuses its last rendering; otherwise left out. A first mount
    /// with an input refused, or a template its filter refuses, fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "one call site, the mount's state"
    )]
    async fn render_templates(
        &self,
        identity: &str,
        volume: &Volume,
        files: &BTreeMap<SecretPath, (String, Read)>,
        kept: &VolumeFiles,
        first: bool,
        session: &mut Session,
        now: Instant,
    ) -> Result<(BTreeMap<Input, Read>, BTreeMap<String, Rendered>), Failed> {
        let mut inputs = BTreeMap::new();
        let mut rendered = BTreeMap::new();
        let max_bytes = self.config().max_volume_bytes;
        if volume.templates.is_empty() {
            return Ok((inputs, rendered));
        }
        let wanted: BTreeSet<(&SecretPath, Option<u32>)> = volume
            .templates
            .iter()
            .flat_map(|t| t.template.inputs())
            .collect();
        // The values held for the volume: its files', then its inputs'.
        let mut held: usize = files.values().map(|(_, read)| read.value.len()).sum();
        for (path, version) in wanted {
            if version.is_none() && files.contains_key(path) {
                continue;
            }
            let input = (path.clone(), version);
            let kept_here = kept
                .inputs
                .get(&input)
                .or_else(|| match version {
                    None => kept.files.get(path).map(|(_, read)| read),
                    Some(_) => None,
                })
                .cloned();
            match self
                .read(identity, path, version, None, session, now)
                .await?
            {
                Outcome::Read(read) => {
                    held = held.saturating_add(read.value.len());
                    inputs.insert(input, read);
                }
                Outcome::Refused(kind, message) => match (volume.on_revoked, kept_here) {
                    (OnRevoked::Keep, Some(read)) => {
                        tracing::warn!(pod = volume.pod, path = %path, refused = ?kind, "refused; keeping the value delivered");
                        held = held.saturating_add(read.value.len());
                        inputs.insert(input, read);
                    }
                    _ if first => return Err(Failed::Refused(message)),
                    _ => {
                        tracing::warn!(pod = volume.pod, path = %path, refused = ?kind, "refused; the templates using it go");
                    }
                },
            }
            // No filter writes a value shorter than it is: once the values
            // held are over the volume's limit, so is any rendering of them.
            // Stop reading rather than hold more (a template may name many
            // versions of each path).
            if held > max_bytes {
                return Err(Failed::Invalid(format!(
                    "the templates' inputs alone are over max_volume_bytes ({}): split them \
                     into volumes of their own",
                    max_bytes
                )));
            }
        }
        let value = |path: &SecretPath, version: Option<u32>| {
            let file = match version {
                None => files.get(path).map(|(_, read)| read),
                Some(_) => None,
            };
            file.or_else(|| inputs.get(&(path.clone(), version)))
        };
        // The volume's limit, left after its secrets' files: each rendering
        // is refused before it's made if it wouldn't fit.
        let mut budget =
            max_bytes.saturating_sub(files.values().map(|(_, read)| read.value.len()).sum());
        for template in &volume.templates {
            let versions: Option<Vec<(&SecretPath, u32)>> = template
                .template
                .inputs()
                .into_iter()
                .map(|(path, version)| value(path, version).map(|read| (path, read.version)))
                .collect();
            let Some(versions) = versions else {
                // An input refused and nothing of it kept.
                continue;
            };
            match template.template.render_within(
                |path, version| value(path, version).map(|read| read.value.as_slice()),
                budget,
            ) {
                Err(template::RenderError::TooLarge { .. }) => {
                    return Err(Failed::Invalid(format!(
                        "template {}: the volume's files would be over max_volume_bytes ({}): \
                         split it into volumes of their own",
                        template.file, max_bytes
                    )));
                }
                Ok(contents) => {
                    budget = budget.saturating_sub(contents.len());
                    rendered.insert(
                        template.file.clone(),
                        Rendered {
                            version: template_version(template, &versions),
                            contents: Arc::new(contents),
                        },
                    );
                }
                Err(error) => {
                    let message = format!("template {}: {error}", template.file);
                    match (volume.on_revoked, kept.rendered.get(&template.file)) {
                        _ if first => return Err(Failed::Refused(message)),
                        (OnRevoked::Keep, Some(last)) => {
                            budget = budget.saturating_sub(last.contents.len());
                            tracing::warn!(
                                pod = volume.pod,
                                error = message,
                                "keeping the template as last rendered"
                            );
                            rendered.insert(template.file.clone(), last.clone());
                        }
                        _ => tracing::warn!(pod = volume.pod, error = message, "its file goes"),
                    }
                }
            }
        }
        Ok((inputs, rendered))
    }

    /// Records `files` as the volume's, and builds the response.
    fn respond(
        &self,
        identity: &str,
        volume: &Volume,
        files: VolumeFiles,
        servers: u64,
        now: Instant,
    ) -> proto::MountResponse {
        let mode = i32::try_from(volume.mode).unwrap_or(0o644);
        let response = proto::MountResponse {
            object_version: files
                .files
                .iter()
                .map(|(path, (_, read))| proto::ObjectVersion {
                    id: path.as_str().to_owned(),
                    version: read.version.to_string(),
                })
                .chain(
                    files
                        .rendered
                        .iter()
                        .map(|(file, rendered)| proto::ObjectVersion {
                            id: template_id(file),
                            version: rendered.version.clone(),
                        }),
                )
                .collect(),
            error: None,
            files: files
                .files
                .values()
                .map(|(file, read)| proto::File {
                    path: file.clone(),
                    mode,
                    contents: read.value.to_vec(),
                })
                .chain(files.rendered.iter().map(|(file, rendered)| proto::File {
                    path: file.clone(),
                    mode,
                    contents: rendered.contents.to_vec(),
                }))
                .collect(),
        };
        let mut state = self.state();
        // The old server's answer, given but never kept: a mount since may
        // have kept the new one's, and the old values stay for refusals.
        if state.servers == servers {
            state.volumes.insert(
                volume.target.clone(),
                VolumeState {
                    identity: identity.to_owned(),
                    delivered: files.files,
                    inputs: files.inputs,
                    rendered: files.rendered,
                    seen: now,
                    origin: files.origin,
                },
            );
        }
        response
    }

    /// The identity `volume`'s token maps to: from memory if this token
    /// exchanged before, else by exchanging it (which also gives that
    /// identity a certificate). A refused token is remembered, with
    /// backoff. With the server settings' count it was found under: another
    /// server may map the token elsewhere.
    async fn identity(
        &self,
        volume: &Volume,
        expires: Option<Timestamp>,
        now: Instant,
    ) -> Result<(String, u64), Failed> {
        let key = hash(&volume.token);
        let lock = Arc::clone(
            self.exchanging
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(key)
                .or_default(),
        );
        let result = {
            let _one_at_a_time = lock.lock().await;
            self.identity_once(volume, key, expires, now).await
        };
        let mut exchanging = self
            .exchanging
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // The last waiter takes the lock's entry away.
        if Arc::strong_count(&lock) <= 2 {
            exchanging.remove(&key);
        }
        result
    }

    /// [`Provider::identity`], once the token's turn has come (another
    /// mount with it may just have exchanged it: looked up first).
    async fn identity_once(
        &self,
        volume: &Volume,
        key: TokenHash,
        expires: Option<Timestamp>,
        now: Instant,
    ) -> Result<(String, u64), Failed> {
        let previous = {
            let state = self.state();
            match state.tokens.get(&key) {
                Some(TokenEntry::Mapped { identity, until }) if SystemTime::now() < *until => {
                    return Ok((identity.clone(), state.servers));
                }
                Some(TokenEntry::Refused(refused)) if now < refused.next_try => {
                    metrics::provider().answered_from_memory("refusal");
                    return Err(Failed::Refused(refused.message.clone()));
                }
                Some(TokenEntry::Refused(refused)) => Some(refused.clone()),
                _ => None,
            }
        };
        let (config, servers) = self.settings();
        match exchange::exchange_token(&config.exchange, &config.ca, &volume.token).await {
            Ok(issued) => {
                metrics::provider().exchange("issued");
                let identity = issued.identity.clone();
                let until = expires
                    .and_then(|at| SystemTime::try_from(at).ok())
                    .unwrap_or(issued.not_after)
                    .min(issued.not_after.max(SystemTime::now()));
                tracing::info!(pod = volume.pod, identity, "the pod's token exchanged");
                let mut state = self.state();
                if state.servers != servers {
                    return Err(Failed::Transient(
                        "the server settings changed during the exchange".to_owned(),
                    ));
                }
                state.tokens.insert(
                    key,
                    TokenEntry::Mapped {
                        identity: identity.clone(),
                        until,
                    },
                );
                adopt(&mut state, issued);
                Ok((identity, servers))
            }
            Err(e) => {
                let refused = token_refused(&e);
                metrics::provider().exchange(if refused { "refused" } else { "failed" });
                if refused {
                    let message = format!("the pod's token was refused: {}", error_chain(&e));
                    let entry = Refused::next(
                        previous.as_ref(),
                        Revoked::PermissionDenied,
                        message.clone(),
                        now,
                        config.refusal_backoff,
                    );
                    self.state().tokens.insert(key, TokenEntry::Refused(entry));
                    Err(Failed::Refused(message))
                } else {
                    Err(Failed::Transient(format!(
                        "exchanging the pod's token: {}",
                        error_chain(&e)
                    )))
                }
            }
        }
    }

    /// A client for `identity`, renewing its certificate with this pod's
    /// token when due (a failure keeps the current one while it's valid).
    async fn client(&self, identity: &str, volume: &Volume) -> Result<Session, Failed> {
        // The entry, the config and their count from one look, under the
        // state's lock: a reload changes them together.
        let (config, servers, issued, client, due) = {
            let state = self.state();
            let entry = state
                .identities
                .get(identity)
                .ok_or_else(|| Failed::Transient(format!("no certificate for {identity}")))?;
            let now = SystemTime::now();
            let due =
                now >= entry.issued.renew_at() && entry.retry_renewal.is_none_or(|at| now >= at);
            (
                self.config(),
                state.servers,
                Arc::clone(&entry.issued),
                entry.client.clone(),
                due,
            )
        };
        let changed = || Failed::Transient("the server settings changed meanwhile".to_owned());
        if due {
            let renewed =
                exchange::exchange_token(&config.exchange, &config.ca, &volume.token).await;
            metrics::provider().exchange(match &renewed {
                Ok(_) => "issued",
                Err(e) if token_refused(e) => "refused",
                Err(_) => "failed",
            });
            // Checked and applied under one lock: the old server's
            // certificate never comes back after a reload dropped it.
            let adopted = {
                let mut state = self.state();
                if state.servers != servers {
                    return Err(changed());
                }
                match renewed {
                    Ok(renewed) if renewed.identity == identity => {
                        adopt(&mut state, renewed);
                        true
                    }
                    Ok(other) => {
                        // The server maps this token elsewhere now (its
                        // config changed): forget the mapping, retry next
                        // time.
                        state.tokens.remove(&hash(&volume.token));
                        let moved = other.identity.clone();
                        adopt(&mut state, other);
                        return Err(Failed::Transient(format!(
                            "the pod's token maps to {moved} now, not {identity}"
                        )));
                    }
                    Err(e) => {
                        let still_valid = SystemTime::now() < issued.not_after;
                        tracing::warn!(identity, error = %error_chain(&e), still_valid, "renewing the certificate failed");
                        if let Some(entry) = state.identities.get_mut(identity) {
                            entry.retry_renewal = Some(SystemTime::now() + Duration::from_secs(30));
                        }
                        if !still_valid {
                            return Err(exchange_failed(&e));
                        }
                        false
                    }
                }
            };
            if adopted {
                return Box::pin(self.client(identity, volume)).await;
            }
        }
        if let Some(client) = client {
            return Ok(Session { client, servers });
        }
        let server = Server::issued(&config.server, &config.ca, &issued)
            .map_err(|e| Failed::Transient(error_chain(&e)))?;
        let transport = ferritor_client::connect(&server)
            .await
            .map_err(|e| Failed::Transient(error_chain(&e)))?;
        let client = SecretsServiceClient::new(transport);
        let mut state = self.state();
        if state.servers != servers {
            return Err(changed());
        }
        if let Some(entry) = state.identities.get_mut(identity)
            && Arc::ptr_eq(&entry.issued, &issued)
        {
            entry.client = Some(client.clone());
        }
        Ok(Session { client, servers })
    }

    /// Every stream's history: the streams opened, the changes heard.
    fn watch_history(&self) -> (u64, u64) {
        watch_history(&self.state())
    }

    /// The identity's watch generation and changes heard, if it's ready and
    /// covers `item`: taken before a call, so a change during it is seen.
    fn watch_mark(&self, identity: &str, item: &SecretPath) -> Option<(u64, u64)> {
        let state = self.state();
        let watch = state.watches.get(identity)?;
        (watch.ready && !watch.ended && watch.covers(item))
            .then_some((watch.generation, watch.heard))
    }

    /// Whether `identity`'s watch stream is open and ready (for tests and
    /// diagnostics).
    pub fn watch_ready(&self, identity: &str) -> bool {
        self.state()
            .watches
            .get(identity)
            .is_some_and(|w| w.ready && !w.ended)
    }

    /// Keeps a watch stream open for `identity` covering `source` (with
    /// what it already covers): opened, or opened again wider, on
    /// `client`, when it doesn't. Its changes drop what they make stale.
    fn keep_watching(&self, identity: &str, session: &Session, volume: &Volume) {
        let mut state = self.state();
        // Under the state's lock, as a reload changes both: never a stream
        // after one turned watching off, nor on the old server.
        if !self.config().watch || state.servers != session.servers {
            return;
        }
        // Not what's refused: a watch needs every permission it names
        // (`read` on a path, `list` on a prefix).
        let refused = |item: &SecretPath, fetch: Fetch| {
            state
                .refusals
                .contains_key(&(identity.to_owned(), item.clone(), fetch))
        };
        let (mut needs_path, needs_prefix): (Vec<SecretPath>, Vec<SecretPath>) = match &volume
            .source
        {
            Source::Objects(objects) => (
                objects
                    .iter()
                    .map(|o| o.path.clone())
                    .filter(|p| !refused(p, Fetch::Read))
                    .collect(),
                Vec::new(),
            ),
            Source::Prefix(prefix) if refused(prefix, Fetch::Listing) => (Vec::new(), Vec::new()),
            Source::Prefix(prefix) => (Vec::new(), vec![prefix.clone()]),
        };
        // The templates' inputs a prefix watched doesn't cover.
        for path in volume
            .templates
            .iter()
            .flat_map(|t| t.template.latest_paths())
        {
            if !refused(path, Fetch::Read)
                && !needs_prefix.iter().any(|prefix| path.is_under(prefix))
                && !needs_path.contains(path)
            {
                needs_path.push(path.clone());
            }
        }
        if needs_path.is_empty() && needs_prefix.is_empty() {
            return;
        }
        if let Some(watch) = state.watches.get(identity)
            && watch
                .ended_at
                .is_some_and(|at| at.elapsed() < self.config().refusal_backoff)
        {
            return;
        }
        let (mut paths, mut prefixes) = match state.watches.get(identity) {
            Some(watch)
                if !watch.ended
                    && needs_path.iter().all(|p| watch.paths.contains(p))
                    && needs_prefix.iter().all(|p| watch.prefixes.contains(p)) =>
            {
                return;
            }
            Some(watch) if !watch.ended => (watch.paths.clone(), watch.prefixes.clone()),
            _ => (BTreeSet::new(), BTreeSet::new()),
        };
        paths.extend(needs_path);
        prefixes.extend(needs_prefix);
        state.next_generation += 1;
        let generation = state.next_generation;
        let task = tokio::spawn(watch_stream(
            Arc::clone(&self.state),
            identity.to_owned(),
            generation,
            session.client.clone(),
            paths.clone(),
            prefixes.clone(),
        ));
        // The previous stream (if any) ends as it's dropped.
        state.watches.insert(
            identity.to_owned(),
            IdentityWatch {
                paths,
                prefixes,
                generation,
                ready: false,
                ended: false,
                ended_at: None,
                heard: 0,
                task,
            },
        );
    }

    /// Forgets `identity`'s connection after a transient failure (it may be
    /// what failed).
    fn reset(&self, identity: &str) {
        if let Some(entry) = self.state().identities.get_mut(identity) {
            entry.client = None;
        }
    }

    /// Every live secret below `prefix` for `identity` (shared), or its
    /// authoritative refusal (remembered). A transient failure fails the
    /// mount.
    async fn listing(
        &self,
        identity: &str,
        prefix: &SecretPath,
        session: &mut Session,
        now: Instant,
    ) -> Result<Result<Listing, (Revoked, String)>, Failed> {
        let turn = self.turn(identity, prefix, Fetch::Listing);
        let result = {
            let _one_at_a_time = turn.lock().await;
            self.listing_once(identity, prefix, session, now).await
        };
        self.turn_done(identity, prefix, Fetch::Listing, &turn);
        result
    }

    /// [`Provider::listing`], once its turn has come.
    async fn listing_once(
        &self,
        identity: &str,
        prefix: &SecretPath,
        session: &mut Session,
        now: Instant,
    ) -> Result<Result<Listing, (Revoked, String)>, Failed> {
        let key = (identity.to_owned(), prefix.clone());
        let refusal = (identity.to_owned(), prefix.clone(), Fetch::Listing);
        let previous = {
            let state = self.state();
            if let Some(refused) = state.refusals.get(&refusal)
                && now < refused.next_try
            {
                metrics::provider().answered_from_memory("refusal");
                return Ok(Err((refused.kind, refused.message.clone())));
            }
            if let Some(cached) = state.listings.get(&key)
                && fresh(
                    &state,
                    identity,
                    prefix,
                    cached,
                    now,
                    self.config().share_reads,
                )
            {
                metrics::provider().answered_from_memory("listing");
                return Ok(Ok(cached.value.clone()));
            }
            state.refusals.get(&refusal).cloned()
        };
        let watched = self.watch_mark(identity, prefix);
        let mut listing = Vec::new();
        let mut token = String::new();
        loop {
            let page = answer(
                session
                    .client
                    .list_secrets(pb::ListSecretsRequest {
                        prefix: prefix.as_str().to_owned(),
                        page_size: PAGE_SIZE,
                        page_token: token,
                        labels: HashMap::new(),
                        overdue: false,
                        older_than_days: None,
                        flagged: false,
                    })
                    .await,
            );
            metrics::provider().call("list", call_result(page.as_ref().map(|_| ())));
            let page = match page {
                Ok(page) => page,
                Err(e) => {
                    return match classify(&e) {
                        Refusal::Authoritative(kind) => {
                            let message = format!("listing {prefix}: {e}");
                            self.state().refusals.insert(
                                refusal,
                                Refused::next(
                                    previous.as_ref(),
                                    kind,
                                    message.clone(),
                                    now,
                                    self.config().refusal_backoff,
                                ),
                            );
                            Ok(Err((kind, message)))
                        }
                        Refusal::Transient { .. } => {
                            self.reset(identity);
                            Err(transient(&e))
                        }
                    };
                }
            };
            for secret in page.secrets {
                if let Ok(path) = SecretPath::parse(&secret.path) {
                    listing.push((path, secret.version));
                }
            }
            if page.next_page_token.is_empty() {
                break;
            }
            token = page.next_page_token;
        }
        let mut state = self.state();
        state.refusals.remove(&refusal);
        let watch = still_marked(&state, identity, watched);
        if state.servers == session.servers
            && (!self.config().share_reads.is_zero() || watch.is_some())
        {
            state.listings.insert(
                key,
                Cached {
                    at: now,
                    value: listing.clone(),
                    watch,
                },
            );
        }
        Ok(Ok(listing))
    }

    /// `path` for `identity`, its latest version (at `listed`, if a listing
    /// showed one) or `pinned`: shared, remembered when refused. A
    /// transient failure fails the mount.
    async fn read(
        &self,
        identity: &str,
        path: &SecretPath,
        pinned: Option<u32>,
        listed: Option<u32>,
        session: &mut Session,
        now: Instant,
    ) -> Result<Outcome, Failed> {
        // One turn for every version of the path: a `PERMISSION_DENIED` is
        // the path's, so a read waiting behind one answers from it.
        let turn = self.turn(identity, path, Fetch::Read);
        let result = {
            let _one_at_a_time = turn.lock().await;
            self.read_once(identity, path, pinned, listed, session, now)
                .await
        };
        self.turn_done(identity, path, Fetch::Read, &turn);
        result
    }

    /// The lock `identity`'s `fetch` of `path` takes its turn with (a
    /// read's, whatever version, is `Fetch::Read`).
    fn turn(&self, identity: &str, path: &SecretPath, fetch: Fetch) -> Turn {
        Arc::clone(
            self.fetching
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry((identity.to_owned(), path.clone(), fetch))
                .or_default(),
        )
    }

    /// The last waiter takes the turn's entry away.
    fn turn_done(&self, identity: &str, path: &SecretPath, fetch: Fetch, turn: &Turn) {
        let mut fetching = self.fetching.lock().unwrap_or_else(PoisonError::into_inner);
        if Arc::strong_count(turn) <= 2 {
            fetching.remove(&(identity.to_owned(), path.clone(), fetch));
        }
    }

    /// [`Provider::read`], once its turn has come: from memory if a read or
    /// a refusal there still answers it.
    async fn read_once(
        &self,
        identity: &str,
        path: &SecretPath,
        pinned: Option<u32>,
        listed: Option<u32>,
        session: &mut Session,
        now: Instant,
    ) -> Result<Outcome, Failed> {
        let key = (identity.to_owned(), path.clone());
        let refusal = (
            identity.to_owned(),
            path.clone(),
            pinned.map_or(Fetch::Read, Fetch::Pinned),
        );
        let path_refusal = (identity.to_owned(), path.clone(), Fetch::Read);
        {
            let state = self.state();
            // Its own refusal, or the path's `PERMISSION_DENIED`, however
            // it was read when refused.
            let in_force = state
                .refusals
                .get(&refusal)
                .filter(|refused| now < refused.next_try)
                .or_else(|| {
                    state
                        .refusals
                        .get(&path_refusal)
                        .filter(|r| r.kind == Revoked::PermissionDenied && now < r.next_try)
                });
            if let Some(refused) = in_force {
                metrics::provider().answered_from_memory("refusal");
                return Ok(Outcome::Refused(refused.kind, refused.message.clone()));
            }
            let cached = match pinned {
                None => state
                    .reads
                    .get(&key)
                    .filter(|c| fresh(&state, identity, path, c, now, self.config().share_reads))
                    .filter(|c| listed.is_none_or(|version| version == c.value.version)),
                Some(version) => state
                    .pinned
                    .get(&(identity.to_owned(), path.clone(), version))
                    .filter(|c| now < c.at + self.config().share_reads),
            };
            if let Some(cached) = cached {
                metrics::provider().answered_from_memory("read");
                return Ok(Outcome::Read(cached.value.clone()));
            }
        }
        // A latest read is vouched for by the watch if it heard nothing
        // during the call. A pinned one never is, but isn't kept at all if
        // a stream opened or heard anything during the call (a delete the
        // reply predates), even one removed since.
        let watched = self.watch_mark(identity, path);
        let before = self.watch_history();
        let reply = answer(
            session
                .client
                .get_secret(pb::GetSecretRequest {
                    path: path.as_str().to_owned(),
                    version: pinned.unwrap_or(0),
                })
                .await,
        );
        metrics::provider().call("get", call_result(reply.as_ref().map(|_| ())));
        match reply {
            Ok(reply) => {
                let Some(secret) = reply.secret else {
                    return Err(Failed::Transient(format!("{path}: an empty answer")));
                };
                let read = Read {
                    version: secret.metadata.map_or(0, |m| m.version),
                    value: Arc::new(Zeroizing::new(secret.value)),
                };
                let mut state = self.state();
                if state.refusals.remove(&refusal).is_some() {
                    tracing::info!(identity, path = %path, "readable again");
                }
                // A pinned version read: the path's denial is over too.
                if pinned.is_some()
                    && state
                        .refusals
                        .get(&path_refusal)
                        .is_some_and(|r| r.kind == Revoked::PermissionDenied)
                {
                    state.refusals.remove(&path_refusal);
                }
                match pinned {
                    // The old server's answer: given, never kept.
                    _ if state.servers != session.servers => {}
                    None => {
                        let watch = still_marked(&state, identity, watched);
                        if !self.config().share_reads.is_zero() || watch.is_some() {
                            state.reads.insert(
                                key,
                                Cached {
                                    at: now,
                                    value: read.clone(),
                                    watch,
                                },
                            );
                        }
                    }
                    Some(version)
                        if !self.config().share_reads.is_zero()
                            && watch_history(&state) == before =>
                    {
                        state.pinned.insert(
                            (identity.to_owned(), path.clone(), version),
                            Cached {
                                at: now,
                                value: read.clone(),
                                watch: None,
                            },
                        );
                    }
                    Some(_) => {}
                }
                Ok(Outcome::Read(read))
            }
            Err(e) => match classify(&e) {
                Refusal::Authoritative(kind) => {
                    let message = format!("{path}: {e}");
                    // A `PERMISSION_DENIED` is the path's, whichever version
                    // asked: kept as its read's alone, for every version to
                    // answer from (and end with); others are the version's.
                    let key = if kind == Revoked::PermissionDenied {
                        path_refusal
                    } else {
                        refusal
                    };
                    let mut state = self.state();
                    let previous = state.refusals.get(&key).cloned();
                    state.refusals.insert(
                        key,
                        Refused::next(
                            previous.as_ref(),
                            kind,
                            message.clone(),
                            now,
                            self.config().refusal_backoff,
                        ),
                    );
                    Ok(Outcome::Refused(kind, message))
                }
                Refusal::Transient { .. } => {
                    self.reset(identity);
                    Err(transient(&e))
                }
            },
        }
    }

    /// Drops what outlived its use: volumes not seen for
    /// `forget_volumes_after` (their values with them), shared reads past
    /// their window, expired token mappings and certificates, refusals long
    /// past their backoff.
    fn forget_idle(&self, now: Instant) {
        let forget = self.config().forget_volumes_after;
        let share = self.config().share_reads;
        let wall = SystemTime::now();
        let mut state = self.state();
        state
            .volumes
            .retain(|_, volume| now.saturating_duration_since(volume.seen) < forget);
        let in_use: BTreeSet<String> = state.volumes.values().map(|v| v.identity.clone()).collect();
        state
            .watches
            .retain(|identity, _| in_use.contains(identity));
        let watches = &state.watches;
        let keep = |identity: &str, path: &SecretPath, at: Instant, watch: Option<u64>| {
            now.saturating_duration_since(at) < share
                || watch.is_some_and(|generation| {
                    watches.get(identity).is_some_and(|w| {
                        w.generation == generation && w.ready && !w.ended && w.covers(path)
                    })
                })
        };
        let reads: Vec<(String, SecretPath)> = state
            .reads
            .iter()
            .filter(|((identity, path), c)| !keep(identity, path, c.at, c.watch))
            .map(|(key, _)| key.clone())
            .collect();
        let listings: Vec<(String, SecretPath)> = state
            .listings
            .iter()
            .filter(|((identity, path), c)| !keep(identity, path, c.at, c.watch))
            .map(|(key, _)| key.clone())
            .collect();
        for key in reads {
            state.reads.remove(&key);
        }
        state
            .pinned
            .retain(|_, c| now.saturating_duration_since(c.at) < share);
        for key in listings {
            state.listings.remove(&key);
        }
        state.tokens.retain(|_, entry| match entry {
            TokenEntry::Mapped { until, .. } => wall < *until,
            TokenEntry::Refused(refused) => {
                now.saturating_duration_since(refused.next_try) < forget
            }
        });
        state
            .identities
            .retain(|_, entry| wall < entry.issued.not_after);
        state
            .refusals
            .retain(|_, refused| now.saturating_duration_since(refused.next_try) < forget);
    }
}

/// Whether `cached` (of `item`, for `identity`) may be used at `now`:
/// within the shared window, or vouched for by the identity's watch,
/// still ready and covering it, of the generation it was made under.
fn fresh<T>(
    state: &State,
    identity: &str,
    item: &SecretPath,
    cached: &Cached<T>,
    now: Instant,
    share: Duration,
) -> bool {
    now < cached.at + share
        || cached.watch.is_some_and(|generation| {
            state.watches.get(identity).is_some_and(|w| {
                w.generation == generation && w.ready && !w.ended && w.covers(item)
            })
        })
}

/// Every stream's history: the streams opened and the changes heard,
/// both only ever rising (a stream removed takes nothing of it away).
fn watch_history(state: &State) -> (u64, u64) {
    (state.next_generation, state.heard_ever)
}

/// What a call's result may be cached under: the watch's generation, if
/// it was ready and covering when the call began (`mark`) and heard no
/// change since.
fn still_marked(state: &State, identity: &str, mark: Option<(u64, u64)>) -> Option<u64> {
    let (generation, heard) = mark?;
    let watch = state.watches.get(identity)?;
    (watch.generation == generation && watch.ready && !watch.ended && watch.heard == heard)
        .then_some(generation)
}

/// Takes `issued` as its identity's certificate if it lives longer than
/// the one held.
fn adopt(state: &mut State, issued: Issued) {
    let newer = state
        .identities
        .get(&issued.identity)
        .is_none_or(|entry| issued.not_after > entry.issued.not_after);
    if newer {
        state.identities.insert(
            issued.identity.clone(),
            IdentityEntry {
                issued: Arc::new(issued),
                client: None,
                retry_renewal: None,
            },
        );
    }
}

/// The exchange refused the pod's token (authoritative), rather than
/// failing for now.
fn token_refused(e: &ExchangeError) -> bool {
    e.server().is_some_and(|server| {
        server.reason.as_deref() == Some(reason::TOKEN_REFUSED)
            || server.code == Code::Unauthenticated
    })
}

fn exchange_failed(e: &ExchangeError) -> Failed {
    Failed::Transient(format!("exchanging the pod's token: {}", error_chain(e)))
}

/// `wanted` without the secrets whose file would also be a directory of
/// another's (`a` and `a/b`): of each such pair the one this volume
/// already has stays, else the shallower; the other is skipped, with a
/// warning naming it. So a secret added under a prefix can't take away a
/// file a pod already has, nor fail the volume.
fn without_conflicts(
    wanted: Vec<(SecretPath, String, Option<u32>)>,
    kept: &BTreeMap<SecretPath, (String, Read)>,
    pod: &str,
) -> Vec<(SecretPath, String, Option<u32>)> {
    let mut skipped = std::collections::HashSet::new();
    for (shallow_path, shallow, _) in &wanted {
        for (deep_path, deep, _) in &wanted {
            let nested = deep
                .strip_prefix(shallow.as_str())
                .is_some_and(|rest| rest.starts_with('/'));
            if !nested {
                continue;
            }
            let (keep, skip) = if kept.contains_key(deep_path) && !kept.contains_key(shallow_path) {
                (deep_path, shallow_path)
            } else {
                (shallow_path, deep_path)
            };
            if skipped.insert(skip.clone()) {
                tracing::warn!(
                    pod,
                    path = %skip,
                    conflicts_with = %keep,
                    "skipped: its file would be a file and a directory at once; rename one"
                );
            }
        }
    }
    wanted
        .into_iter()
        .filter(|(path, _, _)| !skipped.contains(path))
        .collect()
}

/// The set as the driver will write it: no file that's also a directory
/// (`a` and `a/b`), and not larger than `max` bytes.
fn check_files(files: &VolumeFiles, max: usize) -> Result<(), Failed> {
    let names: Vec<&str> = files
        .files
        .values()
        .map(|(file, _)| file.as_str())
        .chain(files.rendered.keys().map(String::as_str))
        .collect();
    for name in &names {
        if names.iter().any(|other| {
            other
                .strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('/'))
        }) {
            return Err(Failed::Invalid(format!(
                "{name} would be a file and a directory: rename one of the secrets"
            )));
        }
    }
    let total: usize = files
        .files
        .values()
        .map(|(_, read)| read.value.len())
        .chain(files.rendered.values().map(|r| r.contents.len()))
        .sum();
    if total > max {
        return Err(Failed::Invalid(format!(
            "the volume's files total {total} bytes, over max_volume_bytes ({max}): split it \
             into volumes of their own"
        )));
    }
    Ok(())
}

#[tonic::async_trait]
impl proto::csi_driver_provider_server::CsiDriverProvider for Arc<Provider> {
    async fn version(
        &self,
        _: Request<proto::VersionRequest>,
    ) -> Result<Response<proto::VersionResponse>, Status> {
        Ok(Response::new(proto::VersionResponse {
            version: "v1alpha1".to_owned(),
            runtime_name: "ferritor-csi-provider".to_owned(),
            runtime_version: env!("CARGO_PKG_VERSION").to_owned(),
        }))
    }

    async fn mount(
        &self,
        request: Request<proto::MountRequest>,
    ) -> Result<Response<proto::MountResponse>, Status> {
        self.mount_at(request.get_ref(), Instant::now())
            .await
            .map(Response::new)
    }
}

/// One identity's watch stream: ready once subscribed; every change drops
/// the identity's cached reads and listings it covers, a resync all of
/// them; ended (so the next mount opens another) when the stream ends.
async fn watch_stream(
    state: Arc<Mutex<State>>,
    identity: String,
    generation: u64,
    mut client: Client,
    paths: BTreeSet<SecretPath>,
    prefixes: BTreeSet<SecretPath>,
) {
    use ferritor_core::proto::v1::watch_secrets_response::Event;
    let lock = || state.lock().unwrap_or_else(PoisonError::into_inner);
    let request = pb::WatchSecretsRequest {
        paths: paths.iter().map(|p| p.as_str().to_owned()).collect(),
        prefixes: prefixes.iter().map(|p| p.as_str().to_owned()).collect(),
    };
    let opened = client
        .watch_secrets(request)
        .await
        .map_err(ServerError::from);
    metrics::provider().call("watch", call_result(opened.as_ref().map(|_| ())));
    let ended = match opened {
        Ok(response) => {
            let mut stream = response.into_inner();
            loop {
                match stream.message().await {
                    Ok(Some(message)) => {
                        let mut state = lock();
                        let current = state
                            .watches
                            .get(&identity)
                            .is_some_and(|w| w.generation == generation);
                        if !current {
                            return;
                        }
                        match message.event {
                            Some(Event::Ready(_)) => {
                                metrics::provider().watch_event("ready");
                                tracing::info!(identity, "watching for changes");
                                if let Some(watch) = state.watches.get_mut(&identity) {
                                    watch.ready = true;
                                }
                            }
                            Some(Event::Changed(changed)) => {
                                metrics::provider().watch_event("changed");
                                if let Ok(path) = SecretPath::parse(&changed.path) {
                                    state.reads.remove(&(identity.clone(), path.clone()));
                                    // Deleted, its pinned versions may be too.
                                    state.pinned.retain(|(who, pinned, _), _| {
                                        !(who == &identity && pinned == &path)
                                    });
                                    state.listings.retain(|(who, prefix), _| {
                                        !(who == &identity
                                            && (path == *prefix || path.is_under(prefix)))
                                    });
                                }
                                state.heard_ever += 1;
                                if let Some(watch) = state.watches.get_mut(&identity) {
                                    watch.heard += 1;
                                }
                            }
                            Some(Event::Resync(_)) => {
                                metrics::provider().watch_event("resync");
                                state.reads.retain(|(who, _), _| who != &identity);
                                state.pinned.retain(|(who, _, _), _| who != &identity);
                                state.listings.retain(|(who, _), _| who != &identity);
                                state.heard_ever += 1;
                                if let Some(watch) = state.watches.get_mut(&identity) {
                                    watch.heard += 1;
                                }
                            }
                            None => {}
                        }
                    }
                    Ok(None) => {
                        metrics::provider().watch_event("ended");
                        break "the stream ended".to_owned();
                    }
                    Err(status) => {
                        metrics::provider().watch_event("failed");
                        break ServerError::from(status).to_string();
                    }
                }
            }
        }
        Err(e) => {
            metrics::provider().watch_event("failed");
            e.to_string()
        }
    };
    tracing::info!(
        identity,
        reason = ended,
        "no watch stream; caching for the shared window"
    );
    let mut state = lock();
    if let Some(watch) = state.watches.get_mut(&identity)
        && watch.generation == generation
    {
        watch.ended = true;
        watch.ready = false;
        watch.ended_at = Some(Instant::now());
    }
}
