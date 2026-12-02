//! The two modes around [`Agent::poll`]: `once` (render, then exit) and
//! `run` (render, then keep the files current until stopped). `run` also
//! keeps a watch stream open (unless `watch = false`): a change of a
//! watched secret is read at once ([`Agent::changed`]); the regular rounds
//! go on beside it, further apart while it's ready
//! ([`Agent::round_interval`]) and back to the interval when it ends, so a
//! stream that can't be opened, or ends, costs latency, never a change.
//! `run` also reloads the config when its file changes, or at SIGHUP
//! ([`Reloading`]).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ferritor_core::path::SecretPath;
use ferritor_core::proto::v1 as pb;
use ferritor_core::proto::v1::watch_secrets_response::Event;

use crate::agent::{Agent, Revoked, error_chain};
use crate::config::Config;

/// Why `once` didn't finish.
#[derive(Debug, thiserror::Error)]
pub enum OnceError {
    /// Required secrets the server refused for good.
    #[error("refused by the server: {}", refused(.0))]
    Refused(Vec<(ferritor_core::path::SecretPath, Revoked)>),
    /// Required templates a filter refused to render with their inputs'
    /// values (the reasons are in the log).
    #[error("templates that can't be rendered with their inputs' values: {}", .0.join(", "))]
    Unrendered(Vec<String>),
    /// The server didn't let the render finish in time (unreachable,
    /// sealed, rate-limited…); the last failure is in the log.
    #[error("not rendered within {} s (see the log for the last failure)", .0.as_secs())]
    TimedOut(Duration),
}

fn refused(refused: &[(ferritor_core::path::SecretPath, Revoked)]) -> String {
    refused
        .iter()
        .map(|(path, kind)| format!("{path} ({kind:?})"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Renders every output once: done when every required secret is written.
/// Transient failures are retried until `wait` runs out; a required secret
/// refused for good fails at once (an init container is restarted anyway).
pub async fn once(agent: &mut Agent, wait: Duration) -> Result<(), OnceError> {
    let deadline = Instant::now() + wait;
    loop {
        agent.poll(Instant::now()).await;
        if agent.rendered() {
            return Ok(());
        }
        let refused = agent.refused_required();
        if !refused.is_empty() {
            return Err(OnceError::Refused(refused));
        }
        let unrendered = agent.unrendered_required();
        if !unrendered.is_empty() {
            return Err(OnceError::Unrendered(unrendered));
        }
        let wake = agent.next_wake(Instant::now()).min(deadline);
        if Instant::now() >= deadline {
            return Err(OnceError::TimedOut(wait));
        }
        tokio::time::sleep_until(wake.into()).await;
    }
}

/// How often `run` looks at the config file: an edit takes effect within
/// this, however far apart the rounds are.
pub const RELOAD_CHECK: Duration = Duration::from_secs(5);

/// A file's contents now, through a symlink (a ConfigMap's `..data` swap
/// included); `None` while it can't be read. The contents, not the file's
/// times or size: an edit that keeps those is a change too.
fn contents(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

/// What a reload depends on: the config file, and every template `source`
/// it names (as its text names them, even when it doesn't load).
#[derive(PartialEq, Eq)]
struct Snapshot {
    config: Option<Vec<u8>>,
    sources: Vec<(PathBuf, Option<Vec<u8>>)>,
}

impl Snapshot {
    fn take(path: &Path) -> Self {
        let config = contents(path);
        let sources = config
            .as_deref()
            .and_then(|text| std::str::from_utf8(text).ok())
            .map(crate::config::sources)
            .unwrap_or_default()
            .into_iter()
            .map(|source| {
                // Bounded: a source grown huge is a change, never read whole.
                let contents = crate::config::read_source(&source).ok();
                (source, contents)
            })
            .collect();
        Self { config, sources }
    }
}

/// When `run` reloads the config: its file or a template `source` it
/// names changed (looked at every [`RELOAD_CHECK`]), or, on Unix, at
/// SIGHUP ([`Reloading::on_hangup`]).
pub struct Reloading {
    path: PathBuf,
    /// The files as they were last loaded (or found not to load).
    snapshot: Snapshot,
    every: Duration,
    /// Kept across waits (a wait is dropped whenever something else
    /// happens first), so a busy watch stream can't keep putting it off.
    ticks: Option<tokio::time::Interval>,
    #[cfg(unix)]
    hangup: Option<tokio::signal::unix::Signal>,
}

impl Reloading {
    /// Watches the config file at `path` and its template sources, as they
    /// are now: read before the config is loaded from them, so an edit in
    /// between is a change.
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            snapshot: Snapshot::take(path),
            every: RELOAD_CHECK,
            ticks: None,
            #[cfg(unix)]
            hangup: None,
        }
    }

    /// Looks at the file this often instead (the tests).
    #[must_use]
    pub fn every(mut self, every: Duration) -> Self {
        self.every = every;
        self
    }

    /// Reloads at SIGHUP too. Once caught, SIGHUP no longer ends the
    /// process.
    #[cfg(unix)]
    pub fn on_hangup(&mut self) -> std::io::Result<()> {
        self.hangup = Some(tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::hangup(),
        )?);
        Ok(())
    }

    /// Resolves when a reload is asked for: the config file or a template
    /// source changed, or SIGHUP. What's compared is what
    /// [`Reloading::reload`] loads.
    async fn asked(&mut self) {
        let every = self.every;
        let ticks = self.ticks.get_or_insert_with(|| {
            let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticks
        });
        loop {
            #[cfg(unix)]
            let hangup = async {
                match &mut self.hangup {
                    Some(signal) => {
                        signal.recv().await;
                    }
                    None => std::future::pending().await,
                }
            };
            #[cfg(not(unix))]
            let hangup = std::future::pending::<()>();
            tokio::select! {
                _ = ticks.tick() => {
                    if Snapshot::take(&self.path) != self.snapshot {
                        return;
                    }
                }
                () = hangup => {
                    tracing::info!("SIGHUP: reloading the config");
                    return;
                }
            }
        }
    }

    /// Loads the config and applies it, all or nothing: a config that
    /// doesn't load, or an output it can't open, leaves the running one in
    /// force (logged, counted); the next change tries again. Whether it was
    /// applied.
    fn reload(&mut self, agent: &mut Agent, watching: &mut Watching) -> bool {
        let snapshot = Snapshot::take(&self.path);
        // The sources' bytes as compared, so a source changed back and forth
        // during the load can't leave a failed load looking current.
        let read = |path: &Path| match snapshot.sources.iter().find(|(source, _)| source == path) {
            Some((_, Some(bytes))) => Ok(bytes.clone()),
            Some((_, None)) => Err(std::io::Error::other("can't be read")),
            None => crate::config::read_source(path),
        };
        let loaded = match &snapshot.config {
            Some(text) => std::str::from_utf8(text)
                .map_err(|_| "not UTF-8".to_owned())
                .and_then(|text| Config::parse_with(text, &read).map_err(|e| error_chain(&e))),
            None => Config::load(&self.path).map_err(|e| error_chain(&e)),
        };
        self.snapshot = snapshot;
        let applied = match loaded {
            Err(error) => {
                tracing::error!(
                    path = %self.path.display(),
                    error,
                    "the config changed but doesn't load; still running the previous one"
                );
                false
            }
            Ok(config) => match agent.reload(config, Instant::now()) {
                Ok(reloaded) => {
                    if reloaded.reconnected || !agent.watches() {
                        watching.close(agent);
                    }
                    true
                }
                Err(e) => {
                    tracing::error!(
                        path = %self.path.display(),
                        error = %error_chain(&e),
                        "the new config can't be applied; still running the previous one"
                    );
                    false
                }
            },
        };
        crate::metrics::agent().config_reload(applied);
        applied
    }
}

/// [`Reloading::asked`], or never without one.
async fn reload_asked(reloading: &mut Option<Reloading>) {
    match reloading {
        Some(reloading) => reloading.asked().await,
        None => std::future::pending().await,
    }
}

/// The first wait before opening a watch again; it doubles up to the
/// interval.
const FIRST_WATCH_RETRY: Duration = Duration::from_secs(1);

/// The watch stream as `run` keeps it.
struct Watching {
    stream: Option<tonic::Streaming<pb::WatchSecretsResponse>>,
    /// The paths it covers (to open it again when they change).
    paths: Vec<String>,
    /// No attempt to open one before this.
    retry_at: Instant,
    backoff: Duration,
}

impl Watching {
    fn new() -> Self {
        Self {
            stream: None,
            paths: Vec::new(),
            retry_at: Instant::now(),
            backoff: FIRST_WATCH_RETRY,
        }
    }

    /// Opens (or reopens, for a changed set of paths) the stream when due.
    async fn keep_open(&mut self, agent: &mut Agent) {
        let paths = agent.watch_paths();
        if self.stream.is_some() && paths == self.paths {
            return;
        }
        if self.stream.take().is_some() {
            // It covered other paths: not those until a new one is ready.
            agent.set_watched(false, Instant::now());
        }
        if paths.is_empty() || Instant::now() < self.retry_at {
            return;
        }
        match agent.watch(paths.clone()).await {
            Ok(stream) => {
                tracing::info!(paths = paths.len(), "watching for changes");
                self.stream = Some(stream);
                self.paths = paths;
                self.backoff = FIRST_WATCH_RETRY;
            }
            Err(error) => self.failed(&error, agent.interval()),
        }
    }

    /// Closed (the connection it was on is gone, or watching was turned
    /// off): a new one is opened at once if watching.
    fn close(&mut self, agent: &mut Agent) {
        if self.stream.take().is_some() {
            agent.set_watched(false, Instant::now());
        }
        self.retry_at = Instant::now();
        self.backoff = FIRST_WATCH_RETRY;
    }

    /// Couldn't be opened.
    fn failed(&mut self, error: &str, interval: Duration) {
        crate::metrics::agent().watch_event("failed");
        self.ended(error, interval);
    }

    /// Gone (ended, failed, or never opened): tried again after the backoff.
    fn ended(&mut self, error: &str, interval: Duration) {
        tracing::warn!(
            error,
            retry_in_s = self.backoff.as_secs(),
            "no watch stream; the regular rounds go on"
        );
        self.stream = None;
        self.retry_at = Instant::now() + self.backoff;
        self.backoff = (self.backoff * 2).min(interval);
    }

    /// The next message, or never without a stream.
    async fn next(&mut self) -> Result<Option<pb::WatchSecretsResponse>, tonic::Status> {
        match &mut self.stream {
            Some(stream) => stream.message().await,
            None => std::future::pending().await,
        }
    }
}

/// Renders, then keeps the files current, until `stop` resolves (the files
/// stay as they are). `stop` ends it at once, also in the middle of a
/// round, of opening the watch stream or of reading a change, rather than
/// after it (a round against an unreachable server waits for the client's
/// timeouts): their awaits are the server's calls, and the files are
/// written only after them, without an await, so a step dropped there
/// leaves the files as the last write left them. With `reloading`, a
/// changed config is applied between rounds, and a round follows at once.
pub async fn run(
    agent: &mut Agent,
    mut reloading: Option<Reloading>,
    stop: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(stop);
    if reloading.is_some() {
        // Both results from 0, so the first failure is an increase.
        crate::metrics::agent().config_reloads_known();
    }
    let mut watching = Watching::new();
    loop {
        tokio::select! {
            _ = agent.poll(Instant::now()) => {}
            () = &mut stop => return,
        }
        loop {
            if agent.watches() {
                tokio::select! {
                    () = watching.keep_open(agent) => {}
                    () = &mut stop => return,
                }
            }
            let wake = agent.next_wake(Instant::now());
            // A watch that can't be opened yet is tried again then too.
            let wake = if agent.watches() && watching.stream.is_none() {
                wake.min(watching.retry_at.max(Instant::now()))
            } else {
                wake
            };
            tokio::select! {
                () = tokio::time::sleep_until(wake.into()) => {
                    if Instant::now() >= agent.next_wake(Instant::now()) {
                        break;
                    }
                }
                () = &mut stop => return,
                // Applied: a round at once, to write what changed. Not
                // applied: nothing changed, the rounds keep their times.
                () = reload_asked(&mut reloading) => {
                    if let Some(reloading) = &mut reloading
                        && reloading.reload(agent, &mut watching)
                    {
                        break;
                    }
                }
                message = watching.next() => match message {
                    // Subscribed: what changed before it is read by a round,
                    // and the rounds stretch while it lasts.
                    Ok(Some(pb::WatchSecretsResponse { event: Some(Event::Ready(_)) })) => {
                        crate::metrics::agent().watch_event("ready");
                        agent.set_watched(true, Instant::now());
                        break;
                    }
                    Ok(Some(pb::WatchSecretsResponse { event: Some(Event::Changed(changed)) })) => {
                        crate::metrics::agent().watch_event("changed");
                        if let Ok(path) = SecretPath::parse(&changed.path) {
                            let version = (changed.version > 0).then_some(changed.version);
                            tokio::select! {
                                _ = agent.changed(&path, version, Instant::now()) => {}
                                () = &mut stop => return,
                            }
                        }
                    }
                    // Changes may have been missed: a round reads them.
                    Ok(Some(pb::WatchSecretsResponse { event: Some(Event::Resync(_)) })) => {
                        crate::metrics::agent().watch_event("resync");
                        break;
                    }
                    Ok(Some(pb::WatchSecretsResponse { event: None })) => {}
                    Ok(None) => {
                        crate::metrics::agent().watch_event("ended");
                        watching.ended("the watch stream ended", agent.interval());
                        agent.set_watched(false, Instant::now());
                    }
                    Err(status) => {
                        let error = ferritor_client::ServerError::from(status).to_string();
                        crate::metrics::agent().watch_event("failed");
                        watching.ended(&error, agent.interval());
                        agent.set_watched(false, Instant::now());
                    }
                },
            }
        }
    }
}
