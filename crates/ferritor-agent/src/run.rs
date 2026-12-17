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
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferritor_core::path::SecretPath;
use ferritor_core::proto::v1 as pb;
use ferritor_core::proto::v1::watch_secrets_response::Event;

use crate::agent::{Agent, Revoked, error_chain};
use crate::config::Config;
use crate::metrics::MetricsOverrides;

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
/// names changed (looked at every [`RELOAD_CHECK`]), on Unix at SIGHUP
/// ([`Reloading::on_hangup`]), or when asked ([`Reloading::on_request`]:
/// the Windows service's `paramchange`).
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
    /// Someone else asking (the Windows service's `paramchange`), and what
    /// to log for it.
    requests: Option<(Arc<tokio::sync::Notify>, &'static str)>,
    /// The command line's or the environment's `[metrics]` settings, over
    /// the file's at every reload as at the first load.
    metrics: MetricsOverrides,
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
            requests: None,
            metrics: MetricsOverrides::default(),
        }
    }

    /// Puts `metrics` over the file's `[metrics]` at every reload (as the
    /// first load did).
    #[must_use]
    pub fn with_metrics(mut self, metrics: MetricsOverrides) -> Self {
        self.metrics = metrics;
        self
    }

    /// Reloads whenever `requests` is notified too (a notification while
    /// no one waits is kept for the next wait), logging `why`.
    #[must_use]
    pub fn on_request(mut self, requests: Arc<tokio::sync::Notify>, why: &'static str) -> Self {
        self.requests = Some((requests, why));
        self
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
            let requested = async {
                match &self.requests {
                    Some((requests, why)) => {
                        requests.notified().await;
                        *why
                    }
                    None => std::future::pending().await,
                }
            };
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
                why = requested => {
                    tracing::info!("{why}: reloading the config");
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
                .and_then(|text| {
                    Config::parse_overridden(text, &read, &self.metrics)
                        .map_err(|e| error_chain(&e))
                }),
            None => Config::load_overridden(&self.path, &self.metrics).map_err(|e| error_chain(&e)),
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
        let paths = agent.watch_paths(Instant::now());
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

/// The code `exec` exits with when `[exec] on_change = "exit"` stopped the
/// command for new values: `EX_TEMPFAIL`, "try again", so a supervisor
/// that restarts only failures restarts it.
pub const EXEC_CHANGED: i32 = 75;

/// How long a process group may take to go once sent SIGKILL.
#[cfg(unix)]
const KILLED_WITHIN: Duration = Duration::from_secs(5);

/// The longest variable (`NAME=value`) the kernel passes to a command:
/// Linux's `MAX_ARG_STRLEN`, 32 pages of 4 KiB. A longer one would fail the
/// command's start, so it's refused before a working command is stopped.
pub const MAX_VARIABLE_LEN: usize = 128 * 1024;

/// How `exec` was asked to stop: the same signal goes to its command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopSignal {
    Term,
    Int,
}

/// Why `exec` couldn't run its command.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    /// The first values weren't there (as `once`).
    #[error(transparent)]
    Once(#[from] OnceError),
    #[error("starting {program}")]
    Start {
        program: String,
        #[source]
        source: std::io::Error,
    },
    #[error("waiting for the command")]
    Wait(#[source] std::io::Error),
    /// Its process group didn't end even after SIGKILL: no new one is
    /// started beside it.
    #[error("the command's process group didn't end after SIGKILL")]
    Stuck,
    /// A variable too long for the kernel to pass on ([`MAX_VARIABLE_LEN`]).
    #[error("{0} is longer than the {MAX_VARIABLE_LEN} bytes an environment variable may be")]
    TooLong(String),
    /// Arguments and environment together over what the kernel takes at
    /// once (a quarter of the stack's limit).
    #[error(
        "the command's arguments and environment would take {size} bytes; the system takes \
         {limit} (a quarter of the stack's limit, `ulimit -s`, at most 6 MiB)"
    )]
    LaunchTooLarge { size: usize, limit: usize },
    /// `on_change = "restart"` with stdin a terminal: the command shares
    /// the agent's process group there, so a restart couldn't tell that
    /// what it started is gone before starting another.
    #[error(
        "on_change = \"restart\" needs stdin not to be a terminal (the command would share the \
         agent's process group, and a restart couldn't wait for what it started): use \"exit\" \
         or \"none\", or run it without a terminal"
    )]
    InteractiveRestart,
}

/// The command as `exec` runs it.
#[cfg(unix)]
struct Running {
    child: tokio::process::Child,
    /// Its process group, its own (signalled whole); `None` when it shares
    /// the agent's, on an interactive terminal (the terminal's foreground
    /// group is the agent's: a command in another group couldn't read it).
    group: Option<rustix::process::Pid>,
}

/// `ferritor-agent exec`: renders the config's outputs and `[exec]`'s
/// variables (retrying a transient failure for `wait`, as `once`), then
/// starts `command` with those variables added to the agent's own
/// environment, and keeps everything current as `run` does. When a
/// variable's value changes, `[exec] on_change` says what happens to the
/// running command (restarted with the new values by default). A stop
/// (SIGTERM or SIGINT, `stop`) is passed on to the command as that signal;
/// the agent exits with its exit code once it has ended (`128 + n` for one
/// ended by signal `n`). A stop before the first values are in starts
/// nothing. `interactive` (the agent's stdin is a terminal) keeps the
/// command in the agent's process group, so it can read the terminal, and
/// refuses `on_change = "restart"` ([`ExecError::InteractiveRestart`]).
#[cfg(unix)]
pub async fn exec(
    agent: &mut Agent,
    settings: &crate::config::Exec,
    command: &[std::ffi::OsString],
    wait: Duration,
    interactive: bool,
    reloading: Option<Reloading>,
    stop: impl std::future::Future<Output = StopSignal>,
) -> Result<i32, ExecError> {
    use std::task::Poll;
    if interactive && settings.on_change == crate::config::ExecChange::Restart {
        return Err(ExecError::InteractiveRestart);
    }
    let mut env = agent.env();
    tokio::pin!(stop);
    tokio::select! {
        // A stop already there wins over values already there.
        biased;
        _ = &mut stop => {
            tracing::info!("stopped before the command started");
            return Ok(0);
        }
        rendered = once(agent, wait) => rendered?,
    }
    let Some(set) = env.borrow_and_update().clone() else {
        // `once` returns only with every output rendered, `[exec]`'s too.
        return Err(ExecError::Wait(std::io::Error::other(
            "[exec]'s variables weren't rendered",
        )));
    };
    if let Poll::Ready(signal) =
        std::future::poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx))).await
    {
        tracing::info!(?signal, "stopped before the command started");
        return Ok(0);
    }
    fits(command, &set)?;
    let mut running = start(command, &set, interactive)?;
    let grace = settings.grace;
    let supervise = async {
        loop {
            tokio::select! {
                status = running.child.wait() => {
                    let code = exit_code(status.map_err(ExecError::Wait)?);
                    tracing::info!(code, "the command ended");
                    // What it left behind in its group goes with it.
                    end_group(&running, rustix::process::Signal::TERM, grace).await?;
                    return Ok(code);
                }
                changed = env.changed() => {
                    if changed.is_err() {
                        // The agent is gone: only `run` returning drops it.
                        std::future::pending::<()>().await;
                    }
                    match settings.on_change {
                        crate::config::ExecChange::Restart => {
                            // Never stop a working command for values it
                            // couldn't be started with.
                            let Some(checked) = env.borrow().clone() else { continue };
                            if let Err(e) = fits(command, &checked) {
                                tracing::error!(
                                    error = %e,
                                    "the variables changed but can't be passed on; the command \
                                     keeps the values it has"
                                );
                                continue;
                            }
                            tracing::info!("the variables changed; restarting the command");
                            let (status, asked) =
                                stop_command(&mut running, StopSignal::Term, grace, Some(stop.as_mut()))
                                    .await?;
                            // A stop that came meanwhile (passed on to the
                            // command): no new generation.
                            if let Some(signal) = asked {
                                tracing::info!(?signal, "stopped while restarting");
                                return Ok(status.map_or(0, exit_code));
                            }
                            if let Poll::Ready(signal) =
                                std::future::poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx))).await
                            {
                                tracing::info!(?signal, "stopped while restarting");
                                return Ok(status.map_or(0, exit_code));
                            }
                            // The latest values, more may have come while it
                            // stopped; if those can't be passed on, the ones
                            // checked before it was stopped: never left
                            // stopped for them.
                            let latest = env.borrow_and_update().clone();
                            let set = match latest {
                                Some(latest) if fits(command, &latest).is_ok() => latest,
                                Some(_) => {
                                    tracing::error!(
                                        "the latest variables can't be passed on; the command \
                                         starts with the ones before them"
                                    );
                                    checked
                                }
                                None => checked,
                            };
                            running = start(command, &set, interactive)?;
                        }
                        crate::config::ExecChange::Exit => {
                            tracing::info!("the variables changed; stopping the command and exiting");
                            let (status, asked) =
                                stop_command(&mut running, StopSignal::Term, grace, Some(stop.as_mut()))
                                    .await?;
                            // Asked to stop meanwhile: its code, as for any stop.
                            if let Some(signal) = asked {
                                tracing::info!(?signal, "stopped while exiting for new values");
                                return Ok(status.map_or(0, exit_code));
                            }
                            return Ok(EXEC_CHANGED);
                        }
                        crate::config::ExecChange::None => {
                            env.borrow_and_update();
                            tracing::warn!(
                                "the variables changed; the command keeps the values it started \
                                 with until it's restarted"
                            );
                        }
                    }
                }
                signal = &mut stop => {
                    tracing::info!(?signal, "stopping the command");
                    let (status, _) = stop_command(
                        &mut running,
                        signal,
                        grace,
                        None::<std::pin::Pin<&mut std::future::Pending<StopSignal>>>,
                    )
                    .await?;
                    return Ok(status.map_or(0, exit_code));
                }
            }
        }
    };
    tokio::select! {
        result = supervise => result,
        () = run(agent, reloading, std::future::pending()) => Ok(0),
    }
}

/// Starts `command` with `set` added to the agent's environment; its
/// standard streams are the agent's. In a process group of its own unless
/// stdin is a terminal. Killed if the agent goes first.
#[cfg(unix)]
fn start(
    command: &[std::ffi::OsString],
    set: &crate::agent::EnvSet,
    interactive: bool,
) -> Result<Running, ExecError> {
    use std::os::unix::ffi::OsStrExt as _;
    let program = command.first().cloned().unwrap_or_default();
    let mut process = tokio::process::Command::new(&program);
    process.args(command.iter().skip(1)).kill_on_drop(true);
    let own_group = !interactive;
    if own_group {
        process.process_group(0);
    }
    for name in &set.unset {
        process.env_remove(name);
    }
    for (name, value) in &set.vars {
        process.env(name, std::ffi::OsStr::from_bytes(value));
    }
    let child = process.spawn().map_err(|source| ExecError::Start {
        program: program.to_string_lossy().into_owned(),
        source,
    })?;
    tracing::info!(
        pid = child.id(),
        variables = set.vars.len(),
        "the command started"
    );
    let group = own_group
        .then(|| child.id().and_then(|id| i32::try_from(id).ok()))
        .flatten()
        .and_then(rustix::process::Pid::from_raw);
    Ok(Running { child, group })
}

/// Every variable short enough for the kernel to pass on, and the whole
/// launch (arguments and environment, the agent's own with `set` applied)
/// within what it takes at once ([`launch_limit`]).
#[cfg(unix)]
fn fits(command: &[std::ffi::OsString], set: &crate::agent::EnvSet) -> Result<(), ExecError> {
    if let Some((name, _)) = set
        .vars
        .iter()
        .find(|(name, value)| name.len() + 1 + value.len() + 1 > MAX_VARIABLE_LEN)
    {
        return Err(ExecError::TooLong(name.clone()));
    }
    let size = launch_size(command, std::env::vars_os(), set);
    let limit = launch_limit();
    if size > limit {
        return Err(ExecError::LaunchTooLarge { size, limit });
    }
    Ok(())
}

/// The bytes a launch takes of the kernel's limit: every argument and
/// variable with its NUL and its pointer (Linux's count), the variables
/// being `inherited` with `set`'s added and its `unset` left out.
#[cfg(unix)]
fn launch_size(
    command: &[std::ffi::OsString],
    inherited: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    set: &crate::agent::Env,
) -> usize {
    const POINTER: usize = std::mem::size_of::<usize>();
    let set_here = |name: &std::ffi::OsStr| {
        set.vars
            .iter()
            .any(|(n, _)| std::ffi::OsStr::new(n) == name)
            || set.unset.iter().any(|n| std::ffi::OsStr::new(n) == name)
    };
    let arguments: usize = command.iter().map(|a| a.len() + 1 + POINTER).sum();
    let kept: usize = inherited
        .filter(|(name, _)| !set_here(name))
        .map(|(name, value)| name.len() + 1 + value.len() + 1 + POINTER)
        .sum();
    let added: usize = set
        .vars
        .iter()
        .map(|(name, value)| name.len() + 1 + value.len() + 1 + POINTER)
        .sum();
    // The pointer arrays' terminating nulls.
    arguments + kept + added + 2 * POINTER
}

/// What Linux takes of arguments and environment at once: a quarter of the
/// stack's soft limit, at most three quarters of 8 MiB, at least 32 pages
/// ([`MAX_VARIABLE_LEN`]).
#[cfg(unix)]
fn launch_limit() -> usize {
    const MOST: usize = 6 << 20;
    let soft = rustix::process::getrlimit(rustix::process::Resource::Stack)
        .current
        .and_then(|soft| usize::try_from(soft).ok())
        .unwrap_or(usize::MAX);
    (soft / 4).clamp(MAX_VARIABLE_LEN, MOST)
}

/// Stops the command: `signal` to its group (or to it alone, sharing the
/// agent's), then `grace` later SIGKILL to whatever is left, and waits
/// until it's gone: never two generations at once. A `stop` coming in the
/// meantime is passed on to it as well, and returned. Its exit status,
/// unless waiting for it failed.
#[cfg(unix)]
async fn stop_command<F: std::future::Future<Output = StopSignal>>(
    running: &mut Running,
    signal: StopSignal,
    grace: Duration,
    mut stop: Option<std::pin::Pin<&mut F>>,
) -> Result<(Option<std::process::ExitStatus>, Option<StopSignal>), ExecError> {
    use rustix::process::{Pid, Signal, kill_process, kill_process_group};
    let group = running.group;
    let pid = running
        .child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .and_then(Pid::from_raw);
    let send = |signal: StopSignal| {
        let signal = signal_of(signal);
        match (group, pid) {
            (Some(group), _) => {
                kill_process_group(group, signal).ok();
            }
            (None, Some(pid)) => {
                kill_process(pid, signal).ok();
            }
            (None, None) => {}
        }
    };
    let deadline = tokio::time::Instant::now() + grace;
    send(signal);
    let mut asked = None;
    let waited = loop {
        tokio::select! {
            waited = tokio::time::timeout_at(deadline, running.child.wait()) => break waited,
            signal = async {
                match stop.as_mut() {
                    Some(stop) => stop.await,
                    None => std::future::pending().await,
                }
            }, if asked.is_none() => {
                tracing::info!(?signal, "passing the stop on to the command");
                send(signal);
                asked = Some(signal);
            }
        }
    };
    let status = match waited {
        Ok(status) => status.map_err(ExecError::Wait)?,
        Err(_) => {
            tracing::warn!(
                grace_secs = grace.as_secs(),
                "the command didn't stop in time; killing it"
            );
            match group {
                Some(group) => {
                    kill_process_group(group, Signal::KILL).ok();
                }
                None => {
                    running.child.start_kill().ok();
                }
            }
            match tokio::time::timeout(KILLED_WITHIN, running.child.wait()).await {
                Ok(status) => status.map_err(ExecError::Wait)?,
                Err(_) => return Err(ExecError::Stuck),
            }
        }
    };
    // What it left in its group goes too; a stop meanwhile reaches that.
    let cleanup = end_group_by(group, deadline);
    tokio::pin!(cleanup);
    loop {
        tokio::select! {
            ended = &mut cleanup => {
                ended?;
                break;
            }
            signal = async {
                match stop.as_mut() {
                    Some(stop) => stop.await,
                    None => std::future::pending().await,
                }
            }, if asked.is_none() => {
                tracing::info!(?signal, "passing the stop on to what the command left");
                // The group only: the command itself is reaped, its pid free.
                if let Some(group) = group {
                    kill_process_group(group, signal_of(signal)).ok();
                }
                asked = Some(signal);
            }
        }
    }
    Ok((Some(status), asked))
}

/// The signal a stop sends.
#[cfg(unix)]
fn signal_of(signal: StopSignal) -> rustix::process::Signal {
    match signal {
        StopSignal::Term => rustix::process::Signal::TERM,
        StopSignal::Int => rustix::process::Signal::INT,
    }
}

/// After the command itself ended: `signal` to what's left of its group,
/// SIGKILL `grace` later, and waits until none is left.
#[cfg(unix)]
async fn end_group(
    running: &Running,
    signal: rustix::process::Signal,
    grace: Duration,
) -> Result<(), ExecError> {
    if let Some(group) = running.group
        && rustix::process::test_kill_process_group(group).is_ok()
    {
        tracing::info!("stopping what the command left running");
        rustix::process::kill_process_group(group, signal).ok();
    }
    end_group_by(running.group, tokio::time::Instant::now() + grace).await
}

/// Waits until `group` is empty, SIGKILL at `deadline` to whatever is left,
/// then [`KILLED_WITHIN`] at most: [`ExecError::Stuck`] if it's still there.
#[cfg(unix)]
async fn end_group_by(
    group: Option<rustix::process::Pid>,
    deadline: tokio::time::Instant,
) -> Result<(), ExecError> {
    use rustix::process::{
        Signal, WaitOptions, kill_process_group, test_kill_process_group, waitpgid,
    };
    let Some(group) = group else { return Ok(()) };
    // Members that ended and are the agent's to reap (it's their parent, as
    // a container's PID 1 is of orphans): a zombie answers a probe, but
    // runs nothing. Called only once the command itself is reaped, so this
    // never takes its status from it.
    let reap = move || while let Ok(Some(_)) = waitpgid(group, WaitOptions::NOHANG) {};
    let gone = move |until: tokio::time::Instant| async move {
        loop {
            reap();
            if test_kill_process_group(group).is_err() {
                break;
            }
            if tokio::time::Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    };
    if gone(deadline).await {
        return Ok(());
    }
    tracing::warn!("what the command left running didn't stop in time; killing it");
    kill_process_group(group, Signal::KILL).ok();
    if gone(tokio::time::Instant::now() + KILLED_WITHIN).await {
        Ok(())
    } else {
        Err(ExecError::Stuck)
    }
}

/// A shell's convention: the exit code, or 128 + the signal that ended it.
#[cfg(unix)]
fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt as _;
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .unwrap_or(1)
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::OsString;

    use zeroize::Zeroizing;

    use super::*;
    use crate::agent::Env;

    const POINTER: usize = std::mem::size_of::<usize>();

    #[test]
    fn a_launch_counts_its_arguments_and_the_environment_it_gets() {
        let command: Vec<OsString> = vec!["a".into(), "bc".into()];
        let inherited = [
            (OsString::from("X"), OsString::from("1")),
            (OsString::from("Y"), OsString::from("22")),
            (OsString::from("Z"), OsString::from("333")),
        ];
        let set = Env {
            vars: vec![("Y".to_owned(), Zeroizing::new(b"4".to_vec()))],
            unset: vec!["X".to_owned()],
        };
        // "a\0" "bc\0", "Z=333\0" kept, "Y=4\0" set, each with its
        // pointer; X left out, Y's inherited value replaced; two nulls.
        assert_eq!(
            launch_size(&command, inherited.into_iter(), &set),
            (2 + POINTER) + (3 + POINTER) + (6 + POINTER) + (4 + POINTER) + 2 * POINTER
        );
        let limit = launch_limit();
        assert!((MAX_VARIABLE_LEN..=6 << 20).contains(&limit), "{limit}");
    }

    /// A variable without a value now isn't passed on even if the agent
    /// has it itself.
    #[tokio::test]
    async fn an_unset_variable_isnt_inherited() {
        let dir = std::env::temp_dir().join(format!("ferritor-run-unset-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("env");
        assert!(std::env::var_os("PATH").is_some());
        let set = std::sync::Arc::new(Env {
            vars: vec![("FERRITOR_SET".to_owned(), Zeroizing::new(b"v".to_vec()))],
            unset: vec!["PATH".to_owned()],
        });
        let command: Vec<OsString> = vec![
            "/bin/sh".into(),
            "-c".into(),
            "/usr/bin/env > \"$1\" || env > \"$1\"".into(),
            "sh".into(),
            out.clone().into(),
        ];
        let mut running = start(&command, &set, false).unwrap();
        running.child.wait().await.unwrap();
        let seen = std::fs::read_to_string(&out).unwrap();
        assert!(seen.lines().any(|l| l == "FERRITOR_SET=v"), "{seen}");
        assert!(!seen.lines().any(|l| l.starts_with("PATH=")), "{seen}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
