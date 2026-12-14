//! The loop's one round ([`Agent::poll`]): find out what changed, read
//! only that, write the sets that changed, tell the applications. Every
//! decision (what's due, what's backed off) is made against the `now` it's
//! given, so the tests can run minutes of polling without waiting.
//!
//! Refusals come in two kinds (`docs/src/content/docs/guides/agent.md`, "Failures"):
//!
//! - **transient** (the server unreachable, sealed, unverified, overloaded,
//!   rate-limited; a refused certificate): nobody decided anything about a
//!   secret. The round stops, the files stay, and the next round comes after
//!   a backoff from 1 s up to the interval (at least the server's retry
//!   time).
//! - **authoritative** (`PERMISSION_DENIED`, `NOT_FOUND`, a namespace gone,
//!   a path missing from its listing): someone decided. That secret backs
//!   off on its own, from the full interval at the first refusal, doubling
//!   up to ten intervals, never back to 1 s: replicas sharing an identity
//!   share its denial budget, and retries are what it counts. Its files
//!   follow their `on_revoked`.
//!
//! The state is kept per read, apart from the files: a read is one path
//! (pinned to a version or not, found by `get` or `list`) in one output,
//! read once however many files there use it, and each file knows which of
//! its read's values it holds.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferritor_client::{ServerError, Transport, answer};
use ferritor_core::messages::reason;
use ferritor_core::path::SecretPath;
use ferritor_core::proto::v1 as pb;
use ferritor_core::proto::v1::secrets_service_client::SecretsServiceClient;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tonic::Code;
use zeroize::Zeroizing;

use crate::config::{Config, Detect, OnRevoked, Output, ServerSettings};
use crate::connection::Connection;
use crate::files::{FilesError, OutputFile, Writer, WriterSettings};
use crate::metrics::{self, MetricsConfig, call_result};
use crate::notify;
use crate::template::{RenderError, Template};

/// The most a listing page holds (the server's maximum).
const PAGE_SIZE: u32 = 1000;
/// An authoritative refusal's backoff grows to this many intervals.
const MAX_REFUSAL_INTERVALS: u32 = 10;
/// The first transient backoff.
const FIRST_RETRY: Duration = Duration::from_secs(1);
/// While a watch stream vouches for every secret, rounds come this many
/// intervals apart ([`Agent::round_interval`])...
pub const WATCHED_STRETCH: u32 = 10;
/// ...but at most this far apart: an exchanged certificate (an hour) is
/// renewed by a round two thirds into its life, so a round at least every
/// ten minutes renews it in time, before its expiry ends the stream.
pub const WATCHED_ROUNDS_MAX: Duration = Duration::from_secs(600);

/// Why the server refused a call, for what to do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Nobody decided anything: retry soon, keep everything.
    Transient { retry_after: Option<Duration> },
    /// Someone decided: back off long, follow `on_revoked`.
    Authoritative(Revoked),
}

/// What an authoritative refusal was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Revoked {
    /// The identity may not read it (or list its prefix).
    PermissionDenied,
    /// Deleted, never stored, or its namespace gone.
    NotFound,
    /// The request itself is wrong (a bad path, a bad version): a config
    /// mistake the server caught.
    Invalid,
}

/// Sorts a server's refusal.
pub fn classify(error: &ServerError) -> Refusal {
    match error.code {
        Code::PermissionDenied => Refusal::Authoritative(Revoked::PermissionDenied),
        Code::NotFound => Refusal::Authoritative(Revoked::NotFound),
        Code::FailedPrecondition if error.reason.as_deref() == Some(reason::NO_NAMESPACE) => {
            Refusal::Authoritative(Revoked::NotFound)
        }
        Code::InvalidArgument => Refusal::Authoritative(Revoked::Invalid),
        // Unavailable, sealed, unverified, rate-limited, a refused
        // certificate, timeouts, a dropped connection, and anything new.
        _ => Refusal::Transient {
            retry_after: error.retry_after,
        },
    }
}

/// A value as last delivered.
struct Delivered {
    version: u32,
    value: Zeroizing<Vec<u8>>,
}

/// A secret's authoritative refusal, while it lasts.
#[derive(Clone, Copy)]
struct Refused {
    kind: Revoked,
    backoff: Duration,
    next_try: Instant,
    /// The server refused reading the secret itself, not a listing of its
    /// prefix (`detect = "list"`): only such a `PERMISSION_DENIED` is the
    /// path's, for its other reads to take. A listing denied says nothing
    /// about reading.
    read: bool,
}

/// One read of the server, shared by every file of its output that uses
/// it: its value, its refusal and its backoff.
struct ReadState {
    path: SecretPath,
    /// Pinned to this version (never refreshed), if given.
    version: Option<u32>,
    detect: Detect,
    delivered: Option<Delivered>,
    refused: Option<Refused>,
    /// Moves on whenever `delivered` changes, so a file can tell whether
    /// it holds the value as it is now.
    generation: u64,
    /// Every file using it says `on_revoked = "remove"`: a refusal drops
    /// the value, so it's read again once readable. With a file that
    /// keeps it, the value stays for that one.
    removes: bool,
    /// Some file using it says `on_revoked = "remove"`: a refusal ends only
    /// with the value read again, never by a listing alone (listing needs
    /// `list`, not `read`), or that file would come back from the value
    /// another file kept.
    removes_any: bool,
    /// The value came from a server the agent no longer uses (a reload
    /// changed the server settings): read again even if pinned.
    unconfirmed: bool,
}

impl ReadState {
    fn new(path: SecretPath, version: Option<u32>, detect: Detect) -> Self {
        Self {
            path,
            version,
            detect,
            delivered: None,
            refused: None,
            generation: 0,
            removes: true,
            removes_any: false,
            unconfirmed: false,
        }
    }

    fn same_as(&self, path: &SecretPath, version: Option<u32>, detect: Detect) -> bool {
        &self.path == path && self.version == version && self.detect == detect
    }

    fn set_delivered(&mut self, delivered: Option<Delivered>) {
        self.delivered = delivered;
        self.generation += 1;
    }

    fn due(&self, now: Instant) -> bool {
        if self.version.is_some() && self.delivered.is_some() && !self.unconfirmed {
            // Pinned and delivered: never asked again.
            return false;
        }
        self.refused
            .as_ref()
            .is_none_or(|refused| now >= refused.next_try)
    }
}

/// What a file holds.
#[derive(Clone, PartialEq, Eq)]
enum Content {
    /// Its one read's value (`[[output.secret]]`).
    Secret,
    /// Its reads' values rendered (`[[output.template]]`).
    Template(Template),
}

/// One file of an output: its reads, and what it holds.
struct FileState {
    file: String,
    mode: u32,
    required: bool,
    on_revoked: OnRevoked,
    content: Content,
    /// Its reads, in its output's `reads`: a secret's one, a template's one
    /// per input (in [`Template::inputs`]' order: a path at its latest
    /// version, or pinned to one).
    reads: Vec<usize>,
    /// The reads' generations the file holds (it's there, or, for a
    /// template that couldn't be rendered, known not to be), if any.
    in_file: Option<Vec<u64>>,
    /// The generations a render of the template was refused at: logged
    /// once, and the file left out until an input changes.
    unrendered: Option<Vec<u64>>,
}

impl FileState {
    /// A read's value as this file should show it now: nothing while it's
    /// refused if the file says `on_revoked = "remove"`.
    fn shown<'a>(&self, read: &'a ReadState) -> Option<&'a Delivered> {
        if self.on_revoked == OnRevoked::Remove && read.refused.is_some() {
            return None;
        }
        read.delivered.as_ref()
    }

    /// The generations the file should hold: every read's shown value, or
    /// none at all (a template is never rendered half done).
    fn wanted(&self, reads: &[ReadState]) -> Option<Vec<u64>> {
        self.reads
            .iter()
            .map(|&i| {
                let read = reads.get(i)?;
                self.shown(read).map(|_| read.generation)
            })
            .collect()
    }

    /// The file's contents now: `None` while it has none to show, an error
    /// for a template a filter refused to render.
    fn contents(&self, reads: &[ReadState]) -> Option<Result<Zeroizing<Vec<u8>>, RenderError>> {
        self.wanted(reads)?;
        match &self.content {
            Content::Secret => {
                let read = reads.get(*self.reads.first()?)?;
                Some(Ok(self.shown(read)?.value.clone()))
            }
            Content::Template(template) => Some(template.render_within(
                |path, version| {
                    self.reads
                        .iter()
                        .filter_map(|&i| reads.get(i))
                        .find(|read| &read.path == path && read.version == version)
                        .and_then(|read| self.shown(read))
                        .map(|delivered| delivered.value.as_slice())
                },
                MAX_RENDERED_LEN,
            )),
        }
    }

    /// Whether `other` is this file with the same content from the same
    /// reads, so what it held carries over a reload.
    fn same_as(&self, reads: &[ReadState], other: &FileState, other_reads: &[ReadState]) -> bool {
        let identity = |file: &FileState,
                        reads: &[ReadState]|
         -> Option<Vec<(SecretPath, Option<u32>, Detect)>> {
            file.reads
                .iter()
                .map(|&i| reads.get(i).map(|r| (r.path.clone(), r.version, r.detect)))
                .collect()
        };
        self.file == other.file
            && self.content == other.content
            && identity(self, reads).is_some_and(|mine| identity(other, other_reads) == Some(mine))
    }
}

/// The longest file a template renders to: refused before anything is
/// reserved (a placeholder repeated through a long template would copy its
/// value as many times), and left out like a value its filter refuses.
pub const MAX_RENDERED_LEN: usize = 16 << 20;

/// The variables `exec`'s command gets, as last rendered.
pub type EnvSet = Arc<Env>;

/// `[exec]`'s variables: those with a value (by name), and those without
/// one now (refused, or not rendered), which the command doesn't get even
/// if the agent has them itself.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Env {
    pub vars: Vec<(String, Zeroizing<Vec<u8>>)>,
    pub unset: Vec<String>,
}

/// Where an output's set goes: its directory, or (`[exec]`, [`Output::env`])
/// memory, for `exec` to start its command with.
enum Sink {
    Dir(Box<Writer>),
    Env(tokio::sync::watch::Sender<Option<EnvSet>>),
}

impl Sink {
    /// Writes `files`, the set of an output whose files are `names`.
    fn write<'a>(
        &mut self,
        files: &[OutputFile],
        names: impl Iterator<Item = &'a str>,
    ) -> Result<(), FilesError> {
        match self {
            Sink::Dir(writer) => writer.write(files),
            Sink::Env(env) => {
                let mut vars: Vec<(String, Zeroizing<Vec<u8>>)> = files
                    .iter()
                    .map(|f| (f.name.clone(), f.contents.clone()))
                    .collect();
                let mut unset: Vec<String> = names
                    .filter(|name| !files.iter().any(|f| f.name == *name))
                    .map(str::to_owned)
                    .collect();
                // By name, so a reload that only reorders `[[exec.env]]`
                // isn't a difference.
                vars.sort_by(|a, b| a.0.cmp(&b.0));
                unset.sort();
                let set = Env { vars, unset };
                // Told only of a difference: a new version with the same
                // bytes rewrites a set, but mustn't restart the command.
                env.send_if_modified(|current| {
                    if current.as_deref() == Some(&set) {
                        return false;
                    }
                    *current = Some(Arc::new(set));
                    true
                });
                Ok(())
            }
        }
    }

    fn write_status(&self, status: &impl serde::Serialize, mode: u32) -> Result<(), FilesError> {
        match self {
            Sink::Dir(writer) => writer.write_status(status, mode),
            // No directory: the logs and the metrics say how it is.
            Sink::Env(_) => Ok(()),
        }
    }
}

struct OutputState {
    config: Output,
    writer: Sink,
    reads: Vec<ReadState>,
    files: Vec<FileState>,
    /// Whether a set was ever written (the first render is done).
    written: bool,
    /// A write began and didn't finish: what the directory holds is
    /// unknown (a write can fail after its swap), so the next one writes
    /// the whole set again whatever the files' generations say.
    unsettled: bool,
}

impl OutputState {
    fn new(config: Output, writer: Sink) -> Self {
        let mut reads: Vec<ReadState> = Vec::new();
        let mut read_of = |path: &SecretPath, version: Option<u32>, detect: Detect| {
            // A pinned version is asked for by its number, never listed: one
            // read of it whatever `detect` its files say.
            let detect = if version.is_some() {
                Detect::Get
            } else {
                detect
            };
            match reads.iter().position(|r| r.same_as(path, version, detect)) {
                Some(read) => read,
                None => {
                    reads.push(ReadState::new(path.clone(), version, detect));
                    reads.len() - 1
                }
            }
        };
        let mut files = Vec::with_capacity(config.secrets.len() + config.templates.len());
        for secret in &config.secrets {
            files.push(FileState {
                file: secret.file.clone(),
                mode: secret.mode,
                required: secret.required,
                on_revoked: secret.on_revoked,
                content: Content::Secret,
                reads: vec![read_of(&secret.path, secret.version, secret.detect)],
                in_file: None,
                unrendered: None,
            });
        }
        for template in &config.templates {
            files.push(FileState {
                file: template.file.clone(),
                mode: template.mode,
                required: template.required,
                on_revoked: template.on_revoked,
                content: Content::Template(template.template.clone()),
                reads: template
                    .template
                    .inputs()
                    .into_iter()
                    .map(|(path, version)| read_of(path, version, template.detect))
                    .collect(),
                in_file: None,
                unrendered: None,
            });
        }
        for file in &files {
            let removes = file.on_revoked == OnRevoked::Remove;
            for &i in &file.reads {
                if let Some(read) = reads.get_mut(i) {
                    read.removes &= removes;
                    read.removes_any |= removes;
                }
            }
        }
        Self {
            config,
            writer,
            reads,
            files,
            written: false,
            unsettled: false,
        }
    }

    /// Some file doesn't hold what it should (a new value, a value gone or
    /// back), the first set isn't written yet, or the last write failed.
    fn changed(&self) -> bool {
        !self.written
            || self.unsettled
            || self
                .files
                .iter()
                .any(|f| f.in_file != f.wanted(&self.reads))
    }

    /// The files' names and modes, sorted: what a reload compares to tell
    /// whether the set must be written again though no value changed.
    fn layout(&self) -> Vec<(String, u32)> {
        let mut layout: Vec<(String, u32)> = self
            .files
            .iter()
            .map(|f| (f.file.clone(), f.mode))
            .collect();
        layout.sort_unstable();
        layout
    }

    /// Its writer, and what a reload carries over from the rest.
    fn split(self) -> (Sink, Before) {
        let layout = self.layout();
        let Self {
            writer,
            reads,
            files,
            written,
            unsettled,
            ..
        } = self;
        (
            writer,
            Before {
                reads,
                files,
                layout,
                written,
                unsettled,
            },
        )
    }

    /// After a reload, takes over what `previous` (the same `dir` before
    /// it) knew: each read's value, refusal and backoff where the read is
    /// the same (path, version, `detect`), each file's generation where the
    /// file has the same name and read, and whether a set was written. A
    /// read that isn't the same keeps a `PERMISSION_DENIED` backoff of the
    /// path's from anywhere (`denied`): that's what the identity's denial
    /// budget counts. The set is written again if its files' names or modes
    /// changed, its group (`regroup`), or a file's reads (another path,
    /// version or `detect`) or template: its name never keeps the old
    /// value, even while the new one has none.
    fn carry_over(
        &mut self,
        mut previous: Before,
        denied: &[(SecretPath, Refused)],
        regroup: bool,
    ) {
        for read in &mut self.reads {
            match previous
                .reads
                .iter_mut()
                .find(|p| p.same_as(&read.path, read.version, read.detect))
            {
                Some(old) => {
                    read.delivered = old.delivered.take();
                    read.refused = old.refused.take();
                    read.generation = old.generation;
                    read.unconfirmed = old.unconfirmed;
                }
                None => read.refused = denied_for(denied, read),
            }
        }
        // A name that held another read's (or template's) value: that
        // value must go, even while the new one has none.
        let mut reread = false;
        for file in &mut self.files {
            let same = previous
                .files
                .iter()
                .find(|old| file.same_as(&self.reads, old, &previous.reads));
            let in_file = same.and_then(|old| old.in_file.clone());
            // A template left out for its values stays left out (and said
            // so) until they change.
            file.unrendered = same.and_then(|old| old.unrendered.clone());
            reread |= in_file.is_none()
                && previous
                    .files
                    .iter()
                    .any(|old| old.file == file.file && old.in_file.is_some());
            file.in_file = in_file;
        }
        self.written = previous.written;
        self.unsettled =
            previous.unsettled || regroup || reread || self.layout() != previous.layout;
    }

    /// A new output after a reload: only the paths' `PERMISSION_DENIED`
    /// backoffs carry over (see [`OutputState::carry_over`]).
    fn carry_denied(&mut self, denied: &[(SecretPath, Refused)]) {
        for read in &mut self.reads {
            read.refused = denied_for(denied, read);
        }
    }
}

/// An output as it was before a reload, its writer aside.
struct Before {
    reads: Vec<ReadState>,
    files: Vec<FileState>,
    layout: Vec<(String, u32)>,
    written: bool,
    unsettled: bool,
}

/// `read`'s path's `PERMISSION_DENIED` refusal before a reload, if any: a
/// read's for any read of the path, a listing's only for a read that
/// would make that listing (unpinned, `detect = "list"`), since a listing
/// denied says nothing about reading.
fn denied_for(denied: &[(SecretPath, Refused)], read: &ReadState) -> Option<Refused> {
    denied
        .iter()
        .filter(|(p, refused)| p == &read.path && takes(refused, read))
        .map(|(_, refused)| *refused)
        .max_by_key(|refused| refused.next_try)
}

/// Every path's read denial in force at `now`: a `PERMISSION_DENIED` the
/// server gave a read (never a listing), held by a read of any output or
/// kept by a reload for a read since removed, the latest ending of each.
/// A path in it is asked about by none of its reads until it ends, so a
/// path costs one denial of the identity's budget however it's read.
fn read_denials<'a>(
    reads: impl Iterator<Item = &'a ReadState>,
    kept: &[(SecretPath, Refused)],
    now: Instant,
) -> HashMap<SecretPath, Refused> {
    let mut denied: HashMap<SecretPath, Refused> = HashMap::new();
    let held = reads.filter_map(|read| read.refused.map(|refused| (&read.path, refused)));
    let kept = kept.iter().map(|(path, refused)| (path, *refused));
    for (path, refused) in held.chain(kept) {
        if refused.read && refused.kind == Revoked::PermissionDenied && now < refused.next_try {
            denied
                .entry(path.clone())
                .and_modify(|latest| {
                    if refused.next_try > latest.next_try {
                        *latest = refused;
                    }
                })
                .or_insert(refused);
        }
    }
    denied
}

/// Whether `read` takes a denial of its path: a read's always, a listing's
/// only if it lists (unpinned, `detect = "list"`).
fn takes(refused: &Refused, read: &ReadState) -> bool {
    refused.read || (read.detect == Detect::List && read.version.is_none())
}

/// How a reload treats an output of the new config.
enum Prepared {
    /// As it was (`dir`, `group`, `allow_disk`): the old one's index.
    Same(usize),
    /// The same `dir`, another `group` or `allow_disk`, checked.
    Changed(usize, WriterSettings),
    /// A new `dir`, opened (or `[exec]` added).
    New(Sink),
}

/// Why a reload was refused (nothing of it applied).
#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    /// An output couldn't be opened or checked.
    #[error(transparent)]
    Files(#[from] FilesError),
    /// `[exec]` added or removed: only a restart changes what the process
    /// is (`exec` runs a command, `run` doesn't).
    #[error("{0}")]
    Exec(&'static str),
}

/// What a reload changed, for `run`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reloaded {
    /// The server or its credentials' files changed: a new connection, so
    /// a watch stream on the old one goes.
    pub reconnected: bool,
    /// Outputs (by `dir`) the new config added.
    pub added: usize,
    /// Outputs it no longer has: left as they are, no longer updated.
    pub removed: usize,
}

/// The configured secrets by state ([`Agent::secret_counts`]): one per
/// read, so a path two files of an output use counts once.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SecretCounts {
    /// Readable, and its value in every file using it.
    pub current: u64,
    /// Refused for good; its file per `on_revoked`.
    pub refused: u64,
    /// Neither yet: not read, or not written (the first set incomplete, a
    /// write that failed).
    pub pending: u64,
}

/// The configured templates by state ([`Agent::template_counts`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TemplateCounts {
    /// Rendered in its file from its inputs' latest values.
    pub current: u64,
    /// Rendered, an input refused for good and kept (`on_revoked = "keep"`).
    pub stale: u64,
    /// Its file removed (or never written): an input refused for good, and
    /// `on_revoked = "remove"` or nothing of it to keep.
    pub removed: u64,
    /// Not yet: an input not read yet, or not written yet.
    pub pending: u64,
    /// A filter refused an input's value: its file left out.
    pub failed: u64,
}

/// What a round did, for the loop and the tests.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Round {
    /// Calls made (each an audited decision on the server).
    pub calls: u32,
    /// Sets written.
    pub written: u32,
    /// The round stopped on a transient refusal.
    pub transient: bool,
}

/// The agent's state across rounds.
pub struct Agent {
    interval: Duration,
    watch: bool,
    /// A watch stream is ready and covers every secret that can change:
    /// the rounds are only its safety net, and stretch
    /// ([`Agent::round_interval`]).
    watched: bool,
    connection: Connection,
    outputs: Vec<OutputState>,
    /// While a transient refusal lasts: when to try again, and the current
    /// backoff.
    retry: Option<(Instant, Duration)>,
    /// When the next regular round is due.
    next_round: Option<Instant>,
    last_success: Option<OffsetDateTime>,
    last_error: Option<String>,
    jitter: Jitter,
    /// `[metrics]` as the agent started: a reload can't change it.
    metrics: MetricsConfig,
    /// `PERMISSION_DENIED` backoffs of paths a reload left no read for,
    /// until they end: a path removed and added back by later reloads is
    /// still asked for no sooner.
    denied: Vec<(SecretPath, Refused)>,
    /// `[exec]`'s variables as last rendered (the one channel across
    /// reloads, so `exec` keeps one receiver).
    env: tokio::sync::watch::Sender<Option<EnvSet>>,
    /// `[exec]` as the agent started: a reload can't add or remove it, nor
    /// change how its command is run.
    exec: Option<crate::config::Exec>,
}

impl Agent {
    /// Opens every output directory (checking it's in memory unless
    /// allowed) and prepares the connection; nothing is sent yet.
    pub fn new(config: Config) -> Result<Self, FilesError> {
        let (env, _) = tokio::sync::watch::channel(None);
        let mut outputs = Vec::with_capacity(config.outputs.len());
        for output in config.outputs {
            let writer = if output.env {
                Sink::Env(env.clone())
            } else {
                Sink::Dir(Box::new(Writer::open(
                    &output.dir,
                    output.group.as_ref(),
                    output.allow_disk,
                )?))
            };
            outputs.push(OutputState::new(output, writer));
        }
        Ok(Self {
            interval: config.interval,
            watch: config.watch,
            watched: false,
            connection: Connection::new(config.server),
            outputs,
            retry: None,
            next_round: None,
            last_success: None,
            last_error: None,
            jitter: Jitter::new(),
            metrics: config.metrics,
            denied: Vec::new(),
            env,
            exec: config.exec,
        })
    }

    /// Replaces the config with `config`, checked whole at load: all or
    /// nothing. Every output is checked first (a new `dir` opened as at
    /// startup, a changed `group` or `allow_disk` checked again); one
    /// refused, the error is returned and nothing has changed. Then the
    /// state carries over by read (output, path, version, `detect`), and a
    /// `PERMISSION_DENIED` backoff to any read of its path: never a backoff
    /// reset. Outputs no longer in the config are left as they are, and
    /// the next round reads what's new and writes what changed. `[metrics]`
    /// takes a restart.
    pub fn reload(&mut self, config: Config, now: Instant) -> Result<Reloaded, ReloadError> {
        match (&self.exec, &config.exec) {
            (None, Some(_)) => {
                return Err(ReloadError::Exec(
                    "[exec] added: only `ferritor-agent exec` runs a command, started so",
                ));
            }
            (Some(_), None) => {
                return Err(ReloadError::Exec(
                    "[exec] removed: its command's variables would no longer be kept current; \
                     that takes a restart",
                ));
            }
            _ => {}
        }
        let mut prepared = Vec::with_capacity(config.outputs.len());
        for output in &config.outputs {
            let key = crate::config::dir_key(&output.dir);
            let old = self
                .outputs
                .iter()
                .position(|o| crate::config::dir_key(&o.config.dir) == key);
            prepared.push(
                match old.and_then(|i| self.outputs.get(i).map(|o| (i, o))) {
                    Some((i, old))
                        if old.config.group == output.group
                            && old.config.allow_disk == output.allow_disk =>
                    {
                        Prepared::Same(i)
                    }
                    Some((i, old)) => match &old.writer {
                        Sink::Dir(writer) => Prepared::Changed(
                            i,
                            writer.check(output.group.as_ref(), output.allow_disk)?,
                        ),
                        // Never: `[exec]`'s are fixed.
                        Sink::Env(_) => Prepared::Same(i),
                    },
                    None if output.env => Prepared::New(Sink::Env(self.env.clone())),
                    None => Prepared::New(Sink::Dir(Box::new(Writer::open(
                        &output.dir,
                        output.group.as_ref(),
                        output.allow_disk,
                    )?))),
                },
            );
        }

        // Nothing can fail from here on.
        let mut reloaded = Reloaded::default();
        let mut denied: Vec<(SecretPath, Refused)> = self
            .outputs
            .iter()
            .flat_map(|o| &o.reads)
            .filter_map(|r| {
                r.refused
                    .filter(|refused| refused.kind == Revoked::PermissionDenied)
                    .map(|refused| (r.path.clone(), refused))
            })
            .chain(std::mem::take(&mut self.denied))
            .filter(|(_, refused)| refused.next_try > now)
            .collect();
        let mut old: Vec<Option<OutputState>> = std::mem::take(&mut self.outputs)
            .into_iter()
            .map(Some)
            .collect();
        for (output, prepared) in config.outputs.into_iter().zip(prepared) {
            let (previous, writer, regroup) = match prepared {
                Prepared::Same(i) => match old.get_mut(i).and_then(Option::take) {
                    Some(previous) => {
                        let (writer, before) = previous.split();
                        (Some(before), writer, false)
                    }
                    None => continue,
                },
                Prepared::Changed(i, settings) => match old.get_mut(i).and_then(Option::take) {
                    Some(previous) => {
                        // Only a new group changes the files: `allow_disk`
                        // alone rewrites nothing.
                        let regroup = previous.config.group != output.group;
                        let (mut writer, before) = previous.split();
                        if let Sink::Dir(writer) = &mut writer {
                            writer.apply(settings);
                        }
                        (Some(before), writer, regroup)
                    }
                    None => continue,
                },
                Prepared::New(writer) => (None, writer, false),
            };
            let mut state = OutputState::new(output, writer);
            match previous {
                Some(previous) => state.carry_over(previous, &denied, regroup),
                None => {
                    tracing::info!(dir = %state.config.dir.display(), "a new output");
                    reloaded.added += 1;
                    state.carry_denied(&denied);
                }
            }
            self.outputs.push(state);
        }
        for gone in old.into_iter().flatten() {
            tracing::warn!(
                dir = %gone.config.dir.display(),
                "no longer in the config: its files are left as they are, and no longer updated"
            );
            reloaded.removed += 1;
        }

        if &config.server != self.connection.settings() {
            tracing::info!(
                server = config.server.addr(),
                "the server settings changed; connecting again"
            );
            self.connection = Connection::new(config.server);
            // A transient backoff was the old server's, and so are the
            // values: even a pinned one is read again from the new one.
            self.retry = None;
            for read in self.outputs.iter_mut().flat_map(|o| &mut o.reads) {
                read.unconfirmed = read.delivered.is_some();
            }
            reloaded.reconnected = true;
        }
        // Kept until a read of the path holds it: another `PERMISSION_DENIED`
        // of the same kind (a read's, a listing's) lasting at least as long.
        denied.retain(|(path, refused)| {
            !self
                .outputs
                .iter()
                .flat_map(|o| &o.reads)
                .filter(|r| &r.path == path)
                .filter_map(|r| r.refused)
                .any(|held| {
                    held.kind == Revoked::PermissionDenied
                        && held.read == refused.read
                        && held.next_try >= refused.next_try
                })
        });
        self.denied = denied;
        if config.interval != self.interval {
            self.interval = config.interval;
            let soon = now + self.jitter.spread(self.round_interval());
            self.next_round = Some(self.next_round.map_or(soon, |at| at.min(soon)));
        }
        self.watch = config.watch;
        if !self.watch {
            self.set_watched(false, now);
        }
        if config.metrics != self.metrics {
            tracing::warn!(
                "[metrics] changed: that takes a restart; the rest of the config is applied"
            );
        }
        if config.exec != self.exec {
            tracing::warn!(
                "[exec]'s on_change or grace_secs changed: that takes a restart; its variables \
                 and the rest of the config are applied"
            );
        }
        tracing::info!(
            outputs = self.outputs.len(),
            added = reloaded.added,
            removed = reloaded.removed,
            "config reloaded"
        );
        self.count_secrets();
        Ok(reloaded)
    }

    /// `[exec]`'s variables: `None` until its first set is rendered, then
    /// each set as rendered (a reload keeps the channel).
    pub fn env(&self) -> tokio::sync::watch::Receiver<Option<EnvSet>> {
        self.env.subscribe()
    }

    /// Whether `run` keeps a watch stream open (`watch` in the config).
    pub fn watches(&self) -> bool {
        self.watch
    }

    /// The interval between regular rounds.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// The time between regular rounds now: the interval, or while a watch
    /// stream vouches for every secret, [`WATCHED_STRETCH`] times it, at
    /// most [`WATCHED_ROUNDS_MAX`] (and never less than the interval). The
    /// rounds then only catch what a stream can't tell (one that ended
    /// unnoticed); a refused secret's backoff and a transient retry keep
    /// their own times.
    pub fn round_interval(&self) -> Duration {
        if self.watched {
            (self.interval * WATCHED_STRETCH)
                .min(WATCHED_ROUNDS_MAX)
                .max(self.interval)
        } else {
            self.interval
        }
    }

    /// Whether a ready watch stream covers every secret that can change
    /// (`run` says so at its `ready`, and when it ends). Losing one brings
    /// the next round within an interval of `now`.
    pub fn set_watched(&mut self, watched: bool, now: Instant) {
        metrics::agent().watch_ready(watched);
        if self.watched && !watched {
            let soon = now + self.jitter.spread(self.interval);
            self.next_round = Some(self.next_round.map_or(soon, |at| at.min(soon)));
        }
        self.watched = watched;
    }

    /// Whether every output's first set is written.
    pub fn rendered(&self) -> bool {
        self.outputs.iter().all(|o| o.written)
    }

    /// A required secret refused for good, a file of it left without a
    /// value (never delivered, or taken away by `on_revoked = "remove"`):
    /// what `once` fails on at once (`run` keeps retrying it, slowly).
    pub fn refused_required(&self) -> Vec<(SecretPath, Revoked)> {
        let mut refused = Vec::new();
        for output in &self.outputs {
            for file in output.files.iter().filter(|f| f.required) {
                for read in file.reads.iter().filter_map(|&i| output.reads.get(i)) {
                    if let Some(r) = read.refused.as_ref()
                        && file.shown(read).is_none()
                        && !refused.iter().any(|(p, _)| p == &read.path)
                    {
                        refused.push((read.path.clone(), r.kind));
                    }
                }
            }
        }
        refused
    }

    /// Required templates of a first set not yet written that a filter
    /// refused to render with their inputs' values (a newline for `line`,
    /// say): nothing changes that but a new value, so `once` fails on it at
    /// once.
    pub fn unrendered_required(&self) -> Vec<String> {
        self.outputs
            .iter()
            .filter(|o| !o.written)
            .flat_map(|o| {
                o.files.iter().filter(|f| {
                    f.required && f.unrendered.is_some() && f.unrendered == f.wanted(&o.reads)
                })
            })
            .map(|f| f.file.clone())
            .collect()
    }

    /// When to call [`Agent::poll`] next: after a transient backoff if one
    /// is running, else at the next regular round, or sooner if a refused
    /// secret's backoff ends first.
    pub fn next_wake(&self, now: Instant) -> Instant {
        if let Some((at, _)) = self.retry {
            return at;
        }
        let regular = self.next_round.unwrap_or(now);
        self.outputs
            .iter()
            .flat_map(|o| &o.reads)
            .filter_map(|r| r.refused.as_ref().map(|refused| refused.next_try))
            .filter(|at| *at > now)
            .fold(regular, Instant::min)
    }

    /// One round at `now`. Nothing happens before a transient backoff ends.
    pub async fn poll(&mut self, now: Instant) -> Round {
        let mut round = Round::default();
        if self.retry.is_some_and(|(at, _)| now < at) {
            return round;
        }
        // Measured on the clock, for the metric only: nothing is decided by it.
        let started = Instant::now();
        match self.fetch(now, &mut round).await {
            Ok(()) => {
                self.retry = None;
                self.last_success = Some(OffsetDateTime::now_utc());
                self.last_error = None;
            }
            Err(failure) => {
                round.transient = true;
                self.connection.reset();
                let backoff = self
                    .retry
                    .map_or(FIRST_RETRY, |(_, backoff)| (backoff * 2).min(self.interval));
                let wait = self
                    .jitter
                    .spread(backoff)
                    .max(failure.retry_after.unwrap_or_default());
                tracing::warn!(error = %failure.message, retry_in_ms = wait.as_millis(), "round failed; the files stay as they are");
                self.last_error = Some(failure.message);
                self.retry = Some((now + wait, backoff));
            }
        }
        self.next_round = Some(now + self.jitter.spread(self.round_interval()));
        self.write_changed(&mut round);
        // The writes, their notifications and the status files included.
        metrics::agent().round(round.transient, started.elapsed());
        round
    }

    /// Writes every set that changed, and each output's status file.
    fn write_changed(&mut self, round: &mut Round) {
        for output in &mut self.outputs {
            match write_if_changed(output) {
                Ok(true) => {
                    round.written += 1;
                    metrics::agent().write(true);
                }
                Ok(false) => {}
                Err(e) => {
                    metrics::agent().write(false);
                    tracing::error!(dir = %output.config.dir.display(), error = %error_chain(&e), "writing the files failed");
                    self.last_error = Some(error_chain(&e));
                }
            }
            write_status(output, self.last_success, self.last_error.as_deref());
        }
        self.count_secrets();
    }

    /// The secrets' states, for the gauge.
    fn count_secrets(&self) {
        let counts = self.secret_counts();
        metrics::agent().secrets(counts.current, counts.refused, counts.pending);
        let templates = self.template_counts();
        metrics::agent().templates(&templates);
    }

    /// The templates by state, as `ferritor.agent.templates` shows them.
    pub fn template_counts(&self) -> TemplateCounts {
        let mut counts = TemplateCounts::default();
        for output in &self.outputs {
            for file in output
                .files
                .iter()
                .filter(|f| matches!(f.content, Content::Template(_)))
            {
                let wanted = file.wanted(&output.reads);
                let refused = file
                    .reads
                    .iter()
                    .filter_map(|&i| output.reads.get(i))
                    .any(|r| r.refused.is_some());
                let state = if file.unrendered.is_some() && file.unrendered == wanted {
                    &mut counts.failed
                } else if output.unsettled {
                    // A write didn't finish: what the file holds is unknown.
                    &mut counts.pending
                } else if wanted.is_none() {
                    if refused {
                        &mut counts.removed
                    } else {
                        &mut counts.pending
                    }
                } else if !output.written || output.unsettled || file.in_file != wanted {
                    &mut counts.pending
                } else if refused {
                    &mut counts.stale
                } else {
                    &mut counts.current
                };
                *state += 1;
            }
        }
        counts
    }

    /// The secrets by state, as `ferritor.agent.secrets` shows them: current
    /// only once its value is in its file (not while the first set waits
    /// for a required secret, nor after a write that failed).
    pub fn secret_counts(&self) -> SecretCounts {
        let mut counts = SecretCounts::default();
        for output in &self.outputs {
            for (index, read) in output.reads.iter().enumerate() {
                // A write that didn't finish may have left any file out.
                let in_files = !output.unsettled
                    && read.delivered.is_some()
                    && output
                        .files
                        .iter()
                        .filter_map(|f| f.reads.iter().position(|&i| i == index).map(|at| (f, at)))
                        .all(|(f, at)| {
                            f.unrendered.is_none()
                                && f.in_file.as_ref().and_then(|held| held.get(at))
                                    == Some(&read.generation)
                        });
                match (&read.refused, in_files) {
                    (Some(_), _) => counts.refused += 1,
                    (None, true) => counts.current += 1,
                    (None, false) => counts.pending += 1,
                }
            }
        }
        counts
    }

    /// What a watch stream should cover: every secret that can change (not
    /// pinned) and isn't refused for good right now, nor its path's read
    /// denied at `now` (`read_denials`, a pinned read's or one a reload kept
    /// included): a watch needs read on every path it names, so one refused
    /// path would refuse the stream. Sorted, so a change of the set is a
    /// change of the list.
    pub fn watch_paths(&self, now: Instant) -> Vec<String> {
        let reads = || self.outputs.iter().flat_map(|o| &o.reads);
        let denied = read_denials(reads(), &self.denied, now);
        let mut paths: Vec<String> = reads()
            .filter(|r| r.version.is_none() && r.refused.is_none())
            .filter(|r| !denied.contains_key(&r.path))
            .map(|r| r.path.as_str().to_owned())
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// A watch stream for `paths`, on the current connection.
    pub async fn watch(
        &mut self,
        paths: Vec<String>,
    ) -> Result<tonic::Streaming<pb::WatchSecretsResponse>, String> {
        let mut client = self
            .connection
            .client()
            .await
            .map_err(|e| error_chain(&e))?;
        let opened = client
            .watch_secrets(pb::WatchSecretsRequest {
                paths,
                prefixes: Vec::new(),
            })
            .await
            .map(tonic::Response::into_inner)
            .map_err(ServerError::from);
        metrics::agent().call("watch", call_result(opened.as_ref().map(|_| ())));
        opened.map_err(|e| e.to_string())
    }

    /// The watch said `path`'s live version is `version` now (`None`: no
    /// live version): reads it at once if that isn't what its files hold,
    /// as a round would, and writes the sets that changed. A transient
    /// failure is left to the next round.
    pub async fn changed(
        &mut self,
        path: &SecretPath,
        version: Option<u32>,
        now: Instant,
    ) -> Round {
        let mut round = Round::default();
        let stale = self.outputs.iter().flat_map(|o| &o.reads).any(|r| {
            &r.path == path
                && r.version.is_none()
                && r.due(now)
                && r.delivered.as_ref().map(|d| d.version) != version
        });
        if !stale {
            return round;
        }
        // The path's read denial in force: the change's latest reads take
        // it rather than ask (a pinned read's, a removed read's).
        if let Some(refused) = read_denials(
            self.outputs.iter().flat_map(|o| &o.reads),
            &self.denied,
            now,
        )
        .remove(path)
        {
            for read in self
                .outputs
                .iter_mut()
                .flat_map(|o| &mut o.reads)
                .filter(|r| &r.path == path && r.version.is_none() && r.due(now))
            {
                take_refusal(read, refused);
            }
            self.write_changed(&mut round);
            return round;
        }
        let mut client = match self.connection.client().await {
            Ok(client) => client,
            Err(e) => {
                tracing::warn!(error = %error_chain(&e), "reading a change failed; the next round will");
                round.transient = true;
                return round;
            }
        };
        round.calls += 1;
        let reply = answer(
            client
                .get_secret(pb::GetSecretRequest {
                    path: path.as_str().to_owned(),
                    version: 0,
                })
                .await,
        );
        metrics::agent().call("get", call_result(reply.as_ref().map(|_| ())));
        let interval = self.interval;
        for output in &mut self.outputs {
            for read in output
                .reads
                .iter_mut()
                .filter(|r| &r.path == path && r.version.is_none())
            {
                match &reply {
                    Ok(reply) => accept(read, reply.clone()),
                    Err(e) => match classify(e) {
                        Refusal::Authoritative(kind) => {
                            refuse(read, kind, now, interval, true);
                        }
                        Refusal::Transient { .. } => round.transient = true,
                    },
                }
            }
        }
        if round.transient {
            if let Err(e) = &reply {
                tracing::warn!(path = %path, error = %e, "reading a change failed; the next round will");
            }
            self.connection.reset();
        }
        self.write_changed(&mut round);
        round
    }

    /// Asks the server about every due secret; stops at the first
    /// transient refusal.
    async fn fetch(&mut self, now: Instant, round: &mut Round) -> Result<(), Failure> {
        let mut client = self.connection.client().await.map_err(|e| Failure {
            message: error_chain(&e),
            retry_after: e.retry_after(),
        })?;
        let interval = self.interval;
        // A path's read denial in force is its every read's, taken as it is
        // rather than asked again: in this round, after one a transient
        // failure cut short, or kept by a reload.
        let mut denied = read_denials(
            self.outputs.iter().flat_map(|o| &o.reads),
            &self.denied,
            now,
        );
        for output in &mut self.outputs {
            let listed = list(&mut client, output, now, round).await?;
            for read in &mut output.reads {
                if !read.due(now) {
                    continue;
                }
                let version = match (read.version, read.detect) {
                    (Some(pinned), _) => pinned,
                    (None, Detect::Get) => 0,
                    (None, Detect::List) => match listed.get(&read.path) {
                        // Under a prefix whose listing was refused: that
                        // refusal is this read's.
                        Some(Listed::Refused(kind)) => {
                            refuse(read, *kind, now, interval, false);
                            continue;
                        }
                        Some(Listed::Version(listed)) => {
                            // A value from a server the agent no longer
                            // uses is read again, whatever version it lists.
                            let unchanged = !read.unconfirmed
                                && read
                                    .delivered
                                    .as_ref()
                                    .is_some_and(|d| d.version == *listed);
                            if unchanged && !(read.removes_any && read.refused.is_some()) {
                                read.refused = None;
                                continue;
                            }
                            *listed
                        }
                        // Not in its listing: no live version.
                        None => {
                            refuse(read, Revoked::NotFound, now, interval, false);
                            continue;
                        }
                    },
                };
                // About to ask: not while the path's read denial is in force.
                // After a listing's own outcome, so a listing denied keeps
                // its own backoff.
                if let Some(refused) = denied.get(&read.path) {
                    take_refusal(read, *refused);
                    continue;
                }
                round.calls += 1;
                let reply = answer(
                    client
                        .get_secret(pb::GetSecretRequest {
                            path: read.path.as_str().to_owned(),
                            version,
                        })
                        .await,
                );
                metrics::agent().call("get", call_result(reply.as_ref().map(|_| ())));
                match reply {
                    Ok(reply) => accept(read, reply),
                    Err(e) => match classify(&e) {
                        Refusal::Authoritative(kind) => {
                            refuse(read, kind, now, interval, true);
                            if let Some(refused) =
                                read.refused.filter(|r| r.kind == Revoked::PermissionDenied)
                            {
                                denied.insert(read.path.clone(), refused);
                            }
                        }
                        Refusal::Transient { retry_after } => {
                            return Err(Failure {
                                message: e.to_string(),
                                retry_after,
                            });
                        }
                    },
                }
            }
        }
        Ok(())
    }
}

/// A round stopped by a transient refusal.
struct Failure {
    message: String,
    retry_after: Option<Duration>,
}

/// A listing's answer for one path.
enum Listed {
    Version(u32),
    /// The listing itself was refused for good.
    Refused(Revoked),
}

/// Lists `output`'s prefixes whose secrets are due, every page, into path
/// → version. A prefix of more than one page is warned about: each page is
/// a call and an audited decision.
async fn list(
    client: &mut SecretsServiceClient<Transport>,
    output: &OutputState,
    now: Instant,
    round: &mut Round,
) -> Result<HashMap<SecretPath, Listed>, Failure> {
    let mut listed = HashMap::new();
    for prefix in &output.config.list_prefixes {
        let due = output.reads.iter().any(|r| {
            r.detect == Detect::List && r.version.is_none() && r.path.is_under(prefix) && r.due(now)
        });
        if !due {
            continue;
        }
        let mut token = String::new();
        let mut pages = 0_u32;
        loop {
            round.calls += 1;
            pages += 1;
            let reply = answer(
                client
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
            metrics::agent().call("list", call_result(reply.as_ref().map(|_| ())));
            let page = match reply {
                Ok(page) => page,
                Err(e) => match classify(&e) {
                    Refusal::Authoritative(kind) => {
                        for read in &output.reads {
                            if read.path.is_under(prefix) {
                                listed.insert(read.path.clone(), Listed::Refused(kind));
                            }
                        }
                        break;
                    }
                    Refusal::Transient { retry_after } => {
                        return Err(Failure {
                            message: e.to_string(),
                            retry_after,
                        });
                    }
                },
            };
            for secret in page.secrets {
                if let Ok(path) = SecretPath::parse(&secret.path) {
                    listed.insert(path, Listed::Version(secret.version));
                }
            }
            if page.next_page_token.is_empty() {
                break;
            }
            token = page.next_page_token;
        }
        if pages > 1 {
            tracing::warn!(prefix = %prefix, pages, "listing took more than one page, each an audited call: narrow list_prefix to the application's own secrets");
        }
    }
    Ok(listed)
}

/// A value read: delivered if new, and any refusal is over. A set is
/// rewritten only if a file's content changes (a new version or value, or
/// a value `on_revoked = "remove"` took away coming back), never because a
/// refusal ended: with `keep`, the file already holds it, and a rewrite
/// would tell the application of a change that isn't one.
fn accept(read: &mut ReadState, reply: pb::GetSecretResponse) {
    let Some(secret) = reply.secret else { return };
    let version = secret.metadata.map_or(0, |m| m.version);
    let value = Zeroizing::new(secret.value);
    read.unconfirmed = false;
    if let Some(refused) = read.refused.take() {
        tracing::info!(path = %read.path, was = ?refused.kind, version, "readable again");
    }
    let changed = read
        .delivered
        .as_ref()
        .is_none_or(|d| d.version != version || d.value != value);
    if changed {
        tracing::info!(path = %read.path, version, "new version");
        read.set_delivered(Some(Delivered { version, value }));
    }
}

/// An authoritative refusal: the read backs off from the full interval,
/// doubling up to ten intervals; its files follow their `on_revoked`.
/// `asked`: the server refused reading it (not its prefix's listing).
fn refuse(read: &mut ReadState, kind: Revoked, now: Instant, interval: Duration, asked: bool) {
    let backoff = match &read.refused {
        None => interval,
        Some(refused) => (refused.backoff * 2).min(interval * MAX_REFUSAL_INTERVALS),
    };
    take_refusal(
        read,
        Refused {
            kind,
            backoff,
            next_try: now + backoff,
            read: asked,
        },
    );
}

/// `refused` becomes `read`'s: its files follow their `on_revoked`.
fn take_refusal(read: &mut ReadState, refused: Refused) {
    if read.refused.as_ref().is_none_or(|r| r.kind != refused.kind) {
        tracing::warn!(
            path = %read.path,
            refused = ?refused.kind,
            removes = read.removes,
            delivered = read.delivered.is_some(),
            "refused by the server; retrying slowly"
        );
    }
    read.refused = Some(refused);
    if read.removes && read.delivered.is_some() {
        read.set_delivered(None);
    }
}

/// Writes `output`'s set if something changed and the set can be written
/// (the first one only once every required file has a value); tells the
/// application after every write but the first. Returns whether it wrote.
/// A template a filter refuses to render is left out of the set (logged
/// once per set of input values), as a file without a value is.
fn write_if_changed(output: &mut OutputState) -> Result<bool, FilesError> {
    if !output.changed() {
        return Ok(false);
    }
    let mut files = Vec::with_capacity(output.files.len());
    let mut complete = true;
    for file in &mut output.files {
        match file.contents(&output.reads) {
            None => {
                file.unrendered = None;
                complete &= !file.required;
            }
            Some(Ok(contents)) => {
                file.unrendered = None;
                files.push(OutputFile {
                    name: file.file.clone(),
                    contents,
                    mode: file.mode,
                });
            }
            Some(Err(error)) => {
                let wanted = file.wanted(&output.reads);
                if file.unrendered != wanted {
                    tracing::error!(
                        dir = %output.config.dir.display(),
                        file = %file.file,
                        %error,
                        "the template can't be rendered with its inputs' values; its file is left out"
                    );
                }
                file.unrendered = wanted;
                complete &= !file.required;
            }
        }
    }
    if !(output.written || complete) {
        return Ok(false);
    }
    output.unsettled = true;
    output
        .writer
        .write(&files, output.files.iter().map(|f| f.file.as_str()))?;
    output.unsettled = false;
    let reads = &output.reads;
    for file in &mut output.files {
        file.in_file = file.wanted(reads);
    }
    let first = !output.written;
    output.written = true;
    tracing::info!(dir = %output.config.dir.display(), files = files.len(), "files written");
    if !first {
        notify::changed(&output.config.notify);
    }
    Ok(true)
}

#[derive(serde::Serialize)]
struct Status<'a> {
    last_success: Option<String>,
    last_error: Option<&'a str>,
    rendered: bool,
    secrets: Vec<SecretStatus<'a>>,
    /// Only with templates, so a status without them reads as before.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    templates: Vec<TemplateStatus<'a>>,
}

#[derive(serde::Serialize)]
struct SecretStatus<'a> {
    path: &'a str,
    file: &'a str,
    /// The version in the file, if any.
    version: Option<u32>,
    /// While the server refuses it for good.
    refused: Option<Revoked>,
}

/// A template's file: whether it's in the set, and its inputs (never the
/// rendered content).
#[derive(serde::Serialize)]
struct TemplateStatus<'a> {
    file: &'a str,
    /// Whether its file holds it rendered.
    rendered: bool,
    inputs: Vec<InputStatus<'a>>,
}

#[derive(serde::Serialize)]
struct InputStatus<'a> {
    path: &'a str,
    /// The version the template pins, if it does (one path may be an
    /// input twice: its latest version and a pinned one).
    #[serde(skip_serializing_if = "Option::is_none")]
    pinned: Option<u32>,
    /// The version rendered into the file, if it is.
    version: Option<u32>,
    refused: Option<Revoked>,
}

fn write_status(
    output: &OutputState,
    last_success: Option<OffsetDateTime>,
    last_error: Option<&str>,
) {
    let reads = |file: &'_ FileState| {
        file.reads
            .iter()
            .filter_map(|&i| output.reads.get(i))
            .collect::<Vec<_>>()
    };
    let mut secrets = Vec::new();
    let mut templates = Vec::new();
    for file in &output.files {
        match file.content {
            Content::Secret => secrets.extend(reads(file).into_iter().map(|r| SecretStatus {
                path: r.path.as_str(),
                file: &file.file,
                version: file.shown(r).map(|d| d.version),
                refused: r.refused.as_ref().map(|refused| refused.kind),
            })),
            Content::Template(_) => {
                // Not while a write is unsettled: what the directory holds
                // then is unknown.
                let rendered = output.written
                    && !output.unsettled
                    && file.unrendered.is_none()
                    && file.in_file.is_some()
                    && file.in_file == file.wanted(&output.reads);
                templates.push(TemplateStatus {
                    file: &file.file,
                    rendered,
                    inputs: reads(file)
                        .into_iter()
                        .map(|r| InputStatus {
                            path: r.path.as_str(),
                            pinned: r.version,
                            version: file.shown(r).filter(|_| rendered).map(|d| d.version),
                            refused: r.refused.as_ref().map(|refused| refused.kind),
                        })
                        .collect(),
                });
            }
        }
    }
    let status = Status {
        last_success: last_success.and_then(|t| t.format(&Rfc3339).ok()),
        last_error,
        rendered: output.written,
        secrets,
        templates,
    };
    let mode = output
        .files
        .iter()
        .map(|f| f.mode)
        .fold(crate::config::DEFAULT_FILE_MODE, |a, b| a | b);
    if let Err(e) = output.writer.write_status(&status, mode) {
        tracing::warn!(dir = %output.config.dir.display(), error = %error_chain(&e), "writing the status file failed");
    }
}

/// `error: source: source…`.
pub fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut chain = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        let message = s.to_string();
        if !chain.contains(&message) {
            chain.push_str(": ");
            chain.push_str(&message);
        }
        source = s.source();
    }
    chain
}

/// Spreads waits by ±10 %, so agents started together don't poll in step.
/// Not security-relevant: seeded from the clock and the process id.
struct Jitter(u64);

impl Jitter {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        Self(u64::from(nanos) ^ (u64::from(std::process::id()) << 32) | 1)
    }

    fn spread(&mut self, base: Duration) -> Duration {
        // xorshift64
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        // 0.9 to 1.1 of the base, in thousandths.
        let thousandths = 900 + u32::try_from(self.0 % 201).unwrap_or(100);
        base * thousandths / 1000
    }
}

impl ServerSettings {
    pub(crate) fn files(&self) -> Vec<&std::path::Path> {
        match self {
            Self::Plain(_) => Vec::new(),
            Self::Tls { ca, cert, key, .. } => vec![ca.as_path(), cert.as_path(), key.as_path()],
            // The certificate is exchanged again before it ages (see
            // `Connection`); the token file is read at each exchange.
            Self::Exchange { source, .. } => vec![source.ca.as_path()],
        }
    }
}
