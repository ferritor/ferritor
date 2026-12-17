//! The agent's configuration (TOML), checked as a whole when it loads: a
//! mistake refuses to start, with what's wrong, rather than surfacing as a
//! missing file in the application later. Unknown keys are refused too.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use crate::files::Group;
use ferritor_client::exchange::TokenSource;
use ferritor_core::path::SecretPath;
use serde::Deserialize;

use crate::metrics::{MetricsConfig, MetricsOverrides, RawMetrics};
use crate::template::Template;

/// The default poll interval (`interval_secs`), and its bounds.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);
pub const MIN_INTERVAL: Duration = Duration::from_secs(5);
pub const MAX_INTERVAL: Duration = Duration::from_secs(86_400);

/// A file's mode unless the config gives one: owner and group may read.
pub const DEFAULT_FILE_MODE: u32 = 0o440;

/// The longest template (`content`, or its `source` file).
pub const MAX_TEMPLATE_LEN: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {}", .path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parsing the configuration")]
    Parse(#[source] toml::de::Error),
    /// What's wrong and where (`output 1, secret billing/app/x: …`).
    #[error("{0}")]
    Invalid(String),
}

/// How the agent finds out a secret changed (see `docs/src/content/docs/guides/agent.md`): `get` reads
/// every secret each interval (needs `read`), `list` lists their prefixes
/// and reads only what moved (needs `list` too).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Detect {
    #[default]
    Get,
    List,
}

/// What happens to a secret's file once the server refuses it for good
/// (`PERMISSION_DENIED`, `NOT_FOUND`): kept as last delivered, or removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnRevoked {
    #[default]
    Keep,
    Remove,
}

/// A signal the agent may send an application on a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    Hup,
    Int,
    Term,
    Usr1,
    Usr2,
}

impl Signal {
    fn parse(name: &str) -> Option<Self> {
        Some(match name.strip_prefix("SIG").unwrap_or(name) {
            "HUP" => Self::Hup,
            "INT" => Self::Int,
            "TERM" => Self::Term,
            "USR1" => Self::Usr1,
            "USR2" => Self::Usr2,
            _ => return None,
        })
    }
}

/// Which process a signal goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignalTarget {
    /// The pid in this file, read at each change.
    PidFile(PathBuf),
    /// Every process with this name (across containers only with a shared
    /// process namespace).
    Process(String),
}

/// How the application learns its files changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Notify {
    /// It re-reads them itself.
    #[default]
    Nothing,
    Signal {
        signal: Signal,
        target: SignalTarget,
    },
    /// Run in the agent's own environment (for a sidecar, its container).
    Command(Vec<String>),
}

/// Where the server is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerSettings {
    /// `http://`: dev mode, loopback only.
    Plain(String),
    Tls {
        addr: String,
        ca: PathBuf,
        cert: PathBuf,
        key: PathBuf,
    },
    /// `https://`, with a certificate from the server's token exchange
    /// (workload identity) instead of files.
    Exchange { addr: String, source: TokenSource },
}

impl ServerSettings {
    /// The address, for logs.
    pub fn addr(&self) -> &str {
        match self {
            Self::Plain(addr) | Self::Tls { addr, .. } | Self::Exchange { addr, .. } => addr,
        }
    }
}

/// One secret rendered into one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secret {
    pub path: SecretPath,
    /// The file's name in the output directory.
    pub file: String,
    pub mode: u32,
    /// Pinned to this version (never refreshed), if given.
    pub version: Option<u32>,
    /// Without it, the first render fails (`once` exits non-zero).
    pub required: bool,
    pub on_revoked: OnRevoked,
    pub detect: Detect,
}

/// One `[[output.template]]`: several secrets rendered into one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateFile {
    /// The file's name in the output directory.
    pub file: String,
    pub mode: u32,
    pub template: Template,
    /// The file it was read from, if not inline (`content`): a reload
    /// reads it again.
    pub source: Option<PathBuf>,
    /// Without it, the first render fails (`once` exits non-zero).
    pub required: bool,
    /// What happens once one of its inputs is refused for good.
    pub on_revoked: OnRevoked,
    /// How its inputs' changes are found.
    pub detect: Detect,
}

/// One directory of files, swapped as a set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub dir: PathBuf,
    /// The files' and directories' group: on Unix a gid (the agent must be
    /// a member; unset, the directory's, `fsGroup` in Kubernetes), on
    /// Windows an account or group name given read access (unset, only the
    /// agent's account, SYSTEM and Administrators).
    pub group: Option<Group>,
    /// Write to a directory that isn't in memory (tmpfs, ramfs). Required
    /// on Windows, which has no memory-backed filesystem.
    pub allow_disk: bool,
    pub notify: Notify,
    pub secrets: Vec<Secret>,
    pub templates: Vec<TemplateFile>,
    /// What `list` detection lists, for the secrets that use it: the
    /// output's `list_prefix`, or the distinct parents of their paths.
    pub list_prefixes: Vec<SecretPath>,
    /// `[exec]`'s variables (`dir` is [`EXEC_DIR`]): its templates are the
    /// variables, named by `file`, kept in memory for `exec`'s command,
    /// never written anywhere.
    pub env: bool,
}

/// The `dir` `[exec]`'s output goes by: never a directory (an output's
/// `dir` is absolute), so it never matches one.
pub const EXEC_DIR: &str = "[exec]";

/// The longest `[exec]` may wait for its command to stop (`grace_secs`).
pub const MAX_EXEC_GRACE: Duration = Duration::from_secs(600);

/// What `exec` does once a variable's value changes: a running process
/// can't take a new environment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecChange {
    /// Stop the command (SIGTERM, then SIGKILL after `grace_secs`) and
    /// start it again with the new values.
    #[default]
    Restart,
    /// Stop the command and exit with it, for a supervisor to start both
    /// again.
    Exit,
    /// Log it; the command keeps the values it started with.
    None,
}

/// `[exec]`: how `exec` runs its command (the variables are an output of
/// the config's, [`Output::env`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exec {
    pub on_change: ExecChange,
    /// How long a stopped command has between SIGTERM and SIGKILL.
    pub grace: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub server: ServerSettings,
    pub interval: Duration,
    /// Keep a watch stream open (`run`), to hear of a change at once
    /// rather than at the next round.
    pub watch: bool,
    pub outputs: Vec<Output>,
    /// `[metrics]`: the exporter, and where the scrape is served.
    pub metrics: MetricsConfig,
    /// `[exec]`, for `ferritor-agent exec` only; its variables are the
    /// last of `outputs`.
    pub exec: Option<Exec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: String,
    ca: Option<PathBuf>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    token_file: Option<PathBuf>,
    exchange: Option<String>,
    interval_secs: Option<u64>,
    watch: Option<bool>,
    #[serde(default)]
    detect: Detect,
    #[serde(default)]
    output: Vec<RawOutput>,
    metrics: Option<RawMetrics>,
    exec: Option<RawExec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExec {
    on_change: Option<ExecChange>,
    grace_secs: Option<u64>,
    list_prefix: Option<String>,
    on_revoked: Option<OnRevoked>,
    #[serde(default)]
    env: Vec<RawEnv>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnv {
    name: String,
    value: String,
    required: Option<bool>,
    on_revoked: Option<OnRevoked>,
    detect: Option<Detect>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOutput {
    dir: PathBuf,
    group: Option<Group>,
    #[serde(default)]
    allow_disk: bool,
    list_prefix: Option<String>,
    on_revoked: Option<OnRevoked>,
    mode: Option<u32>,
    on_change: Option<RawOnChange>,
    #[serde(default)]
    secret: Vec<RawSecret>,
    #[serde(default)]
    template: Vec<RawTemplate>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTemplate {
    file: String,
    content: Option<String>,
    source: Option<PathBuf>,
    mode: Option<u32>,
    required: Option<bool>,
    on_revoked: Option<OnRevoked>,
    detect: Option<Detect>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOnChange {
    signal: Option<String>,
    pid_file: Option<PathBuf>,
    process: Option<String>,
    command: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecret {
    path: String,
    file: Option<String>,
    mode: Option<u32>,
    version: Option<u32>,
    required: Option<bool>,
    on_revoked: Option<OnRevoked>,
    detect: Option<Detect>,
}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::load_overridden(path, &MetricsOverrides::default())
    }

    /// As [`Config::load`], `metrics` over the file's `[metrics]`.
    pub fn load_overridden(path: &Path, metrics: &MetricsOverrides) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::parse_overridden(&text, &read_source, metrics)
    }

    /// Parses `text`, reading its templates' `source` files.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        Self::parse_with(text, &read_source)
    }

    /// Parses `text`, its templates' `source` files' bytes from `read`
    /// (a reload: the bytes it compared, so what it loads is what it saw).
    pub fn parse_with(text: &str, read: ReadSource<'_>) -> Result<Self, ConfigError> {
        Self::parse_overridden(text, read, &MetricsOverrides::default())
    }

    /// As [`Config::parse_with`], `metrics` (the command line's or the
    /// environment's) over the file's `[metrics]`, setting by setting; one
    /// the file sets too is logged as ignored.
    pub fn parse_overridden(
        text: &str,
        read: ReadSource<'_>,
        metrics: &MetricsOverrides,
    ) -> Result<Self, ConfigError> {
        let mut raw: RawConfig = toml::from_str(text).map_err(ConfigError::Parse)?;
        let (overridden, ignored) = metrics.over(raw.metrics.take());
        raw.metrics = overridden;
        for key in ignored {
            tracing::info!(
                key,
                "set on the command line or in the environment: the config file's value is ignored"
            );
        }
        let server = server(&raw)?;
        let interval = match raw.interval_secs {
            None => DEFAULT_INTERVAL,
            Some(secs) => {
                let interval = Duration::from_secs(secs);
                if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval) {
                    return Err(invalid(format!(
                        "interval_secs must be between {} and {}",
                        MIN_INTERVAL.as_secs(),
                        MAX_INTERVAL.as_secs()
                    )));
                }
                interval
            }
        };
        if raw.output.is_empty() && raw.exec.is_none() {
            return Err(invalid("no [[output]] or [exec]: nothing to render"));
        }
        let mut dirs = HashSet::new();
        let mut outputs = Vec::with_capacity(raw.output.len());
        for (i, output) in raw.output.into_iter().enumerate() {
            let output = self::output(output, raw.detect, read)
                .map_err(|e| invalid(format!("output {}: {e}", i + 1)))?;
            if !dirs.insert(dir_key(&output.dir)) {
                return Err(invalid(format!(
                    "output {}: {} is another output's directory too",
                    i + 1,
                    output.dir.display()
                )));
            }
            outputs.push(output);
        }
        let exec = match raw.exec {
            Some(exec) => {
                let (exec, output) =
                    self::exec(exec, raw.detect).map_err(|e| invalid(format!("[exec]: {e}")))?;
                outputs.push(output);
                Some(exec)
            }
            None => None,
        };
        let metrics = crate::metrics::resolve(raw.metrics, ferritor_metrics::DEFAULT_AGENT_ADDR)
            .map_err(invalid)?;
        Ok(Self {
            server,
            interval,
            watch: raw.watch.unwrap_or(true),
            outputs,
            metrics,
            exec,
        })
    }
}

/// `[exec]`, and its variables as an output of templates ([`Output::env`]).
fn exec(raw: RawExec, default_detect: Detect) -> Result<(Exec, Output), String> {
    if cfg!(windows) {
        return Err("exec is for Linux and other Unix systems for now".to_owned());
    }
    if raw.env.is_empty() {
        return Err("no [[exec.env]]: no variable to set".to_owned());
    }
    let grace = Duration::from_secs(raw.grace_secs.unwrap_or(10));
    if grace.is_zero() || grace > MAX_EXEC_GRACE {
        return Err(format!(
            "grace_secs must be between 1 and {}",
            MAX_EXEC_GRACE.as_secs()
        ));
    }
    let default_on_revoked = raw.on_revoked.unwrap_or_default();
    let mut templates: Vec<TemplateFile> = Vec::with_capacity(raw.env.len());
    for env in raw.env {
        let name = env.name;
        let mut chars = name.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            return Err(format!(
                "env {name:?}: a variable's name is ASCII letters, digits and '_', not \
                 starting with a digit"
            ));
        }
        if templates.iter().any(|t| t.file == name) {
            return Err(format!("env {name}: set twice"));
        }
        if env.value.contains('\0') {
            return Err(format!("env {name}: a variable can't hold NUL"));
        }
        let template = Template::parse(&env.value).map_err(|e| format!("env {name}: {e}"))?;
        templates.push(TemplateFile {
            file: name,
            mode: 0,
            template,
            source: None,
            required: env.required.unwrap_or(true),
            on_revoked: env.on_revoked.unwrap_or(default_on_revoked),
            detect: env.detect.unwrap_or(default_detect),
        });
    }
    let list_prefix = raw
        .list_prefix
        .as_deref()
        .map(|prefix| SecretPath::parse(prefix).map_err(|e| format!("list_prefix {prefix:?}: {e}")))
        .transpose()?;
    let listed: Vec<&SecretPath> = templates
        .iter()
        .filter(|template| template.detect == Detect::List)
        .flat_map(|template| template.template.latest_paths())
        .collect();
    let list_prefixes = list_prefixes(&listed, list_prefix.as_ref())?;
    Ok((
        Exec {
            on_change: raw.on_change.unwrap_or_default(),
            grace,
        },
        Output {
            dir: PathBuf::from(EXEC_DIR),
            group: None,
            allow_disk: true,
            notify: Notify::Nothing,
            secrets: Vec::new(),
            templates,
            list_prefixes,
            env: true,
        },
    ))
}

fn server(raw: &RawConfig) -> Result<ServerSettings, ConfigError> {
    let addr = raw.server.clone();
    if addr.starts_with("http://") {
        if raw.ca.is_some()
            || raw.cert.is_some()
            || raw.key.is_some()
            || raw.token_file.is_some()
            || raw.exchange.is_some()
        {
            return Err(invalid(
                "ca, cert, key, token_file and exchange are for TLS: use an https:// server \
                 with them",
            ));
        }
        return Ok(ServerSettings::Plain(addr));
    }
    if !addr.starts_with("https://") {
        return Err(invalid(format!(
            "server {addr:?}: an http:// or https:// address"
        )));
    }
    let Some(ca) = &raw.ca else {
        return Err(invalid(
            "an https:// server needs ca: the CA certificate to verify it with",
        ));
    };
    let files = raw.cert.is_some() || raw.key.is_some();
    let exchanged = raw.token_file.is_some() || raw.exchange.is_some();
    match (&raw.cert, &raw.key, &raw.token_file, &raw.exchange) {
        _ if files && exchanged => Err(invalid(
            "cert and key, or token_file and exchange: a certificate from files or from the \
             token exchange, not both",
        )),
        (Some(cert), Some(key), None, None) => Ok(ServerSettings::Tls {
            addr,
            ca: ca.clone(),
            cert: cert.clone(),
            key: key.clone(),
        }),
        (None, None, Some(token_file), Some(exchange)) => {
            if !exchange.starts_with("https://") {
                return Err(invalid(format!(
                    "exchange {exchange:?}: the server's [identity] listener, an https:// address"
                )));
            }
            Ok(ServerSettings::Exchange {
                addr,
                source: TokenSource {
                    exchange_addr: exchange.clone(),
                    ca: ca.clone(),
                    token_file: token_file.clone(),
                },
            })
        }
        _ if exchanged => Err(invalid(
            "token_file and exchange go together: the platform token, and the server's \
             [identity] listener to exchange it at",
        )),
        _ => Err(invalid(
            "an https:// server needs a client certificate: cert and key, or token_file and \
             exchange (workload identity)",
        )),
    }
}

fn output(raw: RawOutput, default_detect: Detect, read: ReadSource<'_>) -> Result<Output, String> {
    if !raw.dir.is_absolute() {
        return Err(format!(
            "dir {} must be an absolute path",
            raw.dir.display()
        ));
    }
    if raw.secret.is_empty() && raw.template.is_empty() {
        return Err("no [[output.secret]] or [[output.template]]: nothing to render".to_owned());
    }
    let default_mode = match raw.mode {
        None => DEFAULT_FILE_MODE,
        Some(mode) => check_mode(mode)?,
    };
    let default_on_revoked = raw.on_revoked.unwrap_or_default();
    let list_prefix = raw
        .list_prefix
        .as_deref()
        .map(|prefix| SecretPath::parse(prefix).map_err(|e| format!("list_prefix {prefix:?}: {e}")))
        .transpose()?;
    let mut files = HashSet::new();
    let mut secrets = Vec::with_capacity(raw.secret.len());
    for raw in raw.secret {
        let path = SecretPath::parse(&raw.path).map_err(|e| format!("path {:?}: {e}", raw.path))?;
        let secret = secret(raw, path, default_mode, default_on_revoked, default_detect)
            .map_err(|e| format!("secret {}", e))?;
        if !files.insert(file_key(&secret.file)) {
            return Err(format!(
                "secret {}: file {:?} is another secret's file too",
                secret.path, secret.file
            ));
        }
        secrets.push(secret);
    }
    let mut templates = Vec::with_capacity(raw.template.len());
    for raw in raw.template {
        let name = raw.file.clone();
        let template = template(raw, read, default_mode, default_on_revoked, default_detect)
            .map_err(|e| format!("template {name:?}: {e}"))?;
        if !files.insert(file_key(&template.file)) {
            return Err(format!(
                "template {:?}: another secret's or template's file too",
                template.file
            ));
        }
        templates.push(template);
    }
    let listed: Vec<&SecretPath> = secrets
        .iter()
        .filter(|secret| secret.detect == Detect::List && secret.version.is_none())
        .map(|secret| &secret.path)
        .chain(
            templates
                .iter()
                .filter(|template| template.detect == Detect::List)
                .flat_map(|template| template.template.latest_paths()),
        )
        .collect();
    let list_prefixes = list_prefixes(&listed, list_prefix.as_ref())?;
    if let Some(group) = &raw.group {
        check_group(group)?;
    }
    check_disk(raw.allow_disk)?;
    let notify = raw.on_change.map(notify).transpose()?.unwrap_or_default();
    check_notify(&notify)?;
    Ok(Output {
        dir: raw.dir,
        group: raw.group,
        allow_disk: raw.allow_disk,
        notify,
        secrets,
        templates,
        list_prefixes,
        env: false,
    })
}

fn template(
    raw: RawTemplate,
    read: ReadSource<'_>,
    default_mode: u32,
    default_on_revoked: OnRevoked,
    default_detect: Detect,
) -> Result<TemplateFile, String> {
    check_file_name(&raw.file)?;
    let mode = match raw.mode {
        None => default_mode,
        Some(mode) => check_mode(mode)?,
    };
    let text = match (raw.content, &raw.source) {
        (Some(content), None) => content,
        (None, Some(source)) => source_text(source, read)?,
        _ => return Err("content or source, one of them".to_owned()),
    };
    if text.len() > MAX_TEMPLATE_LEN {
        return Err(format!("longer than {MAX_TEMPLATE_LEN} bytes"));
    }
    let template = Template::parse(&text).map_err(|e| e.to_string())?;
    Ok(TemplateFile {
        file: raw.file,
        mode,
        template,
        source: raw.source,
        required: raw.required.unwrap_or(true),
        on_revoked: raw.on_revoked.unwrap_or(default_on_revoked),
        detect: raw.detect.unwrap_or(default_detect),
    })
}

/// A template's `source` file's bytes, at most one past
/// [`MAX_TEMPLATE_LEN`]: enough to tell it's too long, never a file
/// however large it has grown read whole.
pub fn read_source(source: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let limit = u64::try_from(MAX_TEMPLATE_LEN)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if !source.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not an absolute path",
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // Never waiting in the open: a FIFO with no writer would hold the
    // reload check (and with it the agent) until one came along. Its type
    // is checked on what was opened, so a swap after a check can't either.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    let file = options.open(source)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// How [`Config::parse_with`] gets a template source's bytes.
pub type ReadSource<'a> = &'a dyn Fn(&Path) -> std::io::Result<Vec<u8>>;

/// A template's `source`: an absolute path, UTF-8, at most
/// [`MAX_TEMPLATE_LEN`] bytes.
fn source_text(source: &Path, read: ReadSource<'_>) -> Result<String, String> {
    if !source.is_absolute() {
        return Err(format!(
            "source {}: must be an absolute path",
            source.display()
        ));
    }
    let bytes = read(source).map_err(|e| format!("source {}: {e}", source.display()))?;
    if bytes.len() > MAX_TEMPLATE_LEN {
        return Err(format!(
            "source {}: longer than {MAX_TEMPLATE_LEN} bytes",
            source.display()
        ));
    }
    String::from_utf8(bytes).map_err(|_| format!("source {}: not UTF-8", source.display()))
}

/// The template `source` files a config's text names, for `run` to watch
/// beside the config itself: read from the text even when the config as a
/// whole doesn't load, so fixing a broken source is noticed too. None if
/// the text isn't even TOML of the config's shape.
pub fn sources(text: &str) -> Vec<PathBuf> {
    #[derive(Deserialize)]
    struct Sources {
        #[serde(default)]
        output: Vec<SourcesOutput>,
    }
    #[derive(Deserialize)]
    struct SourcesOutput {
        #[serde(default)]
        template: Vec<SourcesTemplate>,
    }
    #[derive(Deserialize)]
    struct SourcesTemplate {
        source: Option<PathBuf>,
    }
    toml::from_str::<Sources>(text)
        .map(|config| {
            config
                .output
                .into_iter()
                .flat_map(|output| output.template)
                .filter_map(|template| template.source)
                .collect()
        })
        .unwrap_or_default()
}

fn secret(
    raw: RawSecret,
    path: SecretPath,
    default_mode: u32,
    default_on_revoked: OnRevoked,
    default_detect: Detect,
) -> Result<Secret, String> {
    let context = |e: String| format!("{path}: {e}");
    let file = match raw.file {
        Some(file) => file,
        // The path's last segment, a valid file name by the path's rules.
        None => last_segment(&path).to_owned(),
    };
    check_file_name(&file).map_err(context)?;
    let mode = match raw.mode {
        None => default_mode,
        Some(mode) => check_mode(mode).map_err(context)?,
    };
    if raw.version == Some(0) {
        return Err(context(
            "version must be at least 1 (0 isn't a version)".to_owned(),
        ));
    }
    Ok(Secret {
        file,
        mode,
        version: raw.version,
        required: raw.required.unwrap_or(true),
        on_revoked: raw.on_revoked.unwrap_or(default_on_revoked),
        detect: raw.detect.unwrap_or(default_detect),
        path,
    })
}

fn last_segment(path: &SecretPath) -> &str {
    path.as_str()
        .rsplit_once('/')
        .map_or(path.as_str(), |(_, last)| last)
}

/// One name in the output directory: no `/`, not `.` or `..`, and not
/// starting with `..`, which the agent's own entries use (`..data`, the
/// generations, `..status.json`). On Windows also none of the characters
/// or device names it refuses, and no trailing dot or space, which it drops.
fn check_file_name(file: &str) -> Result<(), String> {
    if file.is_empty() || file.contains('/') || file.contains('\0') {
        return Err(format!("file {file:?}: one file name, without '/'"));
    }
    if file == "." || file.starts_with("..") {
        return Err(format!(
            "file {file:?}: names starting with \"..\" are the agent's own"
        ));
    }
    if cfg!(windows) {
        check_windows_file_name(file)?;
    }
    Ok(())
}

/// What Windows refuses (or silently changes) in a file name.
fn check_windows_file_name(file: &str) -> Result<(), String> {
    if let Some(c) = file
        .chars()
        .find(|c| matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control())
    {
        return Err(format!(
            "file {file:?}: {c:?} isn't allowed in a Windows file name"
        ));
    }
    if file.ends_with('.') || file.ends_with(' ') {
        return Err(format!(
            "file {file:?}: Windows drops a trailing dot or space from a name"
        ));
    }
    let stem = file
        .split('.')
        .next()
        .unwrap_or(file)
        .trim_end()
        .to_ascii_uppercase();
    // COM and LPT with a digit, the superscripts ¹²³ included.
    let port = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|rest| {
            let mut chars = rest.chars();
            matches!(
                (chars.next(), chars.next()),
                (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
            )
        });
    let device = port
        || matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        );
    if device {
        return Err(format!("file {file:?}: a Windows device name"));
    }
    Ok(())
}

/// How two file names are compared: as the platform's filesystem does.
/// Windows ignores case, comparing names uppercased a character at a time
/// (its own table maps each character to one): a character whose
/// uppercase is several (`ß`) stays as it is.
fn file_key(file: &str) -> String {
    if cfg!(windows) {
        file.chars()
            .map(|c| {
                let mut upper = c.to_uppercase();
                match (upper.next(), upper.next()) {
                    (Some(u), None) => u,
                    _ => c,
                }
            })
            .collect()
    } else {
        file.to_owned()
    }
}

/// How two output directories are compared: component by component, each
/// as `file_key` compares names. On Windows a drive or share is the same
/// written verbatim (`\\?\C:\`, `\\?\UNC\host\share\`) or not.
pub(crate) fn dir_key(dir: &Path) -> Vec<String> {
    use std::path::{Component, Prefix};
    if !cfg!(windows) {
        return dir
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
    }
    dir.components()
        .map(|c| match c {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                    format!("{}:", char::from(drive.to_ascii_uppercase()))
                }
                Prefix::UNC(host, share) | Prefix::VerbatimUNC(host, share) => format!(
                    "\\\\{}\\{}",
                    file_key(&host.to_string_lossy()),
                    file_key(&share.to_string_lossy())
                ),
                _ => file_key(&prefix.as_os_str().to_string_lossy()),
            },
            other => file_key(&other.as_os_str().to_string_lossy()),
        })
        .collect()
}

/// A gid on Unix, an account or group name on Windows.
fn check_group(group: &Group) -> Result<(), String> {
    match group {
        Group::Id(_) if cfg!(windows) => Err(
            "group: on Windows, an account or group name (\"DOMAIN\\\\name\", \"NT SERVICE\\\\app\"), \
             not a number"
                .to_owned(),
        ),
        Group::Name(name) if !cfg!(windows) => Err(format!(
            "group {name:?}: a numeric gid (names are for Windows)"
        )),
        Group::Name(name) if name.trim().is_empty() => {
            Err("group: an account or group name".to_owned())
        }
        _ => Ok(()),
    }
}

/// Windows has no memory-backed filesystem: the values go to a disk, which
/// the config must say it knows.
fn check_disk(allow_disk: bool) -> Result<(), String> {
    if cfg!(windows) && !allow_disk {
        return Err(
            "allow_disk = true is required on Windows, which has no memory-backed directory: \
             the values are written to disk (encrypt it, BitLocker)"
                .to_owned(),
        );
    }
    Ok(())
}

/// Windows has no signals: only a command can tell the application. Nor a
/// batch file as the program: Windows runs one through `cmd.exe`, which
/// parses the arguments by rules of its own.
fn check_notify(notify: &Notify) -> Result<(), String> {
    if !cfg!(windows) {
        return Ok(());
    }
    match notify {
        Notify::Signal { .. } => {
            Err("on_change signal: Windows has no signals; use on_change command".to_owned())
        }
        Notify::Command(command)
            if command.first().is_some_and(|program| {
                // Windows drops trailing dots and spaces: `run.bat.` is a
                // batch file too.
                Path::new(program.trim_end_matches(['.', ' ']))
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd"))
            }) =>
        {
            Err("on_change command: a batch file; run it through \"cmd.exe\", \"/c\"".to_owned())
        }
        _ => Ok(()),
    }
}

/// At most `0o777`, and nothing for others: a secret readable by every user
/// on the host is a mistake, not a setting.
fn check_mode(mode: u32) -> Result<u32, String> {
    if mode > 0o777 {
        return Err(format!("mode {mode:#o}: at most 0o777"));
    }
    if mode & 0o007 != 0 {
        return Err(format!(
            "mode {mode:#o}: no permissions for others (use the group instead)"
        ));
    }
    Ok(mode)
}

/// The prefixes `list` detection lists for the unpinned paths that use it
/// (secrets' and templates' inputs): the output's `list_prefix` (which
/// must cover them), or their distinct parents. A single-segment path has
/// no parent but everything, which would need `list` on every path:
/// refused without a `list_prefix`.
fn list_prefixes(
    listed: &[&SecretPath],
    list_prefix: Option<&SecretPath>,
) -> Result<Vec<SecretPath>, String> {
    if listed.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(prefix) = list_prefix {
        if let Some(outside) = listed.iter().find(|path| !path.is_under(prefix)) {
            return Err(format!("secret {outside}: not under list_prefix {prefix}"));
        }
        return Ok(vec![prefix.clone()]);
    }
    let mut parents = BTreeSet::new();
    for path in listed {
        let Some((parent, _)) = path.as_str().rsplit_once('/') else {
            return Err(format!(
                "secret {path}: a single-segment path has no prefix to list but everything; \
                 set the output's list_prefix, or detect = \"get\" for this secret"
            ));
        };
        parents.insert(SecretPath::parse(parent).map_err(|e| format!("{parent}: {e}"))?);
    }
    Ok(parents.into_iter().collect())
}

fn notify(raw: RawOnChange) -> Result<Notify, String> {
    match (raw.signal, raw.pid_file, raw.process, raw.command) {
        (None, None, None, None) => Ok(Notify::Nothing),
        (None, None, None, Some(command)) => {
            if command.first().is_none_or(String::is_empty) {
                return Err("on_change command: a program to run".to_owned());
            }
            Ok(Notify::Command(command))
        }
        (Some(signal), pid_file, process, None) => {
            let signal = Signal::parse(&signal).ok_or_else(|| {
                format!("on_change signal {signal:?}: one of HUP, INT, TERM, USR1, USR2")
            })?;
            let target = match (pid_file, process) {
                (Some(pid_file), None) => SignalTarget::PidFile(pid_file),
                (None, Some(process)) if !process.is_empty() => SignalTarget::Process(process),
                _ => {
                    return Err(
                        "on_change signal: needs exactly one of pid_file and process".to_owned(),
                    );
                }
            };
            Ok(Notify::Signal { signal, target })
        }
        (None, ..) => Err("on_change pid_file and process need a signal".to_owned()),
        (Some(_), .., Some(_)) => Err("on_change: a signal or a command, not both".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    const EXAMPLE: &str = r#"
        server = "https://ferritor.internal:7070"
        ca = "/etc/ferritor/ca.pem"
        cert = "/var/run/ferritor-identity/tls.crt"
        key = "/var/run/ferritor-identity/tls.key"

        [[output]]
        dir = "/run/secrets/app"
        group = 1000
        on_change = { signal = "HUP", pid_file = "/run/app/app.pid" }

        [[output.secret]]
        path = "billing/app/db-password"

        [[output.secret]]
        path = "billing/app/tls/cert"
        file = "tls.crt"

        [[output.secret]]
        path = "billing/app/tls/key"
        file = "tls.key"
        mode = 0o400
    "#;

    fn parse(text: &str) -> Result<Config, String> {
        Config::parse(text).map_err(|e| {
            let mut message = e.to_string();
            let mut source = std::error::Error::source(&e);
            while let Some(s) = source {
                message.push_str(&format!(": {s}"));
                source = s.source();
            }
            message
        })
    }

    /// An output directory, as the platform writes one (Windows: a drive,
    /// and the disk allowed, which it requires), and one not absolute.
    #[cfg(unix)]
    const DIR: &str = "dir = \"/run/s\"";
    #[cfg(unix)]
    const RELATIVE_DIR: &str = "dir = \"run/s\"";
    #[cfg(windows)]
    const DIR: &str = "dir = 'C:\\s'\nallow_disk = true";
    #[cfg(windows)]
    const RELATIVE_DIR: &str = "dir = 's'\nallow_disk = true";

    #[test]
    fn the_command_line_wins_over_the_files_metrics_setting_by_setting() {
        use crate::metrics::Exporter;
        let file = format!(
            "{}[metrics]\nexporter = \"prometheus\"\nlisten_addr = \"127.0.0.1:9000\"\n",
            with_secret("", "path = \"a/b\"")
        );
        let flags = MetricsOverrides {
            listen_addr: Some("0.0.0.0:9465".parse().unwrap()),
            tls: Some(false),
            ..MetricsOverrides::default()
        };
        let config = Config::parse_overridden(&file, &read_source, &flags).unwrap();
        // The exporter isn't on the command line: the file's.
        assert_eq!(
            config.metrics.exporter,
            ferritor_metrics::Chosen::Prometheus
        );
        assert_eq!(
            config.metrics.listen_addr,
            Some("0.0.0.0:9465".parse().unwrap())
        );

        // With nothing in the file, and checked as the file is.
        let plain = with_secret("", "path = \"a/b\"");
        let off = MetricsOverrides {
            exporter: Some(Exporter::None),
            ..MetricsOverrides::default()
        };
        let config = Config::parse_overridden(&plain, &read_source, &off).unwrap();
        assert_eq!(config.metrics.exporter, ferritor_metrics::Chosen::Off);
        let off_loopback = MetricsOverrides {
            exporter: Some(Exporter::Prometheus),
            listen_addr: Some("0.0.0.0:9465".parse().unwrap()),
            ..MetricsOverrides::default()
        };
        assert!(Config::parse_overridden(&plain, &read_source, &off_loopback).is_err());
    }

    /// One output with `secret` (a `[[output.secret]]` body) and output
    /// settings `extra`, against a plain server.
    fn with_secret(extra: &str, secret: &str) -> String {
        format!(
            "server = \"http://127.0.0.1:7070\"\n[[output]]\n{DIR}\n{extra}\n\
             [[output.secret]]\n{secret}\n"
        )
    }

    /// Workload identity: a token file and the exchange instead of a
    /// certificate's files.
    #[test]
    fn a_token_file_and_the_exchange_stand_in_for_a_certificate() {
        let text = with_secret("", "path = \"a/b\"").replace(
            "server = \"http://127.0.0.1:7070\"\n",
            "server = \"https://ferritor.internal:7070\"\nca = \"/etc/ferritor/ca.pem\"\n\
             token_file = \"/var/run/secrets/tokens/ferritor\"\n\
             exchange = \"https://ferritor.internal:7071\"\n",
        );
        let config = parse(&text).unwrap();
        assert_eq!(
            config.server,
            ServerSettings::Exchange {
                addr: "https://ferritor.internal:7070".to_owned(),
                source: TokenSource {
                    exchange_addr: "https://ferritor.internal:7071".to_owned(),
                    ca: "/etc/ferritor/ca.pem".into(),
                    token_file: "/var/run/secrets/tokens/ferritor".into(),
                },
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_example_loads_with_its_defaults() {
        let config = parse(EXAMPLE).unwrap();
        assert_eq!(config.interval, DEFAULT_INTERVAL);
        assert!(matches!(config.server, ServerSettings::Tls { .. }));
        let output = &config.outputs[0];
        assert_eq!(output.group, Some(crate::files::Group::Id(1000)));
        assert!(!output.allow_disk);
        assert_eq!(
            output.notify,
            Notify::Signal {
                signal: Signal::Hup,
                target: SignalTarget::PidFile("/run/app/app.pid".into())
            }
        );
        let files: Vec<(&str, u32)> = output
            .secrets
            .iter()
            .map(|s| (s.file.as_str(), s.mode))
            .collect();
        assert_eq!(
            files,
            [
                ("db-password", 0o440),
                ("tls.crt", 0o440),
                ("tls.key", 0o400)
            ]
        );
        let first = &output.secrets[0];
        assert_eq!(
            (
                first.required,
                first.on_revoked,
                first.detect,
                first.version
            ),
            (true, OnRevoked::Keep, Detect::Get, None)
        );
        // `get` lists nothing.
        assert!(output.list_prefixes.is_empty());
    }

    /// `list` lists the distinct parents, or the output's `list_prefix`,
    /// which must cover every listed secret; pinned secrets aren't listed.
    #[test]
    fn list_prefixes_are_derived_or_given() {
        let config = parse(&format!(
            "server = \"http://127.0.0.1:7070\"\ndetect = \"list\"\n[[output]]\n\
             {DIR}\n\
             [[output.secret]]\npath = \"billing/app/tls/cert\"\nfile = \"c\"\n\
             [[output.secret]]\npath = \"billing/app/tls/key\"\nfile = \"k\"\n\
             [[output.secret]]\npath = \"billing/app/db\"\n\
             [[output.secret]]\npath = \"billing/old/db\"\nfile = \"old\"\nversion = 3\n",
        ))
        .unwrap();
        let prefixes: Vec<&str> = config.outputs[0]
            .list_prefixes
            .iter()
            .map(SecretPath::as_str)
            .collect();
        assert_eq!(prefixes, ["billing/app", "billing/app/tls"]);

        let given = parse(&with_secret(
            "list_prefix = \"billing/app\"",
            "path = \"billing/app/tls/cert\"\ndetect = \"list\"",
        ))
        .unwrap();
        assert_eq!(given.outputs[0].list_prefixes[0].as_str(), "billing/app");
    }

    /// The same example as written for Windows: a drive's path, the group an
    /// account or group name, a command to tell the application.
    #[cfg(windows)]
    #[test]
    fn the_windows_example_loads_with_its_defaults() {
        let config = parse(
            r#"
            server = "https://ferritor.internal:7070"
            ca = 'C:\ProgramData\ferritor\ca.pem'
            cert = 'C:\ProgramData\ferritor\agent.crt'
            key = 'C:\ProgramData\ferritor\agent.key'

            [[output]]
            dir = 'C:\ProgramData\ferritor\secrets\app'
            allow_disk = true
            group = 'NT SERVICE\app'
            on_change = { command = ["powershell", "-NoProfile", "-Command", "Restart-Service app"] }

            [[output.secret]]
            path = "billing/app/db-password"
        "#,
        )
        .unwrap();
        let output = &config.outputs[0];
        assert_eq!(
            output.group,
            Some(crate::files::Group::Name("NT SERVICE\\app".to_owned()))
        );
        assert!(output.allow_disk);
        assert!(matches!(output.notify, Notify::Command(_)));
        assert_eq!(output.secrets[0].file, "db-password");
    }

    /// What can't work on Windows is refused there when the config loads:
    /// a gid, signals, no `allow_disk`, names Windows can't hold, and two
    /// names it would treat as one.
    #[cfg(windows)]
    #[test]
    fn windows_refuses_what_it_cant_do() {
        for (text, says) in [
            (
                with_secret("group = 1000", "path = \"a/b\""),
                "not a number",
            ),
            (
                with_secret(
                    "on_change = { signal = \"HUP\", pid_file = 'C:\\p' }",
                    "path = \"a/b\"",
                ),
                "Windows has no signals",
            ),
            (
                with_secret(
                    "on_change = { command = ['C:\\app\\reload.CMD'] }",
                    "path = \"a/b\"",
                ),
                "a batch file",
            ),
            (
                with_secret(
                    "on_change = { command = ['C:\\app\\run.bat. .'] }",
                    "path = \"a/b\"",
                ),
                "a batch file",
            ),
            (
                with_secret("", "path = \"a/b\"").replace("allow_disk = true\n", ""),
                "allow_disk = true is required",
            ),
            (
                with_secret("", "path = \"a/b\"\nfile = \"a:b\""),
                "isn't allowed",
            ),
            (
                with_secret("", "path = \"a/b\"\nfile = 'a\\b'"),
                "isn't allowed",
            ),
            (
                with_secret("", "path = \"a/b\"\nfile = \"x.\""),
                "trailing dot",
            ),
            (with_secret("", "path = \"a/con\""), "device name"),
            (
                with_secret("", "path = \"a/b\"\nfile = \"COM1.txt\""),
                "device name",
            ),
            (
                with_secret("", "path = \"a/b\"\nfile = \"lpt\u{b2}.log\""),
                "device name",
            ),
            (
                with_secret("", "path = \"a/b\"\nfile = \"conin$\""),
                "device name",
            ),
            (
                with_secret("", "path = \"a/b\"\nfile = \"CONOUT$.txt\""),
                "device name",
            ),
            (
                format!(
                    "{}[[output]]\ndir = 'c:/S'\nallow_disk = true\n[[output.secret]]\npath = \"c/d\"\n",
                    with_secret("", "path = \"a/b\"")
                ),
                "another output's directory",
            ),
            (
                format!(
                    "{}[[output]]\ndir = '\\\\?\\C:\\S'\nallow_disk = true\n[[output.secret]]\npath = \"c/d\"\n",
                    with_secret("", "path = \"a/b\"")
                ),
                "another output's directory",
            ),
            (
                with_secret(
                    "",
                    "path = \"a/b\"\nfile = \"Key\"\n[[output.secret]]\npath = \"a/c\"\nfile = \"key\"",
                ),
                "another secret's file",
            ),
        ] {
            let error = parse(&text).unwrap_err();
            assert!(error.contains(says), "{text}\n=> {error}");
        }
    }

    /// On Unix a group is a gid; a name is refused (Windows' kind).
    #[cfg(unix)]
    #[test]
    fn unix_takes_a_gid_not_a_name() {
        let error = parse(&with_secret("group = \"staff\"", "path = \"a/b\"")).unwrap_err();
        assert!(error.contains("a numeric gid"), "{error}");
    }

    #[test]
    fn mistakes_refuse_to_start() {
        for (text, says) in [
            (
                with_secret("", "path = \"a/b\"\nunknown = 1"),
                "unknown field",
            ),
            (with_secret("", "path = \"/a\""), "path \"/a\""),
            (
                with_secret("", "path = \"a/b\"\nfile = \"x/y\""),
                "without '/'",
            ),
            (
                with_secret("", "path = \"a/b\"\nfile = \"..data\""),
                "agent's own",
            ),
            (with_secret("", "path = \"a/..b\""), "agent's own"),
            (
                with_secret("", "path = \"a/b\"\nmode = 0o444"),
                "no permissions for others",
            ),
            (
                with_secret("", "path = \"a/b\"\nmode = 0o1440"),
                "at most 0o777",
            ),
            (with_secret("", "path = \"a/b\"\nversion = 0"), "at least 1"),
            (
                with_secret("", "path = \"billing\"\ndetect = \"list\""),
                "single-segment",
            ),
            (
                with_secret(
                    "list_prefix = \"other\"",
                    "path = \"billing/x\"\ndetect = \"list\"",
                ),
                "not under list_prefix",
            ),
            (
                with_secret(
                    "on_change = { signal = \"KILL\", pid_file = \"/p\" }",
                    "path = \"a/b\"",
                ),
                "one of HUP",
            ),
            (
                with_secret("on_change = { signal = \"HUP\" }", "path = \"a/b\""),
                "exactly one of pid_file and process",
            ),
            (
                with_secret(
                    "on_change = { signal = \"HUP\", pid_file = \"/p\", command = [\"x\"] }",
                    "path = \"a/b\"",
                ),
                "not both",
            ),
            (
                with_secret("on_change = { command = [] }", "path = \"a/b\""),
                "a program to run",
            ),
            (
                with_secret("", "path = \"a/b\"").replace(DIR, RELATIVE_DIR),
                "absolute",
            ),
            (
                with_secret("", "path = \"a/b\"\n[[output.secret]]\npath = \"c/b\""),
                "another secret's file",
            ),
            (
                "server = \"http://127.0.0.1:7070\"\n".to_owned(),
                "nothing to render",
            ),
            (
                with_secret("", "path = \"a/b\"").replace("http://", "https://"),
                "needs ca",
            ),
            (
                format!("ca = \"/c\"\n{}", with_secret("", "path = \"a/b\"")),
                "are for TLS",
            ),
            (
                with_secret("", "path = \"a/b\"")
                    .replace("http://", "https://")
                    .replacen('\n', "\nca = \"/c\"\n", 1),
                "needs a client certificate",
            ),
            (
                with_secret("", "path = \"a/b\"")
                    .replace("http://", "https://")
                    .replacen('\n', "\nca = \"/c\"\ntoken_file = \"/t\"\n", 1),
                "go together",
            ),
            (
                with_secret("", "path = \"a/b\"")
                    .replace("http://", "https://")
                    .replacen(
                        '\n',
                        "\nca = \"/c\"\ncert = \"/x\"\nkey = \"/k\"\ntoken_file = \"/t\"\n",
                        1,
                    ),
                "not both",
            ),
            (
                with_secret("", "path = \"a/b\"")
                    .replace("http://", "https://")
                    .replacen(
                        '\n',
                        "\nca = \"/c\"\ntoken_file = \"/t\"\nexchange = \"http://x:1\"\n",
                        1,
                    ),
                "an https:// address",
            ),
            (
                format!("token_file = \"/t\"\n{}", with_secret("", "path = \"a/b\"")),
                "are for TLS",
            ),
            (
                format!("interval_secs = 1\n{}", with_secret("", "path = \"a/b\"")),
                "between 5 and 86400",
            ),
            (
                format!(
                    "{}[[output]]\n{DIR}\n[[output.secret]]\npath = \"c/d\"\n",
                    with_secret("", "path = \"a/b\"")
                ),
                "another output's directory",
            ),
        ] {
            let error = parse(&text).unwrap_err();
            assert!(error.contains(says), "{text}\n=> {error}");
        }
    }

    /// One output with `body` (its settings and any `[[output.secret]]`s or
    /// `[[output.template]]`s), against a plain server.
    fn with_output(body: &str) -> String {
        format!("server = \"http://127.0.0.1:7070\"\n[[output]]\n{DIR}\n{body}\n")
    }

    #[test]
    fn an_output_of_templates_alone_loads() {
        let config = parse(&with_output(
            "mode = 0o400\n[[output.template]]\nfile = \"app.env\"\n\
             content = \"A={{ secret billing/app/a | dotenv }}\"",
        ))
        .unwrap();
        let output = &config.outputs[0];
        assert!(output.secrets.is_empty());
        let template = &output.templates[0];
        assert_eq!(template.file, "app.env");
        assert_eq!(template.mode, 0o400);
        assert!(template.required);
        assert_eq!(template.on_revoked, OnRevoked::Keep);
        assert_eq!(template.detect, Detect::Get);
        assert_eq!(template.source, None);
        assert!(
            parse(&with_output(""))
                .unwrap_err()
                .contains("no [[output.secret]] or [[output.template]]")
        );
    }

    #[test]
    fn a_templates_mistake_names_it_and_its_line() {
        let error = parse(&with_output(
            "[[output.template]]\nfile = \"app.env\"\n\
             content = \"ok\\nA={{ secret billing/app/a }}\"",
        ))
        .unwrap_err();
        assert!(
            error.contains("template \"app.env\": line 2: no filter"),
            "{error}"
        );
        for (body, expected) in [
            ("file = \"x\"", "content or source"),
            (
                "file = \"x\"\ncontent = \"\"\nsource = \"/t\"",
                "content or source",
            ),
            ("file = \"..x\"\ncontent = \"\"", "the agent's own"),
            (
                "file = \"x\"\ncontent = \"\"\nmode = 0o444",
                "no permissions for others",
            ),
            (
                "file = \"x\"\nsource = \"t.tmpl\"",
                "must be an absolute path",
            ),
            ("file = \"x\"\ncontent = \"\"\nversion = 1", "unknown field"),
        ] {
            let error = parse(&with_output(&format!("[[output.template]]\n{body}"))).unwrap_err();
            assert!(error.contains(expected), "{body}: {error}");
        }
    }

    #[test]
    fn a_template_and_a_secret_never_share_a_file() {
        let error = parse(&with_output(
            "[[output.secret]]\npath = \"a/app.env\"\n\
             [[output.template]]\nfile = \"app.env\"\ncontent = \"\"",
        ))
        .unwrap_err();
        assert!(
            error.contains("another secret's or template's file"),
            "{error}"
        );
    }

    /// A template says which read of a path it means (the latest, or a
    /// pinned version, by its own `detect`), so a path may be read several
    /// ways in one output.
    #[test]
    fn a_templates_path_may_be_read_several_ways() {
        let template = "[[output.template]]\nfile = \"t\"\n\
                        content = \"{{ secret a/b | raw }}{{ secret a/b version=2 | raw }}\"";
        for other in [
            "[[output.secret]]\npath = \"a/b\"",
            "[[output.secret]]\npath = \"a/b\"\nversion = 3",
            "[[output.secret]]\npath = \"a/b\"\ndetect = \"list\"\nfile = \"c\"",
            "[[output.template]]\nfile = \"u\"\ndetect = \"list\"\ncontent = \"{{ secret a/b | url }}\"",
        ] {
            assert!(
                parse(&with_output(&format!("{other}\n{template}"))).is_ok(),
                "{other}"
            );
        }
    }

    /// A pinned version is never listed: it joins no prefix, and needs no
    /// `list_prefix` to cover it.
    #[test]
    fn a_templates_pinned_inputs_are_never_listed() {
        let config = parse(&with_output(
            "list_prefix = \"a/x\"\n[[output.template]]\nfile = \"t\"\ndetect = \"list\"\n\
             content = \"{{ secret a/x/one | raw }}{{ secret a/y/two version=4 | raw }}\"",
        ))
        .unwrap();
        let prefixes: Vec<&str> = config.outputs[0]
            .list_prefixes
            .iter()
            .map(SecretPath::as_str)
            .collect();
        assert_eq!(prefixes, ["a/x"]);
    }

    #[test]
    fn a_templates_listed_inputs_join_the_prefixes() {
        let config = parse(&with_output(
            "[[output.secret]]\npath = \"a/x/one\"\ndetect = \"list\"\n\
             [[output.template]]\nfile = \"t\"\ndetect = \"list\"\n\
             content = \"{{ secret a/y/two | raw }}{{ secret a/x/three | raw }}\"",
        ))
        .unwrap();
        let prefixes: Vec<&str> = config.outputs[0]
            .list_prefixes
            .iter()
            .map(SecretPath::as_str)
            .collect();
        assert_eq!(prefixes, ["a/x", "a/y"]);
        let error = parse(&with_output(
            "list_prefix = \"a/x\"\n[[output.template]]\nfile = \"t\"\ndetect = \"list\"\n\
             content = \"{{ secret a/y/two | raw }}\"",
        ))
        .unwrap_err();
        assert!(error.contains("not under list_prefix"), "{error}");
    }

    /// A FIFO with no writer, a directory or a relative path is refused at
    /// once, never waited on.
    #[cfg(unix)]
    #[test]
    fn a_source_that_isnt_a_regular_file_is_refused_at_once() {
        let dir = std::env::temp_dir().join(format!("ferritor-config-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let _ = std::fs::remove_file(&fifo);
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        for source in [fifo.as_path(), dir.as_path()] {
            let error = read_source(source).unwrap_err();
            assert!(error.to_string().contains("not a regular file"), "{error}");
        }
        assert!(
            read_source(Path::new("relative.tmpl"))
                .unwrap_err()
                .to_string()
                .contains("absolute")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_source_is_read_at_load_and_named_for_reloads() {
        let dir =
            std::env::temp_dir().join(format!("ferritor-config-source-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("app.env.tmpl");
        std::fs::write(&source, "A={{ secret a/b | shell }}\n").unwrap();
        let text = with_output(&format!(
            "[[output.template]]\nfile = \"app.env\"\nsource = '{}'",
            source.display()
        ));
        let config = parse(&text).unwrap();
        let template = &config.outputs[0].templates[0];
        assert_eq!(template.source.as_deref(), Some(source.as_path()));
        assert_eq!(
            template.template,
            Template::parse("A={{ secret a/b | shell }}\n").unwrap()
        );
        assert_eq!(sources(&text), std::slice::from_ref(&source));
        // Named even when the config doesn't load.
        assert_eq!(
            sources(&text.replace("[[output.template]]", "bad = 1\n[[output.template]]")),
            std::slice::from_ref(&source)
        );
        assert!(sources("not = [toml").is_empty());

        std::fs::write(&source, "A={{ secret a/b | nope }}\n").unwrap();
        assert!(parse(&text).unwrap_err().contains("unknown filter `nope`"));
        std::fs::write(&source, vec![b'x'; MAX_TEMPLATE_LEN + 1]).unwrap();
        assert!(parse(&text).unwrap_err().contains("longer than"));
        // Never read whole, however large.
        std::fs::write(&source, vec![b'x'; 3 * MAX_TEMPLATE_LEN]).unwrap();
        assert_eq!(read_source(&source).unwrap().len(), MAX_TEMPLATE_LEN + 1);
        assert!(parse(&text).unwrap_err().contains("longer than"));
        // A reload parses the bytes it compared, not the file as it is now.
        let config =
            Config::parse_with(&text, &|_| Ok(b"B={{ secret a/c | raw }}".to_vec())).unwrap();
        assert_eq!(
            config.outputs[0].templates[0].template,
            Template::parse("B={{ secret a/c | raw }}").unwrap()
        );
        assert!(
            Config::parse_with(&text, &|_| Ok(vec![0xff]))
                .map_err(|e| e.to_string())
                .unwrap_err()
                .contains("not UTF-8")
        );
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(parse(&text).unwrap_err().contains("source"));
    }

    /// A plain server and `body` (`[exec]` and any outputs).
    fn with_exec(body: &str) -> String {
        format!("server = \"http://127.0.0.1:7070\"\n{body}\n")
    }

    #[cfg(unix)]
    #[test]
    fn exec_takes_variables_as_templates() {
        let config = parse(&with_exec(
            "[exec]\non_change = \"exit\"\ngrace_secs = 3\n\
             [[exec.env]]\nname = \"DB_URL\"\nvalue = \"pg://{{ secret a/db | url }}@db\"\n\
             [[exec.env]]\nname = \"_X1\"\nvalue = \"static\"\nrequired = false",
        ))
        .unwrap();
        let exec = config.exec.unwrap();
        assert_eq!(exec.on_change, ExecChange::Exit);
        assert_eq!(exec.grace, Duration::from_secs(3));
        // Its variables are the last output, kept in memory.
        let output = config.outputs.last().unwrap();
        assert!(output.env);
        assert_eq!(output.dir, PathBuf::from(EXEC_DIR));
        let names: Vec<&str> = output.templates.iter().map(|t| t.file.as_str()).collect();
        assert_eq!(names, ["DB_URL", "_X1"]);
        assert!(!output.templates[1].required);
        // Defaults.
        let config = parse(&with_exec(
            "[exec]\n[[exec.env]]\nname = \"A\"\nvalue = \"{{ secret a/b | raw }}\"",
        ))
        .unwrap();
        let exec = config.exec.unwrap();
        assert_eq!(
            (exec.on_change, exec.grace),
            (ExecChange::Restart, Duration::from_secs(10))
        );
    }

    #[cfg(unix)]
    #[test]
    fn exec_mistakes_are_refused() {
        for (body, says) in [
            ("[exec]", "no [[exec.env]]"),
            (
                "[exec]\n[[exec.env]]\nname = \"1A\"\nvalue = \"x\"",
                "a variable's name",
            ),
            (
                "[exec]\n[[exec.env]]\nname = \"A-B\"\nvalue = \"x\"",
                "a variable's name",
            ),
            (
                "[exec]\n[[exec.env]]\nname = \"\"\nvalue = \"x\"",
                "a variable's name",
            ),
            (
                "[exec]\n[[exec.env]]\nname = \"A\"\nvalue = \"x\"\n[[exec.env]]\nname = \"A\"\nvalue = \"y\"",
                "set twice",
            ),
            (
                "[exec]\n[[exec.env]]\nname = \"A\"\nvalue = \"a\\u0000b\"",
                "NUL",
            ),
            (
                "[exec]\n[[exec.env]]\nname = \"A\"\nvalue = \"{{ secret a/b }}\"",
                "env A: line 1: no filter",
            ),
            (
                "[exec]\ngrace_secs = 0\n[[exec.env]]\nname = \"A\"\nvalue = \"x\"",
                "grace_secs",
            ),
            (
                "[exec]\ngrace_secs = 601\n[[exec.env]]\nname = \"A\"\nvalue = \"x\"",
                "grace_secs",
            ),
            (
                "[exec]\non_change = \"reload\"\n[[exec.env]]\nname = \"A\"\nvalue = \"x\"",
                "unknown variant",
            ),
            ("", "no [[output]] or [exec]"),
        ] {
            let error = parse(&with_exec(body)).unwrap_err();
            assert!(error.contains(says), "{body}: {error}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn exec_is_refused_on_windows() {
        let error = parse(&with_exec(
            "[exec]\n[[exec.env]]\nname = \"A\"\nvalue = \"x\"",
        ))
        .unwrap_err();
        assert!(
            error.contains("for Linux and other Unix systems"),
            "{error}"
        );
    }
}
