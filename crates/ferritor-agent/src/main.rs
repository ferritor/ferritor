use std::io::IsTerminal as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use ferritor_agent::agent::{Agent, error_chain};
use ferritor_agent::config::Config;
use ferritor_agent::metrics::{self, Exporter, MetricsOverrides};
use ferritor_agent::run::Reloading;
use tracing_subscriber::EnvFilter;

#[cfg(windows)]
mod service;

/// Keeps an application's secrets current as files.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Render the files, then keep them current until stopped. On Windows
    /// also a service's command line (`sc.exe create`, `New-Service`).
    Run {
        #[arg(long, env = "FERRITOR_AGENT_CONFIG")]
        config: PathBuf,
        #[command(flatten)]
        metrics: MetricsArgs,
        /// Where the logs go, appended, instead of stderr: a service has
        /// no console.
        #[cfg(windows)]
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
    /// Render the files once, then exit: 0 when every required secret is
    /// written (an init container, a deploy step).
    Once {
        #[arg(long, env = "FERRITOR_AGENT_CONFIG")]
        config: PathBuf,
        #[command(flatten)]
        metrics: MetricsArgs,
        /// How long to keep retrying an unreachable or unready server.
        #[arg(long, default_value_t = 60)]
        wait_secs: u64,
    },
    /// Run a command with secrets in its environment (`[exec]`), restarted
    /// when they change, and keep any files current too; exits with the
    /// command's exit code.
    #[cfg(unix)]
    Exec {
        #[arg(long, env = "FERRITOR_AGENT_CONFIG")]
        config: PathBuf,
        #[command(flatten)]
        metrics: MetricsArgs,
        /// How long to keep retrying an unreachable or unready server
        /// before the command first starts.
        #[arg(long, default_value_t = 60)]
        wait_secs: u64,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<std::ffi::OsString>,
    },
}

/// `[metrics]` set up once, at startup: each over the config file's own,
/// which a reload can't change (a pod's spec, not its ConfigMap).
#[derive(Args, Clone)]
struct MetricsArgs {
    /// otlp, prometheus or none, over the file's `[metrics] exporter`.
    #[arg(long, env = "FERRITOR_AGENT_METRICS_EXPORTER")]
    metrics_exporter: Option<Exporter>,
    /// Over the file's `[metrics] listen_addr`.
    #[arg(long, env = "FERRITOR_AGENT_METRICS_LISTEN_ADDR")]
    metrics_listen_addr: Option<SocketAddr>,
    /// Over the file's `[metrics] tls` (false: plaintext off loopback).
    #[arg(long, env = "FERRITOR_AGENT_METRICS_TLS")]
    metrics_tls: Option<bool>,
}

impl From<MetricsArgs> for MetricsOverrides {
    fn from(args: MetricsArgs) -> Self {
        Self {
            exporter: args.metrics_exporter,
            listen_addr: args.metrics_listen_addr,
            tls: args.metrics_tls,
        }
    }
}

/// What the agent does with its config.
enum Mode {
    /// Until stopped.
    Run,
    /// Once, retrying a transient failure this long.
    Once(Duration),
    /// A command with `[exec]`'s variables, waiting this long for the first.
    #[cfg(unix)]
    Exec(Duration, Vec<std::ffi::OsString>),
}

fn main() -> ExitCode {
    // First of all, before any key or value is read: the application next
    // to the agent may run as the same user.
    if let Err(e) = protect_memory() {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    let cli = Cli::parse();
    match cli.command {
        #[cfg(not(windows))]
        Command::Run { config, metrics } => {
            log_to_stderr();
            block_on(serve(&config, Mode::Run, metrics.into()))
        }
        #[cfg(windows)]
        Command::Run {
            config,
            metrics,
            log_file,
        } => {
            match &log_file {
                Some(path) => {
                    if let Err(e) = log_to(path) {
                        eprintln!("error: {}: {e}", path.display());
                        return ExitCode::FAILURE;
                    }
                }
                None => log_to_stderr(),
            }
            let metrics = MetricsOverrides::from(metrics);
            if let Some(code) = service::run_if_service(&config, &metrics) {
                return code;
            }
            block_on(serve(&config, Mode::Run, metrics))
        }
        Command::Once {
            config,
            metrics,
            wait_secs,
        } => {
            log_to_stderr();
            block_on(serve(
                &config,
                Mode::Once(Duration::from_secs(wait_secs)),
                metrics.into(),
            ))
        }
        #[cfg(unix)]
        Command::Exec {
            config,
            metrics,
            wait_secs,
            command,
        } => {
            log_to_stderr();
            block_on(serve(
                &config,
                Mode::Exec(Duration::from_secs(wait_secs), command),
                metrics.into(),
            ))
        }
    }
}

/// Linux: no core dumps, no same-user ptrace or /proc/<pid>/mem. Windows:
/// the process's and its threads' access lists let its own account do no
/// more than wait for it, end it and query it
/// (`ferritor_winsec::protect_current_process`).
fn protect_memory() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| format!("marking the process undumpable: {e}"))?;
    #[cfg(windows)]
    ferritor_winsec::protect_current_process()
        .map_err(|e| format!("locking the process against other processes: {e}"))?;
    Ok(())
}

/// Logs to stderr; never values.
fn log_to_stderr() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        // No colour codes in a file, the journal or a pod's log.
        .with_ansi(std::io::stderr().is_terminal())
        .with_env_filter(log_filter())
        .init();
}

/// Logs appended to `path`, without colour; never values.
#[cfg(windows)]
fn log_to(path: &Path) -> std::io::Result<()> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    tracing_subscriber::fmt()
        .with_writer(std::sync::Mutex::new(file))
        .with_ansi(false)
        .with_env_filter(log_filter())
        .init();
    Ok(())
}

fn log_filter() -> EnvFilter {
    EnvFilter::try_from_env("FERRITOR_AGENT_LOG").unwrap_or_else(|_| EnvFilter::new("info"))
}

fn block_on(future: impl Future<Output = ExitCode>) -> ExitCode {
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(future),
        Err(e) => {
            eprintln!("error: starting the runtime: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Loads the config and runs the agent as `mode` says, until stopped by a
/// signal, Ctrl+C or a console's close (or, once, done).
async fn serve(path: &Path, mode: Mode, metrics: MetricsOverrides) -> ExitCode {
    serve_until(path, mode, metrics, stopped(), None, |message| {
        eprintln!("error: {message}")
    })
    .await
}

/// As `serve`, stopped by `stop` (the service manager's stop, for a
/// service), reloading also when `reload` is notified (its `paramchange`),
/// telling `fail` why it couldn't start or finish (stderr on a console; a
/// service has none, so the log).
async fn serve_until(
    path: &Path,
    mode: Mode,
    metrics: MetricsOverrides,
    stop: impl Future<Output = ()>,
    reload: Option<std::sync::Arc<tokio::sync::Notify>>,
    fail: fn(&str),
) -> ExitCode {
    let once = matches!(mode, Mode::Once(_));
    // Before the config is read, so an edit while it's read is a change.
    let reloading = (!once).then(|| {
        let reloading = reloading(path).with_metrics(metrics.clone());
        match reload {
            Some(reload) => reloading.on_request(reload, "the service's paramchange"),
            None => reloading,
        }
    });
    let config = match Config::load_overridden(path, &metrics) {
        Ok(config) => config,
        Err(e) => {
            fail(&format!("{}: {}", path.display(), error_chain(&e)));
            return ExitCode::FAILURE;
        }
    };
    let exec = !matches!(mode, Mode::Run | Mode::Once(_));
    match (exec, config.exec.is_some()) {
        (false, true) => {
            fail(&format!(
                "{}: [exec] is for `ferritor-agent exec`, which runs the command it's for",
                path.display()
            ));
            return ExitCode::FAILURE;
        }
        (true, false) => {
            fail(&format!(
                "{}: exec needs an [exec] section: the variables to set",
                path.display()
            ));
            return ExitCode::FAILURE;
        }
        _ => {}
    }
    tracing::info!(
        server = config.server.addr(),
        outputs = config.outputs.len(),
        "starting"
    );
    // Before anything records: the instruments bind to the provider there
    // is at their first use.
    let metrics = match metrics::start(&config.metrics, "ferritor-agent", !once).await {
        Ok(metrics) => metrics,
        Err(e) => {
            fail(&format!("metrics: {e}"));
            return ExitCode::FAILURE;
        }
    };
    let code = run_agent(config, mode, reloading, stop, fail).await;
    metrics.finish().await;
    code
}

/// Renders once, keeps the files current until `stop`, or runs `exec`'s
/// command.
async fn run_agent(
    config: Config,
    mode: Mode,
    reloading: Option<Reloading>,
    stop: impl Future<Output = ()>,
    fail: fn(&str),
) -> ExitCode {
    #[cfg(unix)]
    let exec = config.exec.clone();
    let mut agent = match Agent::new(config) {
        Ok(agent) => agent,
        Err(e) => {
            fail(&error_chain(&e));
            return ExitCode::FAILURE;
        }
    };
    match mode {
        Mode::Once(wait) => match ferritor_agent::run::once(&mut agent, wait).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                fail(&e.to_string());
                ExitCode::FAILURE
            }
        },
        Mode::Run => {
            ferritor_agent::run::run(&mut agent, reloading, stop).await;
            tracing::info!("stopped; the files stay as they are");
            ExitCode::SUCCESS
        }
        #[cfg(unix)]
        Mode::Exec(wait, command) => {
            let Some(exec) = exec else {
                return ExitCode::FAILURE;
            };
            // Which signal it was, to pass the same on to the command.
            drop(stop);
            match ferritor_agent::run::exec(
                &mut agent,
                &exec,
                &command,
                wait,
                std::io::stdin().is_terminal(),
                reloading,
                stop_signal(),
            )
            .await
            {
                Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
                Err(e) => {
                    fail(&error_chain(&e));
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// Reloads when the config file at `path` changes, and on Unix at SIGHUP
/// (without the handler, a SIGHUP would end the agent).
fn reloading(path: &Path) -> Reloading {
    #[cfg_attr(not(unix), expect(unused_mut))]
    let mut reloading = Reloading::new(path);
    #[cfg(unix)]
    if let Err(e) = reloading.on_hangup() {
        tracing::warn!(error = %e, "can't catch SIGHUP: the config reloads when its file changes only");
    }
    reloading
}

/// SIGTERM or SIGINT, saying which (`exec` passes it on).
#[cfg(unix)]
async fn stop_signal() -> ferritor_agent::run::StopSignal {
    use ferritor_agent::run::StopSignal;
    let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    else {
        tokio::signal::ctrl_c().await.ok();
        return StopSignal::Int;
    };
    tokio::select! {
        _ = term.recv() => StopSignal::Term,
        _ = tokio::signal::ctrl_c() => StopSignal::Int,
    }
}

/// SIGTERM or SIGINT.
#[cfg(unix)]
async fn stopped() {
    let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    else {
        // Without the handler, Ctrl-C alone stops it.
        tokio::signal::ctrl_c().await.ok();
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

/// Ctrl+C or Ctrl+Break, the console closing, the user logging off or the
/// system shutting down.
#[cfg(windows)]
async fn stopped() {
    use tokio::signal::windows;
    let (Ok(mut brk), Ok(mut close), Ok(mut shutdown)) = (
        windows::ctrl_break(),
        windows::ctrl_close(),
        windows::ctrl_shutdown(),
    ) else {
        tokio::signal::ctrl_c().await.ok();
        return;
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = brk.recv() => {}
        _ = close.recv() => {}
        _ = shutdown.recv() => {}
    }
}
