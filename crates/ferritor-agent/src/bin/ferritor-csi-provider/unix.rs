//! The provider itself, on Unix: it serves the driver on a Unix socket.

use std::io::IsTerminal as _;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use ferritor_agent::agent::error_chain;
use ferritor_agent::csi::config::{Overrides, ProviderConfig};
use ferritor_agent::csi::proto::csi_driver_provider_server::CsiDriverProviderServer;
use ferritor_agent::csi::provider::Provider;
use ferritor_agent::metrics::{self, Exporter, MetricsOverrides};
use ferritor_agent::run::RELOAD_CHECK;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tracing_subscriber::EnvFilter;

/// Serves ferritor secrets to the Secrets Store CSI Driver on this node.
#[derive(Parser)]
// Its own name: it's a binary of the ferritor-agent package, whose name
// clap would show (`--version`) otherwise.
#[command(name = "ferritor-csi-provider", version)]
struct Cli {
    #[arg(long, env = "FERRITOR_CSI_PROVIDER_CONFIG")]
    config: PathBuf,
    // What the provider sets up once, at startup: each over the config
    // file's own, which a reload can't change (a pod's spec, not its
    // ConfigMap).
    /// The driver's socket, over the file's `socket`.
    #[arg(long, env = "FERRITOR_CSI_PROVIDER_SOCKET")]
    socket: Option<PathBuf>,
    /// otlp, prometheus or none, over the file's `[metrics] exporter`.
    #[arg(long, env = "FERRITOR_CSI_PROVIDER_METRICS_EXPORTER")]
    metrics_exporter: Option<Exporter>,
    /// Over the file's `[metrics] listen_addr`.
    #[arg(long, env = "FERRITOR_CSI_PROVIDER_METRICS_LISTEN_ADDR")]
    metrics_listen_addr: Option<SocketAddr>,
    /// Over the file's `[metrics] tls` (false: plaintext off loopback).
    #[arg(long, env = "FERRITOR_CSI_PROVIDER_METRICS_TLS")]
    metrics_tls: Option<bool>,
}

#[tokio::main]
pub async fn main() -> ExitCode {
    // First of all, before any token, key or value is in memory: no core
    // dumps, no same-user ptrace or /proc/<pid>/mem.
    #[cfg(target_os = "linux")]
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        eprintln!("error: marking the process undumpable: {e}");
        return ExitCode::FAILURE;
    }
    // Logs to stderr; never tokens or values.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_env_filter(
            EnvFilter::try_from_env("FERRITOR_CSI_PROVIDER_LOG")
                .unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    let overrides = Overrides {
        socket: cli.socket,
        metrics: MetricsOverrides {
            exporter: cli.metrics_exporter,
            listen_addr: cli.metrics_listen_addr,
            tls: cli.metrics_tls,
        },
    };
    // Read once: what runs is what the reloads compare with.
    let loaded = std::fs::read(&cli.config).ok();
    let config = match parse(&cli.config, loaded.as_deref(), &overrides) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("error: {}: {e}", cli.config.display());
            return ExitCode::FAILURE;
        }
    };
    // Before anything records: the instruments bind to the provider there
    // is at their first use.
    let metrics = match metrics::start(&config.metrics, "ferritor-csi-provider", true).await {
        Ok(metrics) => metrics,
        Err(e) => {
            eprintln!("error: metrics: {e}");
            return ExitCode::FAILURE;
        }
    };
    let served = serve(config, cli.config, loaded, overrides).await;
    metrics.finish().await;
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(
    config: ProviderConfig,
    path: PathBuf,
    loaded: Option<Vec<u8>>,
    overrides: Overrides,
) -> Result<(), String> {
    let socket = config.socket.clone();
    // A socket left by a provider that didn't stop cleanly: bind fails on it.
    match std::fs::remove_file(&socket) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("removing the old {}: {e}", socket.display()));
        }
        _ => {}
    }
    // Created owner-only, no window with the umask's mode (the provider
    // writes no other file).
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let listener = UnixListener::bind(&socket)
        .map_err(|e| format!("listening on {}: {e}", socket.display()))?;
    // The driver (root) only: a pod reaching the socket could ask for any
    // volume. Already so from the umask; said again, explicitly.
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("restricting {}: {e}", socket.display()))?;
    tracing::info!(
        socket = %socket.display(),
        server = config.server,
        exchange = config.exchange,
        "serving the Secrets Store CSI Driver"
    );
    let ca = Ca::read(config.ca.clone());
    let provider = Arc::new(Provider::new(config));
    // Caught before serving: from here on SIGHUP reloads, never ends it.
    let hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("catching SIGHUP: {e}"))?;
    metrics::provider().config_reloads_known();
    let reloading = tokio::spawn(keep_reloading(
        Arc::clone(&provider),
        path,
        loaded,
        ca,
        overrides,
        hangup,
    ));
    let served = tonic::transport::Server::builder()
        .add_service(CsiDriverProviderServer::new(provider))
        .serve_with_incoming_shutdown(UnixListenerStream::new(listener), stopped())
        .await;
    reloading.abort();
    std::fs::remove_file(&socket).ok();
    tracing::info!("stopped");
    served.map_err(|e| format!("serving: {e}"))
}

/// Reloads the config whenever its file changes (looked at every
/// `RELOAD_CHECK`: a ConfigMap's update lands in the file without a
/// signal) or at SIGHUP. One that doesn't load leaves the running one in
/// force (logged, counted); the next change tries again. The CA file is
/// looked at too: its content changed, what came through connections it
/// verified is dropped (`Provider::ca_changed`).
async fn keep_reloading(
    provider: Arc<Provider>,
    path: PathBuf,
    mut loaded: Option<Vec<u8>>,
    mut ca: Ca,
    overrides: Overrides,
    mut hangup: tokio::signal::unix::Signal,
) {
    let mut ticks =
        tokio::time::interval_at(tokio::time::Instant::now() + RELOAD_CHECK, RELOAD_CHECK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let signalled = tokio::select! {
            _ = ticks.tick() => false,
            _ = hangup.recv() => true,
        };
        // Each CA read before the drop it may cause, never after: a
        // connection made in between is dropped with the rest, one made
        // after reads what was recorded or newer (seen next time).
        if ca.changed() {
            provider.ca_changed();
        }
        let bytes = std::fs::read(&path).ok();
        if signalled || bytes != loaded {
            if signalled {
                tracing::info!("SIGHUP: reloading the config");
            }
            let parsed = parse(&path, bytes.as_deref(), &overrides);
            loaded = bytes;
            match parsed {
                Ok(config) => {
                    let next = (config.ca != ca.path).then(|| Ca::read(config.ca.clone()));
                    let reloaded = provider.reload(config);
                    tracing::info!(
                        reconnected = reloaded.reconnected,
                        unwatched = reloaded.unwatched,
                        "the config reloaded"
                    );
                    metrics::provider().config_reload(true);
                    if let Some(next) = next {
                        ca = next;
                    }
                }
                Err(error) => {
                    tracing::error!(
                        path = %path.display(),
                        error,
                        "the config changed but doesn't load; still running the previous one"
                    );
                    metrics::provider().config_reload(false);
                }
            }
        }
    }
}

/// The CA file in force, as last read.
struct Ca {
    path: PathBuf,
    content: Option<Vec<u8>>,
    unreadable: bool,
}

impl Ca {
    fn read(path: PathBuf) -> Self {
        let content = std::fs::read(&path).ok();
        Self {
            unreadable: content.is_none(),
            path,
            content,
        }
    }

    /// Whether the file now reads other than it did. One that can't be
    /// read is no change (the connections it verified stay), warned of
    /// once.
    fn changed(&mut self) -> bool {
        match std::fs::read(&self.path) {
            Ok(content) => {
                self.unreadable = false;
                if self.content.as_ref() == Some(&content) {
                    return false;
                }
                self.content = Some(content);
                true
            }
            Err(error) => {
                if !self.unreadable {
                    tracing::warn!(
                        path = %self.path.display(),
                        %error,
                        "the CA file can't be read; keeping the connections it verified"
                    );
                    self.unreadable = true;
                }
                false
            }
        }
    }
}

/// The config from the bytes compared, the command line's settings over
/// it, or, unreadable, the load's error.
fn parse(
    path: &Path,
    bytes: Option<&[u8]>,
    overrides: &Overrides,
) -> Result<ProviderConfig, String> {
    match bytes {
        Some(bytes) => std::str::from_utf8(bytes)
            .map_err(|_| "not UTF-8".to_owned())
            .and_then(|text| {
                ProviderConfig::parse_with(text, overrides).map_err(|e| error_chain(&e))
            }),
        None => ProviderConfig::load_with(path, overrides).map_err(|e| error_chain(&e)),
    }
}

/// SIGTERM or SIGINT.
async fn stopped() {
    let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    else {
        tokio::signal::ctrl_c().await.ok();
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
