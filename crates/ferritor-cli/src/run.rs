//! Running a command against the server. Results go to stdout, guidance and
//! warnings to stderr, so `ferritor get … > file` and `ferritor init … > shares`
//! capture only the data.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use ferritor_core::audit_chain;
use ferritor_core::crypto::Share;
use ferritor_core::messages::reason;
use ferritor_core::proto::v1 as pb;
use ferritor_core::proto::v1::dynamic_service_client::DynamicServiceClient;
use ferritor_core::proto::v1::secrets_service_client::SecretsServiceClient;
use ferritor_core::proto::v1::system_service_client::SystemServiceClient;
use tonic::Code;
use zeroize::Zeroizing;

use crate::cli::{
    Audit, Cli, Command, IdentityCommand, IssueFormat, LeaseCommand, Metadata, NamespaceCommand,
    PolicyCommand, Rekey, ScheduleCommand,
};
use crate::input::{self, hex, unhex};

use ferritor_client::exchange::{ExchangeError, Issued, TokenSource};
use ferritor_client::{ConnectError, Server, Transport};
pub use ferritor_client::{ServerError, Unreachable, answer};

/// The server to talk to, from the CLI's options: checks the address and
/// TLS options fit together before anything is sent, so a mismatch is a
/// clear error rather than a failed handshake.
async fn server(cli: &Cli) -> anyhow::Result<Server> {
    let https = cli.addr.starts_with("https://");
    if let Some(source) = token_source(cli)? {
        if !https {
            anyhow::bail!("--token-file is for TLS: use an https:// address with it");
        }
        let issued = exchange(&source).await?;
        return Ok(Server::issued(&cli.addr, &source.ca, &issued)?.with_wait_notice(wait_notice));
    }
    let server = match (https, &cli.ca, &cli.cert, &cli.key) {
        (false, None, None, None) => Server::plain(&cli.addr),
        (false, ..) => {
            anyhow::bail!("--ca, --cert and --key are for TLS: use an https:// address with them")
        }
        (true, Some(ca), Some(cert), Some(key)) => Server::tls(&cli.addr, ca, cert, key)?,
        (true, None, ..) => anyhow::bail!(
            "an https:// server needs --ca (or FERRITOR_CA): the CA certificate to verify it with"
        ),
        (true, Some(_), ..) => anyhow::bail!(
            "an https:// server needs --cert and --key (or FERRITOR_CERT and FERRITOR_KEY), or \
             --token-file and --exchange: it only accepts callers with a client certificate"
        ),
    };
    Ok(server.with_wait_notice(wait_notice))
}

/// The token exchange's settings, if --token-file is given.
fn token_source(cli: &Cli) -> anyhow::Result<Option<TokenSource>> {
    let (Some(token_file), Some(exchange)) = (&cli.token_file, &cli.exchange) else {
        return Ok(None);
    };
    if !exchange.starts_with("https://") {
        anyhow::bail!("--exchange {exchange:?}: the server's token exchange, an https:// address");
    }
    let Some(ca) = &cli.ca else {
        anyhow::bail!(
            "--token-file needs --ca (or FERRITOR_CA): the CA certificate to verify the server with"
        );
    };
    Ok(Some(TokenSource {
        exchange_addr: exchange.clone(),
        ca: ca.clone(),
        token_file: token_file.clone(),
    }))
}

async fn exchange(source: &TokenSource) -> anyhow::Result<Issued> {
    exchange_answer(ferritor_client::exchange::exchange(source).await)
}

async fn exchange_token(
    exchange_addr: &str,
    ca: &std::path::Path,
    token: &str,
) -> anyhow::Result<Issued> {
    exchange_answer(ferritor_client::exchange::exchange_token(exchange_addr, ca, token).await)
}

/// Tells a person signing in where to go, on stderr (stdout is for the
/// result).
struct StderrPrompt;

impl crate::oidc::Prompt for StderrPrompt {
    fn show(&mut self, verification_uri: &str, user_code: &str, complete: Option<&str>) {
        match complete {
            Some(complete) => eprintln!(
                "To sign in, open {complete}\n(or {verification_uri} and enter the code \
                 {user_code}).\nWaiting for the sign-in to be approved…"
            ),
            None => eprintln!(
                "To sign in, open {verification_uri} and enter the code {user_code}.\n\
                 Waiting for the sign-in to be approved…"
            ),
        }
    }
}

fn exchange_answer(answer: Result<Issued, ExchangeError>) -> anyhow::Result<Issued> {
    answer.map_err(|e| match e {
        // The server's refusal, findable by `hint`.
        ExchangeError::Refused { addr, source } => anyhow::Error::new(*source)
            .context(format!("the token exchange at {addr} gave no certificate")),
        other => anyhow::Error::new(other),
    })
}

/// `ferritor login`: one exchange, its certificate and key written (the key
/// created readable by the user alone, replacing any file there). The
/// token is --token-file's, or with `provider` (`--oidc`) the ID token of a
/// sign-in there.
async fn login(
    cli: &Cli,
    provider: Option<&crate::oidc::Provider>,
    cert_out: &std::path::Path,
    key_out: &std::path::Path,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let issued = match provider {
        Some(provider) => {
            let (Some(exchange_addr), Some(ca)) = (&cli.exchange, &cli.ca) else {
                anyhow::bail!(
                    "login --oidc needs --exchange and --ca (or FERRITOR_EXCHANGE and \
                     FERRITOR_CA): the server's token exchange and the CA to verify it with"
                );
            };
            if !exchange_addr.starts_with("https://") {
                anyhow::bail!(
                    "--exchange {exchange_addr:?}: the server's token exchange, an https:// address"
                );
            }
            let token = crate::oidc::sign_in(provider, &mut StderrPrompt)
                .await
                .context("signing in at the identity provider")?;
            exchange_token(exchange_addr, ca, &token).await?
        }
        None => {
            let Some(source) = token_source(cli)? else {
                anyhow::bail!(
                    "login needs --token-file and --exchange (or FERRITOR_TOKEN_FILE and \
                     FERRITOR_EXCHANGE), or --oidc"
                );
            };
            exchange(&source).await?
        }
    };
    write_private(key_out, issued.key().as_bytes())
        .with_context(|| format!("writing {}", key_out.display()))?;
    std::fs::write(cert_out, &issued.certificate)
        .with_context(|| format!("writing {}", cert_out.display()))?;
    let expires = jiff::Timestamp::try_from(issued.not_after)
        .map_or_else(|_| "?".to_owned(), |at| at.to_string());
    writeln!(out, "identity: {}\nexpires: {expires}", issued.identity)?;
    eprintln!(
        "Use it with --cert {} --key {} (or FERRITOR_CERT and FERRITOR_KEY) until it expires.",
        cert_out.display(),
        key_out.display()
    );
    Ok(())
}

/// Writes `contents` to `path` readable by the user alone, replacing what's
/// there (removed first, so an existing file's wider access isn't kept):
/// mode 0600 on Unix; on Windows a protected access list of the user,
/// SYSTEM and Administrators, never the folder's inherited one
/// (`ferritor_winsec::create_private_file`: the file is created with it).
fn write_private(path: &std::path::Path, contents: &[u8]) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = create_private(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

#[cfg(unix)]
fn create_private(path: &std::path::Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
fn create_private(path: &std::path::Path) -> io::Result<std::fs::File> {
    ferritor_winsec::create_private_file(path)
}

/// A short rate limit being waited out (`ferritor_client::retry`), on stderr.
fn wait_notice(limit: &str, wait: Duration) {
    eprintln!(
        "rate limited by the server ({limit}): retrying in {} ms",
        wait.as_millis()
    );
}

/// A channel to `server`; an unreachable server stays an [`Unreachable`]
/// of its own, which [`hint`] looks for.
async fn channel(server: &Server) -> anyhow::Result<Transport> {
    ferritor_client::connect(server).await.map_err(|e| match e {
        ConnectError::Unreachable(unreachable) => anyhow::Error::new(unreachable),
        other => anyhow::Error::new(other),
    })
}

/// A share typed at a hidden prompt or piped in, as hex.
fn read_share(prompt: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let line = input::secret_line(prompt).context("reading the share")?;
    if line.trim().is_empty() {
        anyhow::bail!("no share given (stdin was empty)");
    }
    Ok(unhex(&line)?)
}

/// Hands the operators their shares: stdout, flushed. The server already
/// holds the root key they belong to, so if stdout fails (`| head -1`, a
/// full disk, a closed terminal; Rust ignores SIGPIPE, so these are plain
/// errors) the shares would be gone for good. So the whole set goes to
/// stderr as a last resort, and the error says where they ended up.
fn deliver_shares(out: &mut impl Write, shares: &[Vec<u8>]) -> anyhow::Result<()> {
    let Err(stdout_error) = print_shares(out, shares).and_then(|()| out.flush()) else {
        return Ok(());
    };
    let mut err = io::stderr().lock();
    let fallback = writeln!(
        err,
        "Could not write the shares to stdout ({stdout_error}). All of them, here instead:"
    )
    .and_then(|()| print_shares(&mut err, shares))
    .and_then(|()| err.flush());
    Err(match fallback {
        Ok(()) => anyhow::Error::new(stdout_error)
            .context("writing the shares to stdout failed; they are on stderr above"),
        Err(_) => anyhow::Error::new(stdout_error)
            .context("writing the shares failed on both stdout and stderr: they are lost"),
    })
}

/// Shares printed to a terminal stay in its scrollback (and possibly a
/// terminal log); a redirect to a file avoids that.
fn warn_about_scrollback() {
    if io::stdout().is_terminal() {
        eprintln!(
            "The shares are in this terminal's scrollback: clear it once they're handed out\n\
             (or next time, redirect stdout to a file)."
        );
    }
}

/// `share <id> (generation <g>): <hex>`, one per line.
fn print_shares(out: &mut impl Write, shares: &[Vec<u8>]) -> io::Result<()> {
    for (i, bytes) in shares.iter().enumerate() {
        match Share::from_bytes(bytes) {
            Ok(share) => writeln!(
                out,
                "share {} (generation {}): {}",
                share.id(),
                share.generation(),
                hex(bytes)
            )?,
            // Not ours to judge: print it anyway, it's the operators' key.
            Err(_) => writeln!(out, "share #{}: {}", i + 1, hex(bytes))?,
        }
    }
    Ok(())
}

fn print_status(out: &mut impl Write, s: &pb::SealStatus) -> io::Result<()> {
    if !s.initialized {
        return writeln!(out, "not initialized");
    }
    writeln!(out, "{}", if s.sealed { "sealed" } else { "unsealed" })?;
    writeln!(out, "shares: {}, threshold: {}", s.shares, s.threshold)?;
    writeln!(out, "generation: {}", s.generation)?;
    if s.sealed {
        writeln!(out, "unseal progress: {}/{}", s.progress, s.threshold)?;
    }
    if let Some(rekey) = &s.rekey {
        let phase = match rekey.phase() {
            pb::RekeyPhase::Authorizing => "authorizing (current shares)".to_owned(),
            pb::RekeyPhase::Verifying => match rekey.generation {
                0 => "verifying (new shares)".to_owned(),
                g => format!("verifying (new shares, generation {g})"),
            },
            // Status never sends these; if it ever does, show what it was.
            other => other.as_str_name().to_owned(),
        };
        writeln!(out, "rekey: {phase}, {}/{}", rekey.progress, rekey.required)?;
        // The server leaves it out for callers who may not rekey.
        if !rekey.nonce.is_empty() {
            writeln!(out, "rekey nonce: {}", rekey.nonce)?;
        }
    }
    if let Some(auto) = &s.auto_unseal {
        print_auto_unseal(out, auto)?;
    }
    if let Some(guidance) = rekey_guidance(s) {
        eprintln!("{guidance}");
    }
    Ok(())
}

fn print_auto_unseal(out: &mut impl Write, a: &pb::AutoUnsealStatus) -> io::Result<()> {
    let half = |h: &Option<pb::AutoUnsealHold>| match h {
        Some(h) if h.readable => format!("hold {}, released {}", h.hold, h.released),
        Some(_) => "unreadable (counts as held)".to_owned(),
        None => "-".to_owned(),
    };
    if a.provider.is_empty() {
        writeln!(out, "auto-unseal: not configured (shares only)")?;
    } else {
        writeln!(out, "auto-unseal: {} {}", a.provider, a.key_id)?;
        writeln!(
            out,
            "auto-unseal wrap for this generation: {}",
            if a.wrapped { "yes" } else { "no" }
        )?;
        if !a.last_result.is_empty() {
            writeln!(out, "auto-unseal last attempt: {}", a.last_result)?;
        }
        if !a.last_error.is_empty() {
            writeln!(out, "auto-unseal last error: {}", a.last_error)?;
        }
    }
    writeln!(
        out,
        "auto-unseal hold: {} (held here: {}; keys database: {}; data database: {})",
        if a.held { "HELD" } else { "released" },
        if a.held_here {
            "yes, until this server is unsealed"
        } else {
            "no"
        },
        half(&a.keys_hold),
        half(&a.data_hold)
    )?;
    Ok(())
}

/// What to do about a rekey in progress, from the status alone.
fn rekey_guidance(s: &pb::SealStatus) -> Option<String> {
    let rekey = s.rekey.as_ref()?;
    let nonce = &rekey.nonce;
    if nonce.is_empty() {
        return Some(
            "A rekey is in progress. Its nonce is shown only to callers allowed to rekey; \
             ask an operator who is."
                .to_owned(),
        );
    }
    Some(match rekey.phase() {
        pb::RekeyPhase::Authorizing => format!(
            "A rekey is in progress. Continue with `ferritor rekey submit --nonce {nonce}`,\n\
             or abandon it with `ferritor rekey cancel --nonce {nonce}`."
        ),
        // The commit landed but wasn't confirmed: the stored generation is
        // already the one the new shares carry.
        pb::RekeyPhase::Verifying if rekey.generation != 0 && s.generation == rekey.generation => {
            format!(
                "The new key is already stored (generation {}): the rekey's commit landed\n\
                 but wasn't confirmed. Only the new shares unseal now; keep them. Run\n\
                 `ferritor rekey verify --nonce {nonce}` again to finish.",
                rekey.generation
            )
        }
        pb::RekeyPhase::Verifying => format!(
            "A rekey is in progress. Continue with `ferritor rekey verify --nonce {nonce}`,\n\
             or abandon it with `ferritor rekey cancel --nonce {nonce}`."
        ),
        other => format!(
            "The server reported an unexpected rekey phase ({}). Check `ferritor status`\n\
             again; to abandon it, `ferritor rekey cancel --nonce {nonce}`.",
            other.as_str_name()
        ),
    })
}

pub(crate) type SystemClient = SystemServiceClient<Transport>;
pub(crate) type SecretsClient = SecretsServiceClient<Transport>;
type DynamicClient = DynamicServiceClient<Transport>;

async fn system_client(addr: &Server) -> anyhow::Result<SystemClient> {
    Ok(SystemServiceClient::new(channel(addr).await?))
}

async fn secrets_client(addr: &Server) -> anyhow::Result<SecretsClient> {
    Ok(SecretsServiceClient::new(channel(addr).await?))
}

async fn dynamic_client(addr: &Server) -> anyhow::Result<DynamicClient> {
    Ok(DynamicServiceClient::new(channel(addr).await?))
}

pub async fn run(cli: &Cli) -> anyhow::Result<()> {
    // Only for commands that connect: an offline one ignores the server
    // settings.
    let addr = || server(cli);
    let out = &mut io::stdout().lock();
    match &cli.command {
        Command::Status => status(system_client(&addr().await?).await?, out).await,
        Command::Init { shares, threshold } => {
            init(
                system_client(&addr().await?).await?,
                *shares,
                *threshold,
                out,
            )
            .await
        }
        Command::Unseal {
            reset,
            recommit,
            auto,
            release_hold,
        } => {
            let flags = UnsealFlags {
                reset: *reset,
                recommit: *recommit,
                auto: *auto,
                release_hold: *release_hold,
            };
            unseal(system_client(&addr().await?).await?, flags, out).await
        }
        Command::Seal => seal(system_client(&addr().await?).await?, out).await,
        Command::Rotate { namespace } => {
            rotate(system_client(&addr().await?).await?, namespace, out).await
        }
        Command::Rewrap {
            max_rows,
            namespace,
        } => {
            rewrap(
                system_client(&addr().await?).await?,
                *max_rows,
                namespace.clone().unwrap_or_default(),
                out,
            )
            .await
        }
        Command::Purge { max_rows } => {
            purge(system_client(&addr().await?).await?, *max_rows, out).await
        }
        Command::DestroyKek { namespace, version } => {
            destroy_kek(
                system_client(&addr().await?).await?,
                namespace,
                *version,
                out,
            )
            .await
        }
        Command::Namespace(command) => {
            namespace_command(system_client(&addr().await?).await?, command, out).await
        }
        Command::Policy(command) => {
            let client = crate::policy::PolicyClient::new(channel(&addr().await?).await?);
            crate::policy::policy_command(client, command, out).await
        }
        Command::Identity(command) => {
            identity_command(system_client(&addr().await?).await?, command, out).await
        }
        Command::Schedule(command) => {
            schedule_command(system_client(&addr().await?).await?, command, out).await
        }
        Command::Rekey(rekey) => {
            rekey_command(system_client(&addr().await?).await?, rekey, out).await
        }
        Command::Login {
            cert_out,
            key_out,
            oidc,
            oidc_issuer,
            oidc_client_id,
            oidc_ca,
            oidc_scopes,
        } => {
            let provider = match (oidc, oidc_issuer, oidc_client_id) {
                (true, Some(issuer), Some(client_id)) => Some(crate::oidc::Provider {
                    issuer: issuer.clone(),
                    client_id: client_id.clone(),
                    ca: oidc_ca.clone(),
                    scopes: oidc_scopes.clone(),
                }),
                (true, ..) => anyhow::bail!(
                    "login --oidc needs --oidc-issuer and --oidc-client-id (or \
                     FERRITOR_OIDC_ISSUER and FERRITOR_OIDC_CLIENT_ID)"
                ),
                (false, ..) => None,
            };
            login(cli, provider.as_ref(), cert_out, key_out, out).await
        }
        Command::Report {
            since,
            until,
            audit_logs,
            public_key,
            format,
            partial,
        } => {
            // Not reaching the server, for whatever reason (a certificate
            // exchange that fails, the server down, a setting wrong), is a
            // gap in the report: refused with it, or --partial's history.
            let clients = async { channel(&addr().await?).await }
                .await
                .map(|channel| {
                    (
                        SystemServiceClient::new(channel.clone()),
                        SecretsServiceClient::new(channel),
                    )
                });
            let request = crate::report::Request {
                since: *since,
                until: *until,
                audit_logs,
                public_keys: public_key,
                format: *format,
                partial: *partial,
            };
            crate::report::report(clients, &request, out).await
        }
        Command::Audit(Audit::Verify { public_key }) => {
            verify_audit_log(public_key, io::stdin().lock(), out)
        }
        Command::Get { path, version } => {
            get(secrets_client(&addr().await?).await?, path, *version, out).await
        }
        Command::Put {
            path,
            allow_empty,
            expected_version,
            labels,
        } => {
            put(
                secrets_client(&addr().await?).await?,
                path,
                *allow_empty,
                *expected_version,
                label_map(labels)?,
                out,
            )
            .await
        }
        Command::Generate {
            path,
            profile,
            expected_version,
            labels,
        } => {
            generate(
                secrets_client(&addr().await?).await?,
                path,
                profile.as_deref(),
                *expected_version,
                label_map(labels)?,
                out,
            )
            .await
        }
        Command::Delete { path, version } => {
            delete(secrets_client(&addr().await?).await?, path, *version, out).await
        }
        Command::Restore { path, version } => {
            restore(secrets_client(&addr().await?).await?, path, *version, out).await
        }
        Command::Versions { path } => {
            history(secrets_client(&addr().await?).await?, path, out).await
        }
        Command::List {
            prefix,
            labels,
            flagged,
            overdue,
            older_than,
        } => {
            list(
                secrets_client(&addr().await?).await?,
                prefix,
                label_map(labels)?,
                (*flagged, *overdue, *older_than),
                out,
            )
            .await
        }
        Command::Lease(command) => {
            lease_command(dynamic_client(&addr().await?).await?, command, out).await
        }
        Command::Metadata(Metadata::Get { path }) => {
            metadata(secrets_client(&addr().await?).await?, path, out).await
        }
        Command::Metadata(Metadata::Set { path, labels }) => {
            let set = label_map(labels)?;
            update_labels(
                secrets_client(&addr().await?).await?,
                path,
                set,
                Vec::new(),
                out,
            )
            .await
        }
        Command::Metadata(Metadata::Unset { path, keys }) => {
            update_labels(
                secrets_client(&addr().await?).await?,
                path,
                HashMap::new(),
                keys.clone(),
                out,
            )
            .await
        }
    }
}

async fn status(mut client: SystemClient, out: &mut impl Write) -> anyhow::Result<()> {
    let reply = answer(client.status(pb::StatusRequest {}).await)?;
    let status = reply.status.context("no status in the reply")?;
    print_status(out, &status)?;
    if status.initialized {
        let now = jiff::Timestamp::now().as_second();
        let overdue = |due: i64| if now >= due { " (overdue)" } else { "" };
        if let Some(root) = &reply.root_key_rotation {
            writeln!(
                out,
                "root key: since {}, rotation due {}{}",
                utc(root.since_unix),
                utc(root.due_unix),
                overdue(root.due_unix)
            )?;
        }
        writeln!(
            out,
            "KEK rotation: {} overdue, {} due soon",
            reply.keks_rotation_overdue, reply.keks_rotation_due_soon
        )?;
        for kek in &reply.active_keks {
            if let Some(rotation) = &kek.rotation {
                writeln!(
                    out,
                    "  {}\tKEK {}\tsince {}\tdue {}{}",
                    kek.namespace,
                    kek.version,
                    utc(rotation.since_unix),
                    utc(rotation.due_unix),
                    overdue(rotation.due_unix)
                )?;
            }
        }
        print_schedule(out, &reply.scheduled_tasks)?;
        // Last, as it always was: scripts read the count from the end.
        writeln!(out, "namespaces: {}", reply.namespaces)?;
        if reply.namespaces == 0 {
            eprintln!(
                "No namespace yet: nothing can be stored until one exists (`ferritor namespace \
                 create <name>`; a secret's path starts with its namespace)."
            );
        }
    }
    if reply.vanished_keks > 0 {
        writeln!(
            out,
            "vanished KEKs held by this server: {}",
            reply.vanished_keks
        )?;
        eprintln!(
            "The keys database lost these KEKs (`ferritor namespace list` shows which); this \
             server's memory has the last copy, kept for reading only. Don't seal or restart \
             it: run `ferritor rewrap` against this server (this --addr) to move their rows onto \
             a stored KEK (see https://ferritor.dev/operations/high-availability)."
        );
    }
    Ok(())
}

/// A namespace's KEK versions and their states, oldest first: what to check
/// before `ferritor destroy-kek` (only a retired version can go).
fn keks(keks: &[pb::KekVersion]) -> String {
    if keks.is_empty() {
        return "none".to_owned();
    }
    keks.iter()
        .map(|kek| {
            let state = match kek.state() {
                pb::KekState::Active => "active",
                pb::KekState::DecryptOnly => "decrypt-only",
                pb::KekState::Retired => "retired",
                pb::KekState::Destroyed => "destroyed",
                pb::KekState::Unspecified => "unknown",
            };
            format!("{} {state}", kek.version)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

async fn init(
    mut client: SystemClient,
    shares: u32,
    threshold: u32,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let reply = answer(client.init(pb::InitRequest { shares, threshold }).await)?;
    deliver_shares(out, &reply.shares)?;
    eprintln!(
        "Initialized: {shares} shares, any {threshold} unseal. The server is still sealed.\n\
         These shares are shown only once. Give each to a different operator,\n\
         then unseal with `ferritor unseal`, once per share."
    );
    warn_about_scrollback();
    Ok(())
}

#[derive(Clone, Copy)]
struct UnsealFlags {
    reset: bool,
    recommit: bool,
    auto: bool,
    release_hold: bool,
}

async fn unseal(
    mut client: SystemClient,
    flags: UnsealFlags,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let share = if flags.reset || flags.auto {
        Zeroizing::new(Vec::new())
    } else {
        read_share("Unseal share (hidden): ")?
    };
    let reply = answer(
        client
            .unseal(pb::UnsealRequest {
                share: share.to_vec(),
                reset: flags.reset,
                recommit: flags.recommit,
                auto: flags.auto,
                release_hold: flags.release_hold,
            })
            .await,
    )?;
    print_status(out, &reply.status.context("no status in the reply")?)?;
    Ok(())
}

async fn seal(mut client: SystemClient, out: &mut impl Write) -> anyhow::Result<()> {
    let reply = answer(client.seal(pb::SealRequest {}).await)?;
    writeln!(out, "sealed")?;
    if !reply.hold_set {
        eprintln!(
            "WARNING: the server is sealed, but the auto-unseal hold is NOT set in both\n\
             databases yet (one couldn't be written): a restart could unseal it again.\n\
             The server keeps retrying; check `ferritor status` (\"held\") before relying\n\
             on it, and for a lockout that holds regardless, disable the KMS key."
        );
    }
    if let Some(status) = &reply.status {
        writeln!(out, "generation: {}", status.generation)?;
    }
    match reply.pending_rekey() {
        pb::PendingRekey::Committed => eprintln!(
            "WARNING: a rekey in progress had already been stored. Only the NEW shares\n\
             unseal now (generation above). Keep them; the old ones are useless."
        ),
        pb::PendingRekey::Unknown => eprintln!(
            "WARNING: a rekey in progress could not be confirmed either way. Keep BOTH\n\
             the old and the new shares until an unseal succeeds; `ferritor status` shows\n\
             which generation is current."
        ),
        pb::PendingRekey::Discarded => {
            eprintln!("A rekey in progress was discarded; the current shares still work.");
        }
        pb::PendingRekey::None | pb::PendingRekey::Unspecified => {}
    }
    Ok(())
}

async fn rotate(
    mut client: SystemClient,
    namespace: &str,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let reply = answer(
        client
            .rotate_kek(pb::RotateKekRequest {
                namespace: namespace.to_owned(),
            })
            .await,
    )?;
    writeln!(out, "active KEK version: {}", reply.version)?;
    Ok(())
}

async fn rewrap(
    mut client: SystemClient,
    max_rows: u32,
    namespace: String,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let (mut rewrapped, mut failed, mut retired) = (0_u64, 0_u64, Vec::new());
    let mut released = Vec::new();
    loop {
        let request = pb::RewrapRequest {
            max_rows,
            namespace: namespace.clone(),
        };
        let reply = match answer(client.rewrap(request).await) {
            Ok(reply) => reply,
            Err(e) => {
                // Earlier calls' work is done and stays done.
                if rewrapped > 0 || !retired.is_empty() {
                    eprintln!(
                        "Before the error: rewrapped {rewrapped}, retired {}.",
                        kek_refs(&retired)
                    );
                }
                return Err(e.into());
            }
        };
        rewrapped += reply.rewrapped;
        failed += reply.failed;
        retired.extend(reply.retired_keks);
        released.extend(reply.released_keks);
        if reply.done {
            break;
        }
        eprintln!("rewrapped {rewrapped} so far…");
    }
    writeln!(out, "rewrapped: {rewrapped}")?;
    writeln!(out, "retired KEKs: {}", kek_refs(&retired))?;
    if !released.is_empty() {
        writeln!(
            out,
            "released vanished KEKs: {} (their rows were rescued)",
            kek_refs(&released)
        )?;
    }
    if failed > 0 {
        anyhow::bail!(
            "{failed} DEKs did not unwrap and were left as they are (corrupted or tampered \
             with?); see the server log. Their KEK versions stay unretired."
        );
    }
    Ok(())
}

async fn purge(
    mut client: SystemClient,
    max_rows: u32,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let mut purged = 0_u64;
    loop {
        let reply = match answer(client.purge(pb::PurgeRequest { max_rows }).await) {
            Ok(reply) => reply,
            Err(e) => {
                // Earlier calls' work is done and stays done.
                if purged > 0 {
                    eprintln!("Before the error: purged {purged}.");
                }
                return Err(e.into());
            }
        };
        purged += reply.purged;
        if reply.done {
            break;
        }
        eprintln!("purged {purged} so far…");
    }
    writeln!(out, "purged: {purged}")?;
    Ok(())
}

async fn destroy_kek(
    mut client: SystemClient,
    namespace: &str,
    version: u32,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let reply = answer(
        client
            .destroy_kek(pb::DestroyKekRequest {
                namespace: namespace.to_owned(),
                version,
            })
            .await,
    )?;
    if reply.destroyed {
        writeln!(out, "destroyed KEK {namespace}/{version}")?;
    } else {
        writeln!(out, "KEK {namespace}/{version} was already destroyed")?;
    }
    writeln!(out, "KEK floor: {}", reply.kek_floor)?;
    Ok(())
}

/// KEKs as `namespace/version`, comma-separated.
fn kek_refs(keks: &[pb::KekRef]) -> String {
    if keks.is_empty() {
        return "none".to_owned();
    }
    keks.iter()
        .map(|kek| format!("{}/{}", kek.namespace, kek.version))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `issuing key <v>: <state>, created …[, retired …], expires …, sha256 …`.
fn print_issuing_key(out: &mut impl Write, key: &pb::IssuingKey) -> io::Result<()> {
    let state = match key.state() {
        pb::IssuingKeyState::Active => "active",
        pb::IssuingKeyState::Retired => "retired",
        pb::IssuingKeyState::Revoked => "revoked",
        pb::IssuingKeyState::Unspecified => "unknown",
    };
    let retired = key
        .retired_at_unix
        .map(|at| format!(", retired {}", utc(at)))
        .unwrap_or_default();
    writeln!(
        out,
        "issuing key {}: {state}, created {}{retired}, expires {}, sha256 {}",
        key.version,
        utc(key.created_at_unix),
        utc(key.not_after_unix),
        key.fingerprint
    )
}

/// The scheduled tasks, one line each: when it's next due, how its last run
/// ended, and whether it's paused or running now.
fn print_schedule(out: &mut impl Write, tasks: &[pb::ScheduledTask]) -> io::Result<()> {
    if tasks.is_empty() {
        return Ok(());
    }
    writeln!(out, "scheduled tasks:")?;
    for task in tasks {
        let last = match (task.last_result.as_str(), task.last_finished_unix) {
            ("", _) | (_, None) => "never run".to_owned(),
            (result, Some(finished)) => format!("last run {result} at {}", utc(finished)),
        };
        let success = match (task.last_result.as_str(), task.last_success_unix) {
            ("ok", _) | (_, None) => String::new(),
            (_, Some(at)) => format!(", last success {}", utc(at)),
        };
        // Both, while a paused task's run hasn't reached its next batch.
        let now = match (task.paused, task.running) {
            (true, true) => "\tPAUSED\trunning",
            (true, false) => "\tPAUSED",
            (false, true) => "\trunning",
            (false, false) => "",
        };
        writeln!(
            out,
            "  {}\tdue {}\t{last}{success}{now}",
            task.task,
            utc(task.next_due_unix)
        )?;
    }
    Ok(())
}

async fn schedule_command(
    mut client: SystemClient,
    command: &ScheduleCommand,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let (task, paused) = match command {
        ScheduleCommand::Pause { task } => (task, true),
        ScheduleCommand::Resume { task } => (task, false),
    };
    let reply = answer(
        client
            .set_task_paused(pb::SetTaskPausedRequest {
                task: task.clone(),
                paused,
            })
            .await,
    )?;
    let state = if paused { "paused" } else { "resumed" };
    let already = match (paused, reply.was_paused) {
        (true, true) => " (it already was)",
        (false, false) => " (it wasn't paused)",
        _ => "",
    };
    writeln!(out, "{task}: {state} on every server{already}")?;
    if paused {
        if task == "purge" {
            eprintln!(
                "Nothing purges any more, by hand or on the schedule, until `ferritor schedule \
                 resume purge`: the pause waited for any batch in flight, so restoring is safe now."
            );
        } else {
            eprintln!(
                "No server runs it until `ferritor schedule resume {task}`; a run under way ends \
                 at its next batch."
            );
        }
    }
    Ok(())
}

async fn identity_command(
    mut client: SystemClient,
    command: &IdentityCommand,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    match command {
        IdentityCommand::Init => {
            let reply = answer(client.identity_init(pb::IdentityInitRequest {}).await)?;
            let key = reply.key.context("no key in the reply")?;
            print_issuing_key(out, &key)?;
        }
        IdentityCommand::Rotate { now } => {
            let reply = answer(
                client
                    .identity_rotate(pb::IdentityRotateRequest { revoke: *now })
                    .await,
            )?;
            let key = reply.key.context("no key in the reply")?;
            print_issuing_key(out, &key)?;
            if *now {
                eprintln!(
                    "The previous keys are revoked: every workload certificate they signed is \
                     refused from now on, so workloads exchange their tokens again."
                );
            }
        }
        IdentityCommand::Status => {
            let reply = answer(client.identity_status(pb::IdentityStatusRequest {}).await)?;
            if reply.keys.is_empty() {
                writeln!(
                    out,
                    "no issuing CA (create one with `ferritor identity init`)"
                )?;
            }
            for key in &reply.keys {
                print_issuing_key(out, key)?;
            }
        }
    }
    Ok(())
}

async fn namespace_command(
    mut client: SystemClient,
    command: &NamespaceCommand,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    match command {
        NamespaceCommand::Create {
            name,
            labels,
            past_lost_keks,
        } => {
            let reply = answer(
                client
                    .create_namespace(pb::CreateNamespaceRequest {
                        name: name.clone(),
                        labels: label_map(labels)?,
                        past_lost_keks: *past_lost_keks,
                    })
                    .await,
            )?;
            writeln!(out, "created namespace {name}")?;
            writeln!(out, "active KEK version: {}", reply.kek_version)?;
            if *past_lost_keks {
                eprintln!(
                    "Now run `ferritor rewrap --namespace {name}` against every server still holding \
                     its lost KEKs (this --addr first), to move their rows onto the new KEK (see \
                     https://ferritor.dev/operations/high-availability)."
                );
            }
        }
        NamespaceCommand::Delete { name } => {
            let reply = answer(
                client
                    .delete_namespace(pb::DeleteNamespaceRequest { name: name.clone() })
                    .await,
            )?;
            if reply.deleted {
                writeln!(out, "deleted namespace {name}")?;
                writeln!(
                    out,
                    "destroyed KEK versions: {}",
                    versions(&reply.destroyed)
                )?;
            } else {
                writeln!(out, "namespace {name} was already deleted")?;
            }
            writeln!(out, "KEK floor: {}", reply.kek_floor)?;
        }
        NamespaceCommand::List => {
            let reply = answer(client.list_namespaces(pb::ListNamespacesRequest {}).await)?;
            for ns in reply.namespaces {
                let state = if ns.deleted { "deleted" } else { "active" };
                let vanished = if ns.vanished.is_empty() {
                    String::new()
                } else {
                    format!("; VANISHED (held here only): {}", versions(&ns.vanished))
                };
                writeln!(
                    out,
                    "{}\t{state}\tKEKs: {}; floor {}{vanished}",
                    ns.name,
                    keks(&ns.keks),
                    ns.kek_floor
                )?;
            }
        }
        NamespaceCommand::Get { name } => {
            let reply = answer(
                client
                    .get_namespace(pb::GetNamespaceRequest { name: name.clone() })
                    .await,
            )?;
            let ns = reply.namespace.context("no namespace in the reply")?;
            writeln!(out, "namespace: {}", ns.name)?;
            writeln!(
                out,
                "state: {}",
                if ns.deleted { "deleted" } else { "active" }
            )?;
            writeln!(out, "created: {}", utc(ns.created_at_unix))?;
            if let Some(at) = ns.deleted_at_unix {
                writeln!(out, "deleted: {}", utc(at))?;
            }
            writeln!(out, "KEK versions: {}", keks(&ns.keks))?;
            match ns.kek_floor {
                0 => writeln!(out, "KEK floor: unknown")?,
                floor => writeln!(out, "KEK floor: {floor}")?,
            }
            if !ns.vanished.is_empty() {
                writeln!(
                    out,
                    "vanished KEK versions held by this server: {}",
                    versions(&ns.vanished)
                )?;
            }
            print_labels(out, ns.labels.into_iter().collect())?;
            if let Some(at) = ns.labels_updated_at_unix {
                writeln!(out, "labels updated: {}", utc(at))?;
            }
        }
        NamespaceCommand::Label { name, labels } => {
            let reply = answer(
                client
                    .update_namespace_labels(pb::UpdateNamespaceLabelsRequest {
                        name: name.clone(),
                        set: label_map(labels)?,
                        remove: Vec::new(),
                    })
                    .await,
            )?;
            print_labels(out, reply.labels.into_iter().collect())?;
        }
        NamespaceCommand::Unlabel { name, keys } => {
            let reply = answer(
                client
                    .update_namespace_labels(pb::UpdateNamespaceLabelsRequest {
                        name: name.clone(),
                        set: HashMap::new(),
                        remove: keys.clone(),
                    })
                    .await,
            )?;
            print_labels(out, reply.labels.into_iter().collect())?;
        }
    }
    Ok(())
}

fn versions(versions: &[u32]) -> String {
    if versions.is_empty() {
        return "none".to_owned();
    }
    versions
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

async fn rekey_command(
    mut client: SystemClient,
    rekey: &Rekey,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    match rekey {
        Rekey::Start {
            shares,
            threshold,
            seal,
        } => {
            let reply = answer(
                client
                    .rekey_start(pb::RekeyStartRequest {
                        shares: *shares,
                        threshold: *threshold,
                        seal: seal.clone().unwrap_or_default(),
                    })
                    .await,
            )?;
            let progress = reply.progress.context("no progress in the reply")?;
            writeln!(out, "nonce: {}", progress.nonce)?;
            eprintln!(
                "Rekey started. Submit {} current shares, one per call:\n  \
                 ferritor rekey submit --nonce {}",
                progress.required, progress.nonce
            );
        }
        Rekey::Submit { nonce } => {
            let share = read_share("Current share (hidden): ")?;
            let reply = answer(
                client
                    .rekey_submit(pb::RekeySubmitRequest {
                        nonce: nonce.clone(),
                        share: share.to_vec(),
                    })
                    .await,
            )?;
            let progress = reply.progress.context("no progress in the reply")?;
            if progress.new_shares.is_empty() {
                writeln!(
                    out,
                    "authorizing: {}/{}",
                    progress.progress, progress.required
                )?;
            } else {
                deliver_shares(out, &progress.new_shares)?;
                eprintln!(
                    "These are the NEW shares. Nothing has changed yet: the current shares\n\
                     keep working until {} of these are verified, one per call:\n  \
                     ferritor rekey verify --nonce {nonce}\n\
                     If these are lost before then, `ferritor rekey cancel --nonce {nonce}`\n\
                     and start again.",
                    progress.required
                );
                warn_about_scrollback();
            }
        }
        Rekey::Verify { nonce } => {
            let share = read_share("New share (hidden): ")?;
            let reply = answer(
                client
                    .rekey_verify(pb::RekeyVerifyRequest {
                        nonce: nonce.clone(),
                        share: share.to_vec(),
                    })
                    .await,
            )?;
            let Some(progress) = reply.progress else {
                // Accepted, but complete or not is unknown: neither claim
                // it, nor fail (which could read as "nothing happened").
                writeln!(out, "verify accepted").ok();
                eprintln!(
                    "The reply had no progress, so whether the rekey is complete is unknown.\n\
                     Keep BOTH the old and the new shares, and check `ferritor status`: if its\n\
                     generation matches the new shares', the rekey is done."
                );
                return Ok(());
            };
            if progress.phase() == pb::RekeyPhase::Complete {
                // The new root key is stored: from here nothing may report an
                // error, or an operator could keep the old shares and destroy
                // the new ones. (Hence no follow-up call, and output errors
                // ignored.)
                match progress.generation {
                    0 => writeln!(out, "rekey complete").ok(),
                    generation => writeln!(out, "rekey complete: generation {generation}").ok(),
                };
                eprintln!("Only the new shares unseal from now on; destroy the old ones.");
            } else {
                writeln!(
                    out,
                    "verifying: {}/{}",
                    progress.progress, progress.required
                )?;
            }
        }
        Rekey::Cancel { nonce } => {
            answer(
                client
                    .rekey_cancel(pb::RekeyCancelRequest {
                        nonce: nonce.clone(),
                    })
                    .await,
            )?;
            writeln!(out, "cancelled")?;
            eprintln!("The current shares keep working.");
        }
    }
    Ok(())
}

async fn get(
    mut client: SecretsClient,
    path: &str,
    version: Option<u32>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let reply = answer(
        client
            .get_secret(pb::GetSecretRequest {
                path: path.to_owned(),
                // The proto's 0 means latest; --version itself starts at 1.
                version: version.unwrap_or(0),
            })
            .await,
    )?;
    let value = Zeroizing::new(reply.secret.context("no secret in the reply")?.value);
    out.write_all(&value)?;
    // Raw bytes for pipes; a terminal gets a tidy line end.
    if io::stdout().is_terminal() && !value.ends_with(b"\n") {
        writeln!(out)?;
    }
    Ok(())
}

async fn put(
    mut client: SecretsClient,
    path: &str,
    allow_empty: bool,
    expected_version: Option<u32>,
    labels: HashMap<String, String>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let value = input::secret_value("Value (hidden): ").context("reading the value")?;
    if value.is_empty() && !allow_empty {
        anyhow::bail!(
            "refusing to store an empty value: stdin was empty (pass --allow-empty if \
             that's intended)"
        );
    }
    let reply = answer(
        client
            .put_secret(pb::PutSecretRequest {
                path: path.to_owned(),
                value: value.to_vec(),
                expected_version,
                labels,
            })
            .await,
    )?;
    // Stored: report it, even if the reply is short on detail.
    match reply.metadata {
        Some(m) => writeln!(out, "{} version {}", m.path, m.version).ok(),
        None => writeln!(out, "{path} stored").ok(),
    };
    Ok(())
}

async fn restore(
    mut client: SecretsClient,
    path: &str,
    version: Option<u32>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let reply = answer(
        client
            .restore_secret(pb::RestoreSecretRequest {
                path: path.to_owned(),
                version: version.unwrap_or(0),
            })
            .await,
    )?;
    match reply.metadata {
        Some(m) => writeln!(out, "{} version {} restored", m.path, m.version)?,
        None => writeln!(out, "{path} restored")?,
    }
    Ok(())
}

async fn lease_command(
    mut client: DynamicClient,
    command: &LeaseCommand,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    match command {
        LeaseCommand::Issue { path, format } => {
            let reply = answer(
                client
                    .issue_credentials(pb::IssueCredentialsRequest { path: path.clone() })
                    .await,
            )?;
            let lease = reply.lease.unwrap_or_default();
            // A newer server's kind of credentials: this CLI can't show it.
            let Some(pb::issue_credentials_response::Credentials::Database(database)) =
                reply.credentials
            else {
                anyhow::bail!(
                    "lease {} was issued, but this CLI doesn't know its kind of credentials: \
                     it's older than the server. `ferritor lease revoke {path} {}` ends it",
                    lease.id,
                    lease.id
                );
            };
            deliver_login(out, &lease, &database, *format)
        }
        LeaseCommand::Renew { path, lease } => {
            let reply = answer(
                client
                    .renew_lease(pb::RenewLeaseRequest {
                        path: path.clone(),
                        lease_id: lease.clone(),
                    })
                    .await,
            )?;
            let renewed = reply.lease.unwrap_or_default();
            writeln!(
                out,
                "{path} lease {lease} expires {}",
                utc(renewed.expires_at_unix)
            )?;
            if renewed.expires_at_unix >= renewed.max_expires_at_unix {
                eprintln!("That's the lease's longest life: issue a new one before then.");
            }
            Ok(())
        }
        LeaseCommand::Revoke { path, lease, any } => {
            let reply = answer(
                client
                    .revoke_lease(pb::RevokeLeaseRequest {
                        path: path.clone(),
                        lease_id: lease.clone(),
                        any: *any,
                    })
                    .await,
            )?;
            writeln!(out, "revoked {path} lease {lease}")?;
            if reply.pending {
                eprintln!(
                    "Its login isn't gone yet: the server couldn't drop it on the database (its \
                     log says why). The servers keep trying; until then the login may work, \
                     and its sessions stay open. If its target was removed from the servers' \
                     config, or moved to another address, they can't drop it: an operator \
                     has to (`ferritor lease forget` then clears the lease)."
                );
            }
            Ok(())
        }
        LeaseCommand::Forget { path, lease } => {
            let reply = answer(
                client
                    .forget_lease(pb::ForgetLeaseRequest {
                        path: path.clone(),
                        lease_id: lease.clone(),
                    })
                    .await,
            )?;
            writeln!(out, "forgot {path} lease {lease}")?;
            if reply.dropped {
                eprintln!("Its login was found at the target's new address, and dropped.");
            } else {
                eprintln!(
                    "Nothing drops its login any more. If {}:{} (database {}) still runs, end \
                     {} there yourself.",
                    reply.host, reply.port, reply.database, reply.username
                );
            }
            Ok(())
        }
        LeaseCommand::List { path } => leases(client, path, out).await,
    }
}

/// The login just made. Its password is nowhere else, so an output that
/// fails says which lease to give up.
fn deliver_login(
    out: &mut impl Write,
    lease: &pb::Lease,
    database: &pb::DatabaseCredentials,
    format: IssueFormat,
) -> anyhow::Result<()> {
    let shown = Zeroizing::new(match format {
        IssueFormat::Text => format!(
            "username: {}\npassword: {}\nhost: {}\nport: {}\ndatabase: {}\nengine: {}\n\
             lease: {}\nexpires: {}\n",
            database.username,
            database.password,
            database.host,
            database.port,
            database.database,
            database.engine,
            lease.id,
            utc(lease.expires_at_unix),
        ),
        // As the JSON API answers.
        IssueFormat::Json => format!(
            "{}\n",
            serde_json::json!({
                "lease": {
                    "id": lease.id,
                    "path": lease.path,
                    "identity": (!lease.identity.is_empty()).then_some(&lease.identity),
                    "created_at": utc(lease.created_at_unix),
                    "expires_at": utc(lease.expires_at_unix),
                    "max_expires_at": utc(lease.max_expires_at_unix),
                    "revoking": lease.revoking,
                },
                "database": {
                    "engine": database.engine,
                    "host": database.host,
                    "port": database.port,
                    "database": database.database,
                    "username": database.username,
                    "password": database.password,
                },
            })
        ),
    });
    out.write_all(shown.as_bytes())
        .and_then(|()| out.flush())
        .with_context(|| {
            format!(
                "the login was made but couldn't be printed: `ferritor lease revoke {} {}` \
                 drops it, or it expires on its own",
                lease.path, lease.id
            )
        })
}

/// One line per lease; every page first, like `list`.
async fn leases(mut client: DynamicClient, path: &str, out: &mut impl Write) -> anyhow::Result<()> {
    let mut leases = Vec::new();
    let mut page_token = String::new();
    loop {
        let reply = answer(
            client
                .list_leases(pb::ListLeasesRequest {
                    path: path.to_owned(),
                    page_size: 0,
                    page_token: page_token.clone(),
                })
                .await,
        )?;
        leases.extend(reply.leases);
        if reply.next_page_token.is_empty() {
            break;
        }
        anyhow::ensure!(
            reply.next_page_token != page_token,
            "the server returned the same page token twice"
        );
        page_token = reply.next_page_token;
    }
    for lease in leases {
        let holder = if lease.identity.is_empty() {
            "-"
        } else {
            &lease.identity
        };
        writeln!(
            out,
            "{}\t{}\t{holder}\tcreated {}\t{} {}",
            lease.path,
            lease.id,
            utc(lease.created_at_unix),
            if lease.revoking {
                "revoking since"
            } else {
                "expires"
            },
            utc(lease.expires_at_unix),
        )?;
    }
    Ok(())
}

/// `ferritor generate`: the version made, never the value.
async fn generate(
    mut client: SecretsClient,
    path: &str,
    profile: Option<&str>,
    expected_version: Option<u32>,
    labels: HashMap<String, String>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let reply = answer(
        client
            .generate_secret(pb::GenerateSecretRequest {
                path: path.to_owned(),
                profile: profile.unwrap_or_default().to_owned(),
                expected_version,
                labels,
            })
            .await,
    )?;
    let profile = profile.unwrap_or("default");
    // Stored: report it, but a stdout that fails now doesn't make the
    // generate a failure (a script would retry, making another value).
    match reply.metadata {
        Some(m) => writeln!(
            out,
            "{} version {} generated (profile {profile})",
            m.path, m.version
        )
        .ok(),
        None => writeln!(out, "{path} generated (profile {profile})").ok(),
    };
    Ok(())
}

async fn delete(
    mut client: SecretsClient,
    path: &str,
    version: Option<u32>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    match version {
        // Its own call: a server without it answers UNIMPLEMENTED (see the
        // hint) rather than deleting every version.
        Some(version) => {
            answer(
                client
                    .delete_version(pb::DeleteVersionRequest {
                        path: path.to_owned(),
                        version,
                    })
                    .await,
            )?;
            writeln!(out, "deleted {path} version {version}")?;
        }
        None => {
            answer(
                client
                    .delete_secret(pb::DeleteSecretRequest {
                        path: path.to_owned(),
                    })
                    .await,
            )?;
            writeln!(out, "deleted {path}")?;
        }
    }
    Ok(())
}

/// Fetches every page before printing anything, so a failure partway (a
/// seal, a dropped connection) prints no partial list that a script could
/// take for the whole one.
async fn list(
    mut client: SecretsClient,
    prefix: &str,
    labels: HashMap<String, String>,
    (flagged, overdue, older_than_days): (bool, bool, Option<u32>),
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let mut secrets = Vec::new();
    let mut page_token = String::new();
    loop {
        let reply = answer(
            client
                .list_secrets(pb::ListSecretsRequest {
                    prefix: prefix.to_owned(),
                    // The server's default.
                    page_size: 0,
                    page_token: page_token.clone(),
                    labels: labels.clone(),
                    overdue,
                    older_than_days,
                    flagged,
                })
                .await,
        )?;
        // A server older than `flagged` ignores it and lists everything:
        // found at its first page, as this one gives every flagged secret
        // its due date.
        anyhow::ensure!(
            !flagged || reply.secrets.iter().all(|s| s.rotation_due_unix.is_some()),
            "the server doesn't know --flagged: it's older than this CLI, so use a CLI of the \
             server's version"
        );
        secrets.extend(reply.secrets);
        if reply.next_page_token.is_empty() {
            break;
        }
        // A server handing back the same token would loop forever.
        anyhow::ensure!(
            reply.next_page_token != page_token,
            "the server returned the same page token twice"
        );
        page_token = reply.next_page_token;
    }
    // Filtered by age: the age it was judged by, too.
    let by_age = overdue || older_than_days.is_some();
    for secret in secrets {
        if by_age {
            writeln!(
                out,
                "{}\tversion {}\tcreated {}",
                secret.path,
                secret.version,
                utc(secret.created_at_unix)
            )?;
        } else {
            writeln!(out, "{}\tversion {}", secret.path, secret.version)?;
        }
    }
    Ok(())
}

/// One line per version, newest first: `version N\tcreated <time>\tlive`, or
/// `\tdeleted <time>`. Every page first, like `list`.
async fn history(
    mut client: SecretsClient,
    path: &str,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let mut versions = Vec::new();
    let mut page_token = String::new();
    loop {
        let reply = answer(
            client
                .list_versions(pb::ListVersionsRequest {
                    path: path.to_owned(),
                    page_size: 0,
                    page_token: page_token.clone(),
                })
                .await,
        )?;
        versions.extend(reply.versions);
        if reply.next_page_token.is_empty() {
            break;
        }
        anyhow::ensure!(
            reply.next_page_token != page_token,
            "the server returned the same page token twice"
        );
        page_token = reply.next_page_token;
    }
    for version in versions {
        let metadata = version.metadata.unwrap_or_default();
        let state = match version.deleted_at_unix {
            None => "live".to_owned(),
            Some(at) => format!("deleted {}", utc(at)),
        };
        writeln!(
            out,
            "version {}\tcreated {}\t{state}",
            metadata.version,
            utc(metadata.created_at_unix)
        )?;
    }
    Ok(())
}

/// `--label` arguments as a map; a key given twice is refused rather than
/// one silently winning.
fn label_map(labels: &[(String, String)]) -> anyhow::Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    for (key, value) in labels {
        anyhow::ensure!(
            map.insert(key.clone(), value.clone()).is_none(),
            "label `{key}` is given twice"
        );
    }
    Ok(map)
}

/// A secret's metadata, one `name: value` line each; labels sorted, one
/// `  key=value` line each.
async fn metadata(
    mut client: SecretsClient,
    path: &str,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let reply = answer(
        client
            .get_metadata(pb::GetMetadataRequest {
                path: path.to_owned(),
            })
            .await,
    )?;
    let m = reply.metadata.context("no metadata in the reply")?;
    writeln!(out, "path: {}", m.path)?;
    writeln!(out, "created: {}", utc(m.created_at_unix))?;
    writeln!(out, "updated: {}", utc(m.updated_at_unix))?;
    match (m.current_version, m.current_created_at_unix) {
        (Some(version), Some(at)) => {
            writeln!(out, "current version: {version} (created {})", utc(at))?;
        }
        (Some(version), None) => writeln!(out, "current version: {version}")?,
        (None, _) => writeln!(out, "current version: none (every version is deleted)")?,
    }
    if let Some(due) = m.rotation_due_unix {
        let overdue = jiff::Timestamp::now().as_second() >= due;
        let state = if overdue { " (overdue)" } else { "" };
        writeln!(out, "rotation due: {}{state}", utc(due))?;
    }
    match m.oldest_version {
        Some(version) => writeln!(out, "oldest version: {version}")?,
        None => writeln!(out, "oldest version: none (every version was purged)")?,
    }
    writeln!(out, "versions stored: {}", m.versions)?;
    print_labels(out, m.labels.into_iter().collect())?;
    if let Some(at) = m.labels_updated_at_unix {
        writeln!(out, "labels updated: {}", utc(at))?;
    }
    Ok(())
}

async fn update_labels(
    mut client: SecretsClient,
    path: &str,
    set: HashMap<String, String>,
    remove: Vec<String>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let reply = answer(
        client
            .update_labels(pb::UpdateLabelsRequest {
                path: path.to_owned(),
                set,
                remove,
            })
            .await,
    )?;
    print_labels(out, reply.labels.into_iter().collect())?;
    Ok(())
}

fn print_labels(out: &mut impl Write, labels: BTreeMap<String, String>) -> io::Result<()> {
    if labels.is_empty() {
        return writeln!(out, "labels: none");
    }
    writeln!(out, "labels:")?;
    for (key, value) in labels {
        writeln!(out, "  {key}={value}")?;
    }
    Ok(())
}

/// A Unix time as RFC 3339, UTC; the raw number if it's out of range
/// (RFC 3339's years are 0 to 9999: jiff would write an earlier one with a
/// sign).
pub(crate) fn utc(unix: i64) -> String {
    const YEAR_0: i64 = -62_167_219_200;
    (unix >= YEAR_0)
        .then(|| jiff::Timestamp::from_second(unix).ok())
        .flatten()
        .map_or_else(|| unix.to_string(), |at| at.to_string())
}

/// `ferritor audit verify` found nothing broken, but not every entry is
/// covered by a signature: exit status 2, so scripts can tell it from a
/// broken log (1) and a proven one (0).
#[derive(Debug, thiserror::Error)]
#[error("the audit log isn't broken, but not all of it is proven by a signature (see above)")]
pub struct Unproven;

/// One line per chain on `out`, then [`Unproven`] or an error unless every
/// chain is complete.
/// The audit public keys at `paths` (PEM), for verifying a log.
pub(crate) fn audit_keys(paths: &[PathBuf]) -> anyhow::Result<Vec<ed25519_dalek::VerifyingKey>> {
    use ed25519_dalek::VerifyingKey;
    use ed25519_dalek::pkcs8::DecodePublicKey;
    paths
        .iter()
        .map(|path| {
            let pem = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            VerifyingKey::from_public_key_pem(&pem).map_err(|e| {
                anyhow::anyhow!(
                    "{} is not an Ed25519 public key in PEM ({e}); make it with `openssl pkey \
                     -in audit-key.pem -pubout`",
                    path.display()
                )
            })
        })
        .collect()
}

pub fn verify_audit_log(
    public_keys: &[PathBuf],
    log: impl io::BufRead,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    use ferritor_core::audit_chain::{ChainState, Verdict};

    let keys = audit_keys(public_keys)?;
    let report = audit_chain::verify(log, &keys).context("reading the audit log")?;
    if let Some(stray) = &report.stray {
        writeln!(
            out,
            "line {}: {}, so no signature covers them",
            stray.line, stray.what
        )?;
    }
    for chain in &report.chains {
        let tail = match chain.unsigned_tail {
            0 => String::new(),
            n => format!("; its last {n} entries are not signed"),
        };
        let state = match &chain.state {
            ChainState::Complete => "complete: every entry signed".to_owned(),
            ChainState::Open => format!(
                "OPEN: no chain_end yet: a server still running, or one that crashed or was \
                 killed{tail}"
            ),
            ChainState::Unterminated => format!(
                "UNTERMINATED: no chain_end, yet another chain follows: a crash, a failed \
                 write, a cut, or entries appended by someone else{tail}"
            ),
            ChainState::Unverifiable(why) => format!("UNVERIFIABLE: {why}"),
            ChainState::Broken(problem) => {
                format!("BROKEN at line {}: {}", problem.line, problem.what)
            }
        };
        writeln!(
            out,
            "chain {} from line {}: {} entries, {state}",
            chain.chain, chain.first_line, chain.entries
        )?;
        if let Some(damaged) = &chain.damaged_last_line {
            writeln!(
                out,
                "  its last line ({}) is damaged: {} (a failed or interrupted write)",
                damaged.line, damaged.what
            )?;
        }
    }
    match report.verdict() {
        Verdict::Proven => Ok(()),
        Verdict::Unproven if report.chains.is_empty() => Err(anyhow::Error::new(Unproven)
            .context("no audit chain found: not an audit log, or one from before chaining")),
        Verdict::Unproven => Err(Unproven.into()),
        Verdict::Broken => anyhow::bail!("the audit log is BROKEN: it was changed (see above)"),
    }
}

/// What to do next, for errors where the message alone doesn't say.
pub fn hint(command: &Command, error: &anyhow::Error) -> Option<&'static str> {
    if let Some(unreachable) = error.downcast_ref::<Unreachable>() {
        // Connecting failed, so no request was sent: in an emergency the
        // operator must not read this as "probably sealed".
        return Some(match (command, unreachable.tls()) {
            (Command::Seal, false) => {
                "the seal request never reached the server, so this did NOT seal it: if the \
                 server is running, it is still unsealed. Check --addr / FERRITOR_ADDR and retry."
            }
            (Command::Seal, true) => {
                "the seal request never reached the server, so this did NOT seal it: if the \
                 server is running, it is still unsealed. Check --addr / FERRITOR_ADDR and --ca, \
                 --cert, --key, and retry."
            }
            (_, false) => "is the server running? Set the address with --addr or FERRITOR_ADDR.",
            (_, true) => {
                "is the server running (--addr / FERRITOR_ADDR)? If it is, the TLS handshake \
                 failed: check that --ca is the CA that signed the server's certificate, and \
                 that --cert/--key are a matching pair signed by the server's client CA, not \
                 expired or revoked, with client-auth usage and one ferritor://<name> URI SAN."
            }
        });
    }
    let server = error.downcast_ref::<ServerError>()?;
    // The call may or may not have taken effect: the server's database timed
    // out (UNAVAILABLE), our own request timeout fired (tonic reports
    // CANCELLED "Timeout expired"), a deadline passed, or the connection
    // dropped mid-call (UNKNOWN). None of these carry the server's verdict.
    let reason = server.reason.as_deref();
    // Refused before anything happened: not unclear at all.
    let unaudited = reason == Some(reason::UNAUDITED);
    let unclear = !unaudited
        && matches!(
            server.code,
            Code::Unavailable | Code::Cancelled | Code::DeadlineExceeded | Code::Unknown
        );
    match (server.code, command) {
        _ if unaudited => Some(
            "nothing was done: the server refuses requests it can't record in its audit log \
             (its stdout). Its operator must fix that; then retry.",
        ),
        (_, Command::Login { oidc: true, .. }) if reason == Some(reason::TOKEN_REFUSED) => Some(
            "the server's token exchange refused your sign-in (the message says why): check \
             that its [identity] has a login issuer for this identity provider (the ID token's \
             iss, the client ID as audience), and that one of its mappings accepts your \
             groups and username: you may be in none of the groups it maps.",
        ),
        _ if reason == Some(reason::TOKEN_REFUSED) => Some(
            "the server's token exchange refused the token (the message says why): check that \
             --token-file holds a current token from an issuer in the server's [identity], \
             with its audience, and claims one of its mappings accepts.",
        ),
        // A server older than this CLI: nothing was done.
        (
            Code::Unimplemented,
            Command::Delete {
                version: Some(_), ..
            },
        ) => Some(
            "nothing was deleted: the server is older than this CLI and can't delete one \
             version. Upgrade it, or delete the secret and restore the versions to keep \
             (`ferritor restore --version`).",
        ),
        (Code::Unimplemented, Command::Generate { .. }) => Some(
            "nothing was stored: the server is older than this CLI and can't generate a value. \
             Upgrade it, or `ferritor put` a value you made.",
        ),
        (Code::Unimplemented, Command::Lease(_)) => Some(
            "nothing was done: the server is older than this CLI and has no dynamic \
             credentials. Upgrade every server.",
        ),
        (_, Command::Lease(LeaseCommand::Renew { .. }))
            if reason == Some(reason::TARGET_UNAVAILABLE) =>
        {
            Some(
                "the server couldn't reach the role's database, or it didn't answer in time \
                 (the server's log says which). The lease may show the later expiry already, \
                 but the login may still end at the earlier one: renew again.",
            )
        }
        (_, Command::Lease(LeaseCommand::Forget { .. }))
            if reason == Some(reason::TARGET_UNAVAILABLE) =>
        {
            Some(
                "nothing was forgotten: the server couldn't ask the lease's database whether \
                 the login is there (its log says why): retry later.",
            )
        }
        _ if reason == Some(reason::TARGET_UNAVAILABLE) => Some(
            "the server couldn't reach the role's database, or it didn't answer in time (the \
             server's log says which): retry later. Nothing was handed out; a login it may have \
             made is dropped by the servers.",
        ),
        // Refused before anything happened.
        (Code::PermissionDenied, Command::Seal) => Some(
            "this did NOT seal the server: you aren't allowed to. If it must be sealed now, \
             ask an operator who is.",
        ),
        // Seal itself never fails on the server, so any of these is the
        // transport: the request may or may not have arrived.
        (_, Command::Seal) if unclear => Some(
            "the server may already be sealed; check `ferritor status`, and retry, since seal is \
             safe to repeat.",
        ),
        // A plain retry isn't enough here: if the commit landed, a second
        // verify only says "no rekey in progress", and destroying the wrong
        // set of shares locks everyone out.
        (_, Command::Rekey(Rekey::Verify { .. })) if unclear => Some(
            "the rekey may or may not have been stored. Keep BOTH the old and the new shares. \
             `ferritor status` shows the current generation: if it matches the new shares' \
             generation, the rekey is done; otherwise run `ferritor rekey verify` again.",
        ),
        // The shares exist only in the reply that didn't arrive: if the init
        // was stored, nobody can ever unseal. Nothing secret exists yet, so
        // starting over is safe, unless the stored init is someone else's.
        // That's told by who and when, not by result: when the client gave
        // up (its own timeout, a dropped connection), the server may have
        // finished normally and recorded `succeeded` for this very init.
        (_, Command::Init { .. }) if unclear => Some(
            "the server may or may not have been initialized. Run `ferritor status`: if it says \
             not initialized, just retry. If it says initialized, find the init outcome in \
             the server's audit log. If it's from your identity at the time of your call \
             (succeeded or unknown), your shares never arrived and nobody can unseal: nothing \
             secret is stored yet, so empty the keys database and run `ferritor init` again. If \
             it's from another caller, they hold valid shares: change nothing. (In dev mode \
             every caller is null, so only the time tells them apart.)",
        ),
        // With a check-and-set, a retry can't double-store: if the first
        // attempt landed, the latest version moved on and the retry is
        // refused.
        (
            _,
            Command::Put {
                expected_version: Some(_),
                ..
            },
        ) if unclear => Some(
            "the value may or may not have been stored. Retrying with the same \
             --expected-version is safe: if the first attempt landed, the retry is refused \
             as a mismatch, and `ferritor get` shows whether the latest version is yours.",
        ),
        (_, Command::Put { .. }) if unclear => Some(
            "the value may or may not have been stored: retrying is safe, but can create an \
             extra version.",
        ),
        (_, Command::Metadata(Metadata::Set { .. } | Metadata::Unset { .. })) if unclear => Some(
            "the labels may or may not have changed. Retrying is safe: setting a label or \
             removing one twice ends the same way.",
        ),
        (_, Command::Purge { .. }) if unclear => {
            Some("purging is safe to repeat or interrupt: run `ferritor purge` again to carry on.")
        }
        (_, Command::DestroyKek { .. }) if unclear => Some(
            "the KEK may or may not have been destroyed. Retrying is safe: if the first attempt \
             landed, the retry says it was already destroyed.",
        ),
        (_, Command::Namespace(NamespaceCommand::Create { .. })) if unclear => Some(
            "the namespace may or may not have been created: `ferritor namespace get` tells. \
             Retrying is safe: if the first attempt landed, the retry says it already exists.",
        ),
        (_, Command::Namespace(NamespaceCommand::Delete { .. })) if unclear => Some(
            "the namespace may or may not have been deleted. Retrying is safe: if the first \
             attempt landed, the retry says it was already deleted.",
        ),
        (
            _,
            Command::Namespace(NamespaceCommand::Label { .. } | NamespaceCommand::Unlabel { .. }),
        ) if unclear => Some(
            "the labels may or may not have changed. Retrying is safe: setting a label or \
             removing one twice ends the same way.",
        ),
        (
            _,
            Command::Policy(
                PolicyCommand::Put { .. }
                | PolicyCommand::Delete { .. }
                | PolicyCommand::Apply { .. },
            ),
        ) if unclear => Some(
            "the change may or may not have been stored. Retrying is safe: putting, deleting or \
             applying the same policies twice ends the same way (`ferritor policy list` shows the \
             revision).",
        ),
        (_, Command::Identity(IdentityCommand::Init)) if unclear => Some(
            "the issuing CA may or may not have been created: `ferritor identity status` tells. \
             Retrying is safe: if the first attempt landed, the retry says it already exists.",
        ),
        (_, Command::Identity(IdentityCommand::Rotate { .. })) if unclear => Some(
            "the rotation may or may not have happened, and it isn't safe to repeat: each one \
             adds a key. Check `ferritor identity status` before rotating again.",
        ),
        (_, Command::Lease(LeaseCommand::Issue { .. })) if unclear => Some(
            "a login may have been made, whose password never arrived: it's dropped when its \
             lease ends. Someone with the revoke permission can end it now (`ferritor lease \
             list`, then `revoke --any`). Issuing again makes another.",
        ),
        (
            _,
            Command::Lease(
                LeaseCommand::Renew { .. }
                | LeaseCommand::Revoke { .. }
                | LeaseCommand::Forget { .. },
            ),
        ) if unclear => Some(
            "it may or may not have happened. Retrying is safe (a lease already revoked or \
             forgotten is \"not found\").",
        ),
        (_, Command::Rewrap { .. }) if unclear => Some(
            "rewrapping is safe to repeat or interrupt: run `ferritor rewrap` again to carry on.",
        ),
        // Safe with or without --version: with one, that version is live
        // once the first attempt landed; without, a restore only undoes a
        // delete. Either way the retry is refused.
        (_, Command::Restore { .. }) if unclear => Some(
            "the restore may or may not have happened. Retrying is safe: if the first \
             attempt landed, the retry is refused and restores nothing.",
        ),
        (_, Command::Delete { .. }) if unclear => Some(
            "the delete may or may not have happened. Retrying is safe: if the first attempt \
             went through, the retry reports \"not found\".",
        ),
        (Code::Unavailable, _) => Some("the server or its database didn't answer in time; retry."),
        (Code::Cancelled | Code::DeadlineExceeded, _) => {
            Some("the request timed out before the server answered; retry.")
        }
        _ if reason == Some(reason::KEYS_DATABASE_MISMATCH) => Some(
            "the keys database doesn't match the data database (restored from an older backup, \
             or lost). Restore the keys-database backup that matches, then seal and unseal \
             (the server log names the missing KEK versions); don't rotate or init until \
             then. To start over instead, empty the data database first. For a namespace no \
             backup has (a failover lost its creation): `ferritor namespace create <name> \
             --past-lost-keks` against a server still holding its KEKs, then `ferritor rewrap`.",
        ),
        _ if reason == Some(reason::ROOT_UNCOMMITTED) => Some(
            "nothing was unsealed: the data database has no commitment to this root key. After \
             restoring the data database from before a rekey (or a failover that lost the \
             write), submit the shares again with `ferritor unseal --recommit`: it re-commits the \
             key if a stored secret opens under it. If it's refused, the keys database holds a \
             root key that isn't this deployment's: find out who changed it.",
        ),
        _ if reason == Some(reason::ROOT_BELOW_FLOOR) => Some(
            "nothing was unsealed: the keys database is older than the last rekey the data \
             database knows of. One generation behind after a failover: the old shares are the \
             right ones and the floor must be lowered by hand (see \
             https://ferritor.dev/operations/high-availability). Further behind: restore the \
             matching keys-database backup (see https://ferritor.dev/operations/backup-restore).",
        ),
        _ if reason == Some(reason::NOT_RETIRED) => Some(
            "only a retired KEK version can be destroyed: run `ferritor rewrap` until it retires \
             it (for the active version, `ferritor rotate --namespace <name>` first; `ferritor \
             namespace get <name>` shows each version's state).",
        ),
        _ if reason == Some(reason::TASK_PAUSED) => Some(
            "it's paused for every server (`ferritor schedule pause`), by hand as on the \
             schedule: `ferritor schedule resume <task>` first, once what it was paused for \
             allows (`ferritor status` shows the schedule).",
        ),
        _ if reason == Some(reason::KEK_IN_USE) => Some(
            "nothing was destroyed: run `ferritor rewrap` until it's done (it moves those rows), \
             then `ferritor destroy-kek` again.",
        ),
        _ if reason == Some(reason::SEALED) => {
            Some("unseal it first: `ferritor unseal`, once per share.")
        }
        _ if reason == Some(reason::LIVE_VERSION) => Some(
            "without --version, restore only undoes a delete. To bring back an older version \
             alongside the live one, name it: `ferritor restore --version N` (see `ferritor \
             versions`).",
        ),
        _ if reason == Some(reason::NO_NAMESPACE) => Some(
            "a secret's path starts with its namespace, and that one doesn't exist (`ferritor \
             namespace list`). Check the path, or create it: `ferritor namespace create <name>` \
             (needs the namespace permission).",
        ),
        _ if reason == Some(reason::UNKNOWN_ROTATION_CLASS) => Some(
            "nothing was written: the server you reached has no rotation class of that name \
             ([rotation_class] in ferritor.toml, each server's own). Use `true` for its \
             rotation_max_age_days, name another class, or add it to every server's config and \
             reload them (SIGHUP).",
        ),
        _ if reason == Some(reason::UNKNOWN_PROFILE) => Some(
            "the server you reached has no generate profile of that name: profiles are each \
             server's config ([[generate_profile]] in ferritor.toml; `default` is built in). Name \
             another, or add it to every server's config and reload them (SIGHUP).",
        ),
        _ if reason == Some(reason::QUOTA_EXCEEDED) => Some(
            "nothing was written: the namespace holds as many live paths as its quota allows \
             ([quota] in ferritor.toml), and this would have made one more. Writes to paths \
             already there go on. Delete paths it no longer needs (`ferritor list`, `ferritor \
             delete`), or have its operator raise the limit on every server and reload them \
             (SIGHUP).",
        ),
        _ if reason == Some(reason::LEASE_NOT_STRANDED) => Some(
            "end it with `ferritor lease revoke --any`: the servers drop its login while their \
             config has its target.",
        ),
        _ if reason == Some(reason::TOO_MANY_LEASES) => Some(
            "nothing was issued. Revoke your leases no longer used, wait until some expire, or \
             have someone with the revoke permission end them (`ferritor lease list` shows them \
             who has the role's leases), or have its operator raise max_leases ([dynamic] in \
             ferritor.toml) on every server and reload them (SIGHUP). A client that issues at \
             every start should revoke when it stops.",
        ),
        _ if reason == Some(reason::TARGET_REFUSED) => Some(
            "the database refused what ferritor asked, so this is its operator's to fix: the \
             server's log has its answer (most likely ferritor's role there lacks CREATEROLE, or \
             the admin option on member_of). See \
             https://ferritor.dev/guides/dynamic-secrets/postgresql.",
        ),
        _ if reason == Some(reason::TARGET_PASSWORD) => Some(
            "the server couldn't read the password it connects to the database with \
             (password_secret in ferritor.toml): its operator must store it. The server's log \
             names it.",
        ),
        _ if reason == Some(reason::NAMESPACE_NOT_EMPTY) => Some(
            "nothing was deleted: a namespace goes only once it has no secret at all, deleted \
             ones included. Delete its secrets, wait out the server's retention \
             (purge_deleted_after_days), run `ferritor purge`, then delete it again.",
        ),
        _ if reason == Some(reason::POLICY_UNVERIFIED) => Some(
            "the stored policies don't verify: someone changed the keys database behind ferritor's \
             back, put an older set back, or cleared their key. Re-apply them from their source \
             of truth (`ferritor policy apply --prune -f <file>`), then find out who changed it. \
             For a rekey: repair them first, then rekey.",
        ),
        _ if reason == Some(reason::VERSION_MISMATCH) => Some(
            "someone else changed it since you read it: `ferritor get` it again, decide, and put \
             with the new --expected-version.",
        ),
        _ if reason == Some(reason::RATE_LIMITED) => Some(match server.limit.as_deref() {
            Some("in_flight") => {
                "nothing was done: this identity has as many calls running on this server as it \
                 may. Retry once some finish; if it needs more at once, its operator can raise \
                 its max_in_flight ([[rate_limit.identity]] in ferritor.toml)."
            }
            Some("denied") => {
                "nothing was done: this identity made too many requests its policies deny, so \
                 the server refuses all of its requests for a moment. Look for what is being \
                 denied (the server's audit log, `ferritor policy list`): usually a missing grant, \
                 retried."
            }
            _ => {
                "nothing was done: this identity is over its requests per second on this \
                 server. Retry at the time given, slower; if it needs more, its operator can \
                 raise its requests_per_second ([[rate_limit.identity]] in ferritor.toml)."
            }
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use ferritor_core::messages;

    use super::*;

    fn refused(code: Code, message: &str) -> anyhow::Error {
        ServerError {
            code,
            message: message.to_owned(),
            cause: None,
            reason: None,
            limit: None,
            retry_after: None,
        }
        .into()
    }

    /// Refused with an `ErrorInfo` reason, as the server sends them.
    fn refused_for(code: Code, reason: &str) -> anyhow::Error {
        ServerError {
            code,
            message: "whatever the server says".to_owned(),
            cause: None,
            reason: Some(reason.to_owned()),
            limit: None,
            retry_after: None,
        }
        .into()
    }

    /// A server older than the CLI answers UNIMPLEMENTED to the newer
    /// calls: the hint says nothing was done, never "retry".
    #[test]
    fn an_older_server_is_told_apart() {
        let old = || -> anyhow::Error {
            ServerError {
                code: Code::Unimplemented,
                message: "Operation is not implemented or not supported".to_owned(),
                cause: None,
                reason: None,
                limit: None,
                retry_after: None,
            }
            .into()
        };
        let one = Command::Delete {
            path: "app/db".to_owned(),
            version: Some(2),
        };
        let hinted = hint(&one, &old()).unwrap_or_default();
        assert!(hinted.starts_with("nothing was deleted"), "{hinted}");
        let generate = Command::Generate {
            path: "app/db".to_owned(),
            profile: None,
            expected_version: None,
            labels: Vec::new(),
        };
        let hinted = hint(&generate, &old()).unwrap_or_default();
        assert!(hinted.starts_with("nothing was stored"), "{hinted}");
    }

    fn verify() -> Command {
        Command::Rekey(Rekey::Verify {
            nonce: "n".to_owned(),
        })
    }

    /// An init whose reply was lost may have been stored without anyone
    /// getting the shares: the hint says how to tell, and how to recover.
    #[test]
    fn an_unclear_init_says_how_to_recover() {
        let init = Command::Init {
            shares: 5,
            threshold: 3,
        };
        for (code, message) in [
            (
                Code::Unavailable,
                "the keys database did not respond in time",
            ),
            (Code::Cancelled, "Timeout expired"),
            (Code::Unknown, "transport error"),
        ] {
            let hint = hint(&init, &refused(code, message)).unwrap_or_default();
            assert!(hint.contains("ferritor status"), "{code:?}: {hint}");
            assert!(hint.contains("never arrive"), "{code:?}: {hint}");
            // Before any destructive step: whose init it was, told by
            // identity and time, since a client-side timeout leaves the
            // server's own outcome `succeeded`.
            let audit = hint.find("audit log").unwrap_or(usize::MAX);
            assert!(
                audit < hint.find("empty the keys database").unwrap_or(0),
                "{hint}"
            );
            for needle in [
                "your identity at the time of your call",
                "(succeeded or unknown)",
                "another caller, they hold valid shares: change nothing",
            ] {
                assert!(hint.contains(needle), "{needle:?} missing: {hint}");
            }
        }
        // A clear refusal stored nothing: no recovery story.
        let invalid = refused(Code::InvalidArgument, "threshold must be between 2 and…");
        assert_eq!(hint(&init, &invalid), None);
    }

    #[test]
    fn an_unclear_verify_says_to_keep_both_sets_of_shares() {
        // Server-side unknown, our own timeout, a deadline, a dropped call.
        for (code, message) in [
            (
                Code::Unavailable,
                "could not confirm whether the new root key was stored",
            ),
            (Code::Cancelled, "Timeout expired"),
            (Code::DeadlineExceeded, "deadline exceeded"),
            (Code::Unknown, "transport error"),
        ] {
            let hint = hint(&verify(), &refused(code, message)).unwrap_or_default();
            assert!(hint.contains("Keep BOTH"), "{code:?}: {hint}");
            assert!(hint.contains("ferritor status"), "{code:?}: {hint}");
        }
    }

    /// Hints follow the server's reason, not its wording: the same text
    /// without the reason gets no sealed hint.
    #[test]
    fn hints_match_reasons_not_messages() {
        let get = Command::Get {
            path: "app/db".to_owned(),
            version: None,
        };
        let sealed = hint(&get, &refused_for(Code::FailedPrecondition, reason::SEALED));
        assert_eq!(
            sealed,
            Some("unseal it first: `ferritor unseal`, once per share.")
        );
        let just_text = refused(Code::FailedPrecondition, messages::SEALED);
        assert_eq!(hint(&get, &just_text), None);

        let unseal = Command::Unseal {
            reset: false,
            recommit: false,
            auto: false,
            release_hold: false,
        };
        let uncommitted = hint(
            &unseal,
            &refused_for(Code::FailedPrecondition, reason::ROOT_UNCOMMITTED),
        )
        .unwrap_or_default();
        assert!(uncommitted.contains("--recommit"), "{uncommitted}");

        let put = Command::Put {
            path: "app/db".to_owned(),
            allow_empty: false,
            expected_version: Some(1),
            labels: Vec::new(),
        };
        let mismatch = hint(
            &put,
            &refused_for(Code::FailedPrecondition, reason::VERSION_MISMATCH),
        )
        .unwrap_or_default();
        assert!(mismatch.contains("ferritor get"), "{mismatch}");

        let quota = hint(
            &put,
            &refused_for(Code::FailedPrecondition, reason::QUOTA_EXCEEDED),
        )
        .unwrap_or_default();
        assert!(quota.contains("[quota]"), "{quota}");
    }

    /// A rate-limited request was refused outright, and the hint names what
    /// to do about the limit that refused it; the message says when.
    #[test]
    fn a_rate_limit_says_which_and_when() {
        let put = Command::Put {
            path: "app/db".to_owned(),
            allow_empty: false,
            expected_version: None,
            labels: Vec::new(),
        };
        let limited = |limit: &str| ServerError {
            code: Code::ResourceExhausted,
            message: "rate limited".to_owned(),
            cause: None,
            reason: Some(reason::RATE_LIMITED.to_owned()),
            limit: Some(limit.to_owned()),
            retry_after: Some(Duration::from_millis(4100)),
        };
        for (limit, says) in [
            ("rate", "requests_per_second"),
            ("in_flight", "max_in_flight"),
            ("denied", "missing grant"),
        ] {
            let error = limited(limit);
            assert_eq!(error.to_string(), "rate limited (in 5 s)");
            let hint = hint(&put, &error.into()).unwrap_or_default();
            assert!(hint.starts_with("nothing was done"), "{hint}");
            assert!(hint.contains(says), "{limit}: {hint}");
        }
    }

    /// An unaudited request was refused outright: not "may or may not".
    #[test]
    fn an_unaudited_request_says_nothing_was_done() {
        let unaudited = refused_for(Code::Unavailable, reason::UNAUDITED);
        for command in [
            verify(),
            Command::Put {
                path: "a".to_owned(),
                allow_empty: false,
                expected_version: None,
                labels: Vec::new(),
            },
            Command::Status,
        ] {
            let hint = hint(&command, &unaudited).unwrap_or_default();
            assert!(hint.starts_with("nothing was done"), "{hint}");
        }
    }

    #[test]
    fn a_clear_verify_failure_gets_no_rekey_hint() {
        let wrong = refused(
            Code::PermissionDenied,
            "the submitted shares do not reconstruct",
        );
        assert_eq!(hint(&verify(), &wrong), None);
    }

    /// Retrying an unclear restore is safe with a version or without (a
    /// retry after one that landed is refused either way); refused for a
    /// live version, the hint says to name one.
    #[test]
    fn an_unclear_restore_is_safe_to_retry() {
        let restore = |version| Command::Restore {
            path: "app/db".to_owned(),
            version,
        };
        let lost = refused(Code::Cancelled, "Timeout expired");
        let named = hint(&restore(Some(2)), &lost).unwrap_or_default();
        assert!(named.contains("Retrying is safe"), "{named}");
        let newest = hint(&restore(None), &lost).unwrap_or_default();
        assert!(newest.contains("Retrying is safe"), "{newest}");
        let live = hint(
            &restore(None),
            &refused_for(Code::FailedPrecondition, reason::LIVE_VERSION),
        )
        .unwrap_or_default();
        assert!(live.contains("--version N"), "{live}");
    }

    /// With a check-and-set, retrying an unclear put can't store twice: the
    /// hint says so instead of warning about an extra version.
    #[test]
    fn an_unclear_check_and_set_put_is_safe_to_retry() {
        let put = |expected_version| Command::Put {
            path: "app/db".to_owned(),
            allow_empty: false,
            expected_version,
            labels: Vec::new(),
        };
        let lost = refused(Code::Cancelled, "Timeout expired");
        let checked = hint(&put(Some(3)), &lost).unwrap_or_default();
        assert!(
            checked.contains("same --expected-version is safe"),
            "{checked}"
        );
        let plain = hint(&put(None), &lost).unwrap_or_default();
        assert!(plain.contains("extra version"), "{plain}");
    }

    /// UNAVAILABLE, our own timeout (CANCELLED), a deadline and a dropped
    /// call all leave a write's outcome equally unknown.
    #[test]
    fn every_unclear_outcome_on_a_write_gets_its_hint() {
        let put = Command::Put {
            path: "app/db".to_owned(),
            allow_empty: false,
            expected_version: None,
            labels: Vec::new(),
        };
        let delete = Command::Delete {
            path: "app/db".to_owned(),
            version: None,
        };
        for code in [
            Code::Unavailable,
            Code::Cancelled,
            Code::DeadlineExceeded,
            Code::Unknown,
        ] {
            let error = refused(code, "whatever");
            let put_hint = hint(&put, &error).unwrap_or_default();
            assert!(put_hint.contains("extra version"), "{code:?}: {put_hint}");
            let delete_hint = hint(&delete, &error).unwrap_or_default();
            assert!(delete_hint.contains("not found"), "{code:?}: {delete_hint}");
        }
    }

    #[test]
    fn a_seal_cut_off_mid_call_may_have_sealed() {
        for code in [
            Code::Unavailable,
            Code::Cancelled,
            Code::DeadlineExceeded,
            Code::Unknown,
        ] {
            let hint = hint(&Command::Seal, &refused(code, "Timeout expired")).unwrap_or_default();
            assert!(hint.contains("may already be sealed"), "{code:?}: {hint}");
            assert!(hint.contains("safe to repeat"), "{code:?}: {hint}");
        }
    }

    #[test]
    fn an_empty_message_falls_back_to_the_code() {
        for message in ["", "  "] {
            assert_eq!(
                refused(Code::Internal, message).to_string(),
                "Internal error (gRPC Internal)"
            );
        }
        assert_eq!(
            refused(Code::NotFound, "secret `x` not found").to_string(),
            "secret `x` not found"
        );
    }

    fn status_with(
        generation: u32,
        phase: pb::RekeyPhase,
        rekey_generation: u32,
    ) -> pb::SealStatus {
        pb::SealStatus {
            initialized: true,
            generation,
            rekey: Some(pb::RekeyProgress {
                nonce: "n".to_owned(),
                phase: phase.into(),
                generation: rekey_generation,
                ..pb::RekeyProgress::default()
            }),
            ..pb::SealStatus::default()
        }
    }

    #[test]
    fn rekey_guidance_follows_the_phase() {
        let authorizing = status_with(1, pb::RekeyPhase::Authorizing, 0);
        assert!(rekey_guidance(&authorizing).is_some_and(|g| g.contains("rekey submit")));
        let verifying = status_with(1, pb::RekeyPhase::Verifying, 2);
        assert!(rekey_guidance(&verifying).is_some_and(|g| g.contains("rekey verify")));
        assert_eq!(rekey_guidance(&pb::SealStatus::default()), None);
    }

    /// Verifying, but the stored generation is already the new one: the
    /// commit landed unconfirmed. Say so, not just "continue verifying".
    #[test]
    fn an_unconfirmed_commit_that_landed_is_recognised() {
        let landed = status_with(2, pb::RekeyPhase::Verifying, 2);
        let guidance = rekey_guidance(&landed).unwrap_or_default();
        assert!(
            guidance.contains("already stored (generation 2)"),
            "{guidance}"
        );
        assert!(guidance.contains("rekey verify --nonce n"), "{guidance}");
    }

    #[test]
    fn a_hidden_nonce_says_who_can_act() {
        let mut hidden = status_with(1, pb::RekeyPhase::Verifying, 2);
        if let Some(rekey) = hidden.rekey.as_mut() {
            rekey.nonce.clear();
        }
        let guidance = rekey_guidance(&hidden).unwrap_or_default();
        assert!(guidance.contains("allowed to rekey"), "{guidance}");
        assert!(!guidance.contains("--nonce"), "{guidance}");
    }

    #[test]
    fn a_refused_seal_says_it_did_not_seal() {
        let hint = hint(
            &Command::Seal,
            &refused(Code::PermissionDenied, "permission denied: …"),
        )
        .unwrap_or_default();
        assert!(hint.contains("did NOT seal"), "{hint}");
    }

    #[test]
    fn an_unexpected_phase_is_shown_not_mapped_to_submit() {
        let odd = status_with(1, pb::RekeyPhase::Complete, 2);
        let guidance = rekey_guidance(&odd).unwrap_or_default();
        assert!(guidance.contains("REKEY_PHASE_COMPLETE"), "{guidance}");
        assert!(!guidance.contains("rekey submit"), "{guidance}");
    }

    #[test]
    fn other_timeouts_just_say_retry() {
        let hint = hint(
            &Command::Status,
            &refused(Code::Cancelled, "Timeout expired"),
        );
        assert_eq!(
            hint,
            Some("the request timed out before the server answered; retry.")
        );
    }
}
