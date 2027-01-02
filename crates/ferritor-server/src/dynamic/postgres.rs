//! Logins on a PostgreSQL target: created, prolonged and dropped, as the
//! role the config names. One call, one connection; a batch of drops shares
//! one ([`Session`]).
//!
//! A login is only ever a member of the DBA's group role, and acts as it
//! (`SET role`), so what it creates belongs to the group and outlives it.
//! ferritor's own role needs `CREATEROLE` and the admin option on the
//! groups, never superuser, and never reads the data itself.
//!
//! The target is sent a SCRAM verifier, not the password: a statement log
//! there holds nothing to log in with.

use std::sync::Arc;
use std::time::Duration;

use ferritor_datastore::TargetAddress;
use jiff::Timestamp;
use tokio::sync::SemaphorePermit;
use tokio_postgres::config::SslMode;
use tokio_postgres::error::SqlState;
use tokio_postgres::{Client, IsolationLevel};
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::settings::{Connection, Role};

/// Reaching the target: a free slot, TCP, TLS and the login.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// One statement there, by the target's own clock.
const STATEMENT_TIMEOUT_MS: u32 = 5_000;
/// Everything after connecting. Longer than ending the sessions may take.
const WORK_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a login's sessions get to end once told to.
const SESSIONS_END: Duration = Duration::from_secs(5);
/// First key of the advisory lock renewals of one login take turns by. The
/// target's applications share its lock space: of the two-key form, which is
/// apart from the more common one-key one. A collision only makes one wait.
const RENEWAL_LOCK_CLASS: i32 = 0x6665_7272;
/// How long a connection may take to close.
const GOODBYE: Duration = Duration::from_secs(1);

/// Why a target didn't do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum TargetError {
    #[error("couldn't read ca_file")]
    CaFile(#[source] std::io::Error),
    #[error("ca_file: {0}")]
    InvalidCa(String),
    #[error("setting up TLS")]
    Tls(#[source] rustls::Error),
    #[error("couldn't connect")]
    Connect(#[source] tokio_postgres::Error),
    /// Nothing was asked of it yet.
    #[error("no connection within {} s", CONNECT_TIMEOUT.as_secs())]
    ConnectTimeout,
    /// What was asked may have been done.
    #[error("no answer within {} s", WORK_TIMEOUT.as_secs())]
    WorkTimeout,
    #[error("a statement failed")]
    Statement(#[source] tokio_postgres::Error),
    /// The commit's answer never came: it may have happened.
    #[error("the commit wasn't confirmed")]
    Commit(#[source] tokio_postgres::Error),
    #[error("the login doesn't exist")]
    NoLogin,
    /// Not there, on a target that pointed elsewhere when it was made: it
    /// may still be there.
    #[error(
        "the login isn't on the server this target names now; it was made on {}:{}, database `{}`",
        .0.host, .0.port, .0.database
    )]
    Moved(TargetAddress),
    #[error("the login's sessions didn't end")]
    SessionsLeft,
    #[error("the login owns objects and is a member of no role to give them to")]
    NoGroup,
    /// The server sealed before the commit: rolled back.
    #[error("sealed meanwhile")]
    Stopped,
}

impl TargetError {
    /// Whether the target itself said no (a missing right, a role that
    /// doesn't exist), which trying again won't change; anything else is
    /// the target being away, busy or slow.
    pub fn refused(&self) -> bool {
        let (Self::Connect(e) | Self::Statement(e) | Self::Commit(e)) = self else {
            return matches!(self, Self::NoLogin | Self::NoGroup | Self::Moved(_));
        };
        e.code().is_some_and(|state| {
            // Connection, serialization, resources, operator (a shutdown, a
            // timeout), a lock not available.
            !["08", "40", "53", "55", "57"]
                .iter()
                .any(|class| state.code().starts_with(class))
        })
    }

    /// Whether a login being created may exist all the same.
    pub fn maybe_done(&self) -> bool {
        matches!(self, Self::Commit(_) | Self::WorkTimeout)
    }
}

type Result<T, E = TargetError> = std::result::Result<T, E>;

/// A login to create.
pub struct NewLogin<'a> {
    pub name: &'a str,
    pub password: &'a [u8],
    pub expires_at: Timestamp,
}

/// Creates `login` in `role`'s group, in one transaction. `go_on` is asked
/// right before the commit: `false` rolls back ([`TargetError::Stopped`]).
pub async fn create_login(
    role: &Role,
    admin_password: &[u8],
    login: NewLogin<'_>,
    go_on: impl FnOnce() -> bool,
) -> Result<()> {
    let mut session = Session::open(&role.connection, admin_password).await?;
    within(async {
        let name = quoted(login.name);
        let group = quoted(&role.member_of);
        let verifier = postgres_protocol::password::scram_sha_256(login.password);
        let limit = role
            .connection_limit
            .map(|n| format!(" CONNECTION LIMIT {n}"))
            .unwrap_or_default();
        let tx = session
            .client
            .transaction()
            .await
            .map_err(TargetError::Statement)?;
        // Neither takes parameters. Names are quoted, and the verifier and
        // the time are ferritor's own, in alphabets without a quote.
        tx.batch_execute(&format!(
            "CREATE ROLE {name} LOGIN PASSWORD '{verifier}' VALID UNTIL '{}'{limit} \
                 IN ROLE {group};
             ALTER ROLE {name} SET role = {};",
            login.expires_at,
            literal(&role.member_of),
        ))
        .await
        .map_err(TargetError::Statement)?;
        if !go_on() {
            return Err(TargetError::Stopped);
        }
        tx.commit().await.map_err(TargetError::Commit)
    })
    .await
}

/// Moves the time from which `login` can't log in any more on to
/// `expires_at`, never back: of two renewals at once, on two servers, the
/// one with the earlier expiry may get here last. `go_on` as in
/// [`create_login`].
pub async fn extend_login(
    connection: &Connection,
    admin_password: &[u8],
    login: &str,
    expires_at: Timestamp,
    go_on: impl FnOnce() -> bool,
) -> Result<()> {
    let mut session = Session::open(connection, admin_password).await?;
    within(async {
        let failed = |e: tokio_postgres::Error| match e.code() {
            Some(&SqlState::UNDEFINED_OBJECT) => TargetError::NoLogin,
            _ => TargetError::Statement(e),
        };
        // Whatever the target's default: one at a time per login, and the
        // next statement sees what the one before committed.
        let tx = session
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(failed)?;
        tx.execute(
            "SELECT pg_advisory_xact_lock($1::int, hashtext($2::text))",
            &[&RENEWAL_LOCK_CLASS, &login],
        )
        .await
        .map_err(failed)?;
        let later: bool = tx
            .query_opt(
                "SELECT coalesce(rolvaliduntil < $2::text::timestamptz, true)
                 FROM pg_roles WHERE rolname = $1::text",
                &[&login, &expires_at.to_string()],
            )
            .await
            .map_err(failed)?
            .ok_or(TargetError::NoLogin)?
            .get(0);
        if later {
            tx.batch_execute(&format!(
                "ALTER ROLE {} VALID UNTIL '{expires_at}'",
                quoted(login)
            ))
            .await
            .map_err(failed)?;
        }
        if !go_on() {
            return Err(TargetError::Stopped);
        }
        tx.commit().await.map_err(TargetError::Commit)
    })
    .await
}

async fn exists(client: &Client, login: &str) -> Result<bool> {
    client
        .query_opt("SELECT 1 FROM pg_roles WHERE rolname = $1::text", &[&login])
        .await
        .map(|row| row.is_some())
        .map_err(TargetError::Statement)
}

/// Whether there was a `login` to drop.
async fn drop_role(client: &mut Client, login: &str) -> Result<bool> {
    let name = quoted(login);
    if !exists(client, login).await? {
        return Ok(false);
    }
    // Committed on its own, so nothing that fails below lets it back in.
    // Ending another role's sessions takes having its privileges, which a
    // NOINHERIT role doesn't by its membership alone.
    client
        .batch_execute(&format!("ALTER ROLE {name} NOLOGIN"))
        .await
        .map_err(TargetError::Statement)?;
    client
        .batch_execute(&format!(
            "GRANT {name} TO CURRENT_USER WITH INHERIT TRUE, SET TRUE"
        ))
        .await
        .map_err(TargetError::Statement)?;
    end_sessions(client, login).await?;
    match client.batch_execute(&format!("DROP ROLE {name}")).await {
        Ok(()) => {}
        Err(e) if e.code() == Some(&SqlState::DEPENDENT_OBJECTS_STILL_EXIST) => {
            drop_owner(client, login).await?;
        }
        Err(e) => return Err(TargetError::Statement(e)),
    }
    Ok(true)
}

async fn end_sessions(client: &Client, login: &str) -> Result<()> {
    let deadline = tokio::time::Instant::now() + SESSIONS_END;
    loop {
        // Told again each time: one may have been logging in just before.
        let left = client
            .query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1::text",
                &[&login],
            )
            .await
            .map_err(TargetError::Statement)?;
        if left.is_empty() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(TargetError::SessionsLeft);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// For a login that left its group (`RESET ROLE`) and created or was
/// granted something as itself: its objects go to the group, its grants
/// away, then the login. Only in the database ferritor connects to; one with
/// objects in another stays, cut off, until someone moves them.
async fn drop_owner(client: &mut Client, login: &str) -> Result<()> {
    let group: Option<String> = client
        .query_opt(
            "SELECT g.rolname::text FROM pg_auth_members m
             JOIN pg_roles l ON l.oid = m.member
             JOIN pg_roles g ON g.oid = m.roleid
             WHERE l.rolname = $1::text
             ORDER BY m.oid LIMIT 1",
            &[&login],
        )
        .await
        .map_err(TargetError::Statement)?
        .map(|row| row.get(0));
    let (name, group) = (quoted(login), quoted(&group.ok_or(TargetError::NoGroup)?));
    let tx = client.transaction().await.map_err(TargetError::Statement)?;
    // As the login itself, which is a member of both; ferritor's role isn't
    // one of the group.
    tx.batch_execute(&format!(
        "SET LOCAL ROLE {name};
         REASSIGN OWNED BY {name} TO {group};
         DROP OWNED BY {name};
         RESET ROLE;
         DROP ROLE {name};"
    ))
    .await
    .map_err(TargetError::Statement)?;
    tx.commit().await.map_err(TargetError::Commit)
}

/// One connection, holding one of the target's slots.
pub struct Session<'a> {
    client: Client,
    _driver: DropGuard,
    _slot: SemaphorePermit<'a>,
}

impl<'a> Session<'a> {
    pub async fn open(connection: &'a Connection, admin_password: &[u8]) -> Result<Self> {
        tokio::time::timeout(CONNECT_TIMEOUT, Self::connect(connection, admin_password))
            .await
            .map_err(|_| TargetError::ConnectTimeout)?
    }

    /// Cuts `login` off and drops it: no new sessions, the open ones ended,
    /// then the role. Safe to repeat: whether it was there to drop.
    pub async fn drop_login(&mut self, login: &str) -> Result<bool> {
        within(async {
            match drop_role(&mut self.client, login).await {
                // Dropped by another server meanwhile, unless it's another
                // role that's missing (its group).
                Err(TargetError::Statement(e))
                    if e.code() == Some(&SqlState::UNDEFINED_OBJECT)
                        && !exists(&self.client, login).await? =>
                {
                    Ok(true)
                }
                result => result,
            }
        })
        .await
    }

    async fn connect(connection: &'a Connection, admin_password: &[u8]) -> Result<Self> {
        // Never closed.
        let slot = connection
            .slots
            .acquire()
            .await
            .map_err(|_| TargetError::ConnectTimeout)?;
        let mut config = tokio_postgres::Config::new();
        config
            .host(&connection.address.host)
            .port(connection.address.port)
            .dbname(&connection.address.database)
            .user(&connection.username)
            .password(admin_password)
            .application_name("ferritor")
            .options(format!(
                "-c statement_timeout={STATEMENT_TIMEOUT_MS} -c lock_timeout={STATEMENT_TIMEOUT_MS}"
            ));
        // Each arm's connection is a type of its own, so each starts its own.
        let (client, driver) = if connection.tls {
            let tls = tokio_postgres_rustls::MakeRustlsConnect::new(tls_config(connection).await?);
            let (client, driver) = config
                .ssl_mode(SslMode::Require)
                .connect(tls)
                .await
                .map_err(TargetError::Connect)?;
            (client, drive(driver))
        } else {
            let (client, driver) = config
                .ssl_mode(SslMode::Disable)
                .connect(tokio_postgres::NoTls)
                .await
                .map_err(TargetError::Connect)?;
            (client, drive(driver))
        };
        Ok(Self {
            client,
            _driver: driver,
            _slot: slot,
        })
    }
}

/// Runs a connection. It ends by itself once its client is dropped, but for
/// one whose target never answers its last statement: that one is closed
/// [`GOODBYE`] after the guard is dropped. Its slot is free by then, so for
/// that moment a target may see more connections than it has slots.
fn drive(connection: impl Future + Send + 'static) -> DropGuard {
    let dropped = CancellationToken::new();
    let guard = dropped.clone().drop_guard();
    tokio::spawn(async move {
        tokio::select! {
            _ = connection => {}
            () = async {
                dropped.cancelled().await;
                tokio::time::sleep(GOODBYE).await;
            } => {}
        }
    });
    guard
}

/// The target's certificate verified for its host, by `ca_file` as it is
/// now or the public web PKI.
async fn tls_config(connection: &Connection) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    match connection.ca_file.clone() {
        Some(path) => {
            let pem = tokio::task::spawn_blocking(move || {
                crate::config::read_regular_within_limit(&path)
            })
            .await
            .map_err(|e| TargetError::CaFile(std::io::Error::other(e)))?
            .map_err(TargetError::CaFile)?;
            for cert in CertificateDer::pem_slice_iter(&pem) {
                let cert = cert.map_err(|e| TargetError::InvalidCa(e.to_string()))?;
                roots
                    .add(cert)
                    .map_err(|e| TargetError::InvalidCa(e.to_string()))?;
            }
            if roots.is_empty() {
                return Err(TargetError::InvalidCa("holds no certificate".to_owned()));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    Ok(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .map_err(TargetError::Tls)?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

async fn within<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(WORK_TIMEOUT, work)
        .await
        .map_err(|_| TargetError::WorkTimeout)?
}

/// An identifier, exactly as given.
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// A string constant, whatever `standard_conforming_strings` says.
fn literal(text: &str) -> String {
    format!("E'{}'", text.replace('\\', "\\\\").replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection whose target never answers is closed all the same.
    #[tokio::test]
    async fn a_connection_never_outlives_its_session_for_long() {
        let (held, closed) = tokio::sync::oneshot::channel::<()>();
        let guard = drive(async move {
            let _held = held;
            std::future::pending::<()>().await;
        });
        drop(guard);
        let closed = tokio::time::timeout(5 * GOODBYE, closed).await;
        assert!(closed.unwrap().is_err());
    }

    #[test]
    fn names_and_strings_cant_end_their_quotes() {
        assert_eq!(quoted("app"), "\"app\"");
        assert_eq!(quoted("a\"; DROP ROLE b; --"), "\"a\"\"; DROP ROLE b; --\"");
        assert_eq!(literal("a'b"), "E'a''b'");
        assert_eq!(literal("a\\' OR 1"), "E'a\\\\'' OR 1'");
    }

    /// A login may exist only once something was asked of the target.
    #[test]
    fn only_a_timeout_after_connecting_may_have_done_something() {
        assert!(TargetError::WorkTimeout.maybe_done());
        assert!(!TargetError::ConnectTimeout.maybe_done());
    }

    /// The verifier and the time go into statements unescaped.
    #[test]
    fn what_goes_unescaped_holds_no_quote() {
        for _ in 0..200 {
            let verifier = postgres_protocol::password::scram_sha_256(b"it's \\ a \"password\"");
            assert!(verifier.starts_with("SCRAM-SHA-256$4096:"));
            assert!(!verifier.contains(['\'', '\\', '"']), "{verifier}");
        }
        let time = Timestamp::UNIX_EPOCH.to_string();
        assert!(!time.contains(['\'', '\\']), "{time}");
    }

    /// A server that answers the TLS request with `answer`, then (for `S`)
    /// takes the handshake: whether it completed.
    async fn answering(
        answer: u8,
        ca: &ferritor_testkit::pki::Ca,
    ) -> ferritor_testkit::TestResult<(u16, tokio::task::JoinHandle<bool>)> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_rustls::rustls::pki_types::PrivateKeyDer;
        let pem = ca.server()?;
        let chain =
            CertificateDer::pem_slice_iter(pem.cert.as_bytes()).collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_slice(pem.key.as_bytes())?;
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let served = tokio::spawn(async move {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return false;
            };
            // SSLRequest: its length and its code.
            let mut request = [0; 8];
            if tcp.read_exact(&mut request).await.is_err() || request[4..] != [4, 210, 22, 47] {
                return false;
            }
            if tcp.write_all(&[answer]).await.is_err() || answer != b'S' {
                // Nothing more, a password least of all, in the clear.
                let mut rest = Vec::new();
                tcp.read_to_end(&mut rest).await.ok();
                return !rest.is_empty();
            }
            tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(tcp)
                .await
                .is_ok()
        });
        Ok((port, served))
    }

    fn target(port: u16, ca_file: std::path::PathBuf) -> Connection {
        Connection {
            name: "t".to_owned(),
            address: TargetAddress {
                host: "localhost".to_owned(),
                port,
                database: "d".to_owned(),
            },
            username: "u".to_owned(),
            password_secret: ferritor_core::path::SecretPath::parse("a/b").unwrap(),
            ca_file: Some(ca_file),
            tls: true,
            slots: tokio::sync::Semaphore::new(1),
        }
    }

    #[tokio::test]
    async fn a_target_is_verified_and_never_spoken_to_in_the_clear() {
        let ca = ferritor_testkit::pki::Ca::new().unwrap();
        let other = ferritor_testkit::pki::Ca::new().unwrap();
        let dir = std::env::temp_dir().join(format!("ferritor-dynamic-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (good, bad) = (dir.join("good.pem"), dir.join("bad.pem"));
        std::fs::write(&good, &ca.cert).unwrap();
        std::fs::write(&bad, &other.cert).unwrap();
        for (answer, ca_file, handshake) in [
            (b'S', &good, true),
            (b'S', &bad, false),
            (b'N', &good, false),
        ] {
            let (port, served) = answering(answer, &ca).await.unwrap();
            // The server hangs up after the handshake at the latest.
            let error = Session::open(&target(port, ca_file.clone()), b"pw")
                .await
                .err()
                .unwrap();
            assert!(matches!(error, TargetError::Connect(_)), "{error}");
            assert!(!error.refused());
            assert_eq!(served.await.unwrap(), handshake, "{}", ca_file.display());
        }
        let missing = target(1, dir.join("none.pem"));
        assert!(matches!(
            Session::open(&missing, b"pw").await,
            Err(TargetError::CaFile(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
