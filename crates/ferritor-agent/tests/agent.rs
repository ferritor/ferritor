//! The agent against a real server in process (TLS, client certificates,
//! an authorizer whose grants a test can change), polled with simulated
//! time: `poll(now)` decides by the `now` it's given, so minutes of rounds
//! take milliseconds.
//!
//! Unix only: the server, in process here, runs on Unix.
#![cfg(unix)]

use std::net::SocketAddr;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ferritor_agent::agent::{Agent, Reloaded, Revoked, Round, SecretCounts, TemplateCounts};
use ferritor_agent::config::Config;
use ferritor_agent::run::Reloading;
use ferritor_core::crypto::ShareParams;
use ferritor_core::labels::Labels;
use ferritor_core::path::SecretPath;
use ferritor_datastore::Datastore;
use ferritor_keystore::Keystore;
use ferritor_server::audit::{AuditLog, Gate};
use ferritor_server::authz::{Action, Authorizer, Caller, Denied, Target};
use ferritor_server::health::Readiness;
use ferritor_server::identity::exchange::Exchange;
use ferritor_server::identity::mapping::{Mapping, Template};
use ferritor_server::identity::{
    DEFAULT_EXCHANGE_BURST, DEFAULT_MAX_TOKEN_AGE, Identity, Issuer, JwksSource,
};
use ferritor_server::namespaces::Namespaces;
use ferritor_server::ratelimit::{Limits, Quota};
use ferritor_server::seal::Seal;
use ferritor_server::secrets::Secrets;
use ferritor_server::watch::Watch;
use ferritor_server::{grpc, tls};
use ferritor_testkit::jwt::{AUDIENCE, ISS, TokenIssuer};
use ferritor_testkit::pki::{Ca, Pem};
use ferritor_testkit::{Captured, TestDatabase, TestResult};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tonic::service::Routes;

const AGENT: &str = "apps/agent";
const WRITER: &str = "ops/writer";
const INTERVAL: Duration = Duration::from_secs(60);

/// Grants: (identity, action, path prefix), changeable while serving.
#[derive(Default)]
struct Grants(Mutex<Vec<(String, Action, String)>>);

impl Grants {
    fn allow(&self, identity: &str, action: Action, prefix: &str) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push((
            identity.to_owned(),
            action,
            prefix.to_owned(),
        ));
    }

    fn revoke(&self, identity: &str, action: Action, prefix: &str) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(i, a, p)| !(i == identity && *a == action && p == prefix));
    }
}

impl Authorizer for Grants {
    fn authorize(&self, caller: &Caller, action: Action, target: Target<'_>) -> Result<(), Denied> {
        let path = match target {
            Target::Path(path) | Target::Below(path) => Some(path),
            Target::All | Target::System => None,
        };
        let allowed = match (caller, path) {
            (Caller::Identity(identity), Some(path)) => self
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|(i, a, prefix)| {
                    i == identity.as_str()
                        && *a == action
                        && SecretPath::parse(prefix)
                            .is_ok_and(|prefix| *path == prefix || path.is_under(&prefix))
                }),
            _ => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(Denied::new(caller, action, target))
        }
    }
}

struct Env {
    keys: TestDatabase,
    data: TestDatabase,
    seal: Arc<Seal>,
    shares: Vec<Vec<u8>>,
    secrets: Arc<Secrets>,
    gate: Arc<Gate>,
    grants: Arc<Grants>,
    audit: Captured,
    addr: SocketAddr,
    ca: Ca,
    dir: PathBuf,
    /// With workload identity: the token issuer and the exchange's address.
    identity: Option<(TokenIssuer, SocketAddr)>,
    serving: Vec<JoinHandle<()>>,
}

impl Env {
    async fn new() -> TestResult<Self> {
        Self::start(None).await
    }

    /// With `lifetime`: an issuing CA and the token exchange too, issuing
    /// certificates that live that long (the config's minimum doesn't
    /// apply: `Identity` is built here).
    async fn start(lifetime: Option<Duration>) -> TestResult<Self> {
        let keys = TestDatabase::new(
            "KEYS_DATABASE_URL",
            "ferritor_agent_test",
            &ferritor_keystore::MIGRATOR,
        )
        .await?;
        let data = TestDatabase::new(
            "DATA_DATABASE_URL",
            "ferritor_agent_test",
            &ferritor_datastore::MIGRATOR,
        )
        .await?;
        let seal = Arc::new(Seal::new(Keystore::new(keys.pool().clone())));
        let shares: Vec<Vec<u8>> = seal
            .init(ShareParams::new(3, 2)?)
            .await?
            .iter()
            .map(|share| share.to_bytes().to_vec())
            .collect();
        for share in &shares[..2] {
            seal.unseal(share, false).await?;
        }
        let namespaces = Namespaces::new(Arc::clone(&seal), Datastore::new(data.pool().clone()));
        namespaces.create("billing", &Labels::new()).await?;
        let grants = Arc::new(Grants::default());
        grants.allow(WRITER, Action::Write, "billing");
        grants.allow(WRITER, Action::Delete, "billing");
        let audit = Captured::default();
        let gate = Arc::new(Gate::new(
            Arc::clone(&grants) as Arc<dyn Authorizer>,
            AuditLog::new(audit.clone(), Duration::from_secs(5))?,
        ));
        let watch = Watch::new();
        let feed = tokio::spawn(Arc::clone(&watch).run(Datastore::new(data.pool().clone())));
        let secrets = Arc::new(
            Secrets::new(
                Arc::clone(&seal),
                Datastore::new(data.pool().clone()),
                Arc::clone(&gate),
            )
            .with_watch(Arc::clone(&watch)),
        );
        let ca = Ca::new()?;
        let pem = ca.server()?;
        let tls_config = tls::server_tls(
            pem.cert.as_bytes(),
            pem.key.as_bytes(),
            ca.cert.as_bytes(),
            None,
        )?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ferritor-agent-e2e-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("ca.pem"), &ca.cert)?;
        let age = Duration::from_secs(600);
        let mut serving = vec![feed];
        let mut identity = None;
        if let Some(lifetime) = lifetime {
            seal.identity_init().await?;
            let issuer = TokenIssuer::new(&dir)?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let exchange_addr = listener.local_addr()?;
            let exchange = Arc::new(
                Exchange::new(
                    Arc::clone(&seal),
                    Arc::clone(&gate),
                    Identity {
                        listen_addr: exchange_addr,
                        lifetime,
                        issuers: vec![Issuer {
                            name: "ci".to_owned(),
                            iss: ISS.to_owned(),
                            audience: AUDIENCE.to_owned(),
                            max_token_age: DEFAULT_MAX_TOKEN_AGE,
                            exchange_burst: DEFAULT_EXCHANGE_BURST,
                            login: false,
                            lifetime: None,
                            jwks: JwksSource::File(issuer.jwks.clone()),
                            mappings: vec![Mapping {
                                template: Template::parse("ci/{repository_owner}/agent", "ci")?,
                                require: Vec::new(),
                            }],
                            not_before: None,
                        }],
                        revoked: Vec::new(),
                    },
                )
                .await?,
            );
            tls_config.use_workload_trust(exchange.trust());
            let exchange_tls = tls_config.without_client_auth()?;
            let routes = Routes::new(grpc::identity_service(exchange));
            serving.push(tokio::spawn(async move {
                tls::serve(
                    tls::server(age, age),
                    routes,
                    listener,
                    Some(exchange_tls),
                    std::future::pending(),
                )
                .await
                .ok();
            }));
            identity = Some((issuer, exchange_addr));
        }
        let routes = Routes::new(Readiness::new(Arc::clone(&seal)).grpc().await)
            .add_service(grpc::secrets_service(Arc::clone(&secrets)));
        serving.push(tokio::spawn(async move {
            tls::serve(
                tls::server(age, age),
                routes,
                listener,
                Some(tls_config),
                std::future::pending(),
            )
            .await
            .ok();
        }));
        let env = Self {
            keys,
            data,
            seal,
            shares,
            secrets,
            gate,
            grants,
            audit,
            addr,
            ca,
            dir,
            identity,
            serving,
        };
        env.identity(AGENT)?;
        Ok(env)
    }

    /// Writes a client certificate for `identity` where the agent reads it.
    fn identity(&self, identity: &str) -> TestResult<()> {
        let Pem { cert, key, .. } = self.ca.client(identity)?;
        std::fs::write(self.dir.join("cert.pem"), cert)?;
        std::fs::write(self.dir.join("key.pem"), key)?;
        Ok(())
    }

    async fn put(&self, path: &str, value: &str) -> TestResult<u32> {
        let caller = Caller::Identity(SecretPath::parse(WRITER)?);
        Ok(self
            .secrets
            .put(&caller, path, value.as_bytes())
            .await?
            .version)
    }

    async fn delete(&self, path: &str) -> TestResult<()> {
        let caller = Caller::Identity(SecretPath::parse(WRITER)?);
        Ok(self.secrets.delete(&caller, path).await?)
    }

    /// The output directory `name`, under this test's directory.
    fn out(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// The agent's config: this server, its files, `outputs` (TOML).
    fn config(&self, top: &str, outputs: &str) -> TestResult<Config> {
        Ok(Config::parse(&self.config_text(top, outputs))?)
    }

    /// [`Env::config`]'s text, for a config file.
    fn config_text(&self, top: &str, outputs: &str) -> String {
        format!(
            "server = \"https://localhost:{port}\"\nca = \"{dir}/ca.pem\"\n\
             cert = \"{dir}/cert.pem\"\nkey = \"{dir}/key.pem\"\n{top}\n{outputs}",
            port = self.addr.port(),
            dir = self.dir.display(),
        )
    }

    fn agent(&self, top: &str, outputs: &str) -> TestResult<Agent> {
        Ok(Agent::new(self.config(top, outputs)?)?)
    }

    /// Callers of the authorization decisions on `action`, in order.
    fn decisions(&self, action: &str) -> Vec<(String, String)> {
        self.audit
            .lines()
            .iter()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|e| e["event"] == "authorization" && e["action"] == action)
            .map(|e| {
                (
                    e["caller"].as_str().unwrap_or_default().to_owned(),
                    e["decision"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }

    /// The agent's config with a token file and the exchange, instead of
    /// a certificate's files.
    fn exchange_config(&self, outputs: &str) -> TestResult<Config> {
        let (_, exchange) = self.identity.as_ref().ok_or("no exchange")?;
        let text = format!(
            "server = \"https://localhost:{port}\"\nca = \"{dir}/ca.pem\"\n\
             token_file = \"{dir}/token\"\nexchange = \"https://localhost:{exchange}\"\n\
             {outputs}",
            port = self.addr.port(),
            exchange = exchange.port(),
            dir = self.dir.display(),
        );
        Ok(Config::parse(&text)?)
    }

    /// Writes a token for `owner` where the agent reads it.
    fn token(&self, owner: &str) -> TestResult<()> {
        let (issuer, _) = self.identity.as_ref().ok_or("no exchange")?;
        let token = issuer.token(&serde_json::json!({"repository_owner": owner}))?;
        std::fs::write(self.dir.join("token"), token)?;
        Ok(())
    }

    /// The identities certificates were issued to, in order.
    fn exchanged(&self) -> Vec<String> {
        self.audit
            .lines()
            .iter()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|e| e["event"] == "exchange" && e["outcome"] == "issued")
            .map(|e| e["identity"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    async fn destroy(self) -> TestResult<()> {
        for serving in &self.serving {
            serving.abort();
        }
        std::fs::remove_dir_all(&self.dir).ok();
        self.keys.destroy().await?;
        self.data.destroy().await
    }
}

/// One output at `dir` (in the test's directory, allowed on disk) with
/// `secrets` (`[[output.secret]]` bodies) and output settings `extra`.
fn output(dir: &Path, extra: &str, secrets: &[&str]) -> String {
    let mut text = format!(
        "[[output]]\ndir = \"{}\"\nallow_disk = true\n{extra}\n",
        dir.display()
    );
    for secret in secrets {
        text.push_str("[[output.secret]]\n");
        text.push_str(secret);
        text.push('\n');
    }
    text
}

fn read(dir: &Path, file: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(file)).ok()
}

fn status(dir: &Path) -> TestResult<serde_json::Value> {
    Ok(serde_json::from_str(&std::fs::read_to_string(
        dir.join(ferritor_agent::files::STATUS),
    )?)?)
}

/// `once` renders every secret into its file, then returns; the status file
/// says what's held.
#[tokio::test]
async fn once_renders_every_secret() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db-password", "foo").await.unwrap();
    env.put("billing/app/redis-password", "bar").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent(
            "",
            &output(
                &out,
                "",
                &[
                    "path = \"billing/app/db-password\"",
                    "path = \"billing/app/redis-password\"",
                ],
            ),
        )
        .unwrap();
    ferritor_agent::run::once(&mut agent, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(read(&out, "db-password").as_deref(), Some("foo"));
    assert_eq!(read(&out, "redis-password").as_deref(), Some("bar"));
    let status = status(&out).unwrap();
    assert_eq!(status["rendered"], true);
    assert_eq!(status["secrets"][0]["version"], 1);
    assert!(status["last_success"].is_string(), "{status}");
    env.destroy().await.unwrap();
}

/// With `get`, every round reads every secret; a new version is in the
/// file after the next round. A pinned secret is read once, never again.
#[tokio::test]
async fn a_new_version_arrives_at_the_next_round() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    env.put("billing/app/pinned", "p1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent(
            "",
            &output(
                &out,
                "",
                &[
                    "path = \"billing/app/db\"",
                    "path = \"billing/app/pinned\"\nversion = 1",
                ],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    let first = agent.poll(t0).await;
    assert_eq!((first.calls, first.written), (2, 1));
    env.put("billing/app/db", "v2").await.unwrap();
    env.put("billing/app/pinned", "p2").await.unwrap();
    let second = agent.poll(t0 + INTERVAL).await;
    assert_eq!((second.calls, second.written), (1, 1));
    assert_eq!(read(&out, "db").as_deref(), Some("v2"));
    assert_eq!(read(&out, "pinned").as_deref(), Some("p1"));
    // Nothing new: nothing written.
    let third = agent.poll(t0 + 2 * INTERVAL).await;
    assert_eq!((third.calls, third.written), (1, 0));
    env.destroy().await.unwrap();
}

/// With `list`, a round is one listing; only a secret whose version moved
/// is read. A secret gone from the listing (deleted) is refused as not
/// found, and its file kept (`on_revoked = "keep"`).
#[tokio::test]
async fn list_reads_only_what_changed() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.grants.allow(AGENT, Action::List, "billing/app");
    for name in ["a", "b", "c"] {
        env.put(&format!("billing/app/{name}"), "1").await.unwrap();
    }
    let out = env.out("app");
    let mut agent = env
        .agent(
            "detect = \"list\"",
            &output(
                &out,
                "",
                &[
                    "path = \"billing/app/a\"",
                    "path = \"billing/app/b\"",
                    "path = \"billing/app/c\"",
                ],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.calls, 4);
    assert_eq!(agent.poll(t0 + INTERVAL).await.calls, 1);
    env.put("billing/app/b", "2").await.unwrap();
    let changed = agent.poll(t0 + 2 * INTERVAL).await;
    assert_eq!((changed.calls, changed.written), (2, 1));
    assert_eq!(read(&out, "b").as_deref(), Some("2"));
    assert_eq!(env.decisions("list").len(), 3);

    env.delete("billing/app/c").await.unwrap();
    let gone = agent.poll(t0 + 3 * INTERVAL).await;
    assert_eq!((gone.calls, gone.written), (1, 0));
    assert_eq!(read(&out, "c").as_deref(), Some("1"));
    assert_eq!(status(&out).unwrap()["secrets"][2]["refused"], "not_found");
    env.destroy().await.unwrap();
}

/// A required secret the identity may not read: `once` fails at once.
/// `run` renders nothing until it's granted (the first set needs every
/// required secret), and retries it after the interval, then twice that,
/// then four times, never sooner, whatever else happens meanwhile.
#[tokio::test]
async fn a_denied_secret_fails_once_and_backs_off_long() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/ok", "fine").await.unwrap();
    env.put("billing/secret/db", "hidden").await.unwrap();
    let out = env.out("app");
    let outputs = output(
        &out,
        "",
        &["path = \"billing/app/ok\"", "path = \"billing/secret/db\""],
    );
    let mut once = env.agent("", &outputs).unwrap();
    let refused = ferritor_agent::run::once(&mut once, Duration::from_secs(10))
        .await
        .unwrap_err();
    assert!(
        refused.to_string().contains("billing/secret/db"),
        "{refused}"
    );

    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    assert_eq!(
        agent.poll(t0).await,
        Round {
            calls: 2,
            written: 0,
            transient: false
        }
    );
    assert_eq!(
        agent.refused_required(),
        [(
            SecretPath::parse("billing/secret/db").unwrap(),
            Revoked::PermissionDenied
        )]
    );
    // The readable one is read but in no file (the first set waits for the
    // refused one): pending, not current.
    assert_eq!(
        agent.secret_counts(),
        SecretCounts {
            current: 0,
            refused: 1,
            pending: 1
        }
    );
    // Before the interval: only the readable one is asked.
    assert_eq!(agent.poll(t0 + Duration::from_secs(1)).await.calls, 1);
    assert_eq!(agent.poll(t0 + Duration::from_secs(59)).await.calls, 1);
    assert_eq!(agent.poll(t0 + INTERVAL).await.calls, 2);
    // Then twice the interval.
    assert_eq!(agent.poll(t0 + 2 * INTERVAL).await.calls, 1);
    assert_eq!(agent.poll(t0 + 3 * INTERVAL).await.calls, 2);
    assert!(read(&out, "ok").is_none());

    // Then four times: not at 5, next at 7.
    env.grants.allow(AGENT, Action::Read, "billing/secret");
    assert_eq!(agent.poll(t0 + 5 * INTERVAL).await.calls, 1);
    let granted = agent.poll(t0 + 7 * INTERVAL).await;
    assert_eq!(granted.written, 1);
    assert_eq!(read(&out, "db").as_deref(), Some("hidden"));
    env.destroy().await.unwrap();
}

/// Sealed, then unreachable: the round fails, the files stay, nothing is
/// asked before the backoff ends (1 s, then 2 s…), and it recovers.
#[tokio::test]
async fn transient_failures_keep_the_files_and_recover() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent("", &output(&out, "", &["path = \"billing/app/db\""]))
        .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;

    env.seal.seal().await;
    let sealed = agent.poll(t0 + INTERVAL).await;
    assert!(sealed.transient);
    assert_eq!(read(&out, "db").as_deref(), Some("v1"));
    assert!(status(&out).unwrap()["last_error"].is_string());
    // Within the first backoff (at most 1.1 s): not even asked.
    assert_eq!(
        agent
            .poll(t0 + INTERVAL + Duration::from_millis(500))
            .await
            .calls,
        0
    );

    for share in &env.shares[..2] {
        env.seal.unseal(share, false).await.unwrap();
    }
    env.put("billing/app/db", "v2").await.unwrap();
    let back = agent.poll(t0 + INTERVAL + Duration::from_secs(2)).await;
    assert!(!back.transient, "{back:?}");
    assert_eq!(read(&out, "db").as_deref(), Some("v2"));
    assert!(status(&out).unwrap()["last_error"].is_null());

    for serving in &env.serving {
        serving.abort();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let unreachable = agent.poll(t0 + 2 * INTERVAL).await;
    assert!(unreachable.transient);
    assert_eq!(read(&out, "db").as_deref(), Some("v2"));
    env.destroy().await.unwrap();
}

/// A secret is current only once its value is in its file: a new version
/// whose write fails is pending until a write succeeds.
#[tokio::test]
async fn a_secret_is_current_once_in_its_file() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent("", &output(&out, "", &["path = \"billing/app/db\""]))
        .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    let current = SecretCounts {
        current: 1,
        refused: 0,
        pending: 0,
    };
    assert_eq!(agent.secret_counts(), current);

    // `..data` a directory: the swap can't rename the new link over it.
    let data = out.join("..data");
    let generation = std::fs::read_link(&data).unwrap();
    std::fs::remove_file(&data).unwrap();
    std::fs::create_dir(&data).unwrap();
    std::fs::write(data.join("in-the-way"), "").unwrap();
    env.put("billing/app/db", "v2").await.unwrap();
    let failed = agent.poll(t0 + INTERVAL).await;
    assert_eq!(failed.written, 0, "{failed:?}");
    assert_eq!(
        agent.secret_counts(),
        SecretCounts {
            current: 0,
            refused: 0,
            pending: 1
        }
    );

    // Out of the way again: the next round writes it.
    std::fs::remove_dir_all(&data).unwrap();
    std::os::unix::fs::symlink(&generation, &data).unwrap();
    let written = agent.poll(t0 + 2 * INTERVAL).await;
    assert_eq!(written.written, 1, "{written:?}");
    assert_eq!(agent.secret_counts(), current);
    assert_eq!(read(&out, "db").as_deref(), Some("v2"));
    env.destroy().await.unwrap();
}

/// A write that failed leaves the directory unknown (it can fail after
/// its swap): the next round writes the whole set again even when no
/// value changed meanwhile, here a removed file's value coming back as it
/// was, the same version, while the directory had lost it.
#[tokio::test]
async fn a_failed_write_is_written_again_whatever_changed() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent(
            "",
            &output(
                &out,
                "",
                &[
                    "path = \"billing/app/db\"\nfile = \"kept\"",
                    "path = \"billing/app/db\"\nfile = \"removed\"\non_revoked = \"remove\"",
                ],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;

    // Refused, and the write taking `removed` away fails.
    let data = out.join("..data");
    let generation = std::fs::read_link(&data).unwrap();
    std::fs::remove_file(&data).unwrap();
    std::fs::create_dir(&data).unwrap();
    env.grants.revoke(AGENT, Action::Read, "billing/app");
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 0);

    // As if the swap had happened: a generation without `removed`.
    std::fs::remove_dir_all(&data).unwrap();
    std::os::unix::fs::symlink(&generation, &data).unwrap();
    std::fs::remove_file(out.join(&generation).join("removed")).unwrap();

    // Readable again, but this write fails too: `removed` is still missing,
    // so the secret isn't current.
    env.grants.allow(AGENT, Action::Read, "billing/app");
    std::fs::remove_file(&data).unwrap();
    std::fs::create_dir(&data).unwrap();
    assert_eq!(agent.poll(t0 + 3 * INTERVAL).await.written, 0);
    let counts = agent.secret_counts();
    assert_eq!((counts.current, counts.pending), (0, 1), "{counts:?}");
    std::fs::remove_dir_all(&data).unwrap();
    std::os::unix::fs::symlink(&generation, &data).unwrap();

    // The same version again: nothing new to the read, but the set is
    // written again, `removed` with it.
    let again = agent.poll(t0 + 4 * INTERVAL).await;
    assert_eq!(again.written, 1, "{again:?}");
    assert_eq!(read(&out, "removed").as_deref(), Some("v1"));
    assert_eq!(agent.secret_counts().current, 1);
    env.destroy().await.unwrap();
}

/// Revoked access: `keep` keeps the last value in its file (the
/// application still has it), `remove` takes the file away; both come back
/// once access is granted again.
#[tokio::test]
async fn revoked_secrets_follow_on_revoked() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/kept", "k").await.unwrap();
    env.put("billing/app/removed", "r").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent(
            "",
            &output(
                &out,
                "",
                &[
                    "path = \"billing/app/kept\"",
                    "path = \"billing/app/removed\"\non_revoked = \"remove\"",
                ],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    env.grants.revoke(AGENT, Action::Read, "billing/app");
    let revoked = agent.poll(t0 + INTERVAL).await;
    assert_eq!(revoked.written, 1);
    assert_eq!(read(&out, "kept").as_deref(), Some("k"));
    assert!(read(&out, "removed").is_none());
    assert_eq!(
        status(&out).unwrap()["secrets"][0]["refused"],
        "permission_denied"
    );

    env.grants.allow(AGENT, Action::Read, "billing/app");
    agent.poll(t0 + 2 * INTERVAL).await;
    assert_eq!(read(&out, "removed").as_deref(), Some("r"));
    assert!(status(&out).unwrap()["secrets"][0]["refused"].is_null());
    env.destroy().await.unwrap();
}

/// Two files of one output naming the same path are one read: one call a
/// round, one backoff when refused, the gauge counting it once. Each file
/// follows its own `on_revoked`: the kept one stays, the removed one goes,
/// and comes back with the access.
#[tokio::test]
async fn files_sharing_a_path_share_one_read() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent(
            "",
            &output(
                &out,
                "",
                &[
                    "path = \"billing/app/db\"\nfile = \"kept\"",
                    "path = \"billing/app/db\"\nfile = \"removed\"\non_revoked = \"remove\"",
                ],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    let first = agent.poll(t0).await;
    assert_eq!((first.calls, first.written), (1, 1));
    assert_eq!(read(&out, "kept").as_deref(), Some("v1"));
    assert_eq!(read(&out, "removed").as_deref(), Some("v1"));
    assert_eq!(
        agent.secret_counts(),
        SecretCounts {
            current: 1,
            refused: 0,
            pending: 0
        }
    );

    env.grants.revoke(AGENT, Action::Read, "billing/app");
    let revoked = agent.poll(t0 + INTERVAL).await;
    assert_eq!((revoked.calls, revoked.written), (1, 1));
    assert_eq!(read(&out, "kept").as_deref(), Some("v1"));
    assert!(read(&out, "removed").is_none());
    assert_eq!(agent.secret_counts().refused, 1);
    // The removed file is a required one left without a value.
    assert_eq!(
        agent.refused_required(),
        vec![(
            SecretPath::parse("billing/app/db").unwrap(),
            Revoked::PermissionDenied
        )]
    );
    // One backoff for both: nothing asked again before it ends.
    assert_eq!(agent.poll(t0 + INTERVAL + INTERVAL / 2).await.calls, 0);

    env.grants.allow(AGENT, Action::Read, "billing/app");
    let back = agent.poll(t0 + 3 * INTERVAL).await;
    assert_eq!((back.calls, back.written), (1, 1));
    assert_eq!(read(&out, "removed").as_deref(), Some("v1"));
    assert_eq!(agent.secret_counts().current, 1);
    env.destroy().await.unwrap();
}

/// With `list`, a listing alone never ends a refusal when a file of the
/// read says `remove`: listing needs `list`, not `read`, so the removed
/// file comes back only once a read succeeds, never from the value the
/// kept file still holds.
#[tokio::test]
async fn a_listing_alone_never_brings_back_a_removed_file() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.grants.allow(AGENT, Action::List, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent(
            "detect = \"list\"",
            &output(
                &out,
                "",
                &[
                    "path = \"billing/app/db\"\nfile = \"kept\"",
                    "path = \"billing/app/db\"\nfile = \"removed\"\non_revoked = \"remove\"",
                ],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    assert_eq!(read(&out, "removed").as_deref(), Some("v1"));

    env.grants.revoke(AGENT, Action::Read, "billing/app");
    env.grants.revoke(AGENT, Action::List, "billing/app");
    agent.poll(t0 + INTERVAL).await;
    assert!(read(&out, "removed").is_none());

    // Listing back, reading not: the listing shows the same version, but
    // the read is asked, and refused again.
    env.grants.allow(AGENT, Action::List, "billing/app");
    let listed = agent.poll(t0 + 3 * INTERVAL).await;
    assert_eq!(listed.calls, 2);
    assert!(read(&out, "removed").is_none());
    assert_eq!(read(&out, "kept").as_deref(), Some("v1"));
    assert_eq!(agent.secret_counts().refused, 1);

    env.grants.allow(AGENT, Action::Read, "billing/app");
    agent.poll(t0 + 6 * INTERVAL).await;
    assert_eq!(read(&out, "removed").as_deref(), Some("v1"));
    env.destroy().await.unwrap();
}

/// A certificate replaced on disk (renewed, here for another identity, to
/// tell them apart) is used from the next round on.
#[tokio::test]
async fn a_replaced_certificate_is_picked_up() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.grants
        .allow("apps/renewed", Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent("", &output(&out, "", &["path = \"billing/app/db\""]))
        .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    // A file's modification time can stay in one clock tick: wait one out.
    tokio::time::sleep(Duration::from_millis(20)).await;
    env.identity("apps/renewed").unwrap();
    agent.poll(t0 + INTERVAL).await;
    let callers: Vec<String> = env.decisions("read").into_iter().map(|(c, _)| c).collect();
    assert_eq!(callers, [AGENT, "apps/renewed"]);
    env.destroy().await.unwrap();
}

/// Twenty replicas of one identity, starting together with a path they may
/// not read (optional, so the rest renders): each tries it once per
/// backoff step, so their shared denial budget (10/s, a burst of 50) is
/// never drained and their allowed reads are never refused; once granted,
/// every one has it.
#[tokio::test]
async fn replicas_sharing_an_identity_never_drain_its_denial_budget() {
    let env = Env::new().await.unwrap();
    let cap = std::num::NonZeroU32::new(64).unwrap();
    env.gate.use_limits(
        Limits::new(
            cap,
            Quota {
                rate: None,
                max_in_flight: Some(cap),
                max_watch_streams: None,
            },
            Vec::new(),
        ),
        Duration::from_secs(5),
    );
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/ok", "fine").await.unwrap();
    env.put("billing/secret/db", "late").await.unwrap();
    let mut agents = Vec::new();
    for i in 0..20 {
        let out = env.out(&format!("replica-{i}"));
        agents.push((
            env.agent(
                "",
                &output(
                    &out,
                    "",
                    &[
                        "path = \"billing/app/ok\"",
                        "path = \"billing/secret/db\"\nrequired = false",
                    ],
                ),
            )
            .unwrap(),
            out,
        ));
    }
    let t0 = Instant::now();
    // A second apart, for 50 s: a 1 s retry would be 1,000 denials.
    for second in 0..50 {
        for (agent, _) in &mut agents {
            let round = agent.poll(t0 + Duration::from_secs(second)).await;
            assert!(!round.transient, "second {second}: {round:?}");
        }
    }
    for (_, out) in &agents {
        assert_eq!(read(out, "ok").as_deref(), Some("fine"));
        assert!(read(out, "db").is_none());
    }
    let denied = env
        .decisions("read")
        .into_iter()
        .filter(|(_, decision)| decision == "denied")
        .count();
    assert_eq!(denied, 20);

    env.grants.allow(AGENT, Action::Read, "billing/secret");
    for (agent, _) in &mut agents {
        agent.poll(t0 + INTERVAL).await;
    }
    for (_, out) in &agents {
        assert_eq!(read(out, "db").as_deref(), Some("late"));
    }
    env.destroy().await.unwrap();
}

/// After a change (not the first render), the application is signalled
/// through its pid file, or a command runs.
#[tokio::test]
async fn the_application_is_told_of_a_change() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pid_file = env.dir.join("app.pid");
    std::fs::write(&pid_file, child.id().to_string()).unwrap();
    let touched = env.dir.join("touched");
    let signalled = env.out("signalled");
    let commanded = env.out("commanded");
    let outputs = format!(
        "{}{}",
        output(
            &signalled,
            &format!(
                "on_change = {{ signal = \"TERM\", pid_file = \"{}\" }}",
                pid_file.display()
            ),
            &["path = \"billing/app/db\""],
        ),
        output(
            &commanded,
            &format!(
                "on_change = {{ command = [\"touch\", \"{}\"] }}",
                touched.display()
            ),
            &["path = \"billing/app/db\""],
        ),
    );
    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    // The first render tells nobody.
    assert!(child.try_wait().unwrap().is_none());
    env.put("billing/app/db", "v2").await.unwrap();
    agent.poll(t0 + INTERVAL).await;
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(15));
    for _ in 0..100 {
        if touched.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(touched.exists());
    env.destroy().await.unwrap();
}

/// A `keep` secret refused, then readable again with the same version: its
/// file never changed, so nothing is rewritten and the application isn't
/// told (no spurious reload); a new version afterwards is.
#[tokio::test]
async fn a_refusal_ending_is_no_change() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let touched = env.dir.join("touched");
    let out = env.out("app");
    let mut agent = env
        .agent(
            "",
            &output(
                &out,
                &format!(
                    "on_change = {{ command = [\"touch\", \"{}\"] }}",
                    touched.display()
                ),
                &["path = \"billing/app/db\""],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    env.grants.revoke(AGENT, Action::Read, "billing/app");
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 0);
    env.grants.allow(AGENT, Action::Read, "billing/app");
    assert_eq!(agent.poll(t0 + 2 * INTERVAL).await.written, 0);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!touched.exists(), "told of a change that isn't one");

    env.put("billing/app/db", "v2").await.unwrap();
    assert_eq!(agent.poll(t0 + 3 * INTERVAL).await.written, 1);
    for _ in 0..100 {
        if touched.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(touched.exists());
    env.destroy().await.unwrap();
}

/// Workload identity: the agent exchanges its token for a certificate,
/// reads as the identity it maps to, and exchanges again two thirds into
/// the certificate's life, reading the token file anew (the platform
/// replaces it); a failed renewal keeps the current certificate while it's
/// valid.
#[tokio::test]
async fn a_token_is_exchanged_and_the_certificate_renewed() {
    // Real certificates, checked on the real clock: each step waits until
    // a renewal is due (two thirds of LIFETIME), and the refused renewal
    // must still find the current certificate valid, which leaves a third
    // of LIFETIME for the work in between. 3 s gave too little on a busy
    // runner (CI); 9 s leaves 3.
    const LIFETIME: Duration = Duration::from_secs(9);
    let due = LIFETIME * 2 / 3 + Duration::from_millis(100);
    let env = Env::start(Some(LIFETIME)).await.unwrap();
    env.grants
        .allow("ci/acme/agent", Action::Read, "billing/app");
    env.grants
        .allow("ci/other/agent", Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    env.token("acme").unwrap();
    let out = env.out("app");
    let mut agent = Agent::new(
        env.exchange_config(&output(&out, "", &["path = \"billing/app/db\""]))
            .unwrap(),
    )
    .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    assert_eq!(read(&out, "db").as_deref(), Some("v1"));
    assert_eq!(env.exchanged(), ["ci/acme/agent"]);

    // Not due yet: the same certificate.
    agent.poll(t0 + INTERVAL).await;
    assert_eq!(env.exchanged(), ["ci/acme/agent"]);

    // Two thirds in: exchanged again, with the new token.
    env.token("other").unwrap();
    tokio::time::sleep(due).await;
    env.put("billing/app/db", "v2").await.unwrap();
    agent.poll(t0 + INTERVAL * 2).await;
    assert_eq!(env.exchanged(), ["ci/acme/agent", "ci/other/agent"]);
    assert_eq!(read(&out, "db").as_deref(), Some("v2"));
    let callers: Vec<String> = env.decisions("read").into_iter().map(|(c, _)| c).collect();
    assert_eq!(callers.last().map(String::as_str), Some("ci/other/agent"));

    // A token the exchange refuses: the current certificate stays in use.
    std::fs::write(env.dir.join("token"), "not a token").unwrap();
    tokio::time::sleep(due).await;
    agent.poll(t0 + INTERVAL * 3).await;
    assert_eq!(env.exchanged().len(), 2);
    let status = status(&out).unwrap();
    assert!(status["last_error"].is_null(), "{status}");

    // The issuing key revoked: the round is refused, and the next one
    // exchanges again (due or not) and reads with the new CA's certificate.
    env.token("acme").unwrap();
    env.seal.identity_rotate(true).await.unwrap();
    env.put("billing/app/db", "v3").await.unwrap();
    let refused = agent.poll(t0 + INTERVAL * 4).await;
    assert!(refused.transient, "{refused:?}");
    let back = agent.poll(t0 + INTERVAL * 5).await;
    assert!(!back.transient, "{back:?}");
    assert_eq!(env.exchanged().len(), 3);
    assert_eq!(read(&out, "db").as_deref(), Some("v3"));
    env.destroy().await.unwrap();
}

/// `run` keeps a watch stream open: a new version reaches the file within
/// seconds, though the regular rounds are an hour apart; a secret whose
/// version doesn't change isn't read again.
#[tokio::test]
async fn run_hears_of_a_change_at_once() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    env.put("billing/app/other", "o1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent(
            "interval_secs = 3600",
            &output(
                &out,
                "",
                &["path = \"billing/app/db\"", "path = \"billing/app/other\""],
            ),
        )
        .unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        ferritor_agent::run::run(&mut agent, None, async {
            stopped.await.ok();
        })
        .await;
    });
    let wait_for = |file: &'static str, value: &'static str| {
        let out = out.clone();
        async move {
            for _ in 0..100 {
                if read(&out, file).as_deref() == Some(value) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
    };
    assert!(wait_for("db", "v1").await);
    // The stream is open once its round (after `ready`) is done.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let reads_before = env.decisions("read").len();
    env.put("billing/app/db", "v2").await.unwrap();
    assert!(wait_for("db", "v2").await, "the change didn't arrive");
    let reads: Vec<String> = env.decisions("read")[reads_before..]
        .iter()
        .map(|(caller, _)| caller.clone())
        .collect();
    // One read: db's, not other's.
    assert_eq!(reads, [AGENT]);
    stop.send(()).ok();
    running.await.unwrap();
    env.destroy().await.unwrap();
}

/// `run` stops at once, also in the middle of a round: here against a
/// server that accepts the connection and never answers, where the round
/// would otherwise wait for the client's own timeouts. The files stay as
/// they were.
#[tokio::test]
async fn run_stops_in_the_middle_of_a_round() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let outputs = output(&out, "", &["path = \"billing/app/db\""]);
    env.agent("", &outputs).unwrap().poll(Instant::now()).await;
    assert_eq!(read(&out, "db").as_deref(), Some("v1"));

    // Accepts, then holds every connection without a word, telling the
    // test of each.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let accepted = Arc::new(tokio::sync::Notify::new());
    let holding = tokio::spawn({
        let accepted = Arc::clone(&accepted);
        async move {
            let mut held = Vec::new();
            while let Ok((connection, _)) = silent.accept().await {
                held.push(connection);
                accepted.notify_one();
            }
        }
    });
    let text = format!(
        "server = \"https://localhost:{port}\"\nca = \"{dir}/ca.pem\"\n\
         cert = \"{dir}/cert.pem\"\nkey = \"{dir}/key.pem\"\nwatch = false\n{outputs}",
        dir = env.dir.display(),
    );
    let mut agent = Agent::new(Config::parse(&text).unwrap()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        ferritor_agent::run::run(&mut agent, None, async {
            stopped.await.ok();
        })
        .await;
    });
    // In the round: connected, waiting for the server's answer.
    tokio::time::timeout(Duration::from_secs(5), accepted.notified())
        .await
        .expect("the round never connected");
    let asked = Instant::now();
    stop.send(()).ok();
    tokio::time::timeout(Duration::from_secs(1), running)
        .await
        .expect("run didn't stop in the middle of its round")
        .unwrap();
    assert!(asked.elapsed() < Duration::from_secs(1));
    assert_eq!(read(&out, "db").as_deref(), Some("v1"));
    holding.abort();
    env.destroy().await.unwrap();
}

/// While a watch stream vouches for every secret, the rounds stretch to ten
/// intervals (at most ten minutes, never below the interval); losing it
/// brings the next round back within an interval.
#[tokio::test]
async fn rounds_stretch_while_watched() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent(
            "interval_secs = 60",
            &output(&out, "", &["path = \"billing/app/db\""]),
        )
        .unwrap();
    let t0 = Instant::now();
    let within = |at: Instant, from: Instant, secs: u64| {
        let nominal = Duration::from_secs(secs);
        at >= from + nominal.mul_f64(0.89) && at <= from + nominal.mul_f64(1.11)
    };
    agent.poll(t0).await;
    assert!(within(agent.next_wake(t0), t0, 60));

    agent.set_watched(true, t0);
    assert_eq!(agent.round_interval(), Duration::from_secs(600));
    let t1 = t0 + Duration::from_secs(1);
    agent.poll(t1).await;
    assert!(within(agent.next_wake(t1), t1, 600));

    let t2 = t1 + Duration::from_secs(5);
    agent.set_watched(false, t2);
    assert!(within(agent.next_wake(t2), t2, 60));
    assert_eq!(agent.round_interval(), Duration::from_secs(60));

    // A long interval isn't stretched past itself, nor shortened.
    let mut slow = env
        .agent(
            "interval_secs = 3600",
            &output(&env.out("slow"), "", &["path = \"billing/app/db\""]),
        )
        .unwrap();
    slow.set_watched(true, t0);
    assert_eq!(slow.round_interval(), Duration::from_secs(3600));
    env.destroy().await.unwrap();
}

/// A reload adding a secret: the next round writes the set once, with it,
/// and tells the application once; nothing more after.
#[tokio::test]
async fn a_reload_adding_a_secret_writes_it_once_and_notifies_once() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    env.put("billing/app/api", "a1").await.unwrap();
    let touched = env.dir.join("touched");
    let out = env.out("app");
    let on_change = format!(
        "on_change = {{ command = [\"touch\", \"{}\"] }}",
        touched.display()
    );
    let mut agent = env
        .agent(
            "",
            &output(&out, &on_change, &["path = \"billing/app/db\""]),
        )
        .unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.written, 1);
    assert!(read(&out, "api").is_none());

    let reloaded = agent
        .reload(
            env.config(
                "",
                &output(
                    &out,
                    &on_change,
                    &["path = \"billing/app/db\"", "path = \"billing/app/api\""],
                ),
            )
            .unwrap(),
            t0,
        )
        .unwrap();
    assert_eq!(reloaded, Reloaded::default());
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 1);
    assert_eq!(read(&out, "api").as_deref(), Some("a1"));
    assert_eq!(read(&out, "db").as_deref(), Some("d1"));
    assert!(wait_for_file(&touched).await, "not told of the new secret");
    std::fs::remove_file(&touched).unwrap();

    assert_eq!(agent.poll(t0 + 2 * INTERVAL).await.written, 0);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!touched.exists(), "told twice");
    env.destroy().await.unwrap();
}

/// A reload that only renames a file or changes its mode writes the set
/// again (the value is the same), the old name gone; one that changes
/// nothing writes nothing.
#[tokio::test]
async fn a_reload_renaming_a_file_writes_the_set_again() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let out = env.out("app");
    let outputs = output(&out, "", &["path = \"billing/app/db\""]);
    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;

    agent.reload(env.config("", &outputs).unwrap(), t0).unwrap();
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 0);

    agent
        .reload(
            env.config(
                "",
                &output(
                    &out,
                    "",
                    &["path = \"billing/app/db\"\nfile = \"database\""],
                ),
            )
            .unwrap(),
            t0,
        )
        .unwrap();
    assert_eq!(agent.poll(t0 + 2 * INTERVAL).await.written, 1);
    assert_eq!(read(&out, "database").as_deref(), Some("d1"));
    assert!(read(&out, "db").is_none());

    agent
        .reload(
            env.config(
                "",
                &output(
                    &out,
                    "",
                    &["path = \"billing/app/db\"\nfile = \"database\"\nmode = 0o400"],
                ),
            )
            .unwrap(),
            t0,
        )
        .unwrap();
    assert_eq!(agent.poll(t0 + 3 * INTERVAL).await.written, 1);
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(out.join("database"))
            .unwrap()
            .permissions(),
    );
    assert_eq!(mode & 0o777, 0o400);
    env.destroy().await.unwrap();
}

/// A reload pointing a file at another path never leaves the old path's
/// value under its name: the set is written again without it until the new
/// path has a value (here never: it's refused).
#[tokio::test]
async fn a_file_given_another_path_never_keeps_the_old_value() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    env.put("billing/other/db", "o1").await.unwrap();
    let out = env.out("app");
    let outputs = output(&out, "", &["path = \"billing/app/db\""]);
    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    assert_eq!(read(&out, "db").as_deref(), Some("d1"));

    agent
        .reload(
            env.config(
                "",
                &output(&out, "", &["path = \"billing/other/db\"\nrequired = false"]),
            )
            .unwrap(),
            t0,
        )
        .unwrap();
    let round = agent.poll(t0 + INTERVAL).await;
    assert_eq!(round.written, 1);
    assert!(read(&out, "db").is_none());
    // Nothing more to write while it stays refused.
    assert_eq!(agent.poll(t0 + 2 * INTERVAL).await.written, 0);
    env.destroy().await.unwrap();
}

/// A reload changing only `allow_disk` writes nothing and tells the
/// application nothing: no file would differ. (A directory in memory, so
/// `allow_disk = false` is accepted.)
#[tokio::test]
async fn a_reload_changing_only_allow_disk_writes_nothing() {
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() {
        eprintln!("skipped: no /dev/shm");
        return;
    }
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let out = shm.join(format!(
        "ferritor-agent-allow-disk-{}-{}",
        std::process::id(),
        env.addr.port()
    ));
    let outputs = |allow_disk: bool| {
        format!(
            "[[output]]\ndir = \"{}\"\nallow_disk = {allow_disk}\n[[output.secret]]\npath = \"billing/app/db\"\n",
            out.display()
        )
    };
    let mut agent = env.agent("", &outputs(true)).unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.written, 1);
    agent
        .reload(env.config("", &outputs(false)).unwrap(), t0)
        .unwrap();
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 0);
    std::fs::remove_dir_all(&out).ok();
    env.destroy().await.unwrap();
}

/// A reload never resets a refused secret's backoff: not with the same
/// read, nor with its `detect` or the files using it changed (a
/// `PERMISSION_DENIED` is what the identity's denial budget counts), nor in
/// another output. The server isn't asked again before the backoff ends.
#[tokio::test]
async fn a_reload_never_resets_a_backoff() {
    let env = Env::new().await.unwrap();
    env.put("billing/app/db", "d1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent("", &output(&out, "", &["path = \"billing/app/db\""]))
        .unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.calls, 1);
    assert_eq!(env.decisions("read").len(), 1);

    let reloads = [
        output(&out, "", &["path = \"billing/app/db\"\nmode = 0o440"]),
        output(&out, "", &["path = \"billing/app/db\"\ndetect = \"list\""]),
        format!(
            "{}{}",
            output(&out, "", &["path = \"billing/app/db\"\ndetect = \"list\""]),
            output(&env.out("other"), "", &["path = \"billing/app/db\""]),
        ),
    ];
    for (step, outputs) in (1_u32..).zip(&reloads) {
        agent.reload(env.config("", outputs).unwrap(), t0).unwrap();
        let round = agent.poll(t0 + INTERVAL / 2 * step / 2).await;
        assert_eq!(round.calls, 0, "{outputs}: {round:?}");
    }
    assert_eq!(env.decisions("read").len(), 1);
    assert_eq!(env.decisions("list").len(), 0);
    assert_eq!(agent.secret_counts().refused, 2);
    env.destroy().await.unwrap();
}

/// A reload refused (a new output the agent can't open: its directory
/// can't be made) changes nothing: the running config stays whole.
#[tokio::test]
async fn a_refused_reload_changes_nothing() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let out = env.out("app");
    let outputs = output(&out, "", &["path = \"billing/app/db\""]);
    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;

    std::fs::write(env.dir.join("a-file"), "").unwrap();
    let unopenable = env.dir.join("a-file").join("out");
    let on_disk = output(&unopenable, "", &["path = \"billing/app/db\""]);
    let renamed = output(
        &out,
        "",
        &["path = \"billing/app/db\"\nfile = \"database\""],
    );
    assert!(
        agent
            .reload(env.config("", &format!("{renamed}{on_disk}")).unwrap(), t0)
            .is_err()
    );
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 0);
    assert_eq!(read(&out, "db").as_deref(), Some("d1"));
    assert!(read(&out, "database").is_none());
    env.destroy().await.unwrap();
}

/// An output removed by a reload is left as it is (never deleted, no
/// longer updated); the others go on.
#[tokio::test]
async fn a_removed_output_is_left_alone() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let (kept, dropped) = (env.out("kept"), env.out("dropped"));
    let kept_output = output(&kept, "", &["path = \"billing/app/db\""]);
    let mut agent = env
        .agent(
            "",
            &format!(
                "{kept_output}{}",
                output(&dropped, "", &["path = \"billing/app/db\""])
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;

    let reloaded = agent
        .reload(env.config("", &kept_output).unwrap(), t0)
        .unwrap();
    assert_eq!(reloaded.removed, 1);
    env.put("billing/app/db", "d2").await.unwrap();
    agent.poll(t0 + INTERVAL).await;
    assert_eq!(read(&kept, "db").as_deref(), Some("d2"));
    assert_eq!(read(&dropped, "db").as_deref(), Some("d1"));
    env.destroy().await.unwrap();
}

/// `run` reloads when its config file changes: a secret added is written
/// within the check, though rounds are an hour apart; a file that doesn't
/// load keeps the running config and starts no round, and the next edit
/// applies; an edit keeping the file's size and modification time is seen
/// too.
#[tokio::test]
async fn run_reloads_when_the_config_file_changes() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    env.put("billing/app/api", "a1").await.unwrap();
    env.put("billing/app/apj", "j1").await.unwrap();
    let out = env.out("app");
    let top = "interval_secs = 3600\nwatch = false";
    let path = env.dir.join("agent.toml");
    std::fs::write(
        &path,
        env.config_text(top, &output(&out, "", &["path = \"billing/app/db\""])),
    )
    .unwrap();
    let reloading = Reloading::new(&path).every(Duration::from_millis(50));
    let mut agent = Agent::new(Config::load(&path).unwrap()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        ferritor_agent::run::run(&mut agent, Some(reloading), async {
            stopped.await.ok();
        })
        .await;
    });
    assert!(wait_for_file(&out.join("db")).await);

    let reads = env.decisions("read").len();
    std::fs::write(&path, "not = [toml").unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(read(&out, "db").as_deref(), Some("d1"));
    assert_eq!(
        env.decisions("read").len(),
        reads,
        "a round after a failed reload"
    );

    std::fs::write(
        &path,
        env.config_text(
            top,
            &output(
                &out,
                "",
                &["path = \"billing/app/db\"", "path = \"billing/app/api\""],
            ),
        ),
    )
    .unwrap();
    assert!(
        wait_for_file(&out.join("api")).await,
        "the edit wasn't applied"
    );
    assert_eq!(read(&out, "api").as_deref(), Some("a1"));

    // The same size, the same modification time: still a change.
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("billing/app/api", "billing/app/apj");
    std::fs::write(&path, text).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    assert!(
        wait_for_file(&out.join("apj")).await,
        "an edit keeping the size and time wasn't seen"
    );
    stop.send(()).ok();
    running.await.unwrap();
    env.destroy().await.unwrap();
}

/// Asked to reload (the Windows service's `paramchange`), `run` reloads at
/// once, though the file's check is an hour off; asked while busy, it
/// reloads at its next wait.
#[tokio::test]
async fn run_reloads_when_asked() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    env.put("billing/app/api", "a1").await.unwrap();
    let out = env.out("app");
    let top = "interval_secs = 3600\nwatch = false";
    let path = env.dir.join("agent.toml");
    std::fs::write(
        &path,
        env.config_text(top, &output(&out, "", &["path = \"billing/app/db\""])),
    )
    .unwrap();
    let asked = std::sync::Arc::new(tokio::sync::Notify::new());
    let reloading = Reloading::new(&path)
        .every(Duration::from_secs(3600))
        .on_request(std::sync::Arc::clone(&asked), "the test");
    let mut agent = Agent::new(Config::load(&path).unwrap()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    std::fs::write(
        &path,
        env.config_text(
            top,
            &output(
                &out,
                "",
                &["path = \"billing/app/db\"", "path = \"billing/app/api\""],
            ),
        ),
    )
    .unwrap();
    // Before `run` waits: kept for its first wait.
    asked.notify_one();
    let running = tokio::spawn(async move {
        ferritor_agent::run::run(&mut agent, Some(reloading), async {
            stopped.await.ok();
        })
        .await;
    });
    assert!(wait_for_file(&out.join("db")).await);
    assert!(
        wait_for_file(&out.join("api")).await,
        "the reload asked for wasn't made"
    );
    assert_eq!(read(&out, "api").as_deref(), Some("a1"));
    stop.send(()).ok();
    running.await.unwrap();
    env.destroy().await.unwrap();
}

/// Waits up to 5 s for `path` to exist.
async fn wait_for_file(path: &Path) -> bool {
    for _ in 0..100 {
        if path.exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// A reload changing the server settings (here only the CA file's path)
/// reads every secret again from there, a pinned version included; one
/// that doesn't leaves a delivered pin alone.
#[tokio::test]
async fn a_new_server_reads_even_a_pinned_version_again() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let out = env.out("app");
    let outputs = output(&out, "", &["path = \"billing/app/db\"\nversion = 1"]);
    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.calls, 1);

    agent.reload(env.config("", &outputs).unwrap(), t0).unwrap();
    assert_eq!(agent.poll(t0 + INTERVAL).await.calls, 0);

    std::fs::copy(env.dir.join("ca.pem"), env.dir.join("ca-copy.pem")).unwrap();
    let text = env
        .config_text("", &outputs)
        .replace("ca.pem", "ca-copy.pem");
    let reloaded = agent.reload(Config::parse(&text).unwrap(), t0).unwrap();
    assert!(reloaded.reconnected);
    assert_eq!(agent.poll(t0 + 2 * INTERVAL).await.calls, 1);
    assert_eq!(agent.poll(t0 + 3 * INTERVAL).await.calls, 0);
    env.destroy().await.unwrap();
}

/// With `detect = "list"` too: after a server change the value is read
/// again though the new server lists the same version; after that, the
/// listing alone suffices again.
#[tokio::test]
async fn a_new_server_reads_a_listed_secret_again() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.grants.allow(AGENT, Action::List, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let out = env.out("app");
    let outputs = output(&out, "", &["path = \"billing/app/db\"\ndetect = \"list\""]);
    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    let gets = || env.decisions("read").len();
    assert_eq!(gets(), 1);
    agent.poll(t0 + INTERVAL).await;
    assert_eq!(gets(), 1, "read though the listing showed the same version");

    std::fs::copy(env.dir.join("ca.pem"), env.dir.join("ca-copy.pem")).unwrap();
    let text = env
        .config_text("", &outputs)
        .replace("ca.pem", "ca-copy.pem");
    agent.reload(Config::parse(&text).unwrap(), t0).unwrap();
    agent.poll(t0 + 2 * INTERVAL).await;
    assert_eq!(gets(), 2, "not read again from the new server");
    agent.poll(t0 + 3 * INTERVAL).await;
    assert_eq!(gets(), 2);
    env.destroy().await.unwrap();
}

/// A path refused with `PERMISSION_DENIED`, removed by one reload and
/// added back by the next while its backoff lasts, isn't asked for sooner.
#[tokio::test]
async fn a_denied_path_removed_and_added_back_keeps_its_backoff() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app/api");
    env.put("billing/app/db", "d1").await.unwrap();
    env.put("billing/app/api", "a1").await.unwrap();
    let out = env.out("app");
    let both = output(
        &out,
        "",
        &["path = \"billing/app/db\"", "path = \"billing/app/api\""],
    );
    let api_only = output(&out, "", &["path = \"billing/app/api\""]);
    let mut agent = env.agent("", &both).unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    let denied = || {
        env.decisions("read")
            .iter()
            .filter(|(_, decision)| decision == "denied")
            .count()
    };
    assert_eq!(denied(), 1);

    agent
        .reload(env.config("", &api_only).unwrap(), t0)
        .unwrap();
    agent.poll(t0 + INTERVAL / 4).await;
    agent.reload(env.config("", &both).unwrap(), t0).unwrap();
    agent.poll(t0 + INTERVAL / 2).await;
    assert_eq!(denied(), 1, "asked again before the backoff ended");
    assert_eq!(agent.secret_counts().refused, 1);

    // Once it ends, asked again.
    agent.poll(t0 + INTERVAL * 11 / 10).await;
    assert_eq!(denied(), 2);
    env.destroy().await.unwrap();
}

/// A listing denied again doubles its own backoff, whatever read denial
/// its path has: that one only stops a read from asking.
#[tokio::test]
async fn a_listing_denied_keeps_its_own_backoff() {
    let env = Env::new().await.unwrap();
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let listed =
        "path = \"billing/app/db\"\nfile = \"listed\"\ndetect = \"list\"\nrequired = false";
    let got = "path = \"billing/app/db\"\nfile = \"got\"\nrequired = false";
    let mut agent = env.agent("", &output(&out, "", &[listed])).unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.calls, 1, "the listing, denied");
    let t5 = t0 + Duration::from_secs(5);
    agent
        .reload(
            env.config("", &output(&out, "", &[listed, got])).unwrap(),
            t5,
        )
        .unwrap();
    assert_eq!(agent.poll(t5).await.calls, 1, "got's read, denied");
    // The listing again, denied: its backoff doubles to two intervals.
    assert_eq!(agent.poll(t0 + INTERVAL).await.calls, 1);
    // Got's read is due again; the listing isn't.
    assert_eq!(agent.poll(t5 + INTERVAL).await.calls, 1);
    env.destroy().await.unwrap();
}

/// A read's denial a reload kept, for a read it removed, is the path's: a
/// read that stays, listed and seeing a new version, doesn't ask for it
/// until the denial ends.
#[tokio::test]
async fn a_kept_read_denial_holds_for_the_reads_that_stay() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.grants.allow(AGENT, Action::List, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let listed = "path = \"billing/app/db\"\nfile = \"listed\"\ndetect = \"list\"";
    let got = "path = \"billing/app/db\"\nfile = \"got\"";
    let mut agent = env.agent("", &output(&out, "", &[listed, got])).unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.written, 1);

    // Reading revoked: the listing shows nothing new, `got`'s read is
    // denied. Then `got` goes, its denial kept by the reload.
    env.grants.revoke(AGENT, Action::Read, "billing/app");
    let t1 = t0 + INTERVAL;
    assert_eq!(
        agent.poll(t1).await.calls,
        2,
        "the listing, and got's read, denied"
    );
    agent
        .reload(env.config("", &output(&out, "", &[listed])).unwrap(), t1)
        .unwrap();
    env.put("billing/app/db", "v2").await.unwrap();
    let listed_new = agent.poll(t1 + Duration::from_secs(1)).await;
    assert_eq!(
        listed_new.calls, 1,
        "the listing only: the read waits out the denial"
    );
    env.destroy().await.unwrap();
}

/// A change the watch reports isn't read while the path's read denial is in
/// force, whichever read holds it: here a pinned one, denied in a round a
/// transient failure cut short before the latest read was asked.
#[tokio::test]
async fn a_change_waits_out_its_paths_read_denial() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing");
    env.put("billing/secret/db", "v1").await.unwrap();
    env.put("billing/app/a", "a1").await.unwrap();
    let out = env.out("app");
    let latest = "path = \"billing/secret/db\"";
    let a = "path = \"billing/app/a\"";
    let pin = "path = \"billing/secret/db\"\nversion = 1\nfile = \"db.1\"\nrequired = false";
    let mut agent = env.agent("", &output(&out, "", &[a, latest])).unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.written, 1);

    // The pin first: denied (the decision comes before the seal), then
    // `a` sealed, the round cut short before the latest `db`.
    agent
        .reload(
            env.config("", &output(&out, "", &[pin, a, latest]))
                .unwrap(),
            t0,
        )
        .unwrap();
    env.grants.revoke(AGENT, Action::Read, "billing");
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.seal.seal().await;
    let t1 = t0 + Duration::from_secs(1);
    let cut = agent.poll(t1).await;
    assert!(cut.transient);
    assert_eq!(cut.calls, 2);
    for share in &env.shares[..2] {
        env.seal.unseal(share, false).await.unwrap();
    }

    let path = SecretPath::parse("billing/secret/db").unwrap();
    let heard = agent
        .changed(&path, Some(2), t1 + Duration::from_secs(1))
        .await;
    assert_eq!(heard.calls, 0, "the pinned read's denial is the path's");
    env.destroy().await.unwrap();
}

/// A watch stream leaves out a path whose read is denied, whichever read
/// holds the denial: here a pinned one, while the latest read, never asked
/// since, holds none. The server would refuse the stream whole.
#[tokio::test]
async fn a_watch_leaves_out_a_path_whose_read_is_denied() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing");
    env.put("billing/secret/db", "v1").await.unwrap();
    env.put("billing/app/a", "a1").await.unwrap();
    let out = env.out("app");
    let latest = "path = \"billing/secret/db\"";
    let a = "path = \"billing/app/a\"";
    let pin = "path = \"billing/secret/db\"\nversion = 1\nfile = \"db.1\"\nrequired = false";
    let mut agent = env.agent("", &output(&out, "", &[a, latest])).unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.written, 1);
    assert_eq!(
        agent.watch_paths(t0),
        ["billing/app/a", "billing/secret/db"]
    );

    // The pin denied, the round cut short before the latest `db`.
    agent
        .reload(
            env.config("", &output(&out, "", &[pin, a, latest]))
                .unwrap(),
            t0,
        )
        .unwrap();
    env.grants.revoke(AGENT, Action::Read, "billing");
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.seal.seal().await;
    let t1 = t0 + Duration::from_secs(1);
    assert!(agent.poll(t1).await.transient);
    assert_eq!(
        agent.watch_paths(t1 + Duration::from_secs(1)),
        ["billing/app/a"],
        "the pinned read's denial is the path's"
    );
    assert_eq!(
        agent.watch_paths(t1 + INTERVAL),
        ["billing/app/a", "billing/secret/db"],
        "until it's due again"
    );
    env.destroy().await.unwrap();
}

/// A reload keeps a removed read's denial even while another read of the
/// path holds a longer refusal of another kind: a version not found says
/// nothing of reading the path, so the read added back still waits.
#[tokio::test]
async fn a_kept_denial_outlasts_a_longer_not_found() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let pin = "path = \"billing/app/db\"\nversion = 9\nfile = \"db.9\"\nrequired = false";
    let latest = "path = \"billing/app/db\"";
    let both = output(&out, "", &[pin, latest]);
    let mut agent = env.agent("", &both).unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.written, 1);
    // Not found twice: the pin's backoff now runs two intervals.
    let t1 = t0 + INTERVAL;
    agent.poll(t1).await;

    // The latest read denied, for one interval, through a change heard.
    env.grants.revoke(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v2").await.unwrap();
    let path = SecretPath::parse("billing/app/db").unwrap();
    let t2 = t1 + Duration::from_secs(1);
    assert_eq!(agent.changed(&path, Some(2), t2).await.calls, 1);

    // The latest read removed, then added back: still denied.
    agent
        .reload(env.config("", &output(&out, "", &[pin])).unwrap(), t2)
        .unwrap();
    let t3 = t2 + Duration::from_secs(1);
    agent.reload(env.config("", &both).unwrap(), t3).unwrap();
    assert_eq!(
        agent.poll(t3 + Duration::from_secs(1)).await.calls,
        0,
        "the kept denial holds"
    );
    env.destroy().await.unwrap();
}

/// A reload carries a listing's denial only to a read that would make that
/// listing: a `get` read of the same path added by it asks at once, while
/// the listed read, removed and added back, keeps its backoff.
#[tokio::test]
async fn a_reload_carries_a_listings_denial_to_listings_only() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let out = env.out("app");
    let listed =
        "path = \"billing/app/db\"\nfile = \"listed\"\ndetect = \"list\"\nrequired = false";
    let got = "path = \"billing/app/db\"\nfile = \"got\"";
    let mut agent = env.agent("", &output(&out, "", &[listed])).unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.calls, 1, "the listing, denied");

    agent
        .reload(
            env.config("", &output(&out, "", &[listed, got])).unwrap(),
            t0,
        )
        .unwrap();
    let round = agent.poll(t0 + Duration::from_secs(1)).await;
    assert_eq!((round.calls, round.written), (1, 1), "the new read asks");
    assert_eq!(read(&out, "got").as_deref(), Some("d1"));

    agent
        .reload(env.config("", &output(&out, "", &[got])).unwrap(), t0)
        .unwrap();
    agent
        .reload(
            env.config("", &output(&out, "", &[listed, got])).unwrap(),
            t0,
        )
        .unwrap();
    // The listed read is back with its backoff: only `got`'s read is due.
    assert_eq!(agent.poll(t0 + INTERVAL / 2).await.calls, 1);

    // A read's denial, removed while the listed read stays: kept until a
    // read is back to take it, the listing's own backoff notwithstanding.
    env.grants.revoke(AGENT, Action::Read, "billing/app");
    let t1 = t0 + INTERVAL * 11 / 10;
    assert_eq!(
        agent.poll(t1).await.calls,
        2,
        "the listing and the read, denied"
    );
    agent
        .reload(env.config("", &output(&out, "", &[listed])).unwrap(), t1)
        .unwrap();
    agent
        .reload(
            env.config("", &output(&out, "", &[listed, got])).unwrap(),
            t1,
        )
        .unwrap();
    assert_eq!(agent.poll(t1 + Duration::from_secs(1)).await.calls, 0);
    env.destroy().await.unwrap();
}

/// `[[output.template]]`s after `secrets` in `output`'s text.
fn with_templates(output: String, templates: &[&str]) -> String {
    let mut text = output;
    for template in templates {
        text.push_str("[[output.template]]\n");
        text.push_str(template);
        text.push('\n');
    }
    text
}

/// A template renders its inputs into one file, each encoded by its filter;
/// a path a secret file uses too is read once; the status lists the inputs
/// and their versions; a new version of one input renders it again, and
/// nothing else does.
#[tokio::test]
async fn a_template_renders_its_inputs_into_one_file() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/user", "app").await.unwrap();
    env.put("billing/app/db", "p@ss \"w$rd\"").await.unwrap();
    let out = env.out("app");
    let outputs = with_templates(
        output(&out, "", &["path = \"billing/app/db\""]),
        &["file = \"app.env\"\nmode = 0o400\ncontent = '''\n\
           DB_USER={{ secret billing/app/user | line }}\n\
           DB_PASSWORD={{ secret billing/app/db | dotenv }}\n\
           DB_URL=postgres://app:{{ secret billing/app/db | url }}@db/app\n'''"],
    );
    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    let round = agent.poll(t0).await;
    assert_eq!(round.calls, 2, "one read per path");
    assert_eq!(round.written, 1);
    assert_eq!(
        read(&out, "app.env").as_deref(),
        Some(
            "DB_USER=app\nDB_PASSWORD=\"p@ss \\\"w\\$rd\\\"\"\n\
             DB_URL=postgres://app:p%40ss%20%22w%24rd%22@db/app\n"
        )
    );
    assert_eq!(read(&out, "db").as_deref(), Some("p@ss \"w$rd\""));
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(out.join("app.env"))
            .unwrap()
            .permissions(),
    );
    assert_eq!(mode & 0o777, 0o400);
    let status = status(&out).unwrap();
    assert_eq!(
        status["templates"],
        serde_json::json!([{
            "file": "app.env",
            "rendered": true,
            "inputs": [
                { "path": "billing/app/db", "version": 1, "refused": null },
                { "path": "billing/app/user", "version": 1, "refused": null },
            ],
        }])
    );
    assert!(
        !status.to_string().contains("w$rd"),
        "a value in the status"
    );

    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 0);
    assert_eq!(
        agent.template_counts(),
        TemplateCounts {
            current: 1,
            ..TemplateCounts::default()
        }
    );
    env.put("billing/app/user", "app2").await.unwrap();
    assert_eq!(agent.poll(t0 + 2 * INTERVAL).await.written, 1);
    assert!(read(&out, "app.env").unwrap().starts_with("DB_USER=app2\n"));
    env.destroy().await.unwrap();
}

/// A placeholder may pin a version beside the path's latest: two reads,
/// the pinned one shared with a secret file pinning the same version and
/// never asked again; a new version renders the latest placeholder only.
#[tokio::test]
async fn a_template_renders_a_pinned_version_beside_the_latest() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "old").await.unwrap();
    env.put("billing/app/db", "new").await.unwrap();
    let out = env.out("app");
    let outputs = with_templates(
        output(
            &out,
            "",
            &["path = \"billing/app/db\"\nversion = 1\nfile = \"db.old\""],
        ),
        &[
            "file = \"app.env\"\ncontent = \"NEW={{ secret billing/app/db | line }}\\n\
           OLD={{ secret billing/app/db version=1 | line }}\\n\"",
        ],
    );
    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    let round = agent.poll(t0).await;
    assert_eq!(round.calls, 2, "the latest, and version 1 once");
    assert_eq!(round.written, 1);
    assert_eq!(read(&out, "app.env").as_deref(), Some("NEW=new\nOLD=old\n"));
    assert_eq!(read(&out, "db.old").as_deref(), Some("old"));
    assert_eq!(
        status(&out).unwrap()["templates"][0]["inputs"],
        serde_json::json!([
            { "path": "billing/app/db", "version": 2, "refused": null },
            { "path": "billing/app/db", "pinned": 1, "version": 1, "refused": null },
        ])
    );

    env.put("billing/app/db", "newer").await.unwrap();
    let round = agent.poll(t0 + INTERVAL).await;
    assert_eq!(
        (round.calls, round.written),
        (1, 1),
        "the pinned one isn't asked"
    );
    assert_eq!(
        read(&out, "app.env").as_deref(),
        Some("NEW=newer\nOLD=old\n")
    );
    env.destroy().await.unwrap();
}

/// A path read several ways (its latest, pinned versions) costs one denial
/// a step: the first read refused with `PERMISSION_DENIED` answers the
/// others in its round, and they back off together.
#[tokio::test]
async fn a_denied_path_is_asked_once_however_it_is_read() {
    let env = Env::new().await.unwrap();
    env.put("billing/secret/db", "v1").await.unwrap();
    env.put("billing/secret/db", "v2").await.unwrap();
    let out = env.out("app");
    let outputs = with_templates(
        output(
            &out,
            "",
            &["path = \"billing/secret/db\"\nversion = 2\nfile = \"db.2\""],
        ),
        &[
            "file = \"app.env\"\ncontent = \"{{ secret billing/secret/db | raw }}\
           {{ secret billing/secret/db version=1 | raw }}\"",
        ],
    );
    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.calls, 1);
    assert_eq!(agent.poll(t0 + Duration::from_secs(1)).await.calls, 0);
    assert_eq!(agent.poll(t0 + INTERVAL).await.calls, 1);

    env.grants.allow(AGENT, Action::Read, "billing/secret");
    let granted = agent.poll(t0 + 3 * INTERVAL).await;
    assert_eq!((granted.calls, granted.written), (3, 1));
    assert_eq!(read(&out, "app.env").as_deref(), Some("v2v1"));
    env.destroy().await.unwrap();
}

/// A listing denied is no read's denial: the path's other read, by `get`,
/// still asks, and its file is written.
#[tokio::test]
async fn a_denied_listing_never_refuses_another_read_of_its_path() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent(
            "",
            &output(
                &out,
                "",
                &[
                    "path = \"billing/app/db\"\nfile = \"listed\"\ndetect = \"list\"\nrequired = false",
                    "path = \"billing/app/db\"\nfile = \"got\"",
                ],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    let round = agent.poll(t0).await;
    assert_eq!(
        (round.calls, round.written),
        (2, 1),
        "the listing, then the read"
    );
    assert_eq!(read(&out, "got").as_deref(), Some("v1"));
    assert!(read(&out, "listed").is_none());
    // The listing still backing off, the read due: asked, not refused.
    env.put("billing/app/db", "v2").await.unwrap();
    let round = agent.poll(t0 + Duration::from_secs(1)).await;
    assert_eq!((round.calls, round.written), (1, 1));
    assert_eq!(read(&out, "got").as_deref(), Some("v2"));
    assert_eq!(agent.secret_counts().refused, 1, "the listed one only");
    env.destroy().await.unwrap();
}

/// A path's denial holds for its other reads past a round a transient
/// failure cut short: the retry doesn't ask the server for the path again
/// before the denial's backoff ends.
#[tokio::test]
async fn a_paths_denial_outlasts_a_round_cut_short() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/a", "a1").await.unwrap();
    env.put("billing/secret/db", "v1").await.unwrap();
    env.put("billing/secret/db", "v2").await.unwrap();
    let out = env.out("app");
    // Read in this order: the pinned secret (denied, even sealed: the
    // decision comes first), `a` (sealed: transient, the round stops),
    // then the template's latest `db`, left for the retry.
    let outputs = with_templates(
        output(
            &out,
            "",
            &[
                "path = \"billing/secret/db\"\nversion = 2\nfile = \"db.2\"",
                "path = \"billing/app/a\"",
            ],
        ),
        &["file = \"t\"\ncontent = \"{{ secret billing/secret/db | raw }}\""],
    );
    let mut agent = env.agent("", &outputs).unwrap();
    env.seal.seal().await;
    let t0 = Instant::now();
    let cut = agent.poll(t0).await;
    assert!(cut.transient);
    assert_eq!(cut.calls, 2);

    for share in &env.shares[..2] {
        env.seal.unseal(share, false).await.unwrap();
    }
    let retry = agent.poll(t0 + Duration::from_secs(2)).await;
    assert!(!retry.transient, "{retry:?}");
    assert_eq!(retry.calls, 1, "only `a`: the latest `db` takes the denial");
    env.destroy().await.unwrap();
}

/// A template without placeholders is a static file: written with the
/// set, never a read.
#[tokio::test]
async fn a_template_without_placeholders_reads_nothing() {
    let env = Env::new().await.unwrap();
    let out = env.out("app");
    let outputs = with_templates(
        output(&out, "", &[]),
        &["file = \"static.conf\"\ncontent = \"mode = fast\\n{{ \\\"{{\\\" }}x}}\\n\""],
    );
    let mut agent = env.agent("", &outputs).unwrap();
    let round = agent.poll(Instant::now()).await;
    assert_eq!((round.calls, round.written), (0, 1));
    assert_eq!(
        read(&out, "static.conf").as_deref(),
        Some("mode = fast\n{{x}}\n")
    );
    env.destroy().await.unwrap();
}

/// A required template holds the first set back until every input has a
/// value, and an input refused for good is what `once` fails on; one with
/// `required = false` lets the set go without it and arrives once its
/// inputs do. Never half rendered.
#[tokio::test]
async fn a_template_waits_for_every_input() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let out = env.out("app");
    let template = "file = \"app.env\"\ncontent = \"{{ secret billing/app/db | raw }}:{{ secret billing/app/later | raw }}\"";
    let mut agent = env
        .agent(
            "",
            &with_templates(
                output(&out, "", &["path = \"billing/app/db\""]),
                &[template],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.written, 0);
    assert!(read(&out, "db").is_none());
    assert_eq!(
        agent.refused_required(),
        [(
            SecretPath::parse("billing/app/later").unwrap(),
            Revoked::NotFound
        )]
    );

    let out = env.out("optional");
    let mut agent = env
        .agent(
            "",
            &with_templates(
                output(&out, "", &["path = \"billing/app/db\""]),
                &[&format!("{template}\nrequired = false")],
            ),
        )
        .unwrap();
    assert_eq!(agent.poll(t0).await.written, 1);
    assert_eq!(read(&out, "db").as_deref(), Some("d1"));
    assert!(read(&out, "app.env").is_none());
    assert!(agent.refused_required().is_empty());
    assert_eq!(agent.template_counts().removed, 1, "its input refused");
    env.put("billing/app/later", "l1").await.unwrap();
    // Backed off as any refused path: asked again an interval later.
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 1);
    assert_eq!(read(&out, "app.env").as_deref(), Some("d1:l1"));
    env.destroy().await.unwrap();
}

/// An input refused for good: with `on_revoked = "keep"` (the default) the
/// template's file stays as last rendered, with `remove` it goes.
#[tokio::test]
async fn a_refused_input_keeps_or_removes_the_template() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.grants.allow(AGENT, Action::Read, "billing/shared");
    env.put("billing/app/db", "d1").await.unwrap();
    env.put("billing/shared/key", "k1").await.unwrap();
    let out = env.out("app");
    let content =
        "content = \"{{ secret billing/app/db | raw }}/{{ secret billing/shared/key | raw }}\"";
    let outputs = with_templates(
        output(&out, "", &[]),
        &[
            &format!("file = \"kept\"\n{content}"),
            &format!("file = \"removed\"\non_revoked = \"remove\"\n{content}"),
        ],
    );
    let mut agent = env.agent("", &outputs).unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    assert_eq!(read(&out, "kept").as_deref(), Some("d1/k1"));
    assert_eq!(read(&out, "removed").as_deref(), Some("d1/k1"));

    env.grants.revoke(AGENT, Action::Read, "billing/shared");
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 1);
    assert_eq!(read(&out, "kept").as_deref(), Some("d1/k1"));
    assert!(read(&out, "removed").is_none());
    assert_eq!(
        agent.template_counts(),
        TemplateCounts {
            stale: 1,
            removed: 1,
            ..TemplateCounts::default()
        }
    );
    let status = status(&out).unwrap();
    assert_eq!(
        status["templates"][0]["inputs"][1]["refused"],
        "permission_denied"
    );
    assert_eq!(status["templates"][1]["rendered"], false);

    env.grants.allow(AGENT, Action::Read, "billing/shared");
    // The backoff first: one interval from the refusal.
    agent.poll(t0 + 2 * INTERVAL).await;
    assert_eq!(read(&out, "removed").as_deref(), Some("d1/k1"));
    env.destroy().await.unwrap();
}

/// A value a filter refuses (a newline for `line`) leaves that template
/// out, logged, and the rest of the set is written; a required one is
/// what `once` fails on. A new value renders it.
#[tokio::test]
async fn a_template_a_filter_refuses_is_left_out() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "two\nlines").await.unwrap();
    let out = env.out("app");
    let template = "file = \"app.env\"\ncontent = \"DB={{ secret billing/app/db | line }}\"";
    let mut agent = env
        .agent(
            "",
            &with_templates(
                output(&out, "", &["path = \"billing/app/db\""]),
                &[template],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    assert_eq!(agent.poll(t0).await.written, 0);
    assert_eq!(agent.unrendered_required(), ["app.env"]);
    assert!(agent.refused_required().is_empty());
    assert_eq!(
        agent.template_counts(),
        TemplateCounts {
            failed: 1,
            ..TemplateCounts::default()
        }
    );
    // `once` fails on it at once, never waiting out its time.
    let started = Instant::now();
    let error = ferritor_agent::run::once(&mut agent, Duration::from_secs(30))
        .await
        .unwrap_err();
    assert!(
        matches!(error, ferritor_agent::run::OnceError::Unrendered(ref files) if files == &["app.env"])
    );
    assert!(started.elapsed() < Duration::from_secs(5));

    let out = env.out("optional");
    let mut agent = env
        .agent(
            "",
            &with_templates(
                output(&out, "", &["path = \"billing/app/db\""]),
                &[&format!("{template}\nrequired = false")],
            ),
        )
        .unwrap();
    assert_eq!(agent.poll(t0).await.written, 1);
    assert_eq!(read(&out, "db").as_deref(), Some("two\nlines"));
    assert!(read(&out, "app.env").is_none());
    assert_eq!(
        agent.poll(t0 + INTERVAL).await.written,
        0,
        "rewritten for nothing"
    );
    assert_eq!(status(&out).unwrap()["templates"][0]["rendered"], false);
    // A reload changing nothing leaves it as it is: still left out, and
    // said so.
    let config = env
        .config(
            "",
            &with_templates(
                output(&out, "", &["path = \"billing/app/db\""]),
                &[&format!("{template}\nrequired = false")],
            ),
        )
        .unwrap();
    agent.reload(config, t0 + INTERVAL).unwrap();
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 0);
    assert_eq!(status(&out).unwrap()["templates"][0]["rendered"], false);
    assert_eq!(agent.secret_counts().current, 0);

    env.put("billing/app/db", "one line").await.unwrap();
    assert_eq!(agent.poll(t0 + 2 * INTERVAL).await.written, 1);
    assert_eq!(read(&out, "app.env").as_deref(), Some("DB=one line"));
    env.destroy().await.unwrap();
}

/// An edited template renders again at the reload's next round; a reload
/// that leaves it as it was writes nothing.
#[tokio::test]
async fn an_edited_template_renders_again() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let out = env.out("app");
    let outputs = |content: &str| {
        with_templates(
            output(&out, "", &[]),
            &[&format!("file = \"app.env\"\ncontent = \"{content}\"")],
        )
    };
    let mut agent = env
        .agent("", &outputs("A={{ secret billing/app/db | raw }}"))
        .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    assert_eq!(read(&out, "app.env").as_deref(), Some("A=d1"));

    agent
        .reload(
            env.config("", &outputs("A={{ secret billing/app/db | raw }}"))
                .unwrap(),
            t0,
        )
        .unwrap();
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 0);

    agent
        .reload(
            env.config("", &outputs("B={{ secret billing/app/db | json }}"))
                .unwrap(),
            t0,
        )
        .unwrap();
    assert_eq!(agent.poll(t0 + 2 * INTERVAL).await.written, 1);
    assert_eq!(read(&out, "app.env").as_deref(), Some("B=\"d1\""));
    env.destroy().await.unwrap();
}

/// `run` reloads when a template's `source` file changes, as it does for
/// the config file.
#[tokio::test]
async fn run_reloads_when_a_template_source_changes() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let out = env.out("app");
    let source = env.dir.join("app.env.tmpl");
    std::fs::write(&source, "A={{ secret billing/app/db | raw }}").unwrap();
    let path = env.dir.join("agent.toml");
    std::fs::write(
        &path,
        env.config_text(
            "interval_secs = 3600\nwatch = false",
            &with_templates(
                output(&out, "", &[]),
                &[&format!(
                    "file = \"app.env\"\nsource = \"{}\"",
                    source.display()
                )],
            ),
        ),
    )
    .unwrap();
    let reloading = Reloading::new(&path).every(Duration::from_millis(50));
    let mut agent = Agent::new(Config::load(&path).unwrap()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        ferritor_agent::run::run(&mut agent, Some(reloading), async {
            stopped.await.ok();
        })
        .await;
    });
    assert!(wait_for_file(&out.join("app.env")).await);
    assert_eq!(read(&out, "app.env").as_deref(), Some("A=d1"));

    std::fs::write(&source, "B={{ secret billing/app/db | raw }}").unwrap();
    let mut seen = None;
    for _ in 0..100 {
        seen = read(&out, "app.env");
        if seen.as_deref() == Some("B=d1") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        seen.as_deref(),
        Some("B=d1"),
        "the source's edit wasn't applied"
    );
    stop.send(()).ok();
    running.await.unwrap();
    env.destroy().await.unwrap();
}

/// `[exec]` with `vars`' `[[exec.env]]` bodies and `exec` settings `extra`.
fn exec_section(extra: &str, vars: &[&str]) -> String {
    let mut text = format!("[exec]\n{extra}\n");
    for var in vars {
        text.push_str("[[exec.env]]\n");
        text.push_str(var);
        text.push('\n');
    }
    text
}

/// A command that writes its `DB` and `URL` variables to `out` each time it
/// starts, then waits to be stopped.
fn writing_command(out: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "sh".into(),
        "-c".into(),
        "trap 'exit 0' TERM; printf '%s|%s' \"$DB\" \"$URL\" > \"$1.tmp\" && \
         mv \"$1.tmp\" \"$1\"; while :; do sleep 0.05; done"
            .into(),
        "sh".into(),
        out.into(),
    ]
}

/// Waits up to 5 s for `path` to hold `expected`.
async fn wait_for_contents(path: &Path, expected: &str) -> Option<String> {
    let mut seen = None;
    for _ in 0..100 {
        seen = std::fs::read_to_string(path).ok();
        if seen.as_deref() == Some(expected) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    seen
}

/// `exec` starts its command with the variables rendered, restarts it with
/// the new values when one changes (a watch stream hears of it), and on a
/// stop ends it and exits with its code.
#[tokio::test]
async fn exec_restarts_its_command_with_new_values() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "p@ss").await.unwrap();
    let config = env
        .config(
            "interval_secs = 3600",
            &exec_section(
                "grace_secs = 2",
                &[
                    "name = \"DB\"\nvalue = \"{{ secret billing/app/db | line }}\"",
                    "name = \"URL\"\nvalue = \"pg://app:{{ secret billing/app/db | url }}@db\"",
                ],
            ),
        )
        .unwrap();
    let settings = config.exec.clone().unwrap();
    let mut agent = Agent::new(config).unwrap();
    let out = env.dir.join("exec.out");
    let command = writing_command(&out);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        ferritor_agent::run::exec(
            &mut agent,
            &settings,
            &command,
            Duration::from_secs(10),
            false,
            None,
            async {
                stopped.await.ok();
                ferritor_agent::run::StopSignal::Term
            },
        )
        .await
    });
    assert_eq!(
        wait_for_contents(&out, "p@ss|pg://app:p%40ss@db")
            .await
            .as_deref(),
        Some("p@ss|pg://app:p%40ss@db")
    );

    env.put("billing/app/db", "n3w").await.unwrap();
    assert_eq!(
        wait_for_contents(&out, "n3w|pg://app:n3w@db")
            .await
            .as_deref(),
        Some("n3w|pg://app:n3w@db"),
        "not restarted with the new value"
    );
    stop.send(()).ok();
    assert_eq!(running.await.unwrap().unwrap(), 0);
    env.destroy().await.unwrap();
}

/// The command's own end is `exec`'s, with its code; `on_change = "exit"`
/// stops it at a change and exits with 75; a required variable refused
/// never starts it.
#[tokio::test]
async fn exec_ends_with_its_command() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let var = "name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\"";
    let run = |extra: &str, command: Vec<std::ffi::OsString>| {
        let config = env
            .config("interval_secs = 3600", &exec_section(extra, &[var]))
            .unwrap();
        let settings = config.exec.clone().unwrap();
        let mut agent = Agent::new(config).unwrap();
        tokio::spawn(async move {
            ferritor_agent::run::exec(
                &mut agent,
                &settings,
                &command,
                Duration::from_secs(10),
                false,
                None,
                std::future::pending(),
            )
            .await
        })
    };
    let code = run(
        "",
        vec![
            "sh".into(),
            "-c".into(),
            "[ \"$DB\" = d1 ] && exit 3".into(),
        ],
    );
    assert_eq!(code.await.unwrap().unwrap(), 3);

    let out = env.dir.join("exit.out");
    let exiting = run("on_change = \"exit\"", writing_command(&out));
    assert!(wait_for_file(&out).await);
    env.put("billing/app/db", "d2").await.unwrap();
    assert_eq!(
        exiting.await.unwrap().unwrap(),
        ferritor_agent::run::EXEC_CHANGED
    );

    env.grants.revoke(AGENT, Action::Read, "billing/app");
    let refused = run("", vec!["sh".into(), "-c".into(), "exit 0".into()]);
    let error = refused.await.unwrap().unwrap_err();
    assert!(error.to_string().contains("refused"), "{error}");
    env.destroy().await.unwrap();
}

/// A template whose removal didn't get written (the write failed) isn't
/// counted removed: its old file may still be there, so it's pending until
/// a write succeeds.
#[tokio::test]
async fn a_template_removed_by_a_failed_write_is_pending() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "v1").await.unwrap();
    let out = env.out("app");
    let mut agent = env
        .agent(
            "",
            &with_templates(
                output(&out, "", &[]),
                &["file = \"t\"\non_revoked = \"remove\"\ncontent = \"{{ secret billing/app/db | raw }}\""],
            ),
        )
        .unwrap();
    let t0 = Instant::now();
    agent.poll(t0).await;
    assert_eq!(agent.template_counts().current, 1);

    let data = out.join("..data");
    let generation = std::fs::read_link(&data).unwrap();
    std::fs::remove_file(&data).unwrap();
    std::fs::create_dir(&data).unwrap();
    env.grants.revoke(AGENT, Action::Read, "billing/app");
    assert_eq!(agent.poll(t0 + INTERVAL).await.written, 0);
    assert_eq!(
        agent.template_counts(),
        TemplateCounts {
            pending: 1,
            ..TemplateCounts::default()
        }
    );

    std::fs::remove_dir_all(&data).unwrap();
    std::os::unix::fs::symlink(&generation, &data).unwrap();
    assert_eq!(agent.poll(t0 + 2 * INTERVAL).await.written, 1);
    assert_eq!(agent.template_counts().removed, 1);
    assert!(read(&out, "t").is_none());
    env.destroy().await.unwrap();
}

/// A stop while `exec` still waits for its first values starts nothing; a
/// stop later ends the command's whole process group (a wrapper's
/// children too), never leaving one behind.
#[tokio::test]
async fn exec_stops_its_whole_command() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let var = "name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\"";

    // Unreachable: the first values never come.
    let marker = env.dir.join("never.started");
    let config = Config::parse(&format!(
        "server = \"http://127.0.0.1:1\"\n{}",
        exec_section("", &[var])
    ))
    .unwrap();
    let settings = config.exec.clone().unwrap();
    let mut agent = Agent::new(config).unwrap();
    let command: Vec<std::ffi::OsString> = vec![
        "sh".into(),
        "-c".into(),
        "touch \"$1\"".into(),
        "sh".into(),
        marker.clone().into(),
    ];
    let started = Instant::now();
    let code = ferritor_agent::run::exec(
        &mut agent,
        &settings,
        &command,
        Duration::from_secs(60),
        false,
        None,
        async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            ferritor_agent::run::StopSignal::Term
        },
    )
    .await
    .unwrap();
    assert_eq!(code, 0);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!marker.exists(), "the command started after the stop");

    // A wrapper and its child: both end at the stop.
    let config = env
        .config(
            "interval_secs = 3600",
            &exec_section("grace_secs = 5", &[var]),
        )
        .unwrap();
    let settings = config.exec.clone().unwrap();
    let mut agent = Agent::new(config).unwrap();
    let pid_file = env.dir.join("child.pid");
    let command: Vec<std::ffi::OsString> = vec![
        "sh".into(),
        "-c".into(),
        "sleep 60 & echo $! > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; wait".into(),
        "sh".into(),
        pid_file.clone().into(),
    ];
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        ferritor_agent::run::exec(
            &mut agent,
            &settings,
            &command,
            Duration::from_secs(10),
            false,
            None,
            async {
                stopped.await.ok();
                ferritor_agent::run::StopSignal::Term
            },
        )
        .await
    });
    assert!(wait_for_file(&pid_file).await);
    let pid: i32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    stop.send(()).ok();
    running.await.unwrap().unwrap();
    let alive = std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .unwrap()
        .success();
    assert!(!alive, "the wrapper's child {pid} outlived the stop");
    env.destroy().await.unwrap();
}

/// A reload can't add or remove `[exec]` (refused, nothing applied); one
/// changing only how its command is run applies the rest.
#[tokio::test]
async fn a_reload_never_adds_or_removes_exec() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let out = env.out("app");
    let files = output(&out, "", &["path = \"billing/app/db\""]);
    let var = "name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\"";
    let with_exec = |extra: &str| format!("{files}{}", exec_section(extra, &[var]));
    let t0 = Instant::now();

    let mut plain = env.agent("", &files).unwrap();
    assert!(
        plain
            .reload(env.config("", &with_exec("")).unwrap(), t0)
            .unwrap_err()
            .to_string()
            .contains("[exec] added")
    );
    let mut execs = env.agent("", &with_exec("")).unwrap();
    assert!(
        execs
            .reload(env.config("", &files).unwrap(), t0)
            .unwrap_err()
            .to_string()
            .contains("[exec] removed")
    );
    execs
        .reload(
            env.config("", &with_exec("on_change = \"none\"")).unwrap(),
            t0,
        )
        .unwrap();
    env.destroy().await.unwrap();
}

/// A new version with the same bytes changes no variable: the command isn't
/// restarted (each start appends a line); a new value restarts it.
#[tokio::test]
async fn exec_restarts_only_for_a_new_value() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let config = env
        .config(
            "interval_secs = 3600",
            &exec_section(
                "",
                &["name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\""],
            ),
        )
        .unwrap();
    let settings = config.exec.clone().unwrap();
    let mut agent = Agent::new(config).unwrap();
    let starts = env.dir.join("starts");
    let command: Vec<std::ffi::OsString> = vec![
        "sh".into(),
        "-c".into(),
        "trap 'exit 0' TERM; echo \"$DB\" >> \"$1\"; while :; do sleep 0.05; done".into(),
        "sh".into(),
        starts.clone().into(),
    ];
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        ferritor_agent::run::exec(
            &mut agent,
            &settings,
            &command,
            Duration::from_secs(10),
            false,
            None,
            async {
                stopped.await.ok();
                ferritor_agent::run::StopSignal::Term
            },
        )
        .await
    });
    assert_eq!(
        wait_for_contents(&starts, "d1\n").await.as_deref(),
        Some("d1\n")
    );
    let reads = env.decisions("read").len();
    env.put("billing/app/db", "d1").await.unwrap();
    // Until the agent has read the new version (the watch tells it), and
    // then a while for what it would do with it.
    for _ in 0..100 {
        if env.decisions("read").len() > reads {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        env.decisions("read").len() > reads,
        "the new version wasn't read"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        std::fs::read_to_string(&starts).unwrap(),
        "d1\n",
        "restarted for the same value"
    );
    env.put("billing/app/db", "d2").await.unwrap();
    assert_eq!(
        wait_for_contents(&starts, "d1\nd2\n").await.as_deref(),
        Some("d1\nd2\n")
    );
    stop.send(()).ok();
    running.await.unwrap().unwrap();
    env.destroy().await.unwrap();
}

/// A command that ends by itself leaves nothing of its group running; a
/// SIGINT to the agent reaches the command as SIGINT.
#[tokio::test]
async fn exec_ends_its_group_and_passes_sigint_on() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let var = "name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\"";
    let exec = |command: Vec<std::ffi::OsString>, signal| {
        let config = env
            .config(
                "interval_secs = 3600",
                &exec_section("grace_secs = 5", &[var]),
            )
            .unwrap();
        let settings = config.exec.clone().unwrap();
        let mut agent = Agent::new(config).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let running = tokio::spawn(async move {
            ferritor_agent::run::exec(
                &mut agent,
                &settings,
                &command,
                Duration::from_secs(10),
                false,
                None,
                async move {
                    stopped.await.ok();
                    signal
                },
            )
            .await
        });
        (stop, running)
    };

    let pid_file = env.dir.join("left.pid");
    let (_stop, running) = exec(
        vec![
            "sh".into(),
            "-c".into(),
            "sleep 60 & echo $! > \"$1\"; exit 0".into(),
            "sh".into(),
            pid_file.clone().into(),
        ],
        ferritor_agent::run::StopSignal::Term,
    );
    assert_eq!(running.await.unwrap().unwrap(), 0);
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    let alive = std::process::Command::new("kill")
        .args(["-0", pid.trim()])
        .status()
        .unwrap()
        .success();
    assert!(!alive, "the command's {} outlived it", pid.trim());

    let got = env.dir.join("got");
    let (stop, running) = exec(
        vec![
            "sh".into(),
            "-c".into(),
            "trap 'echo int > \"$1\"; exit 0' INT; trap 'echo term > \"$1\"; exit 0' TERM; \
             touch \"$1.ready\"; while :; do sleep 0.05; done"
                .into(),
            "sh".into(),
            got.clone().into(),
        ],
        ferritor_agent::run::StopSignal::Int,
    );
    assert!(wait_for_file(&env.dir.join("got.ready")).await);
    stop.send(()).ok();
    running.await.unwrap().unwrap();
    assert_eq!(std::fs::read_to_string(&got).unwrap(), "int\n");
    env.destroy().await.unwrap();
}

/// A value too long for the kernel to pass on never stops a working
/// command for a start that would fail: it keeps the values it has; at the
/// first start, `exec` fails saying which variable.
#[tokio::test]
async fn exec_never_stops_its_command_for_a_value_too_long() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let config_for = || {
        let config = env
            .config(
                "interval_secs = 3600",
                &exec_section(
                    "",
                    &["name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\""],
                ),
            )
            .unwrap();
        let settings = config.exec.clone().unwrap();
        (Agent::new(config).unwrap(), settings)
    };
    let (mut agent, settings) = config_for();
    let starts = env.dir.join("starts");
    let command: Vec<std::ffi::OsString> = vec![
        "sh".into(),
        "-c".into(),
        "trap 'exit 0' TERM; echo start >> \"$1\"; while :; do sleep 0.05; done".into(),
        "sh".into(),
        starts.clone().into(),
    ];
    let first_command = command.clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        ferritor_agent::run::exec(
            &mut agent,
            &settings,
            &first_command,
            Duration::from_secs(10),
            false,
            None,
            async {
                stopped.await.ok();
                ferritor_agent::run::StopSignal::Term
            },
        )
        .await
    });
    assert!(wait_for_file(&starts).await);
    let reads = env.decisions("read").len();
    let long = "x".repeat(ferritor_agent::run::MAX_VARIABLE_LEN);
    env.put("billing/app/db", &long).await.unwrap();
    for _ in 0..100 {
        if env.decisions("read").len() > reads {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        env.decisions("read").len() > reads,
        "the long value wasn't read"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(std::fs::read_to_string(&starts).unwrap(), "start\n");
    assert!(!running.is_finished(), "the command was stopped");
    stop.send(()).ok();
    assert_eq!(running.await.unwrap().unwrap(), 0);

    let (mut agent, settings) = config_for();
    let error = ferritor_agent::run::exec(
        &mut agent,
        &settings,
        &command,
        Duration::from_secs(10),
        false,
        None,
        std::future::pending(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("DB is longer"), "{error}");
    env.destroy().await.unwrap();
}

/// `exec` running in a task of its own.
type ExecTask = tokio::task::JoinHandle<Result<i32, ferritor_agent::run::ExecError>>;

/// Starts `exec` with `config` and `command`, stopped with `signal` when
/// the returned sender is used (or dropped).
fn spawn_exec(
    config: Config,
    command: Vec<std::ffi::OsString>,
    reloading: Option<Reloading>,
    signal: ferritor_agent::run::StopSignal,
) -> TestResult<(tokio::sync::oneshot::Sender<()>, ExecTask)> {
    let settings = config.exec.clone().ok_or("no [exec]")?;
    let mut agent = Agent::new(config)?;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        ferritor_agent::run::exec(
            &mut agent,
            &settings,
            &command,
            Duration::from_secs(10),
            false,
            reloading,
            async move {
                stopped.await.ok();
                signal
            },
        )
        .await
    });
    Ok((stop, running))
}

/// Waits up to 5 s for the agent to have read once more than `reads`.
async fn wait_for_a_read(env: &Env, reads: usize) {
    for _ in 0..100 {
        if env.decisions("read").len() > reads {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the new version wasn't read");
}

/// A command that appends its `DB` to `starts` each time it starts; at
/// SIGTERM it notes `stopping` and takes a second to go, at SIGINT it notes
/// `int` and goes at once.
fn slow_to_stop(starts: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "sh".into(),
        "-c".into(),
        "trap 'echo stopping >> \"$1.stops\"; sleep 1; exit 0' TERM; \
         trap 'echo int >> \"$1.stops\"; exit 0' INT; \
         echo \"$DB\" >> \"$1\"; while :; do sleep 0.05; done"
            .into(),
        "sh".into(),
        starts.into(),
    ]
}

/// A reload that only reorders `[[exec.env]]` changes no variable: a new
/// version with the same bytes after it doesn't restart the command.
#[tokio::test]
async fn exec_compares_its_variables_by_name() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let db = "name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\"";
    let url = "name = \"URL\"\nvalue = \"u-{{ secret billing/app/db | raw }}\"";
    let path = env.dir.join("agent.toml");
    let write = |vars: &[&str]| {
        std::fs::write(
            &path,
            env.config_text("interval_secs = 3600", &exec_section("", vars)),
        )
        .unwrap();
    };
    write(&[db, url]);
    let reloading = Reloading::new(&path).every(Duration::from_millis(50));
    let starts = env.dir.join("starts");
    let command = vec![
        "sh".into(),
        "-c".into(),
        "trap 'exit 0' TERM INT; echo \"$DB\" >> \"$1\"; while :; do sleep 0.05; done".into(),
        "sh".into(),
        starts.clone().into(),
    ];
    let (stop, running) = spawn_exec(
        Config::load(&path).unwrap(),
        command,
        Some(reloading),
        ferritor_agent::run::StopSignal::Int,
    )
    .unwrap();
    assert_eq!(
        wait_for_contents(&starts, "d1\n").await.as_deref(),
        Some("d1\n")
    );
    write(&[url, db]);
    // The reload is looked for every 50 ms.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let reads = env.decisions("read").len();
    env.put("billing/app/db", "d1").await.unwrap();
    wait_for_a_read(&env, reads).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        std::fs::read_to_string(&starts).unwrap(),
        "d1\n",
        "restarted for the same variables in another order"
    );
    stop.send(()).ok();
    running.await.unwrap().unwrap();
    env.destroy().await.unwrap();
}

/// A stop while a restart waits for the command to go is passed on to it
/// (SIGINT as SIGINT), and no new generation starts.
#[tokio::test]
async fn exec_passes_a_stop_on_during_a_restart() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let config = env
        .config(
            "interval_secs = 3600",
            &exec_section(
                "grace_secs = 30",
                &["name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\""],
            ),
        )
        .unwrap();
    let starts = env.dir.join("starts");
    let command = vec![
        "sh".into(),
        "-c".into(),
        "trap 'echo term >> \"$1.stops\"' TERM; \
         trap 'echo int >> \"$1.stops\"; exit 0' INT; \
         echo \"$DB\" >> \"$1\"; while :; do sleep 0.05; done"
            .into(),
        "sh".into(),
        starts.clone().into(),
    ];
    let (stop, running) =
        spawn_exec(config, command, None, ferritor_agent::run::StopSignal::Int).unwrap();
    assert_eq!(
        wait_for_contents(&starts, "d1\n").await.as_deref(),
        Some("d1\n")
    );
    let stops = env.dir.join("starts.stops");
    env.put("billing/app/db", "d2").await.unwrap();
    assert_eq!(
        wait_for_contents(&stops, "term\n").await.as_deref(),
        Some("term\n"),
        "the restart didn't begin"
    );
    let asked = Instant::now();
    stop.send(()).ok();
    assert_eq!(running.await.unwrap().unwrap(), 0);
    assert!(
        asked.elapsed() < Duration::from_secs(10),
        "waited for the grace instead of passing SIGINT on"
    );
    assert_eq!(std::fs::read_to_string(&stops).unwrap(), "term\nint\n");
    assert_eq!(std::fs::read_to_string(&starts).unwrap(), "d1\n");
    env.destroy().await.unwrap();
}

/// Values that can't be passed on, coming while a restart for good ones
/// waits for the command to go, don't leave it stopped: it starts with the
/// good ones.
#[tokio::test]
async fn exec_restarts_with_the_values_it_checked() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let config = env
        .config(
            "interval_secs = 3600",
            &exec_section(
                "grace_secs = 30",
                &["name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\""],
            ),
        )
        .unwrap();
    let starts = env.dir.join("starts");
    let (stop, running) = spawn_exec(
        config,
        slow_to_stop(&starts),
        None,
        ferritor_agent::run::StopSignal::Int,
    )
    .unwrap();
    assert_eq!(
        wait_for_contents(&starts, "d1\n").await.as_deref(),
        Some("d1\n")
    );
    let stops = env.dir.join("starts.stops");
    env.put("billing/app/db", "d2").await.unwrap();
    assert_eq!(
        wait_for_contents(&stops, "stopping\n").await.as_deref(),
        Some("stopping\n"),
        "the restart didn't begin"
    );
    env.put(
        "billing/app/db",
        &"x".repeat(ferritor_agent::run::MAX_VARIABLE_LEN),
    )
    .await
    .unwrap();
    assert_eq!(
        wait_for_contents(&starts, "d1\nd2\n").await.as_deref(),
        Some("d1\nd2\n"),
        "not started again with the values checked"
    );
    assert!(!running.is_finished(), "exec ended");
    stop.send(()).ok();
    running.await.unwrap().unwrap();
    env.destroy().await.unwrap();
}

/// A template that would render longer than `MAX_RENDERED_LEN` is left out
/// like a value its filter refuses, before anything is reserved; the rest
/// of its set is written.
#[tokio::test]
async fn a_template_too_long_to_render_is_left_out() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    let value = "x".repeat(1 << 20);
    env.put("billing/app/db", &value).await.unwrap();
    let out = env.out("app");
    let times = ferritor_agent::agent::MAX_RENDERED_LEN / value.len() + 1;
    let mut agent = env
        .agent(
            "",
            &with_templates(
                output(&out, "", &["path = \"billing/app/db\""]),
                &[
                    &format!(
                        "file = \"long\"\nrequired = false\ncontent = \"{}\"",
                        "{{ secret billing/app/db | raw }}".repeat(times)
                    ),
                    "file = \"short\"\ncontent = \"{{ secret billing/app/db | raw }}\"",
                ],
            ),
        )
        .unwrap();
    assert_eq!(agent.poll(Instant::now()).await.written, 1);
    assert!(read(&out, "long").is_none());
    assert_eq!(read(&out, "short").map(|s| s.len()), Some(value.len()));
    assert_eq!(agent.template_counts().failed, 1);
    env.destroy().await.unwrap();
}

/// With stdin a terminal the command shares the agent's process group, so
/// a restart couldn't wait for what it started: `on_change = "restart"` is
/// refused before anything is read; `exit` and `none` aren't.
#[tokio::test]
async fn exec_refuses_a_restart_on_a_terminal() {
    let var = "name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\"";
    for (on_change, refused) in [("restart", true), ("exit", false), ("none", false)] {
        // Unreachable: past the check, `exec` waits for values that never come.
        let config = Config::parse(&format!(
            "server = \"http://127.0.0.1:1\"\n{}",
            exec_section(&format!("on_change = \"{on_change}\""), &[var])
        ))
        .unwrap();
        let settings = config.exec.clone().unwrap();
        let mut agent = Agent::new(config).unwrap();
        let result = ferritor_agent::run::exec(
            &mut agent,
            &settings,
            &["true".into()],
            Duration::from_secs(60),
            true,
            None,
            async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                ferritor_agent::run::StopSignal::Term
            },
        )
        .await;
        assert_eq!(
            matches!(
                result,
                Err(ferritor_agent::run::ExecError::InteractiveRestart)
            ),
            refused,
            "{on_change}: {result:?}"
        );
    }
}

/// A stop while a restart waits for what the command left in its group (a
/// wrapper gone, its child not) reaches that child too, and nothing new
/// starts.
#[tokio::test]
async fn exec_passes_a_stop_on_to_what_the_command_left() {
    let env = Env::new().await.unwrap();
    env.grants.allow(AGENT, Action::Read, "billing/app");
    env.put("billing/app/db", "d1").await.unwrap();
    let config = env
        .config(
            "interval_secs = 3600",
            &exec_section(
                "grace_secs = 30",
                &["name = \"DB\"\nvalue = \"{{ secret billing/app/db | raw }}\""],
            ),
        )
        .unwrap();
    let starts = env.dir.join("starts");
    // The child ignores SIGTERM, notes SIGINT and goes (a background job
    // starts with SIGINT ignored: `env` gives it back its default).
    let command = vec![
        "sh".into(),
        "-c".into(),
        "echo \"$DB\" >> \"$1\"; \
         env --default-signal=INT sh -c 'trap \"\" TERM; \
           trap \"echo int >> \\\"$1.stops\\\"; exit 0\" INT; \
           touch \"$1.child\"; while :; do sleep 0.05; done' sh \"$1\" & \
         trap 'exit 0' TERM; while :; do sleep 0.05; done"
            .into(),
        "sh".into(),
        starts.clone().into(),
    ];
    let (stop, running) =
        spawn_exec(config, command, None, ferritor_agent::run::StopSignal::Int).unwrap();
    assert!(wait_for_file(&env.dir.join("starts.child")).await);
    env.put("billing/app/db", "d2").await.unwrap();
    // The wrapper goes at once; give the agent a moment to be waiting for
    // the child.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let asked = Instant::now();
    stop.send(()).ok();
    running.await.unwrap().unwrap();
    assert!(
        asked.elapsed() < Duration::from_secs(10),
        "waited for the grace instead of passing SIGINT on"
    );
    assert_eq!(
        std::fs::read_to_string(env.dir.join("starts.stops")).unwrap(),
        "int\n"
    );
    assert_eq!(std::fs::read_to_string(&starts).unwrap(), "d1\n");
    env.destroy().await.unwrap();
}
