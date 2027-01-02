//! The server binary's settings while it runs: a reload goes in whole or
//! not at all, and `--check-config` says what a start would refuse.

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::EncodePrivateKey as _;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ferritor_testkit::pki::Ca;
use ferritor_testkit::{TestDatabase, TestResult};
use jiff::{Timestamp, ToSpan};

/// A directory the server runs in: its settings file, certificates and
/// audit log. Removed when dropped, the server with it.
struct Home {
    dir: PathBuf,
    running: Option<Child>,
}

impl Drop for Home {
    fn drop(&mut self) {
        if let Some(mut server) = self.running.take() {
            server.kill().ok();
            server.wait().ok();
        }
        fs::remove_dir_all(&self.dir).ok();
    }
}

impl Home {
    /// Secured mode's files for a server under `ca`.
    fn new(name: &str, ca: &Ca) -> TestResult<Self> {
        let dir = std::env::temp_dir().join(format!("ferritor-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir)?;
        let home = Self { dir, running: None };
        let server = ca.server()?;
        home.write("server.pem", &server.cert)?;
        home.write("server-key.pem", &server.key)?;
        home.write("ca.pem", &ca.cert)?;
        let audit_key = SigningKey::from_bytes(&[9; 32]).to_pkcs8_pem(LineEnding::LF)?;
        home.write("audit-key.pem", &audit_key)?;
        Ok(home)
    }

    fn write(&self, name: &str, text: &str) -> TestResult<()> {
        Ok(fs::write(self.dir.join(name), text)?)
    }

    /// The server binary in this directory, its environment none of ours.
    fn server(&self) -> Command {
        let mut server = Command::new(env!("CARGO_BIN_EXE_ferritor-server"));
        server
            .current_dir(&self.dir)
            .env_clear()
            .env(
                "FERRITOR_KEYS_DATABASE_URL",
                "postgres://nobody@localhost/k",
            )
            .env(
                "FERRITOR_DATA_DATABASE_URL",
                "postgres://nobody@localhost/d",
            )
            .stdin(Stdio::null());
        server
    }

    fn check(&self) -> TestResult<Output> {
        Ok(self.server().arg("--check-config").output()?)
    }

    /// The audit log's `event` entries so far with this `result`.
    fn audited(&self, event: &str, result: &str) -> Vec<serde_json::Value> {
        fs::read_to_string(self.dir.join("audit.log"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|entry| entry["event"] == event && entry["result"] == result)
            .collect()
    }

    /// Waits for an `event` with this `result` whose entry has `says`.
    async fn wait_for(
        &self,
        event: &str,
        result: &str,
        says: &str,
    ) -> TestResult<serde_json::Value> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let found = self
                .audited(event, result)
                .into_iter()
                .find(|entry| entry.to_string().contains(says));
            if let Some(entry) = found {
                return Ok(entry);
            }
            if Instant::now() > deadline {
                let log = fs::read_to_string(self.dir.join("stderr")).unwrap_or_default();
                return Err(format!("no {event} {result} with {says:?}:\n{log}").into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// SIGHUP: a reload now, rather than at the next look (5 s at most).
    fn hang_up(&self) -> TestResult<()> {
        let server = self.running.as_ref().ok_or("not running")?;
        let pid = rustix::process::Pid::from_child(server);
        Ok(rustix::process::kill_process(
            pid,
            rustix::process::Signal::HUP,
        )?)
    }
}

fn free_port() -> TestResult<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// Secured settings: `alice`'s grants, and `more` on top.
fn settings(port: u16, actions: &str, more: &str) -> String {
    format!(
        "listen_addr = \"127.0.0.1:{port}\"\naudit_file = \"audit.log\"\n\
         audit_signing_key = \"audit-key.pem\"\n\
         [tls]\ncert = \"server.pem\"\nkey = \"server-key.pem\"\nclient_ca = \"ca.pem\"\n\
         crl = \"ca.crl\"\n\
         [[policy]]\nidentity = \"ops/alice\"\nactions = [{actions}]\n{more}\n"
    )
}

/// The URL of `database`, on the server the `var` one names.
fn url_of(var: &str, database: &TestDatabase) -> TestResult<String> {
    let base = std::env::var(var)?;
    let (server, _) = base.rsplit_once('/').ok_or("no database in the URL")?;
    Ok(format!("{server}/{}", database.name()))
}

/// Anything wrong, in the settings or in a file they name, and nothing of
/// the reload goes in, a good `[[policy]]` beside it included; once it's
/// fixed, all of it does, with no signal. The server serves on throughout.
#[tokio::test]
async fn a_reload_goes_in_whole_or_not_at_all() {
    let keys = TestDatabase::new(
        "KEYS_DATABASE_URL",
        "ferritor_server_test",
        &ferritor_keystore::MIGRATOR,
    )
    .await
    .unwrap();
    let data = TestDatabase::new(
        "DATA_DATABASE_URL",
        "ferritor_server_test",
        &ferritor_datastore::MIGRATOR,
    )
    .await
    .unwrap();
    let ca = Ca::new().unwrap();
    let mut home = Home::new("reload", &ca).unwrap();
    let tomorrow = Timestamp::now() + 24.hours();
    home.write("ca.crl", &ca.crl(&[], tomorrow).unwrap())
        .unwrap();
    let port = free_port().unwrap();
    home.write("ferritor.toml", &settings(port, "\"status\"", ""))
        .unwrap();
    let server = home
        .server()
        .env(
            "FERRITOR_KEYS_DATABASE_URL",
            url_of("KEYS_DATABASE_URL", &keys).unwrap(),
        )
        .env(
            "FERRITOR_DATA_DATABASE_URL",
            url_of("DATA_DATABASE_URL", &data).unwrap(),
        )
        .stderr(fs::File::create(home.dir.join("stderr")).unwrap())
        .spawn()
        .unwrap();
    home.running = Some(server);
    // Not before it watches its files: it serves right after.
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "the server never served");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // A typo in [quota], beside a [[policy]] and CRLs that are fine.
    let alice = ca.client("ops/alice").unwrap();
    home.write("ca.crl", &ca.crl(&[&alice], tomorrow).unwrap())
        .unwrap();
    let typo = settings(port, "\"seal\"", "[quota]\nmax_path = 1");
    home.write("ferritor.toml", &typo).unwrap();
    home.hang_up().unwrap();
    for event in ["policy_reload", "certificate_reload", "revocation_reload"] {
        home.wait_for(event, "failed", "max_path").await.unwrap();
    }

    // The typo fixed, a file it names broken: still nothing.
    let key = fs::read_to_string(home.dir.join("server-key.pem")).unwrap();
    home.write("server-key.pem", &alice.key).unwrap();
    let fixed = settings(port, "\"seal\"", "[quota]\nmax_paths_per_namespace = 1");
    home.write("ferritor.toml", &fixed).unwrap();
    home.hang_up().unwrap();
    home.wait_for("certificate_reload", "failed", "KeyMismatch")
        .await
        .unwrap();
    assert!(home.audited("policy_reload", "succeeded").is_empty());
    assert!(home.audited("revocation_reload", "succeeded").is_empty());

    // That file fixed too, nothing else touched and no signal: all of it
    // goes in.
    home.write("server-key.pem", &key).unwrap();
    home.wait_for("policy_reload", "succeeded", "fingerprint")
        .await
        .unwrap();
    let crls = home
        .wait_for("revocation_reload", "succeeded", "revoked")
        .await
        .unwrap();
    assert_eq!(crls["crls"][0]["revoked"], 1);

    // A settings file that can't be read: never the environment alone.
    let toml = home.dir.join("ferritor.toml");
    fs::set_permissions(&toml, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&toml).is_err() {
        home.hang_up().unwrap();
        home.wait_for("policy_reload", "failed", "can't be read")
            .await
            .unwrap();
    }

    let server = home.running.as_mut().unwrap();
    assert!(server.try_wait().unwrap().is_none(), "still serving");
    drop(home);
    keys.destroy().await.unwrap();
    data.destroy().await.unwrap();
}

/// `--check-config` reaches no database (none is there), and names every
/// mistake in the files at once.
#[test]
fn check_config_says_what_a_start_would_refuse() {
    let ca = Ca::new().unwrap();
    let home = Home::new("check-config", &ca).unwrap();
    let tomorrow = Timestamp::now() + 24.hours();
    home.write("ca.crl", &ca.crl(&[], tomorrow).unwrap())
        .unwrap();
    home.write("ferritor.toml", &settings(7070, "\"status\"", ""))
        .unwrap();
    let text = |out: &[u8]| String::from_utf8_lossy(out).into_owned();

    let valid = home.check().unwrap();
    assert!(valid.status.success(), "{}", text(&valid.stderr));
    assert_eq!(text(&valid.stdout), "ferritor.toml is valid\n");
    assert!(!Path::new(&home.dir.join("audit.log")).exists());

    home.write("ferritor.toml", &settings(7070, "\"stauts\"", ""))
        .unwrap();
    let typo = home.check().unwrap();
    assert_eq!(typo.status.code(), Some(1));
    assert!(typo.stdout.is_empty());
    assert!(
        text(&typo.stderr).contains("stauts"),
        "{}",
        text(&typo.stderr)
    );

    // Two files at once: a CRL that isn't one, an issuer's keys missing.
    home.write("ca.crl", "not a CRL").unwrap();
    let identity = "[identity]\nlisten_addr = \"127.0.0.1:7071\"\n\
                    [[identity.issuer]]\nname = \"k8s\"\nissuer = \"https://k8s.example\"\n\
                    audience = \"ferritor\"\njwks_file = \"jwks.json\"\n\
                    [[identity.issuer.map]]\nidentity = \"k8s/{sub}\"\n";
    home.write("ferritor.toml", &settings(7070, "\"status\"", identity))
        .unwrap();
    let files = home.check().unwrap();
    assert_eq!(files.status.code(), Some(1));
    let stderr = text(&files.stderr);
    assert!(
        stderr.contains("CRL") && stderr.contains("jwks.json"),
        "{stderr}"
    );

    // What only a start uses: the collectors' certificates (here a client
    // certificate that is none), the exporter's variables.
    home.write("ca.crl", &ca.crl(&[], tomorrow).unwrap())
        .unwrap();
    home.write("not-a-cert.pem", "not a certificate").unwrap();
    let client = "cert = \"not-a-cert.pem\"\nkey = \"not-a-cert.pem\"";
    let outputs = format!(
        "[audit_otlp]\nendpoint = \"https://127.0.0.1:4317\"\n{client}\n\
         [audit_syslog]\nendpoint = \"tls://127.0.0.1:6514\"\n{client}\n\
         [metrics]\nexporter = \"otlp\"\n"
    );
    home.write("ferritor.toml", &settings(7070, "\"status\"", &outputs))
        .unwrap();
    let starts = home.check().unwrap();
    assert_eq!(starts.status.code(), Some(1));
    let stderr = text(&starts.stderr);
    for wrong in ["audit_otlp", "audit_syslog", "OTEL_EXPORTER_OTLP_ENDPOINT"] {
        assert!(stderr.contains(wrong), "{wrong}: {stderr}");
    }

    // An audit log that can't be there, looked at but never opened.
    for (path, says) in [(".", "is a directory"), ("gone/audit.log", "gone is no")] {
        let toml = settings(7070, "\"status\"", "").replace(
            "audit_file = \"audit.log\"",
            &format!("audit_file = \"{path}\""),
        );
        home.write("ferritor.toml", &toml).unwrap();
        let file = home.check().unwrap();
        assert_eq!(file.status.code(), Some(1));
        let stderr = text(&file.stderr);
        assert!(stderr.contains(says), "{path}: {stderr}");
    }

    // A database URL that isn't one is named, never shown.
    home.write("ferritor.toml", &settings(7070, "\"status\"", ""))
        .unwrap();
    let url = home
        .server()
        .env(
            "FERRITOR_KEYS_DATABASE_URL",
            "postgres://k:hunter2@host:port/k",
        )
        .arg("--check-config")
        .output()
        .unwrap();
    assert_eq!(url.status.code(), Some(1));
    let stderr = text(&url.stderr);
    assert!(
        stderr.contains("keys_database_url") && stderr.contains("ferritor.toml"),
        "{stderr}"
    );
    assert!(!stderr.contains("hunter2"), "{stderr}");
}
