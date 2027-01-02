//! Dynamic credentials end to end, on real databases: the target is one of
//! its own, set up as the docs say (`ferritor_testkit::target`), and ferritor's
//! role on it isn't a superuser.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use ferritor_core::crypto::ShareParams;
use ferritor_core::labels::Labels;
use ferritor_core::path::SecretPath;
use ferritor_datastore::{Datastore, TargetAddress};
use ferritor_keystore::Keystore;
use ferritor_server::audit::{AuditLog, Gate};
use ferritor_server::authz::{self, Action, AllowAll, Authorizer, Caller, Denied};
use ferritor_server::dynamic::postgres;
use ferritor_server::dynamic::{
    Definitions, Dynamic, DynamicError, DynamicSettings, Issued, Revoked, Revoker, Roles,
};
use ferritor_server::namespaces::Namespaces;
use ferritor_server::policy::{Policy, Rule};
use ferritor_server::seal::Seal;
use ferritor_server::secrets::{Secrets, SecretsError};
use ferritor_testkit::target::Target;
use ferritor_testkit::{Captured, TestDatabase, TestResult};
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Connection as _};

const ANON: Caller = Caller::Unauthenticated;
const ROLE: &str = "app/db/Web-1";
const ADMIN_SECRET: &str = "app/orders-admin";

struct Env {
    keys: TestDatabase,
    data: TestDatabase,
    target: Target,
    seal: Arc<Seal>,
    audit: Captured,
    secrets: Arc<Secrets>,
    roles: Arc<Roles>,
    dynamic: Arc<Dynamic>,
    shares: Vec<Vec<u8>>,
}

fn definitions(toml: &str) -> TestResult<Definitions> {
    Ok(Definitions::new(&toml::from_str::<DynamicSettings>(toml)?)?)
}

fn who(name: &str) -> TestResult<Caller> {
    Ok(Caller::Identity(SecretPath::parse(name)?))
}

impl Env {
    /// Unsealed, the target's password stored, one role at [`ROLE`].
    async fn new(authz: Arc<dyn Authorizer>, more: &str) -> TestResult<Self> {
        let (keys, data, target) = tokio::try_join!(
            TestDatabase::new(
                "KEYS_DATABASE_URL",
                "ferritor_server_test",
                &ferritor_keystore::MIGRATOR,
            ),
            TestDatabase::new(
                "DATA_DATABASE_URL",
                "ferritor_server_test",
                &ferritor_datastore::MIGRATOR,
            ),
            Target::new(),
        )?;
        let store = Datastore::new(data.pool().clone());
        let seal = Arc::new(Seal::new(Keystore::new(keys.pool().clone())));
        let shares: Vec<Vec<u8>> = seal
            .init(ShareParams::new(3, 2)?)
            .await?
            .iter()
            .map(|s| s.to_bytes().to_vec())
            .collect();
        let audit = Captured::default();
        let gate = Arc::new(Gate::new(
            authz,
            AuditLog::new(audit.clone(), Duration::from_secs(5))?,
        ));
        let secrets = Arc::new(Secrets::new(
            Arc::clone(&seal),
            store.clone(),
            Arc::clone(&gate),
        ));
        let roles = Arc::new(Roles::new(definitions(&target.settings(
            ADMIN_SECRET,
            ROLE,
            more,
        ))?));
        let dynamic = Arc::new(Dynamic::new(
            Arc::clone(&secrets),
            store.clone(),
            gate,
            Arc::clone(&roles),
        )?);
        let env = Self {
            keys,
            data,
            target,
            seal,
            audit,
            secrets,
            roles,
            dynamic,
            shares,
        };
        env.unseal().await?;
        Namespaces::new(Arc::clone(&env.seal), store)
            .create("app", &Labels::new())
            .await?;
        // Stored past the policy under test, by a gate of its own.
        Secrets::new(
            Arc::clone(&env.seal),
            Datastore::new(env.data.pool().clone()),
            Arc::new(Gate::new(
                Arc::new(AllowAll),
                AuditLog::new(std::io::sink(), Duration::from_secs(5))?,
            )),
        )
        .put(&ANON, ADMIN_SECRET, env.target.admin_password.as_bytes())
        .await?;
        Ok(env)
    }

    async fn unseal(&self) -> TestResult<()> {
        for share in &self.shares[..2] {
            self.seal.unseal(share, false).await?;
        }
        Ok(())
    }

    fn revoker(&self) -> Revoker {
        Revoker::new(Arc::clone(&self.dynamic))
    }

    async fn leases(&self) -> TestResult<Vec<String>> {
        Ok(self
            .dynamic
            .list(&ANON, "", 0, "")
            .await?
            .leases
            .into_iter()
            .map(|lease| lease.id.to_string())
            .collect())
    }

    /// Makes every lease look as if it ended `ago` seconds ago.
    async fn end_leases(&self, ago: u32) -> TestResult<()> {
        sqlx::raw_sql(AssertSqlSafe(format!(
            "UPDATE leases SET expires_at = now() - interval '{ago} seconds', next_attempt = now()"
        )))
        .execute(self.data.pool())
        .await?;
        Ok(())
    }

    /// The audit log's outcomes: caller, action, operation, result.
    fn outcomes(&self) -> Vec<Value> {
        self.audit
            .lines()
            .iter()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|e| e["event"] == "outcome")
            .map(|e| json!([e["caller"], e["action"], e["operation"], e["result"]]))
            .collect()
    }

    async fn destroy(self) -> TestResult<()> {
        self.target.destroy().await?;
        self.keys.destroy().await?;
        self.data.destroy().await
    }
}

async fn wait_for(mut done: impl AsyncFnMut() -> bool) {
    for _ in 0..200 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never happened");
}

async fn issued(env: &Env) -> TestResult<Issued> {
    Ok(env.dynamic.issue(&ANON, ROLE).await?)
}

#[tokio::test]
async fn a_login_works_as_its_group_until_its_lease_is_revoked() {
    let env = Env::new(Arc::new(AllowAll), "connection_limit = 2")
        .await
        .unwrap();
    let login = issued(&env).await.unwrap();
    let id = login.lease.id.to_string();
    assert_eq!(
        login.username,
        format!("fe_web_1_{}", id.replace('-', "")),
        "named after the role and the lease"
    );
    assert_eq!(login.password.len(), 32);
    assert_eq!(
        login.lease.address,
        TargetAddress {
            host: env.target.host.clone(),
            port: env.target.port,
            database: env.target.db.name().to_owned(),
        }
    );
    assert_eq!(env.leases().await.unwrap(), std::slice::from_ref(&id));

    // It acts as the group: what it creates is the group's.
    let mut session = env
        .target
        .login(&login.username, &login.password)
        .await
        .unwrap();
    let (user, me): (String, String) =
        sqlx::query_as("SELECT current_user::text, session_user::text")
            .fetch_one(&mut session)
            .await
            .unwrap();
    assert_eq!(
        (user, me),
        (env.target.group.clone(), login.username.clone())
    );
    sqlx::raw_sql("INSERT INTO orders VALUES (1); CREATE TABLE made (id int)")
        .execute(&mut session)
        .await
        .unwrap();
    // The target stops it by itself, too.
    let (until, limit): (String, i32) = sqlx::query_as(
        "SELECT to_char(rolvaliduntil AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                rolconnlimit
         FROM pg_roles WHERE rolname = $1",
    )
    .bind(&login.username)
    .fetch_one(env.target.db.pool())
    .await
    .unwrap();
    assert_eq!((until, limit), (login.lease.expires_at.to_string(), 2));

    // Revoked: the open session ends, the login is gone, the table stays.
    let revoked = env.dynamic.revoke(&ANON, ROLE, &id, false).await.unwrap();
    assert_eq!(revoked, Revoked::Done);
    assert!(session.ping().await.is_err());
    assert!(
        env.target
            .login(&login.username, &login.password)
            .await
            .is_err()
    );
    assert!(env.target.logins().await.unwrap().is_empty());
    assert!(env.leases().await.unwrap().is_empty());
    env.target.run("SELECT * FROM made").await.unwrap();
    assert!(matches!(
        env.dynamic.revoke(&ANON, ROLE, &id, false).await,
        Err(DynamicError::NoLease { .. })
    ));

    // Outcomes are queued, never waited for.
    wait_for(async || env.outcomes().len() == 3).await;
    assert_eq!(
        env.outcomes(),
        [
            json!([null, "issue", "issue", "succeeded"]),
            json!([null, "issue", "revoke", "succeeded"]),
            json!([null, "issue", "revoke", "failed"]),
        ]
    );
    let log = String::from_utf8(env.audit.raw()).unwrap();
    assert!(log.contains(&login.username));
    assert!(!log.contains(login.password.as_str()));
    env.destroy().await.unwrap();
}

#[tokio::test]
async fn a_renewal_moves_the_expiry_up_to_the_longest_life() {
    let env = Env::new(Arc::new(AllowAll), "ttl_minutes = 10\nmax_ttl_minutes = 15")
        .await
        .unwrap();
    let Issued {
        lease, username, ..
    } = issued(&env).await.unwrap();
    let id = lease.id.to_string();
    // As if issued eight minutes ago.
    env.target
        .run(&format!(
            "ALTER ROLE \"{username}\" VALID UNTIL '{}'",
            lease.expires_at - Duration::from_secs(8 * 60)
        ))
        .await
        .unwrap();
    sqlx::raw_sql(
        "UPDATE leases SET created_at = created_at - interval '8 min',
             expires_at = expires_at - interval '8 min', next_attempt = next_attempt - interval '8 min',
             max_expires_at = max_expires_at - interval '8 min'",
    )
    .execute(env.data.pool())
    .await
    .unwrap();
    let renewed = env.dynamic.renew(&ANON, ROLE, &id).await.unwrap();
    assert_eq!(renewed.expires_at, renewed.max_expires_at);
    let left = renewed.expires_at.duration_since(jiff::Timestamp::now());
    assert!((390..=421).contains(&left.as_secs()), "{left:?}");
    let until: bool = sqlx::query_scalar(
        "SELECT rolvaliduntil = to_timestamp($1) FROM pg_roles WHERE rolname LIKE 'fe\\_%' AND rolname LIKE $2",
    )
    .bind(renewed.expires_at.as_second() as f64)
    .bind(format!("%{}", id.replace('-', "")))
    .fetch_one(env.target.db.pool())
    .await
    .unwrap();
    assert!(until, "the target knows of it");

    // Never back to life once it ended.
    env.end_leases(1).await.unwrap();
    assert!(matches!(
        env.dynamic.renew(&ANON, ROLE, &id).await,
        Err(DynamicError::NoLease { .. })
    ));
    env.destroy().await.unwrap();
}

/// A lease at its end is any server's to revoke, and so is a login that
/// left its group and owns things of its own: they go to the group.
#[tokio::test]
async fn an_expired_login_is_dropped_with_what_it_owns_given_to_its_group() {
    let env = Env::new(Arc::new(AllowAll), "").await.unwrap();
    // A role of ferritor's that takes no privileges from its memberships.
    env.target
        .run(&format!("ALTER ROLE {} NOINHERIT", env.target.admin))
        .await
        .unwrap();
    env.target
        .run("GRANT CREATE ON SCHEMA public TO PUBLIC")
        .await
        .unwrap();
    let login = issued(&env).await.unwrap();
    let mut session = env
        .target
        .login(&login.username, &login.password)
        .await
        .unwrap();
    sqlx::raw_sql("SET ROLE NONE; CREATE TABLE mine (id int)")
        .execute(&mut session)
        .await
        .unwrap();

    // Not due: left alone.
    env.revoker().run_once().await;
    assert_eq!(env.target.logins().await.unwrap().len(), 1);

    env.end_leases(1).await.unwrap();
    env.revoker().run_once().await;
    assert!(env.target.logins().await.unwrap().is_empty());
    assert!(env.leases().await.unwrap().is_empty());
    let owner: String =
        sqlx::query_scalar("SELECT tableowner::text FROM pg_tables WHERE tablename = 'mine'")
            .fetch_one(env.target.db.pool())
            .await
            .unwrap();
    assert_eq!(owner, env.target.group);
    wait_for(async || env.outcomes().len() == 2).await;
    assert_eq!(
        env.outcomes()[1],
        json!(["ferritor:scheduler", "issue", "expire", "succeeded"])
    );
    env.destroy().await.unwrap();
}

/// A target that can't be reached: nothing is issued, and a revocation is
/// kept until it can.
#[tokio::test]
async fn a_target_thats_away_leaves_nothing_behind_and_loses_no_revocation() {
    let env = Env::new(Arc::new(AllowAll), "").await.unwrap();
    let login = issued(&env).await.unwrap();
    let id = login.lease.id.to_string();
    let settings = env.target.settings(ADMIN_SECRET, ROLE, "");
    // Nothing listens there.
    let away = settings.replace(&format!("port = {}", env.target.port), "port = 1");
    env.roles.reload(definitions(&away).unwrap());

    let error = env.dynamic.issue(&ANON, ROLE).await.unwrap_err();
    assert!(matches!(error, DynamicError::Unavailable { .. }), "{error}");
    assert_eq!(env.leases().await.unwrap(), std::slice::from_ref(&id));
    // A renewal that fails there moved the lease all the same, and says so.
    let renewed = env.dynamic.renew(&ANON, ROLE, &id).await.unwrap_err();
    assert!(matches!(renewed, DynamicError::Unavailable { .. }));
    let entry = async |operation: &str, result: &str| {
        env.audit.lines().iter().find_map(|line| {
            serde_json::from_str::<Value>(line).ok().filter(|e| {
                e["event"] == "outcome" && e["operation"] == operation && e["result"] == result
            })
        })
    };
    wait_for(async || entry("renew", "failed").await.is_some()).await;
    // The issue that failed names the lease it had.
    let failed = entry("issue", "failed").await.unwrap();
    assert!(failed["details"]["username"].is_string(), "{failed}");
    let lease = env.dynamic.list(&ANON, ROLE, 0, "").await.unwrap().leases;
    assert_eq!(
        entry("renew", "failed").await.unwrap()["details"]["lease_expires_at"],
        lease[0].expires_at.to_string()
    );
    let revoked = env.dynamic.revoke(&ANON, ROLE, &id, false).await.unwrap();
    assert_eq!(revoked, Revoked::Pending);
    let page = env.dynamic.list(&ANON, ROLE, 0, "").await.unwrap();
    assert!(page.leases[0].revoking);

    // Still away: tried, kept, and not tried again at once.
    env.end_leases(1).await.unwrap();
    env.revoker().run_once().await;
    env.roles.reload(definitions(&settings).unwrap());
    env.revoker().run_once().await;
    assert_eq!(env.target.logins().await.unwrap(), [login.username]);
    // Its next try finds the target back.
    env.end_leases(1).await.unwrap();
    env.revoker().run_once().await;
    assert!(env.target.logins().await.unwrap().is_empty());
    assert!(env.leases().await.unwrap().is_empty());
    env.destroy().await.unwrap();
}

/// Allows everything, and reloads the roles while it's asked.
#[derive(Default)]
struct ReloadsMeanwhile(OnceLock<(Arc<Roles>, String)>);

impl Authorizer for ReloadsMeanwhile {
    fn authorize(&self, _: &Caller, _: Action, _: authz::Target<'_>) -> Result<(), Denied> {
        if let Some((roles, next)) = self.0.get()
            && let Ok(next) = definitions(next)
        {
            roles.reload(next);
        }
        Ok(())
    }
}

/// A role given another group while a request for it is being authorized:
/// the grant it has was for the group before.
#[tokio::test]
async fn a_role_reloaded_meanwhile_never_meets_the_grant_before() {
    let authz = Arc::new(ReloadsMeanwhile::default());
    let env = Env::new(Arc::<ReloadsMeanwhile>::clone(&authz), "")
        .await
        .unwrap();
    let next = env
        .target
        .settings(ADMIN_SECRET, ROLE, "")
        .replace(&env.target.group, "another_group");
    authz.0.set((Arc::clone(&env.roles), next)).ok().unwrap();
    let login = issued(&env).await.unwrap();
    assert_eq!(env.target.logins().await.unwrap(), [login.username]);
    // The next one is asked for with the roles as they are now.
    assert!(matches!(
        env.dynamic.issue(&ANON, ROLE).await,
        Err(DynamicError::Refused { .. })
    ));
    env.destroy().await.unwrap();
}

/// Two renewals at once: the one with the earlier expiry reaching the
/// target last doesn't take the later one's back, whatever isolation level
/// the target defaults to.
#[tokio::test]
async fn a_late_renewal_never_shortens_a_login() {
    let env = Env::new(Arc::new(AllowAll), "").await.unwrap();
    let login = issued(&env).await.unwrap();
    env.target
        .run(&format!(
            "ALTER DATABASE \"{}\" SET default_transaction_isolation = 'repeatable read'",
            env.target.db.name()
        ))
        .await
        .unwrap();
    let definitions = env.roles.get();
    let connection = definitions.connection("orders").unwrap();
    let first = login.lease.expires_at + Duration::from_secs(60);
    let second = first + Duration::from_secs(60);
    // The later one, not committed yet; its lock is `extend_login`'s.
    let mut later = env.target.db.pool().begin().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SELECT pg_advisory_xact_lock(x'66657272'::int, hashtext('{0}'));
         ALTER ROLE \"{0}\" VALID UNTIL '{second}'",
        login.username
    )))
    .execute(&mut *later)
    .await
    .unwrap();
    let earlier = postgres::extend_login(
        connection,
        env.target.admin_password.as_bytes(),
        &login.username,
        first,
        || true,
    );
    let commit = async {
        env.target.db.wait_for_lock_waiters(1).await.unwrap();
        later.commit().await.unwrap();
    };
    let (earlier, ()) = tokio::join!(earlier, commit);
    earlier.unwrap();
    let until: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM rolvaliduntil)::bigint FROM pg_roles WHERE rolname = $1",
    )
    .bind(&login.username)
    .fetch_one(env.target.db.pool())
    .await
    .unwrap();
    assert_eq!(until, second.as_second());
    env.destroy().await.unwrap();
}

/// A connection taken out of this server's config: its leases stay for a
/// server that has it.
#[tokio::test]
async fn a_lease_of_a_target_this_server_lacks_is_left_alone() {
    let env = Env::new(Arc::new(AllowAll), "").await.unwrap();
    issued(&env).await.unwrap();
    env.end_leases(120).await.unwrap();
    let settings = env.target.settings(ADMIN_SECRET, ROLE, "");
    let renamed = settings.replacen("\"orders\"", "\"other\"", 1);
    env.roles.reload(definitions(&renamed).unwrap());
    env.revoker().run_once().await;
    let left = env.leases().await.unwrap();
    assert_eq!(left.len(), 1);
    let revoked = env.dynamic.revoke(&ANON, ROLE, &left[0], true).await;
    assert_eq!(revoked.unwrap(), Revoked::Stranded);
    env.end_leases(120).await.unwrap();
    let counts = Datastore::new(env.data.pool().clone())
        .count_credential_leases()
        .await
        .unwrap();
    assert_eq!((counts.leases, counts.overdue), (1, 1));
    env.roles.reload(definitions(&settings).unwrap());
    env.revoker().run_once().await;
    assert!(env.leases().await.unwrap().is_empty());
    env.destroy().await.unwrap();
}

/// Forgetting: a lease that ended, once its target is gone from the config
/// or moved without the login. A login found at the new address is dropped,
/// and nothing is forgotten while that address can't be asked.
#[tokio::test]
async fn only_a_stranded_lease_is_forgotten() {
    let env = Env::new(Arc::new(AllowAll), "").await.unwrap();
    let settings = env.target.settings(ADMIN_SECRET, ROLE, "");
    let reload = |settings: &str| env.roles.reload(definitions(settings).unwrap());
    let renamed = settings.replacen("\"orders\"", "\"other\"", 1);
    let forget = async |login: &Issued| {
        let id = login.lease.id.to_string();
        env.dynamic.forget(&ANON, ROLE, &id).await
    };
    let logins = [
        issued(&env).await.unwrap(),
        issued(&env).await.unwrap(),
        issued(&env).await.unwrap(),
    ];
    let [removed, found, lost] = &logins;

    // Live: revoked first, whatever the config.
    reload(&renamed);
    let live = forget(removed).await.unwrap_err();
    assert!(matches!(live, DynamicError::NotStranded { .. }));
    env.end_leases(120).await.unwrap();
    let forgotten = forget(removed).await.unwrap();
    assert!(!forgotten.dropped);
    assert_eq!(forgotten.username, removed.username);
    let again = forget(removed).await.unwrap_err();
    assert!(matches!(again, DynamicError::NoLease { .. }));
    // Its login is the operator's to end.
    assert_eq!(env.target.logins().await.unwrap().len(), 3);

    // Moved: nothing is known of the login until the new address answers.
    sqlx::query("UPDATE leases SET host = 'old.internal'")
        .execute(env.data.pool())
        .await
        .unwrap();
    let port = format!("port = {}", env.target.port);
    assert!(settings.contains(&port), "{settings}");
    reload(&settings.replacen(&port, "port = 1", 1));
    let away = forget(found).await.unwrap_err();
    assert!(matches!(away, DynamicError::Unavailable { .. }));
    assert_eq!(env.leases().await.unwrap().len(), 2);
    reload(&settings);
    assert!(forget(found).await.unwrap().dropped);
    env.target
        .run(&format!("DROP ROLE \"{}\"", lost.username))
        .await
        .unwrap();
    assert!(!forget(lost).await.unwrap().dropped);
    assert!(env.leases().await.unwrap().is_empty());
    assert_eq!(
        env.target.logins().await.unwrap(),
        std::slice::from_ref(&removed.username)
    );

    // Three issued; then two refused, one not found, three forgotten.
    let forgets = || {
        let outcomes = env.outcomes();
        outcomes
            .into_iter()
            .filter(|o| o[2] == "forget")
            .collect::<Vec<_>>()
    };
    wait_for(async || forgets().len() == 6).await;
    assert!(forgets().iter().all(|o| o[1] == "forget_lease"));
    let log = String::from_utf8(env.audit.raw()).unwrap();
    assert!(log.contains("old.internal"), "{log}");
    let count = |what: &str| log.matches(what).count();
    assert_eq!(count("\"target\":\"removed\""), 1, "{log}");
    assert_eq!(count("\"target\":\"moved\""), 2, "{log}");
    env.destroy().await.unwrap();
}

/// A target pointed at another server: a login that isn't there may live on
/// at the old one, so its lease stays, and shows. One found there is the
/// same server moved.
#[tokio::test]
async fn a_lease_is_never_forgotten_for_a_login_not_found_elsewhere() {
    let env = Env::new(Arc::new(AllowAll), "").await.unwrap();
    let (gone, moved) = (issued(&env).await.unwrap(), issued(&env).await.unwrap());
    env.target
        .run(&format!("DROP ROLE \"{}\"", gone.username))
        .await
        .unwrap();
    let issued_on = async |host: &str| {
        sqlx::query("UPDATE leases SET host = $1")
            .bind(host)
            .execute(env.data.pool())
            .await
            .unwrap();
    };
    issued_on("old.internal").await;
    env.end_leases(120).await.unwrap();
    env.revoker().run_once().await;
    assert!(env.target.logins().await.unwrap().is_empty());
    let id = gone.lease.id.to_string();
    assert_eq!(env.leases().await.unwrap(), std::slice::from_ref(&id));
    // Asking for it changes nothing, and the audit log says it won't.
    let revoked = env.dynamic.revoke(&ANON, ROLE, &id, true).await.unwrap();
    assert_eq!(revoked, Revoked::Stranded);
    wait_for(async || env.outcomes().len() == 5).await;
    let log = String::from_utf8(env.audit.raw()).unwrap();
    assert!(log.contains("\"stranded\":true"), "{log}");
    assert!(log.contains("it was made on old.internal"), "{log}");
    assert!(log.contains(&moved.username));

    // Pointed back where it was made: gone there is gone, and the servers'
    // to clear, not an admin's.
    issued_on(&env.target.host).await;
    let refused = env.dynamic.forget(&ANON, ROLE, &id).await.unwrap_err();
    assert!(matches!(refused, DynamicError::NotStranded { .. }));
    env.end_leases(120).await.unwrap();
    env.revoker().run_once().await;
    assert!(env.leases().await.unwrap().is_empty());
    env.destroy().await.unwrap();
}

/// A batch costs the target one login of ferritor's, one that's refused
/// too; each lease still has its own entry.
#[tokio::test]
async fn a_batch_of_drops_shares_one_session() {
    let env = Env::new(Arc::new(AllowAll), "").await.unwrap();
    for _ in 0..3 {
        issued(&env).await.unwrap();
    }
    env.target
        .run(&format!(
            "CREATE TABLE seen (who text);
             CREATE FUNCTION note() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER AS
                 $$ BEGIN INSERT INTO seen SELECT session_user
                    WHERE session_user = '{}'; END $$;
             CREATE EVENT TRIGGER logins ON login EXECUTE FUNCTION note();",
            env.target.admin
        ))
        .await
        .unwrap();
    env.secrets
        .put(&ANON, ADMIN_SECRET, b"not it")
        .await
        .unwrap();
    env.end_leases(1).await.unwrap();
    env.revoker().run_once().await;
    assert_eq!(env.leases().await.unwrap().len(), 3);
    let expired = |result: &str| {
        let entry = json!(["ferritor:scheduler", "issue", "expire", result]);
        env.outcomes().iter().filter(|e| **e == entry).count()
    };
    wait_for(async || expired("failed") == 3).await;

    env.secrets
        .put(&ANON, ADMIN_SECRET, env.target.admin_password.as_bytes())
        .await
        .unwrap();
    env.end_leases(1).await.unwrap();
    env.revoker().run_once().await;
    assert!(env.leases().await.unwrap().is_empty());
    assert!(env.target.logins().await.unwrap().is_empty());
    wait_for(async || expired("succeeded") == 3).await;
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM seen")
        .fetch_one(env.target.db.pool())
        .await
        .unwrap();
    assert_eq!(sessions, 1);
    env.destroy().await.unwrap();
}

#[tokio::test]
async fn issue_covers_ones_own_leases_and_revoke_everyones() {
    let rules: Vec<Rule> = serde_json::from_value(json!([
        {"identity": "web", "actions": ["issue"], "paths": ["app/db"]},
        {"identity": "worker", "actions": ["issue"], "paths": ["app/db"]},
        {"identity": "reader", "actions": ["read", "write"], "paths": ["app"]},
        {"identity": "cleaner", "actions": ["delete", "list"], "paths": ["app"]},
        {"identity": "ops", "actions": ["revoke"], "paths": ["app"]},
    ]))
    .unwrap();
    let env = Env::new(Arc::new(Policy::new(&rules).unwrap()), "")
        .await
        .unwrap();
    let (web, worker) = (who("web").unwrap(), who("worker").unwrap());
    let (reader, ops) = (who("reader").unwrap(), who("ops").unwrap());
    let cleaner = who("cleaner").unwrap();
    let denied = |e: DynamicError| matches!(e, DynamicError::Request(SecretsError::Denied(_)));

    let lease = env.dynamic.issue(&web, ROLE).await.unwrap().lease;
    let id = lease.id.to_string();
    assert_eq!(lease.identity.as_deref(), Some("web"));
    // Reading secrets there grants no login, nor does revoking them.
    for caller in [&reader, &cleaner, &ops] {
        assert!(denied(env.dynamic.issue(caller, ROLE).await.unwrap_err()));
    }
    // Another's lease is as good as none.
    assert!(matches!(
        env.dynamic.renew(&worker, ROLE, &id).await,
        Err(DynamicError::NoLease { .. })
    ));
    assert!(matches!(
        env.dynamic.revoke(&worker, ROLE, &id, false).await,
        Err(DynamicError::NoLease { .. })
    ));
    // Nor do grants on the secrets there show or end anyone's lease.
    for caller in [&worker, &reader, &cleaner] {
        let revoked = env.dynamic.revoke(caller, ROLE, &id, true).await;
        assert!(denied(revoked.unwrap_err()));
        let listed = env.dynamic.list(caller, ROLE, 0, "").await;
        assert!(denied(listed.unwrap_err()));
    }
    // Forgetting is an admin action: not even `revoke` gives it.
    for caller in [&web, &cleaner, &ops] {
        let forgotten = env.dynamic.forget(caller, ROLE, &id).await;
        assert!(denied(forgotten.unwrap_err()));
    }
    env.dynamic.renew(&web, ROLE, &id).await.unwrap();
    // The password ferritor connects with isn't theirs to read either.
    assert!(matches!(
        env.secrets.get(&web, ADMIN_SECRET, None).await,
        Err(SecretsError::Denied(_))
    ));
    let listed = env.dynamic.list(&ops, "app", 0, "").await.unwrap().leases;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        env.dynamic.revoke(&ops, ROLE, &id, true).await.unwrap(),
        Revoked::Done
    );
    env.destroy().await.unwrap();
}

#[tokio::test]
async fn concurrent_issues_never_pass_the_roles_limit() {
    let env = Env::new(Arc::new(AllowAll), "max_leases = 3")
        .await
        .unwrap();
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let dynamic = Arc::clone(&env.dynamic);
        calls.spawn(async move { dynamic.issue(&ANON, ROLE).await });
    }
    let (made, refused): (Vec<_>, Vec<_>) =
        calls.join_all().await.into_iter().partition(Result::is_ok);
    assert_eq!((made.len(), refused.len()), (3, 5));
    for refusal in refused {
        assert!(matches!(
            refusal.unwrap_err(),
            DynamicError::TooManyLeases { max: 3, .. }
        ));
    }
    assert_eq!(env.target.logins().await.unwrap().len(), 3);

    // Paged, each lease once.
    let mut seen = Vec::new();
    let mut token = String::new();
    loop {
        let page = env.dynamic.list(&ANON, "app/db", 2, &token).await.unwrap();
        seen.extend(page.leases.into_iter().map(|lease| lease.id));
        token = page.next_page_token;
        if token.is_empty() {
            break;
        }
    }
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!((seen.len(), unique.len()), (3, 3));
    for bad in ["x", "00", &"0".repeat(33)] {
        assert!(matches!(
            env.dynamic.list(&ANON, "", 0, bad).await,
            Err(DynamicError::Request(SecretsError::InvalidPageToken))
        ));
    }
    env.destroy().await.unwrap();
}

#[tokio::test]
async fn a_sealed_server_neither_issues_nor_revokes() {
    let env = Env::new(Arc::new(AllowAll), "").await.unwrap();
    let id = issued(&env).await.unwrap().lease.id.to_string();
    env.end_leases(1).await.unwrap();
    env.seal.seal().await;
    let sealed = |e: DynamicError| matches!(e, DynamicError::Request(SecretsError::Sealed));
    assert!(sealed(env.dynamic.issue(&ANON, ROLE).await.unwrap_err()));
    assert!(sealed(
        env.dynamic
            .revoke(&ANON, ROLE, &id, false)
            .await
            .unwrap_err()
    ));
    env.revoker().run_once().await;
    assert_eq!(env.target.logins().await.unwrap().len(), 1);
    env.unseal().await.unwrap();
    env.revoker().run_once().await;
    assert!(env.target.logins().await.unwrap().is_empty());
    env.destroy().await.unwrap();
}

/// A seal, or a revocation, that lands while the login is being created on
/// the target: nobody is given it, and it doesn't stay.
#[tokio::test]
async fn a_login_revoked_or_sealed_while_its_made_is_never_handed_out() {
    let env = Env::new(Arc::new(AllowAll), "").await.unwrap();
    for seal in [false, true] {
        // Holds the target's CREATE ROLE at the door.
        let mut hold = env.target.db.pool().begin().await.unwrap();
        sqlx::raw_sql("LOCK TABLE pg_catalog.pg_authid IN EXCLUSIVE MODE")
            .execute(&mut *hold)
            .await
            .unwrap();
        let dynamic = Arc::clone(&env.dynamic);
        let issue = tokio::spawn(async move { dynamic.issue(&ANON, ROLE).await });
        wait_for(async || !env.leases().await.unwrap().is_empty()).await;
        env.target.db.wait_for_lock_waiters(1).await.unwrap();
        let id = env.leases().await.unwrap().remove(0);
        if seal {
            env.seal.seal().await;
        } else {
            let revoked = env.dynamic.revoke(&ANON, ROLE, &id, true).await.unwrap();
            assert_eq!(revoked, Revoked::Done);
        }
        hold.rollback().await.unwrap();
        let error = issue.await.unwrap().unwrap_err();
        let expected = if seal {
            matches!(error, DynamicError::Request(SecretsError::Sealed))
        } else {
            matches!(error, DynamicError::Revoked)
        };
        assert!(expected, "{error}");
        assert!(env.target.logins().await.unwrap().is_empty());
        if seal {
            env.unseal().await.unwrap();
        }
        assert!(env.leases().await.unwrap().is_empty());
    }
    env.destroy().await.unwrap();
}

/// What the operators must fix is told apart, and told to them (the log),
/// not the caller.
#[tokio::test]
async fn a_misconfigured_role_is_refused_without_details() {
    let env = Env::new(Arc::new(AllowAll), "").await.unwrap();
    assert!(matches!(
        env.dynamic.issue(&ANON, "app/db/none").await,
        Err(DynamicError::NoRole(_))
    ));
    env.target
        .run(&format!(
            "REVOKE ADMIN OPTION FOR {} FROM {}",
            env.target.group, env.target.admin
        ))
        .await
        .unwrap();
    let error = env.dynamic.issue(&ANON, ROLE).await.unwrap_err();
    assert!(matches!(error, DynamicError::Refused { .. }), "{error}");
    assert!(!error.to_string().contains(&env.target.group));
    env.secrets.delete(&ANON, ADMIN_SECRET).await.unwrap();
    let error = env.dynamic.issue(&ANON, ROLE).await.unwrap_err();
    assert!(
        matches!(error, DynamicError::AdminPassword { .. }),
        "{error}"
    );
    assert!(!error.to_string().contains(ADMIN_SECRET));
    assert!(env.leases().await.unwrap().is_empty());
    assert!(env.target.logins().await.unwrap().is_empty());
    env.destroy().await.unwrap();
}
