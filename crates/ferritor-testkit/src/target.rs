//! A database for dynamic credentials to be issued on, set up as the docs
//! tell a DBA to (docs/src/content/docs/guides/dynamic-secrets/postgresql.md): a role
//! for ferritor that isn't a superuser, and a group its logins join.

use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, Connection as _, PgConnection};

use crate::{TestDatabase, TestResult};

/// Roles are the whole server's, so theirs are named after the database.
pub struct Target {
    pub db: TestDatabase,
    pub host: String,
    pub port: u16,
    /// Who ferritor connects as, and with what.
    pub admin: String,
    pub admin_password: &'static str,
    pub group: String,
}

impl Target {
    /// On the data database's server, with a table `orders` the group may
    /// use.
    pub async fn new() -> TestResult<Self> {
        let db = TestDatabase::new(
            "DATA_DATABASE_URL",
            "ferritor_target_test",
            &sqlx::migrate::Migrator::DEFAULT,
        )
        .await?;
        let options: PgConnectOptions = std::env::var("DATA_DATABASE_URL")?.parse()?;
        let (admin, group) = (format!("{}_admin", db.name()), format!("{}_app", db.name()));
        let target = Self {
            host: options.get_host().to_owned(),
            port: options.get_port(),
            admin_password: "admin-password",
            admin,
            group,
            db,
        };
        let (admin, group, password) = (&target.admin, &target.group, target.admin_password);
        target
            .run(&format!(
                "CREATE ROLE {group} NOLOGIN;
                 CREATE ROLE {admin} LOGIN CREATEROLE PASSWORD '{password}';
                 GRANT {group} TO {admin} WITH ADMIN OPTION, INHERIT FALSE, SET FALSE;
                 GRANT USAGE, CREATE ON SCHEMA public TO {group};
                 CREATE TABLE orders (id int);
                 GRANT SELECT, INSERT ON orders TO {group};"
            ))
            .await?;
        Ok(target)
    }

    /// As the server's superuser.
    pub async fn run(&self, sql: &str) -> TestResult<()> {
        sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
            .execute(self.db.pool())
            .await?;
        Ok(())
    }

    /// `[dynamic]`'s content (as `DynamicSettings`): one role, at `path`,
    /// `more` its other settings.
    pub fn settings(&self, password_secret: &str, path: &str, more: &str) -> String {
        format!(
            "[[postgres]]\nname = \"orders\"\nhost = \"{}\"\nport = {}\ndatabase = \"{}\"\n\
             username = \"{}\"\npassword_secret = \"{password_secret}\"\ntls = false\n\
             [[postgres.role]]\npath = \"{path}\"\nmember_of = \"{}\"\n{more}\n",
            self.host,
            self.port,
            self.db.name(),
            self.admin,
            self.group
        )
    }

    /// Connects as a login ferritor made.
    pub async fn login(&self, username: &str, password: &str) -> Result<PgConnection, sqlx::Error> {
        let options = PgConnectOptions::new_without_pgpass()
            .host(&self.host)
            .port(self.port)
            .database(self.db.name())
            .username(username)
            .password(password);
        PgConnection::connect_with(&options).await
    }

    /// The logins in the group: everything ferritor made and didn't drop.
    pub async fn logins(&self) -> TestResult<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT l.rolname::text FROM pg_auth_members m
             JOIN pg_roles l ON l.oid = m.member JOIN pg_roles g ON g.oid = m.roleid
             WHERE g.rolname = $1 AND l.rolname <> $2 ORDER BY 1",
        )
        .bind(&self.group)
        .bind(&self.admin)
        .fetch_all(self.db.pool())
        .await?)
    }

    pub async fn destroy(self) -> TestResult<()> {
        let logins = self.logins().await?;
        self.run(&format!("DROP OWNED BY {}", self.group)).await?;
        let url = std::env::var("DATA_DATABASE_URL")?;
        let (admin, group) = (self.admin, self.group);
        self.db.destroy().await?;
        let mut server = PgConnection::connect(&url).await?;
        for role in logins.iter().chain([&admin, &group]) {
            sqlx::raw_sql(AssertSqlSafe(format!("DROP ROLE {role}")))
                .execute(&mut server)
                .await?;
        }
        Ok(())
    }
}
