//! `[dynamic]` as written in `ferritor.toml`, and as checked at load: the
//! targets (`[[dynamic.postgres]]`: where, and as whom ferritor connects)
//! and their roles (`[[dynamic.postgres.role]]`: the path a policy grants,
//! and what the logins it issues may be). In the config alone: whoever may
//! only write secrets or policies can't point ferritor at another database
//! or give a login another group.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ferritor_core::net::is_loopback_host;
use ferritor_core::path::SecretPath;
use ferritor_datastore::TargetAddress;
use serde::Deserialize;
use tokio::sync::Semaphore;

/// The longest a lease may live, renewals included, in minutes (30 days).
pub const MAX_TTL_MINUTES: u32 = 43_200;
/// The most leases a role may be allowed.
pub const MAX_LEASES: u32 = 10_000;
/// The longest identifier PostgreSQL keeps whole, in bytes.
const MAX_IDENTIFIER: usize = 63;
/// The longest connection name.
const MAX_NAME_LEN: usize = 63;
/// How many connections one server has open to one target at once.
const CONNECTIONS_PER_TARGET: usize = 4;

const DEFAULT_PORT: u16 = 5432;
const DEFAULT_TTL_MINUTES: u32 = 60;
const DEFAULT_MAX_TTL_MINUTES: u32 = 1440;
const DEFAULT_MAX_LEASES: u32 = 100;

/// `[dynamic]`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DynamicSettings {
    #[serde(default)]
    pub postgres: Vec<PostgresSettings>,
}

/// `[[dynamic.postgres]]`: a PostgreSQL server ferritor makes logins on.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PostgresSettings {
    /// What leases remember it by: renamed, those it issued are stranded.
    pub name: String,
    /// A host name or an IP address.
    pub host: String,
    /// Default 5432.
    pub port: Option<u16>,
    /// Where ferritor connects, and what a client is told to.
    pub database: String,
    /// The role ferritor connects as: `CREATEROLE`, and the admin option on
    /// every `member_of`; never a superuser.
    pub username: String,
    /// The secret holding its password, read by the server itself.
    pub password_secret: String,
    /// The CA (PEM) its certificate must chain to; the public web PKI
    /// without. Read at every connection, so a new one needs no reload.
    pub ca_file: Option<PathBuf>,
    /// `false` only on loopback. Default true: verified, never opportunistic.
    pub tls: Option<bool>,
    #[serde(default)]
    pub role: Vec<PostgresRoleSettings>,
}

/// `[[dynamic.postgres.role]]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PostgresRoleSettings {
    /// The path clients issue from, and policies grant `issue` on.
    pub path: String,
    /// The database role every login is a member of, and acts as.
    pub member_of: String,
    /// How long a lease lives, and what a renewal adds. Default 60.
    pub ttl_minutes: Option<u32>,
    /// How long renewals can keep one alive. Default 1440.
    pub max_ttl_minutes: Option<u32>,
    /// Connections each login may have open. Default: no limit of its own.
    pub connection_limit: Option<u32>,
    /// Leases the role may have at once. Default 100.
    pub max_leases: Option<u32>,
}

/// A checked target.
#[derive(Debug)]
pub struct Connection {
    pub name: String,
    pub address: TargetAddress,
    pub username: String,
    pub password_secret: SecretPath,
    pub ca_file: Option<PathBuf>,
    pub tls: bool,
    /// Caps this server's connections to it.
    pub(super) slots: Semaphore,
}

/// A checked role.
#[derive(Clone, Debug)]
pub struct Role {
    pub path: SecretPath,
    pub connection: Arc<Connection>,
    pub member_of: String,
    pub ttl: Duration,
    pub max_ttl: Duration,
    pub connection_limit: Option<u32>,
    pub max_leases: u32,
}

/// Every role by its path, every target by its name.
#[derive(Debug, Default)]
pub struct Definitions {
    roles: BTreeMap<SecretPath, Role>,
    connections: BTreeMap<String, Arc<Connection>>,
}

impl Definitions {
    /// Checks the settings whole; an error names what's wrong with which.
    pub fn new(settings: &DynamicSettings) -> Result<Self, String> {
        let mut definitions = Self::default();
        for target in &settings.postgres {
            definitions.add(target)?;
        }
        Ok(definitions)
    }

    pub fn role(&self, path: &SecretPath) -> Option<&Role> {
        self.roles.get(path)
    }

    pub fn connection(&self, name: &str) -> Option<&Arc<Connection>> {
        self.connections.get(name)
    }

    pub fn connection_names(&self) -> Vec<String> {
        self.connections.keys().cloned().collect()
    }

    pub fn role_paths(&self) -> Vec<&str> {
        self.roles.keys().map(SecretPath::as_str).collect()
    }

    fn add(&mut self, target: &PostgresSettings) -> Result<(), String> {
        let name = &target.name;
        if name.is_empty()
            || name.len() > MAX_NAME_LEN
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!(
                "dynamic.postgres name `{name}` must be 1 to {MAX_NAME_LEN} letters, digits, \
                 `-`, `_` or `.`"
            ));
        }
        let at = |what: String| format!("dynamic.postgres `{name}`: {what}");
        if self.connections.contains_key(name) {
            return Err(at("defined twice".to_owned()));
        }
        // A socket directory has no name a certificate could be checked for.
        if target.host.is_empty()
            || target.host.starts_with(['/', '@'])
            || target
                .host
                .contains(|c: char| matches!(c, ',' | '[' | ']') || c.is_whitespace())
        {
            return Err(at(format!(
                "host `{}` must be one host name or IP address",
                target.host
            )));
        }
        let port = target.port.unwrap_or(DEFAULT_PORT);
        if port == 0 {
            return Err(at("port must be above 0".to_owned()));
        }
        identifier("database", &target.database).map_err(at)?;
        identifier("username", &target.username).map_err(at)?;
        let password_secret = SecretPath::parse(&target.password_secret)
            .map_err(|e| at(format!("password_secret: {e}")))?;
        let tls = target.tls.unwrap_or(true);
        if !tls && !is_loopback_host(&target.host) {
            return Err(at(
                "tls = false is only for a loopback host: logins and data would cross the \
                 network in the clear"
                    .to_owned(),
            ));
        }
        if !tls && target.ca_file.is_some() {
            return Err(at("ca_file is for tls".to_owned()));
        }
        if target.role.is_empty() {
            return Err(at(
                "has no [[dynamic.postgres.role]]: nothing could be issued".to_owned(),
            ));
        }
        let connection = Arc::new(Connection {
            name: name.clone(),
            address: TargetAddress {
                host: target.host.clone(),
                port,
                database: target.database.clone(),
            },
            username: target.username.clone(),
            password_secret,
            ca_file: target.ca_file.clone(),
            tls,
            slots: Semaphore::new(CONNECTIONS_PER_TARGET),
        });
        for role in &target.role {
            let role = Role::new(role, &connection).map_err(at)?;
            if self.roles.contains_key(&role.path) {
                return Err(at(format!("role `{}` is defined twice", role.path)));
            }
            self.roles.insert(role.path.clone(), role);
        }
        self.connections.insert(name.clone(), connection);
        // The password ferritor connects with is a secret like any other,
        // but a role's path isn't one: naming one for both is a mistake.
        let secrets: BTreeSet<_> = self
            .connections
            .values()
            .map(|c| &c.password_secret)
            .collect();
        if let Some(both) = self.roles.keys().find(|path| secrets.contains(path)) {
            return Err(at(format!(
                "`{both}` is both a role's path and a password_secret"
            )));
        }
        Ok(())
    }
}

impl Role {
    fn new(settings: &PostgresRoleSettings, connection: &Arc<Connection>) -> Result<Self, String> {
        let path = SecretPath::parse(&settings.path)
            .map_err(|e| format!("role path `{}`: {e}", settings.path))?;
        let at = |what: String| format!("role `{path}`: {what}");
        identifier("member_of", &settings.member_of).map_err(at)?;
        // `SET role = none` is no role, and `public` isn't one.
        if ["none", "public"].contains(&settings.member_of.to_ascii_lowercase().as_str()) {
            return Err(at(format!(
                "member_of `{}` isn't a database role",
                settings.member_of
            )));
        }
        if settings.member_of == connection.username {
            return Err(at(
                "member_of is the role ferritor connects as: its logins could make logins too"
                    .to_owned(),
            ));
        }
        let ttl = settings.ttl_minutes.unwrap_or(DEFAULT_TTL_MINUTES);
        let max_ttl = settings.max_ttl_minutes.unwrap_or(DEFAULT_MAX_TTL_MINUTES);
        if !(1..=MAX_TTL_MINUTES).contains(&ttl) || !(1..=MAX_TTL_MINUTES).contains(&max_ttl) {
            return Err(at(format!(
                "ttl_minutes ({ttl}) and max_ttl_minutes ({max_ttl}) must be from 1 to \
                 {MAX_TTL_MINUTES}"
            )));
        }
        if ttl > max_ttl {
            return Err(at(format!(
                "ttl_minutes ({ttl}) is above max_ttl_minutes ({max_ttl})"
            )));
        }
        let max_leases = settings.max_leases.unwrap_or(DEFAULT_MAX_LEASES);
        if !(1..=MAX_LEASES).contains(&max_leases) {
            return Err(at(format!(
                "max_leases ({max_leases}) must be from 1 to {MAX_LEASES}"
            )));
        }
        if let Some(limit) = settings.connection_limit
            && !(1..=10_000).contains(&limit)
        {
            return Err(at(format!(
                "connection_limit ({limit}) must be from 1 to 10000"
            )));
        }
        let minutes = |n: u32| Duration::from_secs(u64::from(n) * 60);
        Ok(Self {
            connection: Arc::clone(connection),
            member_of: settings.member_of.clone(),
            ttl: minutes(ttl),
            max_ttl: minutes(max_ttl),
            connection_limit: settings.connection_limit,
            max_leases,
            path,
        })
    }
}

/// A name PostgreSQL keeps as it's given: longer ones are cut, silently
/// naming something else.
fn identifier(key: &str, name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_IDENTIFIER || name.chars().any(char::is_control) {
        return Err(format!(
            "{key} `{}` must be 1 to {MAX_IDENTIFIER} bytes, without control characters",
            name.escape_debug()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORDERS: &str = r#"
        [[postgres]]
        name = "orders"
        host = "db.internal"
        database = "orders"
        username = "ferritor_admin"
        password_secret = "infra/orders-admin"
        [[postgres.role]]
        path = "orders/db/app"
        member_of = "orders_app"
    "#;

    fn load(toml: &str) -> Result<Definitions, String> {
        let settings: DynamicSettings = toml::from_str(toml).map_err(|e| e.to_string())?;
        Definitions::new(&settings)
    }

    #[test]
    fn the_defaults_are_filled_in() {
        let definitions = load(ORDERS).unwrap();
        let path = SecretPath::parse("orders/db/app").unwrap();
        let role = definitions.role(&path).unwrap();
        assert_eq!(role.ttl, Duration::from_secs(3600));
        assert_eq!(role.max_ttl, Duration::from_secs(86_400));
        assert_eq!(role.max_leases, 100);
        assert_eq!(role.connection_limit, None);
        assert_eq!(role.connection.address.port, 5432);
        assert!(role.connection.tls);
        assert_eq!(definitions.connection_names(), ["orders"]);
        assert!(load("").unwrap().role_paths().is_empty());
    }

    #[test]
    fn a_mistake_is_refused_naming_it() {
        let cases = [
            ("db.internal", "/run/postgresql", "one host name"),
            ("db.internal", "a,b", "one host name"),
            ("db.internal\"", "db.internal\"\ntls = false", "loopback"),
            (
                "db.internal\"",
                "localhost\"\ntls = false\nca_file = \"/ca.pem\"",
                "ca_file is for tls",
            ),
            ("name = \"orders\"", "name = \"or ders\"", "must be 1 to 63"),
            ("infra/orders-admin", "infra//x", "password_secret"),
            ("infra/orders-admin", "orders/db/app", "both a role's path"),
            ("orders/db/app", "/orders", "role path"),
            ("orders_app", "NONE", "isn't a database role"),
            ("orders_app", "ferritor_admin", "connects as"),
            ("orders_app", "", "member_of"),
            (
                "\"orders_app\"",
                "\"orders_app\"\nttl_minutes = 0",
                "from 1 to 43200",
            ),
            (
                "\"orders_app\"",
                "\"orders_app\"\nttl_minutes = 1441",
                "above max_ttl_minutes",
            ),
            (
                "\"orders_app\"",
                "\"orders_app\"\nmax_leases = 0",
                "max_leases",
            ),
            (
                "\"orders_app\"",
                "\"orders_app\"\nconnection_limit = 0",
                "connection_limit",
            ),
            ("\"orders_app\"", "\"orders_app\"\nttl = 5", "unknown field"),
        ];
        for (from, to, expected) in cases {
            let error = load(&ORDERS.replacen(from, to, 1)).unwrap_err();
            assert!(error.contains(expected), "{to}: {error}");
        }
        let twice = format!("{ORDERS}{ORDERS}");
        assert!(load(&twice).unwrap_err().contains("defined twice"));
        let same_path = format!("{ORDERS}{}", ORDERS.replacen("\"orders\"", "\"other\"", 1));
        assert!(load(&same_path).unwrap_err().contains("defined twice"));
        let no_role = ORDERS.split("[[postgres.role]]").next().unwrap();
        assert!(
            load(no_role)
                .unwrap_err()
                .contains("nothing could be issued")
        );
    }
}
