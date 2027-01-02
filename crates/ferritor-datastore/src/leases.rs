//! Dynamic credentials' leases (`leases`): which logins exist on which
//! target, for whom, until when. The server creates and drops the logins;
//! this only remembers them, so any server can revoke what another issued.
//! Never a password.
//!
//! A row is written before its login is created and deleted after it's
//! dropped, so a login ferritor made always has one: at worst a row without
//! a login, which revoking finds nothing for. Every time is the database's
//! clock (`now()`), never a server's.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use ferritor_core::path::SecretPath;
use jiff::Timestamp;
use jiff_sqlx::Timestamp as DbTimestamp;
use sqlx::types::Uuid;
use sqlx::{Postgres, Transaction};

use crate::{Datastore, DatastoreError, Result, bounded, is_lock_timeout, u32_from_db};

/// First key of the two-key advisory lock on a role's leases, taken while a
/// new one is counted against the role's limit. A class of its own (1 to 3
/// are the path's write lock, the KEK floor's and the quota's), never held
/// with another. Roles hashing alike share it, harmlessly.
const LEASES_LOCK_CLASS: i32 = 4;

/// A lease's id: what clients name it by, and what its login's name is
/// derived from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LeaseId(Uuid);

impl LeaseId {
    /// The id as 32 lowercase hex digits, for a login's name.
    pub fn hex(&self) -> String {
        self.0.simple().to_string()
    }
}

impl fmt::Display for LeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Not a lease id.
#[derive(Debug, thiserror::Error)]
#[error("not a lease id")]
pub struct InvalidLeaseId;

impl FromStr for LeaseId {
    type Err = InvalidLeaseId;

    fn from_str(s: &str) -> std::result::Result<Self, InvalidLeaseId> {
        Uuid::try_parse(s).map(Self).map_err(|_| InvalidLeaseId)
    }
}

/// Where a target is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetAddress {
    pub host: String,
    pub port: u16,
    pub database: String,
}

/// A login on a target, as the data database remembers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialLease {
    pub id: LeaseId,
    /// The role's path.
    pub path: SecretPath,
    /// The connection's name in the config.
    pub connection: String,
    /// Where that connection pointed when the lease was issued.
    pub address: TargetAddress,
    /// Who it was issued to; `None` in dev mode.
    pub identity: Option<String>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub max_expires_at: Timestamp,
    /// Expired or revoked, its login not known to be gone yet.
    pub revoking: bool,
    /// How many times a server started to revoke it on its own.
    pub attempts: u32,
}

/// A new lease, for [`Datastore::create_credential_lease`].
#[derive(Clone, Copy, Debug)]
pub struct NewLease<'a> {
    pub path: &'a SecretPath,
    pub connection: &'a str,
    pub address: &'a TargetAddress,
    pub identity: Option<&'a str>,
    pub ttl: Duration,
    pub max_ttl: Duration,
    /// The most leases the role may have, this one included.
    pub max_leases: u32,
}

/// How many leases there are, for the metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeaseCounts {
    pub leases: u64,
    /// Those that should have been revoked over a minute ago.
    pub overdue: u64,
}

/// A row as the queries return it (every query names the same columns).
struct Row {
    id: Uuid,
    path: String,
    connection: String,
    host: String,
    port: i32,
    database: String,
    identity: Option<String>,
    created_at: DbTimestamp,
    expires_at: DbTimestamp,
    max_expires_at: DbTimestamp,
    revoking: bool,
    attempts: i32,
}

impl TryFrom<Row> for CredentialLease {
    type Error = DatastoreError;

    fn try_from(row: Row) -> Result<Self> {
        Ok(Self {
            id: LeaseId(row.id),
            path: SecretPath::parse(&row.path).map_err(DatastoreError::InvalidStoredPath)?,
            connection: row.connection,
            address: TargetAddress {
                host: row.host,
                port: u16::try_from(row.port).map_err(|_| DatastoreError::OutOfRange {
                    field: "port",
                    value: row.port.into(),
                })?,
                database: row.database,
            },
            identity: row.identity,
            created_at: row.created_at.to_jiff(),
            expires_at: row.expires_at.to_jiff(),
            max_expires_at: row.max_expires_at.to_jiff(),
            revoking: row.revoking,
            attempts: u32_from_db("attempts", row.attempts)?,
        })
    }
}

fn leases(rows: Vec<Row>) -> Result<Vec<CredentialLease>> {
    rows.into_iter().map(TryInto::try_into).collect()
}

/// Waited the `lock_timeout` for a lease of the role at `path`, or for its
/// turn to make one.
fn busy(e: sqlx::Error, path: &SecretPath) -> DatastoreError {
    if is_lock_timeout(&e) {
        DatastoreError::Busy(path.clone())
    } else {
        e.into()
    }
}

impl Datastore {
    /// A transaction whose lock waits end at the `lock_timeout` ([`busy`]).
    async fn lease_write(&self) -> Result<Transaction<'static, Postgres>> {
        let mut tx = self.pool.begin().await?;
        // At least 1 ms: 0 would mean no limit.
        let lock_timeout = self.lock_timeout.as_millis().max(1).to_string();
        sqlx::query!(
            r#"SELECT set_config('lock_timeout', $1, true) AS "set!""#,
            lock_timeout
        )
        .fetch_one(&mut *tx)
        .await?;
        Ok(tx)
    }

    /// Records a lease, before its login is created. `None`: the role has
    /// its `max_leases` already, those still being revoked included (their
    /// logins may still exist). New leases of one role take turns while
    /// they're counted ([`DatastoreError::Busy`] past the lock timeout).
    pub async fn create_credential_lease(
        &self,
        new: NewLease<'_>,
    ) -> Result<Option<CredentialLease>> {
        bounded(self.timeout, async move {
            let mut tx = self.lease_write().await?;
            sqlx::query_scalar!(
                r#"SELECT 1 AS "locked!" FROM pg_advisory_xact_lock($1, hashtext($2))"#,
                LEASES_LOCK_CLASS,
                new.path.as_str(),
            )
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| busy(e, new.path))?;
            // A statement of its own: its snapshot is taken after the lock,
            // so it sees every lease committed by those who held it before.
            let held = sqlx::query_scalar!(
                r#"SELECT count(*) AS "held!"
                   FROM (SELECT 1 FROM leases WHERE path = $1 LIMIT $2) held"#,
                new.path.as_str(),
                i64::from(new.max_leases),
            )
            .fetch_one(&mut *tx)
            .await?;
            if held >= i64::from(new.max_leases) {
                return Ok(None);
            }
            // Whole seconds: what the target is told and the client shown.
            let row = sqlx::query_as!(
                Row,
                r#"INSERT INTO leases
                       (path, connection, host, port, database, identity,
                        expires_at, max_expires_at, next_attempt)
                   SELECT $1, $2, $6, $7, $8, $3, e, e_max, e
                   FROM (SELECT date_trunc('second', now()) + make_interval(secs => $4) AS e,
                                date_trunc('second', now()) + make_interval(secs => $5) AS e_max) t
                   RETURNING id, path, connection, host, port, database, identity, created_at, expires_at,
                             max_expires_at, false AS "revoking!", attempts"#,
                new.path.as_str(),
                new.connection,
                new.identity,
                new.ttl.as_secs_f64(),
                new.max_ttl.as_secs_f64(),
                new.address.host,
                i32::from(new.address.port),
                new.address.database,
            )
            .fetch_one(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(Some(row.try_into()?))
        })
        .await
    }

    /// The lease `id` of the role at `path`, if there is one.
    pub async fn credential_lease(
        &self,
        path: &SecretPath,
        id: LeaseId,
    ) -> Result<Option<CredentialLease>> {
        bounded(self.timeout, async move {
            sqlx::query_as!(
                Row,
                r#"SELECT id, path, connection, host, port, database, identity, created_at, expires_at,
                          max_expires_at, expires_at <= now() AS "revoking!", attempts
                   FROM leases WHERE id = $1 AND path = $2"#,
                id.0,
                path.as_str(),
            )
            .fetch_optional(&self.pool)
            .await?
            .map(TryInto::try_into)
            .transpose()
        })
        .await
    }

    /// Moves a live lease's expiry to `ttl` from now, at most to its
    /// `max_expires_at` and never earlier than it was. `None`: there's no
    /// such lease, or it expired or was revoked. Checked by the clock as it
    /// is, not `now()`: after waiting for a revocation's row lock, this
    /// statement's `now()` is before the end that one set.
    pub async fn renew_credential_lease(
        &self,
        path: &SecretPath,
        id: LeaseId,
        ttl: Duration,
    ) -> Result<Option<CredentialLease>> {
        bounded(self.timeout, async move {
            let mut tx = self.lease_write().await?;
            let row = sqlx::query_as!(
                Row,
                r#"UPDATE leases
                   SET (expires_at, next_attempt) = (
                       SELECT e, e FROM (SELECT GREATEST(leases.expires_at, LEAST(
                           leases.max_expires_at,
                           date_trunc('second', now()) + make_interval(secs => $3)
                       )) AS e) t
                   )
                   WHERE id = $1 AND path = $2 AND expires_at > clock_timestamp()
                   RETURNING id, path, connection, host, port, database, identity, created_at, expires_at,
                             max_expires_at, false AS "revoking!", attempts"#,
                id.0,
                path.as_str(),
                ttl.as_secs_f64(),
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| busy(e, path))?;
            tx.commit().await?;
            row.map(TryInto::try_into).transpose()
        })
        .await
    }

    /// Ends a lease: expired from now on (unless it was already), and the
    /// caller's to revoke for `hold`, after which any server's. Whether it
    /// existed. Before its login is dropped, so an issue or a renewal still
    /// under way finds it ended.
    pub async fn end_credential_lease(
        &self,
        path: &SecretPath,
        id: LeaseId,
        hold: Duration,
    ) -> Result<bool> {
        bounded(self.timeout, async move {
            let mut tx = self.lease_write().await?;
            let ended = sqlx::query!(
                r#"UPDATE leases
                   SET expires_at = LEAST(expires_at, now()),
                       next_attempt = now() + make_interval(secs => $2)
                   WHERE id = $1"#,
                id.0,
                hold.as_secs_f64(),
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| busy(e, path))?;
            tx.commit().await?;
            Ok(ended.rows_affected() > 0)
        })
        .await
    }

    /// Forgets a lease, its login gone (or never made). Whether it was
    /// still there.
    pub async fn delete_credential_lease(&self, path: &SecretPath, id: LeaseId) -> Result<bool> {
        bounded(self.timeout, async move {
            let mut tx = self.lease_write().await?;
            let deleted = sqlx::query!("DELETE FROM leases WHERE id = $1", id.0)
                .execute(&mut *tx)
                .await
                .map_err(|e| busy(e, path))?;
            tx.commit().await?;
            Ok(deleted.rows_affected() > 0)
        })
        .await
    }

    /// Claims up to `limit` leases due to be revoked on one of
    /// `connections` (those this server's config has: another's are left to
    /// a server that has them), the longest due first. Each is this
    /// caller's until its next attempt, `first` from now and twice that
    /// after every attempt, up to `longest`: a server that dies, or a target
    /// that can't be reached, leaves it to be claimed again. Rows another
    /// server is claiming are skipped, never waited for.
    pub async fn claim_due_leases(
        &self,
        connections: &[String],
        first: Duration,
        longest: Duration,
        limit: u32,
    ) -> Result<Vec<CredentialLease>> {
        bounded(self.timeout, async move {
            let rows = sqlx::query_as!(
                Row,
                r#"UPDATE leases
                   SET attempts = LEAST(attempts, 1000000) + 1,
                       next_attempt = now() + make_interval(
                           secs => LEAST($3, $2 * power(2, LEAST(attempts, 30)))
                       )
                   WHERE id IN (
                       SELECT id FROM leases
                       WHERE next_attempt <= now() AND connection = ANY($1)
                       ORDER BY next_attempt
                       LIMIT $4
                       FOR UPDATE SKIP LOCKED
                   )
                   RETURNING id, path, connection, host, port, database, identity, created_at, expires_at,
                             max_expires_at, expires_at <= now() AS "revoking!", attempts"#,
                connections,
                first.as_secs_f64(),
                longest.as_secs_f64(),
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await?;
            leases(rows)
        })
        .await
    }

    /// Gives back leases claimed ([`Datastore::claim_due_leases`]) but not
    /// tried: due again at once, the claim not counted as an attempt.
    pub async fn release_leases(&self, claimed: &[CredentialLease]) -> Result<()> {
        bounded(self.timeout, async move {
            let ids: Vec<Uuid> = claimed.iter().map(|lease| lease.id.0).collect();
            sqlx::query!(
                "UPDATE leases SET attempts = GREATEST(attempts - 1, 0), next_attempt = now()
                 WHERE id = ANY($1)",
                &ids,
            )
            .execute(&self.pool)
            .await?;
            Ok(())
        })
        .await
    }

    /// The leases of the role at `path` and of every role below it (every
    /// role's, without one), by path, then oldest first; at most `limit`,
    /// after `after`.
    pub async fn list_credential_leases(
        &self,
        path: Option<&SecretPath>,
        after: Option<(&SecretPath, LeaseId)>,
        limit: u32,
    ) -> Result<Vec<CredentialLease>> {
        bounded(self.timeout, async move {
            // Every path is non-empty, so `> ('', nil)` is "from the start".
            let (after_path, after_id) =
                after.map_or(("", Uuid::nil()), |(path, id)| (path.as_str(), id.0));
            let rows = match path {
                Some(path) => {
                    let (lo, hi) = path.descendant_range();
                    sqlx::query_as!(
                        Row,
                        r#"SELECT id, path, connection, host, port, database, identity, created_at, expires_at,
                                  max_expires_at, expires_at <= now() AS "revoking!", attempts
                           FROM leases
                           WHERE (path = $1 OR (path >= $2 AND path < $3))
                             AND (path, id) > ($4, $5)
                           ORDER BY path, id
                           LIMIT $6"#,
                        path.as_str(),
                        lo,
                        hi,
                        after_path,
                        after_id,
                        i64::from(limit),
                    )
                    .fetch_all(&self.pool)
                    .await?
                }
                None => {
                    sqlx::query_as!(
                        Row,
                        r#"SELECT id, path, connection, host, port, database, identity, created_at, expires_at,
                                  max_expires_at, expires_at <= now() AS "revoking!", attempts
                           FROM leases
                           WHERE (path, id) > ($1, $2)
                           ORDER BY path, id
                           LIMIT $3"#,
                        after_path,
                        after_id,
                        i64::from(limit),
                    )
                    .fetch_all(&self.pool)
                    .await?
                }
            };
            leases(rows)
        })
        .await
    }

    /// How many leases there are, and how many are overdue.
    pub async fn count_credential_leases(&self) -> Result<LeaseCounts> {
        bounded(self.timeout, async move {
            let row = sqlx::query!(
                r#"SELECT count(*) AS "leases!",
                          count(*) FILTER (
                              WHERE expires_at < now() - interval '1 minute'
                          ) AS "overdue!"
                   FROM leases"#,
            )
            .fetch_one(&self.pool)
            .await?;
            Ok(LeaseCounts {
                leases: u64::try_from(row.leases).unwrap_or(0),
                overdue: u64::try_from(row.overdue).unwrap_or(0),
            })
        })
        .await
    }
}
