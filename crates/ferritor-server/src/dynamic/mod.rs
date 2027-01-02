//! Dynamic credentials: logins made for one caller on request, and dropped
//! when their lease ends (user docs:
//! docs/src/content/docs/guides/dynamic-secrets.md). For now PostgreSQL's,
//! with a user name and a password ([`postgres`]).
//!
//! What can be issued is the config's ([`settings`]): a role has a path,
//! which policies grant `issue` on; nothing is stored there. A lease
//! (`ferritor_datastore`'s `leases`) remembers who has a login and until
//! when, never its password, so any server can revoke what another issued.
//!
//! Issuing writes the lease before it creates the login, and answers only
//! once the lease is seen to still stand; revoking ends the lease before it
//! drops the login. So whichever of the two comes last sees the other, and
//! no login outlives its lease unnoticed. What fails half way is left to
//! [`Revoker`], which drops what's due, over and over until it's gone. The
//! target itself refuses a login past its expiry (`VALID UNTIL`), whatever
//! ferritor's state: sealed, down, or cut off from it.
//!
//! The login's name is derived from the lease (`login_name`), never
//! stored: a changed row can only ever make ferritor drop a login of its
//! own making.

pub mod postgres;
pub mod settings;

use std::collections::BTreeMap;
use std::str::FromStr as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use ferritor_core::path::SecretPath;
use ferritor_datastore::{CredentialLease, Datastore, DatastoreError, LeaseId, NewLease};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::audit::{Gate, Outcome};
use crate::authz::{Action, Caller, Target};
use crate::error_chain;
use crate::generate::{GenerateError, Profile};
use crate::metrics::metrics;
use crate::secrets::{Secret, Secrets, SecretsError, page_token};

use postgres::{NewLogin, Session, TargetError};
pub use settings::{Connection, Definitions, DynamicSettings, Role};

/// How long a lease whose end failed, or is being tried by a caller, is
/// left alone before a server tries it: past anything still under way
/// for it on the target.
const HOLD: Duration = Duration::from_secs(60);
/// The longest between two tries of one lease.
const LONGEST_RETRY: Duration = Duration::from_secs(600);
/// How often a server looks for leases that are due, plus up to
/// [`JITTER`], so servers don't look together.
const TICK: Duration = Duration::from_secs(5);
const JITTER: Duration = Duration::from_secs(2);
/// Leases one look claims.
const BATCH: u32 = 50;
/// How long one target's share of a look may take, so logins that are slow
/// to drop don't keep other targets' waiting.
const BATCH_TIME: Duration = Duration::from_secs(10);
/// How often the leases are counted for the metrics.
const COUNT_EVERY: Duration = Duration::from_secs(60);

/// What a PostgreSQL login's `engine` says.
pub const POSTGRES: &str = "postgres";

pub const DEFAULT_PAGE_SIZE: u32 = 100;
pub const MAX_PAGE_SIZE: u32 = 1000;

#[derive(Debug, thiserror::Error)]
pub enum DynamicError {
    /// What every request can meet: its path, its caller, the seal, the
    /// data database.
    #[error(transparent)]
    Request(#[from] SecretsError),
    #[error(
        "this server has no dynamic role `{0}`: roles are the config's ([dynamic]); keep them \
         alike on every server"
    )]
    NoRole(SecretPath),
    #[error("not a lease id")]
    InvalidLeaseId,
    /// Unknown, ended, another role's, or another caller's (never which).
    #[error("no live lease `{lease}` of `{path}` is yours")]
    NoLease { path: SecretPath, lease: LeaseId },
    #[error(
        "`{path}` has its limit of {max} leases (max_leases): revoke some, or wait until they \
         expire"
    )]
    TooManyLeases { path: SecretPath, max: u32 },
    /// Only what no server can drop is forgotten.
    #[error(
        "lease `{lease}` of `{path}` can't be forgotten: it hasn't ended, or this server's \
         config still has its target where it was"
    )]
    NotStranded { path: SecretPath, lease: LeaseId },
    /// The target couldn't be reached, or didn't answer in time. Its error
    /// is for the log, never the caller.
    #[error("the target of `{path}` can't be reached now; retry later")]
    Unavailable {
        path: SecretPath,
        #[source]
        source: TargetError,
    },
    /// The target answered no: ferritor's role there lacks a right, or the
    /// group doesn't exist.
    #[error("the target of `{path}` refused; the server's log says why")]
    Refused {
        path: SecretPath,
        #[source]
        source: TargetError,
    },
    /// The password ferritor connects with (`password_secret`).
    #[error("the server couldn't read its own password for the target of `{path}`")]
    AdminPassword {
        path: SecretPath,
        #[source]
        source: Box<SecretsError>,
    },
    /// Revoked while it was being issued.
    #[error("the lease was revoked while it was being issued")]
    Revoked,
    #[error("couldn't generate a password")]
    Generate(#[from] GenerateError),
}

impl From<DatastoreError> for DynamicError {
    fn from(e: DatastoreError) -> Self {
        Self::Request(e.into())
    }
}

type Result<T, E = DynamicError> = std::result::Result<T, E>;

impl DynamicError {
    /// A bounded name for metrics.
    pub fn category(&self) -> &'static str {
        match self {
            Self::Request(e) => e.category(),
            Self::NoRole(_) | Self::NoLease { .. } => "not_found",
            Self::InvalidLeaseId => "invalid_argument",
            Self::TooManyLeases { .. } => "too_many_leases",
            Self::NotStranded { .. } => "not_stranded",
            Self::Unavailable { .. } => "target_unavailable",
            Self::Refused { .. } => "target_refused",
            Self::AdminPassword { .. } => "admin_password",
            Self::Revoked => "revoked",
            Self::Generate(_) => "internal",
        }
    }

    /// Whether it may have been done all the same, on the target or in the
    /// data database.
    fn maybe_done(&self) -> bool {
        match self {
            Self::Unavailable { source, .. } | Self::Refused { source, .. } => source.maybe_done(),
            // A read of it that failed too: never a certainty there isn't.
            Self::Request(SecretsError::DataTimeout | SecretsError::Store(_)) => true,
            _ => false,
        }
    }

    /// Of a login that couldn't be dropped: whether no try can succeed
    /// while the config stays as it is.
    fn stranded(&self) -> bool {
        matches!(
            self,
            Self::NoRole(_)
                | Self::Refused {
                    source: TargetError::Moved(_),
                    ..
                }
        )
    }

    fn target(path: &SecretPath, source: TargetError) -> Self {
        let path = path.clone();
        match source {
            TargetError::Stopped => Self::Request(SecretsError::Sealed),
            source if source.refused() => Self::Refused { path, source },
            source => Self::Unavailable { path, source },
        }
    }
}

/// The roles in force: the config's, swapped at a reload.
#[derive(Debug, Default)]
pub struct Roles(RwLock<Arc<Definitions>>);

impl Roles {
    pub fn new(definitions: Definitions) -> Self {
        Self(RwLock::new(Arc::new(definitions)))
    }

    pub fn get(&self) -> Arc<Definitions> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn reload(&self, definitions: Definitions) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(definitions);
    }
}

/// A login just issued: the only time its password is seen.
#[derive(Debug)]
pub struct Issued {
    pub lease: CredentialLease,
    pub username: String,
    pub password: Zeroizing<String>,
}

/// What revoking takes on the role's path: `issue` for the caller's own
/// lease, `revoke` for `any`. Never `delete`: a grant on secrets gives
/// nothing on leases.
pub fn revoke_action(any: bool) -> Action {
    if any { Action::Revoke } else { Action::Issue }
}

/// What became of a revocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revoked {
    /// The login is gone.
    Done,
    /// The lease ended, but the login couldn't be dropped yet: the servers
    /// keep trying, and the target refuses it past its expiry anyway.
    Pending,
    /// The lease ended, but its login is out of this server's reach: made on
    /// a target its config no longer has, or has at another address. Trying
    /// on helps only once a config has it back. Callers are told `Pending`:
    /// where targets are is the operator's to know.
    Stranded,
}

/// A lease no server tracks any more.
#[derive(Debug)]
pub struct Forgotten {
    pub lease: CredentialLease,
    /// Its login, which may still be on the target it was made on.
    pub username: String,
    /// This server's config has the target, at another address; otherwise
    /// not at all.
    pub moved: bool,
    /// It was found where the config has the target now, and dropped.
    pub dropped: bool,
}

#[derive(Debug)]
pub struct LeasePage {
    pub leases: Vec<CredentialLease>,
    /// Empty on the last page.
    pub next_page_token: String,
}

/// `fe_<the path's last segment>_<the lease id>`: a DBA sees what it's for,
/// and it fits in an identifier (63 bytes).
fn login_name(lease: &CredentialLease) -> String {
    let path = lease.path.as_str();
    let last = path.rsplit('/').next().unwrap_or(path);
    let label: String = last
        .chars()
        .take(20)
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("fe_{label}_{}", lease.id.hex())
}

fn identity(caller: &Caller) -> Option<&str> {
    match caller {
        Caller::Identity(identity) => Some(identity.as_str()),
        Caller::Unauthenticated => None,
    }
}

/// The audit log's details of a lease.
fn details(lease: &CredentialLease) -> serde_json::Value {
    json!({
        "lease": lease.id.to_string(),
        "username": login_name(lease),
        "connection": lease.connection,
        "expires_at": lease.expires_at.to_string(),
    })
}

/// Issues, renews, revokes and lists. Shared by both APIs and [`Revoker`].
pub struct Dynamic {
    secrets: Arc<Secrets>,
    store: Datastore,
    gate: Arc<Gate>,
    roles: Arc<Roles>,
    passwords: Profile,
}

impl Dynamic {
    /// An error only if the built-in generate profile didn't check out.
    pub fn new(
        secrets: Arc<Secrets>,
        store: Datastore,
        gate: Arc<Gate>,
        roles: Arc<Roles>,
    ) -> Result<Self, String> {
        Ok(Self {
            secrets,
            store,
            gate,
            roles,
            // The built-in one, whatever the config calls `default`: no
            // character a connection string needs escaped.
            passwords: Profile::new(&Profile::default_settings())?,
        })
    }

    /// For the transports, to record failed authentication.
    pub(crate) fn gate(&self) -> &Gate {
        &self.gate
    }

    /// Creates a login of the role at `path` for `caller` (`issue` on it).
    pub async fn issue(&self, caller: &Caller, path: &str) -> Result<Issued> {
        observed("issue", async {
            let path = Secrets::path(path)?;
            // Before the grant is looked at: a reload puts the policy in
            // force first, so a grant it takes away never meets a role it
            // gives another group.
            let definitions = self.roles.get();
            self.secrets
                .authorize(caller, Action::Issue, Target::Path(&path))
                .await?;
            let mut made = None;
            let result = self
                .issue_authorized(caller, &path, &definitions, &mut made)
                .await;
            let outcome = match &result {
                Ok(issued) => Outcome::Succeeded(details(&issued.lease)),
                Err(e) => failed(made, e),
            };
            self.record(caller, Action::Issue, &path, "issue", outcome);
            result
        })
        .await
    }

    /// `made` is the audit log's details of the lease once there's one,
    /// whatever then becomes of its login.
    async fn issue_authorized(
        &self,
        caller: &Caller,
        path: &SecretPath,
        definitions: &Definitions,
        made: &mut Option<serde_json::Value>,
    ) -> Result<Issued> {
        let epoch = self.secrets.unsealed_epoch()?;
        let role = definitions
            .role(path)
            .ok_or_else(|| DynamicError::NoRole(path.clone()))?;
        let connection = &role.connection;
        let admin = self.admin_password(path, connection, epoch).await?;
        let mut password = self.passwords.generate()?;
        let password = String::from_utf8(std::mem::take(&mut *password))
            .map(Zeroizing::new)
            // ASCII, by the profile.
            .map_err(|_| GenerateError::TooRare("default".to_owned()))?;
        let lease = self
            .store
            .create_credential_lease(NewLease {
                path,
                connection: &connection.name,
                address: &connection.address,
                identity: identity(caller),
                ttl: role.ttl,
                max_ttl: role.max_ttl,
                max_leases: role.max_leases,
            })
            .await?
            .ok_or_else(|| DynamicError::TooManyLeases {
                path: path.clone(),
                max: role.max_leases,
            })?;
        *made = Some(details(&lease));
        let username = login_name(&lease);
        let created = postgres::create_login(
            role,
            &admin.value,
            NewLogin {
                name: &username,
                password: password.as_bytes(),
                expires_at: lease.expires_at,
            },
            || self.secrets.unsealed_since(epoch).is_ok(),
        )
        .await;
        if let Err(e) = created {
            if e.maybe_done() {
                self.abandon(&lease).await;
            } else if let Err(e) = self
                .store
                .delete_credential_lease(&lease.path, lease.id)
                .await
            {
                // Left to its expiry: nothing to drop then.
                tracing::warn!(error = %error_chain(&e), %path, "a lease without a login stays until it expires");
            }
            return Err(DynamicError::target(path, e));
        }
        // Still standing, now that the login exists: a revocation before
        // this found no login to drop, one after it finds it.
        if let Err(e) = self.still_standing(&lease, epoch).await {
            self.abandon(&lease).await;
            return Err(e);
        }
        Ok(Issued {
            username,
            password,
            lease,
        })
    }

    async fn still_standing(&self, lease: &CredentialLease, epoch: u64) -> Result<()> {
        let now = self.store.credential_lease(&lease.path, lease.id).await?;
        self.secrets.unsealed_since(epoch)?;
        match now {
            Some(lease) if !lease.revoking => Ok(()),
            _ => Err(DynamicError::Revoked),
        }
    }

    /// Ends a lease whose login nobody was given: the servers drop it. The
    /// row may be gone by now, and is needed for that, so it's not only
    /// updated: without one the login is dropped here.
    async fn abandon(&self, lease: &CredentialLease) {
        let (error, gone) = match self
            .store
            .end_credential_lease(&lease.path, lease.id, HOLD)
            .await
        {
            Ok(true) => return,
            Ok(false) => ("its lease was revoked and forgotten".to_owned(), true),
            Err(e) => (error_chain(&e), false),
        };
        if gone
            && let Ok(epoch) = self.secrets.unsealed_epoch()
            && let Some(connection) = self.roles.get().connection(&lease.connection)
            && let Ok(mut session) = self.session(&lease.path, connection, epoch).await
            && drop_login(&mut session, connection, lease).await.is_ok()
        {
            return;
        }
        tracing::warn!(
            %error,
            path = %lease.path,
            username = login_name(lease),
            expires_at = %lease.expires_at,
            "a login nobody was given may stay on its target until it expires"
        );
    }

    /// Moves the caller's own lease on, by the role's `ttl_minutes` and at
    /// most to its longest life (`issue` on the path).
    pub async fn renew(&self, caller: &Caller, path: &str, lease: &str) -> Result<CredentialLease> {
        observed("renew", async {
            let path = Secrets::path(path)?;
            let id = LeaseId::from_str(lease).map_err(|_| DynamicError::InvalidLeaseId)?;
            self.secrets
                .authorize(caller, Action::Issue, Target::Path(&path))
                .await?;
            let mut moved = None;
            let result = self.renew_authorized(caller, &path, id, &mut moved).await;
            let outcome = match &result {
                Ok(lease) => Outcome::Succeeded(details(lease)),
                Err(e) => {
                    let mut details = json!({"lease": id.to_string()});
                    if let Some(expires_at) = moved {
                        details["lease_expires_at"] = json!(expires_at.to_string());
                    }
                    failed(details, e)
                }
            };
            self.record(caller, Action::Issue, &path, "renew", outcome);
            result
        })
        .await
    }

    /// `moved` is the lease's expiry once it's set, whatever then becomes
    /// of the login's.
    async fn renew_authorized(
        &self,
        caller: &Caller,
        path: &SecretPath,
        id: LeaseId,
        moved: &mut Option<jiff::Timestamp>,
    ) -> Result<CredentialLease> {
        let epoch = self.secrets.unsealed_epoch()?;
        let definitions = self.roles.get();
        let role = definitions
            .role(path)
            .ok_or_else(|| DynamicError::NoRole(path.clone()))?;
        let no_lease = || DynamicError::NoLease {
            path: path.clone(),
            lease: id,
        };
        let held = self
            .store
            .credential_lease(path, id)
            .await?
            .filter(|lease| !lease.revoking && lease.identity.as_deref() == identity(caller))
            .ok_or_else(no_lease)?;
        // Where it was issued, should the role have moved since.
        let connection = definitions
            .connection(&held.connection)
            .ok_or_else(|| DynamicError::NoRole(path.clone()))?;
        let admin = self.admin_password(path, connection, epoch).await?;
        // The lease first: a login must never outlive it, and one that ends
        // before its lease, should the target fail now, is only renewed
        // again.
        let lease = self
            .store
            .renew_credential_lease(path, id, role.ttl)
            .await?
            .ok_or_else(no_lease)?;
        *moved = Some(lease.expires_at);
        postgres::extend_login(
            connection,
            &admin.value,
            &login_name(&lease),
            lease.expires_at,
            || self.secrets.unsealed_since(epoch).is_ok(),
        )
        .await
        .map_err(|e| match e {
            TargetError::NoLogin => no_lease(),
            e => DynamicError::target(path, e),
        })?;
        Ok(lease)
    }

    /// Ends a lease and drops its login: the caller's own (`issue` on the
    /// path), or with `any` whoever's (`revoke`).
    pub async fn revoke(
        &self,
        caller: &Caller,
        path: &str,
        lease: &str,
        any: bool,
    ) -> Result<Revoked> {
        observed("revoke", async {
            let path = Secrets::path(path)?;
            let id = LeaseId::from_str(lease).map_err(|_| DynamicError::InvalidLeaseId)?;
            let action = revoke_action(any);
            self.secrets
                .authorize(caller, action, Target::Path(&path))
                .await?;
            let result = self.revoke_authorized(caller, &path, id, any).await;
            let outcome = match &result {
                Ok((lease, revoked)) => {
                    let mut details = details(lease);
                    details["dropped"] = json!(*revoked == Revoked::Done);
                    if *revoked == Revoked::Stranded {
                        details["stranded"] = json!(true);
                    }
                    details["issued_to"] = json!(lease.identity);
                    Outcome::Succeeded(details)
                }
                Err(e) => failed(json!({"lease": id.to_string()}), e),
            };
            self.record(caller, action, &path, "revoke", outcome);
            result.map(|(_, revoked)| revoked)
        })
        .await
    }

    async fn revoke_authorized(
        &self,
        caller: &Caller,
        path: &SecretPath,
        id: LeaseId,
        any: bool,
    ) -> Result<(CredentialLease, Revoked)> {
        let epoch = self.secrets.unsealed_epoch()?;
        let no_lease = || DynamicError::NoLease {
            path: path.clone(),
            lease: id,
        };
        let lease = self
            .store
            .credential_lease(path, id)
            .await?
            .filter(|lease| any || lease.identity.as_deref() == identity(caller))
            .ok_or_else(no_lease)?;
        self.secrets.unsealed_since(epoch)?;
        if !self.store.end_credential_lease(path, id, HOLD).await? {
            return Err(no_lease());
        }
        // From here on it's revoked: what's left to do is a server's.
        let dropped = async {
            let definitions = self.roles.get();
            let connection = definitions
                .connection(&lease.connection)
                .ok_or_else(|| DynamicError::NoRole(path.clone()))?;
            let mut session = self.session(path, connection, epoch).await?;
            self.drop_lease(&mut session, connection, &lease).await
        }
        .await;
        let revoked = match dropped {
            Ok(()) => Revoked::Done,
            Err(e) => {
                tracing::warn!(
                    error = %error_chain(&e),
                    %path,
                    lease = %id,
                    "a revoked lease's login couldn't be dropped yet: trying on"
                );
                if e.stranded() {
                    Revoked::Stranded
                } else {
                    Revoked::Pending
                }
            }
        };
        Ok((lease, revoked))
    }

    /// Forgets a lease that ended and whose login no server can drop: its
    /// target is gone from this server's config, or is at another address
    /// there and doesn't have the login (one it has is dropped as usual; if
    /// it can't be asked, nothing is forgotten). An admin action
    /// (`forget_lease`): the login may still be where it was made.
    pub async fn forget(&self, caller: &Caller, path: &str, lease: &str) -> Result<Forgotten> {
        observed("forget", async {
            self.secrets
                .authorize(caller, Action::ForgetLease, Target::System)
                .await?;
            let path = Secrets::path(path)?;
            let id = LeaseId::from_str(lease).map_err(|_| DynamicError::InvalidLeaseId)?;
            let result = self.forget_authorized(&path, id).await;
            let outcome = match &result {
                Ok(forgotten) => {
                    let mut details = details(&forgotten.lease);
                    details["path"] = json!(path.as_str());
                    details["issued_to"] = json!(forgotten.lease.identity);
                    let address = &forgotten.lease.address;
                    details["host"] = json!(address.host);
                    details["port"] = json!(address.port);
                    details["database"] = json!(address.database);
                    // What the decision rests on: this server's config.
                    details["target"] = json!(if forgotten.moved { "moved" } else { "removed" });
                    details["dropped"] = json!(forgotten.dropped);
                    Outcome::Succeeded(details)
                }
                Err(e) => failed(json!({"path": path.as_str(), "lease": id.to_string()}), e),
            };
            self.gate.outcome(
                caller,
                Action::ForgetLease,
                Target::System,
                "forget",
                outcome,
            );
            result
        })
        .await
    }

    async fn forget_authorized(&self, path: &SecretPath, id: LeaseId) -> Result<Forgotten> {
        let epoch = self.secrets.unsealed_epoch()?;
        let no_lease = || DynamicError::NoLease {
            path: path.clone(),
            lease: id,
        };
        let lease = self
            .store
            .credential_lease(path, id)
            .await?
            .ok_or_else(no_lease)?;
        let not_stranded = || DynamicError::NotStranded {
            path: path.clone(),
            lease: id,
        };
        // Once ended it stays ended: no renewal revives it.
        if !lease.revoking {
            return Err(not_stranded());
        }
        let definitions = self.roles.get();
        let connection = definitions.connection(&lease.connection);
        let dropped = match connection {
            None => false,
            Some(connection) if connection.address == lease.address => {
                return Err(not_stranded());
            }
            Some(connection) => {
                let mut session = self.session(path, connection, epoch).await?;
                match drop_login(&mut session, connection, &lease).await {
                    Ok(()) => true,
                    Err(TargetError::Moved(_)) => false,
                    Err(e) => return Err(DynamicError::target(path, e)),
                }
            }
        };
        self.secrets.unsealed_since(epoch)?;
        // Gone already only if a server dropped the login meanwhile, or
        // someone else forgot it.
        if !self.store.delete_credential_lease(path, id).await? && !dropped {
            return Err(no_lease());
        }
        Ok(Forgotten {
            username: login_name(&lease),
            lease,
            moved: connection.is_some(),
            dropped,
        })
    }

    /// Drops the login of a lease that ended, then forgets the lease.
    async fn drop_lease(
        &self,
        session: &mut Session<'_>,
        connection: &Connection,
        lease: &CredentialLease,
    ) -> Result<()> {
        drop_login(session, connection, lease)
            .await
            .map_err(|e| DynamicError::target(&lease.path, e))?;
        self.store
            .delete_credential_lease(&lease.path, lease.id)
            .await?;
        Ok(())
    }

    /// The leases of the role at `path` and those below it, or of every
    /// role if it's empty (`revoke`), by path then age, one page at a time.
    pub async fn list(
        &self,
        caller: &Caller,
        path: &str,
        page_size: u32,
        page_token: &str,
    ) -> Result<LeasePage> {
        observed("list", async {
            let path = (!path.is_empty())
                .then(|| Secrets::path(path))
                .transpose()?;
            let after = decode_token(page_token)?;
            let target = path.as_ref().map_or(Target::All, Target::Path);
            // Not `list`: who holds a login isn't for whoever lists secrets.
            self.secrets
                .authorize(caller, Action::Revoke, target)
                .await?;
            let epoch = self.secrets.unsealed_epoch()?;
            let size = match page_size {
                0 => DEFAULT_PAGE_SIZE,
                n => n.min(MAX_PAGE_SIZE),
            };
            // One more than asked for: whether there's a next page.
            let mut leases = self
                .store
                .list_credential_leases(
                    path.as_ref(),
                    after.as_ref().map(|(path, id)| (path, *id)),
                    size + 1,
                )
                .await?;
            self.secrets.unsealed_since(epoch)?;
            let size = usize::try_from(size).unwrap_or(usize::MAX);
            let more = leases.len() > size;
            leases.truncate(size);
            let next_page_token = match leases.last() {
                Some(last) if more => {
                    format!("{}{}", last.id.hex(), page_token::encode(&last.path))
                }
                _ => String::new(),
            };
            Ok(LeasePage {
                leases,
                next_page_token,
            })
        })
        .await
    }

    /// What ferritor connects to `connection` with. Its path is the
    /// config's, not the caller's to know.
    async fn admin_password(
        &self,
        path: &SecretPath,
        connection: &Connection,
        epoch: u64,
    ) -> Result<Secret> {
        self.secrets
            .for_the_server(&connection.password_secret, epoch)
            .await
            .map_err(|e| match e {
                SecretsError::Sealed | SecretsError::DataTimeout => DynamicError::Request(e),
                e => DynamicError::AdminPassword {
                    path: path.clone(),
                    source: Box::new(e),
                },
            })
    }

    /// Connects to `connection`, for something done at `path`.
    async fn session<'a>(
        &self,
        path: &SecretPath,
        connection: &'a Connection,
        epoch: u64,
    ) -> Result<Session<'a>> {
        let admin = self.admin_password(path, connection, epoch).await?;
        let session = Session::open(connection, &admin.value)
            .await
            .map_err(|e| DynamicError::target(path, e))?;
        // Connecting may have taken seconds: nothing is done once sealed.
        self.secrets.unsealed_since(epoch)?;
        Ok(session)
    }

    fn record(
        &self,
        caller: &Caller,
        action: Action,
        path: &SecretPath,
        operation: &'static str,
        outcome: Outcome,
    ) {
        self.gate
            .outcome(caller, action, Target::Path(path), operation, outcome);
    }
}

/// Drops the login of `lease`. One that isn't there is gone only if it was
/// made where `connection` points now: otherwise it may live on at the old
/// address, and its lease must stay ([`TargetError::Moved`]). Found there,
/// it's the same server moved: its name is no one else's.
async fn drop_login(
    session: &mut Session<'_>,
    connection: &Connection,
    lease: &CredentialLease,
) -> Result<(), TargetError> {
    let found = session.drop_login(&login_name(lease)).await?;
    if found || connection.address == lease.address {
        Ok(())
    } else {
        Err(TargetError::Moved(lease.address.clone()))
    }
}

fn failed(details: impl Into<Option<serde_json::Value>>, error: &DynamicError) -> Outcome {
    let details = details.into();
    let error_text = error_chain(error);
    if error.maybe_done() {
        Outcome::Unknown {
            error: error_text,
            details,
        }
    } else {
        Outcome::Failed {
            error: error_text,
            details,
        }
    }
}

/// The last lease of the previous page: its id's 32 digits, then its path
/// as a listing's token has it. Only a position: it can't widen a listing.
fn decode_token(token: &str) -> Result<Option<(SecretPath, LeaseId)>> {
    if token.is_empty() {
        return Ok(None);
    }
    let decoded = token.split_at_checked(32).and_then(|(id, path)| {
        let id = LeaseId::from_str(id).ok()?;
        Some((page_token::decode(path, None).ok()??, id))
    });
    match decoded {
        Some(after) => Ok(Some(after)),
        None => Err(SecretsError::InvalidPageToken.into()),
    }
}

async fn observed<T>(operation: &'static str, run: impl Future<Output = Result<T>>) -> Result<T> {
    let result = run.await;
    let category = result.as_ref().err().map_or("ok", DynamicError::category);
    metrics().dynamic_operation(operation, category);
    result
}

/// How many leases there are, for the gauges: absent until counted.
#[derive(Debug)]
pub struct LeaseGauges {
    leases: AtomicU64,
    overdue: AtomicU64,
}

const UNCOUNTED: u64 = u64::MAX;

impl Default for LeaseGauges {
    fn default() -> Self {
        Self {
            leases: AtomicU64::new(UNCOUNTED),
            overdue: AtomicU64::new(UNCOUNTED),
        }
    }
}

impl LeaseGauges {
    pub fn set(&self, counts: ferritor_datastore::LeaseCounts) {
        self.leases.store(counts.leases, Ordering::Relaxed);
        self.overdue.store(counts.overdue, Ordering::Relaxed);
    }

    pub fn leases(&self) -> Option<u64> {
        Some(self.leases.load(Ordering::Relaxed)).filter(|n| *n != UNCOUNTED)
    }

    pub fn overdue(&self) -> Option<u64> {
        Some(self.overdue.load(Ordering::Relaxed)).filter(|n| *n != UNCOUNTED)
    }
}

/// Drops the logins of leases that ended, on every server: each claims
/// some, and one that fails is anyone's to try again later. Nothing while
/// sealed (the targets' passwords are secrets), when the targets still
/// refuse new sessions past a login's expiry.
pub struct Revoker {
    dynamic: Arc<Dynamic>,
    gauges: Arc<LeaseGauges>,
}

impl Revoker {
    pub fn new(dynamic: Arc<Dynamic>) -> Self {
        Self {
            dynamic,
            gauges: Arc::default(),
        }
    }

    pub fn gauges(&self) -> Arc<LeaseGauges> {
        Arc::clone(&self.gauges)
    }

    /// Runs until `stop`; what's under way then is finished first.
    pub async fn keep_running(self, stop: CancellationToken) {
        let mut counted: Option<tokio::time::Instant> = None;
        loop {
            if counted.is_none_or(|at| at.elapsed() >= COUNT_EVERY) {
                match self.dynamic.store.count_credential_leases().await {
                    Ok(counts) => self.gauges.set(counts),
                    Err(e) => {
                        tracing::warn!(error = %error_chain(&e), "couldn't count the leases");
                    }
                }
                counted = Some(tokio::time::Instant::now());
            }
            let jitter = JITTER.mul_f64(crate::schedule::rand_unit());
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(TICK + jitter) => {}
            }
            self.run_once().await;
        }
    }

    /// Claims what's due and tries it once, each target on its own, so one
    /// that doesn't answer holds up no other's.
    pub async fn run_once(&self) {
        let Ok(epoch) = self.dynamic.secrets.unsealed_epoch() else {
            return;
        };
        let definitions = self.dynamic.roles.get();
        let names = definitions.connection_names();
        if names.is_empty() {
            return;
        }
        let due = match self
            .dynamic
            .store
            .claim_due_leases(&names, HOLD, LONGEST_RETRY, BATCH)
            .await
        {
            Ok(due) => due,
            Err(e) => {
                tracing::warn!(error = %error_chain(&e), "couldn't look for leases to revoke");
                return;
            }
        };
        let mut by_target: BTreeMap<String, Vec<CredentialLease>> = BTreeMap::new();
        for lease in due {
            by_target
                .entry(lease.connection.clone())
                .or_default()
                .push(lease);
        }
        let mut running = tokio::task::JoinSet::new();
        for (name, leases) in by_target {
            if let Some(connection) = definitions.connection(&name) {
                running.spawn(revoke_all(
                    Arc::clone(&self.dynamic),
                    Arc::clone(connection),
                    leases,
                    epoch,
                ));
            }
        }
        while let Some(ended) = running.join_next().await {
            if let Err(e) = ended {
                tracing::error!(error = %e, "revoking leases panicked");
            }
        }
    }
}

/// Drops the logins of `leases`, all on `connection`, over one session.
/// Once it doesn't answer, the rest are left for their next try; once
/// [`BATCH_TIME`] is over, they're given back for the next look.
async fn revoke_all(
    dynamic: Arc<Dynamic>,
    connection: Arc<Connection>,
    leases: Vec<CredentialLease>,
    epoch: u64,
) {
    let Some(first) = leases.first() else {
        return;
    };
    let mut session = match dynamic.session(&first.path, &connection, epoch).await {
        Ok(session) => session,
        Err(DynamicError::Request(SecretsError::Sealed)) => return,
        Err(e) => {
            tracing::warn!(
                error = %error_chain(&e),
                connection = connection.name,
                leases = leases.len(),
                "leases ended, but their target can't be used: trying on"
            );
            let result = Err(e);
            for lease in &leases {
                record_expiry(&dynamic, lease, &result);
            }
            return;
        }
    };
    // From here, not before connecting, so each look tries one at least.
    let started = tokio::time::Instant::now();
    for (i, lease) in leases.iter().enumerate() {
        // Before each: nothing more is dropped once sealed.
        if dynamic.secrets.unsealed_since(epoch).is_err() {
            return;
        }
        if started.elapsed() >= BATCH_TIME {
            tracing::warn!(
                connection = connection.name,
                leases = leases.len() - i,
                "logins are slow to drop: the rest at the next look"
            );
            if let Err(e) = dynamic.store.release_leases(&leases[i..]).await {
                tracing::warn!(error = %error_chain(&e), "couldn't give them back: in a while");
            }
            return;
        }
        let result = dynamic.drop_lease(&mut session, &connection, lease).await;
        record_expiry(&dynamic, lease, &result);
        if let Err(e) = &result {
            tracing::warn!(
                error = %error_chain(e),
                path = %lease.path,
                lease = %lease.id,
                connection = connection.name,
                attempt = lease.attempts,
                "a lease ended, but its login couldn't be dropped yet: trying on"
            );
            // This login's trouble alone; anything else is the target's.
            let only_this = matches!(
                e,
                DynamicError::Refused { .. }
                    | DynamicError::Unavailable {
                        source: TargetError::SessionsLeft,
                        ..
                    }
            );
            if !only_this {
                for lease in &leases[i + 1..] {
                    record_expiry(&dynamic, lease, &result);
                }
                return;
            }
        }
    }
}

/// Counts a try at a lease that ended, and audits it: a failure once, not
/// at every try (the log has each).
fn record_expiry(dynamic: &Dynamic, lease: &CredentialLease, result: &Result<()>) {
    let category = result.as_ref().err().map_or("ok", DynamicError::category);
    metrics().dynamic_operation("expire", category);
    let outcome = match result {
        Ok(()) => Outcome::Succeeded(expired(lease)),
        Err(_) if lease.attempts > 1 => return,
        Err(e) => failed(expired(lease), e),
    };
    let target = Target::Path(&lease.path);
    dynamic
        .gate
        .own_outcome(Action::Issue, target, "expire", outcome);
}

fn expired(lease: &CredentialLease) -> serde_json::Value {
    let mut details = details(lease);
    details["issued_to"] = json!(lease.identity);
    details
}
