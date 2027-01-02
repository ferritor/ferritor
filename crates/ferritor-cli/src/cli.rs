//! Command-line arguments. Shares and secret values are never arguments:
//! those end up in shell history and in `/proc/<pid>/cmdline`. They're read
//! from stdin instead (a hidden prompt on a terminal).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "ferritor",
    version,
    about = "Operate a ferritor server and use its secrets."
)]
pub struct Cli {
    /// Server address.
    #[arg(
        long,
        global = true,
        env = "FERRITOR_ADDR",
        default_value = "http://127.0.0.1:7070"
    )]
    pub addr: String,

    /// CA certificate (PEM) to verify the server with. Needs an https://
    /// address.
    #[arg(long, global = true, env = "FERRITOR_CA")]
    pub ca: Option<PathBuf>,

    /// Client certificate (PEM) carrying your `ferritor://<name>` identity.
    /// Required with https: the server only accepts client certificates.
    #[arg(long, global = true, env = "FERRITOR_CERT", requires = "key")]
    pub cert: Option<PathBuf>,

    /// The client certificate's private key (PEM).
    #[arg(long, global = true, env = "FERRITOR_KEY", requires = "cert")]
    pub key: Option<PathBuf>,

    /// Workload identity, instead of --cert and --key: a platform token
    /// (a CI job's OIDC token, say) exchanged for a short-lived client
    /// certificate before the command, kept in memory only. Needs
    /// --exchange.
    #[arg(
        long,
        global = true,
        env = "FERRITOR_TOKEN_FILE",
        requires = "exchange",
        conflicts_with = "cert"
    )]
    pub token_file: Option<PathBuf>,

    /// The server's token exchange (its `[identity] listen_addr`), an
    /// https:// address, for --token-file or `login --oidc`. Verified with
    /// --ca.
    #[arg(long, global = true, env = "FERRITOR_EXCHANGE")]
    pub exchange: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show whether the server is initialized and sealed.
    Status,
    /// Generate the root key and print its shares. They are shown only once.
    Init {
        #[arg(long, default_value_t = 5)]
        shares: u32,
        #[arg(long, default_value_t = 3)]
        threshold: u32,
    },
    /// Submit one unseal share, read from stdin.
    Unseal {
        /// Discard the shares submitted so far instead (reads no share).
        #[arg(long)]
        reset: bool,
        /// If no root commitment in the data database matches the root key
        /// (restored from before a rekey, or a failover lost it), store one
        /// once a stored secret proves the key is the one the data was
        /// written under. An alarm in the audit log.
        #[arg(long, conflicts_with = "reset")]
        recommit: bool,
        /// Auto-unseal: release the hold an explicit seal set (every
        /// server's), then unseal this server through its key management
        /// service. Reads no share. On an unsealed server it only releases
        /// the hold.
        #[arg(long, conflicts_with_all = ["reset", "recommit", "release_hold"])]
        auto: bool,
        /// Once unsealed (by the share completing the threshold, or already),
        /// release the auto-unseal hold, as `--auto` does: it takes the
        /// unseal permission. A plain unseal with shares leaves it.
        #[arg(long, conflicts_with = "reset")]
        release_hold: bool,
    },
    /// Seal the server: drop its keys. Always succeeds.
    Seal,
    /// Add a new active KEK version to a namespace.
    Rotate {
        /// The namespace whose KEK to rotate (others are untouched).
        #[arg(long)]
        namespace: String,
    },
    /// After a rotation: move DEKs still wrapped by older KEK versions of
    /// their namespace to its active one, then retire versions no secret
    /// uses any more, now: the servers also do it on their own, on a
    /// schedule. Repeats the server's bounded pass until done; safe to rerun
    /// or interrupt.
    Rewrap {
        /// Rows per call (0: the server's default).
        #[arg(long, default_value_t = 0)]
        max_rows: u32,
        /// Only this namespace (default: every namespace).
        #[arg(long)]
        namespace: Option<String>,
    },
    /// Remove deleted secret versions for good once they're past the server's
    /// retention (its `purge_deleted_after_days`), now: the servers also do
    /// it on their own, on a schedule. Repeats the server's bounded pass
    /// until done; safe to rerun or interrupt.
    Purge {
        /// Rows per call (0: the server's default).
        #[arg(long, default_value_t = 0)]
        max_rows: u32,
    },
    /// Destroy a retired KEK version for good: nothing it wrapped can be
    /// decrypted any more, from any copy of the data database. Irreversible.
    /// Only a retired version (`ferritor rewrap` retires one once no secret
    /// uses it). Writes pause briefly while it fences the version off. Safe
    /// to repeat.
    DestroyKek {
        /// The namespace the KEK belongs to.
        #[arg(long)]
        namespace: String,
        /// The KEK version, as `ferritor rewrap` reported it retired.
        version: u32,
    },
    /// Manage namespaces: a secret's path starts with its namespace, and
    /// nothing can be stored under one that doesn't exist.
    #[command(subcommand)]
    Namespace(NamespaceCommand),
    /// Manage the stored policies: the applications' grants (secret actions
    /// only), kept in the database. The operators' rules are in ferritor.toml
    /// and listed here as `config:…`, read-only.
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Manage the workload-identity issuing CA: the key that signs the
    /// short-lived client certificates workloads get for a platform token.
    #[command(subcommand)]
    Identity(IdentityCommand),
    /// Pause or resume a scheduled task (purge, rewrap: the servers run
    /// them on their own) on every server. The schedule itself is in
    /// `ferritor status`.
    #[command(subcommand)]
    Schedule(ScheduleCommand),
    /// Exchange a token at --exchange for a short-lived client certificate,
    /// and write it and its key for later commands (--cert, --key): with
    /// --token-file, one exchange for a CI job's many commands; with
    /// --oidc, sign in at your organization's identity provider first.
    Login {
        /// Where to write the certificate (PEM).
        #[arg(long)]
        cert_out: PathBuf,
        /// Where to write its private key (PEM), readable by you alone (on
        /// Windows: you, SYSTEM and Administrators, whatever the folder).
        #[arg(long)]
        key_out: PathBuf,
        /// Sign in at the identity provider (OpenID Connect, the device
        /// flow: open the address shown, in any browser, and enter the
        /// code), then exchange its ID token. Instead of --token-file.
        #[arg(
            long,
            conflicts_with = "token_file",
            requires_all = ["oidc_issuer", "oidc_client_id"]
        )]
        oidc: bool,
        /// The identity provider's issuer (its tokens' `iss`, exactly), an
        /// https:// address.
        #[arg(long, env = "FERRITOR_OIDC_ISSUER")]
        oidc_issuer: Option<String>,
        /// The CLI's client at the identity provider: public, the device
        /// flow allowed. The server's issuer expects it as the audience.
        #[arg(long, env = "FERRITOR_OIDC_CLIENT_ID")]
        oidc_client_id: Option<String>,
        /// A CA certificate (PEM) to verify the identity provider with;
        /// default: the public web PKI roots, built in (not the system's
        /// store).
        #[arg(long, env = "FERRITOR_OIDC_CA")]
        oidc_ca: Option<PathBuf>,
        /// A scope to ask for past `openid` (repeatable): `profile`, or what
        /// your provider puts the groups claim under.
        #[arg(
            long = "oidc-scope",
            env = "FERRITOR_OIDC_SCOPES",
            value_delimiter = ' '
        )]
        oidc_scopes: Vec<String>,
    },
    /// Work with an audit log offline (no server involved).
    #[command(subcommand)]
    Audit(Audit),
    /// A compliance report for a period: the audit logs verified (as `audit
    /// verify`), what happened in it from them (unseals and seals, inits
    /// and rekeys, KEK rotations and destroys, namespaces, issuing keys,
    /// policy changes, new versions of secrets flagged for rotation; who
    /// and when), and the ages now from the server (the root key, each
    /// active KEK, the flagged secrets). Refused unless complete: every
    /// chain verified, the logs covering the period, the server unsealed;
    /// see --partial. Report on closed files: a running server's file ends
    /// in an open chain, so rename it, send SIGHUP (which ends its chain
    /// and opens a new file) and give the renamed one.
    Report {
        /// The period's start: `2026-10-01` (midnight UTC) or an RFC 3339
        /// time.
        #[arg(long, value_parser = parse_time)]
        since: crate::report::Given,
        /// The period's end, excluded (same forms). Default: the logs' last
        /// entry.
        #[arg(long, value_parser = parse_time)]
        until: Option<crate::report::Given>,
        /// An audit log file (repeatable: every server's, every rotated
        /// file of the period; `.gz` not read, decompress first).
        #[arg(long = "audit-log", required = true, value_name = "FILE")]
        audit_logs: Vec<PathBuf>,
        /// The servers' audit public key (PEM; repeatable for a key change),
        /// as for `audit verify`.
        #[arg(long, required = true)]
        public_key: Vec<PathBuf>,
        /// text (sections, for reading) or json (everything, for keeping).
        #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
        format: ReportFormat,
        /// Output an incomplete report too (a chain not proven, logs not
        /// covering the period, a sealed server), its gaps stated first.
        #[arg(long)]
        partial: bool,
    },
    /// Replace the root key and its shares (two phases: submit, then verify).
    #[command(subcommand)]
    Rekey(Rekey),
    /// Print a secret's value (raw bytes).
    Get {
        path: String,
        /// A specific version (from 1) instead of the latest. Leave it out
        /// for the latest; 0 is rejected rather than quietly meaning latest.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        version: Option<u32>,
    },
    /// Store the next version of a secret: all of stdin, byte for byte, or
    /// one line at a hidden prompt on a terminal.
    Put {
        path: String,
        /// Store an empty value. Refused by default: empty input from a
        /// script or cron job (stdin closed or `< /dev/null`) is far more
        /// likely an accident than an intended value.
        #[arg(long)]
        allow_empty: bool,
        /// Check-and-set: store only if the latest version is still this
        /// one (as read with `ferritor get`), so a concurrent change isn't
        /// silently overwritten. 0: only if the secret doesn't exist yet.
        #[arg(long, value_name = "VERSION")]
        expected_version: Option<u32>,
        /// Set a label on the secret with this put (repeatable): plain
        /// metadata, not encrypted, so never a secret. Needs the `label`
        /// permission too.
        #[arg(long = "label", value_name = "KEY=VALUE", value_parser = parse_label)]
        labels: Vec<(String, String)>,
    },
    /// Make up a secret's value on the server, from a generate profile (the
    /// server's config; `default`: 32 characters of every printable ASCII
    /// character), and store it as the next version, as `put` would. Prints
    /// the version, never the value: `ferritor get` reads it. Running it
    /// again stores a new value. Needs the write permission.
    Generate {
        path: String,
        /// The generate profile; default `default`. The server reached must
        /// have it.
        #[arg(long, value_name = "NAME")]
        profile: Option<String>,
        /// Check-and-set, as `put`'s: 0 generates only if the secret
        /// doesn't exist yet, so an existing value is never replaced.
        #[arg(long, value_name = "VERSION")]
        expected_version: Option<u32>,
        /// Set a label on the secret with it (repeatable), as `put`'s:
        /// `--label ferritor.rotation=true` (or a rotation class of the
        /// server's, `=pci`) to be reminded to rotate it.
        #[arg(long = "label", value_name = "KEY=VALUE", value_parser = parse_label)]
        labels: Vec<(String, String)>,
    },
    /// Delete every version of a secret, or with --version one of them.
    /// Restorable with `ferritor restore` until the server purges it (after
    /// its deletion retention); until then it's also in any backup.
    Delete {
        path: String,
        /// Only this version (from 1; see `ferritor versions`), the others
        /// staying. Deleting the latest makes the newest live one left the
        /// latest.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        version: Option<u32>,
    },
    /// Bring a deleted version back (undo a delete, or a trim under the
    /// server's max_versions), within the server's deletion retention.
    /// Without --version it undoes a delete: it restores the newest deleted
    /// version, only while the secret has no live version; older ones stay
    /// deleted.
    Restore {
        path: String,
        /// The deleted version to restore, alongside any live one (for an
        /// older or trimmed version). Leave it out to undo a delete.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        version: Option<u32>,
    },
    /// Show a secret's history, newest first: every version still stored,
    /// live or deleted (restorable with `ferritor restore --version` until
    /// purged). Metadata only, never values.
    Versions { path: String },
    /// List the latest version of every secret below a prefix.
    List {
        #[arg(default_value = "")]
        prefix: String,
        /// Only secrets with this label (repeatable: every one must match).
        #[arg(long = "label", value_name = "KEY=VALUE", value_parser = parse_label)]
        labels: Vec<(String, String)>,
        /// Only secrets with the rotation flag (ferritor.rotation), whatever
        /// its class: `--label ferritor.rotation=pci` for one class.
        #[arg(long)]
        flagged: bool,
        /// Only secrets with the rotation flag past their class's maximum
        /// age (the server's rotation_max_age_days for `true`, its
        /// `[rotation_class]` for a class); with --older-than, older than that
        /// instead (an age cutoff: the overdue ones included, to see what's
        /// coming up).
        #[arg(long)]
        overdue: bool,
        /// Only secrets whose latest version is at least this old, in days
        /// (`60d`, 1 to 3650d): flagged or not, unless --flagged or
        /// --overdue.
        #[arg(long, value_name = "DAYSd", value_parser = parse_days)]
        older_than: Option<u32>,
    },
    /// Show or change a secret's metadata: when it was created and last
    /// updated, its versions, and its labels (custom key=value metadata,
    /// plain and not encrypted: never put a secret in one).
    #[command(subcommand)]
    Metadata(Metadata),
    /// Dynamic credentials: a database login made for you, and dropped when
    /// its lease ends. What can be issued is the server's config
    /// (`[dynamic]`): each role has a path.
    #[command(subcommand)]
    Lease(LeaseCommand),
}

#[derive(Debug, Subcommand)]
pub enum LeaseCommand {
    /// Make a login of the role at the path, and print it with its lease.
    /// The password is shown this once: lost, issue again. Needs the issue
    /// permission on the path.
    Issue {
        /// The role's path.
        path: String,
        /// text (`name: value` lines) or json (as the JSON API answers).
        #[arg(long, value_enum, default_value_t = IssueFormat::Text)]
        format: IssueFormat,
    },
    /// Move one of your own leases' expiry on by the role's ttl, at most to
    /// its longest life; the login stays the same. Needs the issue
    /// permission.
    Renew {
        /// The role's path.
        path: String,
        /// The lease, as `ferritor lease issue` printed it.
        lease: String,
    },
    /// End a lease now: its sessions on the database are closed and its
    /// login dropped. Your own (the issue permission), or with --any
    /// anyone's.
    Revoke {
        /// The role's path.
        path: String,
        /// The lease (`ferritor lease list` shows them).
        lease: String,
        /// Someone else's lease too. Needs the revoke permission on the
        /// path instead.
        #[arg(long)]
        any: bool,
    },
    /// Forget a lease whose login no server can drop, because its database
    /// is gone from the servers' config or was moved there. The login may
    /// still exist on the old one. Needs the forget_lease permission.
    Forget {
        /// The role's path.
        path: String,
        /// The lease (`ferritor lease list` shows them), already ended.
        lease: String,
    },
    /// List the leases of a role, or of every role below a prefix: who has
    /// a login and until when, never its password. Needs the revoke
    /// permission.
    List {
        /// A role's path, or a prefix (default: every role).
        #[arg(default_value = "")]
        path: String,
    },
}

/// `ferritor lease issue`'s output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum IssueFormat {
    Text,
    Json,
}

#[derive(Debug, Subcommand)]
pub enum Metadata {
    /// Show a secret's metadata (never its value).
    Get { path: String },
    /// Set labels on a secret (added, or replacing a label's value).
    Set {
        path: String,
        #[arg(required = true, value_name = "KEY=VALUE", value_parser = parse_label)]
        labels: Vec<(String, String)>,
    },
    /// Remove labels from a secret (absent ones are fine).
    Unset {
        path: String,
        #[arg(required = true, value_name = "KEY")]
        keys: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ScheduleCommand {
    /// Stop a task on every server, scheduled or by hand: none claims it,
    /// `ferritor purge` or `rewrap` is refused, and a run under way ends at
    /// its next batch. For an incident: purge deletes for good, and
    /// deleted versions are the only way to restore. Pausing purge returns
    /// once no batch is in flight: from then on nothing purges.
    Pause {
        #[arg(value_parser = ["purge", "rewrap"])]
        task: String,
    },
    /// Let a paused task run again (at once, if it's due).
    Resume {
        #[arg(value_parser = ["purge", "rewrap"])]
        task: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum IdentityCommand {
    /// Create the issuing CA (once): a new key, wrapped by the root key.
    Init,
    /// Replace the issuing key with a new one. The old one's certificates
    /// stay trusted until they expire, unless --now.
    Rotate {
        /// Cut the old key off at once (it may be compromised), with every
        /// retired one: nothing they signed is trusted from now on, so every
        /// workload exchanges again.
        #[arg(long)]
        now: bool,
    },
    /// Show every issuing key and its state.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum NamespaceCommand {
    /// Create a namespace (or re-create a deleted one), with its first KEK.
    Create {
        /// The namespace: one path segment, the first of its secrets' paths.
        name: String,
        /// Set a label on it (repeatable): plain metadata, never a secret.
        #[arg(long = "label", value_name = "KEY=VALUE", value_parser = parse_label)]
        labels: Vec<(String, String)>,
        /// Recovery: recreate a namespace the keys database lost while its
        /// secrets remain (a failover lost its creation, and no backup has
        /// it), with its first KEK past every lost version. Run it against
        /// a server still holding the lost KEKs, after every server has
        /// refreshed, then `ferritor rewrap` there. If a keys backup has the
        /// namespace, restore that instead.
        #[arg(long)]
        past_lost_keks: bool,
    },
    /// Delete an empty namespace, destroying its KEKs: every backup of its
    /// secrets becomes undecryptable. Irreversible. Only once it has no
    /// secret at all, deleted ones included: delete them, wait out the
    /// server's retention (purge_deleted_after_days), `ferritor purge`, then
    /// delete it. Needs the destroy_kek permission too. Safe to repeat.
    Delete {
        /// The namespace to delete.
        name: String,
    },
    /// List every namespace, live and deleted.
    List,
    /// Show a namespace: its state, KEKs, KEK floor and labels.
    Get {
        /// The namespace to show.
        name: String,
    },
    /// Set labels on a namespace (added, or replacing a label's value).
    Label {
        /// The namespace to label.
        name: String,
        /// Labels to set (added, or replacing a label's value).
        #[arg(required = true, value_name = "KEY=VALUE", value_parser = parse_label)]
        labels: Vec<(String, String)>,
    },
    /// Remove labels from a namespace (absent ones are fine).
    Unlabel {
        /// The namespace to change.
        name: String,
        /// Label keys to remove.
        #[arg(required = true, value_name = "KEY")]
        keys: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// List the config rules and the stored policies.
    List {
        /// Only the rules naming this identity (patterns covering it
        /// included), or this exact `<prefix>/*` pattern.
        #[arg(long)]
        identity: Option<String>,
    },
    /// Show one rule: a stored policy, or a config rule (`config:…`).
    Get {
        /// The policy's name.
        name: String,
    },
    /// Create or replace one stored policy.
    Put {
        /// The policy's name (secret-path rules, e.g. apps/billing-read).
        name: String,
        /// The identity it grants to (the `<name>` of `ferritor://<name>`),
        /// or `<prefix>/*` for every identity below the prefix.
        #[arg(long)]
        identity: String,
        /// A secret action to grant (repeatable): read, write, delete,
        /// list, label, issue, revoke.
        #[arg(long = "action", required = true, value_parser = parse_secret_action)]
        actions: Vec<ferritor_core::policy::SecretAction>,
        /// A path prefix it applies to, as whole segments (repeatable).
        #[arg(long = "path", required_unless_present = "all_paths")]
        paths: Vec<String>,
        /// Every path instead.
        #[arg(long, conflicts_with = "paths")]
        all_paths: bool,
        /// What it's for (plain text, at most 1 KiB).
        #[arg(long, default_value = "")]
        description: String,
        /// Check-and-set: 0 only creates; N only replaces version N.
        #[arg(long, value_name = "VERSION")]
        expected_version: Option<u32>,
    },
    /// Delete one stored policy (absent is fine).
    Delete {
        /// The policy's name.
        name: String,
        /// Only if it's still at this version.
        #[arg(long, value_name = "VERSION")]
        expected_version: Option<u32>,
    },
    /// Make the stored policies match a file, in one atomic call: create
    /// and replace what it lists, and with --prune delete the rest. The file
    /// is checked here first (unknown keys and actions, admin actions, an
    /// invalid name or path), so a typo is refused before anything is sent.
    Apply {
        /// The policies: TOML (`[[policy]]` entries, as in ferritor.toml plus
        /// `name` and `description`) or JSON (`{"policies": [...]}`, the
        /// JSON API's apply body); `-` reads stdin.
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: PathBuf,
        /// Delete every stored policy the file doesn't list. Also the repair
        /// for a stored set that doesn't verify.
        #[arg(long)]
        prune: bool,
        /// Show what would change; change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Only if the stored set is still at this revision.
        #[arg(long, value_name = "REVISION")]
        expected_revision: Option<u64>,
    },
    /// Who may do what: every grant of the config rules and the stored
    /// policies together, one per identity, action, scope and rule, for an
    /// access review (the inverse of `check`). Refused unless complete:
    /// unsealed with the stored policies in force, and secured mode; see
    /// --partial. The config rules are this server's: review each server
    /// whose config may differ (the config fingerprint tells them apart).
    Review {
        /// Only the grants naming this identity (patterns covering it
        /// included), or this exact `<prefix>/*` pattern.
        #[arg(long)]
        identity: Option<String>,
        /// Only the grants on this secret or prefix (or an enclosing one, or
        /// every path), and on prefixes below it, each marked `on` or
        /// `below`. Admin grants are left out.
        #[arg(long)]
        path: Option<String>,
        /// table (tab-separated, for reading), csv (a header row, for a
        /// spreadsheet) or json (with what it was computed from).
        #[arg(long, value_enum, default_value_t = ReviewFormat::Table)]
        format: ReviewFormat,
        /// Output an incomplete review too (sealed, the stored policies not
        /// verifying, or dev mode), warning on stderr.
        #[arg(long)]
        partial: bool,
    },
    /// Whether an identity may do an action, and which rules grant it. Exit
    /// status 0 if allowed, 1 if not.
    Check {
        #[arg(long)]
        identity: String,
        /// Any action name (read, write, rotate, …).
        #[arg(long)]
        action: String,
        /// For a secret action: the secret or prefix (default: every secret).
        #[arg(long)]
        path: Option<String>,
    },
}

/// `ferritor report`'s output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum ReportFormat {
    Text,
    Json,
}

/// `2026-10-01` (midnight UTC) or an RFC 3339 time.
fn parse_time(arg: &str) -> Result<crate::report::Given, String> {
    crate::report::Given::parse(arg)
        .ok_or_else(|| format!("`{arg}` is neither a date (2026-10-01) nor an RFC 3339 time"))
}

/// `ferritor policy review`'s output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum ReviewFormat {
    Table,
    Csv,
    Json,
}

fn parse_secret_action(
    arg: &str,
) -> Result<ferritor_core::policy::SecretAction, ferritor_core::policy::PolicyError> {
    ferritor_core::policy::SecretAction::parse(arg)
}

/// A `key=value` label argument, checked like the server checks it.
fn parse_label(arg: &str) -> Result<(String, String), ferritor_core::labels::LabelError> {
    ferritor_core::labels::parse_pair(arg)
}

/// `<n>d`: a number of days, 1 to 3650 (the server checks the range too).
fn parse_days(arg: &str) -> Result<u32, String> {
    let days = arg
        .strip_suffix('d')
        .and_then(|n| n.parse::<u32>().ok())
        .ok_or_else(|| format!("`{arg}` is not a number of days like `60d`"))?;
    if (1..=3650).contains(&days) {
        Ok(days)
    } else {
        Err(format!("`{arg}` must be from 1d to 3650d"))
    }
}

#[derive(Debug, Subcommand)]
pub enum Audit {
    /// Check an audit log (stdin, as the server wrote it) for tampering:
    /// every line's link to the one before, and every signature. Prints one
    /// line per chain (one per server run): complete (ends with a signed
    /// chain_end), open (the last chain, not ended: a running or crashed
    /// server), unterminated, unverifiable or broken.
    ///
    /// Exit status: 0 if every entry is covered by a signature; 2 if nothing
    /// is broken but something is unproven (an open, unterminated or
    /// unverifiable chain, or lines outside any chain); 1 if broken.
    Verify {
        /// The server's audit public key (PEM: `openssl pkey -in
        /// audit-key.pem -pubout`). Repeat it for a log spanning a key
        /// change: each chain is checked with the key it names.
        #[arg(long, required = true)]
        public_key: Vec<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum Rekey {
    /// Start a rekey to a new share count and threshold.
    Start {
        #[arg(long, default_value_t = 5)]
        shares: u32,
        #[arg(long, default_value_t = 3)]
        threshold: u32,
        /// Change how the root key is protected, for every server: `shamir`
        /// (the shares alone), `awskms` or `gcpkms` (wrapped by the
        /// answering server's configured KMS key too, the provider it's
        /// configured with). Without it, the rekey keeps the deployment's,
        /// and is refused through a server configured otherwise.
        #[arg(long, value_parser = ["shamir", "awskms", "gcpkms"])]
        seal: Option<String>,
    },
    /// Submit one current share (stdin). The last one prints the new shares.
    Submit {
        #[arg(long)]
        nonce: String,
    },
    /// Submit one of the new shares (stdin). The last one commits the rekey.
    Verify {
        #[arg(long)]
        nonce: String,
    },
    /// Abandon the rekey; the current shares keep working.
    Cancel {
        #[arg(long)]
        nonce: String,
    },
}
