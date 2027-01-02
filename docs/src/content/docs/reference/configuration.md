---
title: 'Configuration'
description: 'Dev and secured mode, every setting in ferritor.toml with its default, environment variables, and what reloads without a restart.'
seo:
  title: 'ferritor configuration reference: every setting'
---

The server reads an optional `ferritor.toml` in its working directory,
overridden by `FERRITOR_*` environment variables (nested keys with `__`, e.g.
`FERRITOR_TLS__CERT`), setting by setting, at startup and at every reload:
a variable wins over the file, the file over the default. Policies can only
come from `ferritor.toml`. No setting is an argument: `--version` and
`--help` print and exit, [`--check-config`](#checking-a-config) checks the
config and exits, and any other is refused (exit code 2) before anything is
read, rather than ignored (a command line is any local user's to read, and
the database URLs carry passwords). In a pod, put what takes a restart (the
listeners, the databases, `[metrics]`) in its environment and what reloads
in the ConfigMap: a change to the pod's spec restarts the server anyway.

The file may also be `ferritor.json`, `.yaml`, `.yml`, `.ini`, `.ron` or
`.json5`, looked for in that order, the first one found used. A name that
isn't a regular file (a directory, a named pipe) is passed over for the
next, never waited on. A regular file named `ferritor` with no extension
(the CLI, say) means no settings file, as it always has: it's never read,
none of the names is looked for, and the server runs on the environment
alone, logged loudly; rename or move it to use `ferritor.toml`. A settings
file that can't be read (its permissions, say) is logged loudly and passed
over for the environment alone, as if there were none: at startup the server starts only if the
environment holds every required setting (both database URLs, say), and
while it runs the file is read again once it can be. Which settings file
is in force (or none) changes only at `SIGHUP` or a restart: a reload on a
change reads that one alone, so one being replaced (removed, then written)
never hands the server to the next name meanwhile, and another appearing
changes nothing until then.

**`ferritor.example.toml`** documents every setting with its default: copy it
to `ferritor.toml` (gitignored) and edit. As shipped it's a dev-mode config;
uncommenting `[tls]`, the `[[policy]]` entries, `audit_signing_key` and
`audit_file` together makes it secured. A test loads it in both forms, so it stays
accurate.

In production you need only this file and/or the `FERRITOR_*` variables. The
`.env` file is for development, and only a **debug build** of the server
loads it (dotenvy searches the working directory and then every parent
directory for one, so a release build could otherwise pick up another
application's `.env`). Its `KEYS_DATABASE_URL`/`DATA_DATABASE_URL` are for
the build and the tests (see [development](/contributing/development)), not the
server.

## Two modes, nothing in between

| | dev | secured |
|---|---|---|
| Configured by | no `[tls]`, no `[[policy]]` | `[tls]`, at least one `[[policy]]`, `audit_signing_key`, and `audit_file`, `[audit_otlp]` or `[audit_syslog]` |
| Transport | plaintext | TLS, client certificate required |
| Authorization | everyone may do everything | the policy |
| Listens on | loopback only | any address |
| Audit log | chained, signed only with `audit_signing_key`; on stdout unless `audit_file`, `[audit_otlp]` or `[audit_syslog]` | chained and signed, in `audit_file`, at `[audit_otlp]`'s collector, to `[audit_syslog]`, or several |
| The server's log | stderr | stderr |

Anything in between (TLS without a policy, a policy without TLS, secured
without a signing key, or with nowhere for the audit log) refuses to start. Dev mode is for trying ferritor out
and for development: anyone who can reach it can seal it, rotate, start a
rekey or submit fake shares, and real shares cross it in plaintext. Plaintext
serving also answers only requests *addressed* to `localhost` or a loopback
IP (421 otherwise), since listening on loopback alone doesn't stop DNS
rebinding from a browser on the same machine.

## Settings

| Key | Default | |
|---|---|---|
| `listen_addr` | `127.0.0.1:7070` | gRPC and the JSON API, one port. Loopback only in dev mode. |
| `keys_database_url` | (required) | The keys database. |
| `data_database_url` | (required) | The data database. |
| `keys_database_max_connections`, `data_database_max_connections` | 10 each | The most connections each pool opens (at least 1). A put holds a data-database connection for its whole transaction, so the data pool caps the writes in flight; past it, requests wait for a connection, up to `database_timeout_ms`, then `UNAVAILABLE`. Every server opens its own pools: keep the sum over all servers below Postgres's `max_connections` (100 by default). |
| `database_timeout_ms` | 5000 | Upper bound on any one database call (client side), the pool's acquire timeout and Postgres's `statement_timeout`. |
| `lock_timeout_ms` | 2000 | How long to wait for a lock another transaction holds (a put to the same path, an unconfirmed rekey commit, a KEK floor raise). Must be above 0 and below `database_timeout_ms`. |
| `purge_deleted_after_days` | 30 | How long a deleted version can still be restored before purge may remove it. Past it, the next purge removes it: the servers run one every `purge_interval_minutes`, unless every one is sealed, the purge is paused, or its runs fail. 0 warns at startup. |
| `max_versions` | 10 | Live versions kept per path; each put marks older ones deleted. 0 keeps all. |
| `keyring_refresh_secs` | 60 | How often an unsealed server reloads its KEKs, to follow rotations by other servers. 0 turns the periodic refresh off. |
| `policy_refresh_secs` | 5 | How often an unsealed server checks whether the stored policies changed (one tiny read), reloading them if so: the longest a change through another server takes to reach this one. 0 turns the poll off. (Separately, every server re-reads and re-verifies the whole set once a minute, on its own schedule.) |
| `shutdown_delay_secs` | 0 | On the first SIGINT/SIGTERM, how long to keep serving while reporting not ready before draining (at most 300). See [operations](/operations/running). |
| `rotation_max_age_days` | 90 | Rotation reminders: how many days a secret with the rotation flag (`ferritor.rotation=true`, see [secrets](/guides/secrets#metadata-and-labels)) may go without a new version, counted from its current version's creation; a class's secrets go by its own (below). A reminder only: nothing is refused for age. 1 to 3650. |
| `kek_max_age_days` | 365 | How many days a namespace's active KEK may live before a rotation is due. 1 to 3650. |
| `root_key_max_age_days` | 365 | How many days the root key may go without a rekey (which needs the share holders). 1 to 3650. |
| `rotation_warn_days` | 14 | How many days before its maximum something counts as due soon: 1 to 3650, and below the shortest of the three maximums and of every rotation class. |
| `purge_interval_minutes` | 1440 | Scheduled tasks ([operations](/operations/running#scheduled-tasks)): how often purge runs, removing deleted versions past `purge_deleted_after_days`. 1 to 43200. Every server shares one schedule, through the data database: a task runs once per interval, on whichever server claims it, which sets the next due time from its own setting, so keep it alike on every server. |
| `rewrap_interval_minutes` | 60 | How often rewrap runs, moving DEKs to each namespace's active KEK and retiring the KEK versions no row uses any more. 1 to 43200. |
| `audit_signing_key` | (secured: required) | Ed25519 private key, PKCS#8 PEM, signing the audit log's checkpoints. Startup warns if group or others can read it. |
| `audit_file` | (secured: it, `[audit_otlp]` or `[audit_syslog]`; dev: stdout) | The file the audit log is appended to, created `0600` (startup warns if an existing one is readable by group or others). Reopened on SIGHUP, for rotation ([audit log](/operations/audit#the-file)). The server won't start if it can't open it, and refuses requests while it can't write to it. |
| `audit_file_max_bytes` | (unset: no rotation by size) | Rotate `audit_file` once it holds this many bytes (at least 1 MiB): renamed `<audit_file>.1`, older ones moving up, a new file started, each holding whole chains. For where nothing else rotates it (a pod). |
| `audit_file_keep` | 5 | With `audit_file_max_bytes`: rotated files kept, 1 to 1000; the oldest is dropped. The file takes at most about `(audit_file_keep + 1) × audit_file_max_bytes`. |
| `audit_file_sync` | false | `fsync` `audit_file` after every batch of entries, before they count as recorded, so a host crash or power loss loses none of them. A batch whose sync fails is refused, though its entries may still be on disk ([audit log](/operations/audit#fails-closed)). `true` needs `audit_file`. Several times slower reads ([performance](/operations/performance#where-the-time-goes)). Read at startup. |
| `[audit_otlp]` | (secured: it, `audit_file` or `[audit_syslog]`) | The audit log to an OpenTelemetry collector, OTLP log records over gRPC: `endpoint` (`https://`, or `http://` on loopback), optional `ca`, `cert` and `key` (PEM; `cert` and `key` together). An entry counts as recorded once the collector has acknowledged it; one that's down refuses requests ([audit log](/operations/audit#over-otlp)). Read at startup. |
| `[audit_syslog]` | (secured: it, `audit_file` or `[audit_otlp]`) | The audit log to syslog, one message per line: `socket` (the local daemon's datagram socket, `/dev/log`) or `endpoint` (a collector: `tls://host:port`, RFC 5425, or `tcp://` on loopback), one of them; with `tls://`, optional `ca`, `cert` and `key` (PEM; `cert` and `key` together); `facility` (`authpriv`; one of `user`, `mail`, `daemon`, `auth`, `syslog`, `lpr`, `news`, `uucp`, `cron`, `authpriv`, `ftp`, `local0` to `local7`; not `kern`, the kernel's, nor an alias such as `security`). An entry counts as recorded once it's sent; a send that fails refuses requests. Syslog acknowledges nothing: what the daemon drops by its rate or size limits goes unnoticed, so set those ([audit log](/operations/audit#to-syslog)). Read at startup. |

`[tls]` (secured mode):

| Key | Default | |
|---|---|---|
| `cert`, `key` | (required) | The server's certificate chain and key (PEM). |
| `client_ca` | (required) | The CAs (PEM) whose client certificates are accepted. List only the CAs that issue client certificates. |
| `crl` | (none) | One PEM file with a CRL from each client CA. Without it no certificate can be revoked. See [TLS](/guides/tls). |
| `max_connection_age_secs` | 3600 | Connections are recycled after this long (hygiene; expiry is enforced per request regardless). |
| `connection_age_grace_secs` | 30 | How long a connection past its age may finish in-flight calls. |

`[rate_limit]` (both modes; see [operations](/operations/running#rate-limits) for
sizing and what each limit answers):

| Key | Default | |
|---|---|---|
| `server_max_in_flight` | `2 × data_database_max_connections + 16` | Calls running at once on this server, all callers together (at least 1). One over it waits for a slot, up to `database_timeout_ms`, then `UNAVAILABLE`; a client that leaves while waiting takes its call with it. Read at startup only. |
| `max_in_flight` | `max(1, server_max_in_flight / 4)` | Calls running at once per identity; one more is refused (`RATE_LIMITED`). 0: no limit. |
| `requests_per_second` | 0 | Requests per second per identity, with `burst` at once above it; over it, refused with when to retry. 0: no rate limit; at most 1,000,000. |
| `burst` | twice the rate | Only with a rate (at least 1). |
| `max_watch_streams` | 256 | [Watch streams](/guides/secrets#watching) open at once per identity (they last as long as their clients, so they aren't calls in flight); one more is refused (`WATCH_FULL`, `limit: identity`). 0: no limit but the server's 4,096; at most 4,096. Raise it for an identity many replicas share, each with a stream. |

`[[rate_limit.identity]]`: an identity's own limits, taking priority over the
default: `identity` (exact, or a prefix by whole segments, like policy
paths; the most specific entry wins, and each identity under a prefix has
counters of its own), and any of `max_in_flight`, `requests_per_second`,
`burst`, `max_watch_streams`; a field left out is the default's (an entry with its own rate but
no burst gets twice its rate). No `max_in_flight` may be above
`server_max_in_flight`, and an identity may be listed once.

Always on, not configurable: per identity, 10 denied requests a second (a
burst of 50); and per certificate that names no caller (each request with
one is refused and audited), 1 a second (a burst of 5), past which its
requests are refused without an audit entry. Every limit is per server
([operations](/operations/running#rate-limits)).
Admin calls the config rules allow are never limited, so an operator can
always seal; requests in dev mode have no identity, so only the
server-wide cap applies to them.

<a id="identity"></a>`[identity]` (secured mode only; see [workload identity](/guides/workload-identity)):
short-lived client certificates in exchange for a platform's tokens.

| Key | Default | |
|---|---|---|
| `listen_addr` | (required) | The exchange's own listener (TLS with the server's certificate, no client certificate asked); not `listen_addr`'s. Read at startup only. |
| `lifetime_secs` | 3600 | How long an issued certificate lives, 60 to 86,400, never past its token's `exp` (a `login` issuer's may be). The issuers' default; each may set its own. Read at startup only. |

`[[identity.issuer]]`, one trusted token issuer (at least one):

| Key | Default | |
|---|---|---|
| `name` | (required) | One path segment: the first segment of every identity it maps to, reserved for it (no `[[policy]]` may name an identity under it, unless it's a `login` issuer). Unique. |
| `issuer` | (required) | Its tokens' `iss`, exactly. Unique. |
| `audience` | (required) | What their `aud` must contain. |
| `jwks_file`, `jwks_url` | (one required) | Its public keys (a JWKS): a file, or an `https://` URL fetched every 10 minutes. |
| `jwks_ca` | public web PKI roots | With `jwks_url` only: the CA (PEM) to verify it with. |
| `max_token_age_secs` | 86400 | The oldest token accepted, by `iat`: 1 to 31 days. |
| `exchange_burst` | 10 | Exchanges per identity at once, refilled at one a second: 1 to 10,000. Raise it to a deployment's replica count when many share an identity and start together ([workload identity](/guides/workload-identity#the-exchange)). |
| `not_before` | (none) | RFC 3339: refuse its certificates issued before this. |
| `login` | false | People signing in ([`ferritor login --oidc`](/guides/sso-login)), not workloads: `[[policy]]` rules may name its identities, admin actions included, and its certificates live `lifetime_secs` even past the token's `exp`. |
| `lifetime_secs` | `[identity]`'s, 7200 for `login` | How long its certificates live, 60 to 86,400. |

`[[identity.issuer.map]]`, at least one per issuer, in order (the first
whose `require` holds decides): `identity`, a template starting with the
issuer's `name` and `/`, with `{claim}` placeholders that each fill a
whole segment (`/` or the end on both sides); `require`, a list of `{ claim = "…", one_of = ["…"] }`,
each claim text or a list of texts (a person's `groups`: any item may be one of them), each claim at most once.

`[[identity.revoke]]`: `identity` (under a configured issuer) and
`not_before` (RFC 3339): its certificates issued before are refused.

<a id="seal"></a>`[seal]`: how the root key is opened at start (see
[key management](/operations/key-management#auto-unseal)). Read at startup only;
switching providers takes a rekey.

| Key | Default | |
|---|---|---|
| `provider` | `shamir` | `shamir`: the operators' shares unseal every server after every start. `awskms` or `gcpkms`: a server unseals itself through AWS KMS or Google Cloud KMS (the shares stay the recovery shares); needs that provider's section (`[seal.awskms]`, `[seal.gcpkms]`) and no other's, and a build with its feature (`aws-kms`, `gcp-kms`, both on by default). |

`[seal.awskms]`:

| Key | Default | |
|---|---|---|
| `key_id` | (required) | The KMS key: its ARN (recommended in production), or an alias ARN (resolved at every call, so whoever can retarget the alias picks the key). Every call names it. |
| `region` | the ARN's | Needed only when `key_id` isn't an ARN. |
| `endpoint` | the region's | Rarely needed: a VPC endpoint without private DNS (with it, the region's usual name already reaches it from inside the VPC), or `http://` on loopback only (a test double): the root key is in `Encrypt`'s request. Loopback is an IP literal or `localhost`, never decided by DNS. |

Credentials are the AWS SDK's usual chain, never in this file: the
environment (`AWS_PROFILE`, `AWS_ACCESS_KEY_ID`, …), the shared config
with Identity Center sessions, EKS Pod Identity or IRSA, an EC2 instance
profile. Each KMS call ends within 5 seconds, its own retry included.

`[seal.gcpkms]`:

| Key | Default | |
|---|---|---|
| `key_name` | (required) | The key's resource name, `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`: never a version (decrypt finds it from the ciphertext). Cloud KMS has no aliases: every call names this key. |
| `endpoint` | `https://cloudkms.googleapis.com` | Rarely needed: a Private Service Connect endpoint, or `http://` on loopback only (a test double): the root key is in `encrypt`'s request. Loopback is an IP literal or `localhost`, never decided by DNS. |

Credentials are Google's Application Default Credentials, never in this
file: GKE Workload Identity or a VM's service account (the metadata
server), `GOOGLE_APPLICATION_CREDENTIALS` (a key file, or a workload
identity federation config), or `gcloud auth application-default login`
for development. The server's identity needs
`roles/cloudkms.cryptoKeyEncrypterDecrypter` on the key, nothing else.
They're loaded at the first auto-unseal attempt, not at startup: a
credentials file that's missing or unreadable (a secret mounted late)
makes the attempt `denied`, tried again every minute, and the server
starts sealed meanwhile, so the shares still unseal it. Each KMS call ends
within 5 seconds, its own retry (after 200 ms) included.

<a id="metrics"></a>`[metrics]`: how metrics leave the server (see
[monitoring](/operations/monitoring#the-server)). Read at startup only.

| Key | Default | |
|---|---|---|
| `exporter` | (none) | `otlp`: pushed over OTLP, configured by the standard `OTEL_EXPORTER_OTLP_*` variables; refuses to start without `OTEL_EXPORTER_OTLP_ENDPOINT`. `prometheus`: scraped from `listen_addr`. `none`: off. Without it, OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set, off otherwise. |
| `listen_addr` | `127.0.0.1:9464` | Prometheus only: `GET /metrics`, on a listener of its own. Never the main `listen_addr` or `[identity] listen_addr`. |
| `tls` | `false` on loopback, `true` elsewhere | Prometheus only: TLS with the server's certificate, which needs secured mode. `false` off loopback serves plaintext there (a startup warning says so): only on a network you trust with what metrics show. |
| `client_ca` | (none) | Prometheus over TLS only: the CA (PEM) whose client certificates scrapers present. Without it, anyone who reaches the port reads the metrics. |

<a id="rotation-classes"></a>`[rotation_class]`: maximum ages by name, for
secrets under different rules (`ferritor.rotation=pci` is due by `pci`'s
age, `ferritor.rotation=true` by `rotation_max_age_days`). None by default;
reloaded on SIGHUP. A name is lowercase letters, digits, `-` and `_`,
starting with a letter and ending with a letter or digit, at most 32, and
not `true`, `false`, `default` or `unknown` (the gauges' names for `true`'s
secrets and for a class the config lacks); an age is 1 to 3650 days, above
`rotation_warn_days`. The names are yours: ferritor knows no regime's
rules.

```toml
[rotation_class]
pci = 30
sox = 90
iso27001 = 180
```

A write flagging a class the server's config doesn't have is refused
(`UNKNOWN_ROTATION_CLASS`), so keep the classes alike on every server. A
class taken out while secrets still carry it leaves them flagged: they're
counted by the shortest age configured (never dropped from the
reminders), as `class="unknown"` in the gauges, with
`ferritor_secrets_rotation_unknown_class` saying how many and a warning in
the server's log; flag them again (`ferritor list --flagged`) or put the
class back.

<a id="quotas"></a>`[quota]`: at most so many live paths in a namespace
(a path counts while it has a version not deleted, as a listing shows it).
None by default; reloaded on SIGHUP and when the file changes.

| Key | Default | |
|---|---|---|
| `max_paths_per_namespace` | 0 | Live paths each namespace may hold; 0: no limit. At most 50,000. |

`[[quota.namespace]]`: one namespace's own limit, over the default: `name`
and `max_paths` (0: none for it, whatever the default; at most 50,000).
Each name once.

```toml
[quota]
max_paths_per_namespace = 1000

[[quota.namespace]]
name = "billing"
max_paths = 10000
```

A write that would make one more path live in a namespace at its limit (a
put or generate to a new path, or to one with nothing live left; a
restore into a path with nothing live) is refused, `QUOTA_EXCEEDED`, and
stores nothing. A write to a path already live never is, even over a limit
lowered since: a rotation never fails for the quota. Deleting a path's
last live version frees a slot. Checked after the write's own checks (a
check-and-set is still `VERSION_MISMATCH`), and only for a caller allowed
the write. Writes making new paths live in a namespace with a limit take
turns, which a bulk import notices ([secrets](/guides/secrets#quotas)).
Why 50,000: each such write counts the namespace's live paths up to its
limit, and past that the count takes longer than a write should wait
([performance](/operations/performance#quotas)).

A quota is the fleet's, not one server's: a server with a higher limit
lets writes through. Keep `[quota]` alike on every server, and add it only
once every server runs a release that knows it. An older server refuses
`[quota]` in its file (an unknown key): its startup fails, and so does
every reload, a `[[policy]]` revocation's included, until it's upgraded.
Set through the environment instead (`FERRITOR_QUOTA__MAX_PATHS_PER_NAMESPACE`),
an older server loads fine and simply doesn't enforce it.

<a id="generated-secrets"></a>`[[generate_profile]]`: how `ferritor generate`
makes a value ([generated secrets](/guides/secrets#generated-secrets)). Any
number; reloaded on SIGHUP. Without one named `default`, a built-in
`default`: 32 characters of letters, digits and `-_.`, at least one
lowercase, uppercase, digit and one of `-_.`, the first a letter or a digit
(about 193 bits). Those are the characters that need no quoting in a
shell, YAML, a `.env` file or a URL, and no escaping inside a JSON or TOML
string, so a value pasted somewhere unencoded still works, and a leading `-` never reads as an
option. For every printable character, replace it (below).

A profile makes characters (`length`, `charsets`, `first`) or, for a key an
application decodes (a cookie or HMAC key, an AES key), random bytes
written as text (`bytes`, `encoding`): one or the other, never keys of both.

| Key | | |
|---|---|---|
| `name` | required | Lowercase letters, digits, `-` and `_`, 1 to 63 characters; each name once. What `--profile` names. |
| `length` | required for characters | The value's characters, 1 to 100. |
| `charsets` | required for characters | 1 to 16 sets, each `{ chars = "…", min = N }`: its characters (printable ASCII 33 to 126, no space, each once in its set) and the fewest of them a value holds (default 0). A character in two sets is no likelier for it, and counts toward both minimums. |
| `first` | (every charset's) | The characters the first one is drawn from, each also in a charset, each once: a value starting with `-` reads as an option on a command line, and some systems want a password to start with a letter. Uniform over `first`, the rest over every charset. |
| `bytes` | required for bytes | How many random bytes, 10 to 256 (80 bits at least), used as they come from the operating system. |
| `encoding` | required for bytes | How they're written: `"hex"` (lowercase, two characters a byte), `"base64"` (RFC 4648, padded with `=`: 32 bytes are 44 characters) or `"base64url"` (RFC 4648's URL-safe alphabet, `-` and `_`, unpadded: 32 bytes are 43). |

```toml
[[generate_profile]]
name = "token"
length = 40
charsets = [
  { chars = "abcdefghijklmnopqrstuvwxyz0123456789" },
]

[[generate_profile]]
name = "password"
length = 20
charsets = [
  { chars = "abcdefghijklmnopqrstuvwxyz", min = 1 },
  { chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", min = 1 },
  { chars = "0123456789", min = 1 },
  { chars = '!"#$%&*+-=?@^_', min = 2 },     # a literal string: " and \ need no escape
]
first = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

[[generate_profile]]       # the earlier built-in default: all 94 printable characters
name = "default"
length = 32
charsets = [
  { chars = "abcdefghijklmnopqrstuvwxyz", min = 1 },
  { chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", min = 1 },
  { chars = "0123456789", min = 1 },
  { chars = '''!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~''', min = 1 },
]

[[generate_profile]]       # a 256-bit key: `base64 -d` gives the 32 bytes back
name = "key"
bytes = 32
encoding = "base64"
```

Refused at load, so a bad profile stops the server starting (or its
reload), never a generate later: minimums adding up past the length; a
`first` empty, holding a character twice or one no charset has; fewer
than 80 bits (`length × log2` of the distinct characters, the first
character counted by `first`'s: 20 of 70 is about
122, 16 letters and digits about 95, 8 digits about 27, refused); and
minimums so rare that fewer than one value in a hundred meets them (a test
batch, the same at every load), since a value missing one is drawn again
whole; and for bytes, fewer than 10 or more than 256, no `encoding`, or
any of `length`, `charsets` and `first` beside them. Sets holding `"` or `\` are easiest as literal strings, `'…'` or
`'''…'''`. Each server has its own profiles, and refuses a name it doesn't
have rather than use another: keep them alike on every server.

<a id="dynamic-secrets"></a>`[[dynamic.postgres]]`: a PostgreSQL server ferritor
makes logins on ([dynamic secrets](/guides/dynamic-secrets), [PostgreSQL](/guides/dynamic-secrets/postgresql)). Any number;
reloaded with the file. Keep it alike on every server, and add it only once
every server runs 1.6 or later: an older one refuses the unknown key, at
startup and at every reload.

| Key | Default | |
|---|---|---|
| `name` | required | Letters, digits, `-`, `_` and `.`, 1 to 63 characters; each name once. Leases remember their target by it: renamed, or pointed at another server, those it issued stay until it's put back ([changing it](/guides/dynamic-secrets#changing-the-configuration)). |
| `host` | required | One host name or IP address, which the server's certificate must be valid for. Clients are told it too. |
| `port` | 5432 | |
| `database` | required | The database ferritor connects to, and clients are told to. |
| `username` | required | The role ferritor connects as: `CREATEROLE`, and the admin option on every `member_of`; never a superuser. |
| `password_secret` | required | The path of the secret holding its password, read by the server itself at every use. |
| `ca_file` | public CAs | The CA (PEM) the server's certificate must chain to. Read at every connection, so a new one needs no reload. |
| `tls` | `true` | `false` is refused unless `host` is loopback. |

`[[dynamic.postgres.role]]`, below its target, any number (with none, nothing
is issued there, and the leases it has still end):

| Key | Default | |
|---|---|---|
| `path` | required | Where clients issue from, and what policies grant `issue` on; each path once, and never a `password_secret`. |
| `member_of` | required | The database role every login is a member of, and acts as. |
| `ttl_minutes` | 60 | How long a lease lives, and how far from now a renewal moves its end; 1 to 43200 (30 days). |
| `max_ttl_minutes` | 1440 | How long after the issue renewals can move it; `ttl_minutes` to 43200. |
| `connection_limit` | none | Connections each login may have open, 1 to 10000. |
| `max_leases` | 100 | Leases the role may have at once, those still being dropped included; 1 to 10000. |

```toml
[[dynamic.postgres]]
name = "orders"
host = "orders-db.internal"
database = "orders"
username = "ferritor_admin"
password_secret = "infra/orders-db/admin"
ca_file = "/etc/ferritor/orders-db-ca.pem"

[[dynamic.postgres.role]]
path = "orders/db/app"
member_of = "orders_app"
```

`[[policy]]`: the config rules, for the operators (see [policy](/guides/policy);
the applications' grants are stored policies, managed over the API). Each
may have a `name`, shown as `config:<name>` (an unnamed one is `config:<n>`, by
position from 1): each name once, and none an unnamed rule's number, or the
server refuses to start.

A misspelled key in `ferritor.toml` refuses to start (unknown top-level keys,
and unknown keys inside `[tls]`, `[rate_limit]`, `[quota]`, `[identity]`, `[seal]`, `[metrics]`, `[dynamic]`, `[[policy]]` and `[[generate_profile]]`). Environment variables get
no such check: the CLI's `FERRITOR_ADDR`, `FERRITOR_CA`, `FERRITOR_CERT`,
`FERRITOR_KEY`, `FERRITOR_TOKEN_FILE`, `FERRITOR_EXCHANGE` and
`FERRITOR_OIDC_*` share the prefix and may be set in the same shell, so a
misspelled top-level `FERRITOR_…` variable is silently ignored. One naming
a key inside a table (`FERRITOR_RATE_LIMIT__SPEED`) is that table's unknown
key, refused as in the file. On a reload, a
misspelled key leaves the setting it belongs to as it was, and a
misspelled top-level name leaves the setting it was meant to be as it was
([reloading](#reloading-without-a-restart)).

## A secured setup

```toml
listen_addr = "0.0.0.0:7070"
keys_database_url = "postgres://ferritor@keys-db/ferritor_keys"
data_database_url = "postgres://ferritor@data-db/ferritor_data"
audit_signing_key = "/etc/ferritor/audit-key.pem"
audit_file = "/var/log/ferritor/audit.log"

[tls]
cert = "/etc/ferritor/server.pem"
key = "/etc/ferritor/server-key.pem"
client_ca = "/etc/ferritor/client-ca.pem"
crl = "/etc/ferritor/client-ca.crl"     # optional

[[policy]]
name = "ops-admin"
identity = "ops/alice"
actions = ["status", "init", "unseal", "seal", "rekey", "rotate", "rewrap", "purge", "destroy_kek", "namespace", "policy", "identity", "schedule"]   # init, namespace and policy: a fresh deployment needs them
```

The applications' grants then go into stored policies (`ferritor policy
apply`, see [policy](/guides/policy)).

The audit signing key and its public half, for whoever verifies the log:

```sh
openssl genpkey -algorithm ed25519 -out audit-key.pem && chmod 600 audit-key.pem
openssl pkey -in audit-key.pem -pubout -out audit.pub.pem
```

The CLI over TLS: `--addr https://…` with `--ca`, `--cert` and `--key` (or
`FERRITOR_ADDR`, `FERRITOR_CA`, `FERRITOR_CERT`, `FERRITOR_KEY`; see
[CLI](/reference/cli#connecting)).

## Reloading without a restart

The server looks at `ferritor.toml` every 5 seconds, and at the files it
names that a reload reads (the server certificate and key, the CRLs,
`[identity]`'s JWKS files): when one changes (an edit, a ConfigMap's or a
Secret's update, a renewal by cert-manager), it reloads, with no signal.
Each must be a regular file (or a link to one, as a mounted Secret's are):
anything else, a named pipe say, is refused rather than waited on (a
settings file name is passed over instead, as above). A read that takes
over 5 seconds (a network file system that stopped answering) is given up
on, and the file counts as unreadable until a read of it ends: so a file
that hangs delays a reload by those seconds at most, then refuses it
(below). A settings file that can't be read while the server runs refuses
the reload too, never the environment alone in its place.
After a `SIGHUP` whose look for the settings file didn't go in (a new
`ferritor.toml` that doesn't parse, say), the reloads on a change keep
looking, so fixing that file brings it in, until one goes in. Every name
looked at is watched meanwhile, so the file disappearing and coming back
is a change too.

**A reload goes in whole or not at all.** If anything is wrong, nothing of
it goes in and the server keeps running on the config it has: a typo, an
unknown setting, a value a check refuses, a switch between dev and secured
mode, a file that doesn't load (a certificate that isn't its key's or isn't
valid now, a CRL from another CA, a JWKS file that doesn't parse). It logs
`CONFIG NOT RELOADED` with what's wrong, audits the failed reload, sets the
`ferritor_config_refused` gauge to 1 ([monitoring](/operations/monitoring)),
and tries again when a file changes.

- **A restart is no way around it**: startup refuses the same mistakes, and
  the server would stay down. The exceptions are valid changes that take a
  restart: a switch between dev and secured mode, and a new client CA with
  CRLs of its own (a reload checks them against the CA in force). If in
  doubt, ask `--check-config` (below) before anything restarts the server.
- **A mistake holds up everything beside it**, a revocation too: a
  `[[policy]]` taking grants away, or a new CRL, waits while anything else
  is wrong. Check before you save, and look for the audit log's
  `policy_reload` or `revocation_reload` with result `succeeded` after
  taking access away.
- **An identity provider that can't be reached is no mistake**: a
  `jwks_url` is fetched after the reload is in, on its own.

`SIGHUP` reloads too, and is the only way to reopen the audit log's file
or refresh the keyring and the stored policies at once. Either reloads, while serving:

- at `SIGHUP` only, the audit log's file, first: the chain ends in the old
  file and a new one starts at the path, so logrotate can rename it, then
  signal ([audit log](/operations/audit#the-file));
- the `[[policy]]` (each check uses the current one; a call already
  authorized finishes under the old);
- in secured mode, the server certificate and key (new handshakes present
  them, so renewing a short-lived certificate needs no restart) and the CRLs
  (applied to open connections too);
- at `SIGHUP` only, the keyring and the stored policies, in their own task,
  so a policy reload (how access is revoked in a hurry) never waits behind
  them (both have their own refresh too: `keyring_refresh_secs`,
  `policy_refresh_secs`);
- the rotation reminders' ages (`rotation_max_age_days`, `kek_max_age_days`,
  `root_key_max_age_days`, `rotation_warn_days`), for every due date from
  then on;
- the scheduled tasks' intervals (`purge_interval_minutes`,
  `rewrap_interval_minutes`), from the next run this server claims;
- the generate profiles (`[[generate_profile]]`), for every generate from
  then on;
- the dynamic secrets' targets and roles (`[[dynamic.postgres]]`), for every
  issue, renewal and revocation from then on;
- the rate limits but `server_max_in_flight` (a change to it warns, and
  waits for a restart). Counters carry over: a reload doesn't refill
  anyone's burst;
- the quotas (`[quota]`), for every write that starts after it: one in
  flight finishes under the limit it read, so a namespace can end a few
  paths over a limit just added or lowered (as over any limit lowered below
  its use);
- `[identity]` but `listen_addr` and `lifetime_secs`: issuers, their keys,
  mappings and cutoffs, applied to open connections too. Removing the
  section refuses every certificate it issued; adding it needs a restart.
  It goes in with the `[[policy]]`: a request is admitted and authorized by
  one reload or the other, never half of each.

```sh
kill -HUP "$(pidof ferritor-server)"
```

Everything else, the client CA included, needs a restart. Every reload is
audited, with the fingerprints of what's now in force or why it was refused.

### Checking a config

```sh
ferritor-server --check-config
```

Checks the config as startup would and exits: 0 and `ferritor.toml is
valid`, or 1 with what's wrong. It reads the settings, then the files they
name (certificates, keys, CRLs, JWKS files, the audit signing key, the
metrics exporter's `OTEL_*` variables and theirs), and
says which are broken. One mistake can hide another, so check again after
fixing it. Of the audit log's file it only looks whether its directory is
there, not whether the server may write it. It opens no database and no
listener, asks no identity provider or key service, and doesn't look at
what's in the databases (a dynamic target's password, say). Run it where
the server runs: in its working directory, as its user, with its
environment, which goes over the file. A running
server picks up an edit within seconds, so check a copy before it replaces
the file: as `ferritor.toml` in a directory of its own, run from there (the
files it names by a relative path are looked for there too). In a container,
use the server's image with the same mounts and `--check-config` as the
argument.

### Rolling out a change

With more than one server, each with a config file of its own:

1. Check it (`--check-config`).
2. Change one server. The others keep serving.
3. Look at it: `ferritor_config_refused` is 0, its audit log has the
   reload, clients still get what they should. This also catches what no
   check can, a config that's valid but wrong. If it is, put the old file
   back.
4. Change the rest.

Servers sharing one file (a ConfigMap, a Secret) all reload it within a
minute or so, so there's no first one: on Kubernetes, give each change [a
Secret of its own](/getting-started/kubernetes#changing-the-config-one-pod-at-a-time).
To take access away, don't wait for a rollout: change every server at once.

### The audit log's file and the certificate

The audit log's file isn't part of this: if its path can't be opened at a
reopen (the directory gone, the permissions changed), it doesn't stay on
the old file. Every request that needs an audit entry is refused until the
path can be opened, tried again at every entry, and the server logs `AUDIT
LOG NOT REOPENED`: restore access to the path, and it recovers by itself
([audit log](/operations/audit#the-file)).

The server refuses a certificate that isn't valid now (expired, or not yet
valid), at startup and on reload, and warns if a reloaded one expires sooner
than the one it replaces.
