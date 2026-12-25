# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.5.4](https://github.com/ferritor/ferritor/compare/v1.5.3...v1.5.4) - 2026-12-25

### Fixed

- dependencies updated

### Other

- update Cargo.toml dependencies
- bump taiki-e/install-action

## [1.5.3](https://github.com/ferritor/ferritor/compare/v1.5.2...v1.5.3) - 2026-12-20

### Changed

- times through jiff and jiff-sqlx instead of time
- an exchange's audit entry writes not_after in RFC 3339

### Fixed

- a reload never keeps a URL issuer's empty cache, and a new [tls] table whose certificate expires as it goes in leaves the one in force staged again
- of a reload's look at an issuer's jwks_ca and a fetch's, the later decides which keys stay, and mixed policy and CRL changes go in two reloads, narrowing first
- a new [tls] table's certificate goes in before the rest of a reload, and a kept URL issuer's cache takes late keys only from the CA it was kept with
- a reload keeps what went in among the settings it falls back to, an unreadable settings file reloads nothing, and URL issuers' fetches stay their own
- a reload stages the certificate and CRLs, puts them in before or after the [[policy]] as is safe, and keeps only what's in force as in force
- [tls] waits for its [[policy]] to go in, not just to load, and a [tls] whose files don't load leaves the one in force
- a [tls] change waits for its [[policy]], and settings checked together go in whatever their order
- a reload taken setting by setting never takes a setting out, and only a whole load ends a SIGHUP's look
- a setting that doesn't load keeps its previous value, never holding up the rest of a reload

### Other

- a CRL update pruning expired entries waits like any that refuses less, and older logs wrote not_after another way

## [1.5.2](https://github.com/ferritor/ferritor/compare/v1.5.1...v1.5.2) - 2026-12-19

### Other

- *(e2e)* count the retries of the named volumes only
- *(e2e)* Kubernetes 1.37, and waits on what each check needs rather than fixed sleeps

## [1.5.1](https://github.com/ferritor/ferritor/compare/v1.5.0...v1.5.1) - 2026-12-19

### Fixed

- dependencies updated

### Other

- update Cargo.toml dependencies

## [1.5.0](https://github.com/ferritor/ferritor/compare/v1.4.0...v1.5.0) - 2026-12-19

### Added

- quotas per namespace, a limit on live paths
- the server reloads when its files change, and the agent takes [metrics] from flags
- the audit log to syslog
- rotation classes
- generated secrets as random bytes, hex or base64 encoded
- the CSI provider reloads its config in place
- templates pin a version in a placeholder
- *(agent)* reload at the Windows service's paramchange

### Changed

- CLAUDE.md imports AGENTS.md instead of linking to it

### Fixed

- a seal wins over a quota wait's timeout, and a bad [quota] never holds up a reload's policy
- a seal wins over a quota refusal, and [quota] is checked when the settings load
- a reload's jwks_ca read gives up after 5 seconds too
- a watched file's read that hangs never holds up a reload, and a failed SIGHUP's settings file comes in once fixed
- a reload on a change reads only the settings file in force, and a narrowing policy never waits for [identity]
- only SIGHUP switches the settings file, and a failed JWKS fetch keeps a newer one's keys
- an upgrade keeps env-only startups, and a SIGHUP never waits behind a reload
- a policy that only takes grants away reloads alone, and kept JWKS keys stay their CA's
- the policy and [identity] reload as one, and watched files are read safely
- a reload watches each file as it read it
- the syslog tests' daemon takes what its socket still holds
- the next collector address after a failed handshake, a retry per datagram, the facility names listed
- the audit log refuses the kern facility
- syslog off Linux, every collector address tried, the rsyslog rule by facility
- Profile::new's docs link no private item
- a mistyped generate encoding names the ones there are
- a kept value keeps its server, and a mount's identity and client agree
- a kept denial ends only at another, and a watch leaves out a denied path
- one read denial per path, for rounds, watched changes and reloads
- a reload carries a listing's denial to listings only
- a pinned reply is cached only if no stream opened or heard anything meanwhile
- a pinned reply is cached only if the identity's watch heard nothing meanwhile
- only a read's denial is shared, the inputs bounded, pinned reads kept honest
- the rsyslog rule names the configured facility
- *(cli)* a flagged listing refuses an older server at its first page
- *(ci)* protoc's zip unpacked with Windows' tar, not unzip

### Other

- bump the actions group with 2 updates

## [1.4.0](https://github.com/ferritor/ferritor/compare/v1.3.0...v1.4.0) - 2026-12-11

### Added

- audit_file_sync, the audit file fsynced per batch

### Changed

- the release pull request moves the docs' pinned version
- *(csi)* syncing to Kubernetes Secrets, for what reads only a Secret

### Fixed

- an unresolvable audit file target keeps refusing; the config row's refused-batch note
- CodeRabbit review on audit_file_sync
- *(docs)* a scaled-to-zero Deployment keeps its synced Secret only while a mounting ReplicaSet is kept

### Other

- bump the actions group with 3 updates
- update Cargo.toml dependencies

### Security

- post-quantum TLS key exchange (rustls on aws-lc-rs), serde_json 1.0.157 for two advisories

## [1.3.0](https://github.com/ferritor/ferritor/compare/v1.2.0...v1.3.0) - 2026-12-05

### Added

- operator sign-in with SSO (ferritor login --oidc)
- a starter Helm chart for the server and the CSI provider
- *(agent)* exec, a command with secrets in its environment; a gauge for templates
- *(csi)* templates in a SecretProviderClass, its lists in YAML
- *(agent)* templates, several secrets rendered into one file
- *(agent)* a template module and its fuzz target
- *(agent)* reload the config without a restart

### Changed

- a safer built-in generate profile, and first in a profile
- Windows binaries built natively (msvc, the C runtime linked in), no cargo-zigbuild
- *(agent)* a path is read once however many files of an output use it

### Fixed

- *(docs)* the CLI's archives aren't cross-built any more
- *(docs)* a login issuer's certificate lifetime is a default
- *(helm)* the starter chart's exchange address, audit path and notes
- *(docs)* check the folders above the agent's key, config and sources on Windows
- pin-project-lite 0.2.19, 0.2.18 was yanked
- *(docs)* the agent's render limit leaves a file out; check every template source's list on Windows
- *(agent)* exec restarts, stops and limits; CSI name checks in linear time
- *(agent)* a file given another read by a reload never keeps the old value
- *(agent)* allow_disk alone rewrites nothing; a refused new directory is removed
- *(agent)* reload review fixes: a new server re-reads, denials kept, groups checked, contents compared
- *(agent)* no private item in reload's public docs
- *(agent)* a set whose last write failed isn't current
- the example config counts first in a profile's bits

### Other

- the docs download and verify 1.3.0
- bump the actions group with 3 updates

## [1.2.0](https://github.com/ferritor/ferritor/compare/v1.1.0...v1.2.0) - 2026-11-30

### Added

- ferritor policy review: an access review for auditors
- ferritor delete --version: delete one version
- ferritor generate: a value the server makes up
- generate profiles in the config
- ferritor report: compliance evidence for a period

### Fixed

- an access review is one state, and its largest page fits a client
- one-version calls name their version, and one past the column's range is not found
- a compliance report lists only what a signature covers
- an unknown in a compliance report stays unknown, and an unreachable server is a gap
- *(cli)* a stored generate never fails on its confirmation line

### Other

- the docs download and verify 1.2.0
- the CLI's policy tests remove their temporary files
- generated secrets
- update Cargo.lock dependencies

### Security

- curve25519-dalek 5.1.0 (RUSTSEC-2026-0620)

## [1.1.0](https://github.com/ferritor/ferritor/compare/v1.0.1...v1.1.0) - 2026-11-25

### Added

- the server runs purge and rewrap on its own schedule
- owner may name a ferritor identity
- the root key's and the KEKs' rotation due dates in status
- metadata labels owner, contact and description
- ferritor list --overdue and --older-than
- rotation gauges for flagged secrets, KEKs and the root key
- rotation ages, and a flagged secret's due date in its metadata
- the rotation flag, ferritor.rotation=true, and reserved label keys
- *(datastore)* a shared schedule for the server's tasks
- a rotation reminders row on the server dashboard

### Changed

- Postgres 19 in compose, CI, the e2e cluster and the Kubernetes guide; the load tests measured again on it

### Fixed

- a scheduled rewrap that stops partway counts the rows it moved
- a purge pause holds inside each batch: once it returns, nothing deletes
- schedule::JITTER public, so TICK's doc link resolves
- the drain's limit on a scheduled run starts at the drain, not at startup
- older_than_days bounded in OpenAPI, --older-than described as an age cutoff
- dependencies to their latest compatible versions
- the labels fuzz target formatted, and = allowed in a description's value

### Other

- name the merge subjects the changelog skips
- merge commits never in the changelogs
- the docs download and verify 1.1.0
- no note on a major Postgres upgrade of the local volumes
- --overdue --older-than 60d, flagged and at least 60 days old
- bump the actions group with 2 updates

## [1.0.1](https://github.com/ferritor/ferritor/compare/v1.0.0...v1.0.1) - 2026-11-22

### Changed

- the audit log to a file (audit_file) or a collector (audit_otlp)

### Fixed

- *(audit)* a recovered chain stands even if its start's flush fails; the sidecar's stderr
- *(audit)* review findings on the audit devices
- dependencies to their latest compatible versions
- url 2.5.9 (RUSTSEC-2026-0592)

### Other

- the docs download and verify 1.0.1
- *(kubernetes)* verify the audit file, not kubectl logs; a file tail can skip
- bump taiki-e/install-action
- update Cargo.toml dependencies

## [1.0.0](https://github.com/ferritor/ferritor/compare/v0.9.2...v1.0.0) - 2026-11-16

### Added

- *(agent)* metrics for the agent and the CSI provider, OTLP or Prometheus
- *(server)* Prometheus scrape endpoint, chosen in [metrics]
- Grafana dashboards for the server, the agent and the CSI provider
- *(cli)* an owner-only access list for login --key-out on Windows
- *(agent)* the agent on Windows

### Fixed

- *(server)* room for the whole first auto-unseal in the loop's test
- *(server)* room for the short-bound tests' setup on a busy runner
- *(server)* room for the stalled-keys-database test's setup on a busy runner
- dashboard panels per pod, mount ratio at zero, histogram suffixes only for histograms
- *(release)* ferritor-winsec released with the other crates
- *(agent)* metrics count what's in the files, and honour OTEL_SERVICE_NAME
- *(cli)* login --key-out's check refuses entries it can't read
- *(cli)* login --key-out's file checked, and long paths, on Windows
- *(agent)* stop the test's run once its round has connected
- *(cli)* no cargo doc output collision with the root crate
- *(agent)* stop at once, also in the middle of a round

### Other

- one Monitoring page for the server's, the agent's and the provider's metrics
- the docs download and verify 1.0.0
- Windows access lists by SID, the folder's list cleared and checked
- probe the databases over TCP, set owners on Windows, install the CLI from a fresh folder
- install steps stop at a failed check, wait for the databases
- a CLI reference, and the docs start from a pinned release
- the agent on Linux and on Windows Server, under platform groups
- Merge pull request #18 from ferritor/feat/cli-key-out-acl
- Merge pull request #17 from ferritor/fix/agent-stop-mid-round
- Merge pull request #12 from ferritor/dependabot/github_actions/actions-d6da0f860a
- bump the actions group across 1 directory with 4 updates
- Rust 1.100.0, Zig 0.17.1, cargo-zigbuild 0.24.1

## [0.9.2](https://github.com/ferritor/ferritor/compare/v0.9.1...v0.9.2) - 2026-11-08

### Added

- auto-unseal with Google Cloud KMS
- the CLI for macOS and Windows

### Other

- the examples name 0.9.2, the next release
- update dependencies
- fuzz/Cargo.lock for the Google Cloud KMS dependencies
- release-pr only when started by hand
- update Cargo.toml dependencies

## [0.9.1](https://github.com/ferritor/ferritor/compare/v0.9.0...v0.9.1) - 2026-11-03

### Added

- the release's binaries, checksums and signatures, published from a draft
- ferritor 0.9.0

### Fixed

- every commit in the product's changelog (the workspace root as a package)
- name libmimalloc-sys's two licenses, so the notices are the same everywhere

### Other

- the fuzz lockfile's update as a request file, not an argument
- the release pull request brings fuzz/Cargo.lock in line
- the examples name 0.9.1, the next release
- release v0.9.0
- tag the release as the ferritor-release App
- *(agent)* a longer certificate lifetime in the renewal test
- the exhausted-pool tests open their one connection before the timeout matters
- *(deps)* pulldown-cmark 0.13.6 (RUSTSEC-2026-0433)
- open the release pull request as the ferritor-release GitHub App
- Dependabot for the workflows' actions
- no `toolchain` input for dtolnay/rust-toolchain's version branch
- *(agent)* count queued exchange entries only once they're written
- rate-limit tests on a stopped clock
- *(fuzz)* rustfmt's import order after the rename

### Security

- ctutils 0.4.8 (RUSTSEC-2026-0385)

## [0.9.0](https://github.com/ferritor/ferritor/releases/tag/v0.9.0) - 2026-11-03

### Added

- ferritor 0.9.0

### Other

- rate-limit tests on a stopped clock
