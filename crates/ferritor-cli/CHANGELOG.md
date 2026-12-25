# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.5.4](https://github.com/ferritor/ferritor/compare/ferritor-cli-v1.5.3...ferritor-cli-v1.5.4) - 2026-12-25

### Other

- update Cargo.toml dependencies

## [1.5.3](https://github.com/ferritor/ferritor/compare/ferritor-cli-v1.5.2...ferritor-cli-v1.5.3) - 2026-12-20

### Changed

- times through jiff and jiff-sqlx instead of time

## [1.5.1](https://github.com/ferritor/ferritor/compare/ferritor-cli-v1.5.0...ferritor-cli-v1.5.1) - 2026-12-19

### Other

- update Cargo.toml dependencies

## [1.5.0](https://github.com/ferritor/ferritor/compare/ferritor-cli-v1.4.0...ferritor-cli-v1.5.0) - 2026-12-19

### Added

- quotas per namespace, a limit on live paths
- rotation classes

### Fixed

- *(cli)* a flagged listing refuses an older server at its first page

## [1.4.0](https://github.com/ferritor/ferritor/compare/ferritor-cli-v1.3.0...ferritor-cli-v1.4.0) - 2026-12-11

### Security

- post-quantum TLS key exchange (rustls on aws-lc-rs), serde_json 1.0.157 for two advisories

## [1.3.0](https://github.com/ferritor/ferritor/compare/ferritor-cli-v1.2.0...ferritor-cli-v1.3.0) - 2026-12-05

### Added

- operator sign-in with SSO (ferritor login --oidc)

## [1.2.0](https://github.com/ferritor/ferritor/compare/ferritor-cli-v1.1.0...ferritor-cli-v1.2.0) - 2026-11-30

### Added

- ferritor report: compliance evidence for a period
- ferritor policy review: an access review for auditors
- ferritor delete --version: delete one version
- ferritor generate: a value the server makes up

### Fixed

- a compliance report lists only what a signature covers
- an unknown in a compliance report stays unknown, and an unreachable server is a gap
- *(cli)* a stored generate never fails on its confirmation line

### Other

- the CLI's policy tests remove their temporary files

## [1.1.0](https://github.com/ferritor/ferritor/compare/ferritor-cli-v1.0.1...ferritor-cli-v1.1.0) - 2026-11-25

### Added

- the server runs purge and rewrap on its own schedule
- the root key's and the KEKs' rotation due dates in status
- metadata labels owner, contact and description
- ferritor list --overdue and --older-than
- rotation ages, and a flagged secret's due date in its metadata

### Fixed

- a purge pause holds inside each batch: once it returns, nothing deletes
- older_than_days bounded in OpenAPI, --older-than described as an age cutoff

## [1.0.1](https://github.com/ferritor/ferritor/compare/ferritor-cli-v1.0.0...ferritor-cli-v1.0.1) - 2026-11-22

### Other

- update Cargo.toml dependencies

## [1.0.0](https://github.com/ferritor/ferritor/compare/ferritor-cli-v0.9.2...ferritor-cli-v1.0.0) - 2026-11-16

### Added

- *(cli)* an owner-only access list for login --key-out on Windows

### Fixed

- *(cli)* no cargo doc output collision with the root crate

### Other

- a CLI reference, and the docs start from a pinned release
- Merge pull request #18 from ferritor/feat/cli-key-out-acl

## [0.9.2](https://github.com/ferritor/ferritor/compare/ferritor-cli-v0.9.1...ferritor-cli-v0.9.2) - 2026-11-08

### Added

- the CLI for macOS and Windows
- auto-unseal with Google Cloud KMS

## [0.9.0](https://github.com/ferritor/ferritor/releases/tag/ferritor-cli-v0.9.0) - 2026-11-03

### Added

- ferritor 0.9.0
