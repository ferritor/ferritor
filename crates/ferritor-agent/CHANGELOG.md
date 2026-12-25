# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.5.4](https://github.com/ferritor/ferritor/compare/ferritor-agent-v1.5.3...ferritor-agent-v1.5.4) - 2026-12-25

### Other

- update Cargo.toml dependencies

## [1.5.3](https://github.com/ferritor/ferritor/compare/ferritor-agent-v1.5.2...ferritor-agent-v1.5.3) - 2026-12-20

### Changed

- times through jiff and jiff-sqlx instead of time

## [1.5.1](https://github.com/ferritor/ferritor/compare/ferritor-agent-v1.5.0...ferritor-agent-v1.5.1) - 2026-12-19

### Other

- update Cargo.toml dependencies

## [1.5.0](https://github.com/ferritor/ferritor/compare/ferritor-agent-v1.4.0...ferritor-agent-v1.5.0) - 2026-12-19

### Added

- the server reloads when its files change, and the agent takes [metrics] from flags
- the CSI provider reloads its config in place
- templates pin a version in a placeholder
- *(agent)* reload at the Windows service's paramchange
- rotation classes

### Fixed

- a kept value keeps its server, and a mount's identity and client agree
- a kept denial ends only at another, and a watch leaves out a denied path
- one read denial per path, for rounds, watched changes and reloads
- a reload carries a listing's denial to listings only
- a pinned reply is cached only if no stream opened or heard anything meanwhile
- a pinned reply is cached only if the identity's watch heard nothing meanwhile
- only a read's denial is shared, the inputs bounded, pinned reads kept honest

## [1.4.0](https://github.com/ferritor/ferritor/compare/ferritor-agent-v1.3.0...ferritor-agent-v1.4.0) - 2026-12-11

### Other

- update Cargo.toml dependencies

## [1.3.0](https://github.com/ferritor/ferritor/compare/ferritor-agent-v1.2.0...ferritor-agent-v1.3.0) - 2026-12-05

### Added

- operator sign-in with SSO (ferritor login --oidc)
- *(agent)* exec, a command with secrets in its environment; a gauge for templates
- *(csi)* templates in a SecretProviderClass, its lists in YAML
- *(agent)* templates, several secrets rendered into one file
- *(agent)* a template module and its fuzz target
- *(agent)* reload the config without a restart

### Changed

- *(agent)* a path is read once however many files of an output use it

### Fixed

- *(agent)* exec restarts, stops and limits; CSI name checks in linear time
- *(agent)* a file given another read by a reload never keeps the old value
- *(agent)* allow_disk alone rewrites nothing; a refused new directory is removed
- *(agent)* reload review fixes: a new server re-reads, denials kept, groups checked, contents compared
- *(agent)* no private item in reload's public docs
- *(agent)* a set whose last write failed isn't current

## [1.2.0](https://github.com/ferritor/ferritor/compare/ferritor-agent-v1.1.0...ferritor-agent-v1.2.0) - 2026-11-30

### Other

- update Cargo.lock dependencies

## [1.1.0](https://github.com/ferritor/ferritor/compare/ferritor-agent-v1.0.1...ferritor-agent-v1.1.0) - 2026-11-25

### Added

- ferritor list --overdue and --older-than

## [1.0.1](https://github.com/ferritor/ferritor/compare/ferritor-agent-v1.0.0...ferritor-agent-v1.0.1) - 2026-11-22

### Other

- update Cargo.toml dependencies

## [1.0.0](https://github.com/ferritor/ferritor/compare/ferritor-agent-v0.9.2...ferritor-agent-v1.0.0) - 2026-11-16

### Added

- *(agent)* metrics for the agent and the CSI provider, OTLP or Prometheus
- *(agent)* the agent on Windows

### Fixed

- *(agent)* metrics count what's in the files, and honour OTEL_SERVICE_NAME
- *(agent)* stop the test's run once its round has connected
- *(agent)* stop at once, also in the middle of a round

### Other

- one Monitoring page for the server's, the agent's and the provider's metrics

## [0.9.2](https://github.com/ferritor/ferritor/compare/ferritor-agent-v0.9.1...ferritor-agent-v0.9.2) - 2026-11-08

### Other

- update Cargo.toml dependencies

## [0.9.0](https://github.com/ferritor/ferritor/releases/tag/ferritor-agent-v0.9.0) - 2026-11-03

### Added

- ferritor 0.9.0

### Other

- *(agent)* a longer certificate lifetime in the renewal test
- *(agent)* count queued exchange entries only once they're written
