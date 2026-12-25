# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.5.4](https://github.com/ferritor/ferritor/compare/ferritor-metrics-v1.5.3...ferritor-metrics-v1.5.4) - 2026-12-25

### Other

- update Cargo.toml dependencies

## [1.5.1](https://github.com/ferritor/ferritor/compare/ferritor-metrics-v1.5.0...ferritor-metrics-v1.5.1) - 2026-12-19

### Other

- update Cargo.toml dependencies

## [1.4.0](https://github.com/ferritor/ferritor/compare/ferritor-metrics-v1.3.0...ferritor-metrics-v1.4.0) - 2026-12-11

### Other

- update Cargo.toml dependencies

## [1.0.1](https://github.com/ferritor/ferritor/compare/ferritor-metrics-v1.0.0...ferritor-metrics-v1.0.1) - 2026-11-22

### Other

- update Cargo.toml dependencies

## [1.0.0] - 2026-11-16

### Added

- Grafana dashboards for the server, the agent and the CSI provider
- *(agent)* metrics for the agent and the CSI provider, OTLP or Prometheus

### Fixed

- dashboard panels per pod, mount ratio at zero, histogram suffixes only for histograms
- *(agent)* metrics count what's in the files, and honour OTEL_SERVICE_NAME
