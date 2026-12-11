#!/usr/bin/env bash
# Moves the version the docs download and verify to $1: `version=` in the
# README's quick start, the quick start, production and the CLI reference
# (sh and PowerShell), the image tag kubernetes.md verifies, and the image
# tags in the Helm chart's README. Run by release-plz.yml's `release-pr` on
# the release pull request's branch; by hand: .github/scripts/pin-docs-version.sh 1.4.0
#
# Each pinned line is matched by its own pattern, so a version written
# elsewhere (a changelog, "up to 1.2.0") is never touched. It fails unless it
# finds every pinned line it expects: a pin moved or added in the docs must
# be added here too.
set -euo pipefail

version=${1:?usage: pin-docs-version.sh <version>}
if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "not a version: $version" >&2
  exit 1
fi
cd "$(git rev-parse --show-toplevel)"

v='[0-9]+\.[0-9]+\.[0-9]+'
# file | sed expression | pinned lines it must find
pins=(
  "README.md|s/^version=$v\$/version=$version/|1"
  "docs/src/content/docs/getting-started/quick-start.md|s/^version=$v\$/version=$version/|1"
  "docs/src/content/docs/getting-started/production.md|s/^version=$v\$/version=$version/|1"
  "docs/src/content/docs/reference/cli.md|s/^version=$v\$/version=$version/|1"
  "docs/src/content/docs/reference/cli.md|s/^\\\$version = \"$v\"\$/\$version = \"$version\"/|1"
  "docs/src/content/docs/getting-started/kubernetes.md|s/(ghcr\.io\/ferritor\/ferritor-server:)$v( \\\\)\$/\\1$version\\2/|1"
  "deploy/helm/ferritor/README.md|s/(\.image\.tag=)$v( \\\\)\$/\\1$version\\2/|2"
)

# Every pin found first, so a missing one leaves every file as it was.
for pin in "${pins[@]}"; do
  IFS='|' read -r file expression want <<<"$pin"
  found=$(sed -nE "${expression}p" "$file" | wc -l)
  if [[ $found -ne $want ]]; then
    echo "$file: found $found pinned line(s) for '$expression', expected $want" >&2
    exit 1
  fi
done
for pin in "${pins[@]}"; do
  IFS='|' read -r file expression _ <<<"$pin"
  sed -i -E "$expression" "$file"
done
echo "the docs now download and verify $version"
