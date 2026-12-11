#!/usr/bin/env bash
# REGALIA_VERSION=v1.0.0 tools/build-regalia-sops-kms.sh OUTPUT
# Omit REGALIA_VERSION to stamp git-<full commit>. Build from the release checkout.
set -euo pipefail
export LC_ALL=C
repo="$(cd "$(dirname "$0")/.." && pwd -P)"
output="${1:?usage: build-regalia-sops-kms.sh OUTPUT}"
case "$output" in /*) ;; *) output="$PWD/$output" ;; esac

version="${REGALIA_VERSION:-}"
if [ -z "$version" ]; then
  commit="$(git -C "$repo" rev-parse --verify HEAD)"
  version="git-$commit"
fi
if [[ ! "$version" =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]*$ ]]; then
  echo "build-regalia-sops-kms: REGALIA_VERSION must start with an alphanumeric character and use only alphanumerics, dots, underscores, plus signs and hyphens" >&2
  exit 2
fi

GOFLAGS='' GOWORK=off exec go build -C "$repo/adapters/sops" -mod=readonly -trimpath -buildvcs=false \
  -ldflags "-X=main.version=$version" -o "$output" ./cmd/regalia-sops-kms
