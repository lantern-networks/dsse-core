#!/usr/bin/env bash
# Build the PostgreSQL WAL-G binary from a fixed release source and reviewed Go modules.
# One module patch carries every dependency change (the separate OpenTelemetry patch was folded in for 0.4.1).
# For 0.4.1, for 0.5.0 on v3.0.10, and again for 0.5.2, 0.5.3 and 0.5.4, every module linked into the PostgreSQL binary was moved to its newest release;
# the checks below name the ones the advisories care about.
# Usage: build_walg_source.sh OUTPUT_DIRECTORY [linux/amd64|linux/arm64]
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo 'Usage: build_walg_source.sh OUTPUT_DIRECTORY [linux/amd64|linux/arm64]' >&2
    exit 2
fi
output_dir=$1
platform=${2:-linux/amd64}
case "$platform" in
    linux/amd64) architecture=amd64 ;;
    linux/arm64) architecture=arm64 ;;
    *) echo 'Only linux/amd64 and linux/arm64 are supported' >&2; exit 2 ;;
esac

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
patch_file="$script_dir/../deploy/wal-g-v3.0.10-go.patch"
source_dir=$(mktemp -d "${TMPDIR:-/tmp}/dsse-walg-source.XXXXXXXX")
trap 'rm -rf -- "$source_dir"' EXIT

git -c advice.detachedHead=false clone --quiet --depth 1 --branch v3.0.10 --filter=blob:none \
    https://github.com/wal-g/wal-g.git "$source_dir"
expected_commit=c4f30d45e0ff829df1ca68033992e48c16051fcc
if [[ $(git -C "$source_dir" rev-parse HEAD) != "$expected_commit" ]]; then
    echo 'WAL-G source commit mismatch' >&2
    exit 1
fi
git -C "$source_dir" apply --check "$patch_file"
git -C "$source_dir" apply "$patch_file"

mkdir -p "$output_dir"
output_dir=$(CDPATH= cd -- "$output_dir" && pwd)
(
    cd "$source_dir"
    GOTOOLCHAIN=go1.27.5 GOEXPERIMENT=jsonv2 GOOS=linux GOARCH="$architecture" CGO_ENABLED=0 \
      go build -mod=readonly -trimpath \
      -ldflags "-s -w -X github.com/wal-g/wal-g/cmd/pg.walgVersion=v3.0.10-dsse -X github.com/wal-g/wal-g/cmd/pg.gitRevision=$expected_commit" \
      -o "$output_dir/wal-g" ./main/pg
)
chmod 0755 "$output_dir/wal-g"

build_info=$(GOTOOLCHAIN=go1.27.5 go version -m "$output_dir/wal-g")
grep -Fq 'go1.27.5' <<< "$build_info"
grep -Eq 'golang.org/x/net[[:space:]]+v0\.65\.0' <<< "$build_info"
grep -Eq 'google.golang.org/grpc[[:space:]]+v1\.86\.0' <<< "$build_info"
grep -Eq 'go.opentelemetry.io/otel/sdk[[:space:]]+v1\.48\.0' <<< "$build_info"
grep -Eq 'go.yaml.in/yaml/v3[[:space:]]+v3\.0\.6' <<< "$build_info"
grep -Eq 'go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc[[:space:]]+v0\.73\.0' <<< "$build_info"
# CVE-2026-116587: JWK parsing DoS fixed in go-jose v4.1.6; v4.1.9 is still the newest.
grep -Eq 'github.com/go-jose/go-jose/v4[[:space:]]+v4\.1\.9' <<< "$build_info"
echo "WAL-G v3.0.10 built from pinned source with Go 1.27.5 for $platform"
