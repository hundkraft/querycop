#!/usr/bin/env bash
# Run go test inside a Linux container so it bypasses Windows
# Defender Application Control / Smart App Control restrictions
# on Windows hosts. This is the recommended local test runner
# for Windows contributors.
#
# Usage:
#   scripts/test-docker.sh                          # full suite (with default skips)
#   scripts/test-docker.sh ./pkg/api/...            # specific package
#   GO_TEST_FLAGS='-v -count=2' scripts/test-docker.sh
#
# The mounted host path is resolved with cygpath when running on
# MSYS/Git Bash, and MSYS_NO_PATHCONV=1 stops MSYS from rewriting
# the container-side path /src.

set -euo pipefail

GO_IMAGE="${GO_IMAGE:-golang:1.25.12}"
TEST_TIMEOUT="${TEST_TIMEOUT:-120s}"
TEST_SKIP_DEFAULT='TestE2E_|TestTracker_StripeMock'
TEST_SKIP="${TEST_SKIP:-$TEST_SKIP_DEFAULT}"
GO_TEST_FLAGS="${GO_TEST_FLAGS:--timeout $TEST_TIMEOUT -skip $TEST_SKIP}"
# CGO_ENABLED defaults to 0 (pure Go static build). Override to 1 when
# -race is in GO_TEST_FLAGS — race detector requires cgo.
CGO_ENABLED="${CGO_ENABLED:-0}"

if [ "$#" -eq 0 ]; then
  # Scope to the actual source surface (cmd + pkg). `./...` can pull in stray
  # Go files vendored under unrelated tooling.
  PACKAGES="./cmd/... ./pkg/..."
else
  PACKAGES="$*"
fi

if command -v cygpath >/dev/null 2>&1; then
  HOST_PATH="$(cygpath -w "$(pwd)")"
else
  HOST_PATH="$(pwd)"
fi

echo "Mounting:        $HOST_PATH"
echo "Image:           $GO_IMAGE"
echo "Packages:        $PACKAGES"
echo "Skip:            $TEST_SKIP"
echo

# GO_TEST_FLAGS and PACKAGES are space-separated lists that must word-split
# into individual `go test` arguments; quoting them would pass one bad arg.
# shellcheck disable=SC2086
MSYS_NO_PATHCONV=1 docker run --rm \
  -v "$HOST_PATH:/src" \
  -w /src \
  -e "CGO_ENABLED=$CGO_ENABLED" \
  "$GO_IMAGE" \
  go test $GO_TEST_FLAGS $PACKAGES
