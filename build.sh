#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The ServerNest authors
#
# build.sh: build the agent exactly as a ServerNest release does (servernest.io#185, #513).
#   sh build.sh VERSION COMMIT
# VERSION is the release (0.55.0), COMMIT the full 40-letter commit it was made from (the RELEASE file of the
# public repository has both). Writes bin/servernest-agent and prints its SHA-256. The same VERSION, COMMIT and
# source give the same bytes on any machine, so the result can be compared with the signed SHA256SUMS of the
# release (VERIFY.md). Our release script uses this file too, so the two can't drift apart.
# Needs Go (any version: the exact one from go.mod is fetched and checked by Go) and make.
set -eu
VERSION=$1; COMMIT=$2
cd "$(dirname "$0")"
case "$VERSION" in *[!0-9A-Za-z.+-]* | "") echo "build.sh: bad VERSION '$VERSION'" >&2; exit 2 ;; esac
printf '%s\n' "$COMMIT" | grep -Eq '^[0-9a-f]{40}$' || { echo "build.sh: COMMIT must be a full 40-letter commit" >&2; exit 2; }

# The exact Go version: the toolchain line of go.mod, else its go line (a full release like go1.27.4).
GOVER=$(awk '$1 == "toolchain" {print $2; exit}' go.mod)
[ -n "$GOVER" ] || GOVER=go$(awk '$1 == "go" {print $2; exit}' go.mod)
printf '%s\n' "$GOVER" | grep -Eq '^go[0-9]+\.[0-9]+\.[0-9]+$' || { echo "build.sh: go.mod must name an exact Go release, not '$GOVER'" >&2; exit 2; }

# Everything that changes the bytes is set here, so settings on this machine (go env -w, GOFLAGS, GOAMD64 ...)
# can't change the build. The commit goes in through -ldflags, not Go's own VCS stamp (-buildvcs), because the
# public repository has its own git history: a VCS stamp would differ there and no build could ever match.
export GOTOOLCHAIN="$GOVER" CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOFLAGS='-buildvcs=false -mod=readonly'
unset GOEXPERIMENT GO386 GOARM GOARM64 GOFIPS140
make build VERSION="$VERSION" COMMIT="$COMMIT" >/dev/null
sha256sum bin/servernest-agent
