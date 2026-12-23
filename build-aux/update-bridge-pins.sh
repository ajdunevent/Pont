#!/bin/sh
# Fetches Proton Mail Bridge's current list of pinned TLS keys, from which
# build.rs takes Pont's pins; the release workflow stops a release while this
# copy differs from Bridge's. Review the diff before committing: these keys
# decide which servers Pont trusts as Proton.
set -eu
cd "$(dirname "$0")/.."
curl -sSfL -o third_party/proton-bridge/dialer_pinning.go \
	https://raw.githubusercontent.com/ProtonMail/proton-bridge/master/internal/dialer/dialer_pinning.go
git --no-pager diff --stat -- third_party/proton-bridge/dialer_pinning.go
git --no-pager diff -- third_party/proton-bridge/dialer_pinning.go
