`dialer_pinning.go` is Proton Mail Bridge's list of pinned TLS keys, copied
unchanged from https://github.com/ProtonMail/proton-bridge
(`internal/dialer/dialer_pinning.go`, GPL-3.0-or-later, © Proton AG).

Pont's build takes its pins from this file (see `build.rs`). Update it with
`build-aux/update-bridge-pins.sh`, review the diff, and commit; the release
workflow stops a release while this copy differs from Bridge's.
