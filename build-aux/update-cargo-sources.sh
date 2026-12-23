#!/bin/sh
# Regenerates build-aux/cargo-sources.json from Cargo.lock, so the Flatpak
# build can fetch every crate before building offline; run it after any change
# to Cargo.lock. The generator's Python packages go into a throwaway virtual
# environment, so nothing is installed system-wide.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -sSLo "$tmp/gen.py" \
	https://raw.githubusercontent.com/flatpak/flatpak-builder-tools/master/cargo/flatpak-cargo-generator.py
python3 -m venv "$tmp/venv"
"$tmp/venv/bin/pip" install -q aiohttp tomlkit
"$tmp/venv/bin/python" "$tmp/gen.py" "$root/Cargo.lock" -o "$root/build-aux/cargo-sources.json"
