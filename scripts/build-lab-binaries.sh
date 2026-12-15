#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export RUSTC
RUSTC="$(rustup which --toolchain 1.99.1 rustc)"
if [[ "${1:-}" == --with-install-bundles && $# == 1 ]]; then
    # There is no prior managed release for 0.1. Relink only Hearth with
    # stripped symbols for a distinct, schema-compatible rehearsal baseline.
    cargo zigbuild --locked --release --target x86_64-unknown-linux-musl --bins \
        --config 'profile.release.package.hearth.strip="symbols"'
    python3 scripts/package-release.py linux --out target/lab-baseline
elif [[ $# != 0 ]]; then
    echo 'Usage: scripts/build-lab-binaries.sh [--with-install-bundles]' >&2
    exit 2
fi
cargo zigbuild --locked --release --target x86_64-unknown-linux-musl --bins
if [[ $# == 1 ]]; then
    python3 scripts/package-release.py linux
fi
printf 'Portable Linux binaries: %s/target/x86_64-unknown-linux-musl/release\n' "$PWD"
