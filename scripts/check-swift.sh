#!/usr/bin/env bash
set -euo pipefail
unset DEVELOPER_DIR SDKROOT TOOLCHAINS
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "$(dirname "$0")/../macos"

case "${1:-all}" in
    all|build|test) phase=${1:-all} ;;
    *) echo "Usage: $0 [build|test]" >&2; exit 2 ;;
esac

if [[ "$phase" != test ]]; then
    if [[ "$(/usr/bin/xcode-select -p)" == /Library/Developer/CommandLineTools ]]; then
        frameworks=/Library/Developer/CommandLineTools/Library/Developer/Frameworks
        libraries=/Library/Developer/CommandLineTools/Library/Developer/usr/lib
        /usr/bin/swift build --build-tests -Xswiftc -F -Xswiftc "$frameworks" -Xlinker -F -Xlinker "$frameworks" \
            -Xlinker -rpath -Xlinker "$frameworks" -Xlinker -rpath -Xlinker "$libraries"
    else
        /usr/bin/swift build --build-tests
    fi
    /usr/bin/swift build -c release
fi
if [[ "$phase" != build ]]; then
    exec /usr/bin/swift test --skip-build
fi
