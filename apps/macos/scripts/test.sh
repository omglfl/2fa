#!/bin/zsh

if [ -z "${ZSH_VERSION:-}" ]; then
    exec /bin/zsh "$0" "$@"
fi
emulate -L zsh
set -euo pipefail

SCRIPT_DIR="${0:A:h}"
MACOS_DIR="${SCRIPT_DIR:h}"
PACKAGE_DIR="$MACOS_DIR/TwoFaMacOS"
REPOSITORY_DIR="${MACOS_DIR:h:h}"
RUST_LIBRARY="$($SCRIPT_DIR/build_rust_core.sh)"

SWIFT_ARGS=(
    --package-path "$PACKAGE_DIR" \
    --disable-sandbox \
    -Xlinker "$RUST_LIBRARY"
)

swift run "${SWIFT_ARGS[@]}" TwoFaCoreBridgeCheck "$REPOSITORY_DIR/test-vectors"
swift run "${SWIFT_ARGS[@]}" TwoFaStorageCheck

if xcrun --sdk macosx --show-sdk-platform-path >/dev/null 2>&1; then
    swift test "${SWIFT_ARGS[@]}"
else
    echo "XCTest unavailable in the active Command Line Tools; standalone bridge and storage checks completed."
fi
