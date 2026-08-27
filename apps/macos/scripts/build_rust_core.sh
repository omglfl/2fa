#!/bin/zsh

if [ -z "${ZSH_VERSION:-}" ]; then
    exec /bin/zsh "$0" "$@"
fi
emulate -L zsh
set -euo pipefail

SCRIPT_DIR="${0:A:h}"
REPOSITORY_DIR="${SCRIPT_DIR:h:h:h}"
RUST_DIR="$REPOSITORY_DIR/core/rust"

case "$(uname -m)" in
    arm64)
        RUST_TARGET="aarch64-apple-darwin"
        ;;
    x86_64)
        RUST_TARGET="x86_64-apple-darwin"
        ;;
    *)
        echo "Unsupported macOS architecture: $(uname -m)" >&2
        exit 1
        ;;
esac

cargo build \
    --manifest-path "$RUST_DIR/Cargo.toml" \
    --package twofa-core \
    --release \
    --locked \
    --target "$RUST_TARGET" >&2

RUST_LIBRARY="$RUST_DIR/target/$RUST_TARGET/release/libtwofa_core.a"
if [[ ! -f "$RUST_LIBRARY" ]]; then
    echo "Rust static library not found: $RUST_LIBRARY" >&2
    exit 1
fi

echo "$RUST_LIBRARY"
