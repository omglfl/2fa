#!/bin/zsh

if [ -z "${ZSH_VERSION:-}" ]; then
    exec /bin/zsh "$0" "$@"
fi
emulate -L zsh
set -euo pipefail

SCRIPT_DIR="${0:A:h}"
MACOS_DIR="${SCRIPT_DIR:h}"
PACKAGE_DIR="$MACOS_DIR/TwoFaMacOS"
OUTPUT_DIR="$MACOS_DIR/build"
APP_DIR="$OUTPUT_DIR/2FA.app"
CONTENTS_DIR="$APP_DIR/Contents"
SIGN_IDENTITY="CopyApp Local"
if ! security find-identity -v -p codesigning | grep -Fq "\"$SIGN_IDENTITY\""; then
    echo "未找到可用的代码签名身份：$SIGN_IDENTITY" >&2
    echo "请确认钥匙串中存在同名证书及配对私钥，并将证书的代码签名信任设为始终信任。" >&2
    exit 2
fi
RUST_LIBRARY="$($SCRIPT_DIR/build_rust_core.sh)"
SWIFT_BUILD_ARGS=(
    --package-path "$PACKAGE_DIR"
    --configuration release
    --disable-sandbox
    -Xlinker "$RUST_LIBRARY"
)

swift build "${SWIFT_BUILD_ARGS[@]}"
BIN_DIR="$(swift build "${SWIFT_BUILD_ARGS[@]}" --show-bin-path)"

rm -rf "$APP_DIR"
mkdir -p "$CONTENTS_DIR/MacOS" "$CONTENTS_DIR/Resources"
cp "$BIN_DIR/TwoFaMacOS" "$CONTENTS_DIR/MacOS/TwoFaMacOS"
cp "$PACKAGE_DIR/Bundle/Info.plist" "$CONTENTS_DIR/Info.plist"
cp "$MACOS_DIR/../../docs/design/app-icon-concept.png" "$CONTENTS_DIR/Resources/AppIcon.png"

plutil -lint "$CONTENTS_DIR/Info.plist" >/dev/null
codesign --force --deep --options runtime --sign "$SIGN_IDENTITY" "$APP_DIR"
codesign --verify --deep --strict "$APP_DIR"

echo "Bundle ready: $APP_DIR (signed by $SIGN_IDENTITY)"
