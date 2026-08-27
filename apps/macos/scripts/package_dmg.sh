#!/bin/zsh

if [ -z "${ZSH_VERSION:-}" ]; then
    exec /bin/zsh "$0" "$@"
fi
emulate -L zsh
set -euo pipefail

SCRIPT_DIR="${0:A:h}"
MACOS_DIR="${SCRIPT_DIR:h}"
OUTPUT_DIR="$MACOS_DIR/build"
APP_DIR="$OUTPUT_DIR/2FA.app"
DMG_PATH="$OUTPUT_DIR/2FA-0.1.0.dmg"
SIGN_IDENTITY="CopyApp Local"

"$SCRIPT_DIR/build.sh"
rm -f "$DMG_PATH"
hdiutil create -volname "2FA" -srcfolder "$APP_DIR" -ov -format UDZO "$DMG_PATH"
codesign --force --sign "$SIGN_IDENTITY" "$DMG_PATH"

codesign --verify --deep --strict "$APP_DIR"
codesign --verify --verbose "$DMG_PATH"
echo "自签名包不会提交 Apple 公证，其他 Mac 默认不会信任。"
echo "DMG ready: $DMG_PATH (signed by $SIGN_IDENTITY)"
