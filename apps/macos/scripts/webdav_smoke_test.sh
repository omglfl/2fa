#!/bin/zsh

if [ -z "${ZSH_VERSION:-}" ]; then
    exec /bin/zsh "$0" "$@"
fi
emulate -L zsh
set -euo pipefail

if [[ -z "${WEBDAV_URL:-}" || -z "${WEBDAV_USERNAME:-}" || -z "${WEBDAV_PASSWORD:-}" ]]; then
    echo "请设置 WEBDAV_URL、WEBDAV_USERNAME、WEBDAV_PASSWORD"
    exit 2
fi

TEST_URL="${WEBDAV_URL%/}/twofa-compatibility-test"
PAYLOAD="twofa-webdav-smoke-$(date +%s)"

curl --fail --silent --show-error --user "$WEBDAV_USERNAME:$WEBDAV_PASSWORD" -X MKCOL "$TEST_URL" >/dev/null || true
curl --fail --silent --show-error --user "$WEBDAV_USERNAME:$WEBDAV_PASSWORD" -X PUT --data "$PAYLOAD" "$TEST_URL/probe.txt" >/dev/null
DOWNLOADED="$(curl --fail --silent --show-error --user "$WEBDAV_USERNAME:$WEBDAV_PASSWORD" "$TEST_URL/probe.txt")"
[[ "$DOWNLOADED" == "$PAYLOAD" ]]
curl --fail --silent --show-error --user "$WEBDAV_USERNAME:$WEBDAV_PASSWORD" -X DELETE "$TEST_URL/probe.txt" >/dev/null
curl --fail --silent --show-error --user "$WEBDAV_USERNAME:$WEBDAV_PASSWORD" -X DELETE "$TEST_URL" >/dev/null
echo "WebDAV MKCOL/PUT/GET/DELETE compatibility passed."
