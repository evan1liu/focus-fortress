#!/usr/bin/env bash
# mac-inspect-apps.sh — Run on your MacBook Air to get exact Santa SIGNINGID rules
# for your 5 local desktop apps (plus checks Freedom's local macOS preferences).
#
# Usage:
#   ./scripts/mac-inspect-apps.sh /Applications/Discord.app /Applications/Telegram.app
set -euo pipefail

if [[ $# -eq 0 ]]; then
  echo "Usage: $0 /Applications/App1.app [/Applications/App2.app ...]"
  echo ""
  echo "Checking Freedom's local macOS preferences (if present):"
  defaults read to.freedom.Freedom 2>/dev/null | grep -iE 'app|block|bundle' | head -n 30 || echo "  (No Freedom defaults found)"
  exit 0
fi

echo "# Paste into config/policy.toml under [blocklists.desktop_apps]:"
echo ""
for APP in "$@"; do
  if [[ ! -d "$APP" ]]; then
    echo "# SKIP (not found): $APP" >&2
    continue
  fi
  INFO=$(codesign -dvv "$APP" 2>&1 || true)
  TEAM_ID=$(echo "$INFO" | awk -F= '/^TeamIdentifier=/{print $2; exit}')
  SIGN_ID=$(echo "$INFO" | awk -F= '/^Identifier=/{print $2; exit}')
  APP_NAME=$(basename "$APP" .app)
  if [[ -n "$TEAM_ID" && "$TEAM_ID" != "not set" && -n "$SIGN_ID" ]]; then
    cat <<EOF
[[blocklists.desktop_apps.santa_rules]]
rule_type = "SIGNINGID"
identifier = "${TEAM_ID}:${SIGN_ID}"
custom_msg = "Focus Fortress: ${APP_NAME} is blocked during this focus session."

EOF
  else
    BIN=$(defaults read "$APP/Contents/Info.plist" CFBundleExecutable 2>/dev/null || true)
    HASH=$(shasum -a 256 "$APP/Contents/MacOS/$BIN" 2>/dev/null | awk '{print $1}')
    cat <<EOF
[[blocklists.desktop_apps.santa_rules]]
rule_type = "BINARY"
identifier = "${HASH}"
custom_msg = "Focus Fortress: ${APP_NAME} is blocked during this focus session."

EOF
  fi
done
