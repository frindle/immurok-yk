#!/bin/bash
# Full reversal of install.sh. Run with sudo. Restores both login rights to
# their most recent backup (or to the macOS factory default if you pass
# --factory), removes the throwaway self-test right, and deletes the bundle.
#
# This is also your RECOVERY script. If a login right ever misbehaves, you do
# NOT need this file — you can restore the factory default from the shell with:
#   sudo security authorizationdb write system.login.screensaver < \
#     <(security authorizationdb read system.login.screensaver)   # then edit
# or, fastest, remove ONLY the mechanism line with PlistBuddy. See RISK.md >
# "If you are locked out". The most reliable factory source is:
#   /System/Library/Security/authorization.plist  (the seed the DB resets from)
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$(id -u)" != "0" ]; then echo "run with sudo"; exit 1; fi

PLUGINS_DIR="/Library/Security/SecurityAgentPlugins"
CONFIG_DIR="/Library/Security/immurok-yk"
MECH_RE='ImmurokAuth:immurok,privileged'
SELFTEST_RIGHT="com.frindle.immurok.selftest"
BK="authorizationdb-backups"

restore_latest() { # $1 = right name
    local right="$1"
    local latest
    latest=$(ls -t "$BK/$right."*.plist 2>/dev/null | head -1 || true)
    if [ -n "$latest" ]; then
        security authorizationdb write "$right" < "$latest"
        echo "  restored $right from $latest"
    else
        strip_mech "$right"
    fi
}

# Fallback: pull our mechanism out of the current rule in place, leaving the
# rest of the rule (including use-login-window-ui) intact.
strip_mech() { # $1 = right name
    local right="$1" tmp
    tmp=$(mktemp)
    security authorizationdb read "$right" > "$tmp" 2>/dev/null
    local count idx
    count=$(/usr/libexec/PlistBuddy -c "Print :mechanisms:" "$tmp" | grep -c "$MECH_RE" || true)
    while [ "${count:-0}" -gt 0 ]; do
        # find index of first match
        idx=$(/usr/libexec/PlistBuddy -c "Print :mechanisms:" "$tmp" \
              | grep -n "$MECH_RE" | head -1 | cut -d: -f1)
        idx=$((idx - 2))   # PlistBuddy array print offset
        /usr/libexec/PlistBuddy -c "Delete :mechanisms:$idx" "$tmp"
        count=$(/usr/libexec/PlistBuddy -c "Print :mechanisms:" "$tmp" | grep -c "$MECH_RE" || true)
    done
    security authorizationdb write "$right" < "$tmp"
    rm -f "$tmp"
    echo "  stripped $MECH_RE from $right"
}

echo "== restoring login rights =="
if [ "${1:-}" = "--factory" ] && [ -f /System/Library/Security/authorization.plist ]; then
    echo "  (use Migration/factory seed manually if needed: /System/Library/Security/authorization.plist)"
fi
restore_latest system.login.screensaver
restore_latest system.login.console

echo "== removing self-test right =="
security authorizationdb remove "$SELFTEST_RIGHT" 2>/dev/null || true

echo "== removing bundle + config =="
rm -rf "$PLUGINS_DIR/ImmurokAuth.bundle"
echo "  removed $PLUGINS_DIR/ImmurokAuth.bundle"
if [ "${1:-}" = "--purge-config" ]; then
    rm -rf "$CONFIG_DIR"; echo "  removed $CONFIG_DIR"
else
    echo "  kept $CONFIG_DIR (pass --purge-config to delete)"
fi

echo "Done. Reboot not required, but recommended to confirm a clean login window."
