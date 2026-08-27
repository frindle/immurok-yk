#!/bin/bash
# Installs ImmurokAuth.bundle SAFELY, in stages. Run with sudo.
#
# Default (no flags): PRECHECK ONLY — the safe stage.
#   * backs up system.login.console and system.login.screensaver
#   * copies the bundle into /Library/Security/SecurityAgentPlugins/
#   * registers a THROWAWAY custom right (com.frindle.immurok.selftest) that
#     uses the mechanism, exercises it, and reports whether the plugin actually
#     LOADED — this is where openai/codex#24013's library-validation rejection
#     would show up. NOTHING that can affect your ability to log in is touched.
#
# --enforce-screensaver : ONLY after a clean precheck, wire the mechanism into
#   system.login.screensaver (before use-login-window-ui). Screensaver-unlock
#   only — a full reboot still gives you an untouched login window, which is
#   your first escape hatch (this is exactly how the Codex bug stayed
#   recoverable). Requires mode=enforce in the config to actually gate.
#
# --enforce-console : wire it into system.login.console too. This gates the
#   login screen itself. DO NOT use this until screensaver has been trusted for
#   a while AND Remote Login (SSH) is on — SSH uses PAM, not this plugin, so it
#   is your out-of-band recovery path. You are asked to type YES.
#
# Every login-affecting change is preceded by a fresh backup and printed
# rollback command. ./scripts/uninstall.sh reverses everything.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$(id -u)" != "0" ]; then echo "run with sudo"; exit 1; fi

PLUGINS_DIR="/Library/Security/SecurityAgentPlugins"
CONFIG_DIR="/Library/Security/immurok-yk"
BUNDLE="build/ImmurokAuth.bundle"
MECH="ImmurokAuth:immurok,privileged"
SELFTEST_RIGHT="com.frindle.immurok.selftest"
BK="authorizationdb-backups"
STAMP=$(date +%Y%m%d-%H%M%S)

[ -d "$BUNDLE" ] || { echo "no $BUNDLE — run ./scripts/build.sh first"; exit 1; }
mkdir -p "$BK"

backup_right() { # $1 = right name
    local f="$BK/$1.$STAMP.plist"
    security authorizationdb read "$1" > "$f" 2>/dev/null
    echo "  backed up $1 -> $f"
    echo "  rollback:  sudo security authorizationdb write $1 < $f"
}

precheck() {
    echo "== backups =="
    backup_right system.login.console
    backup_right system.login.screensaver

    echo "== install bundle =="
    mkdir -p "$PLUGINS_DIR"
    rm -rf "$PLUGINS_DIR/ImmurokAuth.bundle"
    cp -R "$BUNDLE" "$PLUGINS_DIR/"
    echo "  installed $PLUGINS_DIR/ImmurokAuth.bundle"

    mkdir -p "$CONFIG_DIR"
    if [ ! -f "$CONFIG_DIR/config" ]; then
        cat > "$CONFIG_DIR/config" <<EOF
# immurok-yk auth plugin config. mode=observe NEVER denies (safe default).
relay_host = 127.0.0.1
relay_port = 7695
timeout_ms = 8000
mode = observe
action_console = login-console
action_screensaver = unlock-screensaver
# pubkey = <130 hex chars, X9.63 point from: immurok enroll-piv / ykman piv keys export>
EOF
        chmod 600 "$CONFIG_DIR/config"
        echo "  wrote template $CONFIG_DIR/config (mode=observe, no pubkey yet)"
    fi

    echo "== registering throwaway self-test right (NOT a login right) =="
    cat > /tmp/immurok-selftest-right.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>class</key><string>evaluate-mechanisms</string>
  <key>mechanisms</key><array><string>$MECH</string></array>
  <key>shared</key><false/>
  <key>tries</key><integer>1</integer>
</dict></plist>
EOF
    security authorizationdb write "$SELFTEST_RIGHT" < /tmp/immurok-selftest-right.plist

    echo "== exercising the plugin via the self-test right =="
    # In observe mode with no pubkey the mechanism allows immediately, so this
    # returns fast; we only care whether the plugin LOADED and RAN.
    local since
    since=$(date '+%Y-%m-%d %H:%M:%S')
    security authorize -u "$SELFTEST_RIGHT" >/dev/null 2>&1 || true
    sleep 1

    echo "== load result =="
    if log show --style compact --last 40s 2>/dev/null | grep -q "Library Validation failed.*ImmurokAuth"; then
        echo "  *** REJECTED: SecurityAgentHelper library validation refused the bundle."
        echo "      See RISK.md > 'The signing wall'. Do NOT proceed to any login right."
        echo "      (bundle left installed but not wired into any login path.)"
        return 1
    fi
    if log show --style compact --last 40s 2>/dev/null | grep -q "immurok-yk:"; then
        echo "  OK: plugin loaded and ran (saw its os_log output)."
        echo "  You can now: (a) set a pubkey + mode=enforce in $CONFIG_DIR/config,"
        echo "               (b) stand up a relay on 127.0.0.1:7695,"
        echo "               (c) re-run this with --enforce-screensaver."
        return 0
    fi
    echo "  INCONCLUSIVE: no library-validation rejection seen, but also no plugin"
    echo "  log. Check: log show --last 2m --predicate 'process == \"authorizationhost\"'"
    return 0
}

wire_right() { # $1 = right name
    local right="$1"
    backup_right "$right"
    security authorizationdb read "$right" > /tmp/immurok-$right.plist 2>/dev/null
    # Insert our mechanism at the FRONT of the mechanisms array (index 0), so it
    # runs before use-login-window-ui — matching how Codex wires screensaver.
    /usr/libexec/PlistBuddy -c "Add :mechanisms:0 string '$MECH'" /tmp/immurok-$right.plist
    security authorizationdb write "$right" < /tmp/immurok-$right.plist
    echo "  wired $MECH into $right"
    echo "  rollback: sudo security authorizationdb write $right < $BK/$right.$STAMP.plist"
}

case "${1:-precheck}" in
    precheck)
        precheck ;;
    --enforce-screensaver)
        precheck || { echo "precheck failed — refusing to touch login rights"; exit 1; }
        echo "== wiring system.login.screensaver =="
        wire_right system.login.screensaver
        echo "Done. Lock the screen (Ctrl-Cmd-Q) to test. A full REBOOT bypasses"
        echo "this rule entirely, so you can always get back in."
        ;;
    --enforce-console)
        precheck || { echo "precheck failed — refusing to touch login rights"; exit 1; }
        echo "!! This gates the LOGIN WINDOW. Make sure Remote Login (SSH) is ON:"
        echo "   sudo systemsetup -setremotelogin on"
        read -r -p "Type YES to wire system.login.console: " ans
        [ "$ans" = "YES" ] || { echo "aborted"; exit 1; }
        wire_right system.login.console
        ;;
    *)
        echo "usage: sudo $0 [precheck | --enforce-screensaver | --enforce-console]"; exit 2 ;;
esac
