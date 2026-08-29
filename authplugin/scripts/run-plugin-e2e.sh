#!/bin/bash
# End-to-end proof of the plugin's DECISION path, no root / no login / no
# YubiKey. Builds the plugin + an in-process driver (plugin_e2e_test) that calls
# the real MechanismInvoke against a fake engine, and points it at a mock relay
# that plays the client's key with a software P-256 key.
#
# The cases that matter, and what each proves:
#   1 honest + enforce      -> ALLOW  (a valid client assertion authorises)
#   2 wrongaction + enforce -> DENY   (a signature over a DIFFERENT action is
#                                       rejected — the whole point of the protocol)
#   3 wrongaction + observe -> ALLOW  (observe mode never denies)
#   4 no relay  + enforce   -> ALLOW  (fail-open: a dead relay CANNOT lock you out)
#   5 silent    + enforce   -> ALLOW  (relay hangs -> timeout -> fail-open)
#   6 garbage   + enforce   -> DENY   (a non-signature answer is a definitive fail)
set -uo pipefail
cd "$(dirname "$0")/.."

WORK=$(mktemp -d)
PORT=7699
RELAY_PID=""
cleanup() { [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

echo "== building plugin + e2e driver =="
clang -Wall -Wextra -O2 -o "$WORK/e2e" \
    Sources/plugin_e2e_test.c Sources/immurok_authplugin.c Sources/immurok_verify.c \
    -framework Security -framework CoreFoundation || { echo "build failed"; exit 1; }

echo "== software key (the stand-in YubiKey) =="
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/key.pem"
PUB_HEX=$(openssl ec -in "$WORK/key.pem" -pubout -outform DER 2>/dev/null | tail -c 65 | xxd -p -c 200)

write_config() { # $1 = mode (enforce|observe)
cat > "$WORK/config" <<EOF
relay_host = 127.0.0.1
relay_port = $PORT
timeout_ms = 2500
mode = $1
action_console = login-console
action_screensaver = unlock-screensaver
pubkey = $PUB_HEX
EOF
}

start_relay() { # $1 = relay mode
    python3 scripts/mock-relay.py "$PORT" "$WORK/key.pem" "$1" >"$WORK/relay.log" 2>&1 &
    RELAY_PID=$!
    # wait for listen
    for _ in $(seq 1 50); do
        if nc -z 127.0.0.1 "$PORT" 2>/dev/null; then return 0; fi
        sleep 0.1
    done
}
stop_relay() { [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null; RELAY_PID=""; wait 2>/dev/null; }

rc=0
run() { IMMUROK_CONFIG="$WORK/config" "$WORK/e2e" "$@" || rc=1; }

echo ""
echo "== cases =="

# 1 honest + enforce -> allow
write_config enforce; start_relay honest
run allow immurok-screensaver
stop_relay

# 2 wrongaction + enforce -> deny
write_config enforce; start_relay wrongaction
run deny  immurok-screensaver
stop_relay

# 3 wrongaction + observe -> allow (never denies)
write_config observe; start_relay wrongaction
run allow immurok-screensaver
stop_relay

# 4 no relay + enforce -> allow (fail-open; the anti-lockout guarantee)
write_config enforce   # relay NOT started
run allow immurok-screensaver

# 5 silent relay + enforce -> allow (timeout -> fail-open)
write_config enforce; start_relay silent
run allow immurok-screensaver
stop_relay

# 6 garbage + enforce -> deny (definitive verify failure)
write_config enforce; start_relay garbage
run deny  immurok-screensaver
stop_relay

echo ""
if [ "$rc" -eq 0 ]; then echo "PLUGIN E2E PASSED"; else echo "PLUGIN E2E FAILED"; fi
exit "$rc"
