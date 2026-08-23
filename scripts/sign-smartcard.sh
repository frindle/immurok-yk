#!/bin/bash
# macOS gates CryptoTokenKit's TKSmartCardSlotManager behind the
# com.apple.security.smartcard entitlement: without it, .default is nil and
# no smart card can be seen. This ad-hoc signs a built binary with that
# entitlement — run it on .build/debug/immurok (and immurok-tests if you add
# hardware tests) before any command that talks to a real YubiKey:
#
#   swift build
#   ./scripts/sign-smartcard.sh .build/debug/immurok
#   .build/debug/immurok piv-info
#
# Note: `swift run` rebuilds and re-links, which drops the signature — sign
# the binary and invoke it directly from .build/debug/ instead.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

BIN="${1:?usage: sign-smartcard.sh path/to/binary}"
codesign --force --sign - --entitlements "$SCRIPT_DIR/smartcard.entitlements" "$BIN"
echo "signed $BIN with com.apple.security.smartcard"
codesign -d --entitlements - "$BIN"
