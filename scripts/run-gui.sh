#!/bin/bash
# Build, entitle and launch the menu-bar GUI in one step.
#
# The GUI needs com.apple.security.smartcard exactly as the CLI does
# (TKSmartCardSlotManager.default is nil without it, so no YubiKey can be
# seen at all). `swift run immurok-gui` is NOT usable for hardware work: it
# re-links the binary and drops the ad-hoc signature every time. Hence build →
# sign → launch the binary from .build/debug directly.
#
#   ./scripts/run-gui.sh
#
# The app has no Dock icon (.accessory) — look for the key glyph in the menu
# bar. Quit it from its own menu, or with `pkill -f immurok-gui`.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"

CONFIG="${1:-debug}"
BIN="$ROOT/.build/$CONFIG/immurok-gui"

swift build --package-path "$ROOT" $([ "$CONFIG" = release ] && echo --configuration release)
"$SCRIPT_DIR/sign-smartcard.sh" "$BIN"
echo "launching $BIN — look for the key glyph in the menu bar"
exec "$BIN"
