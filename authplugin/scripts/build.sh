#!/bin/bash
# Builds ImmurokAuth.bundle — the SecurityAgent authorization plugin — and,
# unless told otherwise, code-signs it. Produces build/ImmurokAuth.bundle.
#
# NB: building and signing the bundle is fully doable here; whether a given
# signature is ACCEPTED by SecurityAgentHelper's library validation at load
# time is the one thing that cannot be proven without installing on the target
# Mac. See RISK.md ("The signing wall") — openai/codex#24013 documents a
# Developer-ID-signed plugin being rejected on macOS 26.5 with
# "mapping process is a platform binary, but mapped file is not". Use
# ./scripts/install.sh, which verifies load against a throwaway right BEFORE
# anything touches system.login.*, precisely to surface that failure safely.
set -euo pipefail
cd "$(dirname "$0")/.."

SIGN_ID="${IMMUROK_SIGN_ID:--}"   # default ad-hoc ("-"); override for a real identity
OUT="build/ImmurokAuth.bundle"

rm -rf build
mkdir -p "$OUT/Contents/MacOS"
cp Info.plist "$OUT/Contents/Info.plist"

echo "== compiling bundle executable =="
clang -Wall -Wextra -O2 -bundle \
    -o "$OUT/Contents/MacOS/ImmurokAuth" \
    Sources/immurok_authplugin.c Sources/immurok_verify.c \
    -framework Security -framework CoreFoundation

echo "== signing ($SIGN_ID) =="
codesign --force --sign "$SIGN_ID" --timestamp=none "$OUT"
codesign --verify --verbose=2 "$OUT" || true

echo ""
echo "built: $OUT"
echo "mechanism string to reference: ImmurokAuth:immurok,privileged"
