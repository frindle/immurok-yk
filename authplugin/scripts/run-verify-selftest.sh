#!/bin/bash
# Proves the C verifier (immurok_verify.c) agrees with the immurok-yk/v1 byte
# contract, using openssl-produced P-256 vectors and NO YubiKey. Positive case
# plus the negatives that matter: wrong action, flipped nonce, tampered
# signature, wrong key, and a bad-length nonce. Mirrors the Swift suite's
# negative coverage so the C path can be trusted by the login-context plugin.
set -euo pipefail
cd "$(dirname "$0")/.."

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "== building verify_selftest =="
clang -Wall -Wextra -O2 \
    -o "$WORK/verify_selftest" \
    Sources/verify_selftest.c Sources/immurok_verify.c \
    -framework Security -framework CoreFoundation

ACTION="unlock-screensaver"
OTHER="wipe-disk"

# Deterministic 32-byte nonce (01..20), same convention as make-vectors.sh.
NONCE_HEX=$(python3 -c "print(bytes(range(1,33)).hex())")

# message = domain || nonce || SHA256(action)   (built in Python, independent of the C code)
build_msg() { # $1 = action -> writes $2 binary, echoes hex
python3 - "$1" "$2" <<'EOF'
import hashlib, sys
action, out = sys.argv[1], sys.argv[2]
nonce = bytes(range(1,33))
msg = b"immurok-yk/v1" + nonce + hashlib.sha256(action.encode()).digest()
open(out,"wb").write(msg)
print(msg.hex())
EOF
}

echo "== generating P-256 key + signature with openssl =="
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/key.pem"
# X9.63 uncompressed point = last 65 bytes of the DER SPKI.
PUB_HEX=$(openssl ec -in "$WORK/key.pem" -pubout -outform DER 2>/dev/null | tail -c 65 | xxd -p -c 200)

# A SECOND, unrelated key — for the wrong-key negative.
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/key2.pem"
PUB2_HEX=$(openssl ec -in "$WORK/key2.pem" -pubout -outform DER 2>/dev/null | tail -c 65 | xxd -p -c 200)

build_msg "$ACTION" "$WORK/msg.bin" >/dev/null
openssl dgst -sha256 -sign "$WORK/key.pem" -out "$WORK/sig.der" "$WORK/msg.bin"
SIG_HEX=$(xxd -p -c 200 "$WORK/sig.der")

# Tampered signature: flip the last byte.
SIG_BAD_HEX=$(python3 -c "s=bytearray.fromhex('$SIG_HEX'); s[-1]^=1; print(s.hex())")
# Flipped nonce: flip first nonce byte.
NONCE_BAD_HEX=$(python3 -c "s=bytearray.fromhex('$NONCE_HEX'); s[0]^=1; print(s.hex())")

echo ""
echo "== assertions (exit code aggregated) =="
rc=0
run() { "$WORK/verify_selftest" "$@" || rc=1; }

# 1. valid signature for the right action+nonce  -> OK (0)
run "$ACTION"          "$NONCE_HEX"     "$PUB_HEX"  "$SIG_HEX"     0
# 2. THE central property: same signature, DIFFERENT action -> reject (3)
run "$OTHER"           "$NONCE_HEX"     "$PUB_HEX"  "$SIG_HEX"     3
# 3. right action but a flipped nonce -> reject (3)
run "$ACTION"          "$NONCE_BAD_HEX" "$PUB_HEX"  "$SIG_HEX"     3
# 4. tampered signature -> reject (3)
run "$ACTION"          "$NONCE_HEX"     "$PUB_HEX"  "$SIG_BAD_HEX" 3
# 5. wrong (unrelated) public key -> reject (3)
run "$ACTION"          "$NONCE_HEX"     "$PUB2_HEX" "$SIG_HEX"     3
# 6. malformed nonce length (31 bytes) -> BAD_INPUT (1)
SHORT_NONCE=${NONCE_HEX:0:62}
run "$ACTION"          "$SHORT_NONCE"   "$PUB_HEX"  "$SIG_HEX"     1

echo ""
if [ "$rc" -eq 0 ]; then
    echo "VERIFY SELFTEST PASSED"
else
    echo "VERIFY SELFTEST FAILED"
fi
exit "$rc"
