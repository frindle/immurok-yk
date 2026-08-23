#!/bin/bash
# Cross-implementation check, reverse direction: a signature produced by the
# Swift SoftwareSigner (CryptoKit) must verify under openssl. The forward
# direction (openssl-signed, CryptoKit-verified) is baked into the test
# suite as CrossImplementationVectorTests. Together they demonstrate that
# nothing in the byte contract is CryptoKit-private — which is exactly what
# the YubiKey (a third implementation) depends on.
set -euo pipefail
cd "$(dirname "$0")/.."

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

swift build > /dev/null
BIN=.build/debug/immurok

"$BIN" keygen --key-id crosscheck --store "$WORK/store" > "$WORK/keygen.txt"
PUB_HEX=$(awk '/public key/ {print $4}' "$WORK/keygen.txt")

"$BIN" challenge --key-id crosscheck --action "crosscheck-action" --store "$WORK/store" > "$WORK/ch.txt"
CHID=$(awk '/challenge-id/ {print $2}' "$WORK/ch.txt")
MSG_HEX=$(awk '/message/ {print $2}' "$WORK/ch.txt")

"$BIN" sign --challenge-id "$CHID" --store "$WORK/store" > "$WORK/sig.txt"
SIG_HEX=$(awk '/signature/ {print $3}' "$WORK/sig.txt")

# Rebuild artifacts openssl understands: SPKI PEM from the X9.63 point,
# message + DER signature as binary files.
python3 - "$PUB_HEX" "$MSG_HEX" "$SIG_HEX" "$WORK" <<'EOF'
import base64, sys
pub, msg, sig, work = sys.argv[1:5]
point = bytes.fromhex(pub)
assert len(point) == 65 and point[0] == 0x04
# SubjectPublicKeyInfo header for id-ecPublicKey / prime256v1, uncompressed point
spki = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200") + point
pem = "-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(spki).decode() + "-----END PUBLIC KEY-----\n"
open(f"{work}/pub.pem", "w").write(pem)
open(f"{work}/message.bin", "wb").write(bytes.fromhex(msg))
open(f"{work}/sig.der", "wb").write(bytes.fromhex(sig))
EOF

echo "openssl verifying Swift-produced signature..."
openssl dgst -sha256 -verify "$WORK/pub.pem" -signature "$WORK/sig.der" "$WORK/message.bin"

echo "tampering with the message (verification must now FAIL)..."
python3 -c "
import sys
d = bytearray(open('$WORK/message.bin','rb').read()); d[0] ^= 1
open('$WORK/message-bad.bin','wb').write(bytes(d))"
if openssl dgst -sha256 -verify "$WORK/pub.pem" -signature "$WORK/sig.der" "$WORK/message-bad.bin" 2>/dev/null; then
    echo "CROSSCHECK FAILED: tampered message verified"
    exit 1
fi
echo "Verification Failure (as required)"
echo "CROSSCHECK PASSED"
