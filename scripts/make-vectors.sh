#!/bin/bash
# Regenerates the kind of cross-implementation vectors embedded in
# Sources/immurok-tests/CrossImplementationVectorTests.swift (openssl signs,
# CryptoKit must verify). The committed vectors were produced exactly this
# way with OpenSSL 3.6.3; rerunning produces a NEW key/signature — paste all
# printed values together if you refresh them.
set -euo pipefail

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

ACTION="unlock-screen"

python3 - "$ACTION" <<'EOF'
import hashlib, sys
action = sys.argv[1].encode()
domain = b"immurok-yk/v1"
nonce = bytes(range(1, 33))  # fixed 01..20 for the vector
ah = hashlib.sha256(action).digest()
msg = domain + nonce + ah
open("msg.bin", "wb").write(msg)
print("action:      ", action.decode())
print("nonce:       ", nonce.hex())
print("actionHash:  ", ah.hex())
print("message:     ", msg.hex())
EOF

openssl ecparam -name prime256v1 -genkey -noout -out key.pem
openssl ec -in key.pem -pubout -out pub.pem 2>/dev/null
openssl dgst -sha256 -sign key.pem -out sig.der msg.bin
openssl dgst -sha256 -verify pub.pem -signature sig.der msg.bin

echo "publicKeyX963: $(openssl ec -in key.pem -pubout -outform DER 2>/dev/null | tail -c 65 | xxd -p -c 200)"
echo "signatureDER:  $(xxd -p -c 200 sig.der)"

openssl req -new -x509 -key key.pem -subj "/CN=immurok-yk-test" -days 3650 -outform DER -out cert.der 2>/dev/null
echo "certificateDER (base64):"
base64 -i cert.der
