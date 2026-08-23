#!/usr/bin/env python3
"""Mock immurok-yk relay — stands in for the remote client's YubiKey using a
software P-256 key (signing via openssl), so the auth plugin's full flow can be
tested with no hardware. NOT for production: a real relay carries the challenge
to an actual YubiKey over an authenticated transport (e.g. Clamshell's WS).

Protocol (plugin -> relay):   "IMMUROK1 <action> <nonce_hex>\n"
         (relay  -> plugin):  "<der_sig_hex>\n"  |  "DENY\n"

Modes:
  honest      sign exactly the action+nonce the plugin asked for  (-> allow)
  wrongaction ignore the request's action, sign a fixed other one  (-> invalid)
  garbage     return bytes that are not a valid signature          (-> invalid)
  deny        return "DENY"                                        (-> no sig)
  silent      accept, send nothing (exercises the plugin timeout)
"""
import hashlib, socket, subprocess, sys, tempfile, os

DOMAIN = b"immurok-yk/v1"

def sign(key_pem, action, nonce):
    msg = DOMAIN + nonce + hashlib.sha256(action.encode()).digest()
    with tempfile.NamedTemporaryFile(delete=False) as mf:
        mf.write(msg); msgpath = mf.name
    try:
        der = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", key_pem, msgpath])
    finally:
        os.unlink(msgpath)
    return der.hex()

def main():
    port = int(sys.argv[1]); key_pem = sys.argv[2]; mode = sys.argv[3]
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen(4)
    print(f"mock-relay: port={port} mode={mode}", flush=True)
    while True:
        conn, _ = srv.accept()
        try:
            data = b""
            while b"\n" not in data:
                chunk = conn.recv(1024)
                if not chunk: break
                data += chunk
            line = data.decode(errors="replace").strip()
            parts = line.split()
            if len(parts) != 3 or parts[0] != "IMMUROK1":
                conn.sendall(b"DENY\n"); continue
            action, nonce_hex = parts[1], parts[2]
            nonce = bytes.fromhex(nonce_hex)

            if mode == "silent":
                continue
            if mode == "deny":
                conn.sendall(b"DENY\n"); continue
            if mode == "garbage":
                conn.sendall(b"deadbeef\n"); continue
            if mode == "wrongaction":
                sig = sign(key_pem, "attacker-chosen-action", nonce)
            else:  # honest
                sig = sign(key_pem, action, nonce)
            conn.sendall((sig + "\n").encode())
        except Exception as e:
            try: conn.sendall(b"DENY\n")
            except Exception: pass
            print("mock-relay error:", e, flush=True)
        finally:
            conn.close()

if __name__ == "__main__":
    main()
