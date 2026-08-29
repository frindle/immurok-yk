// immurok_verify.h — self-contained C verifier for the immurok-yk/v1 contract.
//
// This is a byte-for-byte reimplementation of ImmurokKit's ChallengeCrypto in
// plain C over Security.framework, with NO Swift runtime and NO third-party
// dependency, because it is meant to be linked into a macOS SecurityAgent
// authorization plugin that loads inside `authorizationhost` at the login
// window — a context where pulling in the Swift runtime or SPM packages is a
// liability. The Swift library remains the reference implementation and the
// place the protocol is specified; this file must agree with it exactly, and
// `verify_selftest` proves it does against openssl-produced vectors.
//
// Contract (see immurok-yk/PROTOCOL.md):
//   message   = "immurok-yk/v1" (13 bytes) || nonce (32) || SHA256(action) (32)
//   assertion = ECDSA-P256 over SHA256(message), DER-encoded
//
// The public key is a NIST P-256 point in X9.63 uncompressed form
// (0x04 || X(32) || Y(32) == 65 bytes) — exactly what
// SecKeyCopyExternalRepresentation yields for a key pulled off a PIV cert, and
// what `ykman piv keys export` / openssl emit (after the SPKI wrapper).

#ifndef IMMUROK_VERIFY_H
#define IMMUROK_VERIFY_H

#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// Result of a verification attempt. Anything other than IMMUROK_OK is a reject.
typedef enum {
    IMMUROK_OK = 0,              // signature valid for THIS action+nonce
    IMMUROK_BAD_INPUT = 1,       // wrong-length nonce, null pointers, etc.
    IMMUROK_BAD_PUBKEY = 2,      // public key bytes not a valid P-256 point
    IMMUROK_BAD_SIGNATURE = 3,   // signature malformed or does not verify
} immurok_result;

// Verify an immurok-yk/v1 assertion.
//
//   action       UTF-8 action string the VERIFIER holds (never client-supplied)
//   nonce        the 32-byte challenge nonce the verifier issued
//   nonce_len    must be 32
//   sig_der      DER-encoded ECDSA P-256 signature (as PIV / openssl emit)
//   sig_len      length of sig_der
//   pubkey_x963  65-byte X9.63 uncompressed point (0x04 || X || Y)
//   pubkey_len   must be 65
//
// Returns IMMUROK_OK only when the signature verifies over the reconstructed
// message. The action digest and nonce are both inside the signed bytes, so a
// signature captured for a different pending action can never return OK here.
immurok_result immurok_verify(const char   *action,
                              const unsigned char *nonce,  size_t nonce_len,
                              const unsigned char *sig_der, size_t sig_len,
                              const unsigned char *pubkey_x963, size_t pubkey_len);

// Fills `out` (must be >= 77 bytes) with the reconstructed signed message
// ("immurok-yk/v1" || nonce || SHA256(action)) and writes its length (77) to
// *out_len. Exposed so a caller can hand the exact bytes to a hardware verify
// path or log them. Returns false on bad input.
bool immurok_build_message(const char *action,
                           const unsigned char *nonce, size_t nonce_len,
                           unsigned char *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif // IMMUROK_VERIFY_H
