// verify_selftest.c — exercises immurok_verify() from the command line so the
// C verifier can be proven against real openssl-produced vectors WITHOUT any
// YubiKey. Driven by scripts/run-verify-selftest.sh.
//
//   verify_selftest <action> <nonce_hex> <pubkey_x963_hex> <sig_der_hex> <expected>
//
// <expected> is the immurok_result the call must return (0=OK, 1=BAD_INPUT,
// 2=BAD_PUBKEY, 3=BAD_SIGNATURE). Exit 0 iff the actual result equals expected,
// so each invocation is a single pass/fail assertion the shell driver checks.

#include "immurok_verify.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Decodes a hex string into a freshly malloc'd buffer. Returns length, or -1.
static long hexdecode(const char *hex, unsigned char **out) {
    size_t n = strlen(hex);
    if (n % 2 != 0) return -1;
    size_t len = n / 2;
    unsigned char *buf = malloc(len ? len : 1);
    if (!buf) return -1;
    for (size_t i = 0; i < len; i++) {
        unsigned int byte;
        if (sscanf(hex + 2 * i, "%2x", &byte) != 1) { free(buf); return -1; }
        buf[i] = (unsigned char)byte;
    }
    *out = buf;
    return (long)len;
}

static const char *name(immurok_result r) {
    switch (r) {
        case IMMUROK_OK:            return "OK";
        case IMMUROK_BAD_INPUT:     return "BAD_INPUT";
        case IMMUROK_BAD_PUBKEY:    return "BAD_PUBKEY";
        case IMMUROK_BAD_SIGNATURE: return "BAD_SIGNATURE";
    }
    return "?";
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: %s <action> <nonce_hex> <pubkey_hex> <sig_hex> <expected_code>\n", argv[0]);
        return 2;
    }
    const char *action = argv[1];
    unsigned char *nonce = NULL, *pubkey = NULL, *sig = NULL;
    long nonce_len  = hexdecode(argv[2], &nonce);
    long pubkey_len = hexdecode(argv[3], &pubkey);
    long sig_len    = hexdecode(argv[4], &sig);
    int expected    = atoi(argv[5]);

    if (nonce_len < 0 || pubkey_len < 0 || sig_len < 0) {
        fprintf(stderr, "hex decode failed\n");
        return 2;
    }

    immurok_result got = immurok_verify(action,
                                        nonce,  (size_t)nonce_len,
                                        sig,    (size_t)sig_len,
                                        pubkey, (size_t)pubkey_len);

    int pass = (got == (immurok_result)expected);
    printf("  action=%-20s expected=%-13s got=%-13s  %s\n",
           action, name((immurok_result)expected), name(got),
           pass ? "PASS" : "*** FAIL ***");

    free(nonce); free(pubkey); free(sig);
    return pass ? 0 : 1;
}
