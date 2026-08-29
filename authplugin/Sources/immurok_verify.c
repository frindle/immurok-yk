// immurok_verify.c — see immurok_verify.h.
//
// Uses only Security.framework + CoreFoundation (both present in the
// authorizationhost load context) and CommonCrypto for SHA-256. The ECDSA
// verify uses SecKeyVerifySignature with kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
// which hashes the supplied message with SHA-256 internally and verifies a DER
// signature — the exact counterpart of CryptoKit's isValidSignature(_:for:),
// so a signature this file accepts is one ImmurokKit accepts and vice versa.

#include "immurok_verify.h"

#include <string.h>
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

// "immurok-yk/v1", 13 bytes, no terminator — the mandatory domain tag.
static const unsigned char kDomain[13] = {
    'i','m','m','u','r','o','k','-','y','k','/','v','1'
};
#define IMMUROK_NONCE_LEN 32
#define IMMUROK_MSG_LEN   (13 + IMMUROK_NONCE_LEN + CC_SHA256_DIGEST_LENGTH) // 77

bool immurok_build_message(const char *action,
                           const unsigned char *nonce, size_t nonce_len,
                           unsigned char *out, size_t out_cap, size_t *out_len)
{
    if (!action || !nonce || !out) return false;
    if (nonce_len != IMMUROK_NONCE_LEN) return false;
    if (out_cap < IMMUROK_MSG_LEN) return false;

    unsigned char action_hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(action, (CC_LONG)strlen(action), action_hash);

    size_t off = 0;
    memcpy(out + off, kDomain, sizeof(kDomain)); off += sizeof(kDomain);
    memcpy(out + off, nonce, IMMUROK_NONCE_LEN); off += IMMUROK_NONCE_LEN;
    memcpy(out + off, action_hash, sizeof(action_hash)); off += sizeof(action_hash);

    if (out_len) *out_len = off; // 77
    return true;
}

immurok_result immurok_verify(const char   *action,
                              const unsigned char *nonce,  size_t nonce_len,
                              const unsigned char *sig_der, size_t sig_len,
                              const unsigned char *pubkey_x963, size_t pubkey_len)
{
    if (!action || !nonce || !sig_der || !pubkey_x963) return IMMUROK_BAD_INPUT;
    if (nonce_len != IMMUROK_NONCE_LEN)                return IMMUROK_BAD_INPUT;
    if (pubkey_len != 65 || pubkey_x963[0] != 0x04)    return IMMUROK_BAD_PUBKEY;
    if (sig_len == 0)                                  return IMMUROK_BAD_SIGNATURE;

    unsigned char message[IMMUROK_MSG_LEN];
    size_t message_len = 0;
    if (!immurok_build_message(action, nonce, nonce_len,
                               message, sizeof(message), &message_len)) {
        return IMMUROK_BAD_INPUT;
    }

    immurok_result result = IMMUROK_BAD_SIGNATURE;
    SecKeyRef pubkey = NULL;
    CFDataRef keyData = NULL, msgData = NULL, sigData = NULL;
    CFMutableDictionaryRef attrs = NULL;
    CFErrorRef err = NULL;

    keyData = CFDataCreate(kCFAllocatorDefault, pubkey_x963, (CFIndex)pubkey_len);
    if (!keyData) { result = IMMUROK_BAD_PUBKEY; goto done; }

    attrs = CFDictionaryCreateMutable(kCFAllocatorDefault, 3,
                                      &kCFTypeDictionaryKeyCallBacks,
                                      &kCFTypeDictionaryValueCallBacks);
    if (!attrs) { result = IMMUROK_BAD_PUBKEY; goto done; }
    CFDictionarySetValue(attrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(attrs, kSecAttrKeyClass, kSecAttrKeyClassPublic);

    pubkey = SecKeyCreateWithData(keyData, attrs, &err);
    if (!pubkey) { result = IMMUROK_BAD_PUBKEY; goto done; }

    msgData = CFDataCreate(kCFAllocatorDefault, message, (CFIndex)message_len);
    sigData = CFDataCreate(kCFAllocatorDefault, sig_der, (CFIndex)sig_len);
    if (!msgData || !sigData) { result = IMMUROK_BAD_SIGNATURE; goto done; }

    Boolean ok = SecKeyVerifySignature(pubkey,
                     kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                     msgData, sigData, &err);
    result = ok ? IMMUROK_OK : IMMUROK_BAD_SIGNATURE;

done:
    if (err)     CFRelease(err);
    if (sigData) CFRelease(sigData);
    if (msgData) CFRelease(msgData);
    if (pubkey)  CFRelease(pubkey);
    if (attrs)   CFRelease(attrs);
    if (keyData) CFRelease(keyData);
    return result;
}
