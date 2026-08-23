# immurok-yk protocol v1

Normative specification. An implementation that follows this document
interoperates with `ImmurokKit` regardless of language or signing hardware —
`scripts/crosscheck.sh` demonstrates exactly that with OpenSSL.

## 1. Purpose

Prove that **a specific human-held key authorised one specific pending action**,
at a point in time, to a host that may be remote.

It does *not* prove what a human saw or intended. See `SECURITY.md`.

## 2. Wire format

```
message   = "immurok-yk/v1" || nonce || SHA256(action)
assertion = ECDSA-P256-SHA256(message)
```

| field | type | notes |
|---|---|---|
| domain tag | ASCII, 13 bytes | exactly `immurok-yk/v1`, no terminator |
| `nonce` | 32 bytes | CSPRNG, unique per challenge, never reused |
| `SHA256(action)` | 32 bytes | digest of the UTF-8 action string |
| `assertion` | DER ECDSA signature | raw `r||s` (64 bytes) also accepted on input |

Signers compute `SHA256(message)` and sign that digest with a NIST P-256 key.
Verifiers reconstruct `message` from the action and nonce **they** hold — never
from anything the client sends — and verify the signature over its SHA-256.

**The domain tag is mandatory.** It prevents a signature produced for this
protocol being replayed into any other protocol that signs with the same key,
and vice versa.

## 3. Action binding

`SHA256(action)` is inside the signed bytes. An assertion obtained for action A
therefore cannot confirm action B, even when both use the same action string,
because the nonce also differs. This is the property the protocol exists for,
and it is the one an implementation MUST NOT weaken — for example by verifying
only the nonce, or by letting the client supply the action alongside the
signature.

## 4. Host obligations

A conforming host MUST:

1. generate `nonce` from a CSPRNG, 32 bytes, unique per challenge;
2. bind each challenge to exactly one action string at issuance;
3. treat a challenge as **single-use** — consume it on the first successful
   verification, and reject any later presentation;
4. **expire** challenges (default 30 s) and reject expired ones even if the
   signature is valid;
5. **cap failed attempts** per challenge (default 5) and burn the challenge
   when exceeded;
6. verify against a **previously enrolled** public key, identified by key id.

Points 3–5 are what turn a valid signature into a valid *authorisation*.
A verifier that checks only the signature is not conforming.

## 5. Enrollment

A public key is enrolled against a key id before any challenge is issued.

For PIV, the public key SHOULD be taken from the **Yubico F9 attestation
certificate** where available: that certificate is signed by a Yubico
intermediate and asserts the key was generated on-device and never exported.
Falling back to the slot certificate is permitted but proves less — it does not
distinguish an on-card key from an imported one.

## 6. Signature encoding

Verifiers MUST accept DER. Verifiers SHOULD also accept raw `r||s` (64 bytes),
since some tooling emits it. Signers MAY emit either; PIV emits DER.

## 7. Versioning

The domain tag carries the version. A change to the message construction MUST
change the tag (`immurok-yk/v2`, …). Verifiers MUST reject tags they do not
implement rather than attempting a lenient parse.

## 8. Test vectors

`scripts/make-vectors.sh` regenerates the cross-implementation vectors used by
`Sources/immurok-tests/CrossImplementationVectorTests.swift`. Those vectors are
OpenSSL-produced and verified by CryptoKit through the full host path; the
reverse direction (Swift-signed, OpenSSL-verified, with a tamper negative) is
`scripts/crosscheck.sh`. Both directions are required for a claim of interop.
