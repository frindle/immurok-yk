# immurok-yk

A reimplementation of the [immurok](https://github.com/immurok/immurok) concept —
peer-to-peer local-event signing: a host issues a nonce for a pending
privileged action, a physical key signs it, the host verifies — with a
**YubiKey 5 (PIV applet)** as the key device instead of a BLE fingerprint key.

The core is a standalone, transport-agnostic Swift library. Nothing in it
knows about WebSockets, Clamshell, or any particular consumer: the same
primitive fits sudo gating, SSH-adjacent approval hooks, or any other
"prove a human touched the key for THIS specific pending action" case.

## The contract

```
message   = "immurok-yk/v1" || nonce(32) || SHA256(action)
assertion = ECDSA-P256( SHA256(message) )      # DER, raw r||s also accepted
```

- The **action is bound into the signed bytes**, so an assertion obtained for
  action A can never confirm action B — even a same-named action, because the
  nonce differs too. This is the property the whole design exists for.
- Challenges are **single-use** (consumed on first successful verify → replay
  rejected), **expire** (30 s default), and burn after too many bad
  signature attempts (5 default).
- Verification is plain ECDSA P-256 over SHA-256 — deliberately, because that
  is exactly what a YubiKey PIV slot emits, what CryptoKit verifies natively,
  and what Clamshell's existing ConfirmationBridge already speaks.

Two API shapes:

- `ConfirmationHost` — stateful: `enroll` / `issueChallenge` / `verify`,
  with replay, expiry, and attempt-cap enforced inside, plus JSON
  snapshot/restore so protection survives restarts.
- `ChallengeCrypto.verify(action:nonce:assertion:publicKey:)` — stateless
  one-shot for consumers that manage their own nonce lifecycle.

## Why PIV (the applet decision)

Penn's brief: consider the whole YubiKey, pick on security properties.

| Applet | Verdict | Why |
|---|---|---|
| **PIV (slot 9c, ECCP256)** | **chosen** | Asymmetric: the host stores only a public key, so a compromised host can *verify* but never *forge*. Signs arbitrary 32-byte digests (GENERAL AUTHENTICATE = raw ECDSA over what you hand it) — an exact fit for the challenge contract. Touch policy is enforced **on-card**, set at key generation, immutable without regenerating the key. Slot F9 attestation proves at enrollment that the key was generated on-device and cannot exist anywhere else. Multi-host trust is just "give each host the public key." |
| HMAC-SHA1 challenge-response (OTP slots) | rejected | Closest to immurok's original symmetric shape and much simpler — but every verifying host must hold the same secret the key holds, so any host that can verify can also forge, and host compromise clones the credential. Multi-host enrollment means replicating that secret further. Asymmetric strictly dominates here. |
| OpenPGP smartcard | rejected | Can sign arbitrary data and supports touch, but offers no property PIV lacks, adds a GnuPG/ccid software stack, and has no attestation story for enrollment. |
| FIDO2/WebAuthn | rejected (re-checked, see below) | An assertion is an rpId-bound ceremony over CTAP-structured data (authenticatorData ‖ SHA256(clientDataJSON)) — not arbitrary-message signing, so it cannot produce a signature over this (or Clamshell's existing) challenge format. |
| OATH (TOTP/HOTP) | rejected | Codes, not signatures: no challenge binding, phishable/relayable, nothing ties a code to a specific pending action. |

**The FIDO2 re-check** (the brief asked not to dismiss it on stale research):

- `hmac-secret` gives HMAC-SHA256(credRandom, salt) during an assertion with
  user presence. But credRandom never leaves the authenticator, so a host
  **cannot verify the response to a fresh nonce** — it can only recognize
  outputs for salts it recorded before. Fresh-nonce challenge-response is
  structurally impossible with it; it is a key-derivation tool (its actual
  purpose, e.g. offline unlock). Not a drop-in.
- The CTAP 2.2-era "sign" extension (arbitrary asymmetric signing over
  WebAuthn) would genuinely change this analysis — but it is not shipped in
  YubiKey firmware you can buy, so it is not buildable today.

So the original conclusion stands, now with the reasons on record: FIDO2 is
not a drop-in for immurok-style local-event signing; PIV is.

## What works right now (no hardware, real crypto)

- `ImmurokKit` library: host + software signer. The software signer is
  CryptoKit ECDSA P-256, same curve/digest/DER encoding as the hardware —
  a host cannot distinguish the two from bytes. What it lacks is only the
  guarantee hardware exists for: key non-extractability and touch presence.
- `immurok` CLI: enrollment, challenge issuance, signing, verification,
  with host state (enrolled keys + pending challenges) persisted so replay
  protection holds across separate invocations.
- `immurok-tests`: 42 tests / 87 expectations, including the negatives that
  matter: replayed nonce, genuinely expired nonce (real wait), wrong key,
  malformed signature, and an assertion valid for a *different* pending
  action than the one being confirmed (both different-name and same-name
  variants).
- Cross-implementation proof both directions: OpenSSL-signed vectors are
  verified by CryptoKit in the test suite (through the full host verify
  path, plus a real openssl-generated X.509 cert through the PIV enrollment
  parsing path), and `scripts/crosscheck.sh` verifies a Swift-produced
  signature under openssl (with a tamper-negative).
- The entire PIV **protocol layer** (`PIVProtocol`): APDU construction and
  response parsing for SELECT, VERIFY PIN, GENERAL AUTHENTICATE, GET DATA
  (certificate object), Yubico attestation (INS F9), GET RESPONSE chaining,
  BER-TLV — pure functions, unit-tested against hand-derived expected bytes
  from NIST SP 800-73-4.

```sh
swift run immurok-tests        # full suite
swift run immurok demo         # end-to-end loop + negatives, software signer
./scripts/crosscheck.sh        # Swift-signed, openssl-verified
swift run immurok help
```

(Tests are a plain executable, not XCTest/Swift Testing, because on a
Command Line Tools-only Mac XCTest is absent and the CLT's bundled
Testing.framework is broken at runtime — see `Sources/immurok-tests/Harness.swift`.)

## What needs hardware, and exactly how to verify it

`PIVCard` (CryptoTokenKit transport) and `PIVSigner` are fully implemented,
not stubs — but no YubiKey was available on the machine this was built on,
so the last hop (real APDUs over CCID) is untested. Verified as far as
physically possible: with the smartcard entitlement the slot manager
resolves and the probe correctly reports "no smart-card reader/slot found";
without the entitlement the error message points at the signing script.

With a YubiKey 5 plugged in:

```sh
brew install ykman

# one-time key setup: generate ECCP256 on-card in slot 9c, touch required for every signature.
# 9C, not 9A: slot 9A is reserved for macOS PIV login pairing (guided-piv-setup.sh hardcodes it).
# Generating into a slot that already holds a key overwrites it irreversibly — run `ykman piv info` first.
ykman piv keys generate --algorithm ECCP256 --pin-policy once --touch-policy always 9c /tmp/piv-9c.pem

# build, entitle, and probe (swift run re-links and drops the signature — invoke .build/debug directly)
swift build
./scripts/sign-smartcard.sh .build/debug/immurok
.build/debug/immurok piv-info

# enroll from the card (prefers the F9 attestation cert — proves on-device generation)
.build/debug/immurok enroll-piv --key-id my-yubikey

# full loop on hardware (PIN from Keychain; expect 3 touches)
security add-generic-password -s immurok-piv-pin -a piv -w   # once, interactive
IMMUROK_PIV_PIN=$(security find-generic-password -s immurok-piv-pin -w) .build/debug/immurok demo --piv

# or step by step
.build/debug/immurok challenge --key-id my-yubikey --action "unlock-screen"
IMMUROK_PIV_PIN=$(security find-generic-password -s immurok-piv-pin -w) .build/debug/immurok sign --challenge-id <UUID> --piv
.build/debug/immurok verify --challenge-id <UUID> --signature <HEX>
```

Independent sanity check that the card's signature matches this repo's
contract, without any immurok code in the loop:

```sh
.build/debug/immurok challenge --key-id my-yubikey --action t   # note the message hex
python3 -c "import hashlib,sys;open('/tmp/d.bin','wb').write(hashlib.sha256(bytes.fromhex(sys.argv[1])).digest())" <MESSAGE_HEX>
ykman piv keys export 9c /tmp/pub.pem   # or use the PEM from key generation
yubico-piv-tool -a verify-pin -a sign -s 9c -A ECCP256 -H SHA256 -i /tmp/d.bin -o /tmp/sig.der   # if installed
openssl dgst -sha256 -verify /tmp/pub.pem -signature /tmp/sig.der <(python3 -c "import sys;sys.stdout.buffer.write(bytes.fromhex('<MESSAGE_HEX>'))")
```

## Scope honesty — where the premise bends

- **One touch cannot honestly authorize a wrapped subprocess** (the
  "AI-agent-gate" idea). No YubiKey applet changes this. One touch gates
  exactly one GENERAL AUTHENTICATE — one signature over one challenge. PIV's
  `--touch-policy cached` widens that to a **15-second window**, which is a
  bounded *time* grant, not a bounded *process* grant: anything running on
  the host during those 15 s can sign too. If "one touch per approved
  action" is the claim, use `always` and issue one challenge per action; a
  subprocess gate built on `cached` would be claiming a property the
  hardware does not provide.
- **Touch proves presence, not intent.** The YubiKey has no display; the
  human sees the action description on whatever screen asked for the touch.
  If the host requesting confirmation is itself compromised, it can show
  "unlock-screen" while the challenge says "wipe-disk". The action binding
  protects the *verifier* (an assertion cannot be redirected to a different
  action); it cannot give the *signer* WYSIWYS. immurok's fingerprint key
  has the same limitation.
- **Screen unlock stays OS-gated.** On macOS the lock screen is a security
  boundary (Clamshell's PROTOCOL.md documents this); this mechanism can
  gate an application's decision to *attempt* privileged things, it cannot
  cross OS boundaries the OS reserves for itself.
- **The software signer is a test double, on purpose.** Its key sits in a
  0600 file with no passphrase. Dressing it up (Keychain, encryption) would
  blur exactly the line this project exists to draw: only the hardware path
  provides non-extractability and presence.
- **`ConfirmationHost` is not thread-safe** by itself — confine it to one
  queue/actor. Single-file JSON snapshotting is honest for one host process,
  not for concurrent verifiers.

## Clamshell

Clamshell (the Mac↔iPad remote-desktop project this grew next to) consumes
the same contract as a thin adapter on its existing authenticated WebSocket:
its ConfirmationBridge already does P-256-over-nonce with replay + 30 s
expiry; accepting DER-encoded signatures and reading the enrolled public key
from `immurok enroll-piv` output is all it needs for YubiKey-backed
confirmation. See the `yubikey-confirmation` branch there.

## Layout

```
Sources/ImmurokKit/       the library
  ChallengeCrypto.swift     byte contract: message layout, key/sig parsing
  ConfirmationHost.swift    stateful verifier: replay, expiry, attempt cap
  StatelessVerify.swift     one-shot verify for external nonce lifecycles
  ChallengeSigner.swift     signer protocol
  SoftwareSigner.swift      CryptoKit test double (real crypto)
  PIVProtocol.swift         pure APDU/TLV layer (SP 800-73-4)
  PIVCard.swift             CryptoTokenKit transport + cert → pubkey
  PIVSigner.swift           hardware signer
  HostPersistence.swift     JSON snapshot/restore
Sources/immurok/          CLI
Sources/immurok-tests/    framework-free test runner
scripts/                  crosscheck.sh, make-vectors.sh, sign-smartcard.sh
```
