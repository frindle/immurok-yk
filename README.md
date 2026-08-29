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
- `immurok-tests`: 52 tests / 111 expectations, including the negatives that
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

## Hardware status — first verified on metal 2026-08-29

`PIVCard` (CryptoTokenKit transport) and `PIVSigner` are implemented, not
stubs, and have now been run against a real key: YubiKey 5C NFC, firmware
5.4.3, serial 24936835, slot 9C holding an ECCP256 key generated on-card
with PIN policy `once` and touch policy `always`.

**Verified on hardware (none of this needs the PIN):**

- The CryptoTokenKit transport reaches the card — real APDUs, real status
  words, GET RESPONSE chaining over a ~600-byte certificate.
- The F9 attestation read succeeds, and `publicKey()` resolves through the
  attestation certificate rather than the slot certificate — slot 9C holds
  no certificate of its own, so the attestation path is the one that runs.
- The public key immurok reads matches `ykman piv keys export` piped
  through `openssl ec -pubin` byte for byte, via a fully independent path.
- `enroll-piv` enrolls from the card and the enrollment persists.
- The attestation certificate verifies under the card's own F9
  intermediate (`CN=Yubico PIV Attestation`), itself issued by
  `CN=Yubico PIV Root CA Serial 263751`. (That is the firmware 5.4.3 key.
  A firmware 5.8.0 key chains through `CN=Yubico PIV Attestation B2 1`
  instead — a different PKI generation, which is why roots and
  intermediates are both repeatable.) Its Yubico extensions decode to
  firmware 5.4.3, serial 24936835, and PIN `once` / touch `always` — so
  the touch guarantee is *attested by the card*, not merely reported by
  `ykman`.
- Host side, checked with no immurok code in the loop: an issued message
  is exactly `"immurok-yk/v1" || nonce(32) || SHA256(action)`, 77 bytes.

**Still unverified — needs the PIV PIN.** The signing leg itself
(`GENERAL AUTHENTICATE`): `sign --piv`, `demo --piv`, and the openssl
cross-check of a card-produced signature below. The card refuses any
private-key operation with `6982` until a `VERIFY PIN` succeeds in the
same session; touch does not substitute for it.

> ### Attestation is checked only when you ask for it
>
> A plain `enroll-piv` parses the attestation DER for its
> SubjectPublicKeyInfo and nothing else — no signature check, no chain,
> no policy extensions — so it records *a* public key the card offered
> and proves neither on-card generation nor a touch requirement.
>
> `enroll-piv --require-attestation` does the real check: it verifies the
> chain, asserts touch `always` (rejecting `cached`) and asserts a PIN is
> required, all *before* the key is recorded. Without
> `--attestation-root` it anchors at the F9 intermediate the card itself
> supplied, which is self-consistency only and warns as much; pass
> Yubico's PIV Root CA to make it proof of genuine hardware — but note
> that firmware >= 5.7 keys chain through an off-card intermediate, so
> they also need `--attestation-intermediate`; both options repeat. See
> SECURITY.md.

With a YubiKey 5 plugged in:

```sh
brew install ykman

# ⚠ ONE-TIME KEY SETUP — SKIP THIS IF A KEY IS ALREADY PRESENT.
# `ykman piv info` first: generating into an occupied slot destroys the
# existing key irreversibly, and there is no undo.
# 9C, not 9A: slot 9A is reserved for macOS PIV login pairing
# (machine-config/bin/guided-piv-setup.sh hardcodes 9A, and whichever of
# the two ran second would destroy the other's key).
ykman piv info
ykman piv keys generate --algorithm ECCP256 --pin-policy once --touch-policy always 9c /tmp/piv-9c.pem

# build, entitle, and probe. `swift build` re-links and DROPS the code
# signature, so re-sign after every build and invoke .build/debug
# directly — `swift run` will not carry the entitlement.
swift build
./scripts/sign-smartcard.sh .build/debug/immurok
.build/debug/immurok piv-info            # defaults to slot 9c

# what does the card actually attest about this key?
.build/debug/immurok attest               # serial, firmware, PIN + touch policy

# enroll, refusing anything not attested as touch-always
.build/debug/immurok enroll-piv --key-id my-yubikey --require-attestation \
    --attestation-root /path/to/yubico-piv-ca.pem

# full loop on hardware: 3 signatures, so expect 3 touches AND 3 PIN
# prompts — PIVSigner.sign opens a fresh card session per signature, and
# the card's `once` policy means once per *session*.
.build/debug/immurok demo --piv          # prompts for the PIN via getpass

# non-interactive (unattended runs only — puts the PIN in the process
# environment). Store it once:
#   security add-generic-password -s immurok-piv-pin -a piv -w
IMMUROK_PIV_PIN=$(security find-generic-password -s immurok-piv-pin -w) .build/debug/immurok demo --piv

# or step by step
.build/debug/immurok challenge --key-id my-yubikey --action "unlock-screen"
.build/debug/immurok sign --challenge-id <UUID> --piv
.build/debug/immurok verify --challenge-id <UUID> --signature <HEX>
```

A wrong PIN burns one of three tries before the PUK is needed; a correct
one resets the counter. Verify the attestation out of band with:

```sh
ykman piv keys attest 9c /tmp/attest-9c.pem
ykman piv certificates export f9 /tmp/f9.pem
openssl verify -partial_chain -trusted /tmp/f9.pem /tmp/attest-9c.pem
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
  PIVAttestation.swift      attestation parsing, chain + policy checks
  HostPersistence.swift     JSON snapshot/restore
Sources/immurok/          CLI
Sources/immurok-gui/      menu-bar app (key management, enroll, self-test)
Sources/immurok-tests/    framework-free test runner
scripts/                  crosscheck.sh, make-vectors.sh, run-gui.sh,
                          sign-smartcard.sh, smartcard.entitlements
authplugin-staged/        built SecurityAgent plugin + runbook (needs sudo)
```

`immurok-gui` is an optional AppKit menu-bar front end over the same
`ImmurokKit` calls the CLI uses — slot picker, enrollment, and a self-test
panel. It needs the same smart-card entitlement as the CLI — without it
`TKSmartCardSlotManager.default` is nil and no key is visible at all — so
launch it through its script, which builds, signs and runs in one step:

```sh
./scripts/run-gui.sh          # or: ./scripts/run-gui.sh release
```

It is an `.accessory` app: no Dock icon, look for the key glyph in the
menu bar. Quit from its own menu or `pkill -f immurok-gui`.
