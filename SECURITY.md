# Security model

What this protocol does and does not prove. Read this before relying on it for
anything that matters.

## What an assertion proves

**A private key enrolled under this key id signed this exact action bound to
this exact nonce, within the challenge window.**

With a PIV key generated on-card under `--touch-policy always`, that further
implies the key material has never left the token and a physical touch occurred
between challenge issuance and signature.

## What it does NOT prove

**It does not prove what a human saw.** A YubiKey has no display. The touch
confirms *presence at the token*, not agreement with the action text. A
compromised host can display action A and request a signature over action B.
This is the WYSIWYS ("what you see is what you sign") gap, and no touch-only
authenticator closes it.

**It does not bind a process.** An assertion authorises one action string, not
a subprocess, a session, or a period of activity. See below.

**It does not replace the OS lock screen.** Screen unlock on macOS is gated by
the OS, not by this protocol.

## ⛔ Why "one touch authorises an agent's whole run" does not work

This was the original motivating idea and it does not survive review of the
whole YubiKey applet surface:

- **PIV `--touch-policy always`** requires a touch per signature — correct, but
  it authorises exactly one action per touch. That is the honest behaviour.
- **PIV `--touch-policy cached`** caches presence for ~15 seconds. That is a
  *time* window, not a process binding: anything running on the host during
  those 15 seconds can obtain signatures. It does not mean "this agent, this
  run".
- **FIDO2/CTAP2** is an RP-scoped ceremony, origin-bound with a
  `clientDataJSON` structure — not arbitrary-message signing. `hmac-secret`
  cannot be used to verify fresh host nonces because the credRandom secret never
  leaves the authenticator. A CTAP arbitrary-signing extension is not in
  shipping firmware.

If you need "authorise this whole operation", the honest construction is to
enumerate the individual privileged actions and require a touch for each, or to
accept that the grant is time-bounded and say so plainly.

## Threats it does address

| threat | addressed by |
|---|---|
| replayed assertion | single-use challenge consumption |
| stale assertion | expiry (default 30 s) |
| assertion moved to a different action | action digest inside signed bytes |
| brute-forced signature | per-challenge attempt cap |
| cross-protocol signature reuse | mandatory domain tag |
| exported/copied key (PIV) | on-card generation + F9 attestation, checked by `--require-attestation` — **opt-in, and only as strong as its anchor; see below** |

## Attestation is enforced only when you ask for it

The table above credits F9 attestation with ruling out an exported or
copied key. That property is real, and it was confirmed against hardware
on 2026-08-29 — the slot 9C attestation certificate verifies under the
card's F9 intermediate and `CN=Yubico PIV Root CA Serial 263751` (that
was the firmware 5.4.3 key; a 5.8.0 key chains through
`CN=Yubico PIV Attestation B2 1` instead), and its
Yubico extensions attest firmware 5.4.3, serial 24936835, and PIN `once`
/ touch `always`.

`PIVCard.publicKey()` on its own still does none of that checking: it
reads the attestation certificate purely to extract its
SubjectPublicKeyInfo — no signature verification, no chain, no root
pinning, no policy extensions — and on any error it falls back to the
slot certificate, which carries no attestation meaning at all. **A plain
`enroll-piv` therefore records *a* public key the card offered and
establishes neither on-card generation nor a touch requirement.**

`PIVAttestation` and `enroll-piv --require-attestation` close that gap
when you ask for them. With the flag, enrollment parses the Yubico
extensions, verifies the certificate chain, asserts touch policy
`always` (`cached` is rejected — it is a 15-second time window, not one
touch per signature) and asserts a PIN is required. Verification runs
*before* the key is recorded, so a failed check cannot leave a
half-trusted enrollment behind.

Two limits remain, and both are deliberate:

1. **It is opt-in.** The default path is unchanged, so imported keys and
   attestation-less firmware still enroll. Anything relying on the
   hardware guarantee must pass the flag.
2. **It is only as strong as its anchor.** Without `--attestation-root`
   the chain is anchored at the F9 intermediate *the card itself
   supplied* — a self-consistency check that proves nothing against a
   card you do not already trust, since a hostile card can mint both
   certificates. It prints a warning saying so, and pinning the card's own
   F9 certificate is refused outright rather than reported as verified.

   For a claim that actually means "generated on genuine Yubico hardware",
   pin a real Yubico root with `--attestation-root`. **Note there are two
   attestation PKI generations**, and one root does not cover both:
   firmware 5.4.x chains to `CN=Yubico PIV Root CA Serial 263751`
   directly, while firmware >= 5.7 chains through an off-card intermediate
   (`CN=Yubico PIV Attestation B2 1`) that the card does not hand out. For
   those keys the root alone CANNOT verify the chain — supply the bridging
   certificate with `--attestation-intermediate`. Both options repeat, so
   several roots and intermediates can be pinned at once to accept either
   generation. No root is vendored
   in this repo: pinning a trust anchor is the operator's decision, and
   a root shipped by the same party as the code it validates adds
   little.

## Threats it does not address

Host compromise (see WYSIWYS above), a malicious verifier, coercion at the
token, and anything relying on the *software* signer — which exists for tests
and development and provides no hardware guarantee whatsoever. Do not enroll a
software key for a privileged action and treat it as equivalent.

## Reporting

This is a personal project with no disclosure programme. Open an issue.
