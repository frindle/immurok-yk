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
| exported/copied key (PIV) | on-card generation + F9 attestation — **verified out of band only, see caveat below** |

## Attestation is not enforced by this code

The table above credits F9 attestation with ruling out an exported or
copied key. That property is real, and it was confirmed against hardware
on 2026-08-29 — the slot 9C attestation certificate verifies under the
card's F9 intermediate and `CN=Yubico PIV Root CA Serial 263751`, and its
Yubico extensions attest firmware 5.4.3, serial 24936835, and PIN `once`
/ touch `always`.

But `immurok` itself does none of that checking. `PIVCard.publicKey()`
reads the attestation certificate purely to extract its
SubjectPublicKeyInfo: no signature verification, no chain building, no
root pinning, no inspection of the policy extensions — and on any error
it silently falls back to the slot certificate, which carries no
attestation meaning at all. A card that returned a self-signed
certificate with an off-card key would enroll identically.

So enrollment today records *a* public key the card offered. It does not
establish on-card generation, and it does not establish that touch is
required. Anyone relying on those properties must verify them out of band
(`ykman piv keys attest` + `openssl verify` + decoding the extensions)
before trusting an enrollment. Closing this means verifying the chain
against a pinned Yubico root and asserting touch policy `always` at
enrolment time; until then, treat the guarantee as operator-verified
rather than code-enforced.

## Threats it does not address

Host compromise (see WYSIWYS above), a malicious verifier, coercion at the
token, and anything relying on the *software* signer — which exists for tests
and development and provides no hardware guarantee whatsoever. Do not enroll a
software key for a privileged action and treat it as equivalent.

## Reporting

This is a personal project with no disclosure programme. Open an issue.
