# immurok-yk authplugin — YubiKey-at-the-client as a Mac login/unlock factor

A macOS **SecurityAgent authorization plugin** that gates login-window login and
screensaver-unlock on a fresh [immurok-yk](../README.md) assertion — an ECDSA
P-256 signature over `"immurok-yk/v1" || nonce || SHA256(action)` produced by a
YubiKey PIV slot held at a **remote client**. It is the answer to a question the
parent project deliberately left at the OS boundary: *can a key at the client
authorise access to, or unlock of, the Mac itself — not just an action inside an
already-open session?*

Short answer: **yes for login/unlock authorisation, with real caveats; no for
FileVault pre-boot.** The long answer, with evidence, is below.

## Verdicts

### Target 1 — authorise REMOTE ACCESS with a client-held YubiKey → **POSSIBLE (two forms, both real)**

- **Form A, already built and the recommended default: in-session action
  gating.** Clamshell's `yubikey-confirmation` branch + immurok-yk already do
  this. The client holds the YubiKey; each privileged action is gated by a
  touch-signed assertion over Clamshell's authenticated WebSocket. This works
  *today*, needs no login-window surgery, and carries no lockout risk. If what
  you want is "a remote operator must physically touch a key to do the dangerous
  things", this is the honest, safe answer — see "Reframing" below.
- **Form B, this plugin: gate the session's *login itself*.** A mechanism on
  `system.login.console` can require a client-held-YubiKey assertion before a
  login (including the one a Screen Sharing connection drives) completes. The
  pre-session context is real and networked — this is exactly how Duo, Okta and
  Jamf Connect gate Mac login. Caveat: the signing/load wall (RISK.md) and
  FileVault passthrough (which can skip console mechanisms on cold boot).

The earlier "not achievable" conclusion conflated *smart-card redirection into
Screen Sharing* (which genuinely doesn't exist — see below) with *any way to put
a client key in the loop* (which the authorization-plugin extension point
provides). The former is dead; the latter is alive.

### Target 2 — UNLOCK a locked Mac / make the YubiKey a genuine unlock factor → **POSSIBLE-WITH-CAVEATS**

Not "not possible". A mechanism on `system.login.screensaver` runs when the lock
screen is dismissed, in a pre-session root context with network access, and can
hold the unlock pending a remote assertion. **This is shipping in production
right now:** OpenAI's Codex Computer Use registers
`com.openai.sky.CUAService.AuthorizationPlugin.remote` into
`system.login.screensaver` (before `use-login-window-ui`) to authorise *remote*
lock-screen unlock for its agent (openai/codex#24394, #29616 — which are bug
reports precisely because the mechanism runs and can block unlock). If they can
gate remote unlock through this door, so can an immurok-yk assertion.

Caveats, all evidenced (RISK.md): the library-validation **signing wall** on
26.x; **Touch ID** unlock is lost while a third-party mechanism is wired in;
FileVault **pre-boot is unreachable** (EFI, before macOS); and the **lockout
risk** is real — Codex's fail-closed, no-timeout mechanism produced a 17-minute
unlock hang. This plugin is built to fail *open* specifically to avoid that.

### Not possible / dead ends (verified, not assumed)

- **Smart-card redirection into macOS Screen Sharing / ARD / VNC.** macOS has no
  RDP *server*; Screen Sharing (ARD/VNC) has no smart-card channel, so a YubiKey
  at the client is invisible to the host. Royal TSX's "PIV/CAC redirection" is a
  *client* feature for connecting *out* to Windows RDP — the wrong direction. No
  macOS remote-desktop *server* forwards smart cards. Confirmed.
- **FileVault pre-boot factor.** No login-window plugin exists that early.

## Reframing that may be the right answer

If the real goal is "let me operate this Mac remotely, but require my physical
YubiKey to authorise the dangerous things," the lowest-risk construction is
**not** to gate the OS lock at all. Keep the Mac logged in but locked-down, run
the remote session over Clamshell, and gate each privileged action through the
immurok-yk ConfirmationBridge (Form A). That path already works remotely, needs
no `authorizationdb` changes, and cannot lock you out. The plugin here exists for
the cases where you specifically need the *OS login/unlock boundary itself* to be
the thing the YubiKey authorises — and it documents honestly what that costs.

## What's in here

```
Sources/immurok_verify.{h,c}   self-contained C verifier for immurok-yk/v1
                               (Security.framework only — no Swift runtime, safe
                               to load in authorizationhost)
Sources/immurok_authplugin.c   the SecurityAgent plugin (fail-open by default)
Sources/verify_selftest.c      CLI assertion runner for the C verifier
Sources/plugin_e2e_test.c      drives the REAL MechanismInvoke in-process
Info.plist                     bundle manifest
scripts/build.sh               build + sign build/ImmurokAuth.bundle
scripts/run-verify-selftest.sh openssl vectors -> C verifier (6 assertions)
scripts/run-plugin-e2e.sh      full decision path w/ mock relay (6 cases)
scripts/mock-relay.py          software stand-in for the client's YubiKey
scripts/install.sh             STAGED, backup-first install (precheck default)
scripts/uninstall.sh           full reversal / recovery
RISK.md                        lockout, signing wall, FileVault, recovery
```

## What is proven here vs. what needs the target Mac

Proven now, no hardware, on this machine (`arm64`, macOS 26.6.2, CLT-only):

```sh
./scripts/run-verify-selftest.sh   # C verifier == immurok-yk contract (openssl vectors)
./scripts/run-plugin-e2e.sh        # full plugin decision path incl. fail-open cases
./scripts/build.sh                 # bundle builds + code-signs, exports AuthorizationPluginCreate
```

`run-plugin-e2e.sh` exercises the actual `MechanismInvoke` for: valid assertion
→ allow; wrong-action signature → deny (enforce); observe-never-denies; **dead
relay → allow**; **hung relay → timeout → allow**; garbage → deny. The two
fail-open cases are the anti-lockout guarantee, demonstrated rather than claimed.

**The one unproven hop** (documented, like immurok-yk's untested CCID hop): that
`SecurityAgentHelper` on the target Mac actually *loads* the signed bundle at the
login window. Library validation on 26.x may reject a non-platform-team
signature (RISK.md > "The signing wall"). `install.sh`'s precheck surfaces that
against a throwaway right before any login path is touched.

## Installing safely (Penn runs this knowingly)

Nothing here writes to `authorizationdb` or `/Library/Security/` on its own. The
staged path:

```sh
./scripts/build.sh                              # build + sign
sudo ./scripts/install.sh                       # PRECHECK ONLY: backup, install
                                                #  bundle, prove it LOADS via a
                                                #  throwaway right. No login path
                                                #  is touched.
# edit /Library/Security/immurok-yk/config: add pubkey, set mode = enforce,
# and stand up a relay on 127.0.0.1:7695 that reaches your YubiKey.
sudo ./scripts/install.sh --enforce-screensaver # only after a clean precheck;
                                                #  reboot still bypasses this.
# much later, and only with SSH enabled:
sudo ./scripts/install.sh --enforce-console
```

Roll back anytime: `sudo ./scripts/uninstall.sh`. Read **RISK.md** first — it is
the most important file here.

## Relationship to the parent project

The verification logic is a byte-exact C port of `ImmurokKit.ChallengeCrypto`,
cross-checked against the same OpenSSL vectors the Swift suite uses, so an
assertion this plugin accepts is one immurok-yk accepts and vice versa. The Swift
library stays the reference implementation and the place the protocol is
specified (../PROTOCOL.md). A real deployment reuses the parent's `PIVSigner` /
`PIVCard` on the client to produce the assertion this plugin consumes.
