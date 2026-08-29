# Risk, lockout, and recovery

This plugin runs at the macOS login window and screensaver. A mistake here can
stop you logging in. Read this before installing. Everything below is designed
around one rule: **it must be impossible for this component to lock Penn out of
his own Mac.**

## The three independent escape hatches (know these first)

1. **A full reboot bypasses the screensaver rule.** `system.login.screensaver`
   only gates *unlocking a running session*. Cold boot and logout→login use
   `system.login.console`, which the default install NEVER touches. This is not
   a theory: OpenAI's Codex Computer Use plugin bricked screensaver unlock for
   users (openai/codex#24394, #29616) and every one of them recovered by
   rebooting into a normal login. If you only ever use `--enforce-screensaver`,
   a reboot is always your way back in.

2. **SSH does not go through this plugin.** Remote Login authenticates through
   PAM (`/etc/pam.d/sshd`), a completely separate stack from Authorization
   Services. A SecurityAgent plugin cannot block SSH. Turn Remote Login on
   (`sudo systemsetup -setremotelogin on`) before wiring `system.login.console`,
   and you can always `ssh` in and run `uninstall.sh`.

3. **Recovery mode / another admin account.** The bundle lives in
   `/Library/Security/SecurityAgentPlugins/` (not SIP-protected). Booting to
   Recovery (or a second admin user) lets you delete it and restore the
   authorization DB. macOS *also* resets the authorization DB to the factory
   seed at `/System/Library/Security/authorization.plist` on OS updates — so in
   the absolute worst case, a macOS update clears your custom mechanism.

## The fail-open design (why enforce mode still can't lock you out)

The mechanism's default decision is **allow**, and it only ever flips to deny
under one precise condition: the relay returned a *signature* and that signature
did *not verify*. Every other outcome fails open:

| condition | observe mode | enforce mode |
|---|---|---|
| no config / no enrolled pubkey | allow | allow |
| relay unreachable | allow | allow |
| relay times out / hangs | allow | allow |
| relay returns non-signature garbage | allow | **deny** |
| relay returns a signature, verify fails | allow | **deny** |
| relay returns a valid assertion | allow | allow |

This is proven, not asserted: `scripts/run-plugin-e2e.sh` drives the real
`MechanismInvoke` for all of these. Cases 4 and 5 (dead relay, hung relay) both
return **allow** under `mode=enforce`. A flat YubiKey battery, a Wi-Fi blip, or
a crashed relay therefore degrade to a normal local unlock, never a lockout.

Contrast with what actually went wrong for Codex: its plugin failed **closed**
and had **no timeout**, producing a ~17-minute unlock hang (openai/codex#29616).
This plugin has an explicit `timeout_ms` and fails open. If you ever want strict
fail-closed 2FA semantics, flip `kFailOpenOnError` in `immurok_authplugin.c` —
but only with escape hatch #2 in place and tested.

## The signing wall (the one thing that cannot be proven here)

On current Apple Silicon macOS, the login-window loader (`SecurityAgentHelper`
/ `authorizationhost`) is a *platform binary* enforcing **library validation**.
It will refuse to load a plugin it considers untrusted. openai/codex#24013 shows
a **Developer-ID-signed** plugin that passed `codesign --verify --deep --strict`
being **rejected** at load on macOS 26.5 with:

> Library Validation failed: Rejecting '…/CodexComputerUseAuthorizationPlugin'
> (Team ID: 2DC432GLL2, platform: no) for process 'SecurityAgentHelper-arm64'
> (Team ID: N/A, platform: yes) — "mapping process is a platform binary, but
> mapped file is not"

Historically third-party plugins (Duo, Okta, Jamf) load because the host holds
`com.apple.private.security.clear-library-validation`. On 26.x that path is
clearly tightening. **Whether a given signature loads is the one hop this repo
cannot prove without installing on the target Mac** — exactly analogous to how
immurok-yk cannot prove the YubiKey CCID hop without hardware.

That is *why* `install.sh` defaults to precheck: it installs the bundle, wires
it into a throwaway custom right, exercises it, and scans the unified log for
that exact "Library Validation failed" line — **before** anything touches a
login path. If your ad-hoc/self-signed build is rejected, you find out from a
harmless custom right, not from a black login screen.

Practical signing options, best-effort, in order of likelihood to load:
- self-signed "Clamshell Dev"-style identity (what Clamshell already uses);
- a real Apple **Developer ID Application** cert with hardened runtime;
- if Apple still refuses non-platform binaries on your build, the honest answer
  is that a personal, un-privileged-team plugin may simply not be loadable on
  that macOS version, and the in-session approach (below) is the route that
  works today.

## FileVault interactions

- **FileVault pre-boot is out of reach.** The pre-boot unlock screen runs in
  the EFI/recoveryOS environment before macOS boots; SecurityAgent does not
  exist yet. No login-window plugin can add a factor there.
- **FileVault passthrough can *skip* your factor.** By default, after you unlock
  at the FileVault screen your credentials are passed straight through and the
  macOS login window is bypassed — so on a cold boot the `system.login.console`
  mechanisms (yours included) may not run at all. To make a console factor
  actually gate the first login you must disable FileVault credential
  passthrough (the `DisableFDEAutoLogin` setting, via a configuration profile or
  `sudo defaults write /Library/Preferences/com.apple.loginwindow DisableFDEAutoLogin -bool YES`),
  so the login window is shown after unlock. For screensaver-unlock gating this
  is irrelevant, because that path always runs post-boot.

## Other honest caveats

- **Touch ID / modern unlock UI.** Apple's own forums document that changing
  `system.login.screensaver` to invoke third-party mechanisms puts unlock on the
  older code path and **breaks Touch ID** at the lock screen; the new
  Touch-ID-capable UI (`use-login-window-ui`) is "not compatible with
  third-party authorization plug-ins" (Apple DTS). Expect to lose Touch-ID
  unlock while this is wired into screensaver.
- **The API is deprecated in spirit.** Apple DTS (Quinn): authorization plugins
  "aren't a 'good' way to do anything… the API was never great, it's very poorly
  documented, and hasn't been updated" — but "it's the *only* way to achieve
  certain goals." Treat this as a supported-but-brittle extension point that can
  change between macOS releases (and whose DB resets on update).
- **WYSIWYS gap (inherited from immurok-yk).** The touch proves a hand at the
  key, not agreement with the text on screen. See immurok-yk/SECURITY.md.
- **The relay is trust-critical.** The plugin trusts its localhost relay to
  carry the exact nonce to the real key and bring back the real signature. The
  relay must run over an authenticated transport (Clamshell's WS) and must not
  be spoofable by a local unprivileged process — bind it to a
  root-owned/localhost endpoint and authenticate the client leg.

## If you are locked out anyway

Fastest first:
1. **Reboot** → normal login window (if you only wired screensaver). Then
   `sudo ./scripts/uninstall.sh`.
2. **SSH in** (if Remote Login was on) → `sudo ./scripts/uninstall.sh`.
3. **Recovery mode** → mount the disk, delete
   `/Library/Security/SecurityAgentPlugins/ImmurokAuth.bundle`, and restore the
   rule from `authplugin/authorizationdb-backups/<right>.<stamp>.plist` (every
   install wrote one and printed its exact `security authorizationdb write …`
   rollback command).
4. **Nuclear:** restore the right from the factory seed
   `/System/Library/Security/authorization.plist`.
