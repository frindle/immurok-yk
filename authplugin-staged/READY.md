# authplugin — staged and ready. Everything below needs YOUR sudo.

Built and verified 2026-08-25. `install.sh` hard-requires root (`id -u != 0` → exit 1), so I could
not run it. Everything that does not need root is already done.

## Already done — no action needed
- `ykman` 5.9.2 installed.
- **verify selftest 6/6** — includes the cross-action case: a signature over `wipe-disk` is rejected
  when presented for `unlock-screensaver`. That property is the whole point of the contract.
- **plugin e2e 6/6** against the mock relay — the full fail-open / deny matrix.
- Bundle built and signed: `ImmurokAuth.bundle` — *valid on disk, satisfies its Designated Requirement*
  (re-verified after copying here).
- Built in a throwaway worktree; `immurok-yk` `master` was never touched.

## Run these in order. Do not skip step 1.

### 1. Escape hatch FIRST — before anything touches auth
```
sudo systemsetup -setremotelogin on
```
SSH authenticates through PAM (`/etc/pam.d/sshd`), a completely separate stack from Authorization
Services, so **a SecurityAgent plugin cannot block it**. This is your guaranteed way back in.
Confirm from another machine that you can actually `ssh` in **before** step 3.

### 2. Generate the PIV key — ⚠ DESTRUCTIVE
```
ykman piv info
```
**Read that output first.** Generating into a slot that already holds a key overwrites it
irreversibly. **Use 9C.** Slot 9A is reserved for the macOS PIV login pairing —
`guided-piv-setup.sh` hardcodes 9A, and whichever of the two ran second would destroy the other's key.

```
ykman piv keys generate --algorithm ECCP256 --pin-policy once --touch-policy always 9c /tmp/piv-9c.pem
```
`--touch-policy always` means you physically touch the key for **every** signature.

### 3. Install in OBSERVE mode — logs decisions, always allows
```
cd "/Users/penn/Desktop/GitHub Projects/immurok-yk/authplugin-staged"
sudo bash scripts/install.sh precheck
```
This copies the bundle to `/Library/Security/SecurityAgentPlugins/`, backs up the authorization DB,
and wires a **selftest right only** — it does not touch `system.login.screensaver` or
`system.login.console`. Nothing about logging in changes.

### 4. STOP. Do not go further tonight.
Enforce mode is a separate decision and should follow a clean observe run.
When you do: **`--enforce-screensaver` only, never `--enforce-console`.**
`system.login.screensaver` gates only *unlocking a running session* — a cold boot or logout→login
uses `system.login.console`, which the default install never touches, so **a reboot is always a way
back in**. (OpenAI's Codex Computer Use plugin bricked screensaver unlock for real users —
openai/codex#24394, #29616 — and every one of them recovered by rebooting.)

## If anything goes wrong
```
cd "/Users/penn/Desktop/GitHub Projects/immurok-yk/authplugin-staged"
sudo bash scripts/uninstall.sh
```
`install.sh` prints an exact `security authorizationdb write ...` rollback line for every right it
touches — keep that output. Third hatch: the bundle lives in `/Library/Security/SecurityAgentPlugins/`,
which is **not** SIP-protected, so Recovery mode or a second admin account can delete it. macOS also
resets the authorization DB to the factory seed on OS updates.

## Why the fail-open design means observe mode is genuinely safe
The mechanism's default decision is **allow**. It flips to deny under exactly one condition: the relay
returned a *signature* and that signature did *not* verify. No config, no enrolled pubkey, relay
unreachable, relay hung, relay timed out — all allow, in both modes.

## Still unverified
**Real APDUs over CCID.** No YubiKey has ever been attached to this machine, so everything up to the
card is proven and the card itself is not. Step 2 is the first time that path runs for real.
