# Integrating ImmurokKit into a host app

Written against the real Clamshell integration (branch `yubikey-confirmation`),
which is the worked example throughout. It is deliberately a *thin* consumer:
the challenge format, verification, replay/expiry enforcement and PIV transport
all live here, so a host app adds an adapter, not a protocol.

## What the host actually implements

Three things, and nothing else:

1. **Carry a nonce to the client** over whatever authenticated transport it
   already has. Clamshell reuses its existing WebSocket; nothing new was added.
2. **Carry an assertion back.**
3. **Ask `ConfirmationHost.verify` whether to proceed.**

The host does not parse signatures, manage expiry, or track replay — doing any
of that in the host is how the guarantees get weakened by accident.

## Cost of adoption, measured

For Clamshell the branch is **9 files, +245/-2**, of which the adapter itself is
40 lines. The rest is self-tests (109 lines), docs, and manifest changes.

But two costs are not visible in the diff, and both matter.

### 1. It introduces the host's first external dependency

Clamshell had **zero** external packages — only local shim targets. Adding this
one means:

- builds now require network access and a resolved `Package.resolved`;
- offline and CI builds need a warm SPM cache;
- `swift build` failures can now originate outside the host repo.

That is a real change in the project's character and worth an explicit decision,
not a side effect of wanting one feature.

### 2. ⚠️ The dependency is pinned to a BRANCH, not a version

```swift
.package(url: "https://github.com/frindle/immurok-yk.git", branch: "master")
```

Any push to `master` here silently changes what the host builds. For a component
whose entire job is a security guarantee, that is the wrong tradeoff.

**Recommended before merging:** tag a release here and pin to it —

```swift
.package(url: "https://github.com/frindle/immurok-yk.git", from: "1.0.0")
```

## ⚠️ The smartcard entitlement must survive packaging

`PIVSigner` reaches the card through CryptoTokenKit, which requires the
`com.apple.security.smartcard` entitlement. The development flow handles this
(`scripts/sign-smartcard.sh`), and `swift run` deliberately does not, because
re-linking drops the signature.

**A host app's packaging must apply it too.** Clamshell's `package.sh` currently
signs with:

```sh
codesign --force --sign "${SIGN_ID}" "${APP}"
```

with no `--entitlements`. As it stands the packaged app would build, ship, and
then **fail to reach the card at runtime** — the software path would keep
working, which makes the failure quiet rather than obvious. The fix is to pass
the entitlements plist at the app-signing step:

```sh
codesign --force --entitlements scripts/smartcard.entitlements \
         --sign "${SIGN_ID}" "${APP}"
```

This is the single most likely thing to be missed when integrating, because
every test passes without it.

## Verification the host still owes

Consuming this library does not transfer its test coverage to you. A host should
have its own negative tests proving the *integration* is wired correctly —
Clamshell's `YubiKeyConfirmationSelfTest` covers DER acceptance, cross-action
rejection, wrong key, malformed signature, and real expiry.

The one that matters most is **cross-action**: confirm that an assertion issued
for one pending action is rejected for another. If the host accidentally passes
the client's claimed action instead of its own, every other test still passes and
the protocol's central property is gone.

## Suggested rollout

1. Tag a version here; repin the host to it.
2. Add `--entitlements` to the host's packaging.
3. Verify on real hardware (see README) — the CCID hop is the only part this
   repo cannot prove on its own.
4. Only then merge to the host's main branch.
