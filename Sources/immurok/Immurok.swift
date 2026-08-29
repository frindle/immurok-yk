import Foundation
import ImmurokKit
import CryptoKit

// immurok — CLI for the immurok-yk confirmation flow.
//
// Host state (enrolled keys + pending challenges, i.e. replay protection
// across invocations) lives in a JSON snapshot in the store directory
// (default ~/.immurok-yk, override with --store). Software signer private
// keys live next to it, 0600. See README.md for the full walkthrough.

@main
struct Immurok {
    static func main() async {
        var args = Array(CommandLine.arguments.dropFirst())
        guard !args.isEmpty else {
            printUsage()
            exit(2)
        }
        let command = args.removeFirst()
        do {
            switch command {
            case "keygen": try await keygen(args)
            case "enroll": try await enroll(args)
            case "enroll-piv": try await enrollPIV(args)
            case "attest": try await attest(args)
            case "challenge": try await challenge(args)
            case "sign": try await sign(args)
            case "verify": try await verify(args)
            case "demo", "selftest": exit(await demo(args) ? 0 : 1)
            case "piv-info": try await pivInfo(args)
            case "help", "--help", "-h": printUsage()
            default:
                fputs("unknown command: \(command)\n", stderr)
                printUsage()
                exit(2)
            }
        } catch {
            fputs("error: \(error)\n", stderr)
            exit(1)
        }
    }

    static func printUsage() {
        print("""
        immurok — YubiKey-backed challenge/confirmation flow (immurok concept, PIV signer)

        USAGE
          immurok keygen     --key-id ID [--store DIR]
              Create a SOFTWARE signer keypair (test double, real crypto) and enroll it.
          immurok enroll     --key-id ID (--public-key HEX | --pem FILE) [--store DIR]
              Enroll an existing public key (e.g. exported with `ykman piv keys generate`).
          immurok enroll-piv [--key-id ID] [--slot 9a|9c (default 9c)] [--store DIR]
                             [--require-attestation] [--attestation-root PEM|DER]...
                             [--attestation-intermediate PEM|DER]...
              Read the public key off a plugged-in YubiKey's PIV slot (attestation
              preferred) and enroll it. REQUIRES HARDWARE.
              --require-attestation: verify the attestation chain and refuse to
              enroll unless the key is attested with touch ALWAYS and a PIN.
              Without --attestation-root the chain is anchored at the card's own
              F9 intermediate, which is a self-consistency check only — supply
              Yubico's PIV Root CA to actually prove genuine hardware. Both
              options REPEAT. Firmware >= 5.7 keys chain through an off-card
              intermediate, so they need --attestation-intermediate as well;
              pinning the card's own F9 certificate is refused.
          immurok challenge  --key-id ID --action STRING [--ttl SECONDS] [--store DIR]
              Issue a challenge for a pending action. Prints challenge id + message hex.
          immurok sign       (--challenge-id UUID | --message HEX) [--key-id ID] [--piv]
                             [--slot 9a|9c (default 9c)] [--store DIR]
              Produce the assertion. Default: stored software key. --piv: YubiKey
              (verifies PIN, then blocks for touch if the slot's policy demands it).
          immurok verify     --challenge-id UUID --signature HEX [--store DIR]
              Verify an assertion against its pending challenge. Consumes it on success.
          immurok demo | selftest [--piv]
              Full loop in one process (in-memory, does not touch the store):
              enroll, challenge, sign, verify, then the negatives (replay,
              cross-action, wrong key, malformed, real expiry). Exit 0 iff every
              check passes. --piv signs on real hardware (expect 3 touches).
          immurok piv-info   [--slot 9a|9c (default 9c)]
              Probe for a YubiKey and print the PIV public key. REQUIRES HARDWARE.
          immurok attest     [--slot 9a|9c (default 9c)] [--attestation-root PEM|DER]...
                             [--attestation-intermediate PEM|DER]...
              Print what the card attests about the slot key — serial, firmware,
              and the PIN/touch policies it was GENERATED with — and check the
              attestation chain. REQUIRES HARDWARE.

        PIV PIN: taken from $IMMUROK_PIV_PIN if set, else prompted without echo.
        Keychain pattern: IMMUROK_PIV_PIN=$(security find-generic-password -s immurok-piv-pin -w) immurok sign --piv ...
        """)
    }

    // MARK: Option parsing (tiny, deliberate: no dependencies)

    struct Options {
        var values: [String: String] = [:]
        var flags: Set<String> = []
        var multiValues: [String: [String]] = [:]

        init(_ args: [String]) throws {
            var i = 0
            while i < args.count {
                let arg = args[i]
                guard arg.hasPrefix("--") else {
                    throw CLIError("unexpected argument: \(arg)")
                }
                let name = String(arg.dropFirst(2))
                if i + 1 < args.count, !args[i + 1].hasPrefix("--") {
                    // Check for multi-value options
                    if name == "attestation-root" || name == "attestation-intermediate" {
                        if var existing = multiValues[name] {
                            existing.append(args[i + 1])
                            multiValues[name] = existing
                        } else {
                            multiValues[name] = [args[i + 1]]
                        }
                    } else {
                        values[name] = args[i + 1]
                    }
                    i += 2
                } else {
                    flags.insert(name)
                    i += 1
                }
            }
            
            // Check for required options that were given without values
            let requiredOptions: Set<String> = [
                "attestation-root", "attestation-intermediate", "key-id", "slot",
                "store", "challenge-id", "signature", "message", "public-key",
                "pem", "action", "ttl"
            ]
            
            let missingValues = flags.intersection(requiredOptions)
            if !missingValues.isEmpty {
                throw CLIError("option(s) \(missingValues.joined(separator: ", ")) require a value")
            }

            // The mirror of the check above, and just as load-bearing: a
            // BOOLEAN followed by a bare token absorbs it as a value, the flag
            // test goes false, and the switch it controls silently turns OFF.
            // `--require-attestation /path/to/root.pem` (a forgotten
            // --attestation-root) would enroll with NO attestation, exit 0.
            let booleanOptions: Set<String> = ["require-attestation", "piv"]
            let swallowed = booleanOptions.intersection(values.keys).sorted()
            if !swallowed.isEmpty {
                throw CLIError(
                    "--\(swallowed.joined(separator: ", --")) takes no value but was given one. "
                    + "Did you omit an option name before it, e.g. --attestation-root?"
                )
            }
        }

        func require(_ name: String) throws -> String {
            guard let v = values[name] else { throw CLIError("missing --\(name)") }
            return v
        }
        
    }

    struct CLIError: Error, CustomStringConvertible {
        let description: String
        init(_ d: String) { description = d }
    }

    // MARK: Store

    static func storeDir(_ opts: Options) -> URL {
        if let dir = opts.values["store"] {
            return URL(fileURLWithPath: (dir as NSString).expandingTildeInPath)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".immurok-yk")
    }

    static func hostStateURL(_ opts: Options) -> URL {
        storeDir(opts).appendingPathComponent("host.json")
    }

    static func loadHost(_ opts: Options, ttl: TimeInterval = 30) throws -> ConfirmationHost {
        let host = ConfirmationHost(ttl: ttl)
        let url = hostStateURL(opts)
        if FileManager.default.fileExists(atPath: url.path) {
            try host.loadSnapshot(from: url)
        }
        return host
    }

    static func saveHost(_ host: ConfirmationHost, _ opts: Options) throws {
        try host.saveSnapshot(to: hostStateURL(opts))
    }

    static func softwareKeyURL(_ opts: Options, keyId: String) -> URL {
        storeDir(opts).appendingPathComponent("keys").appendingPathComponent("\(keyId).p256")
    }

    // MARK: PIN

    static func obtainPIN() throws -> String {
        if let pin = ProcessInfo.processInfo.environment["IMMUROK_PIV_PIN"], !pin.isEmpty {
            return pin
        }
        guard let raw = getpass("PIV PIN: ") else { throw CLIError("could not read PIN") }
        return String(cString: raw)
    }

    static func parseSlot(_ opts: Options) throws -> UInt8 {
        switch opts.values["slot"]?.lowercased() {
        case "9a": return PIVProtocol.slotAuthentication
        case nil, "9c": return PIVProtocol.slotSignature
        case let other?: throw CLIError("unsupported slot \(other) (use 9a or 9c)")
        }
    }

    // MARK: Commands

    static func keygen(_ args: [String]) async throws {
        let opts = try Options(args)
        let keyId = try opts.require("key-id")
        let keyURL = softwareKeyURL(opts, keyId: keyId)
        guard !FileManager.default.fileExists(atPath: keyURL.path) else {
            throw CLIError("software key '\(keyId)' already exists at \(keyURL.path)")
        }
        let signer = try SoftwareSigner(keyId: keyId, storedAt: keyURL)
        let pub = try await signer.publicKey()
        let host = try loadHost(opts)
        try host.enroll(keyId: keyId, publicKey: pub)
        try saveHost(host, opts)
        print("enrolled software key '\(keyId)'")
        print("public key (X9.63): \(hex(pub))")
        print("private key stored at: \(keyURL.path) (0600 — test double, not a production credential)")
    }

    static func enroll(_ args: [String]) async throws {
        let opts = try Options(args)
        let keyId = try opts.require("key-id")
        let pub: Data
        if let hexStr = opts.values["public-key"] {
            pub = try dataFromHex(hexStr)
        } else if let pemPath = opts.values["pem"] {
            let raw = try Data(contentsOf: URL(fileURLWithPath: (pemPath as NSString).expandingTildeInPath))
            guard let der = ChallengeCrypto.derFromPEMOrDER(raw) else {
                throw CLIError("could not decode PEM at \(pemPath)")
            }
            pub = der
        } else {
            throw CLIError("need --public-key HEX or --pem FILE")
        }
        let host = try loadHost(opts)
        try host.enroll(keyId: keyId, publicKey: pub)
        try saveHost(host, opts)
        let stored = host.enrolledPublicKey(keyId: keyId)!
        print("enrolled '\(keyId)'")
        print("public key (X9.63): \(hex(stored))")
    }

    static func enrollPIV(_ args: [String]) async throws {
        let opts = try Options(args)
        let keyId = opts.values["key-id"] ?? "yubikey-piv"
        let slot = try parseSlot(opts)
        let card = try await PIVCard.connect()
        defer { card.end() }
        let host = try loadHost(opts)

        // Attestation is checked *before* the key is recorded, so a failed
        // check cannot leave a half-trusted enrollment behind.
        let attested = try await attestIfPossible(card: card, slot: slot, opts: opts)
        let pub: Data
        if let attested {
            pub = attested.attestation.publicKey
        } else {
            pub = try await card.publicKey(slot: slot)
        }

        try host.enroll(keyId: keyId, publicKey: pub)
        try saveHost(host, opts)
        print("enrolled '\(keyId)' from YubiKey PIV slot \(String(format: "%02X", slot))")
        print("public key (X9.63): \(hex(pub))")
        if let attested {
            switch attested.anchorUsed {
            case .cardSuppliedIntermediate:
                print("attested (SELF-CONSISTENCY ONLY -- not proof of genuine hardware): \(attested.attestation.summary)")
            case .pinnedRoot:
                print("attested (pinned root): \(attested.attestation.summary)")
            }
        } else {
            print("attestation: NOT CHECKED — pass --require-attestation to enforce it")
        }
    }

    /// Runs attestation when asked to. Returns nil when the caller did not
    /// ask, so enrollment stays possible for imported keys and for slots
    /// whose firmware predates attestation.
    static func attestIfPossible(
        card: PIVCard,
        slot: UInt8,
        opts: Options
    ) async throws -> (attestation: PIVAttestation, anchorUsed: PIVAttestation.Anchor)? {
        guard opts.flags.contains("require-attestation") else { return nil }

        let (leaf, intermediate) = try await card.attestationBundle(slot: slot)
        let anchor: PIVAttestation.Anchor
        if let rootPaths = opts.multiValues["attestation-root"] {
            let roots = try rootPaths.map { try loadCertificateDER(atPath: $0) }
            anchor = .pinnedRoot(roots)
        } else {
            fputs("""
                warning: --require-attestation without --attestation-root anchors the chain at the \
                F9 intermediate the card itself supplied. That is a self-consistency check, not \
                proof of Yubico hardware — a hostile card can mint both certificates. Supply \
                Yubico's PIV Root CA with --attestation-root to make this meaningful.

                """, stderr)
            anchor = .cardSuppliedIntermediate
        }

        try PIVAttestation.verifyChain(
            attestationDER: leaf,
            intermediateDER: intermediate,
            anchor: anchor,
            extraIntermediates: try extraIntermediates(opts)
        )
        let attestation = try PIVAttestation.parse(certificateDER: leaf)
        try attestation.requireTouchAlways()
        try attestation.requirePIN()
        return (attestation, anchor)
    }

    /// Operator-supplied intermediates. Current YubiKeys (firmware >= 5.7)
    /// chain through an off-card intermediate, so a genuine Yubico root
    /// cannot verify them without this.
    static func extraIntermediates(_ opts: Options) throws -> [Data] {
        try (opts.multiValues["attestation-intermediate"] ?? []).map {
            try loadCertificateDER(atPath: $0)
        }
    }

    /// Reads a certificate from disk, accepting PEM or raw DER.
    static func loadCertificateDER(atPath path: String) throws -> Data {
        let raw: Data
        do {
            raw = try Data(contentsOf: URL(fileURLWithPath: path))
        } catch {
            // Otherwise a missing file surfaces as a raw NSError dump.
            throw CLIError("could not read certificate at \(path): \(error.localizedDescription)")
        }
        guard let text = String(data: raw, encoding: .utf8),
              text.contains("-----BEGIN CERTIFICATE-----") else {
            return raw  // already DER
        }
        let body = text
            .components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst().first?
            .components(separatedBy: "-----END CERTIFICATE-----").first ?? ""
        guard let der = Data(base64Encoded: body.filter { !$0.isWhitespace }) else {
            throw CLIError("could not decode PEM certificate at \(path)")
        }
        return der
    }

    static func attest(_ args: [String]) async throws {
        let opts = try Options(args)
        let slot = try parseSlot(opts)
        let card = try await PIVCard.connect()
        defer { card.end() }
        let (leaf, intermediate) = try await card.attestationBundle(slot: slot)

        let rootPaths = opts.multiValues["attestation-root"] ?? []
        let anchor: PIVAttestation.Anchor = rootPaths.isEmpty
            ? .cardSuppliedIntermediate
            : .pinnedRoot(try rootPaths.map { try loadCertificateDER(atPath: $0) })

        // Verify BEFORE printing anything the certificate claims: a rejected
        // chain must not put its serial or public key on stdout.
        try PIVAttestation.verifyChain(
            attestationDER: leaf,
            intermediateDER: intermediate,
            anchor: anchor,
            extraIntermediates: try extraIntermediates(opts)
        )
        let attestation = try PIVAttestation.parse(certificateDER: leaf)
        print("slot \(String(format: "%02X", slot)): \(attestation.summary)")
        print("public key (X9.63): \(hex(attestation.publicKey))")
        if rootPaths.isEmpty {
            print("chain: consistent with the card's own F9 intermediate")
            print("       (self-consistency only — pass --attestation-root for real proof)")
        } else {
            print("chain: VERIFIED against pinned root(s): \(rootPaths.joined(separator: ", "))")
        }
    }

    static func challenge(_ args: [String]) async throws {
        let opts = try Options(args)
        let keyId = try opts.require("key-id")
        let action = try opts.require("action")
        let ttl: TimeInterval
        if let raw = opts.values["ttl"] {
            // `.flatMap(TimeInterval.init) ?? 30` conflated "absent" with
            // "unparseable", so --ttl banana silently issued a 30s challenge,
            // and a negative value tripped a precondition inside
            // ConfirmationHost instead of erroring here.
            guard let parsed = TimeInterval(raw), parsed > 0 else {
                throw CLIError("--ttl must be a positive number of seconds, got '\(raw)'")
            }
            ttl = parsed
        } else {
            ttl = 30
        }
        let host = try loadHost(opts, ttl: ttl)
        let ch = try host.issueChallenge(keyId: keyId, action: action)
        try saveHost(host, opts)
        print("challenge-id: \(ch.id.uuidString)")
        print("action:       \(ch.action)")
        print("expires:      \(ch.expiresAt)")
        print("message:      \(hex(ch.message))")
    }

    static func sign(_ args: [String]) async throws {
        let opts = try Options(args)
        let message: Data
        var keyIdHint: String? = opts.values["key-id"]
        if let idStr = opts.values["challenge-id"] {
            guard let id = UUID(uuidString: idStr) else { throw CLIError("bad challenge id") }
            let host = try loadHost(opts)
            guard let pendingEntry = host.snapshot().pending.first(where: { $0.challenge.id == id }) else {
                throw CLIError("no pending challenge \(idStr) (expired, consumed, or never issued)")
            }
            message = pendingEntry.challenge.message
            keyIdHint = keyIdHint ?? pendingEntry.challenge.keyId
            print("signing for action: \(pendingEntry.challenge.action)")
        } else if let hexStr = opts.values["message"] {
            message = try dataFromHex(hexStr)
        } else {
            throw CLIError("need --challenge-id UUID or --message HEX")
        }

        let signer: ChallengeSigner
        if opts.flags.contains("piv") {
            let slot = try parseSlot(opts)
            print("signing on YubiKey — touch it if the LED blinks...")
            signer = PIVSigner(keyId: keyIdHint ?? "yubikey-piv", slot: slot, pinProvider: obtainPIN)
        } else {
            guard let keyId = keyIdHint else { throw CLIError("need --key-id for software signing") }
            let keyURL = softwareKeyURL(opts, keyId: keyId)
            guard FileManager.default.fileExists(atPath: keyURL.path) else {
                throw CLIError("no software key '\(keyId)' — run `immurok keygen --key-id \(keyId)` first")
            }
            signer = try SoftwareSigner(keyId: keyId, storedAt: keyURL)
        }
        let signature = try await signer.sign(message: message)
        print("signature (DER): \(hex(signature))")
    }

    static func verify(_ args: [String]) async throws {
        let opts = try Options(args)
        guard let id = UUID(uuidString: try opts.require("challenge-id")) else {
            throw CLIError("bad challenge id")
        }
        let signature = try dataFromHex(try opts.require("signature"))
        let host = try loadHost(opts)
        let result = host.verify(challengeId: id, signature: signature)
        try saveHost(host, opts)
        switch result {
        case .approved(let action):
            print("APPROVED: \(action)")
        case .rejected(let reason):
            print("REJECTED: \(reason.rawValue)")
            exit(1)
        }
    }

    static func pivInfo(_ args: [String]) async throws {
        let opts = try Options(args)
        let slot = try parseSlot(opts)
        let card = try await PIVCard.connect()
        defer { card.end() }
        let pub = try await card.publicKey(slot: slot)
        print("YubiKey PIV slot \(String(format: "%02X", slot)) public key (X9.63): \(hex(pub))")
    }

    // MARK: Demo / selftest

    static func demo(_ args: [String]) async -> Bool {
        let opts: Options
        do { opts = try Options(args) } catch {
            fputs("error: \(error)\n", stderr)
            return false
        }
        let usePIV = opts.flags.contains("piv")
        var pass = true
        func check(_ ok: Bool, _ label: String) {
            print("\(ok ? "PASS" : "FAIL"): \(label)")
            if !ok { pass = false }
        }

        do {
            let signer: ChallengeSigner
            if usePIV {
                print("== immurok demo (YubiKey PIV signer — expect 3 touches, 3 PIN prompts) ==")
                signer = PIVSigner(keyId: "demo-piv", pinProvider: obtainPIN)
            } else {
                print("== immurok demo (software signer — real crypto, no hardware presence) ==")
                signer = SoftwareSigner(keyId: "demo-soft")
            }

            let host = ConfirmationHost(ttl: 30)
            try host.enroll(keyId: signer.keyId, publicKey: try await signer.publicKey())

            // 1. Happy path.
            let ch = try host.issueChallenge(keyId: signer.keyId, action: "unlock-screen")
            let sig = try await signer.sign(message: ch.message)
            check(host.verify(challengeId: ch.id, signature: sig) == .approved(action: "unlock-screen"),
                  "correct assertion approves the pending action")

            // 2. Replay: same (valid!) signature again.
            check(host.verify(challengeId: ch.id, signature: sig) == .rejected(.unknownChallenge),
                  "replayed assertion is rejected (challenge consumed)")

            // 3. Cross-action: assertion signed for action A presented for action B.
            let chA = try host.issueChallenge(keyId: signer.keyId, action: "open-vault")
            let chB = try host.issueChallenge(keyId: signer.keyId, action: "wipe-disk")
            let sigA = try await signer.sign(message: chA.message)
            check(host.verify(challengeId: chB.id, signature: sigA) == .rejected(.invalidSignature),
                  "assertion for a DIFFERENT pending action is rejected")
            check(host.verify(challengeId: chA.id, signature: sigA).isApproved,
                  "...while the same assertion approves the action it was issued for")

            // 4. Wrong key (software either way — the point is the host's rejection).
            let stranger = SoftwareSigner(keyId: "stranger")
            let chW = try host.issueChallenge(keyId: signer.keyId, action: "unlock-screen")
            let sigW = try await stranger.sign(message: chW.message)
            check(host.verify(challengeId: chW.id, signature: sigW) == .rejected(.invalidSignature),
                  "assertion from an unenrolled key is rejected")

            // 5. Malformed signature bytes.
            check(host.verify(challengeId: chW.id, signature: Data([0xDE, 0xAD, 0xBE, 0xEF])) == .rejected(.malformedSignature),
                  "malformed signature is rejected")

            // 6. Real expiry (short-TTL host, genuine wait — not simulated).
            let quickHost = ConfirmationHost(ttl: 1.5)
            try quickHost.enroll(keyId: signer.keyId, publicKey: try await signer.publicKey())
            let chE = try quickHost.issueChallenge(keyId: signer.keyId, action: "unlock-screen")
            let sigE = try await signer.sign(message: chE.message)
            print("waiting 2s for the challenge to actually expire...")
            try await Task.sleep(nanoseconds: 2_000_000_000)
            check(quickHost.verify(challengeId: chE.id, signature: sigE) == .rejected(.expired),
                  "expired challenge is rejected even with a valid signature")

            print(pass ? "\nALL CHECKS PASSED" : "\nSOME CHECKS FAILED")
            return pass
        } catch {
            fputs("demo aborted: \(error)\n", stderr)
            return false
        }
    }

    // MARK: Hex helpers

    static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    static func dataFromHex(_ string: String) throws -> Data {
        let clean = string.replacingOccurrences(of: " ", with: "").lowercased()
        guard clean.count % 2 == 0 else { throw CLIError("odd-length hex string") }
        var out = Data(capacity: clean.count / 2)
        var index = clean.startIndex
        while index < clean.endIndex {
            let next = clean.index(index, offsetBy: 2)
            guard let byte = UInt8(clean[index..<next], radix: 16) else {
                throw CLIError("bad hex at \(clean[index..<next])")
            }
            out.append(byte)
            index = next
        }
        return out
    }
}
