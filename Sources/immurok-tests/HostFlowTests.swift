import Foundation
import CryptoKit
@testable import ImmurokKit

/// End-to-end host flow with the software signer — real ECDSA P-256, the
/// same crypto (curve, digest, DER encoding) the YubiKey PIV path performs,
/// minus the hardware presence guarantee.
struct HostFlowTests {
    func makeEnrolled(ttl: TimeInterval = 30) async throws -> (ConfirmationHost, SoftwareSigner) {
        let host = ConfirmationHost(ttl: ttl)
        let signer = SoftwareSigner(keyId: "alice")
        try host.enroll(keyId: "alice", publicKey: try await signer.publicKey())
        return (host, signer)
    }

    // MARK: Happy path

    func correctAssertionApproves() async throws {
        let (host, signer) = try await makeEnrolled()
        let ch = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        let sig = try await signer.sign(message: ch.message)
        expect(host.verify(challengeId: ch.id, signature: sig) == .approved(action: "unlock-screen"))
    }

    func rawSignatureEncodingAlsoAccepted() async throws {
        // Clamshell's original ConfirmationBridge sends 64-byte raw r||s;
        // hardware sends DER. The host accepts both encodings of the same sig.
        let (host, signer) = try await makeEnrolled()
        let ch = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        let der = try await signer.sign(message: ch.message)
        let raw = try P256.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        expect(raw.count == 64)
        expect(host.verify(challengeId: ch.id, signature: raw).isApproved)
    }

    // MARK: Negatives

    func replayedAssertionRejected() async throws {
        let (host, signer) = try await makeEnrolled()
        let ch = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        let sig = try await signer.sign(message: ch.message)
        expect(host.verify(challengeId: ch.id, signature: sig).isApproved)
        // Same, perfectly valid, signature again: challenge is consumed.
        expect(host.verify(challengeId: ch.id, signature: sig) == .rejected(.unknownChallenge))
    }

    func expiredChallengeRejected() async throws {
        // Genuine expiry: short-TTL host, real wall-clock wait.
        let (host, signer) = try await makeEnrolled(ttl: 0.2)
        let ch = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        let sig = try await signer.sign(message: ch.message)
        try await Task.sleep(nanoseconds: 350_000_000)
        expect(host.verify(challengeId: ch.id, signature: sig) == .rejected(.expired))
        // And it was pruned, so a second try is unknown, not expired.
        expect(host.verify(challengeId: ch.id, signature: sig) == .rejected(.unknownChallenge))
    }

    func wrongKeyRejected() async throws {
        let (host, _) = try await makeEnrolled()
        let mallory = SoftwareSigner(keyId: "mallory")
        let ch = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        let sig = try await mallory.sign(message: ch.message)
        expect(host.verify(challengeId: ch.id, signature: sig) == .rejected(.invalidSignature))
    }

    func malformedSignatureRejected() async throws {
        let (host, _) = try await makeEnrolled()
        let ch = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        expect(host.verify(challengeId: ch.id, signature: Data([0x01, 0x02, 0x03])) == .rejected(.malformedSignature))
        expect(host.verify(challengeId: ch.id, signature: Data()) == .rejected(.malformedSignature))
    }

    /// THE critical negative: a signature that is completely valid — right
    /// key, right encoding, verifies against pending action A — must not
    /// confirm pending action B. Both the nonce and the action hash differ
    /// inside the signed message, so this must fail as invalidSignature.
    func assertionForDifferentPendingActionRejected() async throws {
        let (host, signer) = try await makeEnrolled()
        let chA = try host.issueChallenge(keyId: "alice", action: "open-vault")
        let chB = try host.issueChallenge(keyId: "alice", action: "wipe-disk")
        let sigA = try await signer.sign(message: chA.message)
        expect(host.verify(challengeId: chB.id, signature: sigA) == .rejected(.invalidSignature))
        // The assertion is not burned by the failed cross-use: it still
        // approves the action it was actually issued for.
        expect(host.verify(challengeId: chA.id, signature: sigA) == .approved(action: "open-vault"))
    }

    /// Same attack, same action *name*: two pending challenges for the same
    /// action string still have distinct nonces, so an assertion for one
    /// cannot confirm the other.
    func assertionForSameActionDifferentChallengeRejected() async throws {
        let (host, signer) = try await makeEnrolled()
        let ch1 = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        let ch2 = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        let sig1 = try await signer.sign(message: ch1.message)
        expect(host.verify(challengeId: ch2.id, signature: sig1) == .rejected(.invalidSignature))
    }

    func attemptCapBurnsChallenge() async throws {
        let host = ConfirmationHost(ttl: 30, maxAttempts: 3)
        let signer = SoftwareSigner(keyId: "alice")
        try host.enroll(keyId: "alice", publicKey: try await signer.publicKey())
        let ch = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        let good = try await signer.sign(message: ch.message)
        let bad = try await SoftwareSigner(keyId: "x").sign(message: ch.message)

        expect(host.verify(challengeId: ch.id, signature: bad) == .rejected(.invalidSignature))
        expect(host.verify(challengeId: ch.id, signature: bad) == .rejected(.invalidSignature))
        expect(host.verify(challengeId: ch.id, signature: bad) == .rejected(.tooManyAttempts))
        // Burned: even the CORRECT signature no longer works.
        expect(host.verify(challengeId: ch.id, signature: good) == .rejected(.unknownChallenge))
    }

    func unenrollBurnsPendingChallenges() async throws {
        let (host, signer) = try await makeEnrolled()
        let ch = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        let sig = try await signer.sign(message: ch.message)
        host.unenroll(keyId: "alice")
        expect(host.verify(challengeId: ch.id, signature: sig) == .rejected(.unknownChallenge))
    }

    func issueForUnknownKeyThrows() {
        let host = ConfirmationHost()
        expectError(ConfirmationHost.HostError.keyNotEnrolled("nobody")) {
            _ = try host.issueChallenge(keyId: "nobody", action: "x")
        }
    }

    func enrollRejectsGarbagePublicKey() {
        let host = ConfirmationHost()
        expectThrows { _ = try host.enroll(keyId: "bad", publicKey: Data([0x00, 0x01])) }
    }

    // MARK: Stateless verify (the sudo/SSH-shaped API)

    func statelessVerify() async throws {
        let signer = SoftwareSigner(keyId: "s")
        let pub = try await signer.publicKey()
        let nonce = ChallengeCrypto.randomNonce()
        let msg = ChallengeCrypto.message(nonce: nonce, actionHash: ChallengeCrypto.actionHash("sudo make install"))
        let sig = try await signer.sign(message: msg)

        expect(ChallengeCrypto.verify(action: "sudo make install", nonce: nonce, assertion: sig, publicKey: pub))
        expect(!(ChallengeCrypto.verify(action: "sudo rm -rf /", nonce: nonce, assertion: sig, publicKey: pub)))
        expect(!(ChallengeCrypto.verify(action: "sudo make install", nonce: ChallengeCrypto.randomNonce(), assertion: sig, publicKey: pub)))
    }

    // MARK: Persistence

    func snapshotRoundTripPreservesReplayProtection() async throws {
        let (host, signer) = try await makeEnrolled()
        let ch = try host.issueChallenge(keyId: "alice", action: "unlock-screen")
        let sig = try await signer.sign(message: ch.message)

        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("immurok-tests-\(UUID().uuidString)")
        let url = dir.appendingPathComponent("host.json")
        try host.saveSnapshot(to: url)
        defer { try? FileManager.default.removeItem(at: dir) }

        // "Restart": fresh host from disk. The pending challenge survives...
        let restored = ConfirmationHost()
        try restored.loadSnapshot(from: url)
        expect(restored.verify(challengeId: ch.id, signature: sig) == .approved(action: "unlock-screen"))

        // ...and consumption does too: persist the consumed state, reload,
        // and the replay is still dead.
        try restored.saveSnapshot(to: url)
        let restoredAgain = ConfirmationHost()
        try restoredAgain.loadSnapshot(from: url)
        expect(restoredAgain.verify(challengeId: ch.id, signature: sig) == .rejected(.unknownChallenge))
    }
}
