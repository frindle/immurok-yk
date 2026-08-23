import Foundation
import CryptoKit

/// Host (verifier) side of the immurok-style flow, transport-agnostic:
/// nothing here knows how challenges reach the signer or how assertions come
/// back — a WebSocket, a pipe to a sudo helper, or a file on disk are all
/// equally valid transports.
///
/// Lifecycle of one confirmation:
///
///   1. `enroll(keyId:publicKey:)` once per key (out-of-band trust decision).
///   2. `issueChallenge(keyId:action:)` when a privileged action is pending.
///      Returns the exact bytes the signer must sign.
///   3. The signer (software, or a human touching a YubiKey) produces an
///      ECDSA P-256 signature over those bytes.
///   4. `verify(challengeId:signature:)` — approves at most once, enforces
///      expiry, and binds the signature to the *specific* pending action it
///      was issued for.
///
/// Not thread-safe by itself; confine to one queue/actor or wrap externally.
public final class ConfirmationHost {
    public struct Challenge: Codable, Equatable {
        public let id: UUID
        public let keyId: String
        public let action: String
        public let nonce: Data
        public let issuedAt: Date
        public let expiresAt: Date

        /// The exact bytes the signer must sign (domain || nonce || actionHash).
        public var message: Data {
            ChallengeCrypto.message(nonce: nonce, actionHash: ChallengeCrypto.actionHash(action))
        }
    }

    public enum VerificationResult: Equatable {
        case approved(action: String)
        case rejected(Reason)

        public enum Reason: String, Equatable {
            case unknownChallenge   // never issued, already consumed, or expired-and-pruned
            case expired
            case unknownKey
            case malformedSignature
            case invalidSignature
            case tooManyAttempts
        }

        public var isApproved: Bool {
            if case .approved = self { return true }
            return false
        }
    }

    public enum HostError: Error, Equatable {
        case keyNotEnrolled(String)
        case invalidPublicKey
    }

    struct Pending: Codable {
        let challenge: Challenge
        var attempts: Int
    }

    var pending: [UUID: Pending] = [:]
    var enrolledKeys: [String: Data] = [:]  // keyId -> X9.63 public key

    public let ttl: TimeInterval
    public let maxAttempts: Int

    /// - Parameters:
    ///   - ttl: challenge lifetime. 30 s default matches Clamshell's
    ///     ConfirmationBridge and is long enough to physically reach and
    ///     touch a YubiKey.
    ///   - maxAttempts: failed signature attempts allowed per challenge
    ///     before it is burned. Not a real brute-force concern for P-256,
    ///     but it turns "someone is guessing" into a hard stop.
    public init(ttl: TimeInterval = 30, maxAttempts: Int = 5) {
        precondition(ttl > 0)
        precondition(maxAttempts > 0)
        self.ttl = ttl
        self.maxAttempts = maxAttempts
    }

    // MARK: Enrollment

    /// Registers a key. `publicKey` may be raw 64-byte x||y, X9.63
    /// uncompressed (65 bytes), or DER SPKI. Re-enrolling a keyId replaces
    /// the previous key.
    public func enroll(keyId: String, publicKey: Data) throws {
        guard let key = ChallengeCrypto.parsePublicKey(publicKey) else {
            throw HostError.invalidPublicKey
        }
        enrolledKeys[keyId] = key.x963Representation
    }

    public func unenroll(keyId: String) {
        enrolledKeys[keyId] = nil
        // Burn any challenges outstanding for that key.
        pending = pending.filter { $0.value.challenge.keyId != keyId }
    }

    public var enrolledKeyIds: [String] { Array(enrolledKeys.keys).sorted() }

    public func enrolledPublicKey(keyId: String) -> Data? { enrolledKeys[keyId] }

    // MARK: Challenge issuance

    public func issueChallenge(keyId: String, action: String) throws -> Challenge {
        try issueChallenge(keyId: keyId, action: action, nonceOverride: nil)
    }

    /// `nonceOverride` exists only so tests can replay recorded
    /// cross-implementation vectors through the full verify path; it is
    /// internal on purpose.
    internal func issueChallenge(keyId: String, action: String, nonceOverride: Data?) throws -> Challenge {
        guard enrolledKeys[keyId] != nil else {
            throw HostError.keyNotEnrolled(keyId)
        }
        pruneExpired()
        let now = Date()
        let challenge = Challenge(
            id: UUID(),
            keyId: keyId,
            action: action,
            nonce: nonceOverride ?? ChallengeCrypto.randomNonce(),
            issuedAt: now,
            expiresAt: now.addingTimeInterval(ttl)
        )
        pending[challenge.id] = Pending(challenge: challenge, attempts: 0)
        return challenge
    }

    // MARK: Verification

    /// Verifies an assertion for a pending challenge. Approves at most once:
    /// the pending record is consumed on success, so a replayed signature is
    /// rejected as `.unknownChallenge`. A signature that is valid for some
    /// *other* pending challenge fails here because both the nonce and the
    /// action hash of *this* challenge are inside the signed message.
    public func verify(challengeId: UUID, signature: Data) -> VerificationResult {
        guard let record = pending[challengeId] else {
            return .rejected(.unknownChallenge)
        }
        let challenge = record.challenge

        guard Date() < challenge.expiresAt else {
            pending[challengeId] = nil
            return .rejected(.expired)
        }
        guard let keyData = enrolledKeys[challenge.keyId],
              let publicKey = try? P256.Signing.PublicKey(x963Representation: keyData) else {
            pending[challengeId] = nil
            return .rejected(.unknownKey)
        }
        guard let sig = ChallengeCrypto.parseSignature(signature) else {
            return bumpAttempts(challengeId, .malformedSignature)
        }
        guard publicKey.isValidSignature(sig, for: challenge.message) else {
            return bumpAttempts(challengeId, .invalidSignature)
        }
        pending[challengeId] = nil  // consume: replay protection
        return .approved(action: challenge.action)
    }

    private func bumpAttempts(_ id: UUID, _ reason: VerificationResult.Reason) -> VerificationResult {
        guard var record = pending[id] else { return .rejected(reason) }
        record.attempts += 1
        if record.attempts >= maxAttempts {
            pending[id] = nil
            return .rejected(.tooManyAttempts)
        }
        pending[id] = record
        return .rejected(reason)
    }

    private func pruneExpired() {
        let now = Date()
        pending = pending.filter { $0.value.challenge.expiresAt > now }
    }

    public var pendingCount: Int {
        pruneExpired()
        return pending.count
    }
}
