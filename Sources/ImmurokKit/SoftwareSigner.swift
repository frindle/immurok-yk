import Foundation
import CryptoKit

/// Software implementation of `ChallengeSigner` using CryptoKit.
///
/// The crypto is genuinely equivalent to the hardware path — same curve,
/// same digest, same DER signature encoding a YubiKey PIV slot emits — so a
/// host cannot tell the two apart from the bytes alone. What it deliberately
/// does NOT provide is the hardware guarantee: the private key lives in
/// process memory (optionally a 0600 file), and no human touch gates
/// signing. It exists so the whole flow is testable and developable on a
/// machine with no YubiKey plugged in; it is not a production credential.
public final class SoftwareSigner: ChallengeSigner {
    public let keyId: String
    private let privateKey: P256.Signing.PrivateKey

    public init(keyId: String) {
        self.keyId = keyId
        self.privateKey = P256.Signing.PrivateKey()
    }

    public init(keyId: String, privateKey: P256.Signing.PrivateKey) {
        self.keyId = keyId
        self.privateKey = privateKey
    }

    /// Loads a signer previously persisted with `save(to:)`, or creates and
    /// persists a fresh one if the file does not exist.
    public convenience init(keyId: String, storedAt url: URL) throws {
        if FileManager.default.fileExists(atPath: url.path) {
            let raw = try Data(contentsOf: url)
            let key = try P256.Signing.PrivateKey(rawRepresentation: raw)
            self.init(keyId: keyId, privateKey: key)
        } else {
            self.init(keyId: keyId)
            try self.save(to: url)
        }
    }

    /// Persists the raw private scalar with owner-only permissions. This is
    /// intentionally primitive: the software signer's whole point is to be a
    /// test double, and pretending otherwise (Keychain, encryption-at-rest)
    /// would dress it up as something it is not.
    public func save(to url: URL) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try privateKey.rawRepresentation.write(to: url, options: [.atomic])
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o600], ofItemAtPath: url.path
        )
    }

    public func publicKey() async throws -> Data {
        privateKey.publicKey.x963Representation
    }

    public func sign(message: Data) async throws -> Data {
        // CryptoKit hashes `message` with SHA-256 internally — the same
        // digest the PIV path computes explicitly before handing it to the
        // card. DER out, matching hardware.
        try privateKey.signature(for: message).derRepresentation
    }
}
