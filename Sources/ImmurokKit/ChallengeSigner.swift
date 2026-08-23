import Foundation

/// A device (or software stand-in) that can produce ECDSA P-256 assertions
/// over challenge messages. Implementations:
///
///   - `SoftwareSigner`  — CryptoKit, real crypto, no hardware presence
///     guarantee. For tests and development on machines with no YubiKey.
///   - `PIVSigner`       — YubiKey PIV slot over CryptoTokenKit. The touch
///     policy on the slot is what turns a signature into proof of physical
///     presence.
///
/// `sign` is async because hardware signing genuinely blocks on a human
/// finger; software implementations just return immediately.
public protocol ChallengeSigner {
    /// Stable identifier this signer enrolls/signs as.
    var keyId: String { get }

    /// X9.63 uncompressed public key (04 || x || y, 65 bytes).
    func publicKey() async throws -> Data

    /// ECDSA P-256 signature over SHA-256 of `message`, DER-encoded
    /// (the encoding hardware actually emits; the host accepts raw too).
    func sign(message: Data) async throws -> Data
}
