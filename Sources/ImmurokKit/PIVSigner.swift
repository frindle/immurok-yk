import Foundation
import CryptoKit

/// Hardware implementation of `ChallengeSigner`: a YubiKey PIV slot.
///
/// The security property this adds over `SoftwareSigner` is entirely in the
/// slot's policies, set once at key generation and immutable afterwards
/// without regenerating the key:
///
///   - touch policy `always` (or `cached`): the card refuses GENERAL
///     AUTHENTICATE until the metal contact is physically touched, so every
///     assertion proves a human hand at the key — the immurok property.
///   - pin policy `once`/`always`: knowledge factor on top of possession.
///   - the private key is generated on-card and cannot leave it; enrollment
///     reads only the public key, preferring the F9 attestation cert.
///
/// Those are the properties a *genuine, correctly provisioned* card has.
/// This type does not establish them: it signs with whatever slot it is
/// pointed at, and `PIVCard.publicKey()` extracts a public key without
/// validating anything. Only `PIVAttestation.verifyChain` plus
/// `requireTouchAlways()` — reached via `enroll-piv --require-attestation`
/// — actually checks that the key was generated on-card under a touch
/// policy. Read the bullets above as "what the hardware provides when
/// verified", not as guarantees this class enforces.
///
/// A new card connection is made per operation — connections are cheap over
/// CCID and holding one open fights other PIV users (ssh-agent, etc.).
public final class PIVSigner: ChallengeSigner {
    public let keyId: String
    public let slot: UInt8

    /// Called when the card needs the PIV PIN. Deliberately a provider, not
    /// a stored string: callers can prompt, read an env var, or pull from
    /// the macOS Keychain (`security find-generic-password -w`).
    private let pinProvider: () throws -> String

    public init(
        keyId: String,
        slot: UInt8 = PIVProtocol.slotSignature,
        pinProvider: @escaping () throws -> String
    ) {
        self.keyId = keyId
        self.slot = slot
        self.pinProvider = pinProvider
    }

    public func publicKey() async throws -> Data {
        let card = try await PIVCard.connect()
        defer { card.end() }
        return try await card.publicKey(slot: slot)
    }

    public func sign(message: Data) async throws -> Data {
        // PIV GENERAL AUTHENTICATE does raw ECDSA over exactly what it is
        // given, so the digest is computed host-side. SHA-256 here matches
        // what CryptoKit's isValidSignature(_:for:) hashes on the verify
        // side — the two ends meet at the same 32 bytes.
        let digest = Data(SHA256.hash(data: message))
        let card = try await PIVCard.connect()
        defer { card.end() }
        try await card.verifyPIN(pinProvider())
        return try await card.signDigest(digest, slot: slot)
    }
}
