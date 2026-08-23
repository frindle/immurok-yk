import Foundation
import CryptoKit

/// The byte-level contract shared by the host (verifier) and every signer
/// (software or YubiKey PIV).
///
/// Signed message layout (fixed, versioned by the domain separator):
///
///     "immurok-yk/v1" (13 ASCII bytes) || nonce (32) || SHA256(action) (32)
///
/// The signature is ECDSA P-256 over SHA-256 of that message. This matches
/// what a YubiKey PIV slot produces: PIV GENERAL AUTHENTICATE performs raw
/// ECDSA over a host-computed 32-byte digest, so the signer computes
/// SHA256(message) and hands the digest to the card; CryptoKit's
/// `isValidSignature(_:for:)` hashes the message with SHA-256 internally,
/// so both ends agree without either having to special-case the other.
///
/// Binding the action hash into the signed bytes means a signature obtained
/// for pending action A can never confirm pending action B, even if an
/// attacker captures it in flight: B has both a different nonce and a
/// different action hash.
public enum ChallengeCrypto {
    /// Domain separator. Versioned so a future format change cannot make old
    /// signatures ambiguous with new ones.
    public static let domain = Data("immurok-yk/v1".utf8)

    public static let nonceLength = 32

    public static func actionHash(_ action: String) -> Data {
        Data(SHA256.hash(data: Data(action.utf8)))
    }

    public static func message(nonce: Data, actionHash: Data) -> Data {
        precondition(nonce.count == nonceLength, "nonce must be \(nonceLength) bytes")
        precondition(actionHash.count == 32, "actionHash must be a SHA-256 digest")
        return domain + nonce + actionHash
    }

    public static func randomNonce() -> Data {
        var bytes = [UInt8](repeating: 0, count: nonceLength)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed: \(status)")
        return Data(bytes)
    }

    /// Accepts an ECDSA P-256 signature in either of the two encodings that
    /// occur in practice: 64-byte raw r||s (CryptoKit's rawRepresentation,
    /// what Clamshell's original ConfirmationBridge used) or ASN.1 DER
    /// (what a YubiKey PIV GENERAL AUTHENTICATE returns, and what openssl
    /// emits). Returns nil for anything else.
    public static func parseSignature(_ data: Data) -> P256.Signing.ECDSASignature? {
        if data.count == 64, let sig = try? P256.Signing.ECDSASignature(rawRepresentation: data) {
            return sig
        }
        return try? P256.Signing.ECDSASignature(derRepresentation: data)
    }

    /// Accepts a P-256 public key as 64-byte raw x||y, 65-byte X9.63
    /// uncompressed point (04||x||y — what SecKeyCopyExternalRepresentation
    /// returns for a key pulled out of a PIV certificate), or DER SPKI
    /// (what `ykman piv keys export` / openssl write as PEM body).
    public static func parsePublicKey(_ data: Data) -> P256.Signing.PublicKey? {
        switch data.count {
        case 64:
            return try? P256.Signing.PublicKey(rawRepresentation: data)
        case 65:
            return try? P256.Signing.PublicKey(x963Representation: data)
        default:
            return try? P256.Signing.PublicKey(derRepresentation: data)
        }
    }

    /// Strips PEM armor if present and returns DER bytes; passes DER through.
    public static func derFromPEMOrDER(_ data: Data) -> Data? {
        guard let text = String(data: data, encoding: .utf8),
              text.contains("-----BEGIN") else {
            return data
        }
        let base64 = text
            .split(separator: "\n")
            .filter { !$0.hasPrefix("-----") }
            .joined()
        return Data(base64Encoded: base64)
    }
}
