import Foundation
import CryptoKit

extension ChallengeCrypto {
    /// One-shot verification of an assertion against an explicit
    /// (action, nonce, publicKey) triple — for consumers (a sudo helper, an
    /// SSH `AuthorizedKeysCommand`-style hook) that manage their own nonce
    /// lifecycle and only want the byte-level contract. No replay or expiry
    /// protection here: that is the caller's job when using this form.
    /// `ConfirmationHost` is the batteries-included version.
    public static func verify(action: String, nonce: Data, assertion: Data, publicKey: Data) -> Bool {
        guard nonce.count == nonceLength,
              let key = parsePublicKey(publicKey),
              let sig = parseSignature(assertion) else {
            return false
        }
        let msg = message(nonce: nonce, actionHash: actionHash(action))
        return key.isValidSignature(sig, for: msg)
    }
}
