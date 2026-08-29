import Foundation
import CryptoTokenKit
import Security

/// CryptoTokenKit transport for the PIV applet on a plugged-in YubiKey.
/// All protocol logic lives in `PIVProtocol` (pure, unit-tested); this class
/// only moves APDUs and handles 61xx response chaining.
///
/// Requires the `com.apple.security.smartcard` entitlement:
/// `TKSmartCardSlotManager.default` is nil for unsigned/unentitled
/// processes. `scripts/sign-smartcard.sh` ad-hoc signs a built binary with
/// the entitlement; the error message below points there.
public final class PIVCard {
    public enum CardError: Error, CustomStringConvertible {
        case noSlotManager
        case noCardFound(slotsChecked: [String])
        case sessionFailed(Error?)
        case transmitFailed(Error?)
        case status(UInt16)
        case pinLocked
        case wrongPIN(attemptsRemaining: Int)
        case certificateParse(String)

        public var description: String {
            switch self {
            case .noSlotManager:
                return "TKSmartCardSlotManager unavailable — the binary needs the "
                    + "com.apple.security.smartcard entitlement (run scripts/sign-smartcard.sh "
                    + "on the built executable, then retry)"
            case .noCardFound(let slots):
                return slots.isEmpty
                    ? "no smart-card reader/slot found — is a YubiKey plugged in?"
                    : "no usable smart card in slots: \(slots.joined(separator: ", "))"
            case .sessionFailed(let e):
                return "could not begin card session: \(e.map(String.init(describing:)) ?? "unknown")"
            case .transmitFailed(let e):
                return "APDU transmit failed: \(e.map(String.init(describing:)) ?? "unknown")"
            case .status(let sw):
                return "card returned \(String(format: "%04X", sw)): \(PIVProtocol.describeStatusWord(sw))"
            case .pinLocked:
                return "PIV PIN is locked (too many wrong attempts) — unblock with the PUK or reset the applet"
            case .wrongPIN(let remaining):
                return "wrong PIV PIN — \(remaining) attempt(s) remaining before lockout"
            case .certificateParse(let why):
                return "could not extract public key from certificate: \(why)"
            }
        }
    }

    private let card: TKSmartCard

    private init(card: TKSmartCard) {
        self.card = card
    }

    /// Finds the first slot containing a card, begins a session, and SELECTs
    /// the PIV application.
    public static func connect() async throws -> PIVCard {
        guard let manager = TKSmartCardSlotManager.default else {
            throw CardError.noSlotManager
        }
        let slotNames = manager.slotNames
        for name in slotNames {
            let slot: TKSmartCardSlot? = await withCheckedContinuation { cont in
                manager.getSlot(withName: name) { cont.resume(returning: $0) }
            }
            guard let slot, let rawCard = slot.makeSmartCard() else { continue }
            let piv = PIVCard(card: rawCard)
            do {
                try await piv.beginSession()
                _ = try await piv.transmitChecked(PIVProtocol.buildSelect())
                return piv
            } catch {
                piv.end()
                continue
            }
        }
        throw CardError.noCardFound(slotsChecked: slotNames)
    }

    public func end() {
        card.endSession()
    }

    // MARK: High-level operations

    /// VERIFY the PIV PIN. Throws `wrongPIN`/`pinLocked` with real attempt
    /// counts from the card's status word.
    public func verifyPIN(_ pin: String) async throws {
        let apdu = try PIVProtocol.buildVerifyPIN(pin)
        let (data, sw) = try await transmit(apdu)
        _ = data
        switch sw {
        case 0x9000:
            return
        case 0x6983:
            throw CardError.pinLocked
        default:
            if let remaining = PIVProtocol.pinAttemptsRemaining(sw) {
                throw CardError.wrongPIN(attemptsRemaining: remaining)
            }
            throw CardError.status(sw)
        }
    }

    /// Raw ECDSA over a 32-byte digest with the key in `slot`. If the slot's
    /// touch policy is `always`/`cached`, this call blocks until the YubiKey
    /// is touched (the LED blinks) or the card times out with 6982.
    /// Returns the DER-encoded ECDSA signature.
    public func signDigest(_ digest: Data, slot: UInt8 = PIVProtocol.slotSignature) async throws -> Data {
        let apdu = try PIVProtocol.buildGeneralAuthenticateECDSA(slot: slot, digest: digest)
        let response = try await transmitChecked(apdu)
        return try PIVProtocol.parseGeneralAuthenticateResponse(response)
    }

    /// The X.509 certificate stored for `slot` (requires one to have been
    /// written, e.g. `ykman piv certificates generate`).
    public func certificate(slot: UInt8 = PIVProtocol.slotSignature) async throws -> Data {
        let apdu = try PIVProtocol.buildGetCertificate(slot: slot)
        let response = try await transmitChecked(apdu)
        return try PIVProtocol.parseCertificateObject(response)
    }

    /// Yubico on-card attestation certificate for `slot` — proves the key
    /// was generated on this device, and carries the slot's public key.
    /// Works without any certificate having been written to the slot.
    public func attestationCertificate(slot: UInt8 = PIVProtocol.slotSignature) async throws -> Data {
        try await transmitChecked(PIVProtocol.buildAttest(slot: slot))
    }

    /// The card's F9 attestation intermediate — the certificate Yubico
    /// signs at manufacture, which in turn signs every slot attestation.
    public func attestationIntermediate() async throws -> Data {
        try await certificate(slot: PIVProtocol.slotAttestation)
    }

    /// Fetches a slot attestation together with the F9 intermediate needed
    /// to check it. Neither is validated here — see `PIVAttestation`.
    public func attestationBundle(
        slot: UInt8 = PIVProtocol.slotSignature
    ) async throws -> (attestation: Data, intermediate: Data) {
        let leaf = try await attestationCertificate(slot: slot)
        let intermediate = try await attestationIntermediate()
        return (leaf, intermediate)
    }

    /// The slot's public key as X9.63 (04||x||y), preferring attestation
    /// (proof of on-device generation) and falling back to the slot
    /// certificate for keys imported or attestation-unsupported firmware.
    public func publicKey(slot: UInt8 = PIVProtocol.slotSignature) async throws -> Data {
        let certDER: Data
        do {
            certDER = try await attestationCertificate(slot: slot)
        } catch {
            certDER = try await certificate(slot: slot)
        }
        return try Self.publicKeyX963(fromCertificateDER: certDER)
    }

    /// Extracts the SubjectPublicKeyInfo key from an X.509 DER certificate
    /// via the Security framework; for P-256 keys the external
    /// representation is the 65-byte uncompressed point.
    public static func publicKeyX963(fromCertificateDER der: Data) throws -> Data {
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            throw CardError.certificateParse("SecCertificateCreateWithData rejected the DER")
        }
        guard let key = SecCertificateCopyKey(cert) else {
            throw CardError.certificateParse("SecCertificateCopyKey returned nil")
        }
        var errorRef: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(key, &errorRef) as Data? else {
            let why = errorRef?.takeRetainedValue().localizedDescription ?? "unknown"
            throw CardError.certificateParse("SecKeyCopyExternalRepresentation failed: \(why)")
        }
        guard data.count == 65, data.first == 0x04 else {
            throw CardError.certificateParse("expected 65-byte uncompressed P-256 point, got \(data.count) bytes")
        }
        return data
    }

    // MARK: Transport

    private func beginSession() async throws {
        let (ok, error): (Bool, Error?) = await withCheckedContinuation { cont in
            card.beginSession { success, err in cont.resume(returning: (success, err)) }
        }
        guard ok else { throw CardError.sessionFailed(error) }
    }

    private func transmitOnce(_ apdu: Data) async throws -> Data {
        let (data, error): (Data?, Error?) = await withCheckedContinuation { cont in
            card.transmit(apdu) { response, err in cont.resume(returning: (response, err)) }
        }
        guard let data, data.count >= 2 else { throw CardError.transmitFailed(error) }
        return data
    }

    /// Transmits and follows 61xx GET RESPONSE chaining; returns
    /// (accumulated data, final status word).
    func transmit(_ apdu: Data) async throws -> (Data, UInt16) {
        var accumulated = Data()
        var response = try await transmitOnce(apdu)
        while true {
            let sw = UInt16(response[response.count - 2]) << 8 | UInt16(response[response.count - 1])
            accumulated.append(response.prefix(response.count - 2))
            if response[response.count - 2] == 0x61 {
                response = try await transmitOnce(PIVProtocol.buildGetResponse(response[response.count - 1]))
                continue
            }
            return (accumulated, sw)
        }
    }

    /// Like `transmit` but throws on any status other than 9000.
    @discardableResult
    func transmitChecked(_ apdu: Data) async throws -> Data {
        let (data, sw) = try await transmit(apdu)
        guard sw == 0x9000 else { throw CardError.status(sw) }
        return data
    }
}
