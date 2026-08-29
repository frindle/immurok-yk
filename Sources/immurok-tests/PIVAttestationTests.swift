import Foundation
import ImmurokKit

/// Tests for the pure decoding in `PIVAttestation`.
///
/// The certificate-level paths (extension extraction, chain verification)
/// are exercised against real hardware via `immurok attest`. They are not
/// unit-tested here because doing so would mean committing a real device's
/// attestation certificate, which publishes that key's serial number.
struct PIVAttestationTests {

    /// The serial is a DER INTEGER inside the extension. 0x017C8183 is how
    /// YubiKey serial 24936835 is actually encoded on the wire.
    func serialDecodesFromDERInteger() throws {
        expect(try PIVAttestation.decodeSerial([0x02, 0x04, 0x01, 0x7C, 0x81, 0x83]) == 24_936_835)
    }

    /// DER pads with a leading 0x00 whenever the high bit would otherwise
    /// make the integer read as negative; the pad is not part of the value.
    func serialDropsLeadingZeroPad() throws {
        expect(try PIVAttestation.decodeSerial([0x02, 0x05, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]) == 4_294_967_295)
        expect(try PIVAttestation.decodeSerial([0x02, 0x01, 0x00]) == 0)
    }

    /// A malformed extension must throw rather than yield a plausible serial.
    func serialRejectsMalformedEncodings() {
        expectThrows { _ = try PIVAttestation.decodeSerial([0x04, 0x04, 0x01, 0x7C, 0x81, 0x83]) }
        expectThrows { _ = try PIVAttestation.decodeSerial([0x02, 0x08, 0x01, 0x02]) }
        expectThrows { _ = try PIVAttestation.decodeSerial([0x02]) }
        expectThrows { _ = try PIVAttestation.decodeSerial([]) }
    }

    /// Long-form length is not merely unsupported, it is dangerous: read as a
    /// short-form length, 0x81 becomes 129 and the leading-zero strip turns
    /// this invalid encoding into the REAL serial 24936835.
    func serialRejectsLongFormLength() {
        let crafted: [UInt8] = [0x02, 0x81] + [UInt8](repeating: 0x00, count: 125) + [0x01, 0x7C, 0x81, 0x83]
        expectThrows { _ = try PIVAttestation.decodeSerial(crafted) }
    }

    /// Bytes after the INTEGER must be an error, not silently ignored --
    /// otherwise a crafted extension smuggles a chosen serial past the parser.
    func serialRejectsTrailingBytes() {
        expectThrows { _ = try PIVAttestation.decodeSerial([0x02, 0x01, 0x05, 0xFF, 0xFF]) }
    }

    /// A serial is unsigned; a high bit set in the first content byte means
    /// the encoding is a negative INTEGER and must not read as 4294967295.
    func serialRejectsNegativeInteger() {
        expectThrows { _ = try PIVAttestation.decodeSerial([0x02, 0x04, 0xFF, 0xFF, 0xFF, 0xFF]) }
    }

    /// DER requires minimal encoding: a leading 0x00 is legal only when the
    /// next byte's high bit is set. Anything else is a non-canonical encoding
    /// of the same number, and accepting it means two byte strings attest the
    /// same serial.
    func serialRejectsNonMinimalEncoding() {
        expectThrows { _ = try PIVAttestation.decodeSerial([0x02, 0x02, 0x00, 0x01]) }
        expectThrows { _ = try PIVAttestation.decodeSerial([0x02, 0x03, 0x00, 0x00, 0xFF]) }
    }

    /// Wider than 32 bits must be rejected outright, never truncated into a
    /// serial that looks legitimate.
    func serialRejectsOversizedValue() {
        expectThrows { _ = try PIVAttestation.decodeSerial([0x02, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05]) }
    }

    /// These map Yubico's on-card encoding. Getting them wrong would
    /// silently invert the security property the project rests on — a key
    /// with touch `never` would be read as touch `always`.
    func policyEncodingsMatchYubicoValues() {
        expect(PIVAttestation.PINPolicy(rawValue: 1) == .never)
        expect(PIVAttestation.PINPolicy(rawValue: 2) == .once)
        expect(PIVAttestation.PINPolicy(rawValue: 3) == .always)
        expect(PIVAttestation.TouchPolicy(rawValue: 1) == .never)
        expect(PIVAttestation.TouchPolicy(rawValue: 2) == .always)
        expect(PIVAttestation.TouchPolicy(rawValue: 3) == .cached)
    }

    /// An unrecognised policy byte must not be coerced into a known case.
    func unknownPolicyByteIsNotCoerced() {
        expect(PIVAttestation.TouchPolicy(rawValue: 0) == nil)
        expect(PIVAttestation.TouchPolicy(rawValue: 4) == nil)
        expect(PIVAttestation.PINPolicy(rawValue: 0) == nil)
    }

    /// `cached` is a 15-second *time* window, not one-touch-per-signature,
    /// so it must not satisfy the touch requirement.
    func requireTouchAlwaysRejectsCachedAndNever() {
        expectThrows { try Self.sample(touch: .cached).requireTouchAlways() }
        expectThrows { try Self.sample(touch: .never).requireTouchAlways() }
    }

    func requireTouchAlwaysAcceptsAlways() throws {
        try Self.sample(touch: .always).requireTouchAlways()
        expect(true)
    }

    func requirePINRejectsNeverOnly() {
        expectThrows { try Self.sample(touch: .always, pin: .never).requirePIN() }
    }

    func requirePINAcceptsOnceAndAlways() throws {
        try Self.sample(touch: .always, pin: .once).requirePIN()
        try Self.sample(touch: .always, pin: .always).requirePIN()
        expect(true)
    }

    private static func sample(
        touch: PIVAttestation.TouchPolicy,
        pin: PIVAttestation.PINPolicy = .once
    ) -> PIVAttestation {
        PIVAttestation(
            firmware: "5.4.3",
            serial: 24_936_835,
            pinPolicy: pin,
            touchPolicy: touch,
            formFactor: 0x03,
            publicKey: Data(repeating: 0x04, count: 65)
        )
    }
}
