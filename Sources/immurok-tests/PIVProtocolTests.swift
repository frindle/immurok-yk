import Foundation
@testable import ImmurokKit

/// The PIV APDU layer is pure functions, so everything short of moving
/// bytes over CCID is provable without a YubiKey plugged in. Expected
/// bytes below are hand-derived from NIST SP 800-73-4 part 2 (and the
/// Yubico PIV extension doc for INS F9), not round-tripped through the
/// code under test.
struct PIVProtocolTests {
    // MARK: TLV

    func tLVEncodeShortForm() {
        expect(PIVProtocol.encodeTLV(tag: 0x81, value: Data([0xAA, 0xBB])) == Data([0x81, 0x02, 0xAA, 0xBB]))
        expect(PIVProtocol.encodeTLV(tag: 0x82, value: Data()) == Data([0x82, 0x00]))
    }

    func tLVEncodeLongForm() {
        let v200 = Data(repeating: 0x11, count: 200)
        expect(PIVProtocol.encodeTLV(tag: 0x70, value: v200).prefix(3) == Data([0x70, 0x81, 200]))
        let v600 = Data(repeating: 0x22, count: 600)
        expect(PIVProtocol.encodeTLV(tag: 0x70, value: v600).prefix(4) == Data([0x70, 0x82, 0x02, 0x58]))
    }

    func tLVEncodeTwoByteTag() {
        expect(PIVProtocol.encodeTLV(tag: 0x5FC1, value: Data([0x05])) == Data([0x5F, 0xC1, 0x01, 0x05]))
    }

    func tLVParseRoundTrip() throws {
        let payload = PIVProtocol.encodeTLV(tag: 0x70, value: Data(repeating: 0xCC, count: 300))
            + PIVProtocol.encodeTLV(tag: 0x71, value: Data([0x00]))
            + PIVProtocol.encodeTLV(tag: 0xFE, value: Data())
        let tlvs = try PIVProtocol.parseTLVs(payload)
        expect(tlvs.count == 3)
        expect(tlvs[0].tag == 0x70)
        expect(tlvs[0].value.count == 300)
        expect(tlvs[1].tag == 0x71)
        expect(tlvs[1].value == Data([0x00]))
        expect(tlvs[2].tag == 0xFE)
        expect(tlvs[2].value == Data())
    }

    func tLVParseTruncatedThrows() {
        expectThrows { _ = try PIVProtocol.parseTLVs(Data([0x70, 0x05, 0x01])) }
        expectThrows { _ = try PIVProtocol.parseTLVs(Data([0x70])) }
        expectThrows { _ = try PIVProtocol.parseTLVs(Data([0x70, 0x81])) }
    }

    // MARK: APDU builders

    func selectAPDU() {
        expect(PIVProtocol.buildSelect() == Data([0x00, 0xA4, 0x04, 0x00, 0x0B,
                  0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
                  0x00]))
    }

    func verifyPINAPDU() throws {
        // "123456" padded with 0xFF to 8 bytes, P2 = 0x80 (application PIN).
        expect(try PIVProtocol.buildVerifyPIN("123456") == Data([0x00, 0x20, 0x00, 0x80, 0x08,
                  0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xFF, 0xFF]))
        expect(try PIVProtocol.buildVerifyPIN("12345678").suffix(8) == Data("12345678".utf8))
        expectThrows { _ = try PIVProtocol.buildVerifyPIN("12345") }
        expectThrows { _ = try PIVProtocol.buildVerifyPIN("123456789") }
    }

    func generalAuthenticateAPDU() throws {
        let digest = Data(repeating: 0xAB, count: 32)
        let apdu = try PIVProtocol.buildGeneralAuthenticateECDSA(slot: 0x9A, digest: digest)
        // Header: CLA 00, INS 87, P1 11 (ECC-P256), P2 9A, Lc 0x26 (38).
        expect(apdu.prefix(5) == Data([0x00, 0x87, 0x11, 0x9A, 0x26]))
        // Body: 7C 24 { 82 00, 81 20 digest }, then Le 00.
        expect(apdu.dropFirst(5).prefix(6) == Data([0x7C, 0x24, 0x82, 0x00, 0x81, 0x20]))
        expect(apdu.dropFirst(11).prefix(32) == digest)
        expect(apdu.last == 0x00)
        expect(apdu.count == 5 + 38 + 1)
    }

    func generalAuthenticateRejectsNonDigestInput() {
        expectThrows { _ = try PIVProtocol.buildGeneralAuthenticateECDSA(slot: 0x9A, digest: Data(repeating: 0, count: 20)) }
    }

    func parseGeneralAuthenticateResponse() throws {
        let fakeSig = Data([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02])
        let response = PIVProtocol.encodeTLV(
            tag: 0x7C,
            value: PIVProtocol.encodeTLV(tag: 0x82, value: fakeSig)
        )
        expect(try PIVProtocol.parseGeneralAuthenticateResponse(response) == fakeSig)
    }

    func parseGeneralAuthenticateResponseLongForm() throws {
        // A 200-byte "signature" forces long-form lengths through the parser.
        let fakeSig = Data(repeating: 0x42, count: 200)
        let response = PIVProtocol.encodeTLV(
            tag: 0x7C,
            value: PIVProtocol.encodeTLV(tag: 0x82, value: fakeSig)
        )
        expect(try PIVProtocol.parseGeneralAuthenticateResponse(response) == fakeSig)
    }

    func parseGeneralAuthenticateResponseRejectsWrongShape() {
        expectThrows { _ = try PIVProtocol.parseGeneralAuthenticateResponse(Data([0x7B, 0x00])) }
        // 7C present but no 82 inside.
        let noResponse = PIVProtocol.encodeTLV(
            tag: 0x7C, value: PIVProtocol.encodeTLV(tag: 0x81, value: Data([0x01]))
        )
        expectThrows { _ = try PIVProtocol.parseGeneralAuthenticateResponse(noResponse) }
    }

    // MARK: Certificate object

    func certificateObjectTags() throws {
        expect(try PIVProtocol.certificateObjectTag(slot: 0x9A) == Data([0x5F, 0xC1, 0x05]))
        expect(try PIVProtocol.certificateObjectTag(slot: 0x9C) == Data([0x5F, 0xC1, 0x0A]))
        expect(try PIVProtocol.certificateObjectTag(slot: 0x9D) == Data([0x5F, 0xC1, 0x0B]))
        expect(try PIVProtocol.certificateObjectTag(slot: 0x9E) == Data([0x5F, 0xC1, 0x01]))
        // Retired key management slots map onto 5FC10D...5FC120.
        expect(try PIVProtocol.certificateObjectTag(slot: 0x82) == Data([0x5F, 0xC1, 0x0D]))
        expect(try PIVProtocol.certificateObjectTag(slot: 0x95) == Data([0x5F, 0xC1, 0x20]))
        // F9 is the Yubico attestation intermediate: not a key slot, but it
        // does hold a certificate object (5FFF01), read for real off a
        // YubiKey 5 to build the attestation chain.
        expect(try PIVProtocol.certificateObjectTag(slot: 0xF9) == Data([0x5F, 0xFF, 0x01]))
        // Slots with genuinely no certificate object still throw.
        expectThrows { _ = try PIVProtocol.certificateObjectTag(slot: 0x81) }
        expectThrows { _ = try PIVProtocol.certificateObjectTag(slot: 0xFF) }
    }

    func getCertificateAPDU() throws {
        expect(try PIVProtocol.buildGetCertificate(slot: 0x9A) == Data([0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x05, 0x00]))
    }

    func parseCertificateObject() throws {
        let cert = Data(repeating: 0x30, count: 700)  // realistic cert size, long-form
        let object = PIVProtocol.encodeTLV(
            tag: 0x53,
            value: PIVProtocol.encodeTLV(tag: 0x70, value: cert)
                + PIVProtocol.encodeTLV(tag: 0x71, value: Data([0x00]))
                + PIVProtocol.encodeTLV(tag: 0xFE, value: Data())
        )
        expect(try PIVProtocol.parseCertificateObject(object) == cert)
    }

    func parseCertificateObjectRejectsCompressed() {
        let object = PIVProtocol.encodeTLV(
            tag: 0x53,
            value: PIVProtocol.encodeTLV(tag: 0x70, value: Data([0x1F, 0x8B]))
                + PIVProtocol.encodeTLV(tag: 0x71, value: Data([0x01]))
        )
        expectThrows { _ = try PIVProtocol.parseCertificateObject(object) }
    }

    // MARK: Yubico attestation + chaining plumbing

    func attestAPDU() {
        expect(PIVProtocol.buildAttest(slot: 0x9A) == Data([0x00, 0xF9, 0x9A, 0x00, 0x00]))
    }

    func getResponseAPDU() {
        expect(PIVProtocol.buildGetResponse(0x64) == Data([0x00, 0xC0, 0x00, 0x00, 0x64]))
    }

    // MARK: Status words

    func statusWordDescriptions() {
        expect(PIVProtocol.describeStatusWord(0x9000) == "OK")
        expect(PIVProtocol.describeStatusWord(0x6982).contains("touch"))
        expect(PIVProtocol.pinAttemptsRemaining(0x63C2) == 2)
        expect(PIVProtocol.pinAttemptsRemaining(0x63C0) == 0)
        expect(PIVProtocol.pinAttemptsRemaining(0x9000) == nil)
        expect(PIVProtocol.describeStatusWord(0x63C1).contains("1 attempt"))
    }
}
