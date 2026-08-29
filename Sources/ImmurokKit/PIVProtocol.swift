import Foundation

/// Pure byte-level PIV protocol: APDU construction and response parsing,
/// per NIST SP 800-73-4 plus the Yubico attestation extension. No I/O —
/// everything in this file is a pure function, unit-tested without hardware.
/// `PIVCard` (CryptoTokenKit) is the transport that actually moves these
/// bytes to a plugged-in YubiKey.
public enum PIVProtocol {
    // MARK: Constants

    /// PIV application AID (full, per SP 800-73-4).
    public static let aid = Data([0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00])

    /// PIV algorithm reference for ECC P-256.
    public static let algECCP256: UInt8 = 0x11

    /// PIV Authentication key slot (the immurok-yk default).
    public static let slotAuthentication: UInt8 = 0x9A
    public static let slotSignature: UInt8 = 0x9C
    /// Yubico attestation intermediate ("slot" F9 — a certificate object
    /// only; it holds no key usable for GENERAL AUTHENTICATE).
    public static let slotAttestation: UInt8 = 0xF9

    public enum ParseError: Error, Equatable {
        case truncated
        case malformed(String)
        case unexpectedTag(String)
    }

    // MARK: BER-TLV

    public struct TLV: Equatable {
        public let tag: UInt16
        public let value: Data
        public init(tag: UInt16, value: Data) {
            self.tag = tag
            self.value = value
        }
    }

    /// Encodes one TLV with a 1- or 2-byte tag and definite-length BER
    /// length (short form, or long form 0x81/0x82 as needed).
    public static func encodeTLV(tag: UInt16, value: Data) -> Data {
        var out = Data()
        if tag > 0xFF {
            out.append(UInt8(tag >> 8))
            out.append(UInt8(tag & 0xFF))
        } else {
            out.append(UInt8(tag))
        }
        out.append(encodeLength(value.count))
        out.append(value)
        return out
    }

    public static func encodeLength(_ length: Int) -> Data {
        precondition(length >= 0 && length <= 0xFFFF)
        if length < 0x80 { return Data([UInt8(length)]) }
        if length <= 0xFF { return Data([0x81, UInt8(length)]) }
        return Data([0x82, UInt8(length >> 8), UInt8(length & 0xFF)])
    }

    /// Parses a flat sequence of BER-TLV elements (one nesting level;
    /// callers recurse into constructed values as needed). Handles 2-byte
    /// tags of the 0x5FC1xx family and long-form lengths.
    public static func parseTLVs(_ data: Data) throws -> [TLV] {
        var out: [TLV] = []
        var i = data.startIndex
        while i < data.endIndex {
            // Tag: high-tag-number form when low 5 bits are all ones.
            var tag = UInt16(data[i])
            i = data.index(after: i)
            if tag & 0x1F == 0x1F {
                guard i < data.endIndex else { throw ParseError.truncated }
                tag = (tag << 8) | UInt16(data[i])
                guard data[i] & 0x80 == 0 else {
                    throw ParseError.malformed("tags longer than 2 bytes not supported")
                }
                i = data.index(after: i)
            }
            // Length.
            guard i < data.endIndex else { throw ParseError.truncated }
            var length = Int(data[i])
            i = data.index(after: i)
            if length & 0x80 != 0 {
                let numBytes = length & 0x7F
                guard numBytes >= 1, numBytes <= 2 else {
                    throw ParseError.malformed("unsupported length-of-length \(numBytes)")
                }
                length = 0
                for _ in 0..<numBytes {
                    guard i < data.endIndex else { throw ParseError.truncated }
                    length = (length << 8) | Int(data[i])
                    i = data.index(after: i)
                }
            }
            guard data.distance(from: i, to: data.endIndex) >= length else {
                throw ParseError.truncated
            }
            let value = data.subdata(in: i..<data.index(i, offsetBy: length))
            out.append(TLV(tag: tag, value: value))
            i = data.index(i, offsetBy: length)
        }
        return out
    }

    // MARK: APDU builders

    /// SELECT the PIV application.
    public static func buildSelect() -> Data {
        Data([0x00, 0xA4, 0x04, 0x00, UInt8(aid.count)]) + aid + Data([0x00])
    }

    /// VERIFY the PIV application PIN (P2 = 0x80), padded to 8 bytes with 0xFF.
    public static func buildVerifyPIN(_ pin: String) throws -> Data {
        let bytes = Data(pin.utf8)
        guard bytes.count >= 6, bytes.count <= 8 else {
            throw ParseError.malformed("PIV PIN must be 6-8 bytes, got \(bytes.count)")
        }
        var padded = bytes
        padded.append(Data(repeating: 0xFF, count: 8 - bytes.count))
        return Data([0x00, 0x20, 0x00, 0x80, 0x08]) + padded
    }

    /// GENERAL AUTHENTICATE: raw ECDSA over a host-computed 32-byte SHA-256
    /// digest with the ECC P-256 key in `slot`. Dynamic authentication
    /// template: 7C L { 82 00 (response requested), 81 20 digest }.
    public static func buildGeneralAuthenticateECDSA(slot: UInt8, digest: Data) throws -> Data {
        guard digest.count == 32 else {
            throw ParseError.malformed("ECCP256 signs a 32-byte digest, got \(digest.count)")
        }
        let template = encodeTLV(
            tag: 0x7C,
            value: encodeTLV(tag: 0x82, value: Data()) + encodeTLV(tag: 0x81, value: digest)
        )
        return Data([0x00, 0x87, algECCP256, slot, UInt8(template.count)]) + template + Data([0x00])
    }

    /// Extracts the DER ECDSA signature from a GENERAL AUTHENTICATE
    /// response: 7C L { 82 L signature }.
    public static func parseGeneralAuthenticateResponse(_ data: Data) throws -> Data {
        let outer = try parseTLVs(data)
        guard let template = outer.first(where: { $0.tag == 0x7C }) else {
            throw ParseError.unexpectedTag("no 7C dynamic authentication template in response")
        }
        let inner = try parseTLVs(template.value)
        guard let response = inner.first(where: { $0.tag == 0x82 }), !response.value.isEmpty else {
            throw ParseError.unexpectedTag("no 82 response element in template")
        }
        return response.value
    }

    /// Data-object tag for the X.509 certificate associated with a slot.
    public static func certificateObjectTag(slot: UInt8) throws -> Data {
        switch slot {
        case 0x9A: return Data([0x5F, 0xC1, 0x05])
        case 0x9C: return Data([0x5F, 0xC1, 0x0A])
        case 0x9D: return Data([0x5F, 0xC1, 0x0B])
        case 0x9E: return Data([0x5F, 0xC1, 0x01])
        case 0xF9: return Data([0x5F, 0xFF, 0x01])  // Yubico attestation intermediate
        case 0x82...0x95:  // retired key management slots
            return Data([0x5F, 0xC1, 0x0D + (slot - 0x82)])
        default:
            throw ParseError.malformed(String(format: "no certificate object for slot %02X", slot))
        }
    }

    /// GET DATA for a slot's certificate object.
    public static func buildGetCertificate(slot: UInt8) throws -> Data {
        let objectTag = try certificateObjectTag(slot: slot)
        let field = encodeTLV(tag: 0x5C, value: objectTag)
        return Data([0x00, 0xCB, 0x3F, 0xFF, UInt8(field.count)]) + field + Data([0x00])
    }

    /// Extracts the raw X.509 DER from a GET DATA certificate response:
    /// 53 L { 70 L certDER, 71 01 compressionInfo, FE 00 }.
    public static func parseCertificateObject(_ data: Data) throws -> Data {
        let outer = try parseTLVs(data)
        guard let object = outer.first(where: { $0.tag == 0x53 }) else {
            throw ParseError.unexpectedTag("no 53 discretionary data object in response")
        }
        let inner = try parseTLVs(object.value)
        if let info = inner.first(where: { $0.tag == 0x71 }),
           let flag = info.value.first, flag != 0x00 {
            throw ParseError.malformed("gzip-compressed PIV certificate not supported")
        }
        guard let cert = inner.first(where: { $0.tag == 0x70 }), !cert.value.isEmpty else {
            throw ParseError.unexpectedTag("no 70 certificate element in object")
        }
        return cert.value
    }

    /// Yubico vendor extension: on-card attestation of a slot's key
    /// (INS F9). The response is a plain DER X.509 certificate signed by the
    /// device's F9 attestation key, whose SubjectPublicKeyInfo is the slot's
    /// public key — proof the key was generated on this YubiKey. YubiKey 4.3+.
    public static func buildAttest(slot: UInt8) -> Data {
        Data([0x00, 0xF9, slot, 0x00, 0x00])
    }

    /// GET RESPONSE for 61xx chaining.
    public static func buildGetResponse(_ le: UInt8) -> Data {
        Data([0x00, 0xC0, 0x00, 0x00, le])
    }

    // MARK: Status words

    public static func describeStatusWord(_ sw: UInt16) -> String {
        switch sw {
        case 0x9000: return "OK"
        case 0x6982: return "security condition not satisfied (PIN not verified, or touch required and not provided)"
        case 0x6983: return "authentication method blocked (PIN locked — unblock with PUK or reset PIV)"
        case 0x6A80: return "incorrect command data"
        case 0x6A82: return "data object or application not found (is a key/certificate present in the slot?)"
        case 0x6A86: return "incorrect P1/P2"
        case 0x6D00: return "instruction not supported (Yubico attestation needs YubiKey 4.3+)"
        case 0x6E00: return "class not supported"
        default:
            if sw & 0xFFF0 == 0x63C0 {
                return "wrong PIN, \(sw & 0x000F) attempt(s) remaining"
            }
            return String(format: "unknown status %04X", sw)
        }
    }

    public static func pinAttemptsRemaining(_ sw: UInt16) -> Int? {
        sw & 0xFFF0 == 0x63C0 ? Int(sw & 0x000F) : nil
    }
}
