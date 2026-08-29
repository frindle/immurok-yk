import Foundation
import Security

/// Yubico PIV attestation.
///
/// The card signs a certificate over a slot's public key using its own F9
/// intermediate, which Yubico's PIV Root CA signs in turn. That certificate
/// carries, as private extensions, the firmware version, the device serial,
/// and — the part that matters here — the PIN and touch policies the key was
/// *generated* with. Those policies are immutable without regenerating the
/// key, so an attestation that says `touch: always` is the card asserting the
/// property this whole project depends on, rather than `ykman` reporting it.
///
/// Parsing alone proves nothing: a hostile card can return any certificate it
/// likes. `verifyChain` is what turns the certificate into evidence, and it is
/// only as strong as the anchor it is given — see `Anchor`.
public struct PIVAttestation: Equatable {
    public enum PINPolicy: UInt8, Equatable {
        case never = 1, once = 2, always = 3
    }

    public enum TouchPolicy: UInt8, Equatable {
        case never = 1, always = 2, cached = 3
    }

    /// Firmware version as reported by the card, e.g. "5.4.3".
    public let firmware: String
    /// Device serial number.
    public let serial: UInt32
    public let pinPolicy: PINPolicy
    public let touchPolicy: TouchPolicy
    /// Yubico form-factor code; not interpreted here.
    public let formFactor: UInt8
    /// The attested slot public key, X9.63 uncompressed (04||x||y).
    public let publicKey: Data

    public init(
        firmware: String,
        serial: UInt32,
        pinPolicy: PINPolicy,
        touchPolicy: TouchPolicy,
        formFactor: UInt8,
        publicKey: Data
    ) {
        self.firmware = firmware
        self.serial = serial
        self.pinPolicy = pinPolicy
        self.touchPolicy = touchPolicy
        self.formFactor = formFactor
        self.publicKey = publicKey
    }

    public enum AttestationError: Error, CustomStringConvertible {
        case notACertificate
        case missingExtension(String)
        case malformed(String)
        case chainRejected(String)
        case policyMismatch(String)

        public var description: String {
            switch self {
            case .notACertificate:
                return "attestation response is not a parseable X.509 certificate"
            case .missingExtension(let oid):
                return "certificate carries no \(oid) extension — not a Yubico attestation certificate"
            case .malformed(let why):
                return "malformed attestation extension: \(why)"
            case .chainRejected(let why):
                return "attestation chain rejected: \(why)"
            case .policyMismatch(let why):
                return why
            }
        }
    }

    // Yubico PIV attestation extension OIDs.
    private static let oidFirmware = "1.3.6.1.4.1.41482.3.3"
    private static let oidSerial = "1.3.6.1.4.1.41482.3.7"
    private static let oidPolicy = "1.3.6.1.4.1.41482.3.8"
    private static let oidFormFactor = "1.3.6.1.4.1.41482.3.9"

    // MARK: Parsing

    /// Reads the Yubico extensions out of an attestation certificate. This
    /// does **not** validate the certificate — call `verifyChain` for that.
    public static func parse(certificateDER der: Data) throws -> PIVAttestation {
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            throw AttestationError.notACertificate
        }
        var errorRef: Unmanaged<CFError>?
        guard let values = SecCertificateCopyValues(cert, nil, &errorRef) as? [String: Any] else {
            let why = errorRef?.takeRetainedValue().localizedDescription ?? "unknown"
            throw AttestationError.malformed("SecCertificateCopyValues failed: \(why)")
        }

        let firmwareBytes = try extensionBytes(values, oid: oidFirmware)
        guard firmwareBytes.count == 3 else {
            throw AttestationError.malformed("firmware extension is \(firmwareBytes.count) bytes, expected 3")
        }
        let firmware = firmwareBytes.map(String.init).joined(separator: ".")

        let serial = try decodeSerial(try extensionBytes(values, oid: oidSerial))

        let policyBytes = try extensionBytes(values, oid: oidPolicy)
        guard policyBytes.count == 2 else {
            throw AttestationError.malformed("policy extension is \(policyBytes.count) bytes, expected 2")
        }
        guard let pin = PINPolicy(rawValue: policyBytes[0]) else {
            throw AttestationError.malformed(String(format: "unknown PIN policy 0x%02X", policyBytes[0]))
        }
        guard let touch = TouchPolicy(rawValue: policyBytes[1]) else {
            throw AttestationError.malformed(String(format: "unknown touch policy 0x%02X", policyBytes[1]))
        }

        let formFactorBytes = try extensionBytes(values, oid: oidFormFactor)
        guard let formFactor = formFactorBytes.first else {
            throw AttestationError.malformed("form factor extension is empty")
        }

        return PIVAttestation(
            firmware: firmware,
            serial: serial,
            pinPolicy: pin,
            touchPolicy: touch,
            formFactor: formFactor,
            publicKey: try PIVCard.publicKeyX963(fromCertificateDER: der)
        )
    }

    /// Yubico encodes the serial as a DER INTEGER inside the extension.
    /// Leading 0x00 padding (present whenever the high bit would otherwise
    /// make the integer negative) is dropped.
    public static func decodeSerial(_ bytes: [UInt8]) throws -> UInt32 {
        guard bytes.count >= 2, bytes[0] == 0x02 else {
            throw AttestationError.malformed("serial extension is not a DER INTEGER")
        }
        let length = Int(bytes[1])
        guard length < 0x80 else {
            throw AttestationError.malformed("serial INTEGER uses long-form length; only short-form is supported")
        }
        guard length > 0, bytes.count == 2 + length else {
            throw AttestationError.malformed("serial INTEGER length \(length) does not match buffer size \(bytes.count)")
        }
        var value = Array(bytes[2..<(2 + length)])
        guard value[0] & 0x80 == 0 else {
            throw AttestationError.malformed("serial INTEGER is negative")
        }
        // DER minimal encoding: a leading 0x00 is legal only when the next
        // byte's high bit is set (i.e. the pad is load-bearing).
        if value.count > 1, value[0] == 0x00 {
            guard value[1] & 0x80 != 0 else {
                throw AttestationError.malformed("serial INTEGER has an unnecessary leading zero (non-minimal DER)")
            }
            value.removeFirst()
        }
        guard value.count <= 4 else {
            throw AttestationError.malformed("serial does not fit in 32 bits")
        }
        return value.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }

    /// Digs the raw extension payload out of `SecCertificateCopyValues`,
    /// which reports unknown extensions as a section containing an
    /// "Unparsed Data" entry holding the octets.
    private static func extensionBytes(_ values: [String: Any], oid: String) throws -> [UInt8] {
        guard let entry = values[oid] as? [String: Any],
              let section = entry[kSecPropertyKeyValue as String] as? [[String: Any]] else {
            throw AttestationError.missingExtension(oid)
        }
        for field in section {
            if let data = field[kSecPropertyKeyValue as String] as? Data {
                return [UInt8](data)
            }
        }
        throw AttestationError.malformed("no data payload in extension \(oid)")
    }

    // MARK: Chain verification

    /// What the chain is anchored to. This is the whole trust decision.
    public enum Anchor {
        /// Anchor at the F9 intermediate the card itself supplied. This
        /// proves only that the attestation and the intermediate are
        /// internally consistent — a hostile card can mint both, so it
        /// establishes *nothing* against a card you do not already trust.
        /// Useful as a self-check, not as proof of provenance.
        case cardSuppliedIntermediate
        /// Anchor at a Yubico root certificate supplied by the operator
        /// (`ykman`-independent, e.g. Yubico's published PIV Root CA). This
        /// is the only variant that actually proves the key was generated on
        /// genuine Yubico hardware.
        case pinnedRoot([Data])
    }

    /// Verifies `attestationDER` chains to `anchor` through `intermediateDER`.
    ///
    /// Uses a basic X.509 policy: signatures and validity dates are checked,
    /// hostname/EKU are not (these are not TLS certificates).
    /// - Parameter extraIntermediates: certificates needed to bridge the leaf
    ///   to a pinned root that the card cannot supply. Current YubiKeys
    ///   (firmware >= 5.7) chain through an off-card intermediate
    ///   ("Yubico PIV Attestation B2 1"), so without these a genuine root
    ///   CANNOT verify such a card at all.
    public static func verifyChain(
        attestationDER: Data,
        intermediateDER: Data,
        anchor: Anchor,
        extraIntermediates: [Data] = []
    ) throws {
        guard let leaf = SecCertificateCreateWithData(nil, attestationDER as CFData) else {
            throw AttestationError.notACertificate
        }
        guard let intermediate = SecCertificateCreateWithData(nil, intermediateDER as CFData) else {
            throw AttestationError.chainRejected("F9 intermediate is not a parseable certificate")
        }

        var bridging: [SecCertificate] = []
        for der in extraIntermediates {
            guard let cert = SecCertificateCreateWithData(nil, der as CFData) else {
                throw AttestationError.chainRejected("supplied intermediate is not a parseable certificate")
            }
            bridging.append(cert)
        }

        let anchorCerts: [SecCertificate]
        switch anchor {
        case .cardSuppliedIntermediate:
            anchorCerts = [intermediate]
        case .pinnedRoot(let rootDERs):
            var certs: [SecCertificate] = []
            for rootDER in rootDERs {
                guard let root = SecCertificateCreateWithData(nil, rootDER as CFData) else {
                    throw AttestationError.chainRejected("pinned root is not a parseable certificate")
                }
                certs.append(root)
            }
            anchorCerts = certs
            // Pinning the F9 certificate the card itself just handed us is
            // byte-for-byte the self-consistency check -- a hostile card mints
            // both -- but it would otherwise be reported as "VERIFIED against
            // pinned root", the strongest label this tool prints. Refuse,
            // rather than dress a weak check in strong words.
            for rootDER in rootDERs where rootDER == intermediateDER {
                throw AttestationError.chainRejected(
                    "pinned root is the card's own F9 intermediate -- that proves nothing a hostile "
                    + "card could not forge. Pin a real Yubico root (and pass the bridging "
                    + "intermediate with --attestation-intermediate), or omit --attestation-root to "
                    + "get the honest self-consistency result."
                )
            }
        }

        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates(
            ([leaf, intermediate] + bridging) as CFArray,
            SecPolicyCreateBasicX509(),
            &trust
        )
        guard status == errSecSuccess, let trust else {
            throw AttestationError.chainRejected("SecTrustCreateWithCertificates failed (\(status))")
        }
        
        // For multiple anchors, we need to set them all as anchor certificates
        SecTrustSetAnchorCertificates(trust, anchorCerts as CFArray)
        // Yubico's chain is not in the system store; only our anchor counts.
        SecTrustSetAnchorCertificatesOnly(trust, true)

        var trustError: CFError?
        guard SecTrustEvaluateWithError(trust, &trustError) else {
            let why = (trustError as Error?)?.localizedDescription ?? "unknown"
            throw AttestationError.chainRejected(why)
        }

        // SecTrust is satisfied by a leaf that is itself in the anchor list,
        // so a single self-referential certificate would otherwise pass as a
        // verified "chain". Require a real link. (SecTrustCopyCertificateChain
        // is macOS 12+; this package targets 13.)
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              chain.count >= 2 else {
            throw AttestationError.chainRejected("evaluated chain is degenerate (fewer than 2 certificates)")
        }
        let leafDER = SecCertificateCopyData(leaf) as Data
        // Check against all anchors, not just one
        for anchorCert in anchorCerts {
            let anchorDER = SecCertificateCopyData(anchorCert) as Data
            guard leafDER != anchorDER else {
                throw AttestationError.chainRejected("leaf certificate is identical to the anchor; refusing a self-referential chain")
            }
        }
    }

    // MARK: Policy assertions

    /// Fails unless the attested key requires a touch for every signature.
    /// `cached` is deliberately rejected: it grants a 15-second time window
    /// during which anything on the host can sign, which is not the
    /// one-touch-per-action property the contract claims.
    public func requireTouchAlways() throws {
        guard touchPolicy == .always else {
            throw AttestationError.policyMismatch(
                "attested touch policy is \(touchPolicy) — this key does not require a touch per signature"
            )
        }
    }

    /// Fails unless the attested key requires a PIN.
    public func requirePIN() throws {
        guard pinPolicy != .never else {
            throw AttestationError.policyMismatch("attested PIN policy is never — this key signs without a PIN")
        }
    }

    public var summary: String {
        "YubiKey serial \(serial), firmware \(firmware), PIN \(pinPolicy), touch \(touchPolicy)"
    }
}
