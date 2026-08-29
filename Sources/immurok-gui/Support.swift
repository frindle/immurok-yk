import AppKit
import CryptoKit
import Foundation
import ImmurokKit

// Small shared helpers for the GUI target.

enum Hex {
    static func string(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    /// Head-and-tail elision for menu rows: `04a1b2c3…9f8e`. Deliberately a
    /// slice of the real X9.63 bytes rather than a hash, so it can be
    /// eyeballed straight against what `immurok enroll-piv` / `piv-info`
    /// print for the same key.
    static func abbreviated(_ data: Data) -> String {
        let full = string(data)
        guard full.count > 16 else { return full }
        return "\(full.prefix(10))…\(full.suffix(4))"
    }

    /// SHA-256 over the X9.63 public key, first 4 bytes, colon-grouped — a
    /// real fingerprint for when one key has to be told from another out
    /// loud rather than by prefix.
    static func fingerprint(_ publicKey: Data) -> String {
        let digest = Data(SHA256.hash(data: publicKey)).prefix(4)
        return digest.map { String(format: "%02X", $0) }.joined(separator: ":")
    }
}

/// ImmurokKit's errors (notably `PIVCard.CardError`) carry a genuinely
/// useful `CustomStringConvertible` description — "no smart-card reader/slot
/// found — is a YubiKey plugged in?", "wrong PIV PIN — 2 attempt(s)
/// remaining", and so on. `localizedDescription` on a bare Swift Error
/// discards all of that and yields "The operation couldn't be completed",
/// which is exactly the wrong thing to show a human standing there holding a
/// key. Always render errors through here.
func describe(_ error: Error) -> String {
    String(describing: error)
}

/// `activate(ignoringOtherApps:)` is deprecated from macOS 14; this keeps the
/// build warning-free while still bringing an .accessory app's panel forward
/// on older systems.
func activateApp() {
    if #available(macOS 14.0, *) {
        NSApp.activate()
    } else {
        NSApp.activate(ignoringOtherApps: true)
    }
}

extension NSStackView {
    /// A label-plus-control row, as used by every panel here.
    static func formRow(_ label: String, _ control: NSView, labelWidth: CGFloat = 92) -> NSStackView {
        let title = NSTextField(labelWithString: label)
        title.alignment = .right
        title.translatesAutoresizingMaskIntoConstraints = false
        title.widthAnchor.constraint(equalToConstant: labelWidth).isActive = true
        let row = NSStackView(views: [title, control])
        row.orientation = .horizontal
        row.alignment = .firstBaseline
        row.spacing = 8
        return row
    }
}

/// The 9a/9c picker shared by the enroll and self-test panels. 9c
/// (digital signature) is the default the CLI and README use; 9a is
/// reserved for macOS PIV login pairing.
func makeSlotPopUp() -> NSPopUpButton {
    let popup = NSPopUpButton()
    popup.addItems(withTitles: ["9a — Authentication", "9c — Digital Signature"])
    popup.selectItem(at: 1)
    return popup
}

func pivSlot(from popup: NSPopUpButton) -> UInt8 {
    popup.indexOfSelectedItem == 1 ? PIVProtocol.slotSignature : PIVProtocol.slotAuthentication
}

func slotLabel(_ slot: UInt8) -> String {
    String(format: "%02X", slot).lowercased()
}
