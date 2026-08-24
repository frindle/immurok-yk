import AppKit
import ImmurokKit

/// Requirement 2: read a public key off a plugged-in YubiKey's PIV slot and
/// enroll it into the persisted `ConfirmationHost`.
///
/// Mirrors the CLI's `enroll-piv`: `PIVCard.connect()` → `publicKey(slot:)` →
/// `host.enroll` → `saveSnapshot`. `PIVCard.publicKey` prefers the Yubico F9
/// attestation certificate, which additionally proves the key was generated
/// on-device — so a successful enrol here is stronger than "some P-256 key
/// was on the card".
///
/// No PIN and no touch: reading a public key is GET DATA / ATTEST, neither of
/// which is gated by the slot's PIN or touch policy.
final class EnrollWindowController: NSWindowController {
    private let keyIdField = NSTextField(string: "yubikey-piv")
    private let slotPopUp = makeSlotPopUp()
    private let enrollButton = NSButton()
    private let spinner = NSProgressIndicator()
    private let statusLabel = NSTextField(wrappingLabelWithString: "")

    private let onChange: () -> Void
    private var busy = false

    init(onChange: @escaping () -> Void) {
        self.onChange = onChange
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 220),
            // Resizable: card errors are wordy, and the success message spans
            // three lines including a full store path.
            styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false
        )
        window.title = "Enroll New Key"
        window.center()
        super.init(window: window)
        window.isReleasedWhenClosed = false
        buildContent()
    }

    required init?(coder: NSCoder) { fatalError() }

    private func buildContent() {
        keyIdField.placeholderString = "key id, e.g. yubikey-piv"

        enrollButton.title = "Read Key & Enroll"
        enrollButton.bezelStyle = .rounded
        enrollButton.target = self
        enrollButton.action = #selector(enroll)
        enrollButton.keyEquivalent = "\r"

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        spinner.translatesAutoresizingMaskIntoConstraints = false
        spinner.widthAnchor.constraint(equalToConstant: 16).isActive = true

        statusLabel.font = .systemFont(ofSize: 11)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.stringValue = "Plug in the YubiKey, then read its PIV slot."

        let buttons = NSStackView(views: [spinner, enrollButton])
        buttons.orientation = .horizontal
        buttons.spacing = 8

        let stack = NSStackView(views: [
            NSStackView.formRow("Key ID:", keyIdField),
            NSStackView.formRow("PIV slot:", slotPopUp),
            buttons,
            statusLabel,
        ])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.edgeInsets = NSEdgeInsets(top: 18, left: 18, bottom: 18, right: 18)
        stack.translatesAutoresizingMaskIntoConstraints = false

        let content = NSView()
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            stack.topAnchor.constraint(equalTo: content.topAnchor),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor),
            keyIdField.widthAnchor.constraint(equalToConstant: 300),
            statusLabel.widthAnchor.constraint(equalToConstant: 424),
        ])
        window?.contentView = content
    }

    // MARK: Enrolment

    @objc private func enroll() {
        guard !busy else { return }
        let keyId = keyIdField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !keyId.isEmpty else {
            setStatus("Enter a key ID first.", .systemRed)
            return
        }
        let slot = pivSlot(from: slotPopUp)

        busy = true
        enrollButton.isEnabled = false
        spinner.startAnimation(nil)
        setStatus("Connecting to the card…", .labelColor)

        // Detached so the blocking CCID round-trips never run on the main
        // thread; the store write hops back to main, because ConfirmationHost
        // is not thread-safe.
        Task.detached { [weak self] in
            guard let self else { return }
            do {
                let card = try await PIVCard.connect()
                defer { card.end() }
                let publicKey = try await card.publicKey(slot: slot)
                DispatchQueue.main.async { self.finishEnroll(keyId: keyId, slot: slot, publicKey: publicKey) }
            } catch {
                DispatchQueue.main.async { self.fail(describe(error)) }
            }
        }
    }

    private func finishEnroll(keyId: String, slot: UInt8, publicKey: Data) {
        do {
            try HostStore.enroll(keyId: keyId, publicKey: publicKey)
        } catch {
            fail("Read the key, but could not write the store: \(describe(error))")
            return
        }
        busy = false
        enrollButton.isEnabled = true
        spinner.stopAnimation(nil)
        setStatus(
            """
            Enrolled “\(keyId)” from PIV slot \(slotLabel(slot)).
            Fingerprint \(Hex.fingerprint(publicKey)) · \(Hex.abbreviated(publicKey))
            Saved to \(HostStore.hostStateURL.path)
            """,
            .systemGreen
        )
        onChange()
    }

    private func fail(_ message: String) {
        busy = false
        enrollButton.isEnabled = true
        spinner.stopAnimation(nil)
        setStatus(message, .systemRed)
    }

    private func setStatus(_ text: String, _ color: NSColor) {
        statusLabel.stringValue = text
        statusLabel.textColor = color
    }
}
