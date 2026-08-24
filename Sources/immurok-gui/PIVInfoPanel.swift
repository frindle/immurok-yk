import AppKit
import ImmurokKit

/// Requirement 4: connect, read the slot's public key, show it as hex.
/// The GUI equivalent of `immurok piv-info`, and the cheapest "is the card
/// reachable at all?" probe in the app — no PIN, no touch, one card session.
final class PIVInfoWindowController: NSWindowController {
    private let slotPopUp = makeSlotPopUp()
    private let readButton = NSButton()
    private let copyButton = NSButton()
    private let spinner = NSProgressIndicator()
    private let outputLabel = NSTextField(wrappingLabelWithString: "")

    private var publicKeyHex: String?
    private var busy = false

    init() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 600, height: 300),
            // Resizable so a 130-character hex key and any card error are
            // both fully readable without scrolling.
            styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false
        )
        window.title = "PIV Info"
        window.center()
        super.init(window: window)
        window.isReleasedWhenClosed = false
        buildContent()
    }

    required init?(coder: NSCoder) { fatalError() }

    private func buildContent() {
        readButton.title = "Read Slot"
        readButton.bezelStyle = .rounded
        readButton.target = self
        readButton.action = #selector(read)
        readButton.keyEquivalent = "\r"

        copyButton.title = "Copy Hex"
        copyButton.bezelStyle = .rounded
        copyButton.target = self
        copyButton.action = #selector(copyHex)
        copyButton.isEnabled = false

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        spinner.translatesAutoresizingMaskIntoConstraints = false
        spinner.widthAnchor.constraint(equalToConstant: 16).isActive = true

        outputLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        outputLabel.isSelectable = true
        outputLabel.textColor = .secondaryLabelColor
        outputLabel.stringValue = "Pick a slot and read the card."

        let controls = NSStackView(views: [spinner, readButton, copyButton])
        controls.orientation = .horizontal
        controls.spacing = 8

        let stack = NSStackView(views: [
            NSStackView.formRow("PIV slot:", slotPopUp),
            controls,
            outputLabel,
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
            outputLabel.widthAnchor.constraint(equalToConstant: 560),
        ])
        window?.contentView = content
    }

    @objc private func read() {
        guard !busy else { return }
        let slot = pivSlot(from: slotPopUp)

        busy = true
        readButton.isEnabled = false
        copyButton.isEnabled = false
        publicKeyHex = nil
        spinner.startAnimation(nil)
        setOutput("Connecting to the card…", .labelColor)

        Task.detached { [weak self] in
            guard let self else { return }
            do {
                let card = try await PIVCard.connect()
                defer { card.end() }
                let publicKey = try await card.publicKey(slot: slot)
                DispatchQueue.main.async { self.show(slot: slot, publicKey: publicKey) }
            } catch {
                DispatchQueue.main.async { self.fail(describe(error)) }
            }
        }
    }

    private func show(slot: UInt8, publicKey: Data) {
        let hex = Hex.string(publicKey)
        publicKeyHex = hex
        busy = false
        readButton.isEnabled = true
        copyButton.isEnabled = true
        spinner.stopAnimation(nil)
        setOutput(
            """
            PIV slot:     \(slotLabel(slot))
            Fingerprint:  \(Hex.fingerprint(publicKey))  (SHA-256, first 4 bytes)

            Public key (X9.63, \(publicKey.count) bytes):
            \(hex)
            """,
            .labelColor
        )
    }

    private func fail(_ message: String) {
        busy = false
        readButton.isEnabled = true
        spinner.stopAnimation(nil)
        setOutput(message, .systemRed)
    }

    @objc private func copyHex() {
        guard let publicKeyHex else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(publicKeyHex, forType: .string)
    }

    private func setOutput(_ text: String, _ color: NSColor) {
        outputLabel.stringValue = text
        outputLabel.textColor = color
    }
}
