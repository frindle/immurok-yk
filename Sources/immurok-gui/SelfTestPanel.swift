import AppKit
import Foundation
import ImmurokKit

/// Requirement 3: the whole enroll → challenge → sign → verify loop plus every
/// negative case, against a real YubiKey, with each check flipping to
/// PASS/FAIL in place as it completes rather than dumping a summary at the end.
///
/// The check list is deliberately the same one — in the same order, with the
/// same assertions — as the CLI's `immurok demo --piv`, so a disagreement
/// between the two front ends is a real finding rather than a difference in
/// what they chose to test.
///
/// Like the CLI demo this runs against a fresh in-memory `ConfirmationHost`
/// and never touches the persisted store: a self-test must not be able to
/// corrupt real enrollment state, and the 1.5 s-TTL host used for the expiry
/// check would be actively wrong to persist.
final class SelfTestWindowController: NSWindowController {

    // MARK: Model

    private struct Step {
        enum State {
            case pending, running, passed, failed

            var glyph: String {
                switch self {
                case .pending: return "·"
                case .running: return "▸"
                case .passed:  return "✓"
                case .failed:  return "✗"
                }
            }

            var color: NSColor {
                switch self {
                case .pending: return .tertiaryLabelColor
                case .running: return .labelColor
                case .passed:  return .systemGreen
                case .failed:  return .systemRed
                }
            }
        }

        let label: String
        var state: State = .pending
        var detail: String?
    }

    /// Index-stable: `execute` refers to these by position.
    private static let template: [Step] = [
        Step(label: "Connect to the card and read the PIV slot public key"),
        Step(label: "Correct assertion approves the pending action"),
        Step(label: "Replayed assertion is rejected (challenge consumed)"),
        Step(label: "Assertion for a DIFFERENT pending action is rejected"),
        Step(label: "…while that same assertion approves the action it was issued for"),
        Step(label: "Assertion from an unenrolled key is rejected"),
        Step(label: "Malformed signature is rejected"),
        Step(label: "Expired challenge is rejected even with a valid signature"),
    ]

    private var steps = SelfTestWindowController.template

    // MARK: Views

    private let slotPopUp = makeSlotPopUp()
    private let pinField = NSSecureTextField()
    private let runButton = NSButton()
    private let spinner = NSProgressIndicator()
    private let bannerLabel = NSTextField(wrappingLabelWithString: "")
    private var stepLabels: [NSTextField] = []

    private var running = false

    init() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 620, height: 520),
            // Resizable because a failing step shows the full error text
            // underneath it, and a card error can be long enough to push the
            // later checks below the fold of a fixed-height panel.
            styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false
        )
        window.title = "Self-Test (Real Hardware)"
        window.center()
        super.init(window: window)
        window.isReleasedWhenClosed = false
        buildContent()
        render()
    }

    required init?(coder: NSCoder) { fatalError() }

    private func buildContent() {
        // The CLI reads $IMMUROK_PIV_PIN before prompting; honour the same
        // variable so Penn's Keychain pattern works when the GUI is launched
        // from a shell. Launched from Finder there is no environment to
        // inherit, and the field is simply empty.
        pinField.stringValue = ProcessInfo.processInfo.environment["IMMUROK_PIV_PIN"] ?? ""
        pinField.placeholderString = "PIV PIN"

        runButton.title = "Run Self-Test"
        runButton.bezelStyle = .rounded
        runButton.target = self
        runButton.action = #selector(run)
        runButton.keyEquivalent = "\r"

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        spinner.translatesAutoresizingMaskIntoConstraints = false
        spinner.widthAnchor.constraint(equalToConstant: 16).isActive = true

        bannerLabel.font = .systemFont(ofSize: 12, weight: .medium)
        bannerLabel.stringValue = "Signs on the real card — expect three touches if the slot's "
            + "touch policy is `always`."
        bannerLabel.textColor = .secondaryLabelColor

        let controls = NSStackView(views: [spinner, runButton])
        controls.orientation = .horizontal
        controls.spacing = 8

        stepLabels = SelfTestWindowController.template.map { _ in
            let label = NSTextField(wrappingLabelWithString: "")
            label.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
            label.translatesAutoresizingMaskIntoConstraints = false
            label.widthAnchor.constraint(equalToConstant: 580).isActive = true
            return label
        }

        let checks = NSStackView(views: stepLabels)
        checks.orientation = .vertical
        checks.alignment = .leading
        checks.spacing = 6

        let separator = NSBox()
        separator.boxType = .separator
        separator.translatesAutoresizingMaskIntoConstraints = false
        separator.widthAnchor.constraint(equalToConstant: 580).isActive = true

        let stack = NSStackView(views: [
            NSStackView.formRow("PIV slot:", slotPopUp),
            NSStackView.formRow("PIV PIN:", pinField),
            controls,
            separator,
            checks,
            bannerLabel,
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
            pinField.widthAnchor.constraint(equalToConstant: 200),
            bannerLabel.widthAnchor.constraint(equalToConstant: 580),
        ])
        window?.contentView = content
    }

    // MARK: Rendering

    private func render() {
        for (index, step) in steps.enumerated() where index < stepLabels.count {
            let label = stepLabels[index]
            var text = "\(step.state.glyph)  \(step.label)"
            if let detail = step.detail { text += "\n     \(detail)" }
            label.stringValue = text
            label.textColor = step.state.color
        }
    }

    private func setBanner(_ text: String, _ color: NSColor) {
        bannerLabel.stringValue = text
        bannerLabel.textColor = color
    }

    private func ui(_ block: @escaping () -> Void) {
        DispatchQueue.main.async(execute: block)
    }

    // MARK: Run

    @objc private func run() {
        guard !running else { return }
        let pin = pinField.stringValue
        guard !pin.isEmpty else {
            setBanner("Enter the PIV PIN first — signing needs it.", .systemRed)
            return
        }
        let slot = pivSlot(from: slotPopUp)

        running = true
        steps = SelfTestWindowController.template
        render()
        runButton.isEnabled = false
        spinner.startAnimation(nil)
        setBanner("Running — expect three touches.", .labelColor)

        // Detached: the sign calls block for a human finger, and PIVSigner's
        // pinProvider is a synchronous closure. Capturing the PIN up front and
        // handing back a constant keeps that closure from ever needing to hop
        // to the main thread for a prompt — which, if this ran on main, would
        // deadlock.
        Task.detached { [weak self] in
            guard let self else { return }
            await self.execute(slot: slot, pin: pin)
        }
    }

    private func execute(slot: UInt8, pin: String) async {
        var allPassed = true

        func mark(_ index: Int, _ state: Step.State, _ detail: String? = nil) {
            if state == .failed { allPassed = false }
            ui {
                self.steps[index].state = state
                self.steps[index].detail = detail
                self.render()
            }
        }
        func check(_ index: Int, _ ok: Bool, _ detail: String? = nil) {
            mark(index, ok ? .passed : .failed, detail)
        }
        /// Shows the touch prompt around a call that blocks on the metal contact.
        func touching<T>(_ body: () async throws -> T) async rethrows -> T {
            ui { self.setBanner("Touch your YubiKey now — the LED is blinking.", .systemOrange) }
            defer { ui { self.setBanner("Running — expect three touches.", .labelColor) } }
            return try await body()
        }

        do {
            let signer = PIVSigner(keyId: "selftest-piv", slot: slot, pinProvider: { pin })

            // 0. Hardware reachable, and the slot has a usable P-256 key.
            mark(0, .running)
            let publicKey = try await signer.publicKey()
            let host = ConfirmationHost(ttl: 30)
            try host.enroll(keyId: signer.keyId, publicKey: publicKey)
            check(0, true, "slot \(slotLabel(slot)) · \(Hex.abbreviated(publicKey)) · fp \(Hex.fingerprint(publicKey))")

            // 1. Happy path — the assertion the card produces approves its action.
            mark(1, .running)
            let challenge = try host.issueChallenge(keyId: signer.keyId, action: "unlock-screen")
            let signature = try await touching { try await signer.sign(message: challenge.message) }
            check(
                1,
                host.verify(challengeId: challenge.id, signature: signature) == .approved(action: "unlock-screen"),
                "touch 1 of 3 · DER signature \(signature.count) bytes"
            )

            // 2. Replay — the same, genuinely valid, signature a second time.
            mark(2, .running)
            check(2, host.verify(challengeId: challenge.id, signature: signature) == .rejected(.unknownChallenge))

            // 3/4. Cross-action binding: the property the whole design exists for.
            mark(3, .running)
            let challengeA = try host.issueChallenge(keyId: signer.keyId, action: "open-vault")
            let challengeB = try host.issueChallenge(keyId: signer.keyId, action: "wipe-disk")
            let signatureA = try await touching { try await signer.sign(message: challengeA.message) }
            check(
                3,
                host.verify(challengeId: challengeB.id, signature: signatureA) == .rejected(.invalidSignature),
                "touch 2 of 3 · signed for open-vault, presented for wipe-disk"
            )
            mark(4, .running)
            check(4, host.verify(challengeId: challengeA.id, signature: signatureA).isApproved)

            // 5. An unenrolled key's assertion, over the correct message.
            mark(5, .running)
            let stranger = SoftwareSigner(keyId: "stranger")
            let challengeW = try host.issueChallenge(keyId: signer.keyId, action: "unlock-screen")
            let strangerSignature = try await stranger.sign(message: challengeW.message)
            check(5, host.verify(challengeId: challengeW.id, signature: strangerSignature) == .rejected(.invalidSignature))

            // 6. Signature bytes that are not a signature at all.
            mark(6, .running)
            check(
                6,
                host.verify(challengeId: challengeW.id, signature: Data([0xDE, 0xAD, 0xBE, 0xEF]))
                    == .rejected(.malformedSignature)
            )

            // 7. Real expiry — a short-TTL host and an actual wait, not a
            //    simulated clock, because a mocked one would not prove the
            //    check is wired to wall time at all.
            //
            //    On hardware the touch itself usually outlasts the 1.5 s TTL,
            //    so the challenge is often already stale before the signature
            //    comes back. That still tests exactly the property claimed —
            //    a cryptographically valid assertion refused because its
            //    window has closed — so the elapsed time is measured and
            //    reported rather than asserted, instead of printing a fixed
            //    "waited 2 s" that would be untrue on a slow touch.
            mark(7, .running)
            let quickHost = ConfirmationHost(ttl: 1.5)
            try quickHost.enroll(keyId: signer.keyId, publicKey: publicKey)
            let issuedAt = Date()
            let expiring = try quickHost.issueChallenge(keyId: signer.keyId, action: "unlock-screen")
            let expiringSignature = try await touching { try await signer.sign(message: expiring.message) }
            mark(7, .running, "touch 3 of 3 · waiting for the challenge to genuinely expire…")
            try await Task.sleep(nanoseconds: 2_000_000_000)
            let elapsed = -issuedAt.timeIntervalSinceNow
            check(
                7,
                quickHost.verify(challengeId: expiring.id, signature: expiringSignature) == .rejected(.expired),
                String(format: "valid signature, %.1f s old against a 1.5 s TTL", elapsed)
            )
        } catch {
            ui {
                if let index = self.steps.firstIndex(where: { $0.state == .running }) {
                    self.steps[index].state = .failed
                    self.steps[index].detail = describe(error)
                    self.render()
                }
                self.finish(passed: false, abort: describe(error))
            }
            return
        }

        ui { self.finish(passed: allPassed, abort: nil) }
    }

    private func finish(passed: Bool, abort: String?) {
        running = false
        runButton.isEnabled = true
        spinner.stopAnimation(nil)
        if let abort {
            setBanner("Aborted — \(abort)", .systemRed)
        } else if passed {
            setBanner("ALL CHECKS PASSED — the challenge contract holds on real hardware.", .systemGreen)
        } else {
            setBanner("SOME CHECKS FAILED — see the ✗ rows above.", .systemRed)
        }
    }
}
