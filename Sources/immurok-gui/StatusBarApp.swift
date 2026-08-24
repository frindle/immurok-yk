import AppKit
import CryptoTokenKit
import ImmurokKit

/// Menu-bar controller. Same shape as Clamshell's AppDelegate: one long-lived
/// `NSMenu` that `rebuildMenu()` tears down and repopulates, re-run on every
/// open via `NSMenuDelegate.menuNeedsUpdate` so enrolled keys, the store path
/// and the entitlement warning are never stale.
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private let menu = NSMenu()

    private var enrollWC: EnrollWindowController?
    private var selfTestWC: SelfTestWindowController?
    private var pivInfoWC: PIVInfoWindowController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem.button?.image = NSImage(
            systemSymbolName: "key.horizontal.fill",
            accessibilityDescription: "immurok-yk"
        )
        rebuildMenu()
    }

    // MARK: Menu

    /// True when CryptoTokenKit will not hand out a slot manager — i.e. this
    /// binary is missing com.apple.security.smartcard, so *every* card
    /// operation is going to fail no matter what hardware is plugged in.
    /// Cheap enough to re-check on each menu open, and it can genuinely
    /// change between opens (re-sign the binary and relaunch).
    private var isEntitledForSmartCard: Bool {
        TKSmartCardSlotManager.default != nil
    }

    private func rebuildMenu() {
        menu.removeAllItems()

        let header = NSMenuItem(title: "immurok-yk", action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)
        menu.addItem(.separator())

        addEnrolledKeysSection()
        menu.addItem(.separator())

        // Penn's wording: plain "Enroll new key", not "…from YubiKey".
        menu.addItem(withTitle: "Enroll new key", action: #selector(openEnroll), keyEquivalent: "e")
            .target = self
        menu.addItem(withTitle: "Run self-test (real hardware)…", action: #selector(openSelfTest), keyEquivalent: "t")
            .target = self
        menu.addItem(withTitle: "Show PIV info", action: #selector(openPIVInfo), keyEquivalent: "i")
            .target = self

        menu.addItem(.separator())
        addPreferencesSection()

        if !isEntitledForSmartCard {
            menu.addItem(.separator())
            let warn = NSMenuItem(
                title: "⚠ Not entitled for smart cards — no key can be seen",
                action: #selector(copySigningCommand), keyEquivalent: ""
            )
            warn.target = self
            menu.addItem(warn)
            let hint = NSMenuItem(
                title: "   (click to copy the sign-smartcard.sh command)",
                action: nil, keyEquivalent: ""
            )
            hint.isEnabled = false
            menu.addItem(hint)
        }

        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit immurok-yk", action: #selector(quit), keyEquivalent: "q")
            .target = self

        menu.delegate = self
        statusItem.menu = menu
    }

    /// Requirement 1: what is actually in the persisted snapshot, re-read on
    /// every open (the CLI may have enrolled or unenrolled behind our back).
    private func addEnrolledKeysSection() {
        let (keys, error) = HostStore.enrolled()

        let title = NSMenuItem(title: "Enrolled Keys", action: nil, keyEquivalent: "")
        title.isEnabled = false
        menu.addItem(title)

        if let error {
            let item = NSMenuItem(title: "   ⚠ \(error)", action: nil, keyEquivalent: "")
            item.isEnabled = false
            menu.addItem(item)
            return
        }
        guard !keys.isEmpty else {
            let empty = NSMenuItem(title: "   No keys enrolled", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            menu.addItem(empty)
            return
        }
        for key in keys {
            let item = NSMenuItem(
                title: "   \(key.keyId) — \(Hex.abbreviated(key.publicKey))",
                action: nil, keyEquivalent: ""
            )
            item.isEnabled = false
            item.toolTip = "X9.63 public key: \(Hex.string(key.publicKey))\n"
                + "SHA-256 fingerprint: \(Hex.fingerprint(key.publicKey))"
            menu.addItem(item)
        }
    }

    /// Requirement 5: store directory override, defaulting to the CLI's
    /// ~/.immurok-yk.
    private func addPreferencesSection() {
        let prefs = NSMenu()

        let path = NSMenuItem(
            title: "Store: \(HostStore.displayPath)\(HostStore.isUsingDefaultDirectory ? " (default)" : "")",
            action: nil, keyEquivalent: ""
        )
        path.isEnabled = false
        path.toolTip = HostStore.hostStateURL.path
        prefs.addItem(path)
        prefs.addItem(.separator())

        prefs.addItem(withTitle: "Change Store Directory…", action: #selector(changeStoreDirectory), keyEquivalent: "")
            .target = self
        let reset = NSMenuItem(
            title: "Reset to Default (~/.immurok-yk)",
            action: #selector(resetStoreDirectory), keyEquivalent: ""
        )
        reset.target = self
        reset.isEnabled = !HostStore.isUsingDefaultDirectory
        prefs.addItem(reset)
        prefs.addItem(.separator())
        prefs.addItem(withTitle: "Open Store Folder", action: #selector(openStoreFolder), keyEquivalent: "")
            .target = self

        let item = NSMenuItem(title: "Preferences", action: nil, keyEquivalent: "")
        menu.addItem(item)
        menu.setSubmenu(prefs, for: item)
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        // Re-read the store and re-check the entitlement on every open.
        rebuildMenu()
    }

    // MARK: Actions

    @objc private func openEnroll() {
        if enrollWC == nil {
            enrollWC = EnrollWindowController(onChange: { [weak self] in self?.rebuildMenu() })
        }
        present(enrollWC)
    }

    @objc private func openSelfTest() {
        if selfTestWC == nil { selfTestWC = SelfTestWindowController() }
        present(selfTestWC)
    }

    @objc private func openPIVInfo() {
        if pivInfoWC == nil { pivInfoWC = PIVInfoWindowController() }
        present(pivInfoWC)
    }

    private func present(_ controller: NSWindowController?) {
        activateApp()
        controller?.showWindow(nil)
        controller?.window?.makeKeyAndOrderFront(nil)
    }

    @objc private func changeStoreDirectory() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true
        panel.prompt = "Use This Folder"
        panel.message = "Choose where host.json (enrolled keys + pending challenges) lives."
        panel.directoryURL = HostStore.directory
        activateApp()
        guard panel.runModal() == .OK, let url = panel.url else { return }
        HostStore.directory = url
        rebuildMenu()
    }

    @objc private func resetStoreDirectory() {
        HostStore.resetDirectory()
        rebuildMenu()
    }

    @objc private func openStoreFolder() {
        let directory = HostStore.directory
        // Nothing has been enrolled yet on a fresh install, so the directory
        // may legitimately not exist — create it rather than silently doing
        // nothing when the user asks to see it.
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        NSWorkspace.shared.open(directory)
    }

    @objc private func copySigningCommand() {
        let command = "./scripts/sign-smartcard.sh .build/debug/immurok-gui"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(command, forType: .string)

        let alert = NSAlert()
        alert.messageText = "Smart-card entitlement missing"
        alert.informativeText = """
            TKSmartCardSlotManager is unavailable, so no YubiKey can be \
            detected by this build regardless of what is plugged in.

            Ad-hoc sign the binary with com.apple.security.smartcard and \
            relaunch it (copied to the clipboard):

                \(command)

            Note that `swift run` re-links and drops the signature — launch \
            .build/debug/immurok-gui directly, or use scripts/run-gui.sh.
            """
        alert.addButton(withTitle: "OK")
        activateApp()
        alert.runModal()
    }

    @objc private func quit() {
        NSApp.terminate(nil)
    }
}
