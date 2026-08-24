import AppKit

// immurok-gui — menu-bar front end for the immurok-yk confirmation flow.
//
// Plain AppKit: NSStatusItem + NSMenu rebuilt on every open, hand-laid
// NSStackView panels for anything that needs more than a menu item. No
// SwiftUI, no xib — deliberately the same shape as the sibling Clamshell
// menu-bar app so the two feel like one family.
//
// Everything here drives ImmurokKit directly (ConfirmationHost, PIVCard,
// PIVSigner); nothing shells out to the `immurok` CLI binary. The store
// layout is shared with the CLI (~/.immurok-yk/host.json by default), so a
// key enrolled in either front end is visible to the other.
//
// Seeing a real card requires the com.apple.security.smartcard entitlement:
// TKSmartCardSlotManager.default is nil without it. `swift run` re-links and
// drops the ad-hoc signature, so build, sign, then launch the binary from
// .build/debug directly — scripts/run-gui.sh does all three.

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
// Menu-bar only: no Dock icon, no main window.
app.setActivationPolicy(.accessory)
app.run()
