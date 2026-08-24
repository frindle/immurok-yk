// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "immurok-yk",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "ImmurokKit", targets: ["ImmurokKit"]),
        .executable(name: "immurok", targets: ["immurok"]),
        .executable(name: "immurok-gui", targets: ["immurok-gui"]),
        .executable(name: "immurok-tests", targets: ["immurok-tests"]),
    ],
    targets: [
        .target(name: "ImmurokKit"),
        .executableTarget(name: "immurok", dependencies: ["ImmurokKit"]),
        // AppKit menu-bar front end. Calls the same ImmurokKit APIs the CLI
        // does (no shelling out to the `immurok` binary) and shares its store
        // layout, so enrollments made either way are visible to both. Like the
        // CLI it needs the com.apple.security.smartcard entitlement before it
        // can see a card — see scripts/run-gui.sh.
        .executableTarget(name: "immurok-gui", dependencies: ["ImmurokKit"]),
        // Framework-free test runner (see Sources/immurok-tests/Harness.swift
        // for why this is not an XCTest/Swift Testing target).
        .executableTarget(name: "immurok-tests", dependencies: ["ImmurokKit"]),
    ],
    swiftLanguageModes: [.v5]
)
