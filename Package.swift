// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "immurok-yk",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "ImmurokKit", targets: ["ImmurokKit"]),
        .executable(name: "immurok", targets: ["immurok"]),
        .executable(name: "immurok-tests", targets: ["immurok-tests"]),
    ],
    targets: [
        .target(name: "ImmurokKit"),
        .executableTarget(name: "immurok", dependencies: ["ImmurokKit"]),
        // Framework-free test runner (see Sources/immurok-tests/Harness.swift
        // for why this is not an XCTest/Swift Testing target).
        .executableTarget(name: "immurok-tests", dependencies: ["ImmurokKit"]),
    ],
    swiftLanguageModes: [.v5]
)
