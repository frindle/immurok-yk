import Foundation

// Minimal test harness. This project deliberately does not depend on XCTest
// or Swift Testing: on a Command Line Tools-only Mac (no Xcode) XCTest is
// absent and the CLT's bundled Testing.framework is broken at runtime
// (its install-name rpaths miss lib_TestingInterop.dylib, and SwiftPM's
// discovery finds zero tests even when linked by hand). `swift run
// immurok-tests` runs everywhere a Swift toolchain exists and exits
// nonzero on any failure, which is all CI needs.

final class Harness {
    static let shared = Harness()
    var passed = 0
    var failed = 0
    var failureMessages: [String] = []

    func pass() { passed += 1 }
    func fail(_ message: String) {
        failed += 1
        failureMessages.append(message)
        print("    FAILED: \(message)")
    }
}

func expect(
    _ condition: @autoclosure () throws -> Bool,
    fileID: String = #fileID, line: UInt = #line
) {
    do {
        if try condition() {
            Harness.shared.pass()
        } else {
            Harness.shared.fail("expectation false at \(fileID):\(line)")
        }
    } catch {
        Harness.shared.fail("expectation threw \(error) at \(fileID):\(line)")
    }
}

func expectThrows(
    fileID: String = #fileID, line: UInt = #line,
    _ body: () throws -> Void
) {
    do {
        try body()
        Harness.shared.fail("expected an error, none thrown at \(fileID):\(line)")
    } catch {
        Harness.shared.pass()
    }
}

func expectError<E: Error & Equatable>(
    _ expected: E,
    fileID: String = #fileID, line: UInt = #line,
    _ body: () throws -> Void
) {
    do {
        try body()
        Harness.shared.fail("expected \(expected), nothing thrown at \(fileID):\(line)")
    } catch let error as E where error == expected {
        Harness.shared.pass()
    } catch {
        Harness.shared.fail("expected \(expected), got \(error) at \(fileID):\(line)")
    }
}

func runTest(_ name: String, _ body: () async throws -> Void) async {
    let failedBefore = Harness.shared.failed
    do {
        try await body()
    } catch {
        Harness.shared.fail("threw \(error)")
    }
    let ok = Harness.shared.failed == failedBefore
    print("  \(ok ? "PASS" : "FAIL") \(name)")
}

func summarize() {
    let h = Harness.shared
    print("")
    print("\(h.passed) expectation(s) passed, \(h.failed) failed")
    if h.failed > 0 {
        print("FAILURES:")
        for m in h.failureMessages { print("  - \(m)") }
        exit(1)
    }
    print("ALL TESTS PASSED")
    exit(0)
}
