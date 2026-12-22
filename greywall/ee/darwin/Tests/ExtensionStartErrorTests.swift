import XCTest

// ExtensionStartError.swift is compiled directly into this bundle (see
// project.yml). Only the "extension not registered yet" error is retried;
// every other start error must fail at once.
final class ExtensionStartErrorTests: XCTestCase {
    private func ns(_ domain: String, _ code: Int, under: [String: Any] = [:]) -> NSError {
        NSError(domain: domain, code: code, userInfo: under)
    }

    func testDirectNotRegistered() {
        XCTAssertTrue(ExtensionStartError.isNotRegistered(ns("NEAgentErrorDomain", 2)))
    }

    /// What the app gets when the tunnel starts while the extension is being
    /// replaced (device log, 2026-12-15).
    func testPluginDisabledIsNotRegistered() {
        XCTAssertTrue(ExtensionStartError.isNotRegistered(ns("NEVPNConnectionErrorDomain", 14)))
        XCTAssertTrue(ExtensionStartError.isNotRegistered(ns("X", 1, under: [NSUnderlyingErrorKey: ns("NEVPNConnectionErrorDomain", 14)])))
    }

    func testWrappedNotRegistered() {
        let inner = ns("NEAgentErrorDomain", 2)
        XCTAssertTrue(ExtensionStartError.isNotRegistered(ns("NEVPNConnectionErrorDomain", 13, under: [NSUnderlyingErrorKey: inner])))
        XCTAssertTrue(ExtensionStartError.isNotRegistered(ns("NEVPNConnectionErrorDomain", 13, under: [NSMultipleUnderlyingErrorsKey: [ns("X", 1), inner]])))
    }

    func testOtherErrorsAreNotRetried() {
        XCTAssertFalse(ExtensionStartError.isNotRegistered(ns("NEAgentErrorDomain", 1)))
        XCTAssertFalse(ExtensionStartError.isNotRegistered(ns("NEVPNErrorDomain", 2)))
        XCTAssertFalse(ExtensionStartError.isNotRegistered(ns("NEVPNErrorDomain", 14)))
        XCTAssertFalse(ExtensionStartError.isNotRegistered(ns("NEVPNConnectionErrorDomain", 12)))
        XCTAssertFalse(ExtensionStartError.isNotRegistered(ns("NEVPNConnectionErrorDomain", 13, under: [NSUnderlyingErrorKey: ns("NSPOSIXErrorDomain", 2)])))
    }

    func testDescribeLeadsWithDomainAndCode() {
        XCTAssertTrue(ExtensionStartError.describe(ns("NEAgentErrorDomain", 2)).hasPrefix("NEAgentErrorDomain 2: "))
    }
}
