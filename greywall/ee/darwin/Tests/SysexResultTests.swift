import SystemExtensions
import XCTest

// SysexResult.swift is compiled directly into this bundle (see project.yml), so
// sysexSetupError / SetupError are in-module.
final class SysexResultTests: XCTestCase {
    private func osErr(_ code: OSSystemExtensionError.Code) -> Result<Void, Error> {
        .failure(OSSystemExtensionError(code))
    }

    func testSuccessIsNil() {
        XCTAssertNil(sysexSetupError(.success(()), remove: false))
    }

    // A superseded or canceled activation means the user dismissed the flow.
    func testSupersededIsPermissionDenied() {
        XCTAssertEqual(sysexSetupError(osErr(.requestSuperseded), remove: false), .permissionDenied)
    }

    func testCanceledIsPermissionDenied() {
        XCTAssertEqual(sysexSetupError(osErr(.requestCanceled), remove: false), .permissionDenied)
    }

    // A missing extension is success only for a deactivate (uninstall); an
    // activate that can't find it is a real failure.
    func testExtensionNotFoundDependsOnRemove() {
        XCTAssertNil(sysexSetupError(osErr(.extensionNotFound), remove: true))
        XCTAssertEqual(sysexSetupError(osErr(.extensionNotFound), remove: false), .generic)
    }

    func testUnknownErrorIsGeneric() {
        struct Other: Error {}
        XCTAssertEqual(sysexSetupError(.failure(Other()), remove: false), .generic)
        XCTAssertEqual(sysexSetupError(osErr(.unknownExtensionCategory), remove: false), .generic)
    }

    // The uninstall removes two extensions, one after the other.
    func testRunStepsWaitsForEachStep() {
        var ran: [String] = []
        var finishFirst: ((SetupError?) -> Void)?
        var results: [SetupError?] = []
        runSteps([
            { ran.append("ne"); finishFirst = $0 },
            { ran.append("esf"); $0(nil) },
        ]) { results.append($0) }
        XCTAssertEqual(ran, ["ne"])
        finishFirst?(nil)
        XCTAssertEqual(ran, ["ne", "esf"])
        XCTAssertEqual(results, [nil])
    }

    // After a refused removal it must not ask for the next one.
    func testRunStepsStopsAtTheFirstError() {
        var ran: [String] = []
        var results: [SetupError?] = []
        runSteps([
            { ran.append("ne"); $0(.permissionDenied) },
            { ran.append("esf"); $0(nil) },
        ]) { results.append($0) }
        XCTAssertEqual(ran, ["ne"])
        XCTAssertEqual(results, [.permissionDenied])
    }

    // An unanswered prompt ends the step; a late answer does not report twice.
    func testTimeLimitedStep() {
        var late: ((SetupError?) -> Void)?
        var results: [SetupError?] = []
        let timedOut = expectation(description: "time limit")
        timeLimited(0.05) { late = $0 } ({ results.append($0); timedOut.fulfill() })
        wait(for: [timedOut], timeout: 5)
        late?(nil)
        XCTAssertEqual(results, [.timeout])

        var fast: [SetupError?] = []
        timeLimited(0.05) { $0(nil) } ({ fast.append($0) })
        let after = expectation(description: "after the limit")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { after.fulfill() }
        wait(for: [after], timeout: 5)
        XCTAssertEqual(fast, [nil])
    }
}
