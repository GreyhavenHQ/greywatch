import XCTest

final class CAEnvPlanTests: XCTestCase {
    private let ours = "/Users/u/.greywatch/ca-bundle.pem"

    func testOnSetsAnUnsetVariableAndOurOwnValue() {
        XCTAssertEqual(CAEnvPlan.whenOn(current: "", ours: ours), .set)
        XCTAssertEqual(CAEnvPlan.whenOn(current: ours, ours: ours), .set)
    }

    func testOnNeverSetsOverAnotherValue() {
        XCTAssertEqual(CAEnvPlan.whenOn(current: "/etc/ssl/company.pem", ours: ours), .keep)
        // Another file with the same name, or our path with other letter case, is not ours.
        XCTAssertEqual(CAEnvPlan.whenOn(current: "/tmp/ca-bundle.pem", ours: ours), .keep)
        XCTAssertEqual(CAEnvPlan.whenOn(current: ours.uppercased(), ours: ours), .keep)
    }

    func testOffUnsetsOnlyOurValue() {
        XCTAssertTrue(CAEnvPlan.unsetWhenOff(current: ours, ours: ours))
        XCTAssertFalse(CAEnvPlan.unsetWhenOff(current: "", ours: ours))
        XCTAssertFalse(CAEnvPlan.unsetWhenOff(current: "/etc/ssl/company.pem", ours: ours))
        XCTAssertFalse(CAEnvPlan.unsetWhenOff(current: ours + " ", ours: ours))
        XCTAssertFalse(CAEnvPlan.unsetWhenOff(current: "", ours: ""))
    }
}
