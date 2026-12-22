import Security
import XCTest

final class TrustedRootsTests: XCTestCase {
    private let ssl = SecPolicyCreateSSL(true, nil)
    private let basic = SecPolicyCreateBasicX509()
    private func result(_ r: SecTrustSettingsResult) -> NSNumber { NSNumber(value: r.rawValue) }
    private let policy = kSecTrustSettingsPolicy as String
    private let res = kSecTrustSettingsResult as String

    func testEmptySettingsTrust() {
        XCTAssertTrue(TrustedRoots.trustsForTLS([]))
    }

    func testResultDefaultsToTrustRoot() {
        // As the MITM CA's own settings: a policy and no result.
        XCTAssertTrue(TrustedRoots.trustsForTLS([[policy: basic], [policy: ssl]]))
        XCTAssertTrue(TrustedRoots.trustsForTLS([[res: result(.trustAsRoot)]]))
    }

    func testOtherPolicyOnlyIsNotTLSTrust() {
        // A Wi-Fi (EAP) or code-signing trust is not a root for TLS.
        XCTAssertFalse(TrustedRoots.trustsForTLS([[policy: basic, res: result(.trustRoot)]]))
        XCTAssertFalse(TrustedRoots.trustsForTLS([[policy: SecPolicyCreateRevocation(kSecRevocationOCSPMethod)!]]))
    }

    func testConstrainedTrustIsNotATrustForEveryHost() {
        let host = kSecTrustSettingsPolicyString as String
        XCTAssertFalse(TrustedRoots.trustsForTLS([[policy: ssl, host: "one.example", res: result(.trustRoot)]]))
        XCTAssertFalse(TrustedRoots.trustsForTLS([[kSecTrustSettingsAllowedError as String: NSNumber(value: -2147409654)]]))
    }

    func testDeny() {
        XCTAssertFalse(TrustedRoots.trustsForTLS([[res: result(.deny)]]))
        XCTAssertFalse(TrustedRoots.trustsForTLS([[policy: ssl, res: result(.trustRoot)], [policy: ssl, res: result(.deny)]]))
        // A deny for another policy does not stop a trust for TLS.
        XCTAssertTrue(TrustedRoots.trustsForTLS([[policy: basic, res: result(.deny)], [policy: ssl]]))
        XCTAssertFalse(TrustedRoots.trustsForTLS([[res: result(.unspecified)]]))
    }

    func testBundleHasTheSystemRoots() {
        let pem = TrustedRoots.pem(without: "Greywatch MITM CA")
        XCTAssertGreaterThan(pem.components(separatedBy: "-----BEGIN CERTIFICATE-----").count, 50)
    }
}
