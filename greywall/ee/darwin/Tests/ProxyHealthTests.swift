import XCTest

// ProxyHealth.swift is compiled directly into this bundle (see project.yml).
// It decides when a proxy that is "connected" but takes no flows is started
// again.
final class ProxyHealthTests: XCTestCase {
    private func ns(_ domain: String, _ code: Int, under: [String: Any] = [:]) -> NSError {
        NSError(domain: domain, code: code, userInfo: under)
    }

    // MARK: watch

    private let t0 = Date(timeIntervalSince1970: 1_000_000)
    private func at(_ seconds: TimeInterval) -> Date { t0.addingTimeInterval(seconds) }

    /// A watch whose first probe got its answer at t0.
    private func armedWatch() -> ProxyWatch {
        var w = ProxyWatch()
        XCTAssertTrue(w.check(flows: 0, now: t0)) // a new start probes at once
        XCTAssertEqual(w.probeResult(.answered, now: t0), .none)
        return w
    }

    /// Misses until one more restarts the proxy.
    private func missUntilLast(_ w: inout ProxyWatch, from start: TimeInterval) {
        for i in 1..<ProxyProbe.failuresToRestart {
            XCTAssertEqual(w.probeResult(.noAnswer, now: at(start + Double(i) * ProxyProbe.timeout)), .probeAgain)
        }
    }

    /// If no probe ever got an answer but the proxy takes flows, the probes
    /// prove nothing: a proxy that works must not restart.
    func testNeverAnsweredWithFlowsNeverRestarts() {
        var w = ProxyWatch()
        for i in 0..<200 {
            _ = w.check(flows: UInt64(i), now: at(Double(i)))
            XCTAssertEqual(w.probeResult(.noAnswer, now: at(Double(i))), .none)
        }
        XCTAssertEqual(w.failures, 0)
    }

    /// An extension older than the count (no `flows`) does not answer the
    /// probe either: never a restart.
    func testNeverAnsweredWithoutCountNeverRestarts() {
        var w = ProxyWatch()
        for i in 0..<200 {
            _ = w.check(flows: nil, now: at(Double(i)))
            XCTAssertEqual(w.probeResult(.noAnswer, now: at(Double(i))), .none)
        }
    }

    /// The app started again over a proxy that takes no flows: the count is
    /// there but never goes up, and no probe gets an answer. After
    /// `deadFromStart` the proxy restarts.
    func testStoppedFromTheStartRestarts() {
        var w = ProxyWatch()
        var t: TimeInterval = 0
        var action = ProxyWatch.Action.none
        while t + ProxyProbe.timeout < ProxyProbe.deadFromStart, action == .none {
            _ = w.check(flows: 12, now: at(t)) // the same count each time
            action = w.probeResult(.noAnswer, now: at(t + ProxyProbe.timeout))
            t += ProxyProbe.interval + ProxyProbe.timeout
        }
        XCTAssertEqual(action, .none, "restart before \(ProxyProbe.deadFromStart) s")
        _ = w.check(flows: 12, now: at(ProxyProbe.deadFromStart))
        XCTAssertEqual(w.probeResult(.noAnswer, now: at(ProxyProbe.deadFromStart)), .restart)
    }

    /// One flow in that time is proof that the proxy is not stopped.
    func testOneFlowPreventsTheStartRestart() {
        var w = ProxyWatch()
        _ = w.check(flows: 12, now: t0)
        _ = w.check(flows: 13, now: at(3))
        for i in 0..<20 {
            XCTAssertEqual(w.probeResult(.noAnswer, now: at(Double(i) * 7)), .none)
        }
    }

    /// Probes that never get an answer go on at the long interval.
    func testUnprovenProbesGoQuiet() {
        var w = ProxyWatch()
        var t: TimeInterval = 0
        for i in 0..<ProxyProbe.quietAfter {
            XCTAssertTrue(w.check(flows: UInt64(i), now: at(t)), "probe \(i)")
            XCTAssertEqual(w.probeResult(.noAnswer, now: at(t)), .none)
            t += ProxyProbe.interval
        }
        XCTAssertFalse(w.check(flows: 99, now: at(t)))
        XCTAssertFalse(w.check(flows: 100, now: at(t - ProxyProbe.interval + ProxyProbe.quietInterval - 1)))
        XCTAssertTrue(w.check(flows: 101, now: at(t - ProxyProbe.interval + ProxyProbe.quietInterval)))
    }

    func testResetNeedsANewAnswer() {
        var w = armedWatch()
        w.reset()
        XCTAssertTrue(w.check(flows: 5, now: at(1))) // probes at once again
        XCTAssertEqual(w.probeResult(.noAnswer, now: at(3)), .none)
        XCTAssertFalse(w.armed)
    }

    /// Each miss asks for the next probe at once; the last one restarts.
    func testMissesInSequenceRestart() {
        var w = armedWatch()
        missUntilLast(&w, from: 10)
        XCTAssertEqual(w.probeResult(.noAnswer, now: at(20)), .restart)
        XCTAssertFalse(w.armed) // a new count for the restarted proxy
        XCTAssertEqual(w.failures, 0)
    }

    func testAnAnswerClearsTheMisses() {
        var w = armedWatch()
        missUntilLast(&w, from: 10)
        XCTAssertEqual(w.probeResult(.answered, now: at(20)), .none)
        XCTAssertEqual(w.failures, 0)
        XCTAssertEqual(w.probeResult(.noAnswer, now: at(30)), .probeAgain) // counts from one again
    }

    /// No network path says nothing about the extension: it neither counts
    /// as a miss nor clears one.
    func testInconclusiveKeepsTheCount() {
        var w = armedWatch()
        missUntilLast(&w, from: 10)
        XCTAssertEqual(w.probeResult(.inconclusive, now: at(20)), .none)
        XCTAssertEqual(w.failures, ProxyProbe.failuresToRestart - 1)
        XCTAssertTrue(w.check(flows: 0, now: at(21))) // a miss is open: probe, no wait
        XCTAssertEqual(w.probeResult(.noAnswer, now: at(23)), .restart)
    }

    /// A network that is down for a long time (only "no path") never restarts.
    func testOnlyInconclusiveNeverRestarts() {
        var w = armedWatch()
        for i in 0..<500 {
            _ = w.check(flows: 0, now: at(Double(i) * 5))
            XCTAssertEqual(w.probeResult(.inconclusive, now: at(Double(i) * 5)), .none)
        }
    }

    /// A flow count that goes up is proof of life: no probe is sent.
    func testNewFlowsNeedNoProbe() {
        var w = armedWatch()
        for i in 1...50 {
            XCTAssertFalse(w.check(flows: UInt64(i), now: at(Double(i) * 3)))
        }
    }

    /// New flows after one miss clear it (the extension was only slow).
    func testNewFlowsClearAMiss() {
        var w = armedWatch()
        _ = w.check(flows: 3, now: at(6))
        XCTAssertEqual(w.probeResult(.noAnswer, now: at(10)), .probeAgain)
        XCTAssertFalse(w.check(flows: 4, now: at(11)))
        XCTAssertEqual(w.failures, 0)
    }

    /// The fault: the count stops. The app probes, but not more often than
    /// the interval while the probes get answers (an idle machine).
    func testCountThatStopsIsProbedAtTheInterval() {
        var w = armedWatch()
        XCTAssertFalse(w.check(flows: 7, now: at(3)))  // went up from 0
        XCTAssertFalse(w.check(flows: 7, now: at(4)))  // no proof, but probed 4 s ago
        XCTAssertTrue(w.check(flows: 7, now: at(ProxyProbe.interval)))
        XCTAssertEqual(w.probeResult(.answered, now: at(5)), .none)
        XCTAssertFalse(w.check(flows: 7, now: at(8)))
        XCTAssertTrue(w.check(flows: 7, now: at(5 + ProxyProbe.interval)))
    }

    /// A status reply that did not come (nil) is no proof.
    func testMissingReplyIsNoProof() {
        var w = armedWatch()
        XCTAssertFalse(w.check(flows: 9, now: at(3)))
        XCTAssertTrue(w.check(flows: nil, now: at(6)))
    }

    /// An extension older than the count (always nil) is probed at the interval.
    func testNoCountMeansProbes() {
        var w = armedWatch()
        XCTAssertFalse(w.check(flows: nil, now: at(3)))
        XCTAssertTrue(w.check(flows: nil, now: at(6)))
    }

    /// A count that starts again from zero (new extension process) is not
    /// "went up".
    func testCountThatGoesDownIsNoProof() {
        var w = armedWatch()
        XCTAssertFalse(w.check(flows: 100, now: at(3)))
        XCTAssertTrue(w.check(flows: 2, now: at(6)))
    }

    /// Before the first answered probe, new flows are not enough: the probe
    /// path itself must be proven first.
    func testNotArmedProbesAlsoWithNewFlows() {
        var w = ProxyWatch()
        XCTAssertTrue(w.check(flows: 0, now: t0))
        XCTAssertEqual(w.probeResult(.inconclusive, now: t0), .none)
        XCTAssertFalse(w.check(flows: 5, now: at(3)))  // probed 3 s ago
        XCTAssertTrue(w.check(flows: 9, now: at(6)))   // not armed: probe again
    }

    // MARK: probe address

    func testProbeMatchesOnlyTheAppsOwnConnection() {
        let port = Int32(ProxyProbe.port)
        XCTAssertTrue(ProxyProbe.matches(host: ProxyProbe.host, port: port, signingID: AppIdentifiers.app))
        XCTAssertFalse(ProxyProbe.matches(host: ProxyProbe.host, port: port, signingID: "com.example.other"))
        XCTAssertFalse(ProxyProbe.matches(host: ProxyProbe.host, port: 443, signingID: AppIdentifiers.app))
        XCTAssertFalse(ProxyProbe.matches(host: "192.0.2.2", port: port, signingID: AppIdentifiers.app))
    }

    /// On a network with no IPv4 the system connects to the NAT64 form of
    /// the probe address; the extension must know it too.
    func testProbeHostInIPv6Forms() {
        XCTAssertTrue(ProxyProbe.isProbeHost("192.0.2.1"))
        XCTAssertTrue(ProxyProbe.isProbeHost("64:ff9b::c000:201"))      // well-known NAT64 prefix
        XCTAssertTrue(ProxyProbe.isProbeHost("64:ff9b::192.0.2.1"))
        XCTAssertTrue(ProxyProbe.isProbeHost("2001:db8:1::c000:201"))   // a network's own prefix
        XCTAssertTrue(ProxyProbe.isProbeHost("::ffff:192.0.2.1"))       // IPv4-mapped
        XCTAssertTrue(ProxyProbe.isProbeHost("64:ff9b::c000:201%en0"))  // with a zone id
        XCTAssertFalse(ProxyProbe.isProbeHost("64:ff9b::c000:202"))
        XCTAssertFalse(ProxyProbe.isProbeHost("192.0.2.10"))
        XCTAssertFalse(ProxyProbe.isProbeHost("example.com"))
        XCTAssertFalse(ProxyProbe.isProbeHost(""))
        XCTAssertTrue(ProxyProbe.matches(host: "64:ff9b::c000:201", port: Int32(ProxyProbe.port), signingID: AppIdentifiers.app))
    }

    // MARK: restart budget

    func testBudgetStopsAfterTheLimit() {
        var b = ProxyRestartBudget()
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        for i in 0..<ProxyRestartBudget.limit {
            XCTAssertTrue(b.take(now: t0.addingTimeInterval(Double(i))))
        }
        XCTAssertFalse(b.take(now: t0.addingTimeInterval(10)))
        XCTAssertFalse(b.take(now: t0.addingTimeInterval(ProxyRestartBudget.window - 1)))
    }

    func testBudgetComesBackAfterTheWindow() {
        var b = ProxyRestartBudget()
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        for _ in 0..<ProxyRestartBudget.limit { XCTAssertTrue(b.take(now: t0)) }
        XCTAssertFalse(b.take(now: t0.addingTimeInterval(1)))
        XCTAssertTrue(b.take(now: t0.addingTimeInterval(ProxyRestartBudget.window)))
    }

    func testWaitIsTheTimeToTheNextRestart() {
        var b = ProxyRestartBudget()
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        XCTAssertEqual(b.wait(now: t0), 0)
        XCTAssertTrue(b.take(now: t0))
        XCTAssertTrue(b.take(now: t0.addingTimeInterval(100)))
        XCTAssertEqual(b.wait(now: t0.addingTimeInterval(150)), 0) // one is left
        XCTAssertTrue(b.take(now: t0.addingTimeInterval(200)))
        // Full: the oldest (t0) leaves the window first.
        XCTAssertEqual(b.wait(now: t0.addingTimeInterval(250)), ProxyRestartBudget.window - 250)
        XCTAssertFalse(b.take(now: t0.addingTimeInterval(250)))
        let later = t0.addingTimeInterval(250 + b.wait(now: t0.addingTimeInterval(250)))
        XCTAssertEqual(b.wait(now: later), 0)
        XCTAssertTrue(b.take(now: later))
    }

    /// A refused restart must not use up the budget.
    func testRefusedRestartIsNotRecorded() {
        var b = ProxyRestartBudget()
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        for _ in 0..<ProxyRestartBudget.limit { XCTAssertTrue(b.take(now: t0)) }
        for i in 1...50 { XCTAssertFalse(b.take(now: t0.addingTimeInterval(Double(i)))) }
        XCTAssertTrue(b.take(now: t0.addingTimeInterval(ProxyRestartBudget.window)))
    }

    // MARK: error text

    func testDescribeEndsOnADeepChain() {
        var e = ns("L0", 0)
        for i in 1...40 { e = ns("L\(i)", i, under: [NSUnderlyingErrorKey: e]) }
        XCTAssertTrue(ProxyHealth.describe(e).hasPrefix("L40 40 <- L39 39"))
    }
}
