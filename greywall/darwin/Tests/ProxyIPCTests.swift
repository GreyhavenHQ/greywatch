import XCTest

// ProxyIPC.swift is compiled directly into this test bundle (see project.yml),
// so HostMessage / ProviderReply are in-module — no import needed beyond XCTest.
final class ProxyIPCTests: XCTestCase {
    /// Every HostMessage case survives encode → decode unchanged. This is the
    /// contract both the app and extension rely on; they compile the same file,
    /// so a symmetric round-trip here guarantees the wire protocol matches.
    func testHostMessageRoundTrip() {
        var cases: [HostMessage] = [
            .setMITMCA(
                cert: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
                key: "-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----\n"
            ),
            .enableMITM(true),
            .enableMITM(false),
            .setLocalLayer(Data([0x00, 0x01, 0xfe, 0xff, 0x0a])),
            .setKeylog(true),
            .holdProbes(true),
            .holdProbes(false),
            .poll,
        ]
        for original in cases {
            XCTAssertEqual(HostMessage(data: original.encoded()), original,
                           "HostMessage round-trip failed for \(original)")
        }
    }

    /// Every ProviderReply case survives encode → decode unchanged.
    func testProviderReplyRoundTrip() {
        let netEvents = Data(#"{"kind":"net"}"#.utf8) + Data("\n".utf8)
        let httpTxns = Data(#"{"kind":"http"}"#.utf8) + Data("\n".utf8)
        let audit = Data(#"{"reason":"no_ca"}"#.utf8) + Data("\n".utf8)
        let usage = Data(#"{"pid":42,"cpu_ns":1000,"mem":2048,"at_ns":7}"#.utf8)
        let empty = Data()
        let full: ProviderReply = .status(mitmRunning: true, netEvents: netEvents,
                                          httpTxns: httpTxns, audit: audit, tlsChunks: Data([1, 2]), usage: usage, flows: 42)
        let bare: ProviderReply = .status(mitmRunning: false, netEvents: empty,
                                          httpTxns: empty, audit: empty, tlsChunks: nil, usage: nil, flows: nil)
        let cases: [ProviderReply] = [full, bare, .ack]
        for original in cases {
            XCTAssertEqual(ProviderReply(data: original.encoded()), original,
                           "ProviderReply round-trip failed for \(original)")
        }
    }

    /// A reply from an older extension (no tlsChunks, no usage key) still
    /// decodes: a failed decode would lose the batches it already drained.
    func testStatusWithoutOptionalKeysDecodes() {
        let old = Data(#"{"status":{"mitmRunning":true,"profiles":"","netEvents":"","httpTxns":"","audit":""}}"#.utf8)
        guard case let .status(running, _, _, _, tlsChunks, usage, flows)? = ProviderReply(data: old)
        else { return XCTFail("an old status reply did not decode") }
        XCTAssertTrue(running)
        XCTAssertNil(tlsChunks)
        XCTAssertNil(usage)
        XCTAssertNil(flows)
    }

    /// Binary blobs (arbitrary bytes) must be preserved exactly across the
    /// channel — every byte value, no corruption.
    func testBlobPreservedExactly() {
        let blob = Data((0...255).map { UInt8($0) })
        guard case let .setLocalLayer(layer)? = HostMessage(data: HostMessage.setLocalLayer(blob).encoded())
        else { return XCTFail("setLocalLayer did not decode") }
        XCTAssertEqual(layer, blob)
    }


    /// Malformed or wrong-direction payloads decode to nil rather than a bogus
    /// value, so a corrupt/hostile message can't be mistaken for a valid command.
    func testDecodeRejectsInvalid() {
        XCTAssertNil(HostMessage(data: Data("not json".utf8)))
        XCTAssertNil(HostMessage(data: Data()))
        XCTAssertNil(ProviderReply(data: Data("{}".utf8)))
        // A request is not a reply and vice-versa (disjoint case names).
        XCTAssertNil(ProviderReply(data: HostMessage.poll.encoded()))
        XCTAssertNil(HostMessage(data: ProviderReply.ack.encoded()))
    }
}
