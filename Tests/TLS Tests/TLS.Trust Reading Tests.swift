import Foundation
import IETF_RFC_1123
import IETF_RFC_5280
import IETF_RFC_7468
import IETF_RFC_791
import IETF_RFC_9525
import IETF_RFC_9846
import Random
import Standard_Library_Extensions_Test_Support
import Testing
import Time

@testable import TLS

@Suite struct `TLS.Trust Reading Tests` {
    static let root = Array(TLS.Fixture.root.utf8)
    static let intermediate = Array(TLS.Fixture.intermediate.utf8)

    static func subjects(_ certificates: [IETF.RFC.`5280`.Certificate]) -> [IETF.RFC.`5280`.Name] {
        certificates.map(\.tbsCertificate.subject)
    }

    @Test func `certificate blocks are found between any other octets`() throws {
        let expected = try [TLS.Fixture.root, TLS.Fixture.intermediate].map(TLS.Fixture.certificate)
        for (before, between, after) in [("", "", ""), ("# one\n-", "\nkey: \"x\"\n--", "\n-----BEGIN CERTIFICATE-----\nMIIB"), ("--", "-----BEGIN", "-")] {
            let text = Array(before.utf8) + Self.root + Array(between.utf8) + Self.intermediate + Array(after.utf8)
            #expect(TLS.Trust.blocks(in: text) == expected)
        }
        #expect(TLS.Trust.blocks(in: []) == [])
        #expect(TLS.Trust.blocks(in: Array(Self.root.dropLast())) == [])
    }

    @Test func `a block that does not decode is passed over`() throws {
        let broken = "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"
        #expect(try TLS.Trust.blocks(in: Array(broken.utf8) + Self.root) == [TLS.Fixture.certificate(TLS.Fixture.root)])
        let trust = try TLS.Trust(pem: Array((TLS.Fixture.block("CERTIFICATE", [0x30]) + TLS.Fixture.root).utf8))
        #expect(trust.anchors.count == 1)
        let other = try TLS.Trust(pem: Array((TLS.Fixture.clientKey + "\n" + TLS.Fixture.root).utf8))
        #expect(other.anchors.count == 1)
    }

    @Test func `a pin asks nothing of an address`() throws {
        let key = try #require(TLS.Trust.Key(hex: Swift.String(repeating: "ab", count: 32)))
        let pin = try #require(TLS.Trust.Pin(host: IETF.RFC.`1123`.Domain("server.test"), keys: [key]))
        #expect(!pin.applies(to: .ipv4(.init(rawValue: 0x7F00_0001))))
        #expect(pin.applies(to: .dns(try IETF.RFC.`1123`.Domain("server.test"))))
    }

    @Test func `an issuer whose purposes do not decode is refused as malformed, and no chain at all as empty`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.unreadRoot)])
        let reference = IETF.RFC.`9525`.Reference.dns(try IETF.RFC.`1123`.Domain("server.test"))
        let chain = try [TLS.Fixture.unreadLeaf, TLS.Fixture.unreadIntermediate].map(TLS.Fixture.certificate)
        let time = try TLS.Fixture.time()
        var refusal: TLS.Trust.Error?
        do throws(TLS.Trust.Error) { try trust.validate(chain, for: reference, at: time) } catch { refusal = error }
        guard case .malformed? = refusal else {
            Issue.record("\(Swift.String(describing: refusal))")
            return
        }
        #expect(throws: TLS.Trust.Error.empty) { try trust.validate([], for: reference, at: TLS.Fixture.time()) }
    }

    @Test func `a digest that is no hexadecimal number is not a key`() {
        #expect(TLS.Trust.Key(hex: "zz") == nil)
    }

    @Test func `an instant that no certificate can name has no time`() throws {
        #expect(TLS.Clock.time(at: Time.Instant(secondsSinceUnixEpoch: 253_402_300_800)) == nil)
        #expect(TLS.Clock.time(at: Time.Instant(secondsSinceUnixEpoch: 1_798_761_600)) == (try TLS.Fixture.time(year: 2027)))
    }
}

extension `TLS.Trust Reading Tests` {
    @Test(arguments: [
        (TLS.Trust.Error.unknownIssuer, IETF.RFC.`9846`.Alert.Description.unknownCA),
        (.signature, .decryptError),
        (.unsupported, .unsupportedCertificate),
        (.path(.expired(certificate: 0)), .certificateExpired),
        (.path(.notYetValid(certificate: 0)), .certificateExpired),
        (.distrusted, .certificateUnknown),
        (.unpinned(seen: []), .certificateUnknown),
        (.empty, .badCertificate),
        (.identity, .badCertificate),
        (.path(.policy(certificate: 0)), .badCertificate),
    ])
    func `each refusal of a certificate has the alert that names it`(refusal: TLS.Trust.Error, alert: IETF.RFC.`9846`.Alert.Description) {
        #expect(TLS.Error.certificate(refusal).alert == alert)
    }

    @Test func `a cut and an alert of the peer are answered with none`() {
        #expect(TLS.Error.aborted(.decodeError).alert == .decodeError)
        #expect(TLS.Error.cut.alert == nil)
        #expect(TLS.Error.alert(.decodeError).alert == nil)
        #expect(TLS.Error.random(.entropyNotReady).alert == nil)
    }
}

#if os(Linux)
    import File_System

    extension `TLS.Trust Reading Tests` {
        @Test(.hang) func `a store takes its first bundle that can be read, and has no trust without any anchor`() throws {
            let directory = URL.temporaryDirectory.appendingPathComponent("tls-reading-\(UUID().uuidString)")
            defer { try? FileManager.default.removeItem(at: directory) }
            let nested = directory.appendingPathComponent("added/nested")
            try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
            for name in ["first.crt", "second.crt", "added/root.pem", "added/nested/other.pem"] {
                let text = name == "first.crt" || name == "added/root.pem" ? TLS.Fixture.root : TLS.Fixture.rsaRoot
                try text.write(to: directory.appendingPathComponent(name), atomically: true, encoding: .utf8)
            }
            let anchor = try #require(IETF.RFC.`5280`.TrustAnchor(TLS.Fixture.certificate(TLS.Fixture.root)))
            let added = File.Directory(try File.Path(directory.appendingPathComponent("added").path))
            let bundles = ["", directory.path, "\(directory.path)/first.crt", "\(directory.path)/second.crt"]
            #expect(try TLS.Trust.platform(store: .init(bundles: bundles, added: [added]))?.anchors == [anchor])
            #expect(try TLS.Trust.platform(store: .init(bundles: [], added: [added]))?.anchors == [anchor])
            #expect(try TLS.Trust.platform(store: .init(bundles: ["", directory.path])) == nil)
        }
    }
#endif
