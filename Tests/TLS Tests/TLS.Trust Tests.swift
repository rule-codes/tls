import Foundation
import IETF_RFC_1123
import IETF_RFC_5280
import IETF_RFC_9525
import ISO_8824
import TLS
import Testing

extension TLS.Trust {
    @Suite struct Test {
        @Suite struct Unit {}
        @Suite struct `Edge Case` {}
    }
}

extension TLS.Trust.Test.Unit {
    @Test
    func `A PEM text of three blocks gives three anchors`() throws {
        let trust = try TLS.Trust(pem: Array((TLS.Fixture.root + "\n" + TLS.Fixture.intermediate + "\n" + TLS.Fixture.leaf).utf8))
        #expect(trust.anchors.count == 3)
        #expect(trust.anchors[0] == IETF.RFC.`5280`.TrustAnchor(try TLS.Fixture.certificate(TLS.Fixture.root)))
    }

    @Test
    func `The chain to the root validates for server.test`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        try trust.validate(TLS.Fixture.chain(), for: .dns(IETF.RFC.`1123`.Domain("server.test")), at: TLS.Fixture.time())
    }

    @Test
    func `The intermediate as anchor validates the leaf alone`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.intermediate)])
        try trust.validate(
            [try TLS.Fixture.certificate(TLS.Fixture.leaf)],
            for: .dns(IETF.RFC.`1123`.Domain("server.test")),
            at: TLS.Fixture.time()
        )
    }

    @Test
    func `A chain signed with ecdsa-with-SHA512 validates`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.ecdsaSHA512Root)])
        try trust.validate(
            [try TLS.Fixture.certificate(TLS.Fixture.ecdsaSHA512Leaf)],
            for: .dns(IETF.RFC.`1123`.Domain("server.test")),
            at: TLS.Fixture.time()
        )
    }

    @Test
    func `The platform trust store holds anchors where the platform has one`() throws {
        guard let trust = try TLS.Trust.platform() else { return }
        #expect(!trust.anchors.isEmpty)
    }
}

extension TLS.Trust.Test.`Edge Case` {
    @Test
    func `A chain to an anchor the client does not trust is refused`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.leaf)])
        #expect(throws: TLS.Trust.Error.unknownIssuer) {
            try trust.validate(TLS.Fixture.chain(), for: .dns(IETF.RFC.`1123`.Domain("server.test")), at: TLS.Fixture.time())
        }
    }

    @Test
    func `A chain without its intermediate is refused`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        #expect(throws: TLS.Trust.Error.unknownIssuer) {
            try trust.validate(
                [try TLS.Fixture.certificate(TLS.Fixture.leaf)],
                for: .dns(IETF.RFC.`1123`.Domain("server.test")),
                at: TLS.Fixture.time()
            )
        }
    }

    @Test
    func `A leaf that does not name the host is refused`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        #expect(throws: TLS.Trust.Error.identity) {
            try trust.validate(TLS.Fixture.chain(), for: .dns(IETF.RFC.`1123`.Domain("other.test")), at: TLS.Fixture.time())
        }
    }

    @Test
    func `A chain before its validity is refused`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        #expect(throws: TLS.Trust.Error.path(.notYetValid(certificate: 0))) {
            try trust.validate(TLS.Fixture.chain(), for: .dns(IETF.RFC.`1123`.Domain("server.test")), at: TLS.Fixture.time(year: 2026))
        }
    }

    @Test
    func `A chain whose leaf signature does not verify is refused`() throws {
        let leaf = try TLS.Fixture.certificate(TLS.Fixture.leaf)
        var signature = Array(leaf.signatureValue.bytes)
        signature[signature.index(before: signature.endIndex)] ^= 1
        let forged = try IETF.RFC.`5280`.Certificate(
            tbsCertificate: leaf.tbsCertificate,
            signatureAlgorithm: leaf.signatureAlgorithm,
            signatureValue: ISO.`8824`.BitString(bytes: ArraySlice(signature))
        )
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        #expect(throws: TLS.Trust.Error.path(.signature(certificate: 1))) {
            try trust.validate(
                [forged, try TLS.Fixture.certificate(TLS.Fixture.intermediate)],
                for: .dns(IETF.RFC.`1123`.Domain("server.test")),
                at: TLS.Fixture.time()
            )
        }
    }
}

extension TLS.Trust.Test.Unit {
    @Test
    func `A P-384 chain signed with ecdsa-with-SHA384 and an RSA leaf signed with SHA-512 validate`() throws {
        let p384 = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.p384Root)])
        try p384.validate(
            [try TLS.Fixture.certificate(TLS.Fixture.p384Leaf), try TLS.Fixture.certificate(TLS.Fixture.p384Intermediate)],
            for: .dns(IETF.RFC.`1123`.Domain("server.test")),
            at: TLS.Fixture.time()
        )
        let sha512 = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.sha512Root)])
        try sha512.validate(
            [try TLS.Fixture.certificate(TLS.Fixture.sha512Leaf)],
            for: .dns(IETF.RFC.`1123`.Domain("server.test")),
            at: TLS.Fixture.time()
        )
    }
}

#if os(Linux)
    import File_System

    extension TLS.Trust.Test.Unit {
        @Test(.timeLimit(.minutes(1)))
        func `The system store adds the roots of an administrator and drops the distrusted ones`() throws {
            let directory = "/tmp/tls-trust-\(UInt64.random(in: 0...UInt64.max))"
            for sub in ["added", "blocked"] { try FileManager.default.createDirectory(atPath: "\(directory)/\(sub)", withIntermediateDirectories: true) }
            defer { try? FileManager.default.removeItem(atPath: directory) }
            try (TLS.Fixture.root + "\n" + TLS.Fixture.intermediate).write(toFile: "\(directory)/bundle.crt", atomically: true, encoding: .utf8)
            try TLS.Fixture.rsaRoot.write(toFile: "\(directory)/added/extra.crt", atomically: true, encoding: .utf8)
            try ("# distrusted\n" + TLS.Fixture.intermediate).write(toFile: "\(directory)/blocked/bad.p11-kit", atomically: true, encoding: .utf8)
            let store = TLS.Trust.Store(
                bundles: ["\(directory)/missing.crt", "\(directory)/bundle.crt"],
                added: [File.Directory("\(directory)/added")],
                blocked: [File.Directory("\(directory)/blocked")]
            )
            let trust = try #require(try TLS.Trust.platform(store: store))
            let root = IETF.RFC.`5280`.TrustAnchor(try TLS.Fixture.certificate(TLS.Fixture.root))
            let added = IETF.RFC.`5280`.TrustAnchor(try TLS.Fixture.certificate(TLS.Fixture.rsaRoot))
            let blocked = IETF.RFC.`5280`.TrustAnchor(try TLS.Fixture.certificate(TLS.Fixture.intermediate))
            #expect(trust.anchors == [root, added])
            #expect(!trust.anchors.contains(blocked))
        }
    }
#endif

#if os(Linux)
    import File_System

    extension TLS.Trust.Test.Unit {
        @Test(.timeLimit(.minutes(1)))
        func `A store without a bundle takes its added anchors less the blocked ones`() throws {
            let root = URL.temporaryDirectory.appendingPathComponent("tls-store-\(UUID().uuidString)")
            defer { try? FileManager.default.removeItem(at: root) }
            let added = root.appendingPathComponent("added")
            let blocked = root.appendingPathComponent("blocked")
            for directory in [added, blocked] {
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            }
            try TLS.Fixture.root.write(to: added.appendingPathComponent("root.pem"), atomically: true, encoding: .utf8)
            try TLS.Fixture.intermediate.write(to: added.appendingPathComponent("intermediate.pem"), atomically: true, encoding: .utf8)
            try TLS.Fixture.intermediate.write(to: blocked.appendingPathComponent("intermediate.pem"), atomically: true, encoding: .utf8)
            let store = TLS.Trust.Store(
                bundles: [],
                added: [File.Directory(try File.Path(added.path))],
                blocked: [File.Directory(try File.Path(blocked.path))]
            )
            let trust = try #require(try TLS.Trust.platform(store: store))
            #expect(trust.anchors == [IETF.RFC.`5280`.TrustAnchor(try TLS.Fixture.certificate(TLS.Fixture.root))])
        }
    }
#endif

extension TLS.Trust.Test.`Edge Case` {
    static func namesake(_ serial: UInt64) throws -> IETF.RFC.`5280`.Certificate {
        let intermediate = try TLS.Fixture.certificate(TLS.Fixture.intermediate)
        var certificate = intermediate.tbsCertificate
        certificate.serialNumber = .init(serial)
        certificate.subjectPublicKeyInfo = try TLS.Fixture.certificate(TLS.Fixture.leaf).tbsCertificate.subjectPublicKeyInfo
        return try IETF.RFC.`5280`.Certificate(
            tbsCertificate: certificate,
            signatureAlgorithm: intermediate.signatureAlgorithm,
            signatureValue: intermediate.signatureValue
        )
    }

    @Test
    func `An issuer of the right name that leads nowhere does not hide the good one`() throws {
        let root = try TLS.Fixture.certificate(TLS.Fixture.root)
        let intermediate = try TLS.Fixture.certificate(TLS.Fixture.intermediate)
        let trust = TLS.Trust(certificates: [root])
        let leaf = try TLS.Fixture.certificate(TLS.Fixture.leaf)
        for others in [[try Self.namesake(1), intermediate], [root, try Self.namesake(1), try Self.namesake(2), intermediate]] {
            try trust.validate([leaf] + others, for: .dns(IETF.RFC.`1123`.Domain("server.test")), at: TLS.Fixture.time())
        }
    }

    @Test
    func `A chain with more paths than the bound is refused`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        let leaf = try TLS.Fixture.certificate(TLS.Fixture.leaf)
        let others = try (1...101).map { try Self.namesake($0) }
        #expect(throws: TLS.Trust.Error.exhausted) {
            try trust.validate([leaf] + others, for: .dns(IETF.RFC.`1123`.Domain("server.test")), at: TLS.Fixture.time())
        }
    }
}
