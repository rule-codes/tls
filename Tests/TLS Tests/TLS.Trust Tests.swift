import Byte
import Foundation
import IETF_RFC_1123
import IETF_RFC_5280
import IETF_RFC_7468
import IETF_RFC_9525
import ISO_8824_1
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
        let trust = try TLS.Trust(pem: Array((TLS.Fixture.root + "\n" + TLS.Fixture.intermediate + "\n" + TLS.Fixture.rsaRoot).utf8))
        #expect(trust.anchors.count == 3)
        #expect(trust.anchors[0] == (try #require(IETF.RFC.`5280`.TrustAnchor(try TLS.Fixture.certificate(TLS.Fixture.root)))))
    }

    @Test
    func `A certificate that is no authority gives no anchor`() throws {
        let trust = try TLS.Trust(pem: Array((TLS.Fixture.root + "\n" + TLS.Fixture.leaf).utf8))
        #expect(trust.anchors.count == 1)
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
    func `A certificate whose extendedKeyUsage leaves serverAuth out is refused`() throws {
        let server = try TLS.Fixture.certificate(TLS.Fixture.leaf)
        var tbs = server.tbsCertificate
        tbs.extensions.removeAll { $0.extnID == IETF.RFC.`5280`.ExtendedKeyUsage.extensionID }
        tbs.extensions.append(try IETF.RFC.`5280`.ExtendedKeyUsage([IETF.RFC.`5280`.ExtendedKeyUsage.ID.clientAuth]).makeExtension())
        let client = try IETF.RFC.`5280`.Certificate(
            tbsCertificate: tbs,
            signatureAlgorithm: server.signatureAlgorithm,
            signatureValue: server.signatureValue
        )
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        #expect(throws: TLS.Trust.Error.purpose) {
            try trust.validate([client], for: .dns(IETF.RFC.`1123`.Domain("server.test")), at: TLS.Fixture.time())
        }
    }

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
    func `A required certificate policy refuses a chain that names none`() throws {
        var trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        trust.policy.requiresExplicitPolicy = true
        #expect(throws: TLS.Trust.Error.path(.policy(certificate: 0))) {
            try trust.validate(TLS.Fixture.chain(), for: .dns(IETF.RFC.`1123`.Domain("server.test")), at: TLS.Fixture.time())
        }
    }

    @Test
    func `A chain before its validity is refused`() throws {
        let trust = TLS.Trust(anchors: [IETF.RFC.`5280`.TrustAnchor(subject: try TLS.Fixture.certificate(TLS.Fixture.root))])
        #expect(throws: TLS.Trust.Error.path(.notYetValid(certificate: 0))) {
            try trust.validate(TLS.Fixture.chain(), for: .dns(IETF.RFC.`1123`.Domain("server.test")), at: TLS.Fixture.time(year: 2026))
        }
    }

    @Test
    func `A root before its validity is refused`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        #expect(throws: TLS.Trust.Error.path(.anchorNotYetValid)) {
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
            signatureValue: ISO.`8824`.`1`.BitString(bytes: ArraySlice(signature))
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

extension TLS.Trust.Test {
    static let rootKey = "2f5033ddb59ae88e3da2f356cd31da09bc8dd2c6c326fb2d3ccfd721ba9d814c"
    static let intermediateKey = "8527f20fa5a0c5e1ea417eaaecd3166cc883eb8fd652f1eafdd6fd8ebd341c38"
    static let leafKey = "6dbf8e2122a6b987c3a2d1c22b54e266faa093fe1757385e9154791b84ca69c9"
    static let otherKey = "78418bad07cfef10fcdcb81134d78a1f431b92a92588479bc0c4ef3eab3e2f26"

    static func key(_ hex: Swift.String) throws -> TLS.Trust.Key {
        try #require(TLS.Trust.Key(hex: hex))
    }

    static func pin(_ host: Swift.String, subdomains: Bool = false, _ keys: Swift.String...) throws -> TLS.Trust.Pin {
        let domain = try IETF.RFC.`1123`.Domain(host)
        return try #require(TLS.Trust.Pin(host: domain, subdomains: subdomains, keys: Set(try keys.map(key))))
    }

    static func trust(_ pins: TLS.Trust.Pin..., root: Swift.String = TLS.Fixture.root) throws -> TLS.Trust {
        var trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(root)])
        trust.pins = pins
        return trust
    }

    static func validate(_ trust: TLS.Trust, host: Swift.String = "server.test") throws {
        try trust.validate(TLS.Fixture.chain(), for: .dns(IETF.RFC.`1123`.Domain(host)), at: TLS.Fixture.time())
    }

    static func seen() throws -> TLS.Trust.Error {
        .unpinned(seen: try [leafKey, intermediateKey, rootKey].map(key))
    }
}

extension TLS.Trust.Test.Unit {
    @Test(arguments: [TLS.Trust.Test.leafKey, TLS.Trust.Test.intermediateKey, TLS.Trust.Test.rootKey])
    func `A pin on the leaf, an intermediate or the root is met`(_ key: Swift.String) throws {
        try TLS.Trust.Test.validate(try TLS.Trust.Test.trust(TLS.Trust.Test.pin("server.test", key)))
    }

    @Test
    func `One key of several is enough`() throws {
        let pin = try TLS.Trust.Test.pin("server.test", TLS.Trust.Test.otherKey, TLS.Trust.Test.leafKey)
        try TLS.Trust.Test.validate(try TLS.Trust.Test.trust(pin))
    }

    @Test
    func `A pin names the key of every certificate for it`() throws {
        let reissued = try TLS.Fixture.certificate(TLS.Fixture.reissuedLeaf)
        #expect(reissued != (try TLS.Fixture.certificate(TLS.Fixture.leaf)))
        let key = try TLS.Trust.Key(reissued.tbsCertificate.subjectPublicKeyInfo)
        #expect(key == (try TLS.Trust.Test.key(TLS.Trust.Test.leafKey)))
        let pin = try #require(TLS.Trust.Pin(host: IETF.RFC.`1123`.Domain("server.test"), keys: [key]))
        try TLS.Trust.Test.validate(try TLS.Trust.Test.trust(pin))
    }

    @Test
    func `A pin for another host asks nothing of this one`() throws {
        let pin = try TLS.Trust.Test.pin("other.test", subdomains: true, TLS.Trust.Test.otherKey)
        try TLS.Trust.Test.validate(try TLS.Trust.Test.trust(pin))
    }
}

extension TLS.Trust.Test.`Edge Case` {
    @Test
    func `A valid chain without a pinned key is refused and names the keys seen`() throws {
        let trust = try TLS.Trust.Test.trust(TLS.Trust.Test.pin("server.test", TLS.Trust.Test.otherKey))
        let seen = try TLS.Trust.Test.seen()
        #expect(throws: seen) { try TLS.Trust.Test.validate(trust) }
    }

    @Test
    func `A pinned key that the server sends beside the chain does not count`() throws {
        let trust = try TLS.Trust.Test.trust(TLS.Trust.Test.pin("server.test", TLS.Trust.Test.otherKey))
        let chain = try TLS.Fixture.chain() + [TLS.Fixture.certificate(TLS.Fixture.rsaRoot)]
        let reference = IETF.RFC.`9525`.Reference.dns(try IETF.RFC.`1123`.Domain("server.test"))
        let time = try TLS.Fixture.time()
        let seen = try TLS.Trust.Test.seen()
        #expect(throws: seen) { try trust.validate(chain, for: reference, at: time) }
    }

    @Test
    func `A pinned key in a chain that is not valid does not make it valid`() throws {
        let pin = try TLS.Trust.Test.pin("server.test", TLS.Trust.Test.leafKey)
        let trust = try TLS.Trust.Test.trust(pin, root: TLS.Fixture.rsaRoot)
        #expect(throws: TLS.Trust.Error.unknownIssuer) { try TLS.Trust.Test.validate(trust) }
    }

    @Test
    func `A pin on the parent domain covers a subdomain only with its subdomains`() throws {
        let with = try TLS.Trust.Test.trust(TLS.Trust.Test.pin("test", subdomains: true, TLS.Trust.Test.otherKey))
        let without = try TLS.Trust.Test.trust(TLS.Trust.Test.pin("test", TLS.Trust.Test.otherKey))
        let seen = try TLS.Trust.Test.seen()
        #expect(throws: seen) { try TLS.Trust.Test.validate(with) }
        try TLS.Trust.Test.validate(without)
    }

    @Test
    func `A pin with subdomains covers its own host, in any case of letters`() throws {
        let pin = try TLS.Trust.Test.pin("Server.TEST", subdomains: true, TLS.Trust.Test.otherKey)
        let trust = try TLS.Trust.Test.trust(pin)
        let seen = try TLS.Trust.Test.seen()
        #expect(throws: seen) { try TLS.Trust.Test.validate(trust) }
    }

    @Test
    func `A key of any pin that applies to the host is enough`() throws {
        let parent = try TLS.Trust.Test.pin("test", subdomains: true, TLS.Trust.Test.rootKey)
        let host = try TLS.Trust.Test.pin("server.test", TLS.Trust.Test.otherKey)
        try TLS.Trust.Test.validate(try TLS.Trust.Test.trust(host, parent))
    }

    @Test
    func `An empty set of keys is not a pin, and a digest of another length is not a key`() throws {
        #expect(TLS.Trust.Pin(host: try IETF.RFC.`1123`.Domain("server.test"), keys: []) == nil)
        #expect(TLS.Trust.Key(hex: Swift.String(repeating: "ab", count: 20)) == nil)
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
            let root = try #require(IETF.RFC.`5280`.TrustAnchor(try TLS.Fixture.certificate(TLS.Fixture.root)))
            let added = try #require(IETF.RFC.`5280`.TrustAnchor(try TLS.Fixture.certificate(TLS.Fixture.rsaRoot)))
            let blocked = try #require(IETF.RFC.`5280`.TrustAnchor(try TLS.Fixture.certificate(TLS.Fixture.intermediate)))
            #expect(trust.anchors == [root, added])
            #expect(!trust.anchors.contains(blocked))
            #expect(trust.distrusted == [try TLS.Fixture.certificate(TLS.Fixture.intermediate)])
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
            let expected = try #require(IETF.RFC.`5280`.TrustAnchor(try TLS.Fixture.certificate(TLS.Fixture.root)))
            #expect(trust.anchors == [expected])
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

extension TLS.Trust.Test.`Edge Case` {
    static func validate(_ chain: Swift.String..., root: Swift.String) throws {
        try TLS.Trust(certificates: [try TLS.Fixture.certificate(root)]).validate(
            try chain.map(TLS.Fixture.certificate),
            for: .dns(IETF.RFC.`1123`.Domain("server.test")),
            at: TLS.Fixture.time()
        )
    }

    @Test
    func `An issuer whose extendedKeyUsage leaves serverAuth out is refused, and another path is taken`() throws {
        #expect(throws: TLS.Trust.Error.purpose) {
            try Self.validate(TLS.Fixture.purposeLeaf, TLS.Fixture.mailIntermediate, root: TLS.Fixture.purposeRoot)
        }
        try Self.validate(TLS.Fixture.purposeLeaf, TLS.Fixture.serverIntermediate, root: TLS.Fixture.purposeRoot)
        try Self.validate(
            TLS.Fixture.purposeLeaf,
            TLS.Fixture.mailIntermediate,
            TLS.Fixture.serverIntermediate,
            root: TLS.Fixture.purposeRoot
        )
    }

    @Test
    func `A signature by an RSA key of 1024 bits is refused`() throws {
        #expect(throws: TLS.Trust.Error.path(.signature(certificate: 0))) {
            try Self.validate(TLS.Fixture.rsa1024RootedLeaf, root: TLS.Fixture.rsa1024Root)
        }
    }

    @Test
    func `A leaf whose key the client cannot verify with is refused`() throws {
        #expect(throws: TLS.Trust.Error.unsupported) {
            try Self.validate(TLS.Fixture.p521Leaf, root: TLS.Fixture.purposeRoot)
        }
    }

    @Test
    func `Encoded certificates give the leaf, and an empty or unreadable list is refused`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        let reference = IETF.RFC.`9525`.Reference.dns(try IETF.RFC.`1123`.Domain("server.test"))
        let time = try TLS.Fixture.time()
        let encoded = try [TLS.Fixture.leaf, TLS.Fixture.intermediate].map { pem in
            try IETF.RFC.`7468`.Message(ascii: pem).contents.map { Byte($0) }
        }
        let leaf = try trust.validate(encoded: encoded, for: reference, at: time)
        #expect(leaf == (try TLS.Fixture.certificate(TLS.Fixture.leaf)))
        #expect(throws: TLS.Trust.Error.empty) { try trust.validate(encoded: [], for: reference, at: time) }
        #expect(throws: TLS.Trust.Error.self) { try trust.validate(encoded: [[Byte(0x30)]], for: reference, at: time) }
    }
}

extension TLS.Trust {
    fileprivate static func judgeRevocation(with lists: [Swift.String]) throws {
        var trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.revocationRoot)])
        trust.revocation = IETF.RFC.`5280`.Revocation(lists: try lists.map(TLS.Fixture.list))
        try trust.validate(
            [try TLS.Fixture.certificate(TLS.Fixture.revocationLeaf)],
            for: .dns(IETF.RFC.`1123`.Domain("server.test")),
            at: TLS.Fixture.time()
        )
    }
}

extension TLS.Trust.Test.Unit {
    @Test
    func `A certificate that the trust's list leaves out is accepted`() throws {
        try TLS.Trust.judgeRevocation(with: [TLS.Fixture.emptyList])
    }
}

extension TLS.Trust.Test.`Edge Case` {
    @Test
    func `A certificate that the trust's list revokes is refused`() {
        #expect(throws: TLS.Trust.Error.path(.revoked(certificate: 0, reason: .unspecified))) {
            try TLS.Trust.judgeRevocation(with: [TLS.Fixture.revokingList])
        }
    }

    @Test
    func `A certificate whose status the trust's lists do not settle is refused`() {
        #expect(throws: TLS.Trust.Error.path(.revocationUndetermined(certificate: 0))) {
            try TLS.Trust.judgeRevocation(with: [])
        }
    }
}

#if os(Linux)
    extension TLS.Trust.Test.`Edge Case` {
        static func store(blocking blocked: Swift.String..., bundle: Swift.String) throws -> TLS.Trust {
            let directory = "/tmp/tls-distrust-\(UInt64.random(in: 0...UInt64.max))"
            try FileManager.default.createDirectory(atPath: "\(directory)/blocked", withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(atPath: directory) }
            try bundle.write(toFile: "\(directory)/bundle.crt", atomically: true, encoding: .utf8)
            try blocked.joined(separator: "\n").write(toFile: "\(directory)/blocked/bad.pem", atomically: true, encoding: .utf8)
            let store = TLS.Trust.Store(
                bundles: ["\(directory)/bundle.crt"],
                blocked: [File.Directory("\(directory)/blocked")]
            )
            return try #require(try TLS.Trust.platform(store: store))
        }

        @Test(.timeLimit(.minutes(1)))
        func `A chain through an intermediate or to a leaf that the system store blocks is refused`() throws {
            for blocked in [TLS.Fixture.intermediate, TLS.Fixture.leaf] {
                let trust = try Self.store(blocking: blocked, bundle: TLS.Fixture.root)
                #expect(throws: TLS.Trust.Error.distrusted) { try TLS.Trust.Test.validate(trust) }
            }
        }
    }
#endif

extension TLS.Trust.Test.`Edge Case` {
    static func validate(_ chain: Swift.String..., distrusting distrusted: Swift.String..., root: Swift.String = TLS.Fixture.distrustRoot) throws {
        try TLS.Trust(
            certificates: [try TLS.Fixture.certificate(root)],
            distrusted: try distrusted.map(TLS.Fixture.certificate)
        ).validate(
            try chain.map(TLS.Fixture.certificate),
            for: .dns(IETF.RFC.`1123`.Domain("server.test")),
            at: TLS.Fixture.time()
        )
    }

    @Test
    func `A distrusted certificate anywhere on the only path is refused`() throws {
        try Self.validate(TLS.Fixture.distrustLeaf, TLS.Fixture.distrustIssuer, TLS.Fixture.distrustAuthority, distrusting: TLS.Fixture.root)
        for distrusted in [TLS.Fixture.distrustLeaf, TLS.Fixture.distrustIssuer, TLS.Fixture.distrustAuthority] {
            #expect(throws: TLS.Trust.Error.distrusted) {
                try Self.validate(
                    TLS.Fixture.distrustLeaf,
                    TLS.Fixture.distrustIssuer,
                    TLS.Fixture.distrustAuthority,
                    distrusting: distrusted
                )
            }
        }
    }

    @Test
    func `A second path that avoids the distrusted certificate is taken`() throws {
        try Self.validate(
            TLS.Fixture.distrustLeaf,
            TLS.Fixture.distrustIssuer,
            TLS.Fixture.distrustAuthority,
            TLS.Fixture.distrustReissuedIssuer,
            distrusting: TLS.Fixture.distrustAuthority
        )
    }

    @Test
    func `Another certificate for a distrusted name and key is refused`() throws {
        #expect(throws: TLS.Trust.Error.distrusted) {
            try Self.validate(
                TLS.Fixture.distrustLeaf,
                TLS.Fixture.distrustReissuedIssuer,
                distrusting: TLS.Fixture.distrustIssuer
            )
        }
        #expect(throws: TLS.Trust.Error.distrusted) {
            try Self.validate(
                TLS.Fixture.leaf,
                TLS.Fixture.intermediate,
                distrusting: TLS.Fixture.reissuedLeaf,
                root: TLS.Fixture.root
            )
        }
    }

    @Test
    func `A distrusted certificate is no anchor`() throws {
        #expect(throws: TLS.Trust.Error.unknownIssuer) {
            try Self.validate(
                TLS.Fixture.distrustLeaf,
                TLS.Fixture.distrustReissuedIssuer,
                distrusting: TLS.Fixture.distrustRoot
            )
        }
    }
}

extension TLS.Trust.Test {
    static func trust(public known: [Swift.String], added: [Swift.String] = []) throws -> TLS.Trust {
        let known = try TLS.Trust(pem: known.joined(separator: "\n").utf8).anchors
        let added = try TLS.Trust(pem: added.joined(separator: "\n").utf8).anchors
        return TLS.Trust(anchors: known + added, public: known)
    }

    static func validate(_ chain: Swift.String..., for host: Swift.String, under trust: TLS.Trust) throws {
        try trust.validate(
            chain.map(TLS.Fixture.certificate),
            for: .dns(IETF.RFC.`1123`.Domain(host)),
            at: TLS.Fixture.time()
        )
    }
}

extension TLS.Trust.Test.Unit {
    @Test
    func `A wildcard over one label counts under a root the owner added`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.Wildcard.publicRoot)])
        try TLS.Trust.Test.validate(TLS.Fixture.Wildcard.lanLeaf, for: "printer.lan", under: trust)
        try TLS.Trust.Test.validate(TLS.Fixture.Wildcard.comLeaf, for: "example.com", under: trust)
    }

    @Test(arguments: [TLS.Fixture.Wildcard.comFirstLeaf, TLS.Fixture.Wildcard.comLastLeaf])
    func `Another name beside a wildcard over one label counts under a public root, in any order`(_ leaf: Swift.String) throws {
        let trust = try TLS.Trust.Test.trust(public: [TLS.Fixture.Wildcard.publicRoot])
        try TLS.Trust.Test.validate(leaf, for: "example.com", under: trust)
        #expect(throws: TLS.Trust.Error.identity) { try TLS.Trust.Test.validate(leaf, for: "other.com", under: trust) }
    }

    @Test
    func `A wildcard over two labels counts under a public root`() throws {
        let trust = try TLS.Trust.Test.trust(public: [TLS.Fixture.Wildcard.publicRoot])
        try TLS.Trust.Test.validate(TLS.Fixture.Wildcard.suffixLeaf, for: "example.co.uk", under: trust)
    }

    @Test
    func `A second route to a root the owner added is enough for a wildcard over one label`() throws {
        let trust = try TLS.Trust.Test.trust(public: [TLS.Fixture.Wildcard.publicRoot], added: [TLS.Fixture.Wildcard.ownRoot])
        try TLS.Trust.Test.validate(
            TLS.Fixture.Wildcard.lanLeaf,
            TLS.Fixture.Wildcard.crossRoot,
            for: "printer.lan",
            under: trust
        )
        #expect(throws: TLS.Trust.Error.identity) {
            try TLS.Trust.Test.validate(TLS.Fixture.Wildcard.lanLeaf, for: "printer.lan", under: trust)
        }
    }
}

extension TLS.Trust.Test.`Edge Case` {
    @Test(arguments: [TLS.Fixture.Wildcard.comLeaf, TLS.Fixture.Wildcard.capitalLeaf])
    func `A wildcard over one label does not count under a public root`(_ leaf: Swift.String) throws {
        let trust = try TLS.Trust.Test.trust(public: [TLS.Fixture.Wildcard.publicRoot])
        #expect(throws: TLS.Trust.Error.identity) { try TLS.Trust.Test.validate(leaf, for: "example.com", under: trust) }
    }

    @Test
    func `A wildcard over one label whose chain ends at no root is refused for its issuer`() throws {
        let trust = try TLS.Trust.Test.trust(public: [TLS.Fixture.root], added: [TLS.Fixture.Wildcard.ownRoot])
        #expect(throws: TLS.Trust.Error.unknownIssuer) {
            try TLS.Trust.Test.validate(TLS.Fixture.Wildcard.comLeaf, for: "example.com", under: trust)
        }
    }
}

#if os(Linux)
    extension TLS.Trust.Test.Unit {
        @Test(.timeLimit(.minutes(1)))
        func `A root of the bundle is public unless a folder of added roots holds it too`() throws {
            let directory = "/tmp/tls-public-\(UInt64.random(in: 0...UInt64.max))"
            try FileManager.default.createDirectory(atPath: "\(directory)/added", withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(atPath: directory) }
            let bundle = TLS.Fixture.root + "\n" + TLS.Fixture.Wildcard.publicRoot
            try bundle.write(toFile: "\(directory)/bundle.crt", atomically: true, encoding: .utf8)
            try TLS.Fixture.Wildcard.publicRoot.write(toFile: "\(directory)/added/own.crt", atomically: true, encoding: .utf8)
            let bundles = ["\(directory)/bundle.crt"]
            let alone = try #require(try TLS.Trust.platform(store: .init(bundles: bundles)))
            #expect(alone.public == alone.anchors)
            #expect(throws: TLS.Trust.Error.identity) {
                try TLS.Trust.Test.validate(TLS.Fixture.Wildcard.lanLeaf, for: "printer.lan", under: alone)
            }
            let added = [File.Directory("\(directory)/added")]
            let both = try #require(try TLS.Trust.platform(store: .init(bundles: bundles, added: added)))
            #expect(both.anchors == alone.anchors)
            #expect(both.public == (try TLS.Trust(pem: TLS.Fixture.root.utf8).anchors))
            try TLS.Trust.Test.validate(TLS.Fixture.Wildcard.lanLeaf, for: "printer.lan", under: both)
        }
    }
#endif
