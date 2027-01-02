import IETF_RFC_1123
import IETF_RFC_7468
import IETF_RFC_7627
import IETF_RFC_9846
import Testing

@testable import TLS

@Suite struct `TLS.Handshake Tests` {
    typealias Extension = IETF.RFC.`9846`.Extension

    static let session = [Byte](bitPatterns: [UInt8](0x20...0x3F))
    static let secret = [Byte](bitPatterns: [UInt8](0x60...0x7F))

    static func handshake() throws -> TLS.Handshake {
        var handshake = TLS.Handshake(
            client: TLS.Client(verification: .unverified, random: TLS.Fixture.Counter(), time: { nil }),
            reference: .dns(try IETF.RFC.`1123`.Domain("server.test"))
        )
        handshake.session = session
        handshake.clientRandom = session
        handshake.offered = [.supportedVersions, .keyShare, .supportedGroups, .serverName, .alpn, IETF.RFC.`7627`.Extension.extensionType]
        return handshake
    }

    static func hello(
        version: IETF.RFC.`9846`.ProtocolVersion = .tls1_2,
        echo: [Byte],
        suite: IETF.RFC.`9846`.CipherSuite = .aes128GcmSha256,
        _ extensions: [Extension.Data]
    ) throws -> IETF.RFC.`9846`.Handshake.ServerHello {
        try IETF.RFC.`9846`.Handshake.ServerHello(
            legacyVersion: version,
            random: [Byte](repeating: Byte(0x5A as UInt8), count: 32),
            legacySessionIDEcho: echo,
            cipherSuite: suite,
            extensions: extensions
        )
    }

    static func modern() -> Extension.Data {
        Extension.SupportedVersions.ServerHello(selectedVersion: .tls1_3).extensionData
    }

    @Test(
        arguments: [
            ([0, 4, 0, 2, 0x30, 0], true),
            ([0, 0], false),
            ([0, 4, 0, 2, 0x30, 0, 0], false),
        ] as [([UInt8], Bool)]
    )
    func `a list of certificate authorities is read, though no certificate is chosen by it`(body: [UInt8], isRead: Bool) throws {
        let handshake = try Self.handshake()
        let request = try IETF.RFC.`9846`.Handshake.CertificateRequest(
            extensions: [Extension.Data(type: .certificateAuthorities, data: [Byte](bitPatterns: body))]
        ).message
        guard isRead else {
            #expect(throws: TLS.Error.aborted(.decodeError)) { try handshake.certificateRequest(request) }
            return
        }
        #expect(throws: Never.self) { try handshake.certificateRequest(request) }
    }

    @Test func `a TLS 1.3 server that does not echo the session identifier is refused`() throws {
        var handshake = try Self.handshake()
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.serverHello(Self.hello(echo: [], [Self.modern()]).message) }
        #expect(throws: Never.self) { try handshake.serverHello(Self.hello(echo: Self.session, [Self.modern()]).message) }
    }

    @Test func `a TLS 1.2 server that echoes the session identifier claims a session that is not there`() throws {
        var handshake = try Self.handshake()
        let suite = IETF.RFC.`9846`.CipherSuite(rawValue: 0xC02B)
        let secret = try IETF.RFC.`7627`.Extension().extensionData
        #expect(throws: TLS.Error.aborted(.illegalParameter)) {
            try handshake.serverHello(Self.hello(echo: Self.session, suite: suite, [secret]).message)
        }
        #expect(throws: Never.self) { try handshake.serverHello(Self.hello(echo: [], suite: suite, [secret]).message) }
    }

    @Test func `a server hello of another legacy version is refused`() throws {
        var handshake = try Self.handshake()
        let version = IETF.RFC.`9846`.ProtocolVersion(rawValue: 0x1234)
        #expect(throws: TLS.Error.aborted(.protocolVersion)) {
            try handshake.serverHello(Self.hello(version: version, echo: Self.session, [Self.modern()]).message)
        }
    }

    @Test func `once TLS 1.3 is named, a compression method of another value cannot be decoded`() throws {
        var handshake = try Self.handshake()
        let compressed = try IETF.RFC.`9846`.Handshake.ServerHello(
            legacyVersion: .tls1_2,
            random: [Byte](repeating: Byte(0x5A as UInt8), count: 32),
            legacySessionIDEcho: Self.session,
            cipherSuite: .aes128GcmSha256,
            legacyCompressionMethod: 1,
            extensions: [Self.modern()]
        )
        #expect(throws: TLS.Error.aborted(.decodeError)) { try handshake.serverHello(compressed.message) }
    }

    @Test(arguments: [false, true])
    func `a legacy version other than TLS 1.2 is refused as such, after a retry too`(retried: Swift.Bool) throws {
        var handshake = try Self.handshake()
        handshake.retried = retried
        let version = IETF.RFC.`9846`.ProtocolVersion(rawValue: 0x1234)
        #expect(throws: TLS.Error.aborted(.protocolVersion)) {
            try handshake.serverHello(Self.hello(version: version, echo: Self.session, [Self.modern()]).message)
        }
    }

    @Test func `an extension the client did not offer is refused wherever it comes`() throws {
        var handshake = try Self.handshake()
        let stray = try Extension.Data(type: .init(rawValue: 0x1234), data: [])
        let refusal = TLS.Error.aborted(.unsupportedExtension)
        #expect(throws: refusal) { try handshake.serverHello(Self.hello(echo: Self.session, [Self.modern(), stray]).message) }
        #expect(throws: refusal) {
            try handshake.encryptedExtensions(IETF.RFC.`9846`.Handshake.EncryptedExtensions(extensions: [stray]).message)
        }
        let entry = try IETF.RFC.`9846`.Handshake.Certificate.Entry(certificateData: [Byte(1 as UInt8)], extensions: [stray])
        let list = try IETF.RFC.`9846`.Handshake.Certificate(certificateRequestContext: [], certificateList: [entry])
        #expect(throws: refusal) { try handshake.certificate(list.message) }
    }

    @Test func `an offered extension in the wrong message, or twice, is refused`() throws {
        let handshake = try Self.handshake()
        let protocols = try Extension.Data(type: .alpn, data: [])
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.admit([protocols], among: [.keyShare]) }
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.admit([protocols, protocols], among: [.alpn]) }
        #expect(throws: Never.self) { try handshake.admit([protocols], among: [.alpn]) }
    }

    @Test func `a server name is acknowledged without data`() throws {
        let handshake = try Self.handshake()
        #expect(throws: TLS.Error.aborted(.decodeError)) {
            try handshake.admit([Extension.Data(type: .serverName, data: [Byte(0 as UInt8)])], among: [.serverName])
        }
    }

    @Test func `a TLS 1.2 server may name its groups`() throws {
        let handshake = try Self.handshake()
        let groups = try Extension.SupportedGroups(namedGroupList: [.x25519]).extensionData
        let suite = IETF.RFC.`9846`.CipherSuite(rawValue: 0xC02B)
        let hello = try Self.hello(echo: [], suite: suite, [IETF.RFC.`7627`.Extension().extensionData, groups])
        #expect(throws: Never.self) { try handshake.legacy(hello) }
    }

    @Test func `a certificate request with a context during the handshake is refused`() throws {
        let handshake = try Self.handshake()
        let algorithms = try Extension.SignatureAlgorithms(supportedSignatureAlgorithms: [.ecdsaSecp256r1Sha256]).extensionData
        func request(_ context: [Byte]) throws -> IETF.RFC.`9846`.Handshake.Message {
            try IETF.RFC.`9846`.Handshake.CertificateRequest(certificateRequestContext: context, extensions: [algorithms]).message
        }
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.certificateRequest(request([Byte(1 as UInt8)])) }
        #expect(throws: Never.self) { try handshake.certificateRequest(request([])) }
    }

    @Test func `a certificate whose key usage leaves signatures out is refused`() throws {
        let handshake = try Self.handshake()
        func octets(_ pem: Swift.String) throws -> [Byte] { try IETF.RFC.`7468`.Message(ascii: pem).contents.map { Byte($0) } }
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.key(of: [octets(TLS.Fixture.agreementLeaf)]) }
        #expect(throws: Never.self) { try handshake.key(of: [octets(TLS.Fixture.leaf)]) }
    }
}

extension `TLS.Handshake Tests` {
    static let cookie = [Byte](repeating: Byte(0x43 as UInt8), count: 6)

    static func request(
        suite: IETF.RFC.`9846`.CipherSuite = .aes128GcmSha256,
        _ extensions: [Extension.Data]
    ) throws -> IETF.RFC.`9846`.Handshake.Message {
        try IETF.RFC.`9846`.Handshake.ServerHello(
            legacyVersion: .tls1_2,
            random: IETF.RFC.`9846`.Handshake.ServerHello.helloRetryRequestRandom,
            legacySessionIDEcho: session,
            cipherSuite: suite,
            extensions: extensions
        ).message
    }

    static func answer(to request: IETF.RFC.`9846`.Handshake.Message) throws -> [Byte] {
        var handshake = try handshake()
        var shares = try handshake.shares()
        return try handshake.retry(after: request, shares: &shares)
    }

    @Test func `a request with a cookie is answered once, with the cookie`() throws {
        var handshake = try Self.handshake()
        var shares = try handshake.shares()
        let request = try Self.request([Self.modern(), Extension.Cookie(cookie: Self.cookie).extensionData])
        let second = try handshake.retry(after: request, shares: &shares)
        let hello = try IETF.RFC.`9846`.Handshake.ClientHello(binary: second.dropFirst(4))
        #expect(hello.random == Self.session)
        #expect(hello.legacySessionID == Self.session)
        let echoed = try #require(hello.extensions.first { $0.type == .cookie })
        #expect(try Extension.Cookie(binary: echoed.data).cookie == Self.cookie)
        #expect(throws: TLS.Error.aborted(.unexpectedMessage)) { try handshake.serverHello(request) }
        #expect(throws: TLS.Error.aborted(.illegalParameter)) {
            try handshake.serverHello(Self.hello(echo: [], suite: IETF.RFC.`9846`.CipherSuite(rawValue: 0xC02B), []).message)
        }
    }

    @Test func `after a request the transcript starts with the hash of the first ClientHello`() throws {
        var handshake = try Self.handshake()
        let first = [Byte](repeating: Byte(0x11 as UInt8), count: 40)
        handshake.transcript.append(first)
        let hash = handshake.transcript.hash(using: TLS.Suite.witness)
        var shares = try handshake.shares()
        let request = try Self.request([Self.modern(), Extension.Cookie(cookie: Self.cookie).extensionData])
        let second = try handshake.retry(after: request, shares: &shares)
        var expected = IETF.RFC.`9846`.KeySchedule.Transcript()
        expected.append(try IETF.RFC.`9846`.Handshake.Message(type: .messageHash, body: hash))
        expected.append(request)
        expected.append(second)
        #expect(handshake.transcript == expected)
    }

    @Test func `a request that changes nothing, or names a group it may not, is refused`() throws {
        let cookie = try Extension.Cookie(cookie: Self.cookie).extensionData
        let share = Extension.KeyShare.HelloRetryRequest(selectedGroup: .x25519).extensionData
        let shared = Extension.KeyShare.HelloRetryRequest(selectedGroup: .secp256r1).extensionData
        let unoffered = Extension.KeyShare.HelloRetryRequest(selectedGroup: .secp521r1).extensionData
        for extensions in [[Self.modern()], [Self.modern(), share], [Self.modern(), shared], [Self.modern(), cookie, unoffered], [cookie]] {
            #expect(throws: TLS.Error.aborted(.illegalParameter)) { try Self.answer(to: Self.request(extensions)) }
        }
    }

    @Test func `a request for secp384r1 is answered with that share alone, with or without a cookie`() throws {
        let group = Extension.KeyShare.HelloRetryRequest(selectedGroup: .secp384r1).extensionData
        let cookie = try Extension.Cookie(cookie: Self.cookie).extensionData
        for extensions in [[Self.modern(), group], [Self.modern(), group, cookie]] {
            var handshake = try Self.handshake()
            var shares = try handshake.shares()
            let second = try handshake.retry(after: Self.request(extensions), shares: &shares)
            let hello = try IETF.RFC.`9846`.Handshake.ClientHello(binary: second.dropFirst(4))
            let data = try #require(hello.extensions.first { $0.type == .keyShare })
            let entries = try Extension.KeyShare.ClientHello(binary: data.data).clientShares
            #expect(entries.map(\.group) == [.secp384r1])
            #expect(entries.first?.keyExchange.count == 97)
            #expect(hello.extensions.contains { $0.type == .cookie } == (extensions.count == 3))
        }
    }

    @Test func `a server may not answer with a group the client sent no share for`() throws {
        var handshake = try Self.handshake()
        let shares = try handshake.shares()
        let share = try Extension.KeyShare.ServerHello(
            serverShare: Extension.KeyShare.Entry(group: .secp384r1, keyExchange: [Byte](repeating: Byte(4 as UInt8), count: 97))
        ).extensionData
        #expect(throws: TLS.Error.aborted(.illegalParameter)) {
            try handshake.share(of: Self.hello(echo: Self.session, [Self.modern(), share]), among: shares.sent)
        }
    }

    @Test func `an X25519 share of another length than 32 bytes is refused`() throws {
        var handshake = try Self.handshake()
        let shares = try handshake.shares()
        for count in [1, 31, 33] {
            let share = try Extension.KeyShare.Entry(group: .x25519, keyExchange: [Byte](repeating: Byte(9 as UInt8), count: count))
            #expect(throws: TLS.Error.aborted(.illegalParameter)) { try shares.secret(with: share) }
        }
    }

    @Test func `a request with another suite, a cookie twice, an empty cookie or an unknown extension is refused`() throws {
        let cookie = try Extension.Cookie(cookie: Self.cookie).extensionData
        let empty = try Extension.Data(type: .cookie, data: [Byte(0), Byte(0)])
        let unknown = try Extension.Data(type: .padding, data: [])
        let suite = IETF.RFC.`9846`.CipherSuite(rawValue: 0x1303)
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try Self.answer(to: Self.request(suite: suite, [Self.modern(), cookie])) }
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try Self.answer(to: Self.request([Self.modern(), cookie, cookie])) }
        #expect(throws: TLS.Error.aborted(.decodeError)) { try Self.answer(to: Self.request([Self.modern(), empty])) }
        #expect(throws: TLS.Error.aborted(.unsupportedExtension)) { try Self.answer(to: Self.request([Self.modern(), cookie, unknown])) }
    }

    @Test func `a P-384 key that signs with SHA-256 is accepted in TLS 1.2 and not in TLS 1.3`() throws {
        let message = [UInt8]("signed by a P-384 key with SHA-256".utf8)
        let signature: [UInt8] = [
            0x30, 0x66, 0x02, 0x31, 0x00, 0xcc, 0xcc, 0xc9, 0x8a, 0x09, 0x70, 0x54, 0x5b, 0x2e, 0x81, 0x99, 0x80, 0x5b, 0xe0, 0x9f, 0xe5, 0x7e, 0x95, 0xb8, 0x63, 0x49, 0x71, 0x52, 0x32, 0xcb, 0x9b,
            0xb5, 0xf7, 0xf1, 0x4a, 0xcf, 0x20, 0x1e, 0x88, 0x34, 0xaa, 0x15, 0x76, 0x04, 0x08, 0x39, 0xa1, 0xd4, 0x61, 0x63, 0x0b, 0x6b, 0x85, 0x02, 0x31, 0x00, 0xd1, 0xa2, 0x92, 0x27, 0x7a, 0xe1,
            0x66, 0x11, 0x1a, 0x94, 0x26, 0x3d, 0x0c, 0xfb, 0x33, 0x1c, 0xcc, 0x1e, 0x61, 0x10, 0xb9, 0xa6, 0x3f, 0xd3, 0x1c, 0x5a, 0x3d, 0x37, 0x78, 0x41, 0xea, 0x37, 0x11, 0xe0, 0x11, 0x45, 0x02,
            0xe2, 0x96, 0xdf, 0xb8, 0x67, 0xdf, 0xc4, 0xfb, 0xe3, 0xcd, 0x80,
        ]
        let key = try TLS.Fixture.certificate(TLS.Fixture.p384Leaf).tbsCertificate.subjectPublicKeyInfo
        #expect(TLS.Signature.verify(legacy: signature, of: message, scheme: .ecdsaSecp256r1Sha256, key: key))
        #expect(!TLS.Signature.verify(signature, of: message, scheme: .ecdsaSecp256r1Sha256, key: key))
    }
}
