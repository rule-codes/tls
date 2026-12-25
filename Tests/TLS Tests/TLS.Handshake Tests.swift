import IETF_RFC_1123
import IETF_RFC_7468
import IETF_RFC_7627
import IETF_RFC_8446
import Testing

@testable import TLS

@Suite struct `TLS.Handshake Tests` {
    typealias Hello = IETF.RFC.`8446`.Handshake.ServerHello
    typealias Extension = IETF.RFC.`8446`.Extension

    static let session = [UInt8](0x20...0x3F).map { Byte($0) }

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
        version: IETF.RFC.`8446`.ProtocolVersion = .tls1_2,
        echo: [Byte],
        suite: IETF.RFC.`8446`.CipherSuite = .aes128GcmSha256,
        _ extensions: [Extension.Data]
    ) throws -> Hello {
        try Hello(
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

    @Test func `a TLS 1.3 server that does not echo the session identifier is refused`() throws {
        var handshake = try Self.handshake()
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.serverHello(Self.hello(echo: [], [Self.modern()]).message) }
        #expect(throws: Never.self) { try handshake.serverHello(Self.hello(echo: Self.session, [Self.modern()]).message) }
    }

    @Test func `a TLS 1.2 server that echoes the session identifier claims a session that is not there`() throws {
        var handshake = try Self.handshake()
        let suite = IETF.RFC.`8446`.CipherSuite(rawValue: 0xC02B)
        let secret = try IETF.RFC.`7627`.Extension().extensionData
        #expect(throws: TLS.Error.aborted(.illegalParameter)) {
            try handshake.serverHello(Self.hello(echo: Self.session, suite: suite, [secret]).message)
        }
        #expect(throws: Never.self) { try handshake.serverHello(Self.hello(echo: [], suite: suite, [secret]).message) }
    }

    @Test func `a server hello of another legacy version is refused`() throws {
        var handshake = try Self.handshake()
        let version = IETF.RFC.`8446`.ProtocolVersion(rawValue: 0x1234)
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
            try handshake.encryptedExtensions(IETF.RFC.`8446`.Handshake.EncryptedExtensions(extensions: [stray]).message)
        }
        let entry = try IETF.RFC.`8446`.Handshake.Certificate.Entry(certificateData: [Byte(1 as UInt8)], extensions: [stray])
        let list = try IETF.RFC.`8446`.Handshake.Certificate(certificateRequestContext: [], certificateList: [entry])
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
        let suite = IETF.RFC.`8446`.CipherSuite(rawValue: 0xC02B)
        let hello = try Self.hello(echo: [], suite: suite, [IETF.RFC.`7627`.Extension().extensionData, groups])
        #expect(throws: Never.self) { try handshake.legacy(hello) }
    }

    @Test func `a certificate whose key usage leaves signatures out is refused`() throws {
        let handshake = try Self.handshake()
        func octets(_ pem: Swift.String) throws -> [Byte] { try IETF.RFC.`7468`.Message(ascii: pem).contents.map { Byte($0) } }
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.key(of: [octets(TLS.Fixture.agreementLeaf)]) }
        #expect(throws: Never.self) { try handshake.key(of: [octets(TLS.Fixture.leaf)]) }
    }
}
