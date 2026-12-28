import IETF_RFC_1123
import IETF_RFC_5246
import IETF_RFC_5280
import IETF_RFC_5289
import IETF_RFC_5746
import IETF_RFC_7301
import IETF_RFC_7468
import IETF_RFC_7627
import IETF_RFC_8422
import IETF_RFC_9525
import IETF_RFC_9846
import NIST_FIPS_186
import Random
import Testing

@testable import TLS

extension `TLS.Handshake Tests` {
    @Suite struct Refusals {}
}

extension `TLS.Handshake Tests`.Refusals {
    typealias Base = `TLS.Handshake Tests`
    typealias Extension = IETF.RFC.`9846`.Extension

    static func bytes(_ octets: [UInt8]) -> [Byte] { octets.map { Byte($0) } }

    static func message(_ type: UInt8, _ body: [UInt8] = []) throws -> IETF.RFC.`9846`.Handshake.Message {
        try IETF.RFC.`9846`.Handshake.Message(type: .init(rawValue: type), body: bytes(body))
    }

    static func info(_ pem: Swift.String) throws -> IETF.RFC.`5280`.SubjectPublicKeyInfo {
        try TLS.Fixture.certificate(pem).tbsCertificate.subjectPublicKeyInfo
    }

    static func contents(_ pem: Swift.String) throws -> [UInt8] { try IETF.RFC.`7468`.Message(ascii: pem).contents }

    static func handshake(_ client: TLS.Client) throws -> TLS.Handshake {
        TLS.Handshake(client: client, reference: .dns(try IETF.RFC.`1123`.Domain("server.test")))
    }

    static func ephemeral(
        suite: IETF.RFC.`5289`.Suite = .ecdheEcdsaWithAes128GcmSha256
    ) throws -> TLS.Handshake.Legacy {
        TLS.Handshake.Legacy(
            suite: suite,
            client: try IETF.RFC.`5246`.Random(bytes([UInt8](repeating: 1, count: 32))),
            server: try IETF.RFC.`5246`.Random(bytes([UInt8](repeating: 2, count: 32)))
        )
    }
}

extension `TLS.Handshake Tests`.Refusals {
    @Test func `a message of another type than the one that is due is refused`() throws {
        var handshake = try Base.handshake()
        let stray = try Self.message(99)
        let key = try Self.info(TLS.Fixture.leaf)
        let refusal = TLS.Error.aborted(.unexpectedMessage)
        #expect(throws: refusal) { try handshake.serverHello(stray) }
        #expect(throws: refusal) { try handshake.encryptedExtensions(stray) }
        #expect(throws: refusal) { try handshake.certificate(stray) }
        #expect(throws: refusal) { try handshake.certificateVerify(stray, key: key) }
        #expect(throws: refusal) { try handshake.finished(stray, secret: Base.session) }
        #expect(throws: refusal) { try handshake.legacyCertificate(stray) }
        #expect(throws: refusal) { try handshake.serverKeyExchange(stray, legacy: Self.ephemeral(), key: key) }
        #expect(throws: refusal) { try handshake.serverHelloDone(stray) }
        let primary = try IETF.RFC.`5246`.MasterSecret(bytes: Self.bytes([UInt8](repeating: 0, count: 48)))
        #expect(throws: refusal) { try handshake.legacyFinished(stray, primary: primary) }
        #expect(!TLS.Handshake.isRetry(stray))
    }

    @Test func `a message that does not decode is refused`() throws {
        var handshake = try Base.handshake()
        let key = try Self.info(TLS.Fixture.leaf)
        let refusal = TLS.Error.aborted(.decodeError)
        #expect(throws: refusal) { try handshake.serverHello(Self.message(2, [3])) }
        #expect(throws: refusal) { try handshake.encryptedExtensions(Self.message(8, [3])) }
        #expect(throws: refusal) { try handshake.certificateRequest(Self.message(13, [3])) }
        #expect(throws: refusal) { try handshake.certificate(Self.message(11, [3])) }
        #expect(throws: refusal) { try handshake.certificateVerify(Self.message(15, [3]), key: key) }
        #expect(throws: refusal) { try handshake.legacyCertificate(Self.message(11, [3])) }
        #expect(throws: refusal) { try handshake.serverKeyExchange(Self.message(12, [3]), legacy: Self.ephemeral(), key: key) }
        #expect(throws: refusal) { try handshake.legacyCertificateRequest(Self.message(13, [3])) }
        #expect(throws: refusal) { try handshake.serverHelloDone(Self.message(14, [3])) }
        #expect(!TLS.Handshake.isRetry(try Self.message(2, [3])))
    }

    @Test func `a server hello that compresses is refused`() throws {
        var handshake = try Base.handshake()
        var body = try Base.hello(echo: Base.session, [Base.modern()]).message.body
        body[2 + 32 + 1 + Base.session.count + 2] = Byte(1 as UInt8)
        let hello = try IETF.RFC.`9846`.Handshake.Message(type: .serverHello, body: body)
        #expect(throws: TLS.Error.aborted(.decodeError)) { try handshake.serverHello(hello) }
        var older = try Base.hello(echo: [], []).message.body
        older[2 + 32 + 1 + 2] = Byte(1 as UInt8)
        let legacy = try IETF.RFC.`9846`.Handshake.Message(type: .serverHello, body: older)
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.serverHello(legacy) }
    }

    @Test func `a request for another share that does not hold one group is refused`() throws {
        for octets in [[], [0], [0, 24, 0]] as [[UInt8]] {
            let group = try Extension.Data(type: .keyShare, data: Self.bytes(octets))
            #expect(throws: TLS.Error.aborted(.decodeError)) { try Base.answer(to: Base.request([Base.modern(), group])) }
        }
    }

    @Test func `48 random bytes that are no P-384 scalar are drawn again`() throws {
        let scalar = [UInt8](0x40...0x6F)
        let chunks = [[UInt8](0x00...0x1F), [UInt8](0x20...0x3F), [UInt8](repeating: 0xFF, count: 48), [UInt8](repeating: 0, count: 48), scalar]
        let script = TLS.Client.Test.Script(chunks: chunks)
        var handshake = try Self.handshake(TLS.Client(verification: .unverified, random: script, time: { nil }))
        var shares = try handshake.shares()
        try handshake.generate(.secp384r1, in: &shares)
        let key = try NIST.FIPS.`186`.ECDSA.P384.PrivateKey(rawRepresentation: scalar)
        #expect(try shares.entry(for: .secp384r1).keyExchange.map(\.underlying) == key.publicKey.uncompressed)
    }

    @Test func `a TLS 1.3 server that names no version, another version or half of one is refused`() throws {
        let handshake = try Base.handshake()
        let older = Extension.SupportedVersions.ServerHello(selectedVersion: .tls1_2).extensionData
        let half = try Extension.Data(type: .supportedVersions, data: Self.bytes([3]))
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.selectVersion(in: []) }
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.selectVersion(in: [older]) }
        #expect(throws: TLS.Error.aborted(.decodeError)) { try handshake.selectVersion(in: [half]) }
        var due = handshake
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try due.serverHello(Base.hello(echo: Base.session, [older]).message) }
        #expect(throws: Never.self) { try handshake.selectVersion(in: [Base.modern()]) }
    }

    @Test func `a server hello without a share, with half of one or with one of another group is refused`() throws {
        let handshake = try Base.handshake()
        let half = try Extension.Data(type: .keyShare, data: Self.bytes([0]))
        let entry = try Extension.KeyShare.Entry(group: .secp384r1, keyExchange: Self.bytes([4]))
        let other = try Extension.Data(type: .keyShare, data: Extension.KeyShare.ServerHello(serverShare: entry).extensionData.data)
        #expect(throws: TLS.Error.aborted(.missingExtension)) { try handshake.share(of: Base.hello(echo: [], [Base.modern()]), among: TLS.Handshake.Shares.shared) }
        #expect(throws: TLS.Error.aborted(.decodeError)) { try handshake.share(of: Base.hello(echo: [], [half]), among: TLS.Handshake.Shares.shared) }
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.share(of: Base.hello(echo: [], [other]), among: TLS.Handshake.Shares.shared) }
    }

    @Test func `a share that is no point, or of a group the client has no key for, gives no secret`() throws {
        var handshake = try Base.handshake()
        let shares = try handshake.shares()
        for (group, count) in [(Extension.NamedGroup.secp256r1, 65), (.secp256r1, 1), (.x25519, 32), (.secp384r1, 97), (.secp521r1, 133)] {
            let share = try Extension.KeyShare.Entry(group: group, keyExchange: Self.bytes([UInt8](repeating: 0, count: count)))
            #expect(throws: TLS.Error.aborted(.illegalParameter)) { try shares.secret(with: share) }
        }
    }

    @Test func `a client has no share to send of a group it holds no key for`() throws {
        var handshake = try Base.handshake()
        var shares = try handshake.shares()
        for group in [Extension.NamedGroup.secp384r1, .secp521r1] {
            #expect(throws: TLS.Error.aborted(.internalError)) { try shares.entry(for: group) }
        }
        try handshake.generate(.secp384r1, in: &shares)
        #expect(try shares.entry(for: .secp384r1).keyExchange.count == 97)
        #expect(throws: TLS.Error.aborted(.illegalParameter)) {
            try shares.secret(with: Extension.KeyShare.Entry(group: .secp384r1, keyExchange: Self.bytes([4])))
        }
    }

    @Test func `a protocol the client did not offer, or none, is refused`() throws {
        let handshake = try Base.handshake()
        let other = try IETF.RFC.`7301`.Extension(protocols: [.init("other")]).extensionData
        let half = try Extension.Data(type: .alpn, data: Self.bytes([0]))
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.negotiated(in: [other]) }
        #expect(throws: TLS.Error.aborted(.decodeError)) { try handshake.negotiated(in: [half]) }
        let offered = try IETF.RFC.`7301`.Extension(protocols: [.http1_1]).extensionData
        #expect(try handshake.negotiated(in: [offered]) == .http1_1)
    }
}

extension `TLS.Handshake Tests`.Refusals {
    @Test func `a certificate message with a context, or an empty one, is refused`() throws {
        let handshake = try Base.handshake()
        let entry = try IETF.RFC.`9846`.Handshake.Certificate.Entry(certificateData: Self.bytes(Self.contents(TLS.Fixture.leaf)))
        let context = try IETF.RFC.`9846`.Handshake.Certificate(certificateRequestContext: Self.bytes([1]), certificateList: [entry])
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.certificate(context.message) }
        let empty = try IETF.RFC.`9846`.Handshake.Certificate(certificateRequestContext: [], certificateList: [])
        #expect(throws: TLS.Error.certificate(.empty)) { try handshake.certificate(empty.message) }
    }

    @Test func `a chain is not judged without a time`() throws {
        let trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        let handshake = try Self.handshake(TLS.Client(verification: .trusted(trust), random: TLS.Fixture.Counter(), time: { nil }))
        let chain = try [TLS.Fixture.leaf, TLS.Fixture.intermediate].map { try Self.bytes(Self.contents($0)) }
        #expect(throws: TLS.Error.aborted(.internalError)) { try handshake.leaf(of: chain) }
    }

    @Test func `a signature by another key, or with a scheme that is not for a handshake, is refused`() throws {
        var handshake = try Base.handshake()
        let key = try Self.info(TLS.Fixture.leaf)
        let forged = try TLS.Signature.sign([1], key: TLS.Client.Identity.Test.identity().key)
        func verify(_ scheme: Extension.SignatureScheme) throws -> IETF.RFC.`9846`.Handshake.Message {
            try IETF.RFC.`9846`.Handshake.CertificateVerify(algorithm: scheme, signature: Self.bytes(forged)).message
        }
        #expect(throws: TLS.Error.certificate(.signature)) { try handshake.certificateVerify(verify(.ecdsaSecp256r1Sha256), key: key) }
        #expect(throws: TLS.Error.aborted(.illegalParameter)) { try handshake.certificateVerify(verify(.rsaPkcs1Sha256), key: key) }
    }

    @Test func `a Finished with another code, or a part of the right one, is refused`() throws {
        var handshake = try Base.handshake()
        let code = try handshake.verifyData(secret: Base.session)
        var other = code
        other[31] = Byte(other[31].underlying ^ 1)
        for body in [other, Array(code.dropLast()), code + Self.bytes([0])] {
            let finished = try IETF.RFC.`9846`.Handshake.Message(type: .finished, body: body)
            #expect(throws: TLS.Error.aborted(.decryptError)) { try handshake.finished(finished, secret: Base.session) }
        }
        let finished = try IETF.RFC.`9846`.Handshake.Message(type: .finished, body: code)
        #expect(throws: Never.self) { try handshake.finished(finished, secret: Base.session) }
    }

    @Test func `a TLS 1.2 Finished with another code, or a part of the right one, is refused`() throws {
        let handshake = try Base.handshake()
        let primary = try IETF.RFC.`5246`.MasterSecret(bytes: Self.bytes([UInt8](repeating: 0, count: 48)))
        let code = IETF.RFC.`5246`.Handshake.Finished(
            sender: .server,
            masterSecret: primary,
            handshakeHash: handshake.transcript.hash(using: TLS.Suite.witness),
            prf: TLS.Suite.prf
        ).verifyData
        var other = code
        other[0] = Byte(other[0].underlying ^ 0x80)
        for body in [other, Array(code.dropLast()), code + Self.bytes([0])] {
            let finished = try IETF.RFC.`9846`.Handshake.Message(type: .finished, body: body)
            #expect(throws: TLS.Error.aborted(.decryptError)) { try handshake.legacyFinished(finished, primary: primary) }
        }
        let finished = try IETF.RFC.`9846`.Handshake.Message(type: .finished, body: code)
        #expect(throws: Never.self) { try handshake.legacyFinished(finished, primary: primary) }
    }

    struct Dry: Random.Generator {
        mutating func fill(_ bytes: inout MutableRawSpan) throws(Random.Error) { throw .entropyNotReady }
    }

    @Test func `a generator that fails ends the handshake with its error`() throws {
        var handshake = try Self.handshake(TLS.Client(verification: .unverified, random: Dry(), time: { nil }))
        #expect(throws: TLS.Error.random(.entropyNotReady)) { try handshake.shares() }
    }

    @Test func `a hello that its format cannot hold is an internal error`() throws {
        let handshake = try Base.handshake()
        #expect(throws: TLS.Error.aborted(.internalError)) { try handshake.clientHello(random: [], shares: []) }
    }
}

extension `TLS.Handshake Tests`.Refusals {
    static func client(_ identity: TLS.Client.Identity?) -> TLS.Client {
        TLS.Client(verification: .unverified, identity: identity, random: TLS.Fixture.Counter(), time: { nil })
    }

    static func request(_ extensions: [Extension.Data]) throws -> IETF.RFC.`9846`.Handshake.CertificateRequest {
        try IETF.RFC.`9846`.Handshake.CertificateRequest(certificateRequestContext: bytes([7]), extensions: extensions)
    }

    static func identity(adding certificates: [[UInt8]] = []) throws -> TLS.Client.Identity {
        let identity = try TLS.Client.Identity.Test.identity()
        return try TLS.Client.Identity(certificates: identity.certificates + certificates, key: identity.key)
    }

    @Test func `a certificate is given only to a server that takes its signature`() throws {
        var handshake = try Self.handshake(Self.client(Self.identity()))
        let taken = try Extension.SignatureAlgorithms(supportedSignatureAlgorithms: [.ecdsaSecp256r1Sha256]).extensionData
        let other = try Extension.SignatureAlgorithms(supportedSignatureAlgorithms: [.rsaPssRsaeSha256]).extensionData
        let empty = try IETF.RFC.`9846`.Handshake.Certificate(certificateRequestContext: Self.bytes([7]), certificateList: []).message.bytes
        #expect(try handshake.authenticate(Self.request([other])) == [empty])
        #expect(try handshake.authenticate(Self.request([taken])).count == 2)
    }

    @Test func `a certificate request that does not say its signatures is refused`() throws {
        let handshake = try Self.handshake(Self.client(nil))
        let half = try Extension.Data(type: .signatureAlgorithms, data: Self.bytes([0]))
        let request = IETF.RFC.`9846`.Handshake.CertificateRequest.self
        let missing = try request.init(binary: Self.bytes([0, 0, 0]))
        #expect(throws: TLS.Error.aborted(.missingExtension)) { try handshake.schemes(of: missing) }
        #expect(throws: TLS.Error.aborted(.decodeError)) {
            try handshake.schemes(of: request.init(binary: Self.bytes([0, 0, 5, 0, 13, 0, 1]) + half.data))
        }
    }

    @Test func `an identity with an empty certificate cannot be sent, in TLS 1.3 and in TLS 1.2`() throws {
        var handshake = try Self.handshake(Self.client(Self.identity(adding: [[]])))
        let taken = try Extension.SignatureAlgorithms(supportedSignatureAlgorithms: [.ecdsaSecp256r1Sha256]).extensionData
        #expect(throws: TLS.Error.aborted(.internalError)) { try handshake.authenticate(Self.request([taken])) }
        let shares = try handshake.shares()
        let params = try IETF.RFC.`8422`.ServerECDHParams(namedCurve: .x25519, point: shares.entries()[0].keyExchange)
        let asked = try IETF.RFC.`5246`.Handshake.CertificateRequest(
            certificateTypes: [TLS.Handshake.Legacy.ecdsaSign],
            supportedSignatureAlgorithms: [.ecdsaSecp256r1Sha256]
        )
        #expect(throws: TLS.Error.aborted(.internalError)) {
            try handshake.keys(Self.ephemeral(), params: params, shares: shares, requested: asked)
        }
    }

    @Test func `a TLS 1.2 server gets a certificate only where it takes its type and its signature`() throws {
        let identity = try Self.identity()
        let handshake = try Self.handshake(Self.client(identity))
        func asked(_ type: UInt8, _ scheme: Extension.SignatureScheme) throws -> IETF.RFC.`5246`.Handshake.CertificateRequest {
            try IETF.RFC.`5246`.Handshake.CertificateRequest(
                certificateTypes: [.init(rawValue: Byte(type))],
                supportedSignatureAlgorithms: [scheme]
            )
        }
        #expect(try handshake.identity(for: asked(64, .ecdsaSecp256r1Sha256)) == identity)
        #expect(try handshake.identity(for: asked(1, .ecdsaSecp256r1Sha256)) == nil)
        #expect(try handshake.identity(for: asked(64, .rsaPkcs1Sha256)) == nil)
    }

    @Test func `a TLS 1.2 server that agrees on a group the client did not offer, or on a point that is none, is refused`() throws {
        var handshake = try Base.handshake()
        let shares = try handshake.shares()
        for group in [Extension.NamedGroup.secp384r1, .secp521r1] {
            let params = try IETF.RFC.`8422`.ServerECDHParams(namedCurve: group, point: Self.bytes([4]))
            #expect(throws: TLS.Error.aborted(.illegalParameter)) {
                try handshake.keys(Self.ephemeral(), params: params, shares: shares, requested: nil)
            }
        }
    }
}

extension `TLS.Handshake Tests`.Refusals {
    static func legacy(suite: UInt16 = 0xC02B, _ extensions: [(type: Extension.Data, data: [UInt8])]) throws -> IETF.RFC.`9846`.Handshake.ServerHello {
        try Base.hello(
            echo: [],
            suite: IETF.RFC.`9846`.CipherSuite(rawValue: suite),
            extensions.map { try Extension.Data(type: $0.type.type, data: bytes($0.data)) }
        )
    }

    @Test func `a TLS 1.2 server hello with an unknown suite or an extension that is not right is refused`() throws {
        var handshake = try Base.handshake()
        let extended = try IETF.RFC.`7627`.Extension().extensionData
        let initial = try IETF.RFC.`5746`.Extension.initial.extensionData
        let formats = try IETF.RFC.`8422`.PointFormats.uncompressed.extensionData
        handshake.offered += [initial.type, formats.type]
        let client = handshake
        func refusal(suite: UInt16 = 0xC02B, _ more: [(type: Extension.Data, data: [UInt8])]) throws -> TLS.Error? {
            let hello = try Self.legacy(suite: suite, [(extended, [])] + more)
            do throws(TLS.Error) { _ = try client.legacy(hello) } catch { return error }
            return nil
        }
        #expect(try refusal([(initial, [0]), (formats, [1, 0])]) == nil)
        #expect(try refusal([(Extension.Data(type: .init(rawValue: 0x1234), data: []), [])]) == .aborted(.unsupportedExtension))
        #expect(try refusal(suite: 0x1301, []) == .aborted(.illegalParameter))
        #expect(try refusal([(initial, [5])]) == .aborted(.decodeError))
        #expect(try refusal([(initial, [1, 9])]) == .aborted(.handshakeFailure))
        #expect(try refusal([(formats, [5])]) == .aborted(.decodeError))
        #expect(try refusal([(formats, [1, 1])]) == .aborted(.illegalParameter))
        #expect(throws: TLS.Error.aborted(.decodeError)) { try client.legacy(Self.legacy([(extended, [1])])) }
        handshake.clientRandom = []
        #expect(throws: TLS.Error.aborted(.internalError)) { try handshake.legacy(Self.legacy([(extended, [])])) }
    }

    static func exchange(
        _ group: Extension.NamedGroup,
        _ scheme: Extension.SignatureScheme,
        signature: [UInt8] = [1]
    ) throws -> IETF.RFC.`9846`.Handshake.Message {
        try IETF.RFC.`8422`.Handshake.ServerKeyExchange(
            params: .init(namedCurve: group, point: bytes([UInt8](repeating: 9, count: 32))),
            signed: .init(algorithm: scheme, signature: bytes(signature))
        ).message
    }

    @Test func `a key exchange with a group, a scheme or a signature that does not fit is refused`() throws {
        var handshake = try Base.handshake()
        let key = try Self.info(TLS.Fixture.leaf)
        let ecdsa = try Self.ephemeral()
        let rsa = try Self.ephemeral(suite: .ecdheRsaWithAes128GcmSha256)
        let illegal = TLS.Error.aborted(.illegalParameter)
        #expect(throws: illegal) { try handshake.serverKeyExchange(Self.exchange(.secp521r1, .ecdsaSecp256r1Sha256), legacy: ecdsa, key: key) }
        #expect(throws: illegal) { try handshake.serverKeyExchange(Self.exchange(.x25519, .init(rawValue: 0x0603)), legacy: ecdsa, key: key) }
        #expect(throws: illegal) { try handshake.serverKeyExchange(Self.exchange(.x25519, .rsaPkcs1Sha256), legacy: ecdsa, key: key) }
        #expect(throws: illegal) { try handshake.serverKeyExchange(Self.exchange(.x25519, .ecdsaSecp256r1Sha256), legacy: rsa, key: key) }
        #expect(throws: TLS.Error.certificate(.signature)) {
            try handshake.serverKeyExchange(Self.exchange(.x25519, .ecdsaSecp256r1Sha256), legacy: ecdsa, key: key)
        }
    }
}
