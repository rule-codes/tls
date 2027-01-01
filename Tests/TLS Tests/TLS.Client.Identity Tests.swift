import IETF_RFC_1123
import IETF_RFC_5280
import IETF_RFC_5480
import IETF_RFC_7301
import IETF_RFC_7468
import IETF_RFC_9846
import ISO_8824_1
import ISO_8825_1
import Standard_Library_Extensions_Test_Support
import Stream
import Stream_Test_Support
import TLS
import Testing

extension TLS.Client.Identity {
    @Suite(.hang) struct Test {
        @Suite struct Unit {}
        @Suite struct `Edge Case` {}
    }
}

extension TLS.Client.Identity.Test {
    static func client(identity: TLS.Client.Identity?) throws -> TLS.Client {
        TLS.Client(
            verification: .trusted(TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.authenticationRoot)])),
            identity: identity,
            random: TLS.Fixture.Counter(),
            time: { TLS.Fixture.now() }
        )
    }

    static func identity() throws -> TLS.Client.Identity {
        try TLS.Client.Identity(chain: Array(TLS.Fixture.clientCertificate.utf8), key: Array(TLS.Fixture.clientKey.utf8))
    }
}

extension TLS.Client.Identity.Test.Unit {
    @Test
    func `A server that requires a client certificate gets the chain and an ECDSA P-256 CertificateVerify`() async throws {
        let session = TLS.Fixture.Session.authenticated
        let client = try TLS.Client.Identity.Test.client(identity: TLS.Client.Identity.Test.identity())
        let result = try await TLS.Client.Test.run(session, client: client)
        #expect(result.protocol == IETF.RFC.`7301`.ProtocolIdentifier.http1_1)
        #expect(result.reply == Array("olleh\n".utf8))
        #expect(result.sent == TLS.Fixture.Session.octets(session.client))
    }
}

extension TLS.Client.Identity.Test.Unit {
    @Test
    func `An EC private key that names no curve takes the curve of the leaf`() throws {
        _ = try TLS.Client.Identity(
            chain: Array(TLS.Fixture.clientCertificate.utf8),
            key: Array(TLS.Fixture.unnamedCurveKey.utf8)
        )
    }
}

extension TLS.Client.Identity.Test.`Edge Case` {
    @Test
    func `A server that requires a client certificate and gets an empty Certificate sends certificate_required, and then gets nothing more`() async throws {
        let session = TLS.Fixture.Session.unauthenticated
        let client = try TLS.Client.Identity.Test.client(identity: nil)
        let ends = Stream.Memory.pair(capacity: 65_536)
        var server = ends.second
        async let served = TLS.Fixture.serve(session, on: &server)
        let connection = try await client.connect(ends.first, to: .dns(IETF.RFC.`1123`.Domain("server.test")))
        var stream = connection.stream
        await #expect {
            _ = try await stream.reader.octets()
        } throws: { error in
            guard case TLS.Failure<Stream.Memory.Failure>.right(.alert(let description)) = error else { return false }
            return description == IETF.RFC.`9846`.Alert.Description.certificateRequired
        }
        await stream.close()
        #expect(await served == TLS.Fixture.Session.octets(session.client))
    }

    @Test
    func `An RSA private key is refused with its kind`() throws {
        #expect {
            _ = try TLS.Client.Identity(chain: Array(TLS.Fixture.clientCertificate.utf8), key: Array(TLS.Fixture.rsaKey.utf8))
        } throws: { error in
            guard case TLS.Client.Identity.Error.unsupported(.rsa) = error else { return false }
            return true
        }
    }
}

extension TLS.Client.Identity.Test {
    static func failure(chain: Swift.String = TLS.Fixture.clientCertificate, key: Swift.String = TLS.Fixture.clientKey) -> TLS.Client.Identity.Error? {
        do throws(TLS.Client.Identity.Error) { _ = try TLS.Client.Identity(chain: Array(chain.utf8), key: Array(key.utf8)) } catch { return error }
        return nil
    }

    static func chain(_ change: (inout IETF.RFC.`5280`.TBSCertificate) throws -> Void) throws -> Swift.String {
        try TLS.Fixture.block("CERTIFICATE", TLS.Fixture.encoded(TLS.Fixture.altered(TLS.Fixture.clientCertificate, change)))
    }

    static func isMalformed(_ error: TLS.Client.Identity.Error?) -> Bool {
        guard case .malformed? = error else { return false }
        return true
    }
}

extension TLS.Client.Identity.Test.Unit {
    @Test
    func `A key file may hold other blocks before its key`() {
        #expect(TLS.Client.Identity.Test.failure(key: TLS.Fixture.clientCertificate + "\n" + TLS.Fixture.clientKey) == nil)
    }
}

extension TLS.Client.Identity.Test.`Edge Case` {
    typealias Test = TLS.Client.Identity.Test

    @Test
    func `A chain or a key that is not there is named`() {
        #expect(Test.failure(chain: "") == .certificate)
        #expect(Test.failure(chain: TLS.Fixture.clientKey) == .certificate)
        #expect(Test.failure(key: TLS.Fixture.clientCertificate) == .missing)
    }

    @Test
    func `A text that is no PEM is refused as such`() {
        guard case .pem? = Test.failure(key: "-----BEGIN PRIVATE KEY-----\n") else {
            Issue.record("the text was taken")
            return
        }
    }

    @Test
    func `A key of another certificate, another curve or another kind is refused`() throws {
        #expect(Test.failure(key: TLS.Fixture.leafKey) == .mismatch)
        #expect(Test.failure(key: TLS.Fixture.p384LeafKey) == .unsupported(.curve(.secp384r1)))
        #expect(Test.failure(key: TLS.Fixture.block("RSA PRIVATE KEY", [0x30, 0])) == .unsupported(.rsa))
        let zero: [UInt8] = [0x30, 0x25, 2, 1, 1, 4, 0x20] + [UInt8](repeating: 0, count: 32)
        guard case .key? = Test.failure(key: TLS.Fixture.block("EC PRIVATE KEY", zero)) else {
            Issue.record("a key of zero was taken")
            return
        }
    }

    @Test
    func `A certificate for a key the client cannot sign with is refused`() throws {
        #expect(Test.failure(chain: TLS.Fixture.rsaLeaf) == .unsupported(.rsa))
        let ed25519: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 101, 112]
        #expect(try Test.failure(chain: Test.chain { $0.subjectPublicKeyInfo.algorithm.algorithm = ed25519 }) == .unsupported(.algorithm(ed25519)))
        let key = try Test.identity().key
        let p384 = try IETF.RFC.`7468`.Message(ascii: TLS.Fixture.p384Leaf).contents
        #expect(throws: TLS.Client.Identity.Error.unsupported(.curve(.secp384r1))) { try TLS.Client.Identity(certificates: [p384], key: key) }
    }

    @Test
    func `A certificate or a key that does not decode is refused as malformed`() throws {
        let null = ISO.`8825`.`1`.`Any`(derEncoded: try ISO.`8825`.`1`.DER.parse([5, 0]))
        #expect(Test.isMalformed(Test.failure(chain: TLS.Fixture.block("CERTIFICATE", [0x30]))))
        #expect(Test.isMalformed(Test.failure(key: TLS.Fixture.block("PRIVATE KEY", [0x30]))))
        #expect(try Test.isMalformed(Test.failure(chain: Test.chain { $0.subjectPublicKeyInfo.algorithm.parameters = nil })))
        #expect(try Test.isMalformed(Test.failure(chain: Test.chain { $0.subjectPublicKeyInfo.algorithm.parameters = null })))
        #expect(try Test.isMalformed(Test.failure(chain: Test.chain { $0.subjectPublicKeyInfo.subjectPublicKey = try .init(bytes: [9]) })))
    }
}
