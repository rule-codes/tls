import IETF_RFC_1123
import IETF_RFC_7301
import IETF_RFC_9846
import Stream
import Stream_Test_Support
import TLS
import Testing

extension TLS.Client.Identity {
    @Suite(.timeLimit(.minutes(1))) struct Test {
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
