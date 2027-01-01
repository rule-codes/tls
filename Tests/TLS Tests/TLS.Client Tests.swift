import Byte
import IETF_RFC_1123
import IETF_RFC_7301
import IETF_RFC_791
import IETF_RFC_9525
import IETF_RFC_9846
import NIST_FIPS_186
import Random
import Standard_Library_Extensions_Test_Support
import Stream
import Stream_Test_Support
import TLS
import Testing

extension TLS.Client {
    @Suite(.hang) struct Test {
        @Suite struct Unit {}
        @Suite struct `Edge Case` {}
    }
}

extension TLS.Client.Test {
    static func client(_ roots: Swift.String..., protocols: [IETF.RFC.`7301`.ProtocolIdentifier] = [.http1_1]) throws -> TLS.Client {
        TLS.Client(
            verification: .trusted(TLS.Trust(certificates: try roots.map(TLS.Fixture.certificate))),
            protocols: protocols,
            random: TLS.Fixture.Counter(),
            time: { TLS.Fixture.now() }
        )
    }

    static func run(
        _ session: TLS.Fixture.Session,
        client: TLS.Client,
        reference: IETF.RFC.`9525`.Reference? = nil
    ) async throws -> (protocol: IETF.RFC.`7301`.ProtocolIdentifier?, reply: [UInt8], sent: [UInt8]) {
        let reference = try reference ?? .dns(IETF.RFC.`1123`.Domain("server.test"))
        var ends = Stream.Memory.pair(capacity: 65_536)
        var server = ends.second
        async let served = TLS.Fixture.serve(session, on: &server)
        if session.prelude {
            try await ends.first.writer.send(TLS.Fixture.Session.request)
            #expect(try await ends.first.reader.octets(atMost: 1) == [UInt8(ascii: "S")])
        }
        let connection: TLS.Connection<Stream.Memory.Reader, Stream.Memory.Writer>
        do throws(TLS.Failure<Stream.Memory.Failure>) {
            connection = try await client.connect(ends.first, to: reference)
        } catch {
            _ = await served
            throw error
        }
        let negotiated = connection.negotiated
        var stream = connection.stream
        try await stream.writer.send(Array("hello\n".utf8))
        var reply: [UInt8] = []
        while !reply.contains(UInt8(ascii: "\n")), let octets = try await stream.reader.octets() { reply += octets }
        try await stream.writer.finish()
        let sent = await served
        await stream.reader.close()
        return (negotiated, reply, sent)
    }
}

extension TLS.Client.Test.Unit {
    @Test
    func `A handshake with a local server over an ECDSA chain carries data both ways`() async throws {
        let session = TLS.Fixture.Session.ecdsa
        let result = try await TLS.Client.Test.run(session, client: TLS.Client.Test.client(TLS.Fixture.root))
        #expect(result.protocol == IETF.RFC.`7301`.ProtocolIdentifier.http1_1)
        #expect(result.reply == Array("olleh\n".utf8))
        #expect(result.sent == TLS.Fixture.Session.octets(session.client))
    }

    @Test
    func `A handshake with a local server over an RSA leaf verifies RSA-PSS and PKCS #1`() async throws {
        let session = TLS.Fixture.Session.rsa
        let result = try await TLS.Client.Test.run(session, client: TLS.Client.Test.client(TLS.Fixture.rsaRoot))
        #expect(result.protocol == IETF.RFC.`7301`.ProtocolIdentifier.http1_1)
        #expect(result.reply == Array("olleh\n".utf8))
        #expect(result.sent == TLS.Fixture.Session.octets(session.client))
    }
}

extension TLS.Client.Test.Unit {
    @Test
    func `A handshake after bytes on the open connection, without verification and without ALPN, to an address`() async throws {
        let session = TLS.Fixture.Session.unverified
        let client = TLS.Client(verification: .unverified, protocols: [], random: TLS.Fixture.Counter(), time: { nil })
        let result = try await TLS.Client.Test.run(session, client: client, reference: .ipv4(.init(rawValue: 0x7F00_0001)))
        #expect(result.protocol == nil)
        #expect(result.reply == Array("olleh\n".utf8))
        #expect(result.sent == TLS.Fixture.Session.octets(session.client))
    }

    @Test
    func `A server that asks for a client certificate gets an empty Certificate and the protocol it selected`() async throws {
        let session = TLS.Fixture.Session.requested
        let postgresql = try IETF.RFC.`7301`.ProtocolIdentifier("postgresql")
        let client = try TLS.Client.Test.client(TLS.Fixture.requestRoot, protocols: [postgresql])
        let result = try await TLS.Client.Test.run(session, client: client)
        #expect(result.protocol == postgresql)
        #expect(result.reply == Array("olleh\n".utf8))
        #expect(result.sent == TLS.Fixture.Session.octets(session.client))
    }
}

extension TLS.Client.Test.Unit {
    @Test
    func `A client given no clock reads the system time`() {
        #expect(TLS.Client(verification: .unverified).time() != nil)
        #expect(TLS.Client(verification: .unverified, random: TLS.Fixture.Counter()).time() != nil)
    }
}

extension TLS.Client.Test.`Edge Case` {
    @Test
    func `A server whose certificate reaches no trusted root is accepted without verification`() async throws {
        let session = TLS.Fixture.Session.ecdsa
        let client = TLS.Client(verification: .unverified, random: TLS.Fixture.Counter(), time: { nil })
        let result = try await TLS.Client.Test.run(session, client: client)
        #expect(result.reply == Array("olleh\n".utf8))
        #expect(result.sent == TLS.Fixture.Session.octets(session.client))
    }

    @Test
    func `A server whose chain reaches no trusted root is refused`() async throws {
        await #expect {
            _ = try await TLS.Client.Test.run(.ecdsa, client: TLS.Client.Test.client(TLS.Fixture.rsaRoot))
        } throws: { error in
            guard case TLS.Failure<Stream.Memory.Failure>.right(.certificate(.unknownIssuer)) = error else { return false }
            return true
        }
    }
}

extension TLS.Client.Test.Unit {
    @Test
    func `A handshake over a P-384 chain signed with ecdsa-with-SHA384 verifies ecdsa_secp384r1_sha384`() async throws {
        let session = TLS.Fixture.Session.p384
        let result = try await TLS.Client.Test.run(session, client: TLS.Client.Test.client(TLS.Fixture.p384Root))
        #expect(result.protocol == IETF.RFC.`7301`.ProtocolIdentifier.http1_1)
        #expect(result.reply == Array("olleh\n".utf8))
        #expect(result.sent == TLS.Fixture.Session.octets(session.client))
    }

    @Test
    func `A handshake over an RSA leaf signed with sha512WithRSAEncryption is accepted`() async throws {
        let session = TLS.Fixture.Session.sha512
        let result = try await TLS.Client.Test.run(session, client: TLS.Client.Test.client(TLS.Fixture.sha512Root))
        #expect(result.protocol == IETF.RFC.`7301`.ProtocolIdentifier.http1_1)
        #expect(result.reply == Array("olleh\n".utf8))
        #expect(result.sent == TLS.Fixture.Session.octets(session.client))
    }
}

extension TLS.Client.Test.`Edge Case` {
    @Test(arguments: [
        (TLS.Fixture.Session.p384Flipped, TLS.Fixture.p384Root),
        (TLS.Fixture.Session.sha512Flipped, TLS.Fixture.sha512Root),
    ])
    func `A chain with one flipped signature byte is refused`(_ session: TLS.Fixture.Session, _ root: Swift.String) async throws {
        await #expect {
            _ = try await TLS.Client.Test.run(session, client: TLS.Client.Test.client(root))
        } throws: { error in
            guard case TLS.Failure<Stream.Memory.Failure>.right(.certificate(.path)) = error else { return false }
            return true
        }
    }
}

extension TLS.Client.Test.Unit {
    @Test
    func `A handshake where the server picks secp256r1 agrees with P-256`() async throws {
        let session = TLS.Fixture.Session.p256
        let result = try await TLS.Client.Test.run(session, client: TLS.Client.Test.client(TLS.Fixture.root))
        #expect(result.protocol == IETF.RFC.`7301`.ProtocolIdentifier.http1_1)
        #expect(result.reply == Array("olleh\n".utf8))
        #expect(result.sent == TLS.Fixture.Session.octets(session.client))
    }
}

extension TLS.Client.Test {
    struct Script: Random.Generator {
        var chunks: [[UInt8]]

        mutating func fill(_ bytes: inout MutableRawSpan) throws(Random.Error) {
            let chunk = chunks.removeFirst()
            precondition(chunk.count == bytes.byteCount)
            for (index, octet) in chunk.enumerated() {
                bytes.storeBytes(of: octet, toByteOffset: index, as: UInt8.self)
            }
        }
    }

    static func hello(of client: TLS.Client) async throws -> IETF.RFC.`9846`.Handshake.ClientHello {
        let ends = Stream.Memory.pair(capacity: 65_536)
        var server = ends.second
        async let first = refuse(on: &server)
        do {
            _ = try await client.connect(ends.first, to: .dns(IETF.RFC.`1123`.Domain("server.test")))
        } catch {}
        let record = await first
        return try IETF.RFC.`9846`.Handshake.ClientHello(binary: record[9...].map { Byte($0) })
    }

    static func refuse(on stream: inout Stream.Memory.Duplex) async -> [UInt8] {
        var received: [UInt8] = []
        while received.count < 5 || received.count < 5 + (Int(received[3]) << 8 | Int(received[4])) {
            do {
                guard let octets = try await stream.reader.octets() else { break }
                received += octets
            } catch {
                break
            }
        }
        do {
            try await stream.writer.send([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
        } catch {}
        return received
    }
}

extension TLS.Client.Test.`Edge Case` {
    @Test
    func `32 random bytes that are no P-256 scalar are drawn again`() async throws {
        let scalar = [UInt8](0x40...0x5F)
        let client = TLS.Client(
            verification: .unverified,
            random: TLS.Client.Test.Script(chunks: [[UInt8](0x00...0x1F), [UInt8](repeating: 0xFF, count: 32), scalar, [UInt8](0x60...0x7F), [UInt8](0x80...0x9F)]),
            time: { nil }
        )
        let hello = try await TLS.Client.Test.hello(of: client)
        let data = try #require(hello.extensions.first { $0.type == .keyShare })
        let shares = try IETF.RFC.`9846`.Extension.KeyShare.ClientHello(binary: data.data).clientShares
        #expect(shares.map(\.group) == [.x25519, .secp256r1])
        let key = try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(rawRepresentation: scalar)
        #expect(shares[1].keyExchange.map(\.underlying) == key.publicKey.uncompressed)
        #expect(hello.random.map(\.underlying) == [UInt8](0x60...0x7F))
        #expect(hello.legacySessionID.map(\.underlying) == [UInt8](0x80...0x9F))
    }
}

extension TLS.Client.Test {
    static func pinned(_ keys: Swift.String...) throws -> TLS.Client {
        var trust = TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])
        let host = try IETF.RFC.`1123`.Domain("server.test")
        let pinned = Set(try keys.map(TLS.Trust.Test.key))
        trust.pins = [try #require(TLS.Trust.Pin(host: host, keys: pinned))]
        return TLS.Client(verification: .trusted(trust), random: TLS.Fixture.Counter(), time: { TLS.Fixture.now() })
    }
}

extension TLS.Client.Test.Unit {
    @Test(arguments: [TLS.Fixture.Session.ecdsa, .legacy])
    func `A replayed handshake of either version completes where a pin is met`(_ session: TLS.Fixture.Session) async throws {
        let client = try TLS.Client.Test.pinned(TLS.Trust.Test.otherKey, TLS.Trust.Test.rootKey)
        let result = try await TLS.Client.Test.run(session, client: client)
        #expect(result.reply == Array("olleh\n".utf8))
    }
}

extension TLS.Client.Test.`Edge Case` {
    @Test(arguments: [TLS.Fixture.Session.ecdsa, .legacy])
    func `A replayed handshake of either version fails with the keys seen where no pin is met`(
        _ session: TLS.Fixture.Session
    ) async throws {
        let client = try TLS.Client.Test.pinned(TLS.Trust.Test.otherKey)
        let seen = try TLS.Trust.Test.seen()
        await #expect {
            _ = try await TLS.Client.Test.run(session, client: client)
        } throws: { error in
            guard case TLS.Failure<Stream.Memory.Failure>.right(.certificate(let failure)) = error else { return false }
            return failure == seen
        }
    }
}
