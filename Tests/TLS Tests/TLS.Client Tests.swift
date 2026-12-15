import IETF_RFC_1123
import IETF_RFC_7301
import IO
import Kernel
import Socket
import Socket_Event
import TLS
import Testing

extension TLS.Client {
    @Suite(.timeLimit(.minutes(1))) struct Test {
        @Suite struct Unit {}
        @Suite struct `Edge Case` {}
    }
}

extension TLS.Client.Test {
    static func client(_ roots: Swift.String...) throws -> TLS.Client {
        TLS.Client(
            trust: TLS.Trust(certificates: try roots.map(TLS.Fixture.certificate)),
            random: TLS.Fixture.Counter(),
            time: { try? TLS.Fixture.time() }
        )
    }

    static func serve(_ session: TLS.Fixture.Session, on listener: Socket.TCP.Listener) async throws -> [UInt8] {
        let connection = try await listener.accept()
        var received: [UInt8] = []
        while received.count < 5 || received.count < 5 + (Int(received[3]) << 8 | Int(received[4])) {
            let bytes = try await connection.bytes()
            guard !bytes.isEmpty else { break }
            received += bytes
        }
        try await connection.send(TLS.Fixture.Session.octets(session.server))
        while true {
            let bytes = try await connection.bytes()
            guard !bytes.isEmpty else { break }
            received += bytes
        }
        await connection.close()
        return received
    }

    static func run(
        _ session: TLS.Fixture.Session,
        client: TLS.Client,
        host: Swift.String = "server.test"
    ) async throws -> (protocol: IETF.RFC.`7301`.ProtocolIdentifier?, reply: [UInt8], sent: [UInt8]) {
        let server = try IO<Socket.Capabilities>.events()
        let io = try IO<Socket.Capabilities>.events()
        let listener = try await Socket.TCP.Listener.bound(to: Kernel.Socket.Address.IPv4.loopback(port: 0), io: server)
        let port = try await listener.port()
        async let served = serve(session, on: listener)
        let socket = try await Socket.TCP.Connection.connect(to: Kernel.Socket.Address.IPv4.loopback(port: port), io: io)
        var connection: TLS.Connection
        do {
            connection = try await client.connect(socket, to: .dns(IETF.RFC.`1123`.Domain(host)))
        } catch {
            _ = try await served
            throw error
        }
        let negotiated = connection.negotiated
        try await connection.write(Array("hello\n".utf8).map { Byte($0) })
        var reply: [UInt8] = []
        while !reply.contains(UInt8(ascii: "\n")), let bytes = try await connection.read() {
            reply += bytes.map(\.underlying)
        }
        await connection.close()
        return (negotiated, reply, try await served)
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

extension TLS.Client.Test.`Edge Case` {
    @Test
    func `A server whose chain reaches no trusted root is refused`() async throws {
        await #expect {
            _ = try await TLS.Client.Test.run(.ecdsa, client: TLS.Client.Test.client(TLS.Fixture.rsaRoot))
        } throws: { error in
            guard case TLS.Error.certificate(.unknownIssuer) = error else { return false }
            return true
        }
    }
}
