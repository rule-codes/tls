import Byte
import IETF_RFC_1123
import IETF_RFC_9525
import IETF_RFC_9846
import Standard_Library_Extensions_Test_Support
import Stream
import Stream_Test_Support
import TLS
import Testing

extension TLS.Client {
    @Suite(.hang) struct `Retry Tests` {}
}

extension TLS.Client.`Retry Tests` {
    static let cookie = [Byte](repeating: Byte(0x43 as UInt8), count: 6)

    static func hello(on stream: inout Stream.Memory.Duplex) async throws -> IETF.RFC.`9846`.Handshake.ClientHello {
        var received: [UInt8] = []
        while true {
            while received.count >= 5, received.count >= 5 + (Int(received[3]) << 8 | Int(received[4])) {
                let end = 5 + (Int(received[3]) << 8 | Int(received[4]))
                if received[0] == 22 {
                    return try IETF.RFC.`9846`.Handshake.ClientHello(binary: received[9..<end].map { Byte($0) })
                }
                received.removeFirst(end)
            }
            received += try #require(try await stream.reader.octets())
        }
    }

    static func serve(on stream: inout Stream.Memory.Duplex) async throws -> [Byte]? {
        let first = try await hello(on: &stream)
        let request = try IETF.RFC.`9846`.Handshake.ServerHello(
            legacyVersion: .tls1_2,
            random: IETF.RFC.`9846`.Handshake.ServerHello.helloRetryRequestRandom,
            legacySessionIDEcho: first.legacySessionID,
            cipherSuite: .aes128GcmSha256,
            extensions: [
                IETF.RFC.`9846`.Extension.SupportedVersions.ServerHello(selectedVersion: .tls1_3).extensionData,
                IETF.RFC.`9846`.Extension.Cookie(cookie: Self.cookie).extensionData,
            ]
        ).message.bytes
        let header: [UInt8] = [22, 3, 3, UInt8(request.count >> 8), UInt8(request.count & 0xFF)]
        try await stream.writer.send(header + request.map { UInt8(bitPattern: $0) })
        let second = try await hello(on: &stream)
        try await stream.writer.send([21, 3, 3, 0, 2, 2, 40])
        guard let echoed = second.extensions.first(where: { $0.type == .cookie }) else { return nil }
        return try IETF.RFC.`9846`.Extension.Cookie(binary: echoed.data).cookie
    }

    @Test
    func `a server's request for a cookie is answered with a second ClientHello that carries it`() async throws {
        let client = TLS.Client(verification: .unverified, random: TLS.Fixture.Counter(), time: { nil })
        let reference = IETF.RFC.`9525`.Reference.dns(try IETF.RFC.`1123`.Domain("server.test"))
        let ends = Stream.Memory.pair(capacity: 65_536)
        var server = ends.second
        async let answered = Self.serve(on: &server)
        var refused = false
        do throws(TLS.Failure<Stream.Memory.Failure>) {
            let connection = try await client.connect(ends.first, to: reference)
            await connection.stream.close()
        } catch {
            refused = true
        }
        #expect(refused)
        #expect(try await answered == Self.cookie)
    }
}
