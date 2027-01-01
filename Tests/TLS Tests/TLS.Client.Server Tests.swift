#if os(Linux)
    import IETF_RFC_7301
    import IETF_RFC_9846
    import Byte
    import TLS
    import Standard_Library_Extensions_Test_Support
    import Testing

    extension TLS.Client.Test {
        @Suite(.hang) struct Server {}
    }

    extension TLS.Client.Test.Server {
        static func group(_ server: [UInt8]) throws -> IETF.RFC.`9846`.Extension.NamedGroup {
            var records = server[...]
            while records.count > 5 {
                let length = Int(records[records.startIndex + 3]) << 8 | Int(records[records.startIndex + 4])
                let record = records.prefix(5 + length)
                records = records.dropFirst(5 + length)
                guard record.first == 0x16 else { continue }
                let hello = try IETF.RFC.`9846`.Handshake.ServerHello(binary: record.dropFirst(9).map { Byte($0) })
                guard !hello.isHelloRetryRequest else { continue }
                let share = try #require(hello.extensions.first { $0.type == .keyShare })
                return try IETF.RFC.`9846`.Extension.KeyShare.ServerHello(binary: share.data).serverShare.group
            }
            throw TLS.Error.aborted(.unexpectedMessage)
        }

        @Test(arguments: [("X25519", IETF.RFC.`9846`.Extension.NamedGroup.x25519), ("P-256", .secp256r1), ("P-384", .secp384r1)])
        func `A handshake with openssl s_server completes with the group the server picks`(
            _ groups: Swift.String,
            _ group: IETF.RFC.`9846`.Extension.NamedGroup
        ) async throws {
            var server = TLS.Fixture.Server(chain: [TLS.Fixture.leaf, TLS.Fixture.intermediate], key: TLS.Fixture.leafKey)
            server.groups = groups
            let client = TLS.Client(
                verification: .trusted(TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])),
                time: { TLS.Fixture.now() }
            )
            let recording = try await server.run(client)
            #expect(recording.negotiated == IETF.RFC.`7301`.ProtocolIdentifier.http1_1)
            #expect(recording.reply == Array("olleh\n".utf8))
            #expect(try Self.group(recording.server) == group)
        }
    }
#endif
