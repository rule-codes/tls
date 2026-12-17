#if os(Linux)
    import IETF_RFC_7301
    import IETF_RFC_8446
    import Byte
    import TLS
    import Testing

    extension TLS.Client.Test {
        @Suite(.timeLimit(.minutes(1))) struct OpenSSL {}
    }

    extension TLS.Client.Test.OpenSSL {
        static func group(_ server: [UInt8]) throws -> IETF.RFC.`8446`.Extension.NamedGroup {
            let length = Int(server[3]) << 8 | Int(server[4])
            let hello = try IETF.RFC.`8446`.Handshake.ServerHello(binary: server[9..<(5 + length)].map { Byte($0) })
            let share = try #require(hello.extensions.first { $0.type == .keyShare })
            return try IETF.RFC.`8446`.Extension.KeyShare.ServerHello(binary: share.data).serverShare.group
        }

        @Test(arguments: [("X25519", IETF.RFC.`8446`.Extension.NamedGroup.x25519), ("P-256", .secp256r1)])
        func `A handshake with openssl s_server completes with the group the server picks`(
            _ groups: Swift.String,
            _ group: IETF.RFC.`8446`.Extension.NamedGroup
        ) async throws {
            var server = TLS.Fixture.OpenSSL(chain: [TLS.Fixture.leaf, TLS.Fixture.intermediate], key: TLS.Fixture.leafKey)
            server.groups = groups
            let client = TLS.Client(
                verification: .trusted(TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])),
                time: { try? TLS.Fixture.time() }
            )
            let recording = try await server.run(client)
            #expect(recording.negotiated == IETF.RFC.`7301`.ProtocolIdentifier.http1_1)
            #expect(recording.reply == Array("olleh\n".utf8))
            #expect(try Self.group(recording.server) == group)
        }
    }
#endif
