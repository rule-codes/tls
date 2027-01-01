#if os(Linux)
    import IETF_RFC_7301
    import IETF_RFC_9846
    import Byte
    import TLS
    import Standard_Library_Extensions_Test_Support
    import Testing

    extension TLS.Client.Test {
        @Suite(.hang) struct Legacy {}
    }

    extension TLS.Client.Test.Legacy {
        static func messages(_ server: [UInt8]) throws -> [IETF.RFC.`9846`.Handshake.Message] {
            var reader = IETF.RFC.`9846`.Handshake.Reader()
            var offset = 0
            while offset + 5 <= server.count, server[offset] == 22 {
                let length = Int(server[offset + 3]) << 8 | Int(server[offset + 4])
                reader.append(server[(offset + 5)..<(offset + 5 + length)].map { Byte($0) })
                offset += 5 + length
            }
            var messages: [IETF.RFC.`9846`.Handshake.Message] = []
            while let message = try reader.next() { messages.append(message) }
            return messages
        }

        static func server(_ certificate: Swift.String) -> TLS.Fixture.Server {
            var server =
                certificate == "rsa"
                ? TLS.Fixture.Server(chain: [TLS.Fixture.rsaLeaf], key: TLS.Fixture.rsaLeafKey)
                : TLS.Fixture.Server(chain: [TLS.Fixture.leaf, TLS.Fixture.intermediate], key: TLS.Fixture.leafKey)
            server.version = "-tls1_2"
            return server
        }

        static func client(_ certificate: Swift.String) throws -> TLS.Client {
            try TLS.Client.Test.client(certificate == "rsa" ? TLS.Fixture.rsaRoot : TLS.Fixture.root)
        }

        @Test(arguments: [
            ("ecdsa", "X25519", IETF.RFC.`9846`.Extension.NamedGroup.x25519, 0xC02B as UInt16),
            ("ecdsa", "P-256", .secp256r1, 0xC02B),
            ("ecdsa", "P-384", .secp384r1, 0xC02B),
            ("rsa", "X25519", .x25519, 0xC02F),
            ("rsa", "P-256", .secp256r1, 0xC02F),
            ("rsa", "P-384", .secp384r1, 0xC02F),
        ])
        func `A handshake with openssl s_server -tls1_2 completes in TLS 1.2`(
            _ certificate: Swift.String,
            _ groups: Swift.String,
            _ group: IETF.RFC.`9846`.Extension.NamedGroup,
            _ suite: UInt16
        ) async throws {
            var server = Self.server(certificate)
            server.groups = groups
            let recording = try await server.run(try Self.client(certificate))
            #expect(recording.negotiated == IETF.RFC.`7301`.ProtocolIdentifier.http1_1)
            #expect(recording.reply == Array("olleh\n".utf8))
            let messages = try Self.messages(recording.server)
            let hello = try IETF.RFC.`9846`.Handshake.ServerHello(binary: try #require(messages.first).body)
            #expect(hello.legacyVersion == .tls1_2)
            #expect(hello.cipherSuite.rawValue == suite)
            #expect(!hello.extensions.contains { $0.type == .supportedVersions })
            let exchange = try #require(messages.first { $0.type.rawValue == 12 })
            let curve = UInt16(exchange.body[1].underlying) << 8 | UInt16(exchange.body[2].underlying)
            #expect(curve == group.rawValue)
        }

        @Test
        func `A TLS 1.2 server that asks for a client certificate completes the handshake without one`() async throws {
            var server = Self.server("ecdsa")
            server.clients = .requested(root: TLS.Fixture.authenticationRoot)
            let recording = try await server.run(try Self.client("ecdsa"))
            #expect(recording.reply == Array("olleh\n".utf8))
            #expect(try Self.messages(recording.server).contains { $0.type == .certificateRequest })
        }

        @Test
        func `A TLS 1.2 server that requires a client certificate gets one and completes the handshake`() async throws {
            var server = Self.server("ecdsa")
            server.clients = .required(root: TLS.Fixture.authenticationRoot)
            server.groups = "X25519:P-256"
            let client = TLS.Client(
                verification: .trusted(TLS.Trust(certificates: [try TLS.Fixture.certificate(TLS.Fixture.root)])),
                identity: try TLS.Client.Identity.Test.identity(),
                time: { TLS.Fixture.now() }
            )
            let recording = try await server.run(client)
            #expect(recording.reply == Array("olleh\n".utf8))
            #expect(try Self.messages(recording.server).contains { $0.type == .certificateRequest })
        }

        @Test
        func `A TLS 1.2 server with a P-256 key that signs with SHA-384 is accepted`() async throws {
            var server = Self.server("ecdsa")
            server.options = ["-sigalgs", "ECDSA+SHA384"]
            let recording = try await server.run(try Self.client("ecdsa"))
            #expect(recording.reply == Array("olleh\n".utf8))
            let exchange = try #require(try Self.messages(recording.server).first { $0.type.rawValue == 12 })
            let scheme = 4 + Int(exchange.body[3].underlying)
            #expect([exchange.body[scheme].underlying, exchange.body[scheme + 1].underlying] == [5, 3])
        }

        @Test
        func `A server without the extended secret is refused`() async throws {
            var server = Self.server("ecdsa")
            server.extendedMasterSecret = false
            let recording = try await server.run(try Self.client("ecdsa"), exchange: .refused)
            #expect(recording.refusal == .handshakeFailure)
            let hello = try IETF.RFC.`9846`.Handshake.ServerHello(binary: try #require(Self.messages(recording.server).first).body)
            #expect(!hello.extensions.contains { $0.type.rawValue == 23 })
        }
    }
#endif
