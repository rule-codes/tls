#if os(Linux)
    import Environment
    import File_System
    import IETF_RFC_1123
    import IETF_RFC_7301
    import IETF_RFC_791
    import IETF_RFC_9525
    import TLS
    import Standard_Library_Extensions_Test_Support
    import Testing

    extension TLS.Fixture.Session {
        @Suite(.hang) struct Recorder {
            struct Entry: Sendable {
                let name: Swift.String
                let server: TLS.Fixture.Server
                let client: @Sendable () throws -> TLS.Client
                var reference: IETF.RFC.`9525`.Reference? = nil
                var exchange = TLS.Fixture.Server.Exchange.echo
                var prelude = false
            }
        }
    }

    extension TLS.Fixture.Session.Recorder {
        typealias Fixture = TLS.Fixture

        static var entries: [Entry] {
            let ecdsa = Fixture.Server(chain: [Fixture.leaf, Fixture.intermediate], key: Fixture.leafKey)
            var p256 = ecdsa
            p256.groups = "P-256"
            let p384 = Fixture.Server(chain: [Fixture.p384Leaf, Fixture.p384Intermediate], key: Fixture.p384LeafKey)
            let sha512 = Fixture.Server(chain: [Fixture.sha512Leaf], key: Fixture.sha512LeafKey)
            var p384Flipped = p384
            p384Flipped.flipped = true
            var sha512Flipped = sha512
            sha512Flipped.flipped = true
            var legacy = ecdsa
            legacy.version = "-tls1_2"
            var legacyRSA = Fixture.Server(chain: [Fixture.rsaLeaf], key: Fixture.rsaLeafKey)
            legacyRSA.version = "-tls1_2"
            legacyRSA.groups = "P-256"
            let authentication = Fixture.Server(
                chain: [Fixture.authenticationLeaf],
                key: Fixture.authenticationLeafKey,
                clients: .required(root: Fixture.authenticationRoot)
            )
            return [
                Entry(name: "ecdsa", server: ecdsa, client: { try TLS.Client.Test.client(Fixture.root) }),
                Entry(name: "p256", server: p256, client: { try TLS.Client.Test.client(Fixture.root) }),
                Entry(
                    name: "rsa",
                    server: Fixture.Server(chain: [Fixture.rsaLeaf], key: Fixture.rsaLeafKey),
                    client: { try TLS.Client.Test.client(Fixture.rsaRoot) }
                ),
                Entry(
                    name: "unverified",
                    server: ecdsa,
                    client: { TLS.Client(verification: .unverified, protocols: [], random: Fixture.Counter(), time: { nil }) },
                    reference: .ipv4(.init(rawValue: 0x7F00_0001)),
                    prelude: true
                ),
                Entry(
                    name: "requested",
                    server: Fixture.Server(
                        chain: [Fixture.requestLeaf],
                        key: Fixture.requestLeafKey,
                        protocols: ["postgresql"],
                        clients: .requested(root: Fixture.requestRoot)
                    ),
                    client: { try TLS.Client.Test.client(Fixture.requestRoot, protocols: [IETF.RFC.`7301`.ProtocolIdentifier("postgresql")]) }
                ),
                Entry(name: "p384", server: p384, client: { try TLS.Client.Test.client(Fixture.p384Root) }),
                Entry(name: "sha512", server: sha512, client: { try TLS.Client.Test.client(Fixture.sha512Root) }),
                Entry(
                    name: "p384Flipped",
                    server: p384Flipped,
                    client: { try TLS.Client.Test.client(Fixture.p384Root) },
                    exchange: .refused
                ),
                Entry(
                    name: "sha512Flipped",
                    server: sha512Flipped,
                    client: { try TLS.Client.Test.client(Fixture.sha512Root) },
                    exchange: .refused
                ),
                Entry(
                    name: "authenticated",
                    server: authentication,
                    client: { try TLS.Client.Identity.Test.client(identity: TLS.Client.Identity.Test.identity()) }
                ),
                Entry(name: "legacy", server: legacy, client: { try TLS.Client.Test.client(Fixture.root) }),
                Entry(name: "legacyRSA", server: legacyRSA, client: { try TLS.Client.Test.client(Fixture.rsaRoot) }),
                Entry(
                    name: "unauthenticated",
                    server: authentication,
                    client: { try TLS.Client.Identity.Test.client(identity: nil) },
                    exchange: .refused
                ),
            ]
        }

        static func hex(_ octets: [UInt8]) -> Swift.String {
            let digits = Array("0123456789abcdef".utf8)
            var lines: [Swift.String] = []
            var line: [UInt8] = []
            for octet in octets {
                line += [digits[Int(octet >> 4)], digits[Int(octet & 0x0F)]]
                if line.count == 96 {
                    lines.append("            " + Swift.String(decoding: line, as: UTF8.self))
                    line = []
                }
            }
            if !line.isEmpty { lines.append("            " + Swift.String(decoding: line, as: UTF8.self)) }
            return lines.joined(separator: "\n")
        }

        static func source(_ sessions: [(entry: Entry, recording: TLS.Fixture.Server.Recording)]) -> Swift.String {
            var text = """
                import TLS

                extension TLS.Fixture {
                    struct Session: Sendable {
                        let client: Swift.String

                        let server: Swift.String

                        var prelude = false

                        var primary = ""
                    }
                }

                extension TLS.Fixture.Session {
                    static let request: [UInt8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F]

                    static func octets(_ hex: Swift.String) -> [UInt8] {
                        let digits = hex.utf8.compactMap { UInt8(Swift.String(UnicodeScalar($0)), radix: 16) }
                        return digits.indices.dropLast().filter { $0 % 2 == 0 }.map { digits[$0] << 4 | digits[$0 + 1] }
                    }
                }

                """
            for (entry, recording) in sessions {
                text += """

                    extension TLS.Fixture.Session {
                        static let \(entry.name) = Self(
                            client: \"\"\"
                    \(hex(recording.client))
                                \"\"\",
                            server: \"\"\"
                    \(hex(recording.server))
                                \"\"\"\(entry.prelude ? ",\n        prelude: true" : "")\(entry.server.version == "-tls1_2" ? ",\n        primary: \"\(recording.primary)\"" : "")
                        )
                    }

                    """
            }
            return text
        }

        @Test(.enabled(if: Environment.read("TLS_RECORD") != nil))
        func `records every session again against openssl s_server`() async throws {
            var sessions: [(entry: Entry, recording: TLS.Fixture.Server.Recording)] = []
            for entry in Self.entries {
                let reference = try entry.reference ?? .dns(IETF.RFC.`1123`.Domain("server.test"))
                let recording = try await entry.server.run(entry.client(), to: reference, exchange: entry.exchange)
                #expect((entry.exchange == .refused) == (recording.failure != nil), "\(entry.name): \(recording.failure ?? "no failure")")
                sessions.append((entry, recording))
            }
            let here = Swift.String(#filePath)
            let folder = here[..<here.lastIndex(of: "/")!]
            try File(File.Path(folder + "/TLS.Fixture.Session.swift")).write.atomic(Self.source(sessions))
        }
    }
#endif
