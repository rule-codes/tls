#if canImport(Glibc)
    import Glibc
    import IETF_RFC_1123
    import IETF_RFC_9525
    import IETF_RFC_9846
    import NIST_FIPS_186
    import Standard_Library_Extensions_Test_Support
    import TLS_Wipe_Shims
    import Testing

    @testable import TLS

    extension TLS {
        @Suite(.hang, .optimized) struct `Wipe Tests` {}
    }

    extension TLS.`Wipe Tests` {
        struct Wipe {
            let caller: Swift.String
            let released: Bool
            let bytes: [UInt8]
            let cleared: Bool
        }

        static func recorded() -> [Wipe] {
            (0..<swift_tls_wipe_count_v1()).map { index in
                var bytes = [UInt8](repeating: 0, count: Swift.min(Int(swift_tls_wipe_length_v1(index)), 64))
                bytes.withUnsafeMutableBufferPointer { unsafe swift_tls_wipe_bytes_v1(index, $0.baseAddress, UInt64($0.count)) }
                return Wipe(
                    caller: caller(of: index),
                    released: released(index),
                    bytes: bytes,
                    cleared: swift_tls_wipe_cleared_v1(index) == 1
                )
            }
        }

        static func mangled(_ index: UInt32, _ frame: UInt32) -> Swift.String {
            unsafe Swift.String(cString: swift_tls_wipe_caller_v1(index, frame))
        }

        static func released(_ index: UInt32) -> Bool {
            (0..<UInt32(11)).contains { frame in
                let name = mangled(index, frame)
                return name.hasPrefix("$s3CPU") && (name.hasSuffix("fd") || name.hasSuffix("fD"))
            }
        }

        static func caller(of index: UInt32) -> Swift.String {
            for frame in 0..<UInt32(11) {
                let mangled = mangled(index, frame)
                if mangled.isEmpty || ["$s3CPU", "$sS", "$ss", "swift_cpu"].contains(where: mangled.hasPrefix) { continue }
                guard let name = unsafe swift_demangle(mangled, mangled.utf8.count, nil, nil, 0) else { return mangled }
                defer { unsafe free(name) }
                return unsafe Swift.String(cString: name)
            }
            return ""
        }

        static func places() -> [Swift.String: [Int]] {
            var places: [Swift.String: [Int]] = [:]
            for wipe in recorded() where !wipe.released {
                let plain = wipe.caller
                    .replacing(#/\(extension in \w+\):/#, with: "")
                    .replacing(#/\((\w+) in _[0-9A-F]+\)/#) { $0.output.1 }
                guard let context = plain.split(separator: " in ").last(where: { $0.contains("TLS.TLS.") }),
                    let name = context.firstMatch(of: #/TLS\.TLS\.([A-Za-z0-9_.]+)/#)?.output.1
                else { continue }
                places[Swift.String(name), default: []].append(wipe.bytes.count)
                #expect(wipe.cleared, "\(name) left bytes behind")
            }
            return places
        }

        static func wiped(_ secret: [UInt8]) -> Int {
            recorded().count { $0.cleared && $0.bytes == secret }
        }

        static func handshake() throws -> TLS.Handshake {
            TLS.Handshake(
                client: try TLS.Client.Test.client(TLS.Fixture.root),
                reference: .dns(try IETF.RFC.`1123`.Domain("server.test"))
            )
        }
    }

    extension TLS.`Wipe Tests` {
        static let modern: [Swift.String: [Int]] = [
            "Handshake.shares": [32, 32],
            "Handshake.Shares.secret": [32],
            "Handshake.agree": [32],
            "Handshake.application": [32, 32, 32, 32],
            "Handshake.run": [32, 32, 32],
            "Cipher.init": [16, 16, 16, 16],
            "Cipher.gcm": [16, 16, 16, 16],
        ]

        @Test func `A TLS 1.3 handshake over X25519 wipes each secret it derives`() async {
            await #expect(processExitsWith: .success) {
                _ = try await TLS.Client.Test.run(.ecdsa, client: TLS.Client.Test.client(TLS.Fixture.root))
                #expect(TLS.`Wipe Tests`.places() == TLS.`Wipe Tests`.modern)
            }
        }

        @Test func `A TLS 1.3 handshake over P-256 wipes each secret it derives`() async {
            await #expect(processExitsWith: .success) {
                _ = try await TLS.Client.Test.run(.p256, client: TLS.Client.Test.client(TLS.Fixture.root))
                #expect(TLS.`Wipe Tests`.places() == TLS.`Wipe Tests`.modern)
            }
        }

        @Test func `A TLS 1.2 handshake wipes each secret it derives`() async {
            await #expect(processExitsWith: .success) {
                _ = try await TLS.Client.Test.run(.legacy, client: TLS.Client.Test.client(TLS.Fixture.root))
                #expect(
                    TLS.`Wipe Tests`.places() == [
                        "Handshake.shares": [32, 32],
                        "Handshake.Shares.secret": [32],
                        "Handshake.keys": [32],
                        "Cipher.gcm": [16, 16],
                    ]
                )
            }
        }

        @Test func `A share over P-384 wipes its scalar and the shared secret`() async {
            await #expect(processExitsWith: .success) {
                var handshake = try TLS.`Wipe Tests`.handshake()
                var shares = try handshake.shares()
                try handshake.generate(.secp384r1, in: &shares)
                let secret = try shares.secret(with: try shares.entry(for: .secp384r1))
                #expect(
                    TLS.`Wipe Tests`.places() == [
                        "Handshake.shares": [32, 32],
                        "Handshake.generate": [48],
                        "Handshake.Shares.secret": [48],
                    ]
                )
                #expect(TLS.`Wipe Tests`.wiped(TLS.Suite.octets(secret)) == 1)
            }
        }

        @Test func `A key update wipes the secret it leaves and its copy of the next one`() async {
            await #expect(processExitsWith: .success) {
                let secret = [UInt8](repeating: 7, count: 32)
                let next = try TLS.Cipher(secret: TLS.Suite.bytes(secret)).next()
                #expect(TLS.`Wipe Tests`.places()["Cipher.next"] == [32, 32])
                #expect(TLS.`Wipe Tests`.wiped(secret) >= 1)
                #expect(TLS.`Wipe Tests`.wiped(TLS.Suite.octets(try #require(next.secret))) >= 1)
            }
        }

        @Test func `Reading a private key wipes the octets it read`() async {
            await #expect(processExitsWith: .success) {
                let identity = try TLS.Client.Identity.Test.identity()
                #expect(TLS.`Wipe Tests`.places() == ["Client.Identity.key": [32]])
                let octets = Array(identity.key.rawRepresentation)
                #expect(TLS.`Wipe Tests`.wiped(octets) == 1)
            }
        }

        @Test func `A kept traffic secret and a kept X25519 key are wiped when they are released`() async {
            await #expect(processExitsWith: .success) {
                let secret = [UInt8](repeating: 7, count: 32)
                do { _ = try TLS.Cipher(secret: TLS.Suite.bytes(secret)) }
                #expect(TLS.`Wipe Tests`.wiped(secret) == 1)

                let key = (0..<32).map { UInt8($0) }
                do {
                    var handshake = try TLS.`Wipe Tests`.handshake()
                    let shares = try handshake.shares()
                    #expect(TLS.`Wipe Tests`.wiped(key) == 1)
                    _ = consume shares
                }
                #expect(TLS.`Wipe Tests`.wiped(key) == 2)
            }
        }
    }
#endif
