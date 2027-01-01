import IETF_RFC_768
import Process
import Standard_Library_Extensions_Test_Support
import TLS
import Testing

@Suite(.serialized, .hang, .bug("https://github.com/rule-codes/Issues/issues/439")) struct `Peer Tests` {
    @Test(arguments: Peer.allCases)
    func `The server's version is recorded`(_ peer: Peer) throws {
        let version = try peer.version()
        print("PEER \(version)")
        #expect(!version.isEmpty)
    }

    @Test(arguments: Peer.allCases, Peer.Version.allCases)
    func `An ECDSA chain the client trusts carries an exchange`(_ peer: Peer, _ version: Peer.Version) async throws {
        try await trusted(peer, version, .ecdsa)
    }

    @Test(arguments: Peer.allCases, Peer.Version.allCases)
    func `An RSA chain the client trusts carries an exchange`(_ peer: Peer, _ version: Peer.Version) async throws {
        try await trusted(peer, version, .rsa)
    }

    @Test(arguments: Peer.allCases, Peer.Version.allCases)
    func `A chain from a root the client does not trust is refused`(_ peer: Peer, _ version: Peer.Version) async throws {
        let chain = try Peer.Chain.of(.ecdsa)
        let client = TLS.Client(verification: .trusted(TLS.Trust(certificates: [try Peer.Chain.stranger.get().root])))
        let error = await #expect(throws: (any Swift.Error).self) {
            try await exchange(peer, client, chain: chain, version: version)
        }
        let text = "\(try #require(error))"
        #expect(text.contains("certificate(") && text.contains("unknownIssuer"), "\(text)")
    }

    func trusted(_ peer: Peer, _ version: Peer.Version, _ algorithm: Peer.Chain.Algorithm) async throws {
        let chain = try Peer.Chain.of(algorithm)
        let client = TLS.Client(verification: .trusted(TLS.Trust(certificates: [chain.root])))
        let reply = try await exchange(peer, client, chain: chain, version: version)
        #expect(reply.hasPrefix("HTTP/1."), "\(reply)")
    }

    func exchange(_ peer: Peer, _ client: TLS.Client, chain: Peer.Chain, version: Peer.Version) async throws -> Swift.String {
        let port = try await Peer.port()
        let configuration = Process.Spawn.Configuration(
            executable: try peer.program(),
            arguments: peer.arguments(chain, version, port: port),
            stdout: .pipe
        )
        return try await Process.Spawn.running(configuration) { _ throws in
            var attempts = 0
            while !(try Peer.listens(on: port)) {
                attempts += 1
                guard attempts < 600 else { throw Peer.Failed(description: "the server does not listen") }
                try await Task.sleep(for: .milliseconds(50))
            }
            return try await peer.connect(client, to: port)
        }.value
    }
}
