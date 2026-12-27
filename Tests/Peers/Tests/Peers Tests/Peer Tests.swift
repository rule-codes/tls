import TLS
import Testing

@Suite(.serialized, .timeLimit(.minutes(20))) struct `Peer Tests` {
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
            try await peer.exchange(client, chain: chain, version: version)
        }
        let text = "\(try #require(error))"
        #expect(text.contains("certificate(") && text.contains("unknownIssuer"), "\(text)")
    }

    func trusted(_ peer: Peer, _ version: Peer.Version, _ algorithm: Peer.Chain.Algorithm) async throws {
        let chain = try Peer.Chain.of(algorithm)
        let client = TLS.Client(verification: .trusted(TLS.Trust(certificates: [chain.root])))
        let reply = try await peer.exchange(client, chain: chain, version: version)
        #expect(reply.hasPrefix("HTTP/1."), "\(reply)")
    }
}
