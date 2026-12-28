internal import Byte
internal import CPU
internal import IETF_RFC_7748
internal import IETF_RFC_9846
internal import NIST_FIPS_186
internal import NIST_SP_800_56A

extension TLS.Handshake {
    struct Shares {
        let x25519: CPU.Secret.Held<InlineArray<32, UInt8>>
        let p256: NIST.FIPS.`186`.ECDSA.P256.PrivateKey
        var p384: NIST.FIPS.`186`.ECDSA.P384.PrivateKey?
        var sent: [IETF.RFC.`9846`.Extension.NamedGroup] = Self.shared
    }
}

extension TLS.Handshake.Shares {
    typealias X25519 = IETF.RFC.`7748`.X25519
    typealias P256 = NIST.FIPS.`186`.ECDSA.P256
    typealias P384 = NIST.FIPS.`186`.ECDSA.P384

    static let shared: [IETF.RFC.`9846`.Extension.NamedGroup] = [.x25519, .secp256r1]

    static let groups: [IETF.RFC.`9846`.Extension.NamedGroup] = shared + [.secp384r1]

    func entries() throws(TLS.Error) -> [IETF.RFC.`9846`.Extension.KeyShare.Entry] {
        try sent.map { group throws(TLS.Error) in try entry(for: group) }
    }

    func entry(for group: IETF.RFC.`9846`.Extension.NamedGroup) throws(TLS.Error) -> IETF.RFC.`9846`.Extension.KeyShare.Entry {
        let share: [Byte]
        switch group {
        case .x25519:
            share = TLS.Suite.bytes(X25519.publicKey(for: x25519.value))

        case .secp256r1:
            share = TLS.Suite.bytes(p256.publicKey.uncompressed)

        case .secp384r1:
            guard let p384 else { throw .aborted(.internalError) }
            share = TLS.Suite.bytes(p384.publicKey.uncompressed)

        default:
            throw .aborted(.internalError)
        }
        return try TLS.Error.internally { () throws(IETF.RFC.`9846`.Extension.KeyShare.Error) in
            try IETF.RFC.`9846`.Extension.KeyShare.Entry(group: group, keyExchange: share)
        }
    }

    func secret(with share: IETF.RFC.`9846`.Extension.KeyShare.Entry) throws(TLS.Error) -> [Byte] {
        let octets = TLS.Suite.octets(share.keyExchange)
        switch share.group {
        case .x25519:
            guard octets.count == 32 else { throw .aborted(.illegalParameter) }
            var key = InlineArray<32, UInt8>(repeating: 0)
            for index in 0..<32 { key[index] = octets[index] }
            guard var shared = X25519.sharedSecret(privateKey: x25519.value, publicKey: key) else { throw .aborted(.illegalParameter) }
            defer { CPU.Secret.wipe(&shared) }
            CPU.Secret.mark(shared.span.bytes)
            return TLS.Suite.bytes(shared)

        case .secp256r1:
            do throws(P256.Error) {
                var shared = try NIST.SP.`800`.`56A`.ECC.CDH.secret(of: p256, with: P256.PublicKey(uncompressed: octets))
                defer { CPU.Secret.wipe(&shared) }
                CPU.Secret.mark(shared.span.bytes)
                return TLS.Suite.bytes(shared)
            } catch {
                throw .aborted(.illegalParameter)
            }

        case .secp384r1:
            guard let p384 else { throw .aborted(.illegalParameter) }
            do throws(P384.Error) {
                var shared = try NIST.SP.`800`.`56A`.ECC.CDH.secret(of: p384, with: P384.PublicKey(uncompressed: octets))
                defer { CPU.Secret.wipe(&shared) }
                CPU.Secret.mark(shared.span.bytes)
                return TLS.Suite.bytes(shared)
            } catch {
                throw .aborted(.illegalParameter)
            }

        default:
            throw .aborted(.illegalParameter)
        }
    }
}

extension TLS.Handshake {
    mutating func shares() throws(TLS.Error) -> Shares {
        var x25519 = InlineArray<32, UInt8>(repeating: 0)
        var span = x25519.mutableSpan
        try fill(&span)
        _ = consume span
        defer { CPU.Secret.wipe(&x25519) }
        while true {
            var scalar = try random(32)
            defer { CPU.Secret.wipe(&scalar) }
            do throws(NIST.FIPS.`186`.ECDSA.P256.Error) {
                return Shares(x25519: CPU.Secret.Held(x25519), p256: try Shares.P256.PrivateKey(rawRepresentation: scalar))
            } catch {
                continue
            }
        }
    }

    mutating func generate(_ group: IETF.RFC.`9846`.Extension.NamedGroup, in shares: inout Shares) throws(TLS.Error) {
        guard group == .secp384r1, shares.p384 == nil else { return }
        while true {
            var scalar = try random(48)
            defer { CPU.Secret.wipe(&scalar) }
            do throws(NIST.FIPS.`186`.ECDSA.P384.Error) {
                shares.p384 = try Shares.P384.PrivateKey(rawRepresentation: scalar)
                return
            } catch {
                continue
            }
        }
    }
}
