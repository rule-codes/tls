internal import CPU
internal import IETF_RFC_7748
internal import IETF_RFC_9846
internal import NIST_FIPS_186
internal import NIST_SP_800_56A

extension TLS.Handshake {
    struct Shares {
        let x25519: CPU.Secret.Held<InlineArray<32, UInt8>>
        let p256: NIST.FIPS.`186`.ECDSA.P256.PrivateKey
    }
}

extension TLS.Handshake.Shares {
    typealias X25519 = IETF.RFC.`7748`.X25519
    typealias P256 = NIST.FIPS.`186`.ECDSA.P256

    static let groups: [IETF.RFC.`9846`.Extension.NamedGroup] = [.x25519, .secp256r1]

    func entries() throws(TLS.Error) -> [IETF.RFC.`9846`.Extension.KeyShare.Entry] {
        do throws(IETF.RFC.`9846`.Extension.KeyShare.Error) {
            return [
                try IETF.RFC.`9846`.Extension.KeyShare.Entry(group: .x25519, keyExchange: TLS.Suite.bytes(X25519.publicKey(for: x25519.value))),
                try IETF.RFC.`9846`.Extension.KeyShare.Entry(group: .secp256r1, keyExchange: TLS.Suite.bytes(p256.publicKey.uncompressed)),
            ]
        } catch {
            throw .aborted(.internalError)
        }
    }

    func secret(with share: IETF.RFC.`9846`.Extension.KeyShare.Entry) throws(TLS.Error) -> [UInt8] {
        let octets = TLS.Suite.octets(share.keyExchange)
        switch share.group {
        case .x25519:
            guard octets.count == 32,
                var shared = X25519.sharedSecret(privateKey: x25519.value, publicKey: InlineArray { octets[$0] })
            else {
                throw .aborted(.illegalParameter)
            }
            defer { CPU.Secret.wipe(&shared) }
            return shared.indices.map { shared[$0] }

        case .secp256r1:
            do throws(P256.Error) {
                return try NIST.SP.`800`.`56A`.ECC.CDH.secret(of: p256, with: P256.PublicKey(uncompressed: octets))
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
}
