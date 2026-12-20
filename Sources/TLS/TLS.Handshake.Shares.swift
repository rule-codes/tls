internal import IETF_RFC_7748
internal import IETF_RFC_8446
internal import NIST_FIPS_186_5
internal import NIST_SP_800_56A

extension TLS.Handshake {
    struct Shares {
        let x25519: [UInt8]
        let p256: NIST.FIPS.`186`.`5`.ECDSA.P256.PrivateKey
    }
}

extension TLS.Handshake.Shares {
    typealias X25519 = IETF.RFC.`7748`.X25519
    typealias P256 = NIST.FIPS.`186`.`5`.ECDSA.P256

    static let groups: [IETF.RFC.`8446`.Extension.NamedGroup] = [.x25519, .secp256r1]

    func entries() throws(TLS.Error) -> [IETF.RFC.`8446`.Extension.KeyShare.Entry] {
        do throws(IETF.RFC.`8446`.Extension.KeyShare.Error) {
            return [
                try IETF.RFC.`8446`.Extension.KeyShare.Entry(group: .x25519, keyExchange: TLS.Suite.bytes(X25519.publicKey(for: x25519))),
                try IETF.RFC.`8446`.Extension.KeyShare.Entry(group: .secp256r1, keyExchange: TLS.Suite.bytes(p256.publicKey.uncompressed)),
            ]
        } catch {
            throw .aborted(.internalError)
        }
    }

    func secret(with share: IETF.RFC.`8446`.Extension.KeyShare.Entry) throws(TLS.Error) -> [UInt8] {
        let octets = TLS.Suite.octets(share.keyExchange)
        switch share.group {
        case .x25519:
            guard octets.count == X25519.length, let shared = X25519.sharedSecret(privateKey: x25519, publicKey: octets) else {
                throw .aborted(.illegalParameter)
            }
            return shared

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
        let x25519 = try random(Shares.X25519.length)
        while true {
            let scalar = try random(32)
            do throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) {
                return Shares(x25519: x25519, p256: try Shares.P256.PrivateKey(rawRepresentation: scalar))
            } catch {
                continue
            }
        }
    }
}
