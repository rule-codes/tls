internal import IETF_RFC_2104
internal import IETF_RFC_5246
internal import IETF_RFC_5289
internal import IETF_RFC_5869
internal import IETF_RFC_9846

extension TLS {
    enum Suite {}
}

extension TLS.Suite {
    static let identifier: IETF.RFC.`9846`.CipherSuite = .aes128GcmSha256

    static let keyLength: UInt16 = 16

    static let ivLength: UInt16 = 12

    static let hkdf = IETF.RFC.`5869`.HKDF(.sha256)

    static let witness = IETF.RFC.`9846`.KeySchedule.Witness(
        hashLength: 32,
        hash: { bytes in TLS.Suite.bytes(IETF.RFC.`2104`.Hash.sha256(TLS.Suite.octets(bytes))) },
        extract: { salt, ikm in
            TLS.Suite.bytes(TLS.Suite.hkdf.extract(salt: TLS.Suite.octets(salt), keyingMaterial: TLS.Suite.octets(ikm)))
        },
        expand: { prk, info, length throws(IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error) in
            guard let count = UInt(exactly: length) else { throw .invalidLength(length) }
            do throws(IETF.RFC.`5869`.Error) {
                return TLS.Suite.bytes(
                    try TLS.Suite.hkdf.expand(TLS.Suite.octets(prk), info: TLS.Suite.octets(info), length: Cardinal(count))
                )
            } catch {
                throw .invalidLength(length)
            }
        }
    )

    static func octets(_ bytes: [Byte]) -> [UInt8] {
        bytes.map(\.underlying)
    }

    static func bytes(_ octets: [UInt8]) -> [Byte] {
        octets.map { Byte($0) }
    }

    static func bytes(_ octets: InlineArray<32, UInt8>) -> [Byte] {
        (0..<octets.count).map { Byte(octets[$0]) }
    }
}

extension TLS.Suite {
    static let legacy: [IETF.RFC.`5289`.Suite] = [.ecdheEcdsaWithAes128GcmSha256, .ecdheRsaWithAes128GcmSha256]

    static let hmac = IETF.RFC.`2104`.HMAC(.sha256)

    static let prf = IETF.RFC.`5246`.PRF { key, message in
        TLS.Suite.bytes(TLS.Suite.hmac.code(for: TLS.Suite.octets(message), key: TLS.Suite.octets(key)))
    }
}
