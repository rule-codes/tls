internal import IETF_RFC_2104
internal import IETF_RFC_5869
internal import IETF_RFC_8446

extension TLS {
    enum Suite {}
}

extension TLS.Suite {
    static let identifier: IETF.RFC.`8446`.CipherSuite = .aes128GcmSha256

    static let keyLength: UInt16 = 16

    static let ivLength: UInt16 = 12

    static let tagLength = 16

    static let hkdf = IETF.RFC.`5869`.HKDF(.sha256)

    static var witness: IETF.RFC.`8446`.KeySchedule.Witness {
        IETF.RFC.`8446`.KeySchedule.Witness(
            hashLength: 32,
            hash: { bytes in TLS.Suite.bytes(IETF.RFC.`2104`.Hash.sha256(TLS.Suite.octets(bytes))) },
            extract: { salt, ikm in
                TLS.Suite.bytes(TLS.Suite.hkdf.extract(salt: TLS.Suite.octets(salt), keyingMaterial: TLS.Suite.octets(ikm)))
            },
            expand: { prk, info, length in
                TLS.Suite.bytes(
                    TLS.Suite.hkdf.expand(TLS.Suite.octets(prk), info: TLS.Suite.octets(info), length: Cardinal(UInt(length)))
                )
            }
        )
    }

    static func octets(_ bytes: [Byte]) -> [UInt8] {
        bytes.map(\.underlying)
    }

    static func bytes(_ octets: [UInt8]) -> [Byte] {
        octets.map { Byte($0) }
    }
}
