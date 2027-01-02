internal import IETF_RFC_2104
internal import IETF_RFC_5246
internal import IETF_RFC_5289
internal import IETF_RFC_9846

extension TLS {
    enum Suite {}
}

extension TLS.Suite {
    static let identifier: IETF.RFC.`9846`.CipherSuite = .aes128GcmSha256

    static let keyLength: UInt16 = 16

    static let ivLength: UInt16 = 12

    static let hash = IETF.RFC.`2104`.Hash.sha256

    static func octets(_ bytes: [Byte]) -> [UInt8] {
        bytes.map(\.underlying)
    }

    static func bytes(_ octets: [UInt8]) -> [Byte] {
        [Byte](bitPatterns: octets)
    }

    static func bytes(_ octets: InlineArray<32, UInt8>) -> [Byte] {
        (0..<octets.count).map { Byte(octets[$0]) }
    }
}

extension TLS.Suite {
    static let legacy: [IETF.RFC.`5289`.Suite] = [.ecdheEcdsaWithAes128GcmSha256, .ecdheRsaWithAes128GcmSha256]

    static let prf = IETF.RFC.`5246`.PRF(TLS.Suite.hash)
}
