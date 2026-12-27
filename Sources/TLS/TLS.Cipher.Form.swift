internal import CPU
internal import Cardinal
internal import IETF_RFC_5288
internal import IETF_RFC_9846
internal import NIST_FIPS_197
internal import NIST_SP_800_38D

extension TLS.Cipher {
    enum Form: Sendable {
        case tls1_3(iv: [Byte], secret: CPU.Secret.Buffer<Byte>)
        case tls1_2(salt: [Byte])
    }
}
