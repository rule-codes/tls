internal import Byte
internal import IETF_RFC_2104
internal import IETF_RFC_3279
internal import IETF_RFC_5246
internal import IETF_RFC_5869
internal import IETF_RFC_9846
internal import ISO_8825_1
internal import NIST_FIPS_186
internal import NIST_FIPS_197
internal import NIST_SP_800_38D

extension Fuzz {
    enum Crypto {}
}

extension Fuzz.Crypto {
    static let hkdf = IETF.RFC.`5869`.HKDF(.sha256)

    static let hmac = IETF.RFC.`2104`.HMAC(.sha256)

    static let witness = IETF.RFC.`9846`.KeySchedule.Witness(
        hashLength: 32,
        hash: { bytes in Fuzz.Crypto.bytes(IETF.RFC.`2104`.Hash.sha256(Fuzz.Crypto.octets(bytes))) },
        extract: { salt, ikm in
            Fuzz.Crypto.bytes(Fuzz.Crypto.hkdf.extract(salt: Fuzz.Crypto.octets(salt), keyingMaterial: Fuzz.Crypto.octets(ikm)))
        },
        expand: { prk, info, length throws(IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error) in
            do {
                return Fuzz.Crypto.bytes(
                    try Fuzz.Crypto.hkdf.expand(Fuzz.Crypto.octets(prk), info: Fuzz.Crypto.octets(info), length: .init(UInt(length)))
                )
            } catch {
                throw .invalidLength(length)
            }
        }
    )

    static let prf = IETF.RFC.`5246`.PRF { key, message in
        Fuzz.Crypto.bytes(Fuzz.Crypto.hmac.code(for: Fuzz.Crypto.octets(message), key: Fuzz.Crypto.octets(key)))
    }

    static func octets(_ bytes: [Byte]) -> [UInt8] { bytes.map(\.underlying) }

    static func bytes(_ octets: [UInt8]) -> [Byte] { octets.map { Byte($0) } }

    static func gcm(_ key: [Byte]) -> NIST.SP.`800`.`38D`.GCM {
        do {
            return NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(octets(key)))
        } catch {
            preconditionFailure("a derived key has the wrong length")
        }
    }

    static func sign(_ content: [Byte]) -> [Byte] {
        let signature = Fuzz.Fixture.identity().key.signature(for: octets(content))
        do {
            var serializer = ISO.`8825`.`1`.DER.Serializer()
            try serializer.serialize(IETF.RFC.`3279`.`Ecdsa-Sig-Value`(r: signature.r, s: signature.s))
            return bytes(serializer.serializedBytes)
        } catch {
            preconditionFailure("a signature does not serialize")
        }
    }
}
