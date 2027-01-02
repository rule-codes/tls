internal import Byte
internal import IETF_RFC_2104
internal import IETF_RFC_3279
internal import IETF_RFC_5246
internal import IETF_RFC_9846
internal import ISO_8825_1
internal import NIST_FIPS_186
internal import NIST_FIPS_197
internal import NIST_SP_800_38D

extension Fuzz {
    enum Crypto {}
}

extension Fuzz.Crypto {
    static let hash = IETF.RFC.`2104`.Hash.sha256

    static let prf = IETF.RFC.`5246`.PRF(Fuzz.Crypto.hash)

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
