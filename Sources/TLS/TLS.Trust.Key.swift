public import IETF_RFC_5280
public import ISO_8824_1
internal import ISO_8825_1
public import NIST_FIPS_180

extension TLS.Trust {
    public struct Key: Sendable, Hashable {
        public let digest: NIST.FIPS.`180`.Digest

        public init?(digest: NIST.FIPS.`180`.Digest) {
            guard digest.count == NIST.FIPS.`180`.SHA256.digestLength else { return nil }
            self.digest = digest
        }
    }
}

extension TLS.Trust.Key {
    public init?(hex: Swift.String) {
        guard let digest = NIST.FIPS.`180`.Digest(hex: hex) else { return nil }
        self.init(digest: digest)
    }

    public init(_ info: IETF.RFC.`5280`.SubjectPublicKeyInfo) throws(ISO.`8824`.`1`.Error) {
        var serializer = ISO.`8825`.`1`.DER.Serializer()
        try serializer.serialize(info)
        self.digest = NIST.FIPS.`180`.SHA256.digest(serializer.serializedBytes.map { Byte($0) })
    }
}
