internal import IETF_RFC_3279
internal import IETF_RFC_5280
internal import IETF_RFC_5480
internal import IETF_RFC_5758
internal import IETF_RFC_8017
internal import IETF_RFC_8446
internal import ISO_8824
internal import ISO_8825
internal import NIST_FIPS_186_5

extension TLS {
    enum Signature {}
}

extension TLS.Signature {
    static let schemes: [IETF.RFC.`8446`.Extension.SignatureScheme] = [
        .ecdsaSecp256r1Sha256,
        .rsaPssRsaeSha256,
        .rsaPssRsaeSha384,
        .rsaPkcs1Sha256,
        .rsaPkcs1Sha384,
    ]

    static let handshake: [IETF.RFC.`8446`.Extension.SignatureScheme] = [
        .ecdsaSecp256r1Sha256,
        .rsaPssRsaeSha256,
        .rsaPssRsaeSha384,
    ]

    static func verify(
        _ certificate: IETF.RFC.`5280`.Certificate,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) -> Bool {
        let signature = Array(certificate.signatureValue.bytes)
        let message = certificate.tbsCertificateBytes
        switch key.algorithm.algorithm {
        case IETF.RFC.`8017`.Identifier.rsaEncryption:
            guard
                let rsa = try? IETF.RFC.`8017`.Key(derEncoded: Array(key.subjectPublicKey.bytes)),
                let algorithm = try? IETF.RFC.`8017`.Algorithm(derEncoded: Self.der(certificate.signatureAlgorithm))
            else { return false }
            switch algorithm {
            case .pkcs1(let scheme): return scheme.verify(signature, for: message, key: rsa)
            case .pss(let scheme): return scheme.verify(signature, for: message, key: rsa)
            case .encryption: return false
            }

        default:
            guard
                let algorithm = try? IETF.RFC.`5758`.Signature(certificate.signatureAlgorithm),
                algorithm == .ecdsaWithSHA256,
                let p256 = Self.p256(key),
                let value = try? IETF.RFC.`3279`.`Ecdsa-Sig-Value`(derEncoded: signature),
                let signature = try? NIST.FIPS.`186`.`5`.ECDSA.P256.Signature(r: value.r, s: value.s)
            else { return false }
            return p256.isValidSignature(signature, for: message)
        }
    }

    static func verify(
        _ signature: [UInt8],
        of content: [UInt8],
        scheme: IETF.RFC.`8446`.Extension.SignatureScheme,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) -> Bool {
        switch scheme {
        case .ecdsaSecp256r1Sha256:
            guard
                let p256 = Self.p256(key),
                let value = try? IETF.RFC.`3279`.`Ecdsa-Sig-Value`(derEncoded: signature),
                let signature = try? NIST.FIPS.`186`.`5`.ECDSA.P256.Signature(r: value.r, s: value.s)
            else { return false }
            return p256.isValidSignature(signature, for: content)

        case .rsaPssRsaeSha256, .rsaPssRsaeSha384:
            guard
                key.algorithm.algorithm == IETF.RFC.`8017`.Identifier.rsaEncryption,
                let rsa = try? IETF.RFC.`8017`.Key(derEncoded: Array(key.subjectPublicKey.bytes))
            else { return false }
            let hash: IETF.RFC.`8017`.Hash = scheme == .rsaPssRsaeSha256 ? .sha256 : .sha384
            return IETF.RFC.`8017`.RSASSA.PSS(hash).verify(signature, for: content, key: rsa)

        default:
            return false
        }
    }

    static func p256(_ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) -> NIST.FIPS.`186`.`5`.ECDSA.P256.PublicKey? {
        guard
            let ec = try? IETF.RFC.`5480`.PublicKey(key),
            ec.curve == .secp256r1,
            case .uncompressed(let x, let y) = ec.point
        else { return nil }
        return try? NIST.FIPS.`186`.`5`.ECDSA.P256.PublicKey(x: x, y: y)
    }

    static func der(_ identifier: IETF.RFC.`5280`.AlgorithmIdentifier) throws(ISO.`8824`.Error) -> [UInt8] {
        var serializer = ISO.`8825`.DER.Serializer()
        try serializer.serialize(identifier)
        return serializer.serializedBytes
    }
}
