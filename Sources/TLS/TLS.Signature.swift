internal import Byte
internal import IETF_RFC_3279
internal import IETF_RFC_5280
internal import IETF_RFC_5480
internal import IETF_RFC_5758
internal import IETF_RFC_8017
internal import IETF_RFC_9846
internal import ISO_8824_1
internal import ISO_8825_1
internal import NIST_FIPS_180
internal import NIST_FIPS_186

extension TLS {
    enum Signature {}
}

extension TLS.Signature {
    static let schemes: [IETF.RFC.`9846`.Extension.SignatureScheme] = [
        .ecdsaSecp256r1Sha256,
        .ecdsaSecp384r1Sha384,
        .rsaPssRsaeSha256,
        .rsaPssRsaeSha384,
        .rsaPkcs1Sha256,
        .rsaPkcs1Sha384,
        .rsaPkcs1Sha512,
    ]

    static let handshake: [IETF.RFC.`9846`.Extension.SignatureScheme] = [
        .ecdsaSecp256r1Sha256,
        .ecdsaSecp384r1Sha384,
        .rsaPssRsaeSha256,
        .rsaPssRsaeSha384,
    ]

    static let exchange: [IETF.RFC.`9846`.Extension.SignatureScheme] =
        handshake + [
            .rsaPkcs1Sha256,
            .rsaPkcs1Sha384,
            .rsaPkcs1Sha512,
        ]

    static func verify(
        _ certificate: IETF.RFC.`5280`.Certificate,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) -> Bool {
        do throws(Failure) {
            return try check(certificate, key: key)
        } catch {
            return false
        }
    }

    static func verify(
        _ list: IETF.RFC.`5280`.CertificateList,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) -> Bool {
        guard list.hasConsistentSignatureAlgorithm else { return false }
        do throws(Failure) {
            return try check(
                Array(list.signatureValue.bytes),
                of: list.tbsCertListBytes,
                algorithm: list.signatureAlgorithm,
                key: key
            )
        } catch {
            return false
        }
    }

    static func verify(
        _ signature: [UInt8],
        of content: [UInt8],
        scheme: IETF.RFC.`9846`.Extension.SignatureScheme,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) -> Bool {
        do throws(Failure) {
            return try check(signature, of: content, scheme: scheme, key: key)
        } catch {
            return false
        }
    }

    static func verify(
        legacy signature: [UInt8],
        of content: [UInt8],
        scheme: IETF.RFC.`9846`.Extension.SignatureScheme,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) -> Bool {
        let hash: IETF.RFC.`5758`.Signature
        switch scheme {
        case .ecdsaSecp256r1Sha256: hash = .ecdsaWithSHA256
        case .ecdsaSecp384r1Sha384: hash = .ecdsaWithSHA384
        default: return verify(signature, of: content, scheme: scheme, key: key)
        }
        do throws(Failure) {
            return try ecdsa(signature, of: content, hash: hash, key: key)
        } catch {
            return false
        }
    }

    static func check(
        _ certificate: IETF.RFC.`5280`.Certificate,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) throws(Failure) -> Bool {
        try check(
            Array(certificate.signatureValue.bytes),
            of: certificate.tbsCertificateBytes,
            algorithm: certificate.signatureAlgorithm,
            key: key
        )
    }

    static func check(
        _ signature: [UInt8],
        of message: [UInt8],
        algorithm identifier: IETF.RFC.`5280`.AlgorithmIdentifier,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) throws(Failure) -> Bool {
        switch key.algorithm.algorithm {
        case IETF.RFC.`8017`.Identifier.rsaEncryption:
            let rsa = try rsa(key)
            let algorithm: IETF.RFC.`8017`.Algorithm
            do throws(ISO.`8824`.`1`.Error) {
                algorithm = try IETF.RFC.`8017`.Algorithm(derEncoded: Self.der(identifier))
            } catch {
                throw .malformed
            }
            switch algorithm {
            case .pkcs1(let scheme):
                guard accepts(scheme.hash) else { throw .unsupported }
                return scheme.verify(signature, for: message, key: rsa)

            case .pss(let scheme):
                guard accepts(scheme.hash) else { throw .unsupported }
                return scheme.verify(signature, for: message, key: rsa)

            case .encryption: return false
            }

        default:
            let algorithm: IETF.RFC.`5758`.Signature
            do throws(ISO.`8824`.`1`.Error) {
                algorithm = try IETF.RFC.`5758`.Signature(identifier)
            } catch {
                throw .malformed
            }
            return try Self.ecdsa(signature, of: message, hash: algorithm, key: key)
        }
    }

    static func accepts(_ hash: IETF.RFC.`8017`.Hash) -> Bool {
        [IETF.RFC.`8017`.Hash.sha256, .sha384, .sha512].contains { $0.prefix == hash.prefix }
    }

    static func rsa(_ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) throws(Failure) -> IETF.RFC.`8017`.Key {
        let rsa: IETF.RFC.`8017`.Key
        do throws(ISO.`8824`.`1`.Error) {
            rsa = try IETF.RFC.`8017`.Key(derEncoded: Array(key.subjectPublicKey.bytes))
        } catch {
            throw .malformed
        }
        guard rsa.bits >= 2048 else { throw .unsupported }
        return rsa
    }

    static func supports(_ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool {
        do throws(Failure) {
            guard key.algorithm.algorithm != IETF.RFC.`8017`.Identifier.rsaEncryption else {
                _ = try rsa(key)
                return true
            }
            let curve = try point(key).curve
            return curve == .secp256r1 || curve == .secp384r1
        } catch {
            return false
        }
    }

    static func isPermitted(_ leaf: IETF.RFC.`5280`.Certificate) -> Bool {
        guard let found = leaf.tbsCertificate.extensions.first(where: { $0.extnID == IETF.RFC.`5280`.KeyUsage.extensionID }) else {
            return true
        }
        do throws(ISO.`8824`.`1`.Error) {
            return try IETF.RFC.`5280`.KeyUsage(found).digitalSignature
        } catch {
            return false
        }
    }

    static func point(_ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) throws(Failure) -> IETF.RFC.`5480`.PublicKey {
        do throws(ISO.`8824`.`1`.Error) {
            return try IETF.RFC.`5480`.PublicKey(key)
        } catch {
            throw .malformed
        }
    }

    static func digest(_ message: [UInt8], hash algorithm: IETF.RFC.`5758`.Signature) -> [UInt8]? {
        let bytes = [Byte](bitPatterns: message)
        switch algorithm {
        case .ecdsaWithSHA256: return NIST.FIPS.`180`.SHA256.digest(bytes).bytes.map(\.underlying)
        case .ecdsaWithSHA384: return NIST.FIPS.`180`.SHA384.digest(bytes).bytes.map(\.underlying)
        case .ecdsaWithSHA512: return NIST.FIPS.`180`.SHA512.digest(bytes).bytes.map(\.underlying)
        case .ecdsaWithSHA224, .dsaWithSHA224, .dsaWithSHA256: return nil
        }
    }

    static func ecdsa(
        _ signature: [UInt8],
        of content: [UInt8],
        hash: IETF.RFC.`5758`.Signature,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) throws(Failure) -> Bool {
        guard let digest = digest(content, hash: hash) else { throw .unsupported }
        let ec = try point(key)
        guard case .uncompressed(let x, let y) = ec.point else { throw .unsupported }
        let value: IETF.RFC.`3279`.`Ecdsa-Sig-Value`
        do throws(ISO.`8824`.`1`.Error) {
            value = try IETF.RFC.`3279`.`Ecdsa-Sig-Value`(derEncoded: signature)
        } catch {
            throw .malformed
        }
        switch ec.curve {
        case .secp256r1:
            do throws(NIST.FIPS.`186`.ECDSA.P256.Error) {
                let p256 = try NIST.FIPS.`186`.ECDSA.P256.PublicKey(x: x, y: y)
                let signature = try NIST.FIPS.`186`.ECDSA.P256.Signature(r: value.r, s: value.s)
                return p256.isValidSignature(signature, digest: digest)
            } catch {
                throw .invalid
            }

        case .secp384r1:
            do throws(NIST.FIPS.`186`.ECDSA.P384.Error) {
                let p384 = try NIST.FIPS.`186`.ECDSA.P384.PublicKey(x: x, y: y)
                let signature = try NIST.FIPS.`186`.ECDSA.P384.Signature(r: value.r, s: value.s)
                return p384.isValidSignature(signature, digest: digest)
            } catch {
                throw .invalid
            }

        default:
            throw .unsupported
        }
    }

    static func check(
        _ signature: [UInt8],
        of content: [UInt8],
        scheme: IETF.RFC.`9846`.Extension.SignatureScheme,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) throws(Failure) -> Bool {
        switch scheme {
        case .ecdsaSecp256r1Sha256:
            guard try point(key).curve == .secp256r1 else { throw .unsupported }
            return try Self.ecdsa(signature, of: content, hash: .ecdsaWithSHA256, key: key)

        case .ecdsaSecp384r1Sha384:
            guard try point(key).curve == .secp384r1 else { throw .unsupported }
            return try Self.ecdsa(signature, of: content, hash: .ecdsaWithSHA384, key: key)

        case .rsaPssRsaeSha256, .rsaPssRsaeSha384:
            guard key.algorithm.algorithm == IETF.RFC.`8017`.Identifier.rsaEncryption else { throw .unsupported }
            let rsa = try rsa(key)
            let hash: IETF.RFC.`8017`.Hash = scheme == .rsaPssRsaeSha256 ? .sha256 : .sha384
            return IETF.RFC.`8017`.RSASSA.PSS(hash).verify(signature, for: content, key: rsa)

        case .rsaPkcs1Sha256, .rsaPkcs1Sha384, .rsaPkcs1Sha512:
            guard key.algorithm.algorithm == IETF.RFC.`8017`.Identifier.rsaEncryption else { throw .unsupported }
            let rsa = try rsa(key)
            let hash: IETF.RFC.`8017`.Hash =
                switch scheme {
                case .rsaPkcs1Sha256: .sha256
                case .rsaPkcs1Sha384: .sha384
                default: .sha512
                }
            return IETF.RFC.`8017`.RSASSA.PKCS1(hash).verify(signature, for: content, key: rsa)

        default:
            throw .unsupported
        }
    }

    static func sign(
        _ content: [UInt8],
        key: NIST.FIPS.`186`.ECDSA.P256.PrivateKey
    ) throws(ISO.`8824`.`1`.Error) -> [UInt8] {
        let signature = key.signature(for: content)
        var serializer = ISO.`8825`.`1`.DER.Serializer()
        try serializer.serialize(IETF.RFC.`3279`.`Ecdsa-Sig-Value`(r: signature.r, s: signature.s))
        return serializer.serializedBytes
    }

    static func der(_ identifier: IETF.RFC.`5280`.AlgorithmIdentifier) throws(ISO.`8824`.`1`.Error) -> [UInt8] {
        var serializer = ISO.`8825`.`1`.DER.Serializer()
        try serializer.serialize(identifier)
        return serializer.serializedBytes
    }
}
