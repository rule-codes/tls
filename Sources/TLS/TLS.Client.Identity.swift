internal import CPU
internal import IETF_RFC_5480
internal import IETF_RFC_5915
internal import IETF_RFC_5958
internal import IETF_RFC_7468
internal import IETF_RFC_8017
internal import ISO_8824_1
internal import ISO_8825_1
public import NIST_FIPS_186

extension TLS.Client {
    public struct Identity: Sendable {
        public let certificates: [[UInt8]]

        public let key: NIST.FIPS.`186`.ECDSA.P256.PrivateKey

        public init(certificates: [[UInt8]], key: NIST.FIPS.`186`.ECDSA.P256.PrivateKey) throws(Error) {
            let info = try Self.leaf(certificates)
            let curve = try Self.curve(of: info.algorithm)
            guard curve == .secp256r1 else { throw .unsupported(.curve(curve)) }
            let point: IETF.RFC.`5480`.ECPoint
            do throws(ISO.`8824`.`1`.Error) {
                point = try IETF.RFC.`5480`.PublicKey(info).point
            } catch {
                throw .malformed(error)
            }
            guard case .uncompressed(let x, let y) = point, x == key.publicKey.x, y == key.publicKey.y else {
                throw .mismatch
            }
            self.certificates = certificates
            self.key = key
        }
    }
}

extension TLS.Client.Identity {
    public init<Chain: Swift.Collection, Key: Swift.Collection>(
        chain: Chain,
        key: Key
    ) throws(Error) where Chain.Element == UInt8, Key.Element == UInt8 {
        let certificates = Array(try Self.messages(chain).lazy.filter { $0.label == .certificate }.map(\.contents))
        let curve = try Self.curve(of: Self.leaf(certificates).algorithm)
        try self.init(certificates: certificates, key: try Self.key(Self.messages(key), curve: curve))
    }
}

extension TLS.Client.Identity {
    static let ecPrivateKey = label("EC PRIVATE KEY")

    static let rsaPrivateKey = label("RSA PRIVATE KEY")

    static func label(_ text: Swift.String) -> IETF.RFC.`7468`.Label? {
        do throws(IETF.RFC.`7468`.Error) {
            return try IETF.RFC.`7468`.Label(text)
        } catch {
            return nil
        }
    }

    static func messages<Bytes: Swift.Collection>(_ bytes: Bytes) throws(Error) -> [IETF.RFC.`7468`.Message]
    where Bytes.Element == UInt8 {
        do throws(IETF.RFC.`7468`.Error) {
            return try [IETF.RFC.`7468`.Message](ascii: bytes.map { Byte($0) })
        } catch {
            throw .pem(error)
        }
    }

    static func leaf(_ certificates: [[UInt8]]) throws(Error) -> IETF.RFC.`5280`.SubjectPublicKeyInfo {
        guard let leaf = certificates.first else { throw .certificate }
        do throws(ISO.`8824`.`1`.Error) {
            return try IETF.RFC.`5280`.Certificate(derEncoded: leaf).tbsCertificate.subjectPublicKeyInfo
        } catch {
            throw .malformed(error)
        }
    }

    static func curve(of identifier: IETF.RFC.`5280`.AlgorithmIdentifier) throws(Error) -> IETF.RFC.`5480`.Curve {
        let algorithm = identifier.algorithm
        guard algorithm != IETF.RFC.`8017`.Identifier.rsaEncryption else { throw .unsupported(.rsa) }
        guard algorithm == IETF.RFC.`5480`.Algorithm.ecPublicKey.objectIdentifier else {
            throw .unsupported(.algorithm(algorithm))
        }
        guard let parameters = identifier.parameters else {
            throw .malformed(.invalidASN1Object(reason: "An elliptic-curve key names its curve in ECParameters"))
        }
        do throws(ISO.`8824`.`1`.Error) {
            return try IETF.RFC.`5480`.Curve(ISO.`8824`.`1`.ObjectIdentifier(asn1Any: parameters))
        } catch {
            throw .malformed(error)
        }
    }

    static func key(
        _ messages: [IETF.RFC.`7468`.Message],
        curve leaf: IETF.RFC.`5480`.Curve
    ) throws(Error) -> NIST.FIPS.`186`.ECDSA.P256.PrivateKey {
        for message in messages {
            if message.label == rsaPrivateKey { throw .unsupported(.rsa) }
            let key: IETF.RFC.`5915`.ECPrivateKey
            let curve: IETF.RFC.`5480`.Curve
            if message.label == .privateKey {
                let info = try Self.decode(IETF.RFC.`5958`.OneAsymmetricKey.self, message.contents)
                curve = try Self.curve(of: info.privateKeyAlgorithm)
                key = try Self.decode(IETF.RFC.`5915`.ECPrivateKey.self, info.privateKey)
            } else if message.label == ecPrivateKey {
                key = try Self.decode(IETF.RFC.`5915`.ECPrivateKey.self, message.contents)
                curve = key.parameters ?? leaf
            } else {
                continue
            }
            guard curve == .secp256r1 else { throw .unsupported(.curve(curve)) }
            var octets = Array(repeating: 0, count: max(0, 32 - key.privateKey.count)) + key.privateKey
            defer { CPU.Secret.wipe(&octets) }
            do throws(NIST.FIPS.`186`.ECDSA.P256.Error) {
                return try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(rawRepresentation: octets)
            } catch {
                throw .key(error)
            }
        }
        throw .missing
    }

    static func decode<Value: ISO.`8825`.`1`.DER.Parseable>(_ type: Value.Type, _ octets: [UInt8]) throws(Error) -> Value
    where Value.ASN1Failure == ISO.`8824`.`1`.Error {
        do throws(ISO.`8824`.`1`.Error) {
            return try Value(derEncoded: octets)
        } catch {
            throw .malformed(error)
        }
    }
}

extension TLS.Client.Identity: Swift.Equatable {}
extension TLS.Client.Identity: Swift.Hashable {}
