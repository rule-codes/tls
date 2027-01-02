import Foundation
import IETF_RFC_5280
import IETF_RFC_8017
import IETF_RFC_9846
import ISO_8824_1
import ISO_8825_1
import Testing

@testable import TLS

@Suite struct `TLS.Signature Tests` {
    static func info(_ pem: Swift.String) throws -> IETF.RFC.`5280`.SubjectPublicKeyInfo {
        try TLS.Fixture.certificate(pem).tbsCertificate.subjectPublicKeyInfo
    }

    static func info(_ pem: Swift.String, _ change: (inout [UInt8]) -> Void) throws -> IETF.RFC.`5280`.SubjectPublicKeyInfo {
        var info = try info(pem)
        var octets = Array(info.subjectPublicKey.bytes)
        change(&octets)
        info.subjectPublicKey = try ISO.`8824`.`1`.BitString(bytes: ArraySlice(octets))
        return info
    }

    static func identifier(_ algorithm: ISO.`8824`.`1`.ObjectIdentifier) -> IETF.RFC.`5280`.AlgorithmIdentifier {
        IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: algorithm)
    }

    static let sha224: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 10_045, 4, 3, 1]

    static func signature(of certificate: IETF.RFC.`5280`.Certificate) -> [UInt8] { Array(certificate.signatureValue.bytes) }

    static let messages = [UInt8](TLS.Fixture.pssMessage.utf8)
}

extension `TLS.Signature Tests` {
    @Test func `an RSA-PSS signature verifies in a certificate, and with SHA-384 in a handshake`() throws {
        let root = try TLS.Fixture.certificate(TLS.Fixture.pssRoot)
        let key = root.tbsCertificate.subjectPublicKeyInfo
        #expect(try TLS.Signature.check(root, key: key))
        var signature = [UInt8](try #require(Data(base64Encoded: TLS.Fixture.pssSignature, options: .ignoreUnknownCharacters)))
        #expect(try TLS.Signature.check(signature, of: Self.messages, scheme: .rsaPssRsaeSha384, key: key))
        #expect(try !TLS.Signature.check(signature, of: Self.messages, scheme: .rsaPssRsaeSha256, key: key))
        signature[0] ^= 1
        #expect(try !TLS.Signature.check(signature, of: Self.messages, scheme: .rsaPssRsaeSha384, key: key))
    }

    @Test func `each PKCS #1 scheme verifies with its own hash`() throws {
        for (pem, issuer, scheme) in [
            (TLS.Fixture.rsaLeaf, TLS.Fixture.rsaRoot, IETF.RFC.`9846`.Extension.SignatureScheme.rsaPkcs1Sha256), (TLS.Fixture.sha512Leaf, TLS.Fixture.sha512Root, .rsaPkcs1Sha512),
        ] {
            let certificate = try TLS.Fixture.certificate(pem)
            for other in [IETF.RFC.`9846`.Extension.SignatureScheme.rsaPkcs1Sha256, .rsaPkcs1Sha384, .rsaPkcs1Sha512] {
                let verifies = try TLS.Signature.check(
                    Self.signature(of: certificate),
                    of: certificate.tbsCertificateBytes,
                    scheme: other,
                    key: Self.info(issuer)
                )
                #expect(verifies == (other == scheme))
            }
        }
    }

    @Test func `a scheme that the key is not for, or that is not known, is unsupported`() throws {
        let p256 = try Self.info(TLS.Fixture.leaf)
        let p384 = try Self.info(TLS.Fixture.p384Leaf)
        for (scheme, key) in [
            (IETF.RFC.`9846`.Extension.SignatureScheme.ecdsaSecp256r1Sha256, p384), (.ecdsaSecp384r1Sha384, p256), (.rsaPssRsaeSha256, p256), (.rsaPkcs1Sha256, p256),
            (.init(rawValue: 0x0807), p256),
        ] {
            #expect(throws: TLS.Signature.Failure.unsupported) { try TLS.Signature.check([], of: [], scheme: scheme, key: key) }
            #expect(!TLS.Signature.verify([], of: [], scheme: scheme, key: key))
        }
    }

    @Test func `an algorithm that is not one of signatures, or not of the key, verifies nothing`() throws {
        let rsa = try Self.info(TLS.Fixture.rsaLeaf)
        let ecdsa = try TLS.Fixture.certificate(TLS.Fixture.leaf).signatureAlgorithm
        let key = try Self.info(TLS.Fixture.leaf)
        #expect(try !TLS.Signature.check([], of: [], algorithm: rsa.algorithm, key: rsa))
        #expect(throws: TLS.Signature.Failure.malformed) { try TLS.Signature.check([], of: [], algorithm: ecdsa, key: rsa) }
        #expect(throws: TLS.Signature.Failure.malformed) { try TLS.Signature.check([], of: [], algorithm: rsa.algorithm, key: key) }
        let unread = try Self.info(TLS.Fixture.rsaLeaf) { $0 = [5] }
        #expect(throws: TLS.Signature.Failure.malformed) { try TLS.Signature.check([], of: [], algorithm: rsa.algorithm, key: unread) }
        #expect(!TLS.Signature.supports(unread))
        #expect(throws: TLS.Signature.Failure.unsupported) {
            try TLS.Signature.check([], of: [], algorithm: Self.identifier(Self.sha224), key: key)
        }
    }

    @Test func `an RSA algorithm with SHA-1, SHA-224 or a truncated SHA-512 is unsupported`() throws {
        let key = try Self.info(TLS.Fixture.rsaLeaf)
        let null = try ISO.`8825`.`1`.Any(erasing: ISO.`8824`.`1`.Null())
        let empty = try ISO.`8825`.`1`.Any(derEncoded: ISO.`8825`.`1`.DER.parse([0x30, 0x00]))
        for algorithm in [
            IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: IETF.RFC.`8017`.Identifier.sha224WithRSAEncryption, parameters: null),
            .init(algorithm: IETF.RFC.`8017`.Identifier.sha512_224WithRSAEncryption, parameters: null),
            .init(algorithm: IETF.RFC.`8017`.Identifier.sha512_256WithRSAEncryption, parameters: null),
            .init(algorithm: IETF.RFC.`8017`.Identifier.rsassaPSS, parameters: empty),
        ] {
            #expect(throws: TLS.Signature.Failure.unsupported) { try TLS.Signature.check([], of: [], algorithm: algorithm, key: key) }
        }
    }

    @Test func `an ECDSA signature that does not decode, and a point that is no key, are refused`() throws {
        let message: [UInt8] = [1, 2, 3]
        let signature = try TLS.Signature.sign(message, key: TLS.Client.Identity.Test.identity().key)
        let algorithm = try TLS.Fixture.certificate(TLS.Fixture.leaf).signatureAlgorithm
        func check(_ signature: [UInt8], _ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) throws -> Bool {
            try TLS.Signature.check(signature, of: message, algorithm: algorithm, key: key)
        }
        #expect(try check(signature, Self.info(TLS.Fixture.clientCertificate)))
        #expect(try !check(signature, Self.info(TLS.Fixture.leaf)))
        #expect(throws: TLS.Signature.Failure.malformed) { try check([1], Self.info(TLS.Fixture.leaf)) }
        #expect(!TLS.Signature.verify(legacy: [1], of: message, scheme: .ecdsaSecp256r1Sha256, key: try Self.info(TLS.Fixture.leaf)))
        for pem in [TLS.Fixture.leaf, TLS.Fixture.p384Leaf] {
            let stray = try Self.info(pem) { $0[$0.index(before: $0.endIndex)] ^= 1 }
            #expect(throws: TLS.Signature.Failure.invalid) { try check(signature, stray) }
        }
        let compressed = try Self.info(TLS.Fixture.leaf) { $0 = [2] + $0[1...32] }
        #expect(throws: TLS.Signature.Failure.unsupported) { try check(signature, compressed) }
        #expect(throws: TLS.Signature.Failure.unsupported) { try check(signature, Self.info(TLS.Fixture.p521Leaf)) }
    }

    @Test func `a list whose two algorithms differ, or whose key is of another kind, is not verified`() throws {
        let key = try Self.info(TLS.Fixture.revocationRoot)
        var list = try TLS.Fixture.list(TLS.Fixture.emptyList)
        #expect(TLS.Signature.verify(list, key: key))
        #expect(!TLS.Signature.verify(list, key: try Self.info(TLS.Fixture.rsaRoot)))
        list.signatureAlgorithm = Self.identifier(Self.sha224)
        #expect(!TLS.Signature.verify(list, key: key))
    }

    @Test func `a leaf without key usage may sign, and one whose key usage does not decode may not`() throws {
        let usage = IETF.RFC.`5280`.KeyUsage.extensionID
        let free = try TLS.Fixture.altered(TLS.Fixture.leaf) { $0.extensions.removeAll { $0.extnID == usage } }
        let unread = try TLS.Fixture.altered(TLS.Fixture.leaf) { contents in
            contents.extensions.removeAll { $0.extnID == usage }
            contents.extensions.append(.init(extnID: usage, critical: true, extnValue: .init(contentBytes: [1])))
        }
        #expect(TLS.Signature.isPermitted(free))
        #expect(!TLS.Signature.isPermitted(unread))
    }
}
