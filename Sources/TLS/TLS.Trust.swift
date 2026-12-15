internal import File_System
public import IETF_RFC_5280
public import IETF_RFC_7468
public import IETF_RFC_9525
internal import ISO_8824
internal import ISO_8825

extension TLS {
    public struct Trust: Sendable, Hashable {
        public let anchors: [IETF.RFC.`5280`.TrustAnchor]

        public init(anchors: [IETF.RFC.`5280`.TrustAnchor]) {
            self.anchors = anchors
        }
    }
}

extension TLS.Trust {
    public init(certificates: [IETF.RFC.`5280`.Certificate]) {
        self.init(anchors: certificates.map(IETF.RFC.`5280`.TrustAnchor.init))
    }
}

extension TLS.Trust {
    public init<Bytes: Swift.Collection>(pem bytes: Bytes) throws(IETF.RFC.`7468`.Error)
    where Bytes.Element == UInt8 {
        let messages = try [IETF.RFC.`7468`.Message](ascii: bytes.map { Byte($0) })
        var certificates: [IETF.RFC.`5280`.Certificate] = []
        certificates.reserveCapacity(messages.count)
        for message in messages where message.label == .certificate {
            do throws(ISO.`8824`.Error) {
                certificates.append(try IETF.RFC.`5280`.Certificate(derEncoded: message.contents))
            } catch {
                continue
            }
        }
        self.init(certificates: certificates)
    }
}

extension TLS.Trust {
    public static let bundles: [Swift.String] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ]

    public static func platform() throws(IETF.RFC.`7468`.Error) -> TLS.Trust? {
        for bundle in bundles {
            guard let path = try? File.Path(bundle), let bytes = try? File(path).read.existing() else {
                continue
            }
            return try TLS.Trust(pem: bytes.map { $0.underlying })
        }
        return nil
    }
}

extension TLS.Trust {
    public static let depth = 10

    public func validate(
        _ chain: [IETF.RFC.`5280`.Certificate],
        for reference: IETF.RFC.`9525`.Reference,
        at time: IETF.RFC.`5280`.Time
    ) throws(Error) {
        guard let leaf = chain.first else { throw .empty }
        try Self.identify(leaf, as: reference)
        var path = [leaf]
        var current = leaf
        var failure: Error = .unknownIssuer
        while path.count <= Self.depth {
            for anchor in anchors where anchor.name == current.tbsCertificate.issuer {
                do throws(IETF.RFC.`5280`.Path.Error) {
                    try IETF.RFC.`5280`.Path(path.reversed()).validate(from: anchor, at: time) { certificate, key in
                        TLS.Signature.verify(certificate, key: key)
                    }
                    return
                } catch {
                    failure = .path(error)
                }
            }
            let issuer = current.tbsCertificate.issuer
            guard
                let next = chain.dropFirst().first(where: { candidate in
                    candidate.tbsCertificate.subject == issuer && !path.contains(candidate)
                })
            else {
                throw failure
            }
            path.append(next)
            current = next
        }
        throw failure
    }

    static func identify(_ leaf: IETF.RFC.`5280`.Certificate, as reference: IETF.RFC.`9525`.Reference) throws(Error) {
        let identifier = IETF.RFC.`5280`.SubjectAlternativeName.extensionID
        guard let found = leaf.tbsCertificate.extensions.first(where: { $0.extnID == identifier }) else {
            throw .identity
        }
        let names: IETF.RFC.`5280`.SubjectAlternativeName
        do throws(ISO.`8824`.Error) {
            names = try IETF.RFC.`5280`.SubjectAlternativeName(found)
        } catch {
            throw .malformed(error)
        }
        guard reference.matches(names) else { throw .identity }
    }
}
