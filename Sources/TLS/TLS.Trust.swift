internal import Cardinal
internal import File_System
internal import IETF_RFC_4158
public import IETF_RFC_5280
public import IETF_RFC_7468
public import IETF_RFC_9525
internal import ISO_8824_1
internal import ISO_8825_1

extension TLS {
    public struct Trust: Sendable, Hashable {
        public let anchors: [IETF.RFC.`5280`.TrustAnchor]

        public var distrusted: [IETF.RFC.`5280`.Certificate]

        public var pins: [Pin]

        public var policy: IETF.RFC.`5280`.Path.Policy

        public var revocation: IETF.RFC.`5280`.Revocation?

        public init(
            anchors: [IETF.RFC.`5280`.TrustAnchor],
            distrusted: [IETF.RFC.`5280`.Certificate] = [],
            pins: [Pin] = [],
            policy: IETF.RFC.`5280`.Path.Policy = IETF.RFC.`5280`.Path.Policy(),
            revocation: IETF.RFC.`5280`.Revocation? = nil
        ) {
            self.anchors = anchors
            self.distrusted = distrusted
            self.pins = pins
            self.policy = policy
            self.revocation = revocation
        }
    }
}

extension TLS.Trust {
    public init(certificates: [IETF.RFC.`5280`.Certificate], distrusted: [IETF.RFC.`5280`.Certificate] = []) {
        self.init(anchors: certificates.compactMap { IETF.RFC.`5280`.TrustAnchor($0) }, distrusted: distrusted)
    }
}

extension TLS.Trust {
    public init<Bytes: Swift.Collection>(pem bytes: Bytes) throws(IETF.RFC.`7468`.Error)
    where Bytes.Element == UInt8 {
        self.init(anchors: try Self.anchors(pem: bytes.map { Byte($0) }))
    }

    static func anchors<Bytes: Swift.Collection>(
        pem bytes: Bytes
    ) throws(IETF.RFC.`7468`.Error) -> [IETF.RFC.`5280`.TrustAnchor] where Bytes.Element == Byte {
        try Self.certificates(pem: bytes).compactMap { IETF.RFC.`5280`.TrustAnchor($0) }
    }

    static func certificates<Bytes: Swift.Collection>(
        pem bytes: Bytes
    ) throws(IETF.RFC.`7468`.Error) -> [IETF.RFC.`5280`.Certificate] where Bytes.Element == Byte {
        let messages = try [IETF.RFC.`7468`.Message](ascii: bytes)
        var certificates: [IETF.RFC.`5280`.Certificate] = []
        certificates.reserveCapacity(messages.count)
        for message in messages where message.label == .certificate {
            do throws(ISO.`8824`.`1`.Error) {
                certificates.append(try IETF.RFC.`5280`.Certificate(derEncoded: message.contents))
            } catch {
                continue
            }
        }
        return certificates
    }
}

extension TLS.Trust {
    public static let bundles: [Swift.String] = Store.system.bundles

    public static func platform(
        store: Store = .system
    ) throws(IETF.RFC.`7468`.Error) -> TLS.Trust? {
        var base: [IETF.RFC.`5280`.TrustAnchor]?
        for bundle in store.bundles {
            let bytes: [Byte]
            do throws(Failure) {
                bytes = try contents(of: bundle)
            } catch {
                continue
            }
            base = try Self.anchors(pem: bytes)
            break
        }
        let added = store.added.flatMap { certificates(in: $0) }.compactMap { IETF.RFC.`5280`.TrustAnchor($0) }
        guard base != nil || !added.isEmpty else { return nil }
        let blocked = TLS.Trust(anchors: [], distrusted: store.blocked.flatMap { certificates(in: $0) })
        var anchors: [IETF.RFC.`5280`.TrustAnchor] = []
        anchors.reserveCapacity((base?.count ?? 0) + added.count)
        for anchor in base ?? [] where !blocked.distrusts(anchor) && !anchors.contains(anchor) {
            anchors.append(anchor)
        }
        for anchor in added where !blocked.distrusts(anchor) && !anchors.contains(anchor) {
            anchors.append(anchor)
        }
        return TLS.Trust(anchors: anchors, distrusted: blocked.distrusted)
    }

    static func contents(of location: Swift.String) throws(Failure) -> [Byte] {
        let path: File.Path
        do throws(File.Path.Error) {
            path = try File.Path(location)
        } catch {
            throw .unreadable
        }
        return try contents(at: path)
    }

    static func contents(at path: File.Path) throws(Failure) -> [Byte] {
        let bytes: [Byte]?
        do throws(File.System.Read.Full.Error) {
            bytes = try File(path).read.existing()
        } catch {
            throw .unreadable
        }
        guard let bytes else { throw .unreadable }
        return bytes
    }

    static func certificates(in directory: File.Directory) -> [IETF.RFC.`5280`.Certificate] {
        let entries: [File.Directory.Entry]
        do throws(Failure) {
            entries = try listing(of: directory)
        } catch {
            return []
        }
        var certificates: [IETF.RFC.`5280`.Certificate] = []
        for entry in entries where entry.type == .file {
            let bytes: [Byte]
            do throws(Failure) {
                bytes = try contents(at: try location(of: entry))
            } catch {
                continue
            }
            certificates.append(contentsOf: blocks(in: bytes.map(\.underlying)))
        }
        return certificates
    }

    static func listing(of directory: File.Directory) throws(Failure) -> [File.Directory.Entry] {
        do throws(File.Directory.Contents.Error) {
            return try File.Directory.Contents.list(at: directory)
        } catch {
            throw .unreadable
        }
    }

    static func location(of entry: File.Directory.Entry) throws(Failure) -> File.Path {
        do {
            return try entry.path()
        } catch {
            throw .unreadable
        }
    }

    static func blocks(in bytes: [UInt8]) -> [IETF.RFC.`5280`.Certificate] {
        let begin = Array("-----BEGIN CERTIFICATE-----".utf8)
        let end = Array("-----END CERTIFICATE-----".utf8)
        var certificates: [IETF.RFC.`5280`.Certificate] = []
        var index = 0
        while let start = find(begin, in: bytes, from: index), let stop = find(end, in: bytes, from: start) {
            let block = bytes[start..<(stop + end.count)].map { Byte($0) }
            do throws(IETF.RFC.`7468`.Error) {
                certificates.append(contentsOf: try Self.certificates(pem: block))
            } catch {}
            index = stop + end.count
        }
        return certificates
    }

    private static func find(_ needle: [UInt8], in bytes: [UInt8], from start: Int) -> Int? {
        guard bytes.count >= needle.count, start <= bytes.count - needle.count else { return nil }
        for index in start...(bytes.count - needle.count) where bytes[index] == needle[0] {
            if bytes[index..<(index + needle.count)].elementsEqual(needle) { return index }
        }
        return nil
    }
}

extension TLS.Trust {
    func distrusts(_ name: IETF.RFC.`5280`.Name, with key: IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool {
        distrusted.contains { $0.tbsCertificate.subjectPublicKeyInfo == key && $0.tbsCertificate.subject.matches(name) }
    }

    func distrusts(_ certificate: IETF.RFC.`5280`.Certificate) -> Bool {
        distrusts(certificate.tbsCertificate.subject, with: certificate.tbsCertificate.subjectPublicKeyInfo)
    }

    func distrusts(_ anchor: IETF.RFC.`5280`.TrustAnchor) -> Bool {
        distrusts(anchor.name, with: anchor.subjectPublicKeyInfo)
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
        guard !distrusts(leaf) else { throw .distrusted }
        try Self.identify(leaf, as: reference)
        try Self.authorizeServer(leaf)
        guard TLS.Signature.supports(leaf.tbsCertificate.subjectPublicKeyInfo) else { throw .unsupported }
        let pinned = pins.reduce(into: Swift.Set<Key>()) { keys, pin in
            if pin.applies(to: reference) { keys.formUnion(pin.keys) }
        }
        var seen: [Key] = []
        var unreadable: TLS.Trust.Error?
        var misused = false
        let intermediates = chain.dropFirst().filter { !distrusts($0) }
        let builder = IETF.RFC.`4158`.Builder(
            anchors: distrusted.isEmpty ? anchors : anchors.filter { !distrusts($0) },
            intermediates: intermediates,
            limits: IETF.RFC.`4158`.Limits(certificates: Cardinal(UInt(Self.depth))),
            policy: policy,
            revocation: revocation
        )
        do throws(IETF.RFC.`4158`.Error) {
            let lists = { (list: IETF.RFC.`5280`.CertificateList, key: IETF.RFC.`5280`.SubjectPublicKeyInfo) in
                TLS.Signature.verify(list, key: key)
            }
            _ = try builder.route(to: leaf, at: time, verifyingList: lists) { certificate, key in
                TLS.Signature.verify(certificate, key: key)
            } accepting: { route in
                do throws(TLS.Trust.Error) {
                    guard try Self.issuesServers(route) else {
                        misused = true
                        return false
                    }
                    guard !pinned.isEmpty else { return true }
                    let keys = try Self.keys(of: route)
                    if keys.contains(where: pinned.contains) { return true }
                    for key in keys where !seen.contains(key) {
                        seen.append(key)
                    }
                } catch {
                    unreadable = error
                }
                return false
            }
        } catch {
            if let unreadable { throw unreadable }
            guard seen.isEmpty else { throw .unpinned(seen: seen) }
            guard !misused else { throw .purpose }
            guard intermediates.count == chain.dropFirst().count else { throw .distrusted }
            switch error {
            case .issuer, .refused: throw .unknownIssuer
            case .path(let failure): throw .path(failure)
            case .limit: throw .exhausted
            }
        }
    }

    @discardableResult
    public func validate(
        encoded certificates: [[Byte]],
        for reference: IETF.RFC.`9525`.Reference,
        at time: IETF.RFC.`5280`.Time
    ) throws(Error) -> IETF.RFC.`5280`.Certificate {
        let chain = try Self.chain(certificates)
        guard let leaf = chain.first else { throw .empty }
        try validate(chain, for: reference, at: time)
        return leaf
    }

    static func chain(_ certificates: [[Byte]]) throws(Error) -> [IETF.RFC.`5280`.Certificate] {
        do throws(ISO.`8824`.`1`.Error) {
            return try certificates.map { bytes throws(ISO.`8824`.`1`.Error) in
                try IETF.RFC.`5280`.Certificate(derEncoded: TLS.Suite.octets(bytes))
            }
        } catch {
            throw .malformed(error)
        }
    }

    static func keys(of route: IETF.RFC.`4158`.Route) throws(Error) -> [Key] {
        let infos =
            route.path.certificates.reversed().map(\.tbsCertificate.subjectPublicKeyInfo) + [route.anchor.subjectPublicKeyInfo]
        do throws(ISO.`8824`.`1`.Error) {
            return try infos.map { info throws(ISO.`8824`.`1`.Error) in try Key(info) }
        } catch {
            throw .malformed(error)
        }
    }

    static func authorizeServer(_ leaf: IETF.RFC.`5280`.Certificate) throws(Error) {
        let permitted: Bool
        do throws(ISO.`8824`.`1`.Error) {
            permitted = try leaf.permits(IETF.RFC.`5280`.ExtendedKeyUsage.ID.serverAuth)
        } catch {
            throw .malformed(error)
        }
        guard permitted else { throw .purpose }
    }

    static func issuesServers(_ route: IETF.RFC.`4158`.Route) throws(Error) -> Bool {
        for issuer in route.path.certificates.dropLast() {
            guard try issuesServers(issuer) else { return false }
        }
        return true
    }

    static func issuesServers(_ issuer: IETF.RFC.`5280`.Certificate) throws(Error) -> Bool {
        let identifier = IETF.RFC.`5280`.ExtendedKeyUsage.extensionID
        guard let found = issuer.tbsCertificate.extensions.first(where: { $0.extnID == identifier }) else { return true }
        do throws(ISO.`8824`.`1`.Error) {
            let purposes = try IETF.RFC.`5280`.ExtendedKeyUsage(found).keyPurposeIDs
            return purposes.contains(IETF.RFC.`5280`.ExtendedKeyUsage.ID.serverAuth)
                || purposes.contains(IETF.RFC.`5280`.ExtendedKeyUsage.ID.anyExtendedKeyUsage)
        } catch {
            throw .malformed(error)
        }
    }

    static func identify(_ leaf: IETF.RFC.`5280`.Certificate, as reference: IETF.RFC.`9525`.Reference) throws(Error) {
        let identifier = IETF.RFC.`5280`.SubjectAlternativeName.extensionID
        guard let found = leaf.tbsCertificate.extensions.first(where: { $0.extnID == identifier }) else {
            throw .identity
        }
        let names: IETF.RFC.`5280`.SubjectAlternativeName
        do throws(ISO.`8824`.`1`.Error) {
            names = try IETF.RFC.`5280`.SubjectAlternativeName(found)
        } catch {
            throw .malformed(error)
        }
        guard reference.matches(names) else { throw .identity }
    }
}
