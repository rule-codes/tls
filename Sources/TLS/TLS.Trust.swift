internal import Cardinal
internal import File_System
internal import IETF_RFC_4158
public import IETF_RFC_5280
public import IETF_RFC_7468
public import IETF_RFC_9525
internal import ISO_8824_1
internal import ISO_8825_1
internal import Product_Macro

extension TLS {
    @Memberwise
    public struct Trust: Sendable, Hashable {
        public let anchors: [IETF.RFC.`5280`.TrustAnchor]

        public let `public`: [IETF.RFC.`5280`.TrustAnchor]

        public var distrusted: [IETF.RFC.`5280`.Certificate] = []

        public var pins: [Pin] = []

        public var policy: IETF.RFC.`5280`.Path.Policy = IETF.RFC.`5280`.Path.Policy()

        public var revocation: IETF.RFC.`5280`.Revocation?
    }
}

extension TLS.Trust {
    public init(certificates: [IETF.RFC.`5280`.Certificate], distrusted: [IETF.RFC.`5280`.Certificate] = []) {
        self.init(anchors: certificates.compactMap { IETF.RFC.`5280`.TrustAnchor($0) }, distrusted: distrusted)
    }
}

extension TLS.Trust {
    public init(
        anchors: [IETF.RFC.`5280`.TrustAnchor],
        distrusted: [IETF.RFC.`5280`.Certificate] = [],
        pins: [Pin] = [],
        policy: IETF.RFC.`5280`.Path.Policy = IETF.RFC.`5280`.Path.Policy(),
        revocation: IETF.RFC.`5280`.Revocation? = nil
    ) {
        self.init(anchors: anchors, public: [], distrusted: distrusted, pins: pins, policy: policy, revocation: revocation)
    }

    public var `anchors under which a wildcard over one label counts`: [IETF.RFC.`5280`.TrustAnchor] {
        `public`.isEmpty ? anchors : anchors.filter { !`public`.contains($0) }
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
            guard let bytes = contents(of: bundle) else { continue }
            base = try Self.anchors(pem: bytes)
            break
        }
        let added = store.added.flatMap { certificates(in: $0) }.compactMap { IETF.RFC.`5280`.TrustAnchor($0) }
        guard base != nil || !added.isEmpty else { return nil }
        let blocked = TLS.Trust(anchors: [], distrusted: store.blocked.flatMap { certificates(in: $0) })
        var anchors: [IETF.RFC.`5280`.TrustAnchor] = []
        anchors.reserveCapacity((base?.count ?? 0) &+ added.count)
        for anchor in base ?? [] where !blocked.distrusts(anchor) && !anchors.contains(anchor) {
            anchors.append(anchor)
        }
        let known = added.isEmpty ? anchors : anchors.filter { !added.contains($0) }
        for anchor in added where !blocked.distrusts(anchor) && !anchors.contains(anchor) {
            anchors.append(anchor)
        }
        return TLS.Trust(anchors: anchors, public: known, distrusted: blocked.distrusted)
    }

    static func contents(of location: Swift.String) -> [Byte]? {
        do throws(File.Path.Error) {
            return contents(at: try File.Path(location))
        } catch {
            return nil
        }
    }

    static func contents(at path: File.Path) -> [Byte]? {
        do throws(File.System.Read.Full.Error) {
            return try File(path).read.existing()
        } catch {
            return nil
        }
    }

    static func certificates(in directory: File.Directory) -> [IETF.RFC.`5280`.Certificate] {
        var certificates: [IETF.RFC.`5280`.Certificate] = []
        for path in files(in: directory) {
            if let bytes = contents(at: path) { certificates.append(contentsOf: blocks(in: bytes.map(\.underlying))) }
        }
        return certificates
    }

    static func files(in directory: File.Directory) -> [File.Path] {
        do throws(File.Directory.Contents.Error) {
            return try File.Directory.Contents.list(at: directory).compactMap { $0.type == .file ? $0.validPath : nil }
        } catch {
            return []
        }
    }

    static func blocks(in bytes: [UInt8]) -> [IETF.RFC.`5280`.Certificate] {
        let begin = Array("-----BEGIN CERTIFICATE-----".utf8)
        let end = Array("-----END CERTIFICATE-----".utf8)
        var certificates: [IETF.RFC.`5280`.Certificate] = []
        var rest = bytes[...]
        while let block = tail(from: begin, in: rest), let last = tail(from: end, in: block) {
            rest = last.dropFirst(end.count)
            do throws(IETF.RFC.`7468`.Error) {
                certificates.append(contentsOf: try Self.certificates(pem: block.dropLast(rest.count).map { Byte($0) }))
            } catch {}
        }
        return certificates
    }

    private static func tail(from needle: [UInt8], in bytes: ArraySlice<UInt8>) -> ArraySlice<UInt8>? {
        var rest = bytes.drop { $0 != needle.first }
        while !rest.isEmpty {
            if rest.starts(with: needle) { return rest }
            rest = rest.dropFirst().drop { $0 != needle.first }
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
        let isNamed = try Self.identify(leaf, as: reference)
        try Self.authorizeServer(leaf)
        guard TLS.Signature.supports(leaf.tbsCertificate.subjectPublicKeyInfo) else { throw .unsupported }
        guard !isNamed, !`public`.isEmpty else { return try route(to: leaf, through: chain, from: anchors, for: reference, at: time) }
        do throws(Error) {
            let anchors = `anchors under which a wildcard over one label counts`
            return try route(to: leaf, through: chain, from: anchors, for: reference, at: time)
        } catch {
            try route(to: leaf, through: chain, from: anchors, for: reference, at: time)
            throw .identity
        }
    }

    private func route(
        to leaf: IETF.RFC.`5280`.Certificate,
        through chain: [IETF.RFC.`5280`.Certificate],
        from anchors: [IETF.RFC.`5280`.TrustAnchor],
        for reference: IETF.RFC.`9525`.Reference,
        at time: IETF.RFC.`5280`.Time
    ) throws(Error) {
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
            limits: IETF.RFC.`4158`.Limits(certificates: Cardinal(UInt(clamping: Self.depth))),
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

    static func identify(_ leaf: IETF.RFC.`5280`.Certificate, as reference: IETF.RFC.`9525`.Reference) throws(Error) -> Bool {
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
        if names.names.contains(where: { !isWildcardOverOneLabel($0) && reference.matches($0) }) { return true }
        guard reference.matches(names) else { throw .identity }
        return false
    }

    private static func isWildcardOverOneLabel(_ name: IETF.RFC.`5280`.GeneralName) -> Bool {
        guard case .dNSName(let presented) = name, presented.bytes.starts(with: "*.".utf8) else { return false }
        return !presented.bytes.dropFirst(2).contains(UInt8(ascii: "."))
    }
}
