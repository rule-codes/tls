public import IETF_RFC_1123
internal import IETF_RFC_9525

extension TLS.Trust {
    public struct Pin: Sendable, Hashable {
        public let host: IETF.RFC.`1123`.Domain
        public let subdomains: Bool
        public let keys: Swift.Set<TLS.Trust.Key>

        public init?(host: IETF.RFC.`1123`.Domain, subdomains: Bool = false, keys: Swift.Set<TLS.Trust.Key>) {
            guard !keys.isEmpty else { return nil }
            self.host = host
            self.subdomains = subdomains
            self.keys = keys
        }
    }
}

extension TLS.Trust.Pin {
    func applies(to reference: IETF.RFC.`9525`.Reference) -> Bool {
        guard case .dns(let name) = reference else { return false }
        return name == host || subdomains && name.isSubdomain(of: host)
    }
}
