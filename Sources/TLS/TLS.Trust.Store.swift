extension TLS.Trust {
    public struct Store: Sendable, Hashable {
        public let bundles: [Swift.String]
        public let added: [Swift.String]
        public let blocked: [Swift.String]

        public init(bundles: [Swift.String], added: [Swift.String] = [], blocked: [Swift.String] = []) {
            self.bundles = bundles
            self.added = added
            self.blocked = blocked
        }
    }
}

extension TLS.Trust.Store {

    public static let system = TLS.Trust.Store(
        bundles: [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            "/etc/ssl/cert.pem",
        ],
        added: [
            "/usr/local/share/ca-certificates",
            "/etc/pki/ca-trust/source/anchors",
        ],
        blocked: [
            "/etc/pki/ca-trust/source/blocklist",
            "/usr/share/pki/ca-trust-source/blocklist",
            "/etc/pki/ca-trust/source/blacklist",
            "/usr/share/pki/ca-trust-source/blacklist",
        ]
    )
}
