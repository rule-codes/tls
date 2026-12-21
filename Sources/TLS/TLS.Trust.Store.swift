public import File_System

extension TLS.Trust {
    public struct Store: Sendable, Hashable {
        public let bundles: [Swift.String]
        public let added: [File.Directory]
        public let blocked: [File.Directory]

        public init(bundles: [Swift.String], added: [File.Directory] = [], blocked: [File.Directory] = []) {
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
            File.Directory("/usr/local/share/ca-certificates"),
            File.Directory("/etc/pki/ca-trust/source/anchors"),
        ],
        blocked: [
            File.Directory("/etc/pki/ca-trust/source/blocklist"),
            File.Directory("/usr/share/pki/ca-trust-source/blocklist"),
            File.Directory("/etc/pki/ca-trust/source/blacklist"),
            File.Directory("/usr/share/pki/ca-trust-source/blacklist"),
        ]
    )
}
