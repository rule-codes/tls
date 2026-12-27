import Byte
import File_System
import IETF_RFC_5280
import IETF_RFC_7468
import ISO_8825_1

extension Peer {
    struct Chain: Sendable {
        let certificate: Swift.String
        let key: Swift.String
        let root: IETF.RFC.`5280`.Certificate
    }
}

extension Peer.Chain {
    enum Algorithm: CaseIterable, Sendable {
        case ecdsa
        case rsa
    }
}

extension Peer.Chain {
    static let ecdsa = Result { try make(.ecdsa) }

    static let rsa = Result { try make(.rsa) }

    static let stranger = Result { try make(.ecdsa, name: "stranger") }

    static func of(_ algorithm: Algorithm) throws -> Self {
        switch algorithm {
        case .ecdsa: try ecdsa.get()
        case .rsa: try rsa.get()
        }
    }

    static func make(_ algorithm: Algorithm, name: Swift.String? = nil) throws -> Self {
        let path = try File.Path.Temporary.unique(prefix: "tls-peer-", suffix: "-\(name ?? "\(algorithm)")")
        let folder = Swift.String(path)
        try Peer.execute("mkdir", ["-p", folder])
        let kind =
            switch algorithm {
            case .ecdsa: ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
            case .rsa: ["-newkey", "rsa:2048"]
            }
        try Peer.execute(
            "openssl",
            ["req", "-x509", "-nodes", "-days", "365", "-subj", "/CN=TLS Peer Root \(name ?? "\(algorithm)")"] + kind + [
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", folder + "/root.key", "-out", folder + "/root.pem",
            ]
        )
        try Peer.execute(
            "openssl",
            ["req", "-x509", "-nodes", "-days", "365", "-subj", "/CN=server.test"] + kind + [
                "-CA", folder + "/root.pem", "-CAkey", folder + "/root.key",
                "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
                "-addext", "extendedKeyUsage=serverAuth", "-addext", "subjectAltName=DNS:server.test",
                "-keyout", folder + "/leaf.key", "-out", folder + "/leaf.pem",
            ]
        )
        let root = try File(File.Path(folder + "/root.pem")).read.bytes().map(\.underlying)
        return Self(
            certificate: folder + "/leaf.pem",
            key: folder + "/leaf.key",
            root: try IETF.RFC.`5280`.Certificate(
                derEncoded: IETF.RFC.`7468`.Message(ascii: Swift.String(decoding: root, as: UTF8.self)).contents
            )
        )
    }
}
