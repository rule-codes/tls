import Environment
import File_System
import Process

enum Peer: CaseIterable, Sendable {
    case openSSL
    case boringSSL
    case rustls
}

extension Peer {
    static let boringSSLRepository = "https://github.com/google/boringssl"
    static let boringSSLCommit = "9ad24e37bd811266de61a78e96e79b115c74ce1a"
    static let rustlsRepository = "https://github.com/rustls/rustls"
    static let rustlsTag = "v/0.23.49"
}

extension Peer {
    struct Failed: Swift.Error, CustomStringConvertible {
        let description: Swift.String
    }

    @discardableResult
    static func execute(_ executable: Swift.String, _ arguments: [Swift.String]) throws -> Swift.String {
        let output = try Process.Spawn.run(.init(executable: executable, arguments: arguments, stdout: .pipe, stderr: .pipe))
        let text = [output.stdout, output.stderr].map { Swift.String(decoding: ($0 ?? []).suffix(4000), as: UTF8.self) }
        guard case .exited(0) = output.status else {
            throw Failed(description: "\(executable) \(arguments.joined(separator: " ")) ended with \(output.status)\n\(text.joined(separator: "\n"))")
        }
        return Swift.String(decoding: output.stdout ?? [], as: UTF8.self)
    }

    static func folder() -> Swift.String {
        if let folder = Environment.read("TLS_PEERS_DIRECTORY") { return folder }
        let parts = #filePath.split(separator: "/").dropLast(3)
        return "/" + parts.joined(separator: "/") + "/.build/peers"
    }

    static func fetch(_ repository: Swift.String, _ reference: Swift.String, into directory: Swift.String) throws {
        try execute("git", ["init", "--quiet", directory])
        try execute("git", ["-C", directory, "fetch", "--quiet", "--depth", "1", repository, reference])
        try execute("git", ["-C", directory, "checkout", "--quiet", "FETCH_HEAD"])
    }

    static let openSSLProgram: Result<Swift.String, Failed> = .success("openssl")

    static let boringSSLProgram: Result<Swift.String, Failed> = Result { () throws(Failed) in
        let source = folder() + "/boringssl"
        let build = source + "/build"
        do {
            try fetch(boringSSLRepository, boringSSLCommit, into: source)
            try execute("cmake", ["-S", source, "-B", build, "-GNinja", "-DCMAKE_BUILD_TYPE=Release"])
            try execute("cmake", ["--build", build, "--target", "bssl"])
        } catch {
            throw Failed(description: "BoringSSL was not built: \(error)")
        }
        return build + "/bssl"
    }

    static let rustlsProgram: Result<Swift.String, Failed> = Result { () throws(Failed) in
        let source = folder() + "/rustls"
        do {
            try fetch(rustlsRepository, "refs/tags/" + rustlsTag, into: source)
            try execute(
                "cargo",
                ["build", "--release", "--manifest-path", source + "/Cargo.toml", "--package", "rustls-examples", "--bin", "tlsserver-mio"]
            )
        } catch {
            throw Failed(description: "rustls was not built: \(error)")
        }
        return source + "/target/release/tlsserver-mio"
    }

    func program() throws -> Swift.String {
        switch self {
        case .openSSL: try Self.openSSLProgram.get()
        case .boringSSL: try Self.boringSSLProgram.get()
        case .rustls: try Self.rustlsProgram.get()
        }
    }

    func version() throws -> Swift.String {
        switch self {
        case .openSSL:
            return try Self.execute("openssl", ["version"])

        case .boringSSL:
            _ = try program()
            return "BoringSSL " + (try Self.execute("git", ["-C", Self.folder() + "/boringssl", "rev-parse", "HEAD"]))

        case .rustls:
            _ = try program()
            let lock = try File(File.Path(Self.folder() + "/rustls/Cargo.toml")).read.bytes()
            precondition(!lock.isEmpty)
            return "rustls " + Self.rustlsTag + " "
                + (try Self.execute("git", ["-C", Self.folder() + "/rustls", "rev-parse", "HEAD"]))
        }
    }
}
