import Byte
import IETF_RFC_1123
import IETF_RFC_768
import IETF_RFC_791
import IETF_RFC_9525
import IO
import Process
import Socket
import Socket_Event
import Stream
import TLS

extension Peer {
    enum Version: CaseIterable, Sendable {
        case tls12
        case tls13
    }
}

extension Peer {
    static func port() async throws -> IETF.RFC.`768`.Port {
        let listener = try await Socket.Listener(on: .ipv4(.loopback(port: IETF.RFC.`768`.Port(0))), io: IO.platform())
        guard case .ipv4(let address)? = try listener.address else { throw Failed(description: "a listener has no address") }
        await listener.close()
        return address.port
    }

    func arguments(_ chain: Chain, _ version: Version, port: IETF.RFC.`768`.Port) -> [Swift.String] {
        let number = "\(port.rawValue)"
        switch self {
        case .openSSL:
            return [
                "s_server", "-accept", "127.0.0.1:" + number, "-naccept", "1", "-www",
                version == .tls13 ? "-tls1_3" : "-tls1_2", "-cert", chain.certificate, "-key", chain.key,
            ]

        case .boringSSL:
            let name = version == .tls13 ? "tls1.3" : "tls1.2"
            return [
                "server", "-accept", number, "-min-version", name, "-max-version", name, "-www",
                "-cert", chain.certificate, "-key", chain.key,
            ]

        case .rustls:
            return [
                "--port", number, "--protover", version == .tls13 ? "1.3" : "1.2",
                "--certs", chain.certificate, "--key", chain.key, "http",
            ]
        }
    }

    func connect(_ client: TLS.Client, to port: IETF.RFC.`768`.Port) async throws -> Swift.String {
        let socket = try await Socket.connect(to: .ipv4(.loopback(port: port)), io: IO.platform())
        let connection = try await client.connect(
            Stream.Duplex(reader: socket.reader, writer: socket.writer),
            to: .dns(IETF.RFC.`1123`.Domain("server.test"))
        )
        var stream = connection.stream
        let request = "GET / HTTP/1.0\r\n\r\n".utf8.map { Byte($0) }
        try await stream.writer.write(request.span)
        var reply: [UInt8] = []
        let buffer = UnsafeMutableBufferPointer<Byte>.allocate(capacity: 4096)
        defer { unsafe buffer.deallocate() }
        while reply.count < 8 {
            var output = unsafe OutputSpan(buffer: buffer, initializedCount: 0)
            let end: Void?
            do {
                end = try await stream.reader.read(into: &output)
            } catch {
                _ = unsafe output.finalize(for: buffer)
                throw error
            }
            let count = unsafe output.finalize(for: buffer)
            reply += unsafe buffer[..<count].map(\.underlying)
            guard end == nil else { break }
        }
        await stream.writer.close()
        await stream.reader.close()
        return Swift.String(decoding: reply, as: UTF8.self)
    }

    func exchange(_ client: TLS.Client, chain: Chain, version: Version) async throws -> Swift.String {
        let port = try await Self.port()
        let configuration = Process.Spawn.Configuration(
            executable: try program(),
            arguments: arguments(chain, version, port: port),
            stdout: .pipe
        )
        return try await Process.Spawn.running(configuration) { server throws in
            var attempts = 0
            while !(try Self.listens(on: port)) {
                attempts += 1
                guard attempts < 600 else { throw Failed(description: "the server does not listen") }
                try await Task.sleep(for: .milliseconds(50))
            }
            return try await connect(client, to: port)
        }.value
    }

    static func listens(on port: IETF.RFC.`768`.Port) throws -> Bool {
        let hexadecimal = Swift.String(port.rawValue, radix: 16, uppercase: true)
        let padded = Swift.String(repeating: "0", count: 4 - hexadecimal.count) + hexadecimal
        return try execute("sh", ["-c", "cat /proc/net/tcp*"]).split(separator: "\n").contains { line in
            let fields = line.split(separator: " ")
            return fields.count > 3 && fields[1].hasSuffix(":" + padded) && fields[3] == "0A"
        }
    }
}
