#if os(Linux)
    import Byte
    import File_System
    import IETF_RFC_1123
    import IETF_RFC_7301
    import IETF_RFC_7468
    import IETF_RFC_9846
    import IETF_RFC_9525
    import IO
    import Process
    import Socket
    import Socket_Event
    import Stream
    import Stream_Test_Support
    import Thread_Event_Stream
    import TLS

    extension TLS.Fixture {
        struct Server: Sendable {
            var chain: [Swift.String]
            var key: Swift.String
            var groups = "X25519"
            var protocols = ["http/1.1"]
            var clients = Clients.none
            var flipped = false
            var version = "-tls1_3"
            var ciphers: Swift.String?
            var extendedMasterSecret = true
            var options: [Swift.String] = []
        }
    }

    extension TLS.Fixture.Server {
        enum Clients: Sendable {
            case none
            case requested(root: Swift.String)
            case required(root: Swift.String)
        }

        enum Exchange: Sendable {
            case echo
            case refused
        }

        struct Recording: Sendable {
            var client: [UInt8] = []
            var server: [UInt8] = []
            var reply: [UInt8] = []
            var negotiated: IETF.RFC.`7301`.ProtocolIdentifier?
            var failure: Swift.String?
            var refusal: IETF.RFC.`9846`.Alert.Description?
            var primary: Swift.String = ""
        }

        struct Unavailable: Swift.Error, CustomStringConvertible {
            let description: Swift.String
        }
    }

    extension TLS.Fixture.Server {
        static func check() throws {
            let output: Process.Output
            do throws(Process.Error) {
                output = try Process.Spawn.run(.init(executable: "openssl", arguments: ["version"], stdout: .pipe, stderr: .pipe))
            } catch {
                throw Unavailable(description: "openssl could not be run: \(error)")
            }
            let version = Swift.String(decoding: output.stdout ?? [], as: UTF8.self)
            guard version.hasPrefix("OpenSSL "), let major = Int(version.dropFirst(8).prefix(while: \.isNumber)), major >= 3 else {
                throw Unavailable(description: "openssl is not OpenSSL 3 or later: \(version)")
            }
        }

        static func file(_ contents: [UInt8], files: inout [File.Path]) throws -> Swift.String {
            let path = try File.Path.Temporary.unique(prefix: "tls-fixture-", suffix: ".pem")
            try File(path).write.atomic(contentsOf: contents.map { Byte($0) })
            files.append(path)
            return Swift.String(path)
        }

        func arguments(files: inout [File.Path], keys: Swift.String) throws -> [Swift.String] {
            func file(_ contents: [UInt8]) throws -> Swift.String { try Self.file(contents, files: &files) }
            var leaf = Array(chain[0].utf8)
            if flipped {
                leaf = try IETF.RFC.`7468`.Message(ascii: chain[0]).contents
                leaf[leaf.index(before: leaf.endIndex)] ^= 0x01
            }
            var arguments = [
                "s_server", "-accept", "127.0.0.1:0", "-naccept", "1", version, "-groups", groups, "-rev",
                "-cert", try file(leaf), "-key", try file(Array(key.utf8)), "-keylogfile", keys,
            ]
            if let ciphers { arguments += ["-cipher", ciphers] }
            if flipped { arguments += ["-certform", "DER"] }
            if chain.count > 1 { arguments += ["-cert_chain", try file(Array(chain.dropFirst().joined(separator: "\n").utf8))] }
            if !protocols.isEmpty { arguments += ["-alpn", protocols.joined(separator: ",")] }
            switch clients {
            case .none: break
            case .requested(let root): arguments += ["-verify", "1", "-CAfile", try file(Array(root.utf8))]
            case .required(let root): arguments += ["-Verify", "1", "-CAfile", try file(Array(root.utf8))]
            }
            return arguments + options
        }

        static func port(of server: inout Kernel.Descriptor.Reader) async throws -> IETF.RFC.`768`.Port {
            var printed: [UInt8] = []
            while true {
                let next = try await Stream.Laws.read(once: &server, maximum: 256)
                printed += next.bytes.map { UInt8(bitPattern: $0) }
                let text = Swift.String(decoding: printed, as: UTF8.self)
                if let range = text.firstRange(of: "ACCEPT 127.0.0.1:") {
                    let rest = text[range.upperBound...]
                    if let line = rest.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).first, rest.contains("\n"),
                        let port = UInt16(line)
                    {
                        return IETF.RFC.`768`.Port(port)
                    }
                }
                guard !next.ended else { throw Unavailable(description: "openssl s_server ended without accepting: \(text)") }
            }
        }

        static func talk<Reader: Stream.Reader & ~Copyable, Writer: Stream.Writer & ~Copyable>(
            _ below: consuming Stream.Duplex<Reader, Writer>,
            client: TLS.Client,
            to reference: IETF.RFC.`9525`.Reference,
            exchange: Exchange
        ) async throws -> Recording where Reader.End == Void, Writer.End == Void, Reader.Failure == Writer.Failure {
            var recording = Recording()
            switch exchange {
            case .echo:
                let connection = try await client.connect(below, to: reference)
                recording.negotiated = connection.negotiated
                var stream = connection.stream
                try await stream.writer.send(Array("hello\n".utf8))
                while !recording.reply.contains(UInt8(ascii: "\n")), let octets = try await stream.reader.octets() {
                    recording.reply += octets
                }
                try await stream.writer.finish()
                await stream.reader.close()

            case .refused:
                func refuse(_ error: TLS.Failure<Reader.Failure>) {
                    recording.failure = "\(error)"
                    if case .aborted(let alert)? = error.right { recording.refusal = alert }
                }
                do throws(TLS.Failure<Reader.Failure>) {
                    let connection = try await client.connect(below, to: reference)
                    var stream = connection.stream
                    do throws(TLS.Failure<Reader.Failure>) {
                        _ = try await stream.reader.octets()
                    } catch {
                        refuse(error)
                    }
                    await stream.close()
                } catch {
                    refuse(error)
                }
            }
            return recording
        }

        func run(
            _ client: TLS.Client,
            to reference: IETF.RFC.`9525`.Reference? = nil,
            exchange: Exchange = .echo
        ) async throws -> Recording {
            try Self.check()
            let reference = try reference ?? .dns(IETF.RFC.`1123`.Domain("server.test"))
            var files: [File.Path] = []
            defer { for path in files { try? File(path).delete.existing() } }
            let keys = try Self.file([], files: &files)
            var environment: [Swift.String: Swift.String]?
            if !extendedMasterSecret {
                let settings = "openssl_conf = d\n[d]\nssl_conf = s\n[s]\nsystem_default = sd\n[sd]\nOptions = -ExtendedMasterSecret\n"
                environment = ["OPENSSL_CONF": try Self.file(Array(settings.utf8), files: &files)]
            }
            let configuration = Process.Spawn.Configuration(
                executable: "openssl",
                arguments: try arguments(files: &files, keys: keys),
                environment: environment,
                stdout: .pipe
            )
            return try await Process.Spawn.running(configuration, ending: .init([])) { server throws in
                guard var printed = server.output.take() else {
                    throw Unavailable(description: "openssl s_server has no standard output")
                }
                let port = try await Self.port(of: &printed)
                let socket = try await Socket.connect(to: .ipv4(.loopback(port: port)), io: IO.platform())
                let sent = TLS.Fixture.Tape()
                let received = TLS.Fixture.Tape()
                let below = Stream.Duplex(
                    reader: TLS.Fixture.Tape.Reader(base: socket.reader, tape: received),
                    writer: TLS.Fixture.Tape.Writer(base: socket.writer, tape: sent)
                )
                var recording = try await Self.talk(below, client: client, to: reference, exchange: exchange)
                recording.client = sent.recorded
                recording.server = received.recorded
                let log = Swift.String(decoding: try File(File.Path(keys)).read.bytes().map(\.underlying), as: UTF8.self)
                if let line = log.split(separator: "\n").first(where: { $0.hasPrefix("CLIENT_RANDOM ") }) {
                    recording.primary = Swift.String(line.split(separator: " ")[2])
                }
                await printed.close()
                return recording
            }.value
        }
    }
#endif
