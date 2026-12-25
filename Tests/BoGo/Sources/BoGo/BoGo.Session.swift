internal import File_System
internal import IETF_RFC_1123
internal import IETF_RFC_4291
internal import IETF_RFC_768
internal import IETF_RFC_791
internal import IETF_RFC_8446
internal import IETF_RFC_9525
internal import Socket
internal import Socket_Event
internal import Either
internal import IO
internal import Stream
internal import TLS

extension BoGo {
    public struct Session: Sendable {
        let options: Options
        let client: TLS.Client
        let reference: IETF.RFC.`9525`.Reference

        public init(_ options: Options) throws(BoGo.Failure) {
            self.options = options
            self.client = TLS.Client(verification: .unverified, protocols: options.protocols, identity: try Self.identity(options))
            self.reference = try Self.reference(options)
        }
    }
}

extension BoGo.Session {
    public func run() async throws(BoGo.Failure) {
        for _ in 0..<options.connections { try await connect() }
    }

    private func connect() async throws(BoGo.Failure) {
        let address: Socket.Address = options.isIPv6 ? .ipv6(.loopback(port: options.port)) : .ipv4(.loopback(port: options.port))
        let socket: Socket.Connection
        do throws(Socket.Failure) { socket = try await open(address) } catch { throw .connection("[socket] \(error)") }
        let connection: TLS.Connection<BoGo.Drip<Socket.Reader>, Socket.Writer>
        do throws(TLS.Failure<Socket.Failure>) {
            connection = try await client.connect(
                Stream.Duplex(reader: BoGo.Drip(socket.reader, isSlow: options.dripsReads), writer: socket.writer),
                to: reference
            )
        } catch {
            throw .connection(Self.describe(error))
        }
        let agreed = connection.negotiated
        do throws(TLS.Failure<Socket.Failure>) { try await talk(connection.stream) } catch {
            throw .connection(Self.describe(error))
        }
        guard options.expectedProtocol == nil || options.expectedProtocol == agreed else {
            throw .expectation("the protocol agreed is not the one expected")
        }
    }

    private func open(_ address: Socket.Address) async throws(Socket.Failure) -> Socket.Connection {
        var socket = try await Socket.connect(to: address, io: IO.platform())
        let identifier = (0..<8).map { Byte(UInt8(truncatingIfNeeded: options.identifier >> (8 * $0))) }
        try await socket.writer.send(identifier)
        return socket
    }
}

extension BoGo.Session {
    private func talk<Reader: Stream.Reader & ~Copyable, Writer: Stream.Writer & ~Copyable>(
        _ stream: consuming Stream.Duplex<TLS.Reader<Reader>, TLS.Writer<Writer>>
    ) async throws(TLS.Failure<Reader.Failure>) where Reader.End == Void, Writer.End == Void, Reader.Failure == Writer.Failure {
        var reader = stream.reader
        var writer = stream.writer
        var fault: TLS.Failure<Reader.Failure>?
        do throws(TLS.Failure<Reader.Failure>) { try await exchange(&reader, &writer) } catch { fault = error }
        if !options.checksClose, fault?.right == .cut { fault = nil }
        if fault == nil {
            do throws(TLS.Failure<Reader.Failure>) { try await writer.finish() } catch { fault = error }
        } else {
            await writer.close()
        }
        if fault == nil, options.shutsDown, options.checksClose {
            do throws(TLS.Failure<Reader.Failure>) { try await drain(&reader) } catch { fault = error }
        }
        await reader.close()
        if let fault { throw fault }
    }

    private func exchange<Reader: Stream.Reader & ~Copyable, Writer: Stream.Writer & ~Copyable>(
        _ reader: inout TLS.Reader<Reader>,
        _ writer: inout TLS.Writer<Writer>
    ) async throws(TLS.Failure<Reader.Failure>) where Reader.End == Void, Writer.End == Void, Reader.Failure == Writer.Failure {
        if options.writesFirst { try await writer.send("hello".utf8.map { Byte($0) }) }
        guard !options.shutsDown else { return }
        while let piece = try await reader.piece(512) {
            try await writer.send(piece.map { Byte($0.underlying ^ 0xff) })
        }
    }

    private func drain<Reader: Stream.Reader & ~Copyable>(
        _ reader: inout TLS.Reader<Reader>
    ) async throws(TLS.Failure<Reader.Failure>) where Reader.End == Void {
        while try await reader.piece(512) != nil {}
    }
}

extension BoGo.Session {
    static func describe(_ error: TLS.Failure<Socket.Failure>) -> Swift.String {
        switch error {
        case .left(let failure): "[socket] \(failure)"
        case .right(.aborted(let alert)): "[aborted \(alert.rawValue)]"
        case .right(.alert(let alert)): "[alert \(alert.rawValue)]"
        case .right(.certificate(.signature)): "[signature]"
        case .right(.certificate(let failure)): "[certificate] \(failure)"
        case .right(.cut): "[cut]"
        case .right(.random): "[random]"
        }
    }

    private static func reference(_ options: BoGo.Options) throws(BoGo.Failure) -> IETF.RFC.`9525`.Reference {
        guard let host = options.host else { return .ipv4(.loopback) }
        do {
            return .dns(try IETF.RFC.`1123`.Domain(host))
        } catch {
            throw .unsupported(option: "-host-name")
        }
    }

    private static func identity(_ options: BoGo.Options) throws(BoGo.Failure) -> TLS.Client.Identity? {
        guard let chain = options.chain, let key = options.key else { return nil }
        do {
            return try TLS.Client.Identity(chain: try contents(of: chain), key: try contents(of: key))
        } catch TLS.Client.Identity.Error.unsupported {
            throw .unsupported(option: "-key-file")
        } catch {
            throw .identity("\(error)")
        }
    }

    private static func contents(of location: Swift.String) throws -> [UInt8] {
        try File(File.Path(location)).read.bytes().map(\.underlying)
    }
}
