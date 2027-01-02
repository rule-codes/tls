import Byte
import Console
import IETF_RFC_1123
import IETF_RFC_768
import IETF_RFC_791
import IETF_RFC_9525
import IO
import Socket
import Socket_Event
import Stream
import TLS

@main
struct Client {
    static func main() async {
        guard let port = CommandLine.arguments.dropFirst().first.flatMap({ UInt16($0) }) else {
            return Console.Output.error("usage: Anvil Client <port>\n")
        }
        await connect(to: IETF.RFC.`768`.Port(port))
    }

    private static func connect(to port: IETF.RFC.`768`.Port) async {
        let socket: Socket.Connection
        do throws(Socket.Failure) {
            socket = try await Socket.connect(to: .ipv4(.loopback(port: port)), io: IO.platform())
        } catch {
            return Console.Output.error("[socket] \(error)\n")
        }
        let reference: IETF.RFC.`9525`.Reference
        do {
            reference = .dns(try IETF.RFC.`1123`.Domain("localhost"))
        } catch {
            return Console.Output.error("[name] \(error)\n")
        }
        do throws(TLS.Failure<Socket.Failure>) {
            let connection = try await TLS.Client(verification: .unverified).connect(
                Stream.Duplex(reader: socket.reader, writer: socket.writer),
                to: reference
            )
            try await talk(connection.stream)
        } catch {
            Console.Output.error("\(error)\n")
        }
    }

    private static func talk<Reader: Stream.Reader & ~Copyable, Writer: Stream.Writer & ~Copyable>(
        _ stream: consuming Stream.Duplex<TLS.Reader<Reader>, TLS.Writer<Writer>>
    ) async throws(TLS.Failure<Reader.Failure>) where Reader.End == Void, Writer.End == Void, Reader.Failure == Writer.Failure {
        var reader = stream.reader
        var writer = stream.writer
        var fault: TLS.Failure<Reader.Failure>?
        do throws(TLS.Failure<Reader.Failure>) {
            let request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8.map { Byte($0) }
            try await writer.write(request.span)
            try await echo(&reader, &writer)
        } catch {
            fault = error
        }
        if fault == nil {
            try await writer.finish()
        } else {
            await writer.close()
        }
        await reader.close()
        if let fault { throw fault }
    }

    private static func echo<Reader: Stream.Reader & ~Copyable, Writer: Stream.Writer & ~Copyable>(
        _ reader: inout TLS.Reader<Reader>,
        _ writer: inout TLS.Writer<Writer>
    ) async throws(TLS.Failure<Reader.Failure>) where Reader.End == Void, Writer.End == Void, Reader.Failure == Writer.Failure {
        let buffer = UnsafeMutableBufferPointer<Byte>.allocate(capacity: 4096)
        defer { unsafe buffer.deallocate() }
        var end: Void?
        while end == nil {
            var output = unsafe OutputSpan(buffer: buffer, initializedCount: 0)
            do throws(TLS.Failure<Reader.Failure>) { end = try await reader.read(into: &output) } catch {
                _ = unsafe output.finalize(for: buffer)
                throw error
            }
            let count = unsafe output.finalize(for: buffer)
            if count > 0 {
                let piece = unsafe Array(buffer[..<count])
                try await writer.write(piece.span)
            }
        }
    }
}
