import Stream
import Stream_Test_Support
import TLS

extension Stream.Reader where Self: ~Copyable, End == Void {
    mutating func octets(atMost count: Int = 64 * 1024) async throws(Failure) -> [UInt8]? {
        let buffer = UnsafeMutableBufferPointer<Byte>.allocate(capacity: count)
        defer { unsafe buffer.deallocate() }
        var output = unsafe OutputSpan(buffer: buffer, initializedCount: 0)
        let end: Void?
        do throws(Failure) { end = try await read(into: &output) } catch {
            _ = unsafe output.finalize(for: buffer)
            throw error
        }
        let read = unsafe output.finalize(for: buffer)
        return end != nil && read == 0 ? nil : unsafe buffer[..<read].map(\.underlying)
    }
}

extension Stream.Writer where Self: ~Copyable, End == Void {
    mutating func send(_ octets: [UInt8]) async throws(Failure) {
        let bytes = octets.map { Byte($0) }
        try await write(bytes.span)
    }
}

extension TLS.Fixture {
    static func serve(_ session: Session, on stream: inout Stream.Memory.Duplex) async -> [UInt8] {
        var received: [UInt8] = []
        do throws(Stream.Memory.Failure) {
            if session.prelude {
                var request: [UInt8] = []
                while request.count < Session.request.count,
                    let octets = try await stream.reader.octets(atMost: Session.request.count - request.count)
                {
                    request += octets
                }
                guard request == Session.request else { return request }
                try await stream.writer.send([UInt8(ascii: "S")])
            }
            while received.count < 5 || received.count < 5 + (Int(received[3]) << 8 | Int(received[4])),
                let octets = try await stream.reader.octets()
            {
                received += octets
            }
            try await stream.writer.send(Session.octets(session.server))
            while let octets = try await stream.reader.octets() { received += octets }
        } catch {}
        return received
    }
}
