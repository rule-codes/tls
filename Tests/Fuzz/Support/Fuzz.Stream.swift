internal import Byte
internal import Stream

extension Fuzz {
    struct Reader: Stream.Reader {
        let peer: Peer

        mutating func read(into output: inout OutputSpan<Byte>) async throws(Never) -> Void? {
            guard var byte = peer.next() else { return () }
            while true {
                output.append(byte)
                guard !output.isFull, let more = peer.queued() else { return nil }
                byte = more
            }
        }

        consuming func close() async {}
    }

    struct Writer: Stream.Writer {
        let peer: Peer

        mutating func write(_ bytes: Span<Byte>) async throws(Never) {
            for index in bytes.indices { peer.received.append(bytes[index]) }
        }

        consuming func finish(_ bytes: Span<Byte>, _ end: Void) async throws(Never) {
            for index in bytes.indices { peer.received.append(bytes[index]) }
        }

        consuming func close() async {}
    }
}
