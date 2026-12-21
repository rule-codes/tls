import Stream
import Synchronization
import TLS

extension TLS.Fixture {
    final class Tape: Sendable {
        // SAFETY: a Mutex, not an actor: it guards only short appends and reads of this record, none across an await; no atomic holds a collection.
        let octets = Mutex<[UInt8]>([])

        func record(_ bytes: borrowing Span<Byte>) {
            var copy: [UInt8] = []
            copy.reserveCapacity(bytes.count)
            for index in bytes.indices { copy.append(bytes[index].underlying) }
            octets.withLock { $0 += copy }
        }

        var recorded: [UInt8] { octets.withLock { $0 } }
    }
}

extension TLS.Fixture.Tape {
    struct Reader<Base: Stream.Reader & ~Copyable>: Stream.Reader, ~Copyable where Base.End == Void {
        var base: Base
        let tape: TLS.Fixture.Tape

        mutating func read(into output: inout OutputSpan<Byte>) async throws(Base.Failure) -> Void? {
            let before = output.count
            let end: Void? = try await base.read(into: &output)
            let span = output.span
            tape.record(span.extracting(before..<span.count))
            return end
        }

        consuming func close() async {
            await base.close()
        }
    }

    struct Writer<Base: Stream.Writer & ~Copyable>: Stream.Writer, ~Copyable where Base.End == Void {
        var base: Base
        let tape: TLS.Fixture.Tape

        mutating func write(_ bytes: Span<Byte>) async throws(Base.Failure) {
            tape.record(bytes)
            try await base.write(bytes)
        }

        consuming func finish(_ bytes: Span<Byte>, _ end: Void) async throws(Base.Failure) {
            tape.record(bytes)
            try await base.finish(bytes, end)
        }

        consuming func close() async {
            await base.close()
        }
    }
}
