import Stream
import Stream_Test_Support
import Synchronization
import TLS

extension TLS.Fixture {
    final class Ledger: Sendable {
        struct Entries {
            var closed = 0
            var writes: [Int] = []
        }

        // SAFETY: a Mutex, not an actor: a stream half notes a number here between its awaits, and the test reads it once the half is gone.
        private let entries = Mutex(Entries())

        var closed: Int { entries.withLock(\.closed) }

        var writes: [Int] { entries.withLock(\.writes) }

        func close() { entries.withLock { $0.closed += 1 } }

        func write(_ count: Int) { entries.withLock { $0.writes.append(count) } }
    }
}

extension TLS.Fixture.Ledger {
    struct Reader<Base: Stream.Reader & ~Copyable>: Stream.Reader, ~Copyable where Base.End == Void {
        var base: Base
        let ledger: TLS.Fixture.Ledger

        mutating func read(into output: inout OutputSpan<Byte>) async throws(Base.Failure) -> Void? {
            try await base.read(into: &output)
        }

        consuming func close() async {
            ledger.close()
            await base.close()
        }
    }

    struct Writer<Base: Stream.Writer & ~Copyable>: Stream.Writer, ~Copyable where Base.End == Void {
        var base: Base
        let ledger: TLS.Fixture.Ledger

        mutating func write(_ bytes: Span<Byte>) async throws(Base.Failure) {
            ledger.write(bytes.count)
            try await base.write(bytes)
        }

        consuming func finish(_ bytes: Span<Byte>, _ end: Void) async throws(Base.Failure) {
            ledger.write(bytes.count)
            try await base.finish(bytes, end)
        }

        consuming func close() async {
            ledger.close()
            await base.close()
        }
    }
}

extension TLS.Fixture.Ledger {
    struct Broken: Stream.Writer, ~Copyable {
        let ledger: TLS.Fixture.Ledger

        mutating func write(_ bytes: Span<Byte>) async throws(Stream.Memory.Failure) { throw .cut }

        consuming func finish(_ bytes: Span<Byte>, _ end: Void) async throws(Stream.Memory.Failure) {
            ledger.write(bytes.count)
            throw .cut
        }

        consuming func close() async { ledger.close() }
    }
}
