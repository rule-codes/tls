public import Stream

extension BoGo {
    public struct Drip<Base: Stream.Reader & ~Copyable>: ~Copyable where Base.End == Void {
        var base: Base
        let isSlow: Bool

        public init(_ base: consuming Base, isSlow: Bool) {
            self.base = base
            self.isSlow = isSlow
        }
    }
}

extension BoGo.Drip: Stream.Reader where Base: ~Copyable {
    public mutating func read(into output: inout OutputSpan<Byte>) async throws(Base.Failure) -> Void? {
        guard isSlow else { return try await base.read(into: &output) }
        let single = try await base.piece(1)
        guard let single else { return () }
        for byte in single { output.append(byte) }
        return nil
    }

    public consuming func close() async { await base.close() }
}

extension Stream.Reader where Self: ~Copyable, End == Void {
    mutating func piece(_ count: Int) async throws(Failure) -> [Byte]? {
        let buffer = UnsafeMutableBufferPointer<Byte>.allocate(capacity: count)
        defer { unsafe buffer.deallocate() }
        var output = unsafe OutputSpan(buffer: buffer, initializedCount: 0)
        let end: Void?
        do throws(Failure) { end = try await read(into: &output) } catch {
            _ = unsafe output.finalize(for: buffer)
            throw error
        }
        let read = unsafe output.finalize(for: buffer)
        return end != nil && read == 0 ? nil : unsafe Array(buffer[..<read])
    }
}
