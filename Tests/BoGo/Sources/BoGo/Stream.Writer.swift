internal import Byte
internal import Stream

extension Stream.Writer where Self: ~Copyable, End == Void {
    mutating func send(_ bytes: [Byte]) async throws(Failure) {
        try await write(bytes.span)
    }
}
