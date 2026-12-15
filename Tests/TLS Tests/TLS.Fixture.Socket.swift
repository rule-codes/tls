import Kernel
import Socket
import Span

extension Socket.TCP.Connection {
    borrowing func bytes(atMost count: Int = 64 * 1024) async throws(Socket.Error) -> [UInt8] {
        let buffer = UnsafeMutableBufferPointer<Byte>.allocate(capacity: count)
        defer { unsafe buffer.deallocate() }
        var output = unsafe Span<Byte>.Output(buffer: buffer, initializedCount: 0)
        let read = Int(bitPattern: try await read(into: &output))
        _ = consume output
        return unsafe buffer[..<read].map(\.underlying)
    }

    borrowing func send(_ octets: [UInt8]) async throws(Socket.Error) {
        let bytes = octets.map { Byte($0) }
        var offset = 0
        while offset < bytes.count {
            let rest = Array(bytes[offset...])
            offset += Int(bitPattern: try await write(from: rest.span))
        }
    }
}
