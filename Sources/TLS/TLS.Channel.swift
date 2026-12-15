internal import IETF_RFC_8446
internal import Socket
internal import Span

extension TLS {
    struct Channel: ~Copyable {
        let socket: Socket.TCP.Connection
        var inbound: [Byte] = []
        var reader: TLS.Cipher?
        var writer: TLS.Cipher?

        init(_ socket: consuming Socket.TCP.Connection) {
            self.socket = socket
        }
    }
}

extension TLS.Channel {
    static let chunk = 16 * 1024 + 5 + 256

    mutating func record() async throws(TLS.Error) -> (type: IETF.RFC.`8446`.ContentType, content: [Byte])? {
        while true {
            guard let record = try await next() else { return nil }
            guard var cipher = reader else {
                return (record.contentType, record.fragment)
            }
            if record.contentType == .changeCipherSpec {
                continue
            }
            guard record.contentType == .applicationData else {
                throw .aborted(.unexpectedMessage)
            }
            let inner = try cipher.open(record.fragment)
            reader = cipher
            return (inner.type, inner.content)
        }
    }

    private mutating func next() async throws(TLS.Error) -> IETF.RFC.`8446`.Record? {
        let header = IETF.RFC.`8446`.Record.Limits.headerSize
        while true {
            if inbound.count >= header {
                let length = Int(inbound[3].underlying) << 8 | Int(inbound[4].underlying)
                guard length <= IETF.RFC.`8446`.Record.Limits.maxCiphertextLength else {
                    throw .aborted(.recordOverflow)
                }
                if inbound.count >= header + length {
                    let record: IETF.RFC.`8446`.Record
                    do throws(IETF.RFC.`8446`.Record.Error) {
                        record = try IETF.RFC.`8446`.Record(binary: inbound[..<(header + length)])
                    } catch {
                        throw .aborted(.decodeError)
                    }
                    inbound.removeFirst(header + length)
                    return record
                }
            }
            let bytes = try await receive()
            guard !bytes.isEmpty else {
                guard inbound.isEmpty else { throw .closed }
                return nil
            }
            inbound += bytes
        }
    }

    mutating func send(_ content: [Byte], type: IETF.RFC.`8446`.ContentType) async throws(TLS.Error) {
        var output: [Byte] = []
        var offset = content.startIndex
        repeat {
            let end = min(offset + IETF.RFC.`8446`.Record.Limits.maxPlaintextLength, content.endIndex)
            let fragment = Array(content[offset..<end])
            if var cipher = writer {
                output += try cipher.seal(fragment, type: type)
                writer = cipher
            } else {
                do throws(IETF.RFC.`8446`.Record.Error) {
                    output += try IETF.RFC.`8446`.Record(contentType: type, fragment: fragment).bytes
                } catch {
                    throw .aborted(.internalError)
                }
            }
            offset = end
        } while offset < content.endIndex
        try await transmit(output)
    }

    private borrowing func transmit(_ bytes: [Byte]) async throws(TLS.Error) {
        var offset = 0
        while offset < bytes.count {
            let rest = Array(bytes[offset...])
            do throws(Socket.Error) {
                offset += Int(bitPattern: try await socket.write(from: rest.span))
            } catch {
                throw .socket(error)
            }
        }
    }

    private borrowing func receive() async throws(TLS.Error) -> [Byte] {
        let buffer = UnsafeMutableBufferPointer<Byte>.allocate(capacity: Self.chunk)
        defer { unsafe buffer.deallocate() }
        var output = unsafe Span<Byte>.Output(buffer: buffer, initializedCount: 0)
        let count: Int
        do throws(Socket.Error) {
            count = Int(bitPattern: try await socket.read(into: &output))
        } catch {
            throw .socket(error)
        }
        _ = consume output
        return unsafe Array(buffer[..<count])
    }

    consuming func close() async {
        await socket.close()
    }
}
