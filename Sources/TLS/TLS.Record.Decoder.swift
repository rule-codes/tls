internal import IETF_RFC_8446
internal import Stream

extension TLS.Record {
    struct Decoder: Sendable {
        var cipher: TLS.Cipher?
        var finished: Bool
    }
}

extension TLS.Record.Decoder {
    typealias Limits = IETF.RFC.`8446`.Record.Limits

    static let limit = Limits.headerSize + Limits.maxCiphertextLength
}

extension TLS.Record.Decoder: Stream.Decoder {
    mutating func decode(_ input: Span<Byte>) throws(TLS.Error) -> sending Stream.Decoded<TLS.Record> {
        guard input.count >= Limits.headerSize else { return .more(consumed: 0) }
        let length = Int(input[3].underlying) << 8 | Int(input[4].underlying)
        guard length <= Limits.maxCiphertextLength else { throw .aborted(.recordOverflow) }
        let size = Limits.headerSize + length
        guard input.count >= size else { return .more(consumed: 0) }
        let record: IETF.RFC.`8446`.Record
        do throws(IETF.RFC.`8446`.Record.Error) {
            record = try IETF.RFC.`8446`.Record(binary: (0..<size).map { input[$0] })
        } catch {
            throw .aborted(.decodeError)
        }
        if record.contentType == .changeCipherSpec, !finished {
            guard record.fragment == [Byte(bitPattern: 1)] else { throw .aborted(.unexpectedMessage) }
            return .skipped(consumed: size)
        }
        guard var cipher else {
            return .message(TLS.Record(type: record.contentType, content: record.fragment), consumed: size)
        }
        guard record.contentType == .applicationData else { throw .aborted(.unexpectedMessage) }
        let inner = try cipher.open(record.fragment)
        self.cipher = cipher
        return .message(TLS.Record(type: inner.type, content: inner.content), consumed: size)
    }

    mutating func end(_ rest: Span<Byte>) throws(TLS.Error) -> sending TLS.Record? { nil }
}
