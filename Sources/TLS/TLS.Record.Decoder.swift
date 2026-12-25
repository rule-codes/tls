internal import IETF_RFC_9846
internal import Stream

extension TLS.Record {
    struct Decoder: Sendable {
        var cipher: TLS.Cipher?
        var finished: Bool
        var skipsChange = true
        var changes = 0
    }
}

extension TLS.Record.Decoder {
    typealias Limits = IETF.RFC.`9846`.Record.Limits

    static let idle = 32

    static let limit = Limits.headerSize + Limits.maxCiphertextLength
}

extension TLS.Record.Decoder: Stream.Decoder {
    mutating func decode(_ input: Span<Byte>) throws(TLS.Error) -> sending Stream.Decoded<TLS.Record> {
        guard input.count >= Limits.headerSize else { return .more(consumed: 0) }
        let length = Int(input[3].underlying) << 8 | Int(input[4].underlying)
        guard length <= Limits.maxCiphertextLength else { throw .aborted(.recordOverflow) }
        let size = Limits.headerSize + length
        guard input.count >= size else { return .more(consumed: 0) }
        let record: IETF.RFC.`9846`.Record
        do throws(IETF.RFC.`9846`.Record.Error) {
            record = try IETF.RFC.`9846`.Record(binary: (0..<size).map { input[$0] })
        } catch {
            throw .aborted(.decodeError)
        }
        if record.contentType == .changeCipherSpec, !finished, skipsChange {
            changes += 1
            guard record.fragment == [Byte(bitPattern: 1)], changes <= Self.idle else { throw .aborted(.unexpectedMessage) }
            return .skipped(consumed: size)
        }
        guard var cipher else {
            guard length <= Limits.maxPlaintextLength else { throw .aborted(.recordOverflow) }
            return .message(TLS.Record(type: record.contentType, content: record.fragment), consumed: size)
        }
        let opened = try cipher.open(record.fragment, type: record.contentType)
        self.cipher = cipher
        return .message(opened, consumed: size)
    }

    mutating func end(_ rest: Span<Byte>) throws(TLS.Error) -> sending TLS.Record? { nil }
}
