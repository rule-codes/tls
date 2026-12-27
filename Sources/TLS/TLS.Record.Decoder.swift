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

    static let limit = Limits.headerSize &+ Limits.maxCiphertextLength
}

extension TLS.Record.Decoder: Stream.Decoder {
    mutating func decode(_ input: Span<Byte>) throws(TLS.Error) -> sending Stream.Decoded<TLS.Record> {
        guard input.count >= 5 else { return .more(consumed: 0) }
        let length = Int(UInt16(input[3].underlying) << 8 | UInt16(input[4].underlying))
        guard length <= Limits.maxCiphertextLength else { throw .aborted(.recordOverflow) }
        let size = 5 + length
        guard input.count >= size else { return .more(consumed: 0) }
        let octets = (0..<size).map { input[$0] }
        let record = try TLS.Error.internally { () throws(IETF.RFC.`9846`.Record.Error) in try IETF.RFC.`9846`.Record(binary: octets) }
        if record.contentType == .changeCipherSpec, !finished, skipsChange {
            changes += 1
            guard record.fragment == [Byte(bitPattern: 1)], changes <= Self.idle else { throw .aborted(.unexpectedMessage) }
            return .skipped(consumed: size)
        }
        guard var cipher else {
            guard length <= TLS.Record.longest else { throw .aborted(.recordOverflow) }
            return .message(TLS.Record(type: record.contentType, content: record.fragment), consumed: size)
        }
        let opened = try cipher.open(record.fragment, type: record.contentType)
        self.cipher = cipher
        return .message(opened, consumed: size)
    }

    mutating func end(_ rest: Span<Byte>) throws(TLS.Error) -> sending TLS.Record? { nil }
}
