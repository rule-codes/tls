public import IETF_RFC_7301
public import IETF_RFC_9525
public import Stream

extension TLS {
    @frozen
    public struct Connection<Reader: Stream.Reader & ~Copyable, Writer: Stream.Writer & ~Copyable>: ~Copyable
    where Reader.End == Void, Writer.End == Void {
        public var stream: Stream.Duplex<TLS.Reader<Reader>, TLS.Writer<Writer>>

        public let negotiated: IETF.RFC.`7301`.ProtocolIdentifier?

        init(
            stream: consuming Stream.Duplex<TLS.Reader<Reader>, TLS.Writer<Writer>>,
            negotiated: IETF.RFC.`7301`.ProtocolIdentifier?
        ) {
            self.stream = stream
            self.negotiated = negotiated
        }
    }
}

extension TLS.Connection: Sendable where Reader: Sendable & ~Copyable, Writer: Sendable & ~Copyable {}

extension TLS.Client {
    public func connect<Reader: Stream.Reader & ~Copyable, Writer: Stream.Writer & ~Copyable>(
        _ below: consuming Stream.Duplex<Reader, Writer>,
        to reference: IETF.RFC.`9525`.Reference
    ) async throws(TLS.Failure<Reader.Failure>) -> TLS.Connection<Reader, Writer>
    where Reader.End == Void, Writer.End == Void, Reader.Failure == Writer.Failure {
        let link = TLS.Link()
        var reader = TLS.Reader(below.reader, cipher: nil, link: link)
        var writer = TLS.Writer(below.writer, cipher: nil, link: link)
        let negotiated: IETF.RFC.`7301`.ProtocolIdentifier?
        do throws(TLS.Failure<Reader.Failure>) {
            var handshake = TLS.Handshake(client: self, reference: reference)
            negotiated = try await handshake.run(&reader, &writer)
        } catch {
            if case .right(let fault) = error { link.fail(fault) }
            await writer.close()
            await reader.close()
            throw error
        }
        return TLS.Connection(stream: Stream.Duplex(reader: reader, writer: writer), negotiated: negotiated)
    }
}
