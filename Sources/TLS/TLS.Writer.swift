internal import IETF_RFC_9846
public import Stream

extension TLS {
    public struct Writer<Below: Stream.Writer & ~Copyable>: ~Copyable where Below.End == Void {
        var below: Below
        var cipher: TLS.Cipher?
        var broken = false
        var updates: UInt64 = 0
        let link: TLS.Link

        init(_ below: consuming Below, cipher: TLS.Cipher?, link: TLS.Link) {
            self.below = below
            self.cipher = cipher
            self.link = link
        }
    }
}

extension TLS.Writer: Sendable where Below: Sendable & ~Copyable {}

extension TLS.Writer: Stream.Writer where Below: ~Copyable {
    public mutating func write(_ bytes: Span<Byte>) async throws(TLS.Failure<Below.Failure>) {
        var offset = 0
        while offset < bytes.count {
            let end = min(offset + Self.piece, bytes.count)
            try await transmit(try data(bytes.extracting(offset..<end)))
            offset = end
        }
    }

    public consuming func finish(_ bytes: Span<Byte>, _ end: Void) async throws(TLS.Failure<Below.Failure>) {
        let last = (bytes.indices.last ?? 0) / Self.piece * Self.piece
        var sealed: [Byte] = []
        do throws(TLS.Failure<Below.Failure>) {
            try await write(bytes.extracting(..<last))
            sealed = try data(bytes.extracting(last...))
            sealed += try TLS.Failure<Below.Failure>.lifting { () throws(TLS.Error) in
                try seal(IETF.RFC.`9846`.Alert.closeNotify.bytes, type: .alert)
            }
        } catch {
            await close()
            throw error
        }
        do throws(Below.Failure) { try await below.finish(sealed.span, ()) } catch { throw .left(error) }
    }

    public consuming func close() async {
        guard !broken, let alert = link.fault?.alert else { return await below.close() }
        let sealed: [Byte]
        do throws(TLS.Error) {
            sealed = try seal(IETF.RFC.`9846`.Alert.fatal(alert).bytes, type: .alert)
        } catch {
            return await below.close()
        }
        do throws(Below.Failure) { try await below.finish(sealed.span, ()) } catch {}
    }
}

extension TLS.Writer where Below: ~Copyable {
    static var piece: Int { IETF.RFC.`9846`.Record.Limits.maxPlaintextLength }

    mutating func send(_ message: [Byte], type: IETF.RFC.`9846`.ContentType = .handshake) async throws(TLS.Failure<Below.Failure>) {
        var sealed: [Byte] = []
        for start in stride(from: 0, to: message.count, by: Self.piece) {
            let piece = Array(message[start..<min(start + Self.piece, message.count)])
            sealed += try TLS.Failure<Below.Failure>.lifting { () throws(TLS.Error) in try seal(piece, type: type) }
        }
        try await transmit(sealed)
    }

    private mutating func data(_ bytes: Span<Byte>) throws(TLS.Failure<Below.Failure>) -> [Byte] {
        guard !broken else { throw .right(.cut) }
        if let fault = link.fault { throw .right(fault) }
        let piece = bytes.indices.map { bytes[$0] }
        return try TLS.Failure<Below.Failure>.lifting { () throws(TLS.Error) in
            var sealed = try update(before: piece)
            if !piece.isEmpty { sealed += try seal(piece, type: .applicationData) }
            return sealed
        }
    }

    private mutating func update(before piece: [Byte]) throws(TLS.Error) -> [Byte] {
        let requested = link.takeUpdate()
        guard let current = cipher, case .tls1_3 = current.form else { return [] }
        let spent = !piece.isEmpty && current.sequence >= IETF.RFC.`9846`.Record.Limits.maxRecordsPerKeyAESGCM - 2
        guard requested || spent else { return [] }
        guard updates < IETF.RFC.`9846`.Handshake.KeyUpdate.maxCount else {
            guard spent else { return [] }
            link.fail(.aborted(.internalError))
            throw .aborted(.internalError)
        }
        let update = IETF.RFC.`9846`.Handshake.KeyUpdate(requestUpdate: .updateNotRequested)
        let sealed = try seal(update.message.bytes, type: .handshake)
        cipher = try cipher?.next()
        updates += 1
        return sealed
    }

    private mutating func seal(_ content: [Byte], type: IETF.RFC.`9846`.ContentType) throws(TLS.Error) -> [Byte] {
        if var cipher {
            let sealed = try cipher.seal(content, type: type)
            self.cipher = cipher
            return sealed
        }
        do throws(IETF.RFC.`9846`.Record.Error) {
            return try IETF.RFC.`9846`.Record(contentType: type, fragment: content).bytes
        } catch {
            throw .aborted(.internalError)
        }
    }

    private mutating func transmit(_ sealed: [Byte]) async throws(TLS.Failure<Below.Failure>) {
        broken = true
        do throws(Below.Failure) { try await below.write(sealed.span) } catch { throw .left(error) }
        broken = false
    }
}
