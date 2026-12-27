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
        var rest = bytes
        while !rest.isEmpty {
            try await transmit(try data(Self.piece(from: &rest)))
        }
    }

    public consuming func finish(_ bytes: Span<Byte>, _ end: Void) async throws(TLS.Failure<Below.Failure>) {
        var rest = bytes
        var sealed: [Byte] = []
        do throws(TLS.Failure<Below.Failure>) {
            while rest.count > TLS.Record.longest {
                try await transmit(try data(Self.piece(from: &rest)))
            }
            sealed = try data(Self.piece(from: &rest))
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
    mutating func send(_ message: [Byte], type: IETF.RFC.`9846`.ContentType = .handshake) async throws(TLS.Failure<Below.Failure>) {
        var sealed: [Byte] = []
        var rest = message[...]
        while !rest.isEmpty {
            let piece = Array(rest.prefix(TLS.Record.longest))
            rest = rest.dropFirst(TLS.Record.longest)
            sealed += try TLS.Failure<Below.Failure>.lifting { () throws(TLS.Error) in try seal(piece, type: type) }
        }
        try await transmit(sealed)
    }

    @_lifetime(rest: copy rest)
    private static func piece(from rest: inout Span<Byte>) -> [Byte] {
        let first = rest.extracting(first: TLS.Record.longest)
        rest = rest.extracting(droppingFirst: TLS.Record.longest)
        return (0..<first.count).map { first[$0] }
    }

    private mutating func data(_ piece: [Byte]) throws(TLS.Failure<Below.Failure>) -> [Byte] {
        guard !broken else { throw .right(.cut) }
        if let fault = link.fault { throw .right(fault) }
        return try TLS.Failure<Below.Failure>.lifting { () throws(TLS.Error) in
            var sealed = try update(before: piece)
            if !piece.isEmpty { sealed += try seal(piece, type: .applicationData) }
            return sealed
        }
    }

    private mutating func update(before piece: [Byte]) throws(TLS.Error) -> [Byte] {
        let requested = link.takeUpdate()
        guard let current = cipher, case .tls1_3 = current.form else { return [] }
        let spent = !piece.isEmpty && current.sequence >= IETF.RFC.`9846`.Record.Limits.maxRecordsPerKeyAESGCM &- 2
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
        return try TLS.Error.internally { () throws(IETF.RFC.`9846`.Record.Error) in
            try IETF.RFC.`9846`.Record(contentType: type, fragment: content).bytes
        }
    }

    private mutating func transmit(_ sealed: [Byte]) async throws(TLS.Failure<Below.Failure>) {
        broken = true
        do throws(Below.Failure) { try await below.write(sealed.span) } catch { throw .left(error) }
        broken = false
    }
}
