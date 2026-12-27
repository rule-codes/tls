internal import Cardinal
internal import IETF_RFC_5246
internal import IETF_RFC_9846
public import Stream

extension TLS {
    public struct Reader<Below: Stream.Reader & ~Copyable>: ~Copyable where Below.End == Void {
        var records: Stream.Messages<Below, TLS.Record.Decoder>
        var messages = IETF.RFC.`9846`.Handshake.Reader(maximumBodyLength: 131_072)
        var idle = 0
        var rest: ArraySlice<Byte> = []
        var state = State.open
        let link: TLS.Link

        init(_ below: consuming Below, cipher: TLS.Cipher?, link: TLS.Link) {
            let limit = Cardinal(UInt(TLS.Record.Decoder.limit))
            self.records = Stream.Messages(
                below,
                TLS.Record.Decoder(cipher: cipher, finished: cipher != nil),
                limit: limit,
                piece: limit
            )
            self.link = link
        }
    }
}

extension TLS.Reader: Sendable where Below: Sendable & ~Copyable {}

extension TLS.Reader: Stream.Reader where Below: ~Copyable {
    public mutating func read(into output: inout OutputSpan<Byte>) async throws(TLS.Failure<Below.Failure>) -> Void? {
        precondition(!output.isFull, "a read needs free capacity")
        while rest.isEmpty {
            if case .ended = state { return () }
            let record = try await record()
            do throws(TLS.Error) { try take(record) } catch { throw fail(error) }
            idle = rest.isEmpty ? idle + 1 : 0
            guard idle <= TLS.Record.Decoder.idle else { throw fail(.aborted(.unexpectedMessage)) }
        }
        while !output.isFull, let byte = rest.popFirst() { output.append(byte) }
        return nil
    }

    public consuming func close() async { await records.surrender().close() }
}

extension TLS.Reader where Below: ~Copyable {
    mutating func message() async throws(TLS.Failure<Below.Failure>) -> IETF.RFC.`9846`.Handshake.Message {
        while true {
            do throws(TLS.Error) {
                if let message = try nextMessage() { return message }
            } catch {
                throw fail(error)
            }
            let record = try await record()
            switch record.type {
            case .handshake:
                guard !record.content.isEmpty else { throw fail(.aborted(.unexpectedMessage)) }
                idle = 0
                messages.append(record.content)

            case .alert:
                let error = Self.alert(record.content)
                guard cancels(error) else { throw fail(error) }
                idle += 1
                guard idle <= TLS.Record.Decoder.idle else { throw fail(.aborted(.unexpectedMessage)) }

            default: throw fail(.aborted(.unexpectedMessage))
            }
        }
    }

    mutating func change(to cipher: TLS.Cipher) async throws(TLS.Failure<Below.Failure>) {
        let record = try await record()
        do throws(TLS.Error) {
            switch record.type {
            case .changeCipherSpec:
                guard messages.pending == 0 else { throw .aborted(.unexpectedMessage) }
                do throws(IETF.RFC.`5246`.ChangeCipherSpec.Error) {
                    _ = try IETF.RFC.`5246`.ChangeCipherSpec(binary: record.content)
                } catch {
                    throw .aborted(.decodeError)
                }

            case .alert:
                throw Self.alert(record.content)

            default:
                throw .aborted(.unexpectedMessage)
            }
        } catch {
            throw fail(error)
        }
        records.decoder.cipher = cipher
    }

    private mutating func fail(_ error: TLS.Error) -> TLS.Failure<Below.Failure> {
        state = .failed(error)
        if case .cut = error {} else { link.fail(error) }
        return .right(error)
    }

    private mutating func record() async throws(TLS.Failure<Below.Failure>) -> TLS.Record {
        if case .failed(let error) = state { throw .right(error) }
        let record: TLS.Record?
        do throws(Stream.Messages<Below, TLS.Record.Decoder>.Failure) { record = try await records.next() } catch {
            switch error {
            case .below(let failure): throw .left(failure)
            case .message(let failure): throw fail(failure)
            case .limit: throw fail(.aborted(.recordOverflow))
            case .overrun: throw fail(.aborted(.internalError))
            }
        }
        guard let record else { throw fail(.cut) }
        return record
    }

    private static func alert(_ content: [Byte]) -> TLS.Error {
        do throws(IETF.RFC.`9846`.Alert.Error) {
            return .alert(try IETF.RFC.`9846`.Alert(binary: content).alertDescription)
        } catch {
            return .aborted(.decodeError)
        }
    }

    private func cancels(_ error: TLS.Error) -> Bool {
        guard case .alert(.userCanceled) = error, case .tls1_3 = records.decoder.cipher?.form else { return false }
        return true
    }

    private mutating func nextMessage() throws(TLS.Error) -> IETF.RFC.`9846`.Handshake.Message? {
        do throws(IETF.RFC.`9846`.Handshake.Message.Error) { return try messages.next() } catch {
            guard case .bodyTooLong = error else { throw .aborted(.decodeError) }
            throw .aborted(.illegalParameter)
        }
    }

    private mutating func take(_ record: TLS.Record) throws(TLS.Error) {
        guard record.type == .handshake || messages.pending == 0 else { throw .aborted(.unexpectedMessage) }
        switch record.type {
        case .applicationData:
            rest = ArraySlice(record.content)

        case .alert:
            let error = Self.alert(record.content)
            if cancels(error) { return }
            guard case .alert(.closeNotify) = error else { throw error }
            state = .ended

        case .handshake:
            messages.append(record.content)
            while let message = try nextMessage() { try follow(message) }

        default:
            throw .aborted(.unexpectedMessage)
        }
    }

    private mutating func follow(_ message: IETF.RFC.`9846`.Handshake.Message) throws(TLS.Error) {
        if case .tls1_2 = records.decoder.cipher?.form {
            guard message.type == IETF.RFC.`5246`.Handshake.HelloRequest.handshakeType else { throw .aborted(.unexpectedMessage) }
            throw .aborted(IETF.RFC.`5246`.Alert.noRenegotiation)
        }
        switch message.type {
        case .newSessionTicket:
            return

        case .keyUpdate:
            let update: IETF.RFC.`9846`.Handshake.KeyUpdate
            do throws(IETF.RFC.`9846`.Handshake.KeyUpdate.Error) {
                update = try IETF.RFC.`9846`.Handshake.KeyUpdate(binary: message.body)
            } catch {
                throw .aborted(.decodeError)
            }
            guard messages.pending == 0 else { throw .aborted(.unexpectedMessage) }
            guard [.updateNotRequested, .updateRequested].contains(update.requestUpdate) else { throw .aborted(.illegalParameter) }
            records.decoder.cipher = try records.decoder.cipher?.next()
            if update.requestUpdate == .updateRequested { link.requestUpdate() }

        default:
            throw .aborted(.unexpectedMessage)
        }
    }
}
