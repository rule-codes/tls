public import IETF_RFC_7301
internal import IETF_RFC_8446
public import IETF_RFC_9525
public import Socket

extension TLS {
    public struct Connection: ~Copyable {
        var channel: TLS.Channel

        public let negotiated: IETF.RFC.`7301`.ProtocolIdentifier?

        var closed = false

        init(channel: consuming TLS.Channel, negotiated: IETF.RFC.`7301`.ProtocolIdentifier?) {
            self.channel = channel
            self.negotiated = negotiated
        }
    }
}

extension TLS.Client {
    public func connect(
        _ socket: consuming Socket.TCP.Connection,
        to reference: IETF.RFC.`9525`.Reference
    ) async throws(TLS.Error) -> TLS.Connection {
        var channel = TLS.Channel(socket)
        let negotiated: IETF.RFC.`7301`.ProtocolIdentifier?
        do throws(TLS.Error) {
            var handshake = TLS.Handshake(client: self, reference: reference)
            negotiated = try await handshake.run(&channel)
        } catch {
            if let alert = error.alert {
                try? await channel.send(IETF.RFC.`8446`.Alert.fatal(alert).bytes, type: .alert)
            }
            await channel.close()
            throw error
        }
        return TLS.Connection(channel: channel, negotiated: negotiated)
    }
}

extension TLS.Connection {
    public mutating func read() async throws(TLS.Error) -> [Byte]? {
        var messages = IETF.RFC.`8446`.Handshake.Reader()
        while !closed {
            guard let record = try await channel.record() else {
                throw .closed
            }
            switch record.type {
            case .applicationData:
                guard !record.content.isEmpty else { continue }
                return record.content

            case .alert:
                guard record.content.count == 2 else { throw .aborted(.decodeError) }
                let description = IETF.RFC.`8446`.Alert.Description(rawValue: record.content[1].underlying)
                guard description == .closeNotify else { throw .alert(description) }
                closed = true

            case .handshake:
                messages.append(record.content)
                while let message = try Self.next(&messages) {
                    try await respond(to: message)
                }

            default:
                throw .aborted(.unexpectedMessage)
            }
        }
        return nil
    }

    public mutating func write(_ bytes: [Byte]) async throws(TLS.Error) {
        try await channel.send(bytes, type: .applicationData)
    }

    public consuming func close() async {
        try? await channel.send(IETF.RFC.`8446`.Alert.closeNotify.bytes, type: .alert)
        await channel.close()
    }

    private mutating func respond(to message: IETF.RFC.`8446`.Handshake.Message) async throws(TLS.Error) {
        switch message.type {
        case .newSessionTicket:
            return

        case .keyUpdate:
            let update: IETF.RFC.`8446`.Handshake.KeyUpdate
            do throws(IETF.RFC.`8446`.Handshake.KeyUpdate.Error) {
                update = try IETF.RFC.`8446`.Handshake.KeyUpdate(binary: message.body)
            } catch {
                throw .aborted(.decodeError)
            }
            channel.reader = try channel.reader?.next()
            if update.requestUpdate == .updateRequested {
                let answer = IETF.RFC.`8446`.Handshake.KeyUpdate(requestUpdate: .updateNotRequested)
                try await channel.send(answer.message.bytes, type: .handshake)
                channel.writer = try channel.writer?.next()
            }

        default:
            throw .aborted(.unexpectedMessage)
        }
    }

    static func next(
        _ reader: inout IETF.RFC.`8446`.Handshake.Reader
    ) throws(TLS.Error) -> IETF.RFC.`8446`.Handshake.Message? {
        do throws(IETF.RFC.`8446`.Handshake.Message.Error) {
            return try reader.next()
        } catch {
            throw .aborted(.decodeError)
        }
    }
}

extension TLS.Error {
    var alert: IETF.RFC.`8446`.Alert.Description? {
        switch self {
        case .aborted(let description): description

        case .certificate(let failure):
            switch failure {
            case .unknownIssuer: .unknownCA
            case .signature: .decryptError
            case .unsupported: .unsupportedCertificate
            case .path(.expired), .path(.notYetValid): .certificateExpired
            case .empty, .malformed, .path, .identity: .badCertificate
            }

        case .socket, .random, .closed, .alert: nil
        }
    }
}
