internal import IETF_RFC_5246
internal import IETF_RFC_5280
internal import IETF_RFC_5289
internal import IETF_RFC_5746
internal import IETF_RFC_7301
internal import IETF_RFC_7627
internal import IETF_RFC_8422
internal import IETF_RFC_8446
internal import Stream

extension TLS.Handshake {
    struct Legacy {
        let suite: IETF.RFC.`5289`.Suite
        let client: IETF.RFC.`5246`.Random
        let server: IETF.RFC.`5246`.Random
    }
}

extension TLS.Handshake.Legacy {

    static let extensions: [IETF.RFC.`8446`.ExtensionType] = [
        .serverName,
        .alpn,
        IETF.RFC.`8422`.PointFormats.extensionType,
        IETF.RFC.`7627`.Extension.extensionType,
        IETF.RFC.`5746`.Extension.extensionType,
    ]

    static let ecdsa: [IETF.RFC.`8446`.Extension.SignatureScheme] = [.ecdsaSecp256r1Sha256, .ecdsaSecp384r1Sha384]
}

extension TLS.Handshake {
    mutating func legacy<Reader: Stream.Reader & ~Copyable, Writer: Stream.Writer & ~Copyable>(
        _ hello: IETF.RFC.`8446`.Handshake.ServerHello,
        shares: Shares,
        _ reader: inout TLS.Reader<Reader>,
        _ writer: inout TLS.Writer<Writer>
    ) async throws(TLS.Failure<Reader.Failure>) -> IETF.RFC.`7301`.ProtocolIdentifier?
    where Reader.End == Void, Writer.End == Void, Reader.Failure == Writer.Failure {
        typealias Failure = TLS.Failure<Reader.Failure>

        let (legacy, negotiated) = try Failure.lifting { () throws(TLS.Error) in try legacy(hello) }
        reader.records.decoder.skipsChange = false

        let certificate = try await reader.message()
        let leaf = try Failure.lifting { () throws(TLS.Error) in try legacyCertificate(certificate) }
        let exchange = try await reader.message()
        let params = try Failure.lifting { () throws(TLS.Error) in try serverKeyExchange(exchange, legacy: legacy, key: leaf) }
        var message = try await reader.message()
        var requested = false
        if message.type == .certificateRequest {
            try Failure.lifting { () throws(TLS.Error) in try legacyCertificateRequest(message) }
            requested = true
            message = try await reader.message()
        }
        let keys = try Failure.lifting { [pending = reader.messages.pending] () throws(TLS.Error) in
            try serverHelloDone(message)
            guard pending == 0 else { throw .aborted(.unexpectedMessage) }
            return try keys(legacy, params: params, shares: shares, requested: requested)
        }
        for message in keys.messages {
            try await writer.send(message)
        }
        try await writer.send(IETF.RFC.`5246`.ChangeCipherSpec().bytes, type: IETF.RFC.`5246`.ChangeCipherSpec.contentType)
        writer.cipher = keys.client
        try await writer.send(try Failure.lifting { () throws(TLS.Error) in try finished(.client, primary: keys.primary) })

        try await reader.change(to: keys.server)
        let last = try await reader.message()
        try Failure.lifting { [pending = reader.messages.pending] () throws(TLS.Error) in
            try legacyFinished(last, primary: keys.primary)
            guard pending == 0 else { throw .aborted(.unexpectedMessage) }
        }
        reader.records.decoder.finished = true
        return negotiated
    }
}

extension TLS.Handshake {
    func legacy(
        _ hello: IETF.RFC.`8446`.Handshake.ServerHello
    ) throws(TLS.Error) -> (TLS.Handshake.Legacy, IETF.RFC.`7301`.ProtocolIdentifier?) {
        guard let suite = IETF.RFC.`5289`.Suite(hello.cipherSuite) else { throw .aborted(.illegalParameter) }
        var types: [IETF.RFC.`8446`.ExtensionType] = []
        for data in hello.extensions {
            guard Legacy.extensions.contains(data.type) else { throw .aborted(.unsupportedExtension) }
            guard !types.contains(data.type) else { throw .aborted(.illegalParameter) }
            types.append(data.type)
        }
        guard let primary = hello.extensions.first(where: { $0.type == IETF.RFC.`7627`.Extension.extensionType }) else {
            throw .aborted(.handshakeFailure)
        }
        do throws(IETF.RFC.`7627`.Extension.Error) {
            _ = try IETF.RFC.`7627`.Extension(binary: primary.data)
        } catch {
            throw .aborted(.decodeError)
        }
        if let data = hello.extensions.first(where: { $0.type == IETF.RFC.`5746`.Extension.extensionType }) {
            do throws(IETF.RFC.`5746`.Extension.Error) {
                _ = try IETF.RFC.`5746`.Extension.check(try IETF.RFC.`5746`.Extension(binary: data.data))
            } catch {
                throw .aborted(error.alert)
            }
        }
        if let data = hello.extensions.first(where: { $0.type == IETF.RFC.`8422`.PointFormats.extensionType }) {
            let formats: IETF.RFC.`8422`.PointFormats
            do throws(IETF.RFC.`8422`.PointFormats.Error) {
                formats = try IETF.RFC.`8422`.PointFormats(binary: data.data)
            } catch {
                throw .aborted(.decodeError)
            }
            guard formats.formats.contains(.uncompressed) else { throw .aborted(.illegalParameter) }
        }
        let legacy: Legacy
        do throws(IETF.RFC.`5246`.Random.Error) {
            legacy = Legacy(suite: suite, client: try IETF.RFC.`5246`.Random(clientRandom), server: try IETF.RFC.`5246`.Random(hello.random))
        } catch {
            throw .aborted(.internalError)
        }
        return (legacy, try negotiated(in: hello.extensions))
    }

    mutating func legacyCertificate(_ message: IETF.RFC.`8446`.Handshake.Message) throws(TLS.Error) -> IETF.RFC.`5280`.SubjectPublicKeyInfo {
        guard message.type == IETF.RFC.`5246`.Handshake.Certificate.handshakeType else { throw .aborted(.unexpectedMessage) }
        let list: IETF.RFC.`5246`.Handshake.Certificate
        do throws(IETF.RFC.`5246`.Handshake.Certificate.Error) {
            list = try IETF.RFC.`5246`.Handshake.Certificate(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        let key = try key(of: list.certificates)
        transcript.append(message)
        return key
    }

    mutating func serverKeyExchange(
        _ message: IETF.RFC.`8446`.Handshake.Message,
        legacy: Legacy,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) throws(TLS.Error) -> IETF.RFC.`8422`.ServerECDHParams {
        guard message.type == IETF.RFC.`8422`.Handshake.ServerKeyExchange.handshakeType else { throw .aborted(.unexpectedMessage) }
        let exchange: IETF.RFC.`8422`.Handshake.ServerKeyExchange
        do throws(IETF.RFC.`8422`.Handshake.ServerKeyExchange.Error) {
            exchange = try IETF.RFC.`8422`.Handshake.ServerKeyExchange(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        let scheme = exchange.signed.algorithm
        guard
            Shares.groups.contains(exchange.params.namedCurve),
            TLS.Signature.exchange.contains(scheme),
            Legacy.ecdsa.contains(scheme) == (legacy.suite.authentication == .ecdsa)
        else { throw .aborted(.illegalParameter) }
        let content = exchange.signedContent(clientRandom: legacy.client, serverRandom: legacy.server)
        guard
            TLS.Signature.verify(
                TLS.Suite.octets(exchange.signed.signature),
                of: TLS.Suite.octets(content),
                scheme: scheme,
                key: key
            )
        else { throw .certificate(.signature) }
        transcript.append(message)
        return exchange.params
    }

    mutating func legacyCertificateRequest(_ message: IETF.RFC.`8446`.Handshake.Message) throws(TLS.Error) {
        do throws(IETF.RFC.`5246`.Handshake.CertificateRequest.Error) {
            _ = try IETF.RFC.`5246`.Handshake.CertificateRequest(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        transcript.append(message)
    }

    mutating func serverHelloDone(_ message: IETF.RFC.`8446`.Handshake.Message) throws(TLS.Error) {
        guard message.type == IETF.RFC.`5246`.Handshake.ServerHelloDone.handshakeType else { throw .aborted(.unexpectedMessage) }
        do throws(IETF.RFC.`5246`.Handshake.ServerHelloDone.Error) {
            _ = try IETF.RFC.`5246`.Handshake.ServerHelloDone(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        transcript.append(message)
    }

    mutating func keys(
        _ legacy: Legacy,
        params: IETF.RFC.`8422`.ServerECDHParams,
        shares: Shares,
        requested: Bool
    ) throws(TLS.Error) -> Legacy.Keys {
        let server: IETF.RFC.`8446`.Extension.KeyShare.Entry
        do throws(IETF.RFC.`8446`.Extension.KeyShare.Error) {
            server = try IETF.RFC.`8446`.Extension.KeyShare.Entry(group: params.namedCurve, keyExchange: params.point)
        } catch {
            throw .aborted(.illegalParameter)
        }
        let secret = try shares.secret(with: server)
        guard let point = try shares.entries().first(where: { $0.group == params.namedCurve })?.keyExchange else {
            throw .aborted(.internalError)
        }
        var messages: [[Byte]] = []
        do {
            if requested {
                let empty = try IETF.RFC.`5246`.Handshake.Certificate(certificates: []).message
                transcript.append(empty)
                messages.append(empty.bytes)
            }
            let exchange = try IETF.RFC.`8422`.Handshake.ClientKeyExchange(point: point).message
            transcript.append(exchange)
            messages.append(exchange.bytes)
        } catch {
            throw .aborted(.internalError)
        }
        let primary = IETF.RFC.`7627`.masterSecret(
            preMasterSecret: TLS.Suite.bytes(secret),
            sessionHash: transcript.hash(using: TLS.Suite.witness),
            prf: TLS.Suite.prf
        )
        let block = primary.keyBlock(
            serverRandom: legacy.server,
            clientRandom: legacy.client,
            lengths: legacy.suite.keyBlockLengths,
            prf: TLS.Suite.prf
        )
        return Legacy.Keys(
            messages: messages,
            primary: primary,
            client: try TLS.Cipher(key: block.clientWriteKey, salt: block.clientWriteIV),
            server: try TLS.Cipher(key: block.serverWriteKey, salt: block.serverWriteIV)
        )
    }

    mutating func finished(
        _ sender: IETF.RFC.`5246`.Handshake.Finished.Sender,
        primary: IETF.RFC.`5246`.MasterSecret
    ) throws(TLS.Error) -> [Byte] {
        let finished = IETF.RFC.`5246`.Handshake.Finished(
            sender: sender,
            masterSecret: primary,
            handshakeHash: transcript.hash(using: TLS.Suite.witness),
            prf: TLS.Suite.prf
        )
        do throws(IETF.RFC.`8446`.Handshake.Message.Error) {
            let message = try finished.message
            transcript.append(message)
            return message.bytes
        } catch {
            throw .aborted(.internalError)
        }
    }

    mutating func legacyFinished(_ message: IETF.RFC.`8446`.Handshake.Message, primary: IETF.RFC.`5246`.MasterSecret) throws(TLS.Error) {
        guard message.type == IETF.RFC.`5246`.Handshake.Finished.handshakeType else { throw .aborted(.unexpectedMessage) }
        let expected = IETF.RFC.`5246`.Handshake.Finished(
            sender: .server,
            masterSecret: primary,
            handshakeHash: transcript.hash(using: TLS.Suite.witness),
            prf: TLS.Suite.prf
        )
        guard expected.verifyData.count == message.body.count, Self.equal(expected.verifyData, message.body) else {
            throw .aborted(.decryptError)
        }
        transcript.append(message)
    }
}
