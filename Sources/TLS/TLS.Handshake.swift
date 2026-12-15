internal import IETF_RFC_5280
internal import IETF_RFC_6066
internal import IETF_RFC_7301
internal import IETF_RFC_7748
internal import IETF_RFC_8446
internal import IETF_RFC_9525
internal import ISO_8824
internal import ISO_8825
internal import Random
internal import Stream

extension TLS {
    struct Handshake {
        let client: TLS.Client
        let reference: IETF.RFC.`9525`.Reference
        var transcript = IETF.RFC.`8446`.KeySchedule.Transcript()
        var generator: any Random.Generator

        init(client: TLS.Client, reference: IETF.RFC.`9525`.Reference) {
            self.client = client
            self.reference = reference
            self.generator = client.random
        }
    }
}

extension TLS.Handshake {
    typealias Schedule = IETF.RFC.`8446`.KeySchedule

    mutating func run<Reader: Stream.Reader & ~Copyable, Writer: Stream.Writer & ~Copyable>(
        _ reader: inout TLS.Reader<Reader>,
        _ writer: inout TLS.Writer<Writer>
    ) async throws(TLS.Failure<Reader.Failure>) -> IETF.RFC.`7301`.ProtocolIdentifier?
    where Reader.End == Void, Writer.End == Void, Reader.Failure == Writer.Failure {
        typealias Failure = TLS.Failure<Reader.Failure>

        let secret = try Failure.lifting { () throws(TLS.Error) in try random(X25519.length) }
        try await writer.send(try Failure.lifting { () throws(TLS.Error) in try hello(secret: secret) })

        let hello = try await reader.message()
        let agreed = try Failure.lifting { [pending = reader.messages.pending] () throws(TLS.Error) in
            guard pending == 0 else { throw .aborted(.unexpectedMessage) }
            return try agree(on: hello, secret: secret)
        }
        reader.records.decoder.cipher = try Failure.lifting { () throws(TLS.Error) in try TLS.Cipher(secret: agreed.server) }

        let extensions = try await reader.message()
        let negotiated = try Failure.lifting { () throws(TLS.Error) in try encryptedExtensions(extensions) }
        var message = try await reader.message()
        var requested: IETF.RFC.`8446`.Handshake.CertificateRequest?
        if message.type == .certificateRequest {
            requested = try Failure.lifting { () throws(TLS.Error) in try certificateRequest(message) }
            transcript.append(message)
            message = try await reader.message()
        }
        let leaf = try Failure.lifting { () throws(TLS.Error) in try certificate(message) }
        transcript.append(message)
        let verify = try await reader.message()
        try Failure.lifting { () throws(TLS.Error) in try certificateVerify(verify, key: leaf) }
        let last = try await reader.message()
        let application = try Failure.lifting { [pending = reader.messages.pending] () throws(TLS.Error) in
            try finished(last, secret: agreed.server)
            guard pending == 0 else { throw .aborted(.unexpectedMessage) }
            return try application(after: agreed.secret)
        }
        reader.records.decoder.cipher = application.server
        reader.records.decoder.finished = true

        writer.cipher = try Failure.lifting { () throws(TLS.Error) in try TLS.Cipher(secret: agreed.client) }
        for answer in try Failure.lifting({ () throws(TLS.Error) in try answers(to: requested, secret: agreed.client) }) {
            try await writer.send(answer)
        }
        writer.cipher = application.client
        return negotiated
    }
}

extension TLS.Handshake {

    private mutating func hello(secret: [UInt8]) throws(TLS.Error) -> [Byte] {
        let hello = try clientHello(random: try random(32), share: X25519.publicKey(for: secret))
        transcript.append(hello.message)
        return hello.message.bytes
    }

    private mutating func agree(
        on message: IETF.RFC.`8446`.Handshake.Message,
        secret: [UInt8]
    ) throws(TLS.Error) -> Agreed {
        let hello = try serverHello(message)
        guard let shared = X25519.sharedSecret(privateKey: secret, publicKey: try share(of: hello)) else {
            throw .aborted(.illegalParameter)
        }
        let witness = TLS.Suite.witness
        do throws(Schedule.HkdfLabel.Error) {
            let derived = try Schedule.derivedSecret(witness, secret: Schedule.earlySecret(witness))
            let secret = Schedule.handshakeSecret(witness, previousDerived: derived, sharedSecret: TLS.Suite.bytes(shared))
            let hash = transcript.hash(using: witness)
            return Agreed(
                secret: secret,
                client: try Schedule.clientHandshakeTrafficSecret(witness, handshakeSecret: secret, transcriptHash: hash),
                server: try Schedule.serverHandshakeTrafficSecret(witness, handshakeSecret: secret, transcriptHash: hash)
            )
        } catch {
            throw .aborted(.internalError)
        }
    }

    private func application(after handshakeSecret: [Byte]) throws(TLS.Error) -> (client: TLS.Cipher, server: TLS.Cipher) {
        let witness = TLS.Suite.witness
        let client: [Byte]
        let server: [Byte]
        do throws(Schedule.HkdfLabel.Error) {
            let derived = try Schedule.derivedSecret(witness, secret: handshakeSecret)
            let secret = Schedule.masterSecret(witness, previousDerived: derived)
            let hash = transcript.hash(using: witness)
            client = try Schedule.clientApplicationTrafficSecret0(witness, masterSecret: secret, transcriptHash: hash)
            server = try Schedule.serverApplicationTrafficSecret0(witness, masterSecret: secret, transcriptHash: hash)
        } catch {
            throw .aborted(.internalError)
        }
        return (try TLS.Cipher(secret: client), try TLS.Cipher(secret: server))
    }

    private mutating func answers(
        to request: IETF.RFC.`8446`.Handshake.CertificateRequest?,
        secret: [Byte]
    ) throws(TLS.Error) -> [[Byte]] {
        var answers = try request.map { request throws(TLS.Error) in try authenticate(request) } ?? []
        let verify = try verifyData(secret: secret)
        do throws(IETF.RFC.`8446`.Handshake.Finished.Error) {
            answers.append(try IETF.RFC.`8446`.Handshake.Finished(verifyData: verify).message.bytes)
        } catch {
            throw .aborted(.internalError)
        }
        return answers
    }
}

extension TLS.Handshake {
    typealias X25519 = IETF.RFC.`7748`.X25519

    mutating func random(_ count: Int) throws(TLS.Error) -> [UInt8] {
        var octets = [UInt8](repeating: 0, count: count)
        var span = octets.mutableSpan
        var raw = span.mutableBytes
        do throws(Random.Error) {
            try generator.fill(&raw)
        } catch {
            throw .random(error)
        }
        _ = consume raw
        _ = consume span
        return octets
    }

    func clientHello(random: [UInt8], share: [UInt8]) throws(TLS.Error) -> IETF.RFC.`8446`.Handshake.ClientHello {
        do {
            var extensions: [IETF.RFC.`8446`.Extension.Data] = [
                try IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello(versions: [.tls1_3]).extensionData,
                try IETF.RFC.`8446`.Extension.SupportedGroups(namedGroupList: [.x25519]).extensionData,
                try IETF.RFC.`8446`.Extension.SignatureAlgorithms(supportedSignatureAlgorithms: TLS.Signature.schemes).extensionData,
                try IETF.RFC.`8446`.Extension.KeyShare.ClientHello(
                    clientShares: [try IETF.RFC.`8446`.Extension.KeyShare.Entry(group: .x25519, keyExchange: TLS.Suite.bytes(share))]
                ).extensionData,
            ]
            if case .dns(let domain) = reference {
                let name = try IETF.RFC.`6066`.Host.Name(domain.description)
                extensions.append(try IETF.RFC.`6066`.ServerNameList(hostName: name).extensionData)
            }
            if !client.protocols.isEmpty {
                extensions.append(try IETF.RFC.`7301`.Extension(protocols: client.protocols).extensionData)
            }
            return try IETF.RFC.`8446`.Handshake.ClientHello(
                random: TLS.Suite.bytes(random),
                cipherSuites: [TLS.Suite.identifier],
                extensions: extensions
            )
        } catch {
            throw .aborted(.internalError)
        }
    }

    mutating func serverHello(
        _ message: IETF.RFC.`8446`.Handshake.Message
    ) throws(TLS.Error) -> IETF.RFC.`8446`.Handshake.ServerHello {
        guard message.type == .serverHello else { throw .aborted(.unexpectedMessage) }
        let hello: IETF.RFC.`8446`.Handshake.ServerHello
        do throws(IETF.RFC.`8446`.Handshake.ServerHello.Error) {
            hello = try IETF.RFC.`8446`.Handshake.ServerHello(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        guard !hello.isHelloRetryRequest else { throw .aborted(.handshakeFailure) }
        guard hello.cipherSuite == TLS.Suite.identifier, hello.legacySessionIDEcho.isEmpty, hello.legacyCompressionMethod == 0
        else { throw .aborted(.illegalParameter) }
        guard let versions = hello.extensions.first(where: { $0.type == .supportedVersions }) else {
            throw .aborted(.protocolVersion)
        }
        let selected: IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello
        do throws(IETF.RFC.`8446`.Extension.SupportedVersions.Error) {
            selected = try IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello(binary: versions.data)
        } catch {
            throw .aborted(.decodeError)
        }
        guard selected.selectedVersion == .tls1_3 else { throw .aborted(.illegalParameter) }
        transcript.append(message)
        return hello
    }

    func share(of hello: IETF.RFC.`8446`.Handshake.ServerHello) throws(TLS.Error) -> [UInt8] {
        guard let data = hello.extensions.first(where: { $0.type == .keyShare }) else {
            throw .aborted(.missingExtension)
        }
        let share: IETF.RFC.`8446`.Extension.KeyShare.ServerHello
        do throws(IETF.RFC.`8446`.Extension.KeyShare.Error) {
            share = try IETF.RFC.`8446`.Extension.KeyShare.ServerHello(binary: data.data)
        } catch {
            throw .aborted(.decodeError)
        }
        guard share.serverShare.group == .x25519, share.serverShare.keyExchange.count == X25519.length else {
            throw .aborted(.illegalParameter)
        }
        return TLS.Suite.octets(share.serverShare.keyExchange)
    }

    mutating func encryptedExtensions(
        _ message: IETF.RFC.`8446`.Handshake.Message
    ) throws(TLS.Error) -> IETF.RFC.`7301`.ProtocolIdentifier? {
        guard message.type == .encryptedExtensions else { throw .aborted(.unexpectedMessage) }
        let extensions: IETF.RFC.`8446`.Handshake.EncryptedExtensions
        do throws(IETF.RFC.`8446`.Handshake.EncryptedExtensions.Error) {
            extensions = try IETF.RFC.`8446`.Handshake.EncryptedExtensions(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        transcript.append(message)
        guard let alpn = extensions.extensions.first(where: { $0.type == .alpn }) else { return nil }
        let selected: IETF.RFC.`7301`.ProtocolIdentifier?
        do throws(IETF.RFC.`7301`.Extension.Error) {
            selected = try IETF.RFC.`7301`.Extension(binary: alpn.data).selected
        } catch {
            throw .aborted(.decodeError)
        }
        guard let selected, client.protocols.contains(selected) else { throw .aborted(.illegalParameter) }
        return selected
    }

    func certificateRequest(
        _ message: IETF.RFC.`8446`.Handshake.Message
    ) throws(TLS.Error) -> IETF.RFC.`8446`.Handshake.CertificateRequest {
        do throws(IETF.RFC.`8446`.Handshake.CertificateRequest.Error) {
            return try IETF.RFC.`8446`.Handshake.CertificateRequest(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
    }

    func schemes(
        of request: IETF.RFC.`8446`.Handshake.CertificateRequest
    ) throws(TLS.Error) -> [IETF.RFC.`8446`.Extension.SignatureScheme] {
        guard let data = request.extensions.first(where: { $0.type == .signatureAlgorithms }) else {
            throw .aborted(.missingExtension)
        }
        do throws(IETF.RFC.`8446`.Extension.SignatureAlgorithms.Error) {
            return try IETF.RFC.`8446`.Extension.SignatureAlgorithms(binary: data.data).supportedSignatureAlgorithms
        } catch {
            throw .aborted(.decodeError)
        }
    }

    mutating func authenticate(
        _ request: IETF.RFC.`8446`.Handshake.CertificateRequest
    ) throws(TLS.Error) -> [[Byte]] {
        let scheme = IETF.RFC.`8446`.Extension.SignatureScheme.ecdsaSecp256r1Sha256
        var identity = client.identity
        if try !schemes(of: request).contains(scheme) {
            identity = nil
        }
        let certificate: IETF.RFC.`8446`.Handshake.Certificate
        do throws(IETF.RFC.`8446`.Handshake.Certificate.Error) {
            let entries = try (identity?.certificates ?? []).map {
                (octets: [UInt8]) throws(IETF.RFC.`8446`.Handshake.Certificate.Error) in
                try IETF.RFC.`8446`.Handshake.Certificate.Entry(certificateData: TLS.Suite.bytes(octets))
            }
            certificate = try IETF.RFC.`8446`.Handshake.Certificate(
                certificateRequestContext: request.certificateRequestContext,
                certificateList: entries
            )
        } catch {
            throw .aborted(.internalError)
        }
        transcript.append(certificate.message)
        guard let identity else { return [certificate.message.bytes] }

        let content = IETF.RFC.`8446`.Handshake.CertificateVerify.content(
            .client,
            transcriptHash: transcript.hash(using: TLS.Suite.witness)
        )
        let verify: IETF.RFC.`8446`.Handshake.CertificateVerify
        do {
            verify = try IETF.RFC.`8446`.Handshake.CertificateVerify(
                algorithm: scheme,
                signature: TLS.Suite.bytes(TLS.Signature.sign(TLS.Suite.octets(content), key: identity.key))
            )
        } catch {
            throw .aborted(.internalError)
        }
        transcript.append(verify.message)
        return [certificate.message.bytes, verify.message.bytes]
    }

    func certificate(_ message: IETF.RFC.`8446`.Handshake.Message) throws(TLS.Error) -> IETF.RFC.`5280`.SubjectPublicKeyInfo {
        guard message.type == .certificate else { throw .aborted(.unexpectedMessage) }
        let list: IETF.RFC.`8446`.Handshake.Certificate
        do throws(IETF.RFC.`8446`.Handshake.Certificate.Error) {
            list = try IETF.RFC.`8446`.Handshake.Certificate(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        guard list.certificateRequestContext.isEmpty else { throw .aborted(.illegalParameter) }
        let entries = client.verification == .unverified ? Array(list.certificateList.prefix(1)) : list.certificateList
        var chain: [IETF.RFC.`5280`.Certificate] = []
        chain.reserveCapacity(entries.count)
        for entry in entries {
            do throws(ISO.`8824`.Error) {
                chain.append(try IETF.RFC.`5280`.Certificate(derEncoded: TLS.Suite.octets(entry.certificateData)))
            } catch {
                throw .certificate(.malformed(error))
            }
        }
        guard let leaf = chain.first else { throw .certificate(.empty) }
        guard case .trusted(let trust) = client.verification else {
            return leaf.tbsCertificate.subjectPublicKeyInfo
        }
        guard let time = client.time() else { throw .aborted(.internalError) }
        do throws(TLS.Trust.Error) {
            try trust.validate(chain, for: reference, at: time)
        } catch {
            throw .certificate(error)
        }
        return leaf.tbsCertificate.subjectPublicKeyInfo
    }

    mutating func certificateVerify(
        _ message: IETF.RFC.`8446`.Handshake.Message,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) throws(TLS.Error) {
        guard message.type == .certificateVerify else { throw .aborted(.unexpectedMessage) }
        let verify: IETF.RFC.`8446`.Handshake.CertificateVerify
        do throws(IETF.RFC.`8446`.Handshake.CertificateVerify.Error) {
            verify = try IETF.RFC.`8446`.Handshake.CertificateVerify(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        guard TLS.Signature.handshake.contains(verify.algorithm) else { throw .aborted(.illegalParameter) }
        let content = IETF.RFC.`8446`.Handshake.CertificateVerify.content(
            .server,
            transcriptHash: transcript.hash(using: TLS.Suite.witness)
        )
        guard
            TLS.Signature.verify(
                TLS.Suite.octets(verify.signature),
                of: TLS.Suite.octets(content),
                scheme: verify.algorithm,
                key: key
            )
        else { throw .certificate(.signature) }
        transcript.append(message)
    }

    mutating func finished(_ message: IETF.RFC.`8446`.Handshake.Message, secret: [Byte]) throws(TLS.Error) {
        guard message.type == .finished else { throw .aborted(.unexpectedMessage) }
        let expected = try verifyData(secret: secret)
        guard expected.count == message.body.count, Self.equal(expected, message.body) else {
            throw .aborted(.decryptError)
        }
        transcript.append(message)
    }

    func verifyData(secret: [Byte]) throws(TLS.Error) -> [Byte] {
        let witness = TLS.Suite.witness
        do throws(Schedule.HkdfLabel.Error) {
            let key = try Schedule.finishedKey(witness, baseKey: secret)
            return Schedule.finishedVerifyData(witness, finishedKey: key, transcriptHash: transcript.hash(using: witness))
        } catch {
            throw .aborted(.internalError)
        }
    }

    static func equal(_ lhs: [Byte], _ rhs: [Byte]) -> Bool {
        var difference: UInt8 = 0
        for (left, right) in zip(lhs, rhs) {
            difference |= left.underlying ^ right.underlying
        }
        return difference == 0
    }
}
