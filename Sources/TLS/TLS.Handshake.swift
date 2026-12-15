internal import IETF_RFC_5280
internal import IETF_RFC_6066
internal import IETF_RFC_7301
internal import IETF_RFC_7748
internal import IETF_RFC_8446
internal import IETF_RFC_9525
internal import ISO_8824
internal import ISO_8825
internal import Random

extension TLS {
    struct Handshake {
        let client: TLS.Client
        let reference: IETF.RFC.`9525`.Reference
        var transcript = IETF.RFC.`8446`.KeySchedule.Transcript()
        var messages = IETF.RFC.`8446`.Handshake.Reader()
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

    mutating func run(_ channel: inout TLS.Channel) async throws(TLS.Error) -> IETF.RFC.`7301`.ProtocolIdentifier? {
        let secret = try random(X25519.length)
        let hello = try clientHello(random: try random(32), share: X25519.publicKey(for: secret))
        transcript.append(hello.message)
        try await channel.send(hello.message.bytes, type: .handshake)

        let serverHello = try await self.serverHello(&channel)
        guard let shared = X25519.sharedSecret(privateKey: secret, publicKey: try share(of: serverHello)) else {
            throw .aborted(.illegalParameter)
        }
        let witness = TLS.Suite.witness
        let handshakeSecret: [Byte]
        let clientSecret: [Byte]
        let serverSecret: [Byte]
        do throws(Schedule.HkdfLabel.Error) {
            let derived = try Schedule.derivedSecret(witness, secret: Schedule.earlySecret(witness))
            handshakeSecret = Schedule.handshakeSecret(witness, previousDerived: derived, sharedSecret: TLS.Suite.bytes(shared))
            let hash = transcript.hash(using: witness)
            clientSecret = try Schedule.clientHandshakeTrafficSecret(witness, handshakeSecret: handshakeSecret, transcriptHash: hash)
            serverSecret = try Schedule.serverHandshakeTrafficSecret(witness, handshakeSecret: handshakeSecret, transcriptHash: hash)
        } catch {
            throw .aborted(.internalError)
        }
        channel.reader = try TLS.Cipher(secret: serverSecret)

        let negotiated = try await encryptedExtensions(&channel)
        var message = try await next(&channel)
        var requested: IETF.RFC.`8446`.Handshake.CertificateRequest?
        if message.type == .certificateRequest {
            requested = try certificateRequest(message)
            transcript.append(message)
            message = try await next(&channel)
        }
        let leaf = try certificate(message)
        transcript.append(message)
        try certificateVerify(try await next(&channel), key: leaf)
        try finished(try await next(&channel), secret: serverSecret)
        guard messages.pending == 0 else { throw .aborted(.unexpectedMessage) }

        let applicationClient: [Byte]
        let applicationServer: [Byte]
        do throws(Schedule.HkdfLabel.Error) {
            let derived = try Schedule.derivedSecret(witness, secret: handshakeSecret)
            let secret = Schedule.masterSecret(witness, previousDerived: derived)
            let hash = transcript.hash(using: witness)
            applicationClient = try Schedule.clientApplicationTrafficSecret0(witness, masterSecret: secret, transcriptHash: hash)
            applicationServer = try Schedule.serverApplicationTrafficSecret0(witness, masterSecret: secret, transcriptHash: hash)
        } catch {
            throw .aborted(.internalError)
        }

        channel.writer = try TLS.Cipher(secret: clientSecret)
        if let requested {
            try await authenticate(requested, &channel)
        }
        let verify = try verifyData(secret: clientSecret)
        let finished: IETF.RFC.`8446`.Handshake.Finished
        do throws(IETF.RFC.`8446`.Handshake.Finished.Error) {
            finished = try IETF.RFC.`8446`.Handshake.Finished(verifyData: verify)
        } catch {
            throw .aborted(.internalError)
        }
        try await channel.send(finished.message.bytes, type: .handshake)

        channel.reader = try TLS.Cipher(secret: applicationServer)
        channel.writer = try TLS.Cipher(secret: applicationClient)
        return negotiated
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

    mutating func serverHello(_ channel: inout TLS.Channel) async throws(TLS.Error) -> IETF.RFC.`8446`.Handshake.ServerHello {
        let message = try await next(&channel)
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
        guard messages.pending == 0 else { throw .aborted(.unexpectedMessage) }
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

    mutating func encryptedExtensions(_ channel: inout TLS.Channel) async throws(TLS.Error) -> IETF.RFC.`7301`.ProtocolIdentifier? {
        let message = try await next(&channel)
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
        _ request: IETF.RFC.`8446`.Handshake.CertificateRequest,
        _ channel: inout TLS.Channel
    ) async throws(TLS.Error) {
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
        try await channel.send(certificate.message.bytes, type: .handshake)
        guard let identity else { return }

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
        try await channel.send(verify.message.bytes, type: .handshake)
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

    mutating func next(_ channel: inout TLS.Channel) async throws(TLS.Error) -> IETF.RFC.`8446`.Handshake.Message {
        while true {
            if let message = try TLS.Connection.next(&messages) {
                return message
            }
            guard let record = try await channel.record() else { throw .closed }
            switch record.type {
            case .handshake:
                messages.append(record.content)

            case .changeCipherSpec where channel.reader == nil:
                continue

            case .alert:
                guard record.content.count == 2 else { throw .aborted(.decodeError) }
                throw .alert(IETF.RFC.`8446`.Alert.Description(rawValue: record.content[1].underlying))

            default:
                throw .aborted(.unexpectedMessage)
            }
        }
    }
}
