internal import CPU
internal import IETF_RFC_5246
internal import IETF_RFC_5280
internal import IETF_RFC_5289
internal import IETF_RFC_5746
internal import IETF_RFC_6066
internal import IETF_RFC_7301
internal import IETF_RFC_7627
internal import IETF_RFC_7748
internal import IETF_RFC_8422
internal import IETF_RFC_9525
internal import IETF_RFC_9846
internal import ISO_8824_1
internal import ISO_8825_1
internal import Random
internal import Stream

extension TLS {
    struct Handshake {
        let client: TLS.Client
        let reference: IETF.RFC.`9525`.Reference
        var transcript = IETF.RFC.`9846`.KeySchedule.Transcript()
        var generator: any Random.Generator
        var clientRandom: [Byte] = []
        var session: [Byte] = []
        var offered: [IETF.RFC.`9846`.ExtensionType] = []
        var retried = false

        init(client: TLS.Client, reference: IETF.RFC.`9525`.Reference) {
            self.client = client
            self.reference = reference
            self.generator = client.random
        }
    }
}

extension TLS.Handshake {
    mutating func run<Reader: Stream.Reader & ~Copyable, Writer: Stream.Writer & ~Copyable>(
        _ reader: inout TLS.Reader<Reader>,
        _ writer: inout TLS.Writer<Writer>
    ) async throws(TLS.Failure<Reader.Failure>) -> IETF.RFC.`7301`.ProtocolIdentifier?
    where Reader.End == Void, Writer.End == Void, Reader.Failure == Writer.Failure {
        typealias Failure = TLS.Failure<Reader.Failure>

        var shares = try Failure.lifting { () throws(TLS.Error) in try shares() }
        try await writer.send(try Failure.lifting { () throws(TLS.Error) in try hello(shares: shares) })

        var first = try await reader.message()
        if Self.isRetry(first) {
            let second = try Failure.lifting { [pending = reader.messages.pending] () throws(TLS.Error) in
                guard pending == 0 else { throw .aborted(.unexpectedMessage) }
                return try retry(after: first, shares: &shares)
            }
            try await writer.send(IETF.RFC.`5246`.ChangeCipherSpec().bytes, type: .changeCipherSpec)
            try await writer.send(second)
            first = try await reader.message()
        }
        let hello = try Failure.lifting { () throws(TLS.Error) in try serverHello(first) }
        guard hello.extensions.contains(where: { $0.type == .supportedVersions }) else {
            return try await legacy(hello, shares: shares, &reader, &writer)
        }
        var agreed = try Failure.lifting { [pending = reader.messages.pending] () throws(TLS.Error) in
            guard pending == 0 else { throw .aborted(.unexpectedMessage) }
            return try agree(on: hello, shares: shares)
        }
        unsafe CPU.Secret.mark(agreed.secret.span.bytes)
        unsafe CPU.Secret.mark(agreed.client.span.bytes)
        unsafe CPU.Secret.mark(agreed.server.span.bytes)
        defer {
            CPU.Secret.wipe(&agreed.secret)
            CPU.Secret.wipe(&agreed.client)
            CPU.Secret.wipe(&agreed.server)
        }
        reader.records.decoder.cipher = try Failure.lifting { () throws(TLS.Error) in try TLS.Cipher(secret: agreed.server) }
        if !retried { try await writer.send(IETF.RFC.`5246`.ChangeCipherSpec().bytes, type: .changeCipherSpec) }
        writer.cipher = try Failure.lifting { () throws(TLS.Error) in try TLS.Cipher(secret: agreed.client) }

        let extensions = try await reader.message()
        let negotiated = try Failure.lifting { () throws(TLS.Error) in try encryptedExtensions(extensions) }
        var message = try await reader.message()
        var requested: IETF.RFC.`9846`.Handshake.CertificateRequest?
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

        for answer in try Failure.lifting({ () throws(TLS.Error) in try answers(to: requested, secret: agreed.client) }) {
            try await writer.send(answer)
        }
        writer.cipher = application.client
        return negotiated
    }
}

extension TLS.Handshake {

    private mutating func hello(shares: Shares) throws(TLS.Error) -> [Byte] {
        clientRandom = TLS.Suite.bytes(try random(32))
        session = TLS.Suite.bytes(try random(32))
        let hello = try clientHello(random: clientRandom, shares: try shares.entries())
        offered = hello.extensions.map(\.type)
        transcript.append(hello.message)
        return hello.message.bytes
    }

    private mutating func agree(
        on hello: IETF.RFC.`9846`.Handshake.ServerHello,
        shares: Shares
    ) throws(TLS.Error) -> Agreed {
        var shared = try shares.secret(with: try share(of: hello, among: shares.sent))
        defer { CPU.Secret.wipe(&shared) }
        unsafe CPU.Secret.mark(shared.span.bytes)
        let witness = TLS.Suite.witness
        return try TLS.Error.internally { () throws(IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error) in
            let derived = try IETF.RFC.`9846`.KeySchedule.derivedSecret(witness, secret: IETF.RFC.`9846`.KeySchedule.earlySecret(witness))
            unsafe CPU.Secret.mark(derived.span.bytes)
            let secret = IETF.RFC.`9846`.KeySchedule.handshakeSecret(witness, previousDerived: derived, sharedSecret: shared)
            unsafe CPU.Secret.mark(secret.span.bytes)
            let hash = transcript.hash(using: witness)
            return Agreed(
                secret: secret,
                client: try IETF.RFC.`9846`.KeySchedule.clientHandshakeTrafficSecret(witness, handshakeSecret: secret, transcriptHash: hash),
                server: try IETF.RFC.`9846`.KeySchedule.serverHandshakeTrafficSecret(witness, handshakeSecret: secret, transcriptHash: hash)
            )
        }
    }

    private func application(after handshakeSecret: [Byte]) throws(TLS.Error) -> (client: TLS.Cipher, server: TLS.Cipher) {
        unsafe CPU.Secret.mark(handshakeSecret.span.bytes)
        let witness = TLS.Suite.witness
        var (client, server) = try TLS.Error.internally { () throws(IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error) in
            var derived = try IETF.RFC.`9846`.KeySchedule.derivedSecret(witness, secret: handshakeSecret)
            unsafe CPU.Secret.mark(derived.span.bytes)
            var secret = IETF.RFC.`9846`.KeySchedule.mainSecret(witness, previousDerived: derived)
            defer {
                CPU.Secret.wipe(&derived)
                CPU.Secret.wipe(&secret)
            }
            unsafe CPU.Secret.mark(secret.span.bytes)
            let hash = transcript.hash(using: witness)
            return (
                try IETF.RFC.`9846`.KeySchedule.clientApplicationTrafficSecret0(witness, mainSecret: secret, transcriptHash: hash),
                try IETF.RFC.`9846`.KeySchedule.serverApplicationTrafficSecret0(witness, mainSecret: secret, transcriptHash: hash)
            )
        }
        defer {
            CPU.Secret.wipe(&client)
            CPU.Secret.wipe(&server)
        }
        unsafe CPU.Secret.mark(client.span.bytes)
        unsafe CPU.Secret.mark(server.span.bytes)
        return (try TLS.Cipher(secret: client), try TLS.Cipher(secret: server))
    }

    private mutating func answers(
        to request: IETF.RFC.`9846`.Handshake.CertificateRequest?,
        secret: [Byte]
    ) throws(TLS.Error) -> [[Byte]] {
        unsafe CPU.Secret.mark(secret.span.bytes)
        var answers = try request.map { request throws(TLS.Error) in try authenticate(request) } ?? []
        let verify = try verifyData(secret: secret)
        let finished = try TLS.Error.internally { () throws(IETF.RFC.`9846`.Handshake.Finished.Error) in
            try IETF.RFC.`9846`.Handshake.Finished(verifyData: verify)
        }
        answers.append(finished.message.bytes)
        return answers
    }
}

extension TLS.Handshake {
    mutating func random(_ count: Int) throws(TLS.Error) -> [UInt8] {
        var octets = [UInt8](repeating: 0, count: count)
        var span = octets.mutableSpan
        try fill(&span)
        _ = consume span
        return octets
    }

    mutating func fill(_ octets: inout MutableSpan<UInt8>) throws(TLS.Error) {
        var raw = octets.mutableBytes
        do throws(Random.Error) {
            try generator.fill(&raw)
        } catch {
            throw .random(error)
        }
    }

    func clientHello(
        random: [Byte],
        shares: [IETF.RFC.`9846`.Extension.KeyShare.Entry],
        cookie: IETF.RFC.`9846`.Extension.Cookie? = nil
    ) throws(TLS.Error) -> IETF.RFC.`9846`.Handshake.ClientHello {
        do {
            var extensions: [IETF.RFC.`9846`.Extension.Data] = [
                try IETF.RFC.`9846`.Extension.SupportedVersions.ClientHello(versions: [.tls1_3, .tls1_2]).extensionData,
                try IETF.RFC.`9846`.Extension.SupportedGroups(namedGroupList: Shares.groups).extensionData,
                try IETF.RFC.`9846`.Extension.SignatureAlgorithms(supportedSignatureAlgorithms: TLS.Signature.schemes).extensionData,
                try IETF.RFC.`9846`.Extension.KeyShare.ClientHello(
                    clientShares: shares
                ).extensionData,
                try IETF.RFC.`8422`.PointFormats.uncompressed.extensionData,
                try IETF.RFC.`7627`.Extension().extensionData,
                try IETF.RFC.`5746`.Extension.initial.extensionData,
            ]
            if case .dns(let domain) = reference {
                let name = try IETF.RFC.`6066`.Host.Name(domain.description)
                extensions.append(try IETF.RFC.`6066`.ServerNameList(hostName: name).extensionData)
            }
            if !client.protocols.isEmpty {
                extensions.append(try IETF.RFC.`7301`.Extension(protocols: client.protocols).extensionData)
            }
            if let cookie { extensions.append(cookie.extensionData) }
            return try IETF.RFC.`9846`.Handshake.ClientHello(
                random: random,
                legacySessionID: session,
                cipherSuites: [TLS.Suite.identifier] + TLS.Suite.legacy.map(\.cipherSuite),
                extensions: extensions
            )
        } catch {
            throw .aborted(.internalError)
        }
    }

    static func isRetry(_ message: IETF.RFC.`9846`.Handshake.Message) -> Bool {
        guard message.type == .serverHello else { return false }
        do throws(IETF.RFC.`9846`.Handshake.ServerHello.Error) {
            return try IETF.RFC.`9846`.Handshake.ServerHello(binary: message.body).isHelloRetryRequest
        } catch {
            return false
        }
    }

    mutating func retry(
        after message: IETF.RFC.`9846`.Handshake.Message,
        shares: inout Shares
    ) throws(TLS.Error) -> [Byte] {
        let request = try decode(message)
        guard request.cipherSuite == TLS.Suite.identifier, request.legacySessionIDEcho == session else {
            throw .aborted(.illegalParameter)
        }
        let cookies = request.extensions.filter { $0.type == .cookie }
        try admit(request.extensions.filter { $0.type != .cookie }, among: [.supportedVersions, .keyShare])
        try selectVersion(in: request.extensions)
        let group = try selectedGroup(in: request.extensions, sent: shares.sent)
        guard cookies.count <= 1, group != nil || !cookies.isEmpty else { throw .aborted(.illegalParameter) }
        let cookie = try cookies.first.map { data throws(TLS.Error) in try decode(cookie: data) }
        if let group {
            try generate(group, in: &shares)
            shares.sent = [group]
        }
        let second = try clientHello(random: clientRandom, shares: try shares.entries(), cookie: cookie)
        let first = try TLS.Error.internally { [transcript] () throws(IETF.RFC.`9846`.Handshake.Message.Error) in
            try IETF.RFC.`9846`.Handshake.Message(type: .messageHash, body: transcript.hash(using: TLS.Suite.witness))
        }
        transcript = IETF.RFC.`9846`.KeySchedule.Transcript()
        transcript.append(first)
        transcript.append(message)
        transcript.append(second.message)
        retried = true
        return second.message.bytes
    }

    func selectedGroup(
        in extensions: [IETF.RFC.`9846`.Extension.Data],
        sent: [IETF.RFC.`9846`.Extension.NamedGroup]
    ) throws(TLS.Error) -> IETF.RFC.`9846`.Extension.NamedGroup? {
        guard let data = extensions.first(where: { $0.type == .keyShare }) else { return nil }
        let request: IETF.RFC.`9846`.Extension.KeyShare.HelloRetryRequest
        do throws(IETF.RFC.`9846`.Extension.KeyShare.Error) {
            request = try IETF.RFC.`9846`.Extension.KeyShare.HelloRetryRequest(binary: data.data)
        } catch {
            throw .aborted(.decodeError)
        }
        guard Shares.groups.contains(request.selectedGroup), !sent.contains(request.selectedGroup) else {
            throw .aborted(.illegalParameter)
        }
        return request.selectedGroup
    }

    func decode(cookie data: IETF.RFC.`9846`.Extension.Data) throws(TLS.Error) -> IETF.RFC.`9846`.Extension.Cookie {
        do throws(IETF.RFC.`9846`.Extension.Cookie.Error) {
            return try IETF.RFC.`9846`.Extension.Cookie(binary: data.data)
        } catch {
            throw .aborted(.decodeError)
        }
    }

    func decode(
        _ message: IETF.RFC.`9846`.Handshake.Message
    ) throws(TLS.Error) -> IETF.RFC.`9846`.Handshake.ServerHello {
        let hello: IETF.RFC.`9846`.Handshake.ServerHello
        do throws(IETF.RFC.`9846`.Handshake.ServerHello.Error) {
            hello = try IETF.RFC.`9846`.Handshake.ServerHello(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        let modern = retried || hello.extensions.contains { $0.type == .supportedVersions }
        guard hello.legacyCompressionMethod == 0 else { throw .aborted(modern ? .decodeError : .illegalParameter) }
        guard hello.legacyVersion == .tls1_2 else { throw .aborted(retried ? .decodeError : .protocolVersion) }
        return hello
    }

    func selectVersion(in extensions: [IETF.RFC.`9846`.Extension.Data]) throws(TLS.Error) {
        guard let versions = extensions.first(where: { $0.type == .supportedVersions }) else {
            throw .aborted(.illegalParameter)
        }
        let selected: IETF.RFC.`9846`.Extension.SupportedVersions.ServerHello
        do throws(IETF.RFC.`9846`.Extension.SupportedVersions.Error) {
            selected = try IETF.RFC.`9846`.Extension.SupportedVersions.ServerHello(binary: versions.data)
        } catch {
            throw .aborted(.decodeError)
        }
        guard selected.selectedVersion == .tls1_3 else { throw .aborted(.illegalParameter) }
    }

    mutating func serverHello(
        _ message: IETF.RFC.`9846`.Handshake.Message
    ) throws(TLS.Error) -> IETF.RFC.`9846`.Handshake.ServerHello {
        guard message.type == .serverHello else { throw .aborted(.unexpectedMessage) }
        let hello = try decode(message)
        guard !hello.isHelloRetryRequest else { throw .aborted(.unexpectedMessage) }
        guard hello.extensions.contains(where: { $0.type == .supportedVersions }) else {
            guard !retried, hello.downgrade == nil, TLS.Suite.legacy.contains(where: { $0.cipherSuite == hello.cipherSuite }) else {
                throw .aborted(.illegalParameter)
            }
            guard hello.legacySessionIDEcho != session else { throw .aborted(.illegalParameter) }
            transcript.append(message)
            return hello
        }
        guard hello.cipherSuite == TLS.Suite.identifier, hello.legacySessionIDEcho == session else { throw .aborted(.illegalParameter) }
        try admit(hello.extensions, among: [.supportedVersions, .keyShare])
        try selectVersion(in: hello.extensions)
        transcript.append(message)
        return hello
    }

    func share(
        of hello: IETF.RFC.`9846`.Handshake.ServerHello,
        among sent: [IETF.RFC.`9846`.Extension.NamedGroup]
    ) throws(TLS.Error) -> IETF.RFC.`9846`.Extension.KeyShare.Entry {
        guard let data = hello.extensions.first(where: { $0.type == .keyShare }) else {
            throw .aborted(.missingExtension)
        }
        let share: IETF.RFC.`9846`.Extension.KeyShare.ServerHello
        do throws(IETF.RFC.`9846`.Extension.KeyShare.Error) {
            share = try IETF.RFC.`9846`.Extension.KeyShare.ServerHello(binary: data.data)
        } catch {
            throw .aborted(.decodeError)
        }
        guard sent.contains(share.serverShare.group) else { throw .aborted(.illegalParameter) }
        return share.serverShare
    }

    mutating func encryptedExtensions(
        _ message: IETF.RFC.`9846`.Handshake.Message
    ) throws(TLS.Error) -> IETF.RFC.`7301`.ProtocolIdentifier? {
        guard message.type == .encryptedExtensions else { throw .aborted(.unexpectedMessage) }
        let extensions: IETF.RFC.`9846`.Handshake.EncryptedExtensions
        do throws(IETF.RFC.`9846`.Handshake.EncryptedExtensions.Error) {
            extensions = try IETF.RFC.`9846`.Handshake.EncryptedExtensions(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        transcript.append(message)
        try admit(extensions.extensions, among: [.serverName, .alpn, .supportedGroups])
        return try negotiated(in: extensions.extensions)
    }

    func admit(
        _ extensions: [IETF.RFC.`9846`.Extension.Data],
        among permitted: [IETF.RFC.`9846`.ExtensionType]
    ) throws(TLS.Error) {
        var types: [IETF.RFC.`9846`.ExtensionType] = []
        for data in extensions {
            guard offered.contains(data.type) else { throw .aborted(.unsupportedExtension) }
            guard permitted.contains(data.type), !types.contains(data.type) else { throw .aborted(.illegalParameter) }
            guard data.type != .serverName || data.data.isEmpty else { throw .aborted(.decodeError) }
            types.append(data.type)
        }
    }

    func negotiated(in extensions: [IETF.RFC.`9846`.Extension.Data]) throws(TLS.Error) -> IETF.RFC.`7301`.ProtocolIdentifier? {
        guard let alpn = extensions.first(where: { $0.type == .alpn }) else { return nil }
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
        _ message: IETF.RFC.`9846`.Handshake.Message
    ) throws(TLS.Error) -> IETF.RFC.`9846`.Handshake.CertificateRequest {
        let request: IETF.RFC.`9846`.Handshake.CertificateRequest
        do throws(IETF.RFC.`9846`.Handshake.CertificateRequest.Error) {
            request = try IETF.RFC.`9846`.Handshake.CertificateRequest(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        guard request.certificateRequestContext.isEmpty else { throw .aborted(.illegalParameter) }
        if let data = request.extensions.first(where: { $0.type == .certificateAuthorities }) {
            do throws(IETF.RFC.`9846`.Extension.CertificateAuthorities.Error) {
                _ = try IETF.RFC.`9846`.Extension.CertificateAuthorities(binary: data.data)
            } catch {
                throw .aborted(.decodeError)
            }
        }
        return request
    }

    func schemes(
        of request: IETF.RFC.`9846`.Handshake.CertificateRequest
    ) throws(TLS.Error) -> [IETF.RFC.`9846`.Extension.SignatureScheme] {
        guard let data = request.extensions.first(where: { $0.type == .signatureAlgorithms }) else {
            throw .aborted(.missingExtension)
        }
        do throws(IETF.RFC.`9846`.Extension.SignatureAlgorithms.Error) {
            return try IETF.RFC.`9846`.Extension.SignatureAlgorithms(binary: data.data).supportedSignatureAlgorithms
        } catch {
            throw .aborted(.decodeError)
        }
    }

    mutating func authenticate(
        _ request: IETF.RFC.`9846`.Handshake.CertificateRequest
    ) throws(TLS.Error) -> [[Byte]] {
        let scheme = IETF.RFC.`9846`.Extension.SignatureScheme.ecdsaSecp256r1Sha256
        var identity = client.identity
        if try !schemes(of: request).contains(scheme) {
            identity = nil
        }
        let certificate: IETF.RFC.`9846`.Handshake.Certificate
        do throws(IETF.RFC.`9846`.Handshake.Certificate.Error) {
            let entries = try (identity?.certificates ?? []).map {
                (octets: [UInt8]) throws(IETF.RFC.`9846`.Handshake.Certificate.Error) in
                try IETF.RFC.`9846`.Handshake.Certificate.Entry(certificateData: TLS.Suite.bytes(octets))
            }
            certificate = try IETF.RFC.`9846`.Handshake.Certificate(
                certificateRequestContext: request.certificateRequestContext,
                certificateList: entries
            )
        } catch {
            throw .aborted(.internalError)
        }
        transcript.append(certificate.message)
        guard let identity else { return [certificate.message.bytes] }

        let content = IETF.RFC.`9846`.Handshake.CertificateVerify.content(
            .client,
            transcriptHash: transcript.hash(using: TLS.Suite.witness)
        )
        let verify = try Self.verify(TLS.Suite.octets(content), by: identity)
        transcript.append(verify.message)
        return [certificate.message.bytes, verify.message.bytes]
    }

    static func verify(
        _ content: [UInt8],
        by identity: TLS.Client.Identity
    ) throws(TLS.Error) -> IETF.RFC.`9846`.Handshake.CertificateVerify {
        let signature = try TLS.Error.internally { () throws(ISO.`8824`.`1`.Error) in try TLS.Signature.sign(content, key: identity.key) }
        return try TLS.Error.internally { () throws(IETF.RFC.`9846`.Handshake.CertificateVerify.Error) in
            try IETF.RFC.`9846`.Handshake.CertificateVerify(algorithm: .ecdsaSecp256r1Sha256, signature: TLS.Suite.bytes(signature))
        }
    }

    func certificate(_ message: IETF.RFC.`9846`.Handshake.Message) throws(TLS.Error) -> IETF.RFC.`5280`.SubjectPublicKeyInfo {
        guard message.type == .certificate else { throw .aborted(.unexpectedMessage) }
        let list: IETF.RFC.`9846`.Handshake.Certificate
        do throws(IETF.RFC.`9846`.Handshake.Certificate.Error) {
            list = try IETF.RFC.`9846`.Handshake.Certificate(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        guard list.certificateRequestContext.isEmpty else { throw .aborted(.illegalParameter) }
        for entry in list.certificateList { try admit(entry.extensions, among: []) }
        return try key(of: list.certificateList.map(\.certificateData))
    }

    func key(of certificates: [[Byte]]) throws(TLS.Error) -> IETF.RFC.`5280`.SubjectPublicKeyInfo {
        let leaf = try leaf(of: certificates)
        guard TLS.Signature.isPermitted(leaf) else { throw .aborted(.illegalParameter) }
        return leaf.tbsCertificate.subjectPublicKeyInfo
    }

    func leaf(of certificates: [[Byte]]) throws(TLS.Error) -> IETF.RFC.`5280`.Certificate {
        guard case .trusted(let trust) = client.verification else { return try unverified(certificates) }
        guard let time = client.time() else { throw .aborted(.internalError) }
        do throws(TLS.Trust.Error) {
            return try trust.validate(encoded: certificates, for: reference, at: time)
        } catch {
            throw .certificate(error)
        }
    }

    func unverified(_ certificates: [[Byte]]) throws(TLS.Error) -> IETF.RFC.`5280`.Certificate {
        do throws(TLS.Trust.Error) {
            guard let leaf = try TLS.Trust.chain(Array(certificates.prefix(1))).first else { throw .empty }
            return leaf
        } catch {
            throw .certificate(error)
        }
    }

    mutating func certificateVerify(
        _ message: IETF.RFC.`9846`.Handshake.Message,
        key: IETF.RFC.`5280`.SubjectPublicKeyInfo
    ) throws(TLS.Error) {
        guard message.type == .certificateVerify else { throw .aborted(.unexpectedMessage) }
        let verify: IETF.RFC.`9846`.Handshake.CertificateVerify
        do throws(IETF.RFC.`9846`.Handshake.CertificateVerify.Error) {
            verify = try IETF.RFC.`9846`.Handshake.CertificateVerify(binary: message.body)
        } catch {
            throw .aborted(.decodeError)
        }
        guard TLS.Signature.handshake.contains(verify.algorithm) else { throw .aborted(.illegalParameter) }
        let content = IETF.RFC.`9846`.Handshake.CertificateVerify.content(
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

    mutating func finished(_ message: IETF.RFC.`9846`.Handshake.Message, secret: [Byte]) throws(TLS.Error) {
        guard message.type == .finished else { throw .aborted(.unexpectedMessage) }
        unsafe CPU.Secret.mark(secret.span.bytes)
        let expected = try verifyData(secret: secret)
        unsafe CPU.Secret.mark(expected.span.bytes)
        guard expected.count == message.body.count, Self.equal(expected, message.body) else {
            throw .aborted(.decryptError)
        }
        transcript.append(message)
    }

    func verifyData(secret: [Byte]) throws(TLS.Error) -> [Byte] {
        unsafe CPU.Secret.mark(secret.span.bytes)
        let witness = TLS.Suite.witness
        return try TLS.Error.internally { () throws(IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error) in
            let key = try IETF.RFC.`9846`.KeySchedule.finishedKey(witness, baseKey: secret)
            unsafe CPU.Secret.mark(key.span.bytes)
            return IETF.RFC.`9846`.KeySchedule.finishedVerifyData(witness, finishedKey: key, transcriptHash: transcript.hash(using: witness))
        }
    }

    static func equal(_ lhs: [Byte], _ rhs: [Byte]) -> Bool {
        unsafe CPU.Secret.mark(lhs.span.bytes)
        var difference: UInt8 = 0
        for (left, right) in zip(lhs, rhs) {
            difference |= left.underlying ^ right.underlying
        }
        return CPU.Secret.release(difference) == 0
    }
}
