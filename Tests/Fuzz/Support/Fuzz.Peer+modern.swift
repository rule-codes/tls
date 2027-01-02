internal import Byte
internal import IETF_RFC_7301
internal import IETF_RFC_7748
internal import IETF_RFC_9846

extension Fuzz.Peer {
    static let secret = InlineArray<32, UInt8>(repeating: 0x5A)

    static var share: [Byte] {
        let key = IETF.RFC.`7748`.X25519.publicKey(for: secret)
        return key.indices.map { Byte(key[$0]) }
    }

    static func filled(_ value: UInt8) -> [Byte] {
        Array(repeating: Byte(value), count: 32)
    }

    static func retryRequest(session: [Byte]) -> [Byte] {
        do {
            return try IETF.RFC.`9846`.Handshake.ServerHello(
                random: IETF.RFC.`9846`.Handshake.ServerHello.helloRetryRequestRandom,
                legacySessionIDEcho: session,
                cipherSuite: .aes128GcmSha256,
                extensions: [
                    IETF.RFC.`9846`.Extension.SupportedVersions.ServerHello(selectedVersion: .tls1_3).extensionData,
                    try IETF.RFC.`9846`.Extension.Cookie(cookie: filled(0x33)).extensionData,
                ]
            ).message.bytes
        } catch {
            preconditionFailure("the honest HelloRetryRequest is refused")
        }
    }

    static func serverHello(session: [Byte]) -> [Byte] {
        do {
            return try IETF.RFC.`9846`.Handshake.ServerHello(
                random: filled(0x11),
                legacySessionIDEcho: session,
                cipherSuite: .aes128GcmSha256,
                extensions: [
                    IETF.RFC.`9846`.Extension.SupportedVersions.ServerHello(selectedVersion: .tls1_3).extensionData,
                    IETF.RFC.`9846`.Extension.KeyShare.ServerHello(
                        serverShare: try IETF.RFC.`9846`.Extension.KeyShare.Entry(group: .x25519, keyExchange: share)
                    ).extensionData,
                ]
            ).message.bytes
        } catch {
            preconditionFailure("the honest ServerHello is refused")
        }
    }

    static func isRetry(_ message: [Byte]) -> Bool {
        let random = IETF.RFC.`9846`.Handshake.ServerHello.helloRetryRequestRandom
        return message.count >= 38 && Array(message[6..<38]) == random
    }

    func modern() {
        guard let (bytes, hello) = clientHello() else { return }
        transcript += bytes
        if case .hello = stage {
            let message = plan.message(.serverHello, Self.serverHello(session: hello.legacySessionID))
            plain(22, message, piece: plan.target == .serverHello ? plan.piece : .max)
            if Self.isRetry(message) {
                let first = IETF.RFC.`9846`.KeySchedule.Transcript(messages: transcript).hash(using: Fuzz.Crypto.hash)
                transcript = [Byte(254), Byte(0), Byte(0), Byte(32)] + first + message
                stage = .retry
                return
            }
            flight(after: message, hello: hello)
        } else {
            let message = Self.serverHello(session: hello.legacySessionID)
            plain(22, message, piece: .max)
            flight(after: message, hello: hello)
        }
    }

    func share(of hello: IETF.RFC.`9846`.Handshake.ClientHello) -> InlineArray<32, UInt8> {
        guard let data = hello.extensions.first(where: { $0.type == .keyShare }) else {
            preconditionFailure("the client offers no key share")
        }
        do {
            let shares = try IETF.RFC.`9846`.Extension.KeyShare.ClientHello(binary: data.data).clientShares
            guard let entry = shares.first(where: { $0.group == .x25519 }), entry.keyExchange.count == 32 else {
                preconditionFailure("the client offers no X25519 share")
            }
            return InlineArray { entry.keyExchange[$0].underlying }
        } catch {
            preconditionFailure("the client's key shares do not read")
        }
    }

    func finished(_ secret: [Byte]) -> [Byte] {
        do {
            let key = try IETF.RFC.`9846`.KeySchedule.finishedKey(Fuzz.Crypto.hash, baseKey: secret)
            let data = IETF.RFC.`9846`.KeySchedule.finishedVerifyData(
                Fuzz.Crypto.hash,
                finishedKey: key,
                transcriptHash: IETF.RFC.`9846`.KeySchedule.Transcript(messages: transcript).hash(using: Fuzz.Crypto.hash)
            )
            return try IETF.RFC.`9846`.Handshake.Finished(verifyData: data).message.bytes
        } catch {
            preconditionFailure("the honest Finished is refused")
        }
    }

    func emit(_ slot: Fuzz.Target, _ honest: [Byte], _ keys: inout Fuzz.Keys) {
        let message = plan.message(slot, honest)
        transcript += message
        sealed(22, message, &keys, piece: slot == plan.target ? plan.piece : .max)
    }

    func flight(after message: [Byte], hello: IETF.RFC.`9846`.Handshake.ClientHello) {
        transcript += message
        stage = .closed
        guard let shared = IETF.RFC.`7748`.X25519.sharedSecret(privateKey: Self.secret, publicKey: share(of: hello)) else {
            preconditionFailure("the client's share gives no secret")
        }
        do {
            let early = try IETF.RFC.`9846`.KeySchedule.derivedSecret(Fuzz.Crypto.hash, secret: IETF.RFC.`9846`.KeySchedule.earlySecret(Fuzz.Crypto.hash))
            let handshake = IETF.RFC.`9846`.KeySchedule.handshakeSecret(
                Fuzz.Crypto.hash,
                previousDerived: early,
                sharedSecret: shared.indices.map { Byte(shared[$0]) }
            )
            let server = try IETF.RFC.`9846`.KeySchedule.serverHandshakeTrafficSecret(
                Fuzz.Crypto.hash,
                handshakeSecret: handshake,
                transcriptHash: IETF.RFC.`9846`.KeySchedule.Transcript(messages: transcript).hash(using: Fuzz.Crypto.hash)
            )
            var keys = Fuzz.Keys(secret: server)

            let protocols = try IETF.RFC.`7301`.Extension(protocols: [.http1_1]).extensionData
            emit(.encryptedExtensions, try IETF.RFC.`9846`.Handshake.EncryptedExtensions(extensions: [protocols]).message.bytes, &keys)

            if plan.target == .certificateRequest {
                let schemes = try IETF.RFC.`9846`.Extension.SignatureAlgorithms(
                    supportedSignatureAlgorithms: [.ecdsaSecp256r1Sha256]
                ).extensionData
                emit(.certificateRequest, try IETF.RFC.`9846`.Handshake.CertificateRequest(extensions: [schemes]).message.bytes, &keys)
            }

            let entries = try [Fuzz.Fixture.leaf, Fuzz.Fixture.intermediate].map {
                try IETF.RFC.`9846`.Handshake.Certificate.Entry(certificateData: Fuzz.Crypto.bytes(Fuzz.Fixture.der($0)))
            }
            emit(.certificate, try IETF.RFC.`9846`.Handshake.Certificate(certificateList: entries).message.bytes, &keys)

            let content = IETF.RFC.`9846`.Handshake.CertificateVerify.content(.server, transcriptHash: IETF.RFC.`9846`.KeySchedule.Transcript(messages: transcript).hash(using: Fuzz.Crypto.hash))
            let verify = try IETF.RFC.`9846`.Handshake.CertificateVerify(
                algorithm: .ecdsaSecp256r1Sha256,
                signature: Fuzz.Crypto.sign(content)
            )
            emit(.certificateVerify, verify.message.bytes, &keys)

            honest = finished(server)
            emit(.finished, honest, &keys)

            let secret = IETF.RFC.`9846`.KeySchedule.mainSecret(
                Fuzz.Crypto.hash,
                previousDerived: try IETF.RFC.`9846`.KeySchedule.derivedSecret(Fuzz.Crypto.hash, secret: handshake)
            )
            let application = try IETF.RFC.`9846`.KeySchedule.serverApplicationTrafficSecret0(
                Fuzz.Crypto.hash,
                mainSecret: secret,
                transcriptHash: IETF.RFC.`9846`.KeySchedule.Transcript(messages: transcript).hash(using: Fuzz.Crypto.hash)
            )
            after(Fuzz.Keys(secret: application))
        } catch {
            preconditionFailure("the honest flight is refused: \(error)")
        }
    }

    func after(_ application: Fuzz.Keys) {
        var keys = application
        switch plan.target {
        case .records:
            inner(&keys)
            return

        case .newSessionTicket:
            sealed(22, plan.input, &keys, piece: plan.piece)

        case .keyUpdate:
            sealed(22, plan.input, &keys, piece: plan.piece)
            if plan.input.first?.underlying == 24 { keys = keys.next() }

        case .serverHello, .encryptedExtensions, .certificateRequest, .certificate, .certificateVerify, .serverKeyExchange,
            .serverHelloDone, .finished:
            break
        }
        sealed(23, [Byte(1), Byte(2)], &keys, piece: .max)
        sealed(21, [Byte(1), Byte(0)], &keys, piece: .max)
    }
}
