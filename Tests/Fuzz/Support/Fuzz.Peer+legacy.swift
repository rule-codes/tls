internal import Byte
internal import IETF_RFC_5246
internal import IETF_RFC_5289
internal import IETF_RFC_5746
internal import IETF_RFC_7627
internal import IETF_RFC_7748
internal import IETF_RFC_8422
internal import IETF_RFC_9846

extension Fuzz.Peer {
    static var parameters: [Byte] {
        [Byte(3), Byte(0), Byte(29), Byte(32)] + share
    }

    static func legacyHello() -> [Byte] {
        do {
            return try IETF.RFC.`9846`.Handshake.ServerHello(
                random: filled(0x11),
                legacySessionIDEcho: filled(0x22),
                cipherSuite: IETF.RFC.`5289`.Suite.ecdheEcdsaWithAes128GcmSha256.cipherSuite,
                extensions: [
                    try IETF.RFC.`9846`.Extension.Data(type: IETF.RFC.`7627`.Extension.extensionType, data: []),
                    try IETF.RFC.`9846`.Extension.Data(type: IETF.RFC.`5746`.Extension.extensionType, data: [Byte(0)]),
                ]
            ).message.bytes
        } catch {
            preconditionFailure("the honest TLS 1.2 ServerHello is refused")
        }
    }

    func legacy() {
        guard let (bytes, hello) = clientHello() else { return }
        transcript += bytes
        stage = .closed
        let message = plan.message(.serverHello, Self.legacyHello())
        transcript += message
        plain(22, message, piece: plan.target == .serverHello ? plan.piece : .max)
        guard message.count >= 38 else { return }
        do {
            let state = Fuzz.Legacy(
                client: try IETF.RFC.`5246`.Random(hello.random),
                server: try IETF.RFC.`5246`.Random(Array(message[6..<38]))
            )
            plainly(
                .certificate,
                try IETF.RFC.`5246`.Handshake.Certificate(
                    certificates: [Fuzz.Fixture.leaf, Fuzz.Fixture.intermediate].map { Fuzz.Crypto.bytes(Fuzz.Fixture.der($0)) }
                ).message.bytes
            )
            let params = try IETF.RFC.`8422`.ServerECDHParams(namedCurve: .x25519, point: Self.share)
            let content = IETF.RFC.`8422`.Handshake.ServerKeyExchange.signedContent(
                clientRandom: state.client,
                serverRandom: state.server,
                params: params
            )
            let exchange = IETF.RFC.`8422`.Handshake.ServerKeyExchange(
                params: params,
                signed: try IETF.RFC.`5246`.DigitallySigned(algorithm: .ecdsaSecp256r1Sha256, signature: Fuzz.Crypto.sign(content))
            )
            plainly(.serverKeyExchange, try exchange.message.bytes)
            if plan.target == .certificateRequest {
                plainly(
                    .certificateRequest,
                    try IETF.RFC.`5246`.Handshake.CertificateRequest(
                        certificateTypes: [IETF.RFC.`5246`.ClientCertificateType(rawValue: Byte(64))],
                        supportedSignatureAlgorithms: [.ecdsaSecp256r1Sha256]
                    ).message.bytes
                )
            }
            plainly(.serverHelloDone, try IETF.RFC.`5246`.Handshake.ServerHelloDone().message.bytes)
            stage = .client(state)
        } catch {
            preconditionFailure("the honest TLS 1.2 flight is refused: \(error)")
        }
    }

    func plainly(_ slot: Fuzz.Target, _ honest: [Byte]) {
        let message = plan.message(slot, honest)
        transcript += message
        plain(22, message, piece: slot == plan.target ? plan.piece : .max)
    }

    func finish(_ state: Fuzz.Legacy) {
        stage = .closed
        var verify: [Byte] = []
        var primary: IETF.RFC.`5246`.MasterSecret?
        var client: Fuzz.Keys?
        var server: Fuzz.Keys?
        var changed = false
        while let record = record() {
            if record.type == 20 {
                changed = true
            } else if record.type == 22, !changed {
                var rest = record.fragment[...]
                while rest.count >= 4 {
                    let start = rest.startIndex
                    let length =
                        Int(rest[start + 1].underlying) << 16 | Int(rest[start + 2].underlying) << 8 | Int(rest[start + 3].underlying)
                    let message = Array(rest.prefix(4 + length))
                    rest = rest.dropFirst(4 + length)
                    switch message[0].underlying {
                    case 16:
                        transcript += message
                        derive(state, exchange: message, primary: &primary, client: &client, server: &server)

                    case 15: verify = message

                    default: transcript += message
                    }
                }
            } else if record.type == 22, let opened = client?.open(record.fragment, type: record.type) {
                transcript += verify
                transcript += opened
            }
        }
        guard let primary, var keys = server else { return }
        do {
            honest = try IETF.RFC.`5246`.Handshake.Finished(
                sender: .server,
                masterSecret: primary,
                handshakeHash: IETF.RFC.`9846`.KeySchedule.Transcript(messages: transcript).hash(using: Fuzz.Crypto.hash),
                prf: Fuzz.Crypto.prf
            ).message.bytes
            plain(20, [Byte(1)], piece: .max)
            sealed(22, plan.message(.finished, honest), &keys, piece: plan.target == .finished ? plan.piece : .max)
            if plan.target == .records { inner(&keys) }
            sealed(23, [Byte(1), Byte(2)], &keys, piece: .max)
            sealed(21, [Byte(1), Byte(0)], &keys, piece: .max)
        } catch {
            preconditionFailure("the honest TLS 1.2 Finished is refused")
        }
    }

    func derive(
        _ state: Fuzz.Legacy,
        exchange: [Byte],
        primary: inout IETF.RFC.`5246`.MasterSecret?,
        client: inout Fuzz.Keys?,
        server: inout Fuzz.Keys?
    ) {
        guard exchange.count == 37 else { return }
        let point = Array(exchange.dropFirst(5))
        guard
            let shared = IETF.RFC.`7748`.X25519.sharedSecret(
                privateKey: Self.secret,
                publicKey: InlineArray { point[$0].underlying }
            )
        else { return }
        let master = IETF.RFC.`7627`.masterSecret(
            preMasterSecret: shared.indices.map { Byte(shared[$0]) },
            sessionHash: IETF.RFC.`9846`.KeySchedule.Transcript(messages: transcript).hash(using: Fuzz.Crypto.hash),
            prf: Fuzz.Crypto.prf
        )
        let block = master.keyBlock(
            serverRandom: state.server,
            clientRandom: state.client,
            lengths: IETF.RFC.`5289`.Suite.ecdheEcdsaWithAes128GcmSha256.keyBlockLengths,
            prf: Fuzz.Crypto.prf
        )
        primary = master
        client = Fuzz.Keys(gcm: Fuzz.Crypto.gcm(block.clientWriteKey), form: .legacy(salt: block.clientWriteIV))
        server = Fuzz.Keys(gcm: Fuzz.Crypto.gcm(block.serverWriteKey), form: .legacy(salt: block.serverWriteIV))
    }
}
