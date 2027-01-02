import Byte
import IETF_RFC_1123
import IETF_RFC_7468
import IETF_RFC_9525
import IETF_RFC_9846
import NIST_FIPS_186
import Standard_Library_Extensions_Test_Support
import Stream
import Stream_Test_Support
import Testing

@testable import TLS

extension TLS.Client {
    @Suite(.hang) struct `Local Tests` {}
}

extension TLS.Client.`Local Tests` {
    enum Flight: Sendable, CaseIterable {
        case request, hello, finished
    }

    struct Server: Sendable {
        var retries = false
        var extra: Flight?
    }

    struct Records {
        var received: [UInt8] = []
        var types: [UInt8] = []

        mutating func next(on stream: inout Stream.Memory.Duplex) async throws -> [Byte] {
            while received.count < 5 || received.count < 5 + (Int(received[3]) << 8 | Int(received[4])) {
                received += try #require(try await stream.reader.octets())
            }
            let end = 5 + (Int(received[3]) << 8 | Int(received[4]))
            let type = received[0]
            let fragment = received[5..<end].map { Byte($0) }
            received.removeFirst(end)
            types.append(type)
            return type == 20 ? try await next(on: &stream) : fragment
        }
    }
}

extension TLS.Client.`Local Tests`.Server {
    typealias Extension = IETF.RFC.`9846`.Extension

    func ending(_ message: [Byte], of flight: TLS.Client.`Local Tests`.Flight) -> [Byte] {
        extra == flight ? message + [Byte(0 as UInt8)] : message
    }

    static func send(_ message: [Byte], on stream: inout Stream.Memory.Duplex) async throws {
        let record = try IETF.RFC.`9846`.Record(contentType: .handshake, fragment: message)
        try await stream.writer.send(TLS.Suite.octets(record.bytes))
    }

    func serve(on stream: inout Stream.Memory.Duplex) async throws -> [UInt8] {
        var records = TLS.Client.`Local Tests`.Records()
        var transcript = IETF.RFC.`9846`.KeySchedule.Transcript()
        var first = try await records.next(on: &stream)
        var hello = try IETF.RFC.`9846`.Handshake.ClientHello(binary: first.dropFirst(4))
        transcript.append(first)
        if retries {
            let request = try IETF.RFC.`9846`.Handshake.ServerHello(
                legacyVersion: .tls1_2,
                random: IETF.RFC.`9846`.Handshake.ServerHello.helloRetryRequestRandom,
                legacySessionIDEcho: hello.legacySessionID,
                cipherSuite: .aes128GcmSha256,
                extensions: [`TLS.Handshake Tests`.modern(), Extension.Cookie(cookie: `TLS.Handshake Tests`.cookie).extensionData]
            ).message
            let hash = transcript.hash(using: TLS.Suite.hash)
            transcript = IETF.RFC.`9846`.KeySchedule.Transcript()
            transcript.append(try IETF.RFC.`9846`.Handshake.Message(type: .messageHash, body: hash))
            transcript.append(request)
            try await Self.send(ending(request.bytes, of: .request), on: &stream)
            first = try await records.next(on: &stream)
            guard extra != .request else { return records.types }
            hello = try IETF.RFC.`9846`.Handshake.ClientHello(binary: first.dropFirst(4))
            transcript.append(first)
        }

        var own = try `TLS.Handshake Tests`.handshake()
        let shares = try own.shares()
        let data = try #require(hello.extensions.first { $0.type == .keyShare })
        let share = try #require(Extension.KeyShare.ClientHello(binary: data.data).clientShares.first)
        let answer = try IETF.RFC.`9846`.Handshake.ServerHello(
            legacyVersion: .tls1_2,
            random: [Byte](repeating: Byte(0x5A as UInt8), count: 32),
            legacySessionIDEcho: hello.legacySessionID,
            cipherSuite: .aes128GcmSha256,
            extensions: [`TLS.Handshake Tests`.modern(), Extension.KeyShare.ServerHello(serverShare: shares.entries()[0]).extensionData]
        ).message
        transcript.append(answer)
        try await Self.send(ending(answer.bytes, of: .hello), on: &stream)
        guard extra != .hello else {
            _ = try await records.next(on: &stream)
            return records.types
        }

        let early = try IETF.RFC.`9846`.KeySchedule.derivedSecret(TLS.Suite.hash, secret: IETF.RFC.`9846`.KeySchedule.earlySecret(TLS.Suite.hash))
        let secret = IETF.RFC.`9846`.KeySchedule.handshakeSecret(TLS.Suite.hash, previousDerived: early, sharedSecret: try shares.secret(with: share))
        let hash = transcript.hash(using: TLS.Suite.hash)
        let mine = try IETF.RFC.`9846`.KeySchedule.serverHandshakeTrafficSecret(TLS.Suite.hash, handshakeSecret: secret, transcriptHash: hash)
        let theirs = try IETF.RFC.`9846`.KeySchedule.clientHandshakeTrafficSecret(TLS.Suite.hash, handshakeSecret: secret, transcriptHash: hash)
        var flight = try Self.flight(after: &transcript, secret: mine)
        flight = ending(flight, of: .finished)
        var cipher = try TLS.Cipher(secret: mine)
        try await stream.writer.send(TLS.Suite.octets(try cipher.seal(flight, type: .handshake)))
        let derived = try IETF.RFC.`9846`.KeySchedule.derivedSecret(TLS.Suite.hash, secret: secret)
        let main = IETF.RFC.`9846`.KeySchedule.mainSecret(TLS.Suite.hash, previousDerived: derived)
        let traffic = try IETF.RFC.`9846`.KeySchedule.serverApplicationTrafficSecret0(
            TLS.Suite.hash,
            mainSecret: main,
            transcriptHash: transcript.hash(using: TLS.Suite.hash)
        )

        let sealed = try await records.next(on: &stream)
        guard extra != .finished else { return records.types }
        var opener = try TLS.Cipher(secret: theirs)
        let finished = try opener.open(sealed, type: .applicationData).content
        let key = try IETF.RFC.`9846`.KeySchedule.finishedKey(TLS.Suite.hash, baseKey: theirs)
        let code = IETF.RFC.`9846`.KeySchedule.finishedVerifyData(TLS.Suite.hash, finishedKey: key, transcriptHash: transcript.hash(using: TLS.Suite.hash))
        #expect(finished == (try IETF.RFC.`9846`.Handshake.Finished(verifyData: code).message.bytes))
        var application = try TLS.Cipher(secret: traffic)
        try await stream.writer.send(TLS.Suite.octets(try application.seal([Byte(7 as UInt8)], type: .applicationData)))
        return records.types
    }

    static func flight(after transcript: inout IETF.RFC.`9846`.KeySchedule.Transcript, secret: [Byte]) throws -> [Byte] {
        let start = transcript.messages.count
        let leaf = try IETF.RFC.`7468`.Message(ascii: TLS.Fixture.leaf).contents.map { Byte($0) }
        transcript.append(try IETF.RFC.`9846`.Handshake.EncryptedExtensions(extensions: []).message)
        transcript.append(
            try IETF.RFC.`9846`.Handshake.Certificate(
                certificateRequestContext: [],
                certificateList: [.init(certificateData: leaf)]
            ).message
        )
        let content = IETF.RFC.`9846`.Handshake.CertificateVerify.content(.server, transcriptHash: transcript.hash(using: TLS.Suite.hash))
        let identity = try TLS.Client.Identity(chain: Array(TLS.Fixture.leaf.utf8), key: Array(TLS.Fixture.leafKey.utf8))
        transcript.append(
            try IETF.RFC.`9846`.Handshake.CertificateVerify(
                algorithm: .ecdsaSecp256r1Sha256,
                signature: TLS.Suite.bytes(TLS.Signature.sign(TLS.Suite.octets(content), key: identity.key))
            ).message
        )
        let key = try IETF.RFC.`9846`.KeySchedule.finishedKey(TLS.Suite.hash, baseKey: secret)
        let code = IETF.RFC.`9846`.KeySchedule.finishedVerifyData(TLS.Suite.hash, finishedKey: key, transcriptHash: transcript.hash(using: TLS.Suite.hash))
        transcript.append(try IETF.RFC.`9846`.Handshake.Finished(verifyData: code).message)
        return Array(transcript.messages[start...])
    }
}

extension TLS.Client.`Local Tests` {
    static func talk(to server: Server) async throws -> (data: [UInt8]?, error: TLS.Error?, types: [UInt8]) {
        let client = TLS.Client(verification: .unverified, random: TLS.Fixture.Counter(), time: { nil })
        let reference = IETF.RFC.`9525`.Reference.dns(try IETF.RFC.`1123`.Domain("server.test"))
        let ends = Stream.Memory.pair(capacity: 65_536)
        var stream = ends.second
        async let served = server.serve(on: &stream)
        var data: [UInt8]?
        var failure: TLS.Error?
        do throws(TLS.Failure<Stream.Memory.Failure>) {
            let connection = try await client.connect(ends.first, to: reference)
            var stream = connection.stream
            data = try await stream.reader.octets()
            await stream.close()
        } catch {
            failure = error.right
        }
        return (data, failure, try await served)
    }

    @Test(arguments: [(false, [22, 20, 23] as [UInt8]), (true, [22, 20, 22, 23])])
    func `a handshake carries data, also after a request for a cookie, with one change record`(retries: Bool, types: [UInt8]) async throws {
        let result = try await Self.talk(to: Server(retries: retries))
        #expect(result.data == [7])
        #expect(result.error == nil)
        #expect(result.types == types)
    }

    @Test(arguments: Flight.allCases)
    func `octets behind the last message of a flight are refused`(flight: Flight) async throws {
        let result = try await Self.talk(to: Server(retries: flight == .request, extra: flight))
        #expect(result.data == nil)
        #expect(result.error == .aborted(.unexpectedMessage))
    }
}
