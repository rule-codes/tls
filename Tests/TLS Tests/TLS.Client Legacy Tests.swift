import IETF_RFC_1123
import IETF_RFC_5246
import IETF_RFC_5289
import IETF_RFC_5746
import IETF_RFC_7301
import IETF_RFC_7627
import IETF_RFC_9525
import IETF_RFC_9846
import Standard_Library_Extensions_Test_Support
import Stream
import Stream_Test_Support
import Testing

@testable import TLS

extension TLS.Client.Test {
    @Suite(.hang) struct `TLS 1.2` {}
}

extension TLS.Client.Test.`TLS 1.2` {
    typealias Session = TLS.Fixture.Session

    static func records(_ octets: [UInt8]) -> [(type: UInt8, fragment: [UInt8])] {
        var records: [(type: UInt8, fragment: [UInt8])] = []
        var offset = 0
        while offset + 5 <= octets.count {
            let length = Int(octets[offset + 3]) << 8 | Int(octets[offset + 4])
            records.append((octets[offset], Array(octets[(offset + 5)..<(offset + 5 + length)])))
            offset += 5 + length
        }
        return records
    }

    static func hex(_ octets: [UInt8]) -> Swift.String {
        let digits = Array("0123456789abcdef".utf8)
        return Swift.String(decoding: octets.flatMap { [digits[Int($0 >> 4)], digits[Int($0 & 0x0F)]] }, as: UTF8.self)
    }

    static func server(of session: Session) throws -> TLS.Cipher {
        let client = Session.octets(session.client)
        let server = Session.octets(session.server)
        let primary = try IETF.RFC.`5246`.MasterSecret(bytes: Session.octets(session.primary).map { Byte($0) })
        let block = primary.keyBlock(
            serverRandom: try IETF.RFC.`5246`.Random(server[11..<43].map { Byte($0) }),
            clientRandom: try IETF.RFC.`5246`.Random(client[11..<43].map { Byte($0) }),
            lengths: IETF.RFC.`5289`.Suite.ecdheEcdsaWithAes128GcmSha256.keyBlockLengths,
            prf: TLS.Suite.prf
        )
        return try TLS.Cipher(key: block.serverWriteKey, salt: block.serverWriteIV)
    }

    static func refusal(_ hello: IETF.RFC.`9846`.Handshake.ServerHello) async throws -> (error: TLS.Error?, sent: [UInt8]) {
        let record = try IETF.RFC.`9846`.Record(contentType: .handshake, fragment: hello.message.bytes)
        let session = Session(client: "", server: hex(record.bytes.map(\.underlying)))
        let ends = Stream.Memory.pair(capacity: 65_536)
        var server = ends.second
        async let served = TLS.Fixture.serve(session, on: &server)
        let client = try TLS.Client.Test.client(TLS.Fixture.root)
        let reference = IETF.RFC.`9525`.Reference.dns(try IETF.RFC.`1123`.Domain("server.test"))
        var refusal: TLS.Error?
        do throws(TLS.Failure<Stream.Memory.Failure>) {
            _ = try await client.connect(ends.first, to: reference)
        } catch {
            refusal = error.right
        }
        return (refusal, await served)
    }

    static func hello(suite: UInt16 = 0xC02B, ending tail: [UInt8] = []) throws -> IETF.RFC.`9846`.Handshake.ServerHello {
        try IETF.RFC.`9846`.Handshake.ServerHello(
            random: ([UInt8](repeating: 0x5A, count: 32 - tail.count) + tail).map { Byte($0) },
            cipherSuite: IETF.RFC.`9846`.CipherSuite(rawValue: suite),
            extensions: [
                try IETF.RFC.`7627`.Extension().extensionData,
                try IETF.RFC.`5746`.Extension.initial.extensionData,
            ]
        )
    }
}

extension TLS.Client.Test.`TLS 1.2` {
    @Test(arguments: [(Session.legacy, TLS.Fixture.root), (Session.legacyRSA, TLS.Fixture.rsaRoot)])
    func `A recorded TLS 1.2 session from openssl s_server replays`(_ session: Session, _ root: Swift.String) async throws {
        let result = try await TLS.Client.Test.run(session, client: TLS.Client.Test.client(root))
        #expect(result.protocol == IETF.RFC.`7301`.ProtocolIdentifier.http1_1)
        #expect(result.reply == Array("olleh\n".utf8))
        #expect(result.sent == Session.octets(session.client))
    }

    @Test
    func `A record from openssl s_server opens with the keys that follow from its key log`() throws {
        var cipher = try Self.server(of: .legacy)
        let records = Self.records(Session.octets(Session.legacy.server))
        let change = try #require(records.firstIndex { $0.type == 20 })
        let finished = try cipher.open(records[change + 1].fragment.map { Byte($0) }, type: .handshake)
        #expect(finished.content.prefix(4).map(\.underlying) == [20, 0, 0, 12])
        let data = try cipher.open(records[change + 2].fragment.map { Byte($0) }, type: .applicationData)
        #expect(data.content.map(\.underlying) == Array("olleh\n".utf8))
    }

    @Test
    func `A HelloRequest after the handshake gets a fatal alert`() async throws {
        var cipher = try Self.server(of: .legacy)
        let octets = Session.octets(Session.legacy.server)
        let records = Self.records(octets)
        let change = try #require(records.firstIndex { $0.type == 20 })
        let kept = records[...(change + 2)].reduce(0) { $0 + 5 + $1.fragment.count }
        cipher.sequence = 2
        let request = try cipher.seal(IETF.RFC.`5246`.Handshake.HelloRequest().message.bytes, type: .handshake)
        let session = Session(
            client: Session.legacy.client,
            server: Self.hex(Array(octets[..<kept]) + request.map(\.underlying)),
            primary: Session.legacy.primary
        )

        let ends = Stream.Memory.pair(capacity: 65_536)
        var server = ends.second
        async let served = TLS.Fixture.serve(session, on: &server)
        let connection = try await TLS.Client.Test.client(TLS.Fixture.root).connect(
            ends.first,
            to: .dns(IETF.RFC.`1123`.Domain("server.test"))
        )
        var stream = connection.stream
        try await stream.writer.send(Array("hello\n".utf8))
        #expect(try await stream.reader.octets() == Array("olleh\n".utf8))
        await #expect {
            _ = try await stream.reader.octets()
        } throws: { error in
            guard case TLS.Failure<Stream.Memory.Failure>.right(.aborted(IETF.RFC.`5246`.Alert.noRenegotiation)) = error else { return false }
            return true
        }
        await stream.close()
        let sent = await served
        #expect(Array(sent.suffix(31).prefix(5)) == [21, 3, 3, 0, 26])
    }
}

extension TLS.Client.Test.`TLS 1.2` {
    @Test(arguments: [0xC030 as UInt16, 0x1301, 0xC02C])
    func `A TLS 1.2 server that picks a suite the client did not offer gets a fatal alert`(_ suite: UInt16) async throws {
        let (error, sent) = try await Self.refusal(try Self.hello(suite: suite))
        guard case .aborted(.illegalParameter)? = error else {
            Issue.record("\(String(describing: error))")
            return
        }
        #expect(Array(sent.suffix(7)) == [21, 3, 3, 0, 2, 2, 47])
    }

    @Test(arguments: [[0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01] as [UInt8], [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00]])
    func `A TLS 1.2 server random with a downgrade mark gets a fatal alert`(_ mark: [UInt8]) async throws {
        let (error, sent) = try await Self.refusal(try Self.hello(ending: mark))
        guard case .aborted(.illegalParameter)? = error else {
            Issue.record("\(String(describing: error))")
            return
        }
        #expect(Array(sent.suffix(7)) == [21, 3, 3, 0, 2, 2, 47])
    }

    @Test
    func `The first ClientHello offers TLS 1.3 and the narrow TLS 1.2`() async throws {
        let client = TLS.Client(verification: .unverified, random: TLS.Fixture.Counter(), time: { nil })
        let hello = try await TLS.Client.Test.hello(of: client)
        #expect(hello.cipherSuites.map(\.rawValue) == [0x1301, 0xC02B, 0xC02F])
        let versions = try #require(hello.extensions.first { $0.type == .supportedVersions })
        #expect(versions.data.map(\.underlying) == [4, 3, 4, 3, 3])
        let formats = try #require(hello.extensions.first { $0.type.rawValue == 11 })
        #expect(formats.data.map(\.underlying) == [1, 0])
        #expect(hello.extensions.first { $0.type.rawValue == 23 }?.data.isEmpty == true)
        #expect(hello.extensions.first { $0.type.rawValue == 0xFF01 }?.data.map(\.underlying) == [0])
    }
}

extension TLS.Client.Test.`TLS 1.2` {
    static func refusal(serving records: [[UInt8]]) async throws -> TLS.Error? {
        let session = Session(client: "", server: hex(records.flatMap(\.self)))
        let ends = Stream.Memory.pair(capacity: 65_536)
        var server = ends.second
        async let served = TLS.Fixture.serve(session, on: &server)
        let client = try TLS.Client.Test.client(TLS.Fixture.root)
        var refusal: TLS.Error?
        let reference = IETF.RFC.`9525`.Reference.dns(try IETF.RFC.`1123`.Domain("server.test"))
        do throws(TLS.Failure<Stream.Memory.Failure>) {
            let connection = try await client.connect(ends.first, to: reference)
            await connection.stream.close()
        } catch {
            refusal = error.right
        }
        _ = await served
        return refusal
    }

    static func record(_ type: UInt8, _ fragment: [UInt8]) -> [UInt8] {
        [type, 3, 3, UInt8(fragment.count >> 8), UInt8(fragment.count & 0xFF)] + fragment
    }

    @Test
    func `Octets behind ServerHelloDone or the server's Finished, and another Finished, are refused`() async throws {
        let recorded = Self.records(Session.octets(Session.legacy.server))
        let records = recorded.map { Self.record($0.type, $0.fragment) }
        let done = try #require(recorded.firstIndex { $0.type == 22 && $0.fragment.suffix(4) == [14, 0, 0, 0] })
        var trailing = records
        trailing[done] = Self.record(22, recorded[done].fragment + [0])
        #expect(try await Self.refusal(serving: trailing) == .aborted(.unexpectedMessage))

        let change = try #require(recorded.firstIndex { $0.type == 20 })
        var opener = try Self.server(of: .legacy)
        var sealer = try Self.server(of: .legacy)
        let finished = try opener.open(recorded[change + 1].fragment.map { Byte($0) }, type: .handshake).content
        trailing = records
        trailing[change + 1] = try sealer.seal(finished + [Byte(0 as UInt8)], type: .handshake).map(\.underlying)
        #expect(try await Self.refusal(serving: trailing) == .aborted(.unexpectedMessage))
        sealer = try Self.server(of: .legacy)
        let other = finished.dropLast() + [Byte((finished.last?.underlying ?? 0) ^ 1)]
        trailing[change + 1] = try sealer.seal(Array(other), type: .handshake).map(\.underlying)
        #expect(try await Self.refusal(serving: trailing) == .aborted(.decryptError))
        trailing[change + 1] = records[change + 1]
        #expect(try await Self.refusal(serving: trailing) == nil)
    }
}
