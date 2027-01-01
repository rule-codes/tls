import IETF_RFC_9846
import NIST_SP_800_38D
import Standard_Library_Extensions_Test_Support
import Stream
import Stream_Test_Support
import Testing

@testable import TLS

@Suite(.hang) struct `TLS.Connection Tests` {
    typealias Failure = TLS.Failure<Stream.Memory.Failure>
    typealias Reader = TLS.Reader<Stream.Memory.Reader>
    typealias Writer = TLS.Writer<Stream.Memory.Writer>

    static func cipher(_ octet: UInt8, legacy: Bool = false) throws(TLS.Error) -> TLS.Cipher {
        guard legacy else { return try TLS.Cipher(secret: [Byte](repeating: Byte(octet), count: 32)) }
        return try TLS.Cipher(key: [Byte](repeating: Byte(octet), count: 16), salt: [Byte](repeating: Byte(octet), count: 4))
    }

    static func pair(capacity: Cardinal = 65_536, legacy: Bool = false) throws(TLS.Error) -> Stream.Laws.Pair<Reader, Writer> {
        let ends = Stream.Memory.pair(capacity: capacity)
        let there = try Self.cipher(1, legacy: legacy)
        let back = try Self.cipher(2, legacy: legacy)
        let first = TLS.Link()
        let second = TLS.Link()
        return Stream.Laws.Pair(
            first: .init(
                reader: .init(ends.first.reader, cipher: back, link: first),
                writer: .init(ends.first.writer, cipher: there, link: first)
            ),
            second: .init(
                reader: .init(ends.second.reader, cipher: there, link: second),
                writer: .init(ends.second.writer, cipher: back, link: second)
            )
        )
    }

    static func kind(_ failure: Failure) -> Stream.Laws.Kind {
        switch failure {
        case .left(.cut), .right(.cut): .cut
        case .left(.closed): .closed
        case .left(.cancelled): .cancelled
        case .right: .other
        }
    }

    @Test(arguments: [64, 4096], [false, true]) func `a connection keeps every law of a stream, in TLS 1.3 and in TLS 1.2`(
        capacity: UInt,
        legacy: Bool
    ) async {
        let broken = await Stream.Laws.violations(
            traits: .init(tellsCut: true, stall: Cardinal(capacity + 1), volume: 4096, read: Self.kind, write: Self.kind),
            milliseconds: 30_000
        ) { () throws(TLS.Error) in
            try Self.pair(capacity: Cardinal(capacity), legacy: legacy)
        }
        #expect(broken == [])
    }

    @Test(arguments: [false, true]) func `a stream that ends without close_notify is a cut`(legacy: Bool) async throws {
        let ends = Stream.Memory.pair()
        var reader = Reader(ends.first.reader, cipher: try Self.cipher(1, legacy: legacy), link: TLS.Link())
        try await ends.second.writer.finish()
        await #expect {
            _ = try await reader.octets()
        } throws: { error in
            guard case Failure.right(.cut) = error else { return false }
            return true
        }
    }

    @Test func `a read without free capacity takes nothing, and the next one gets the data`() async throws {
        var pair = try Self.pair()
        try await pair.first.writer.send([7])
        #expect(try await pair.second.reader.octets(atMost: 0) == [])
        #expect(try await pair.second.reader.octets() == [7])
    }

    @Test func `a requested key update is answered before the next data`() async throws {
        var pair = try Self.pair()
        let request = IETF.RFC.`9846`.Handshake.KeyUpdate(requestUpdate: .updateRequested).message.bytes
        for _ in 0..<2 {
            try await pair.first.writer.send(request)
            pair.first.writer.cipher = try pair.first.writer.cipher?.next()
        }
        try await pair.first.writer.send([1])
        #expect(try await pair.second.reader.octets() == [1])
        let secret = pair.second.writer.cipher?.secret
        let before = try #require(secret)
        try await pair.second.writer.send([2])
        #expect(try await pair.first.reader.octets() == [2])
        try await pair.second.writer.send([3])
        #expect(try await pair.first.reader.octets() == [3])
        let after = pair.second.writer.cipher?.secret
        #expect(try after == TLS.Cipher(secret: before).next().secret)
    }

    @Test func `a record that does not open ends both ways, and the other side learns why`() async throws {
        let pair = try Self.pair()
        var first = pair.first
        var second = pair.second
        first.writer.cipher = try Self.cipher(3)
        try await first.writer.send([1])
        await #expect {
            _ = try await second.reader.octets()
        } throws: { error in
            guard case Failure.right(.aborted(.badRecordMac)) = error else { return false }
            return true
        }
        await #expect {
            try await second.writer.send([2])
        } throws: { error in
            guard case Failure.right(.aborted(.badRecordMac)) = error else { return false }
            return true
        }
        await second.writer.close()
        await #expect {
            _ = try await first.reader.octets()
        } throws: { error in
            guard case Failure.right(.alert(.badRecordMac)) = error else { return false }
            return true
        }
    }
}

extension `TLS.Connection Tests` {
    static func refusal(of reader: inout Reader) async -> TLS.Error? {
        do throws(Failure) {
            _ = try await reader.octets()
            return nil
        } catch {
            return error.right
        }
    }

    static func update(_ mode: UInt8) throws -> [UInt8] {
        IETF.RFC.`9846`.Handshake.KeyUpdate(requestUpdate: .init(rawValue: mode)).message.bytes.map(\.underlying)
    }

    @Test(arguments: [(32, true), (33, false)]) func `a limited number of records may pass without data`(count: Int, isRead: Bool) async throws {
        var pair = try Self.pair()
        for _ in 0..<count {
            let sealed = try #require(try pair.first.writer.cipher?.seal([], type: .applicationData))
            try await pair.first.writer.below.write(sealed.span)
        }
        try await pair.first.writer.send([1])
        #expect(await Self.refusal(of: &pair.second.reader) == (isRead ? nil : .aborted(.unexpectedMessage)))
    }

    @Test func `a record that opens to nothing has no content type`() throws {
        var cipher = try Self.cipher(1)
        guard case .tls1_3(let iv, _) = cipher.form else { throw TLS.Error.aborted(.internalError) }
        let header = try IETF.RFC.`9846`.Record.Protection.additionalData(length: Cardinal(UInt(TLS.Cipher.tagLength)))
        let nonce = try IETF.RFC.`9846`.Record.Protection.nonce(writeIV: iv, sequenceNumber: 0)
        let box = try cipher.gcm.encrypt(
            [],
            initializationVector: TLS.Suite.octets(nonce),
            authenticating: TLS.Suite.octets(header)
        )
        #expect(throws: TLS.Error.aborted(.unexpectedMessage)) {
            _ = try cipher.open(TLS.Suite.bytes(box.tag), type: .applicationData)
        }
    }

    @Test func `a limited number of key updates may pass without data`() async throws {
        var pair = try Self.pair()
        for _ in 0..<33 {
            try await pair.first.writer.send(Self.update(0).map { Byte($0) })
            pair.first.writer.cipher = try pair.first.writer.cipher?.next()
        }
        #expect(await Self.refusal(of: &pair.second.reader) == .aborted(.unexpectedMessage))
    }

    @Test func `a key update that asks for something unknown is refused`() async throws {
        var pair = try Self.pair()
        try await pair.first.writer.send(Self.update(2).map { Byte($0) })
        #expect(await Self.refusal(of: &pair.second.reader) == .aborted(.illegalParameter))
    }

    @Test func `a server that cancels in TLS 1.3 can still send its data`() async throws {
        var pair = try Self.pair()
        try await pair.first.writer.send([1, 90].map { Byte($0 as UInt8) }, type: .alert)
        try await pair.first.writer.send([7])
        #expect(try await pair.second.reader.octets() == [7])
    }

    @Test func `a server that cancels in a TLS 1.3 handshake is read on until it closes`() async throws {
        var pair = try Self.pair()
        try await pair.first.writer.send([1, 90].map { Byte($0 as UInt8) }, type: .alert)
        try await pair.first.writer.send([1, 0].map { Byte($0 as UInt8) }, type: .alert)
        var refusal: TLS.Error?
        do throws(Failure) { _ = try await pair.second.reader.message() } catch { refusal = error.right }
        #expect(refusal == .alert(.closeNotify))
    }

    @Test func `a limited number of cancels may pass in a handshake`() async throws {
        var pair = try Self.pair()
        for _ in 0..<33 { try await pair.first.writer.send([1, 90].map { Byte($0 as UInt8) }, type: .alert) }
        var refusal: TLS.Error?
        do throws(Failure) { _ = try await pair.second.reader.message() } catch { refusal = error.right }
        #expect(refusal == .aborted(.unexpectedMessage))
    }

    @Test func `as many cancels as may pass in a handshake do`() async throws {
        var pair = try Self.pair()
        for _ in 0..<32 { try await pair.first.writer.send([1, 90].map { Byte($0 as UInt8) }, type: .alert) }
        try await pair.first.writer.send([20, 0, 0, 0].map { Byte($0 as UInt8) })
        #expect(try await pair.second.reader.message().type == .finished)
    }

    static let records = IETF.RFC.`9846`.Record.Limits.maxRecordsPerKeyAESGCM

    static func spend(_ sequence: UInt64, of pair: inout Stream.Laws.Pair<Reader, Writer>) {
        pair.first.writer.cipher?.sequence = sequence
        pair.second.reader.records.decoder.cipher?.sequence = sequence
    }

    @Test func `keys are updated before they reach their limit, without asking the peer to`() async throws {
        var pair = try Self.pair()
        Self.spend(Self.records - 3, of: &pair)
        let first = try #require(pair.first.writer.cipher?.secret)
        try await pair.first.writer.send([1])
        #expect(try await pair.second.reader.octets() == [1])
        #expect(pair.first.writer.cipher?.secret == first)
        try await pair.first.writer.send([2])
        #expect(try await pair.second.reader.octets() == [2])
        #expect(try pair.first.writer.cipher?.secret == TLS.Cipher(secret: first).next().secret)
        #expect(pair.first.writer.cipher?.sequence == 1)
        #expect(pair.first.writer.updates == 1)
        #expect(!pair.second.reader.link.takeUpdate())
    }

    @Test func `a TLS 1.2 connection has no key update at that limit`() async throws {
        var pair = try Self.pair(legacy: true)
        Self.spend(Self.records, of: &pair)
        try await pair.first.writer.send([1])
        #expect(try await pair.second.reader.octets() == [1])
        #expect(pair.first.writer.cipher?.sequence == Self.records + 1)
    }

    @Test func `after the last key update a request for one is ignored`() async throws {
        var pair = try Self.pair()
        pair.first.writer.updates = IETF.RFC.`9846`.Handshake.KeyUpdate.maxCount
        let secret = try #require(pair.first.writer.cipher?.secret)
        pair.first.writer.link.requestUpdate()
        try await pair.first.writer.send([1])
        #expect(pair.first.writer.cipher?.secret == secret)
        #expect(try await pair.second.reader.octets() == [1])
    }

    @Test func `after the last key update a connection ends at the limit of its keys`() async throws {
        var pair = try Self.pair()
        pair.first.writer.updates = IETF.RFC.`9846`.Handshake.KeyUpdate.maxCount
        Self.spend(Self.records - 2, of: &pair)
        await #expect {
            try await pair.first.writer.send([1])
        } throws: { error in
            guard case Failure.right(.aborted(.internalError)) = error else { return false }
            return true
        }
    }

    @Test func `a handshake message over 128 KiB is refused at its header`() async throws {
        var pair = try Self.pair()
        try await pair.first.writer.send([4, 2, 0, 1].map { Byte($0 as UInt8) })
        #expect(await Self.refusal(of: &pair.second.reader) == .aborted(.illegalParameter))
    }

    @Test func `a plain record over 16 KiB is refused`() async throws {
        let ends = Stream.Memory.pair(capacity: 65_536)
        var reader = Reader(ends.first.reader, cipher: nil, link: TLS.Link())
        var writer = ends.second.writer
        try await writer.send([22, 3, 3, 0x40, 0x01] + [UInt8](repeating: 0, count: 16_385))
        #expect(await Self.refusal(of: &reader) == .aborted(.recordOverflow))
    }

    @Test func `an empty handshake record is refused`() async throws {
        let ends = Stream.Memory.pair()
        var reader = Reader(ends.first.reader, cipher: nil, link: TLS.Link())
        var writer = ends.second.writer
        try await writer.send([22, 3, 3, 0, 0])
        var refusal: TLS.Error?
        do throws(Failure) { _ = try await reader.message() } catch { refusal = error.right }
        #expect(refusal == .aborted(.unexpectedMessage) || refusal == .aborted(.decodeError))
    }

    @Test func `a sealed record that opens to more than 16 KiB is refused`() async throws {
        let cipher = try Self.cipher(1)
        guard case .tls1_3(let iv, _) = cipher.form else { return }
        let inner = [UInt8](repeating: 0, count: 16_385) + [23]
        let header = try IETF.RFC.`9846`.Record.Protection.additionalData(length: Cardinal(UInt(inner.count + 16)))
        let nonce = try IETF.RFC.`9846`.Record.Protection.nonce(writeIV: iv, sequenceNumber: 0)
        let box = try cipher.gcm.encrypt(inner, initializationVector: TLS.Suite.octets(nonce), authenticating: TLS.Suite.octets(header))
        let ends = Stream.Memory.pair(capacity: 65_536)
        var reader = Reader(ends.first.reader, cipher: cipher, link: TLS.Link())
        var writer = ends.second.writer
        try await writer.send(TLS.Suite.octets(header) + box.ciphertext + box.tag)
        #expect(await Self.refusal(of: &reader) == .aborted(.recordOverflow))
    }

    @Test func `a limited number of change records may pass in a handshake`() async throws {
        let ends = Stream.Memory.pair()
        var reader = Reader(ends.first.reader, cipher: nil, link: TLS.Link())
        var writer = ends.second.writer
        for _ in 0..<33 { try await writer.send([20, 3, 3, 0, 1, 1]) }
        #expect(await Self.refusal(of: &reader) == .aborted(.unexpectedMessage))
    }
}
