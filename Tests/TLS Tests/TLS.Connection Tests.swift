import IETF_RFC_8446
import Stream
import Stream_Test_Support
import Testing

@testable import TLS

@Suite(.timeLimit(.minutes(1))) struct `TLS.Connection Tests` {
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

    @Test func `a requested key update is answered before the next data`() async throws {
        var pair = try Self.pair()
        let request = IETF.RFC.`8446`.Handshake.KeyUpdate(requestUpdate: .updateRequested).message.bytes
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
