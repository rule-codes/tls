import IETF_RFC_1123
import IETF_RFC_9525
import IETF_RFC_9846
import Standard_Library_Extensions_Test_Support
import Stream
import Stream_Test_Support
import Testing

@testable import TLS

@Suite(.hang) struct `TLS.Writer Tests` {
    typealias Base = `TLS.Connection Tests`
    typealias Failure = TLS.Failure<Stream.Memory.Failure>

    static func octets(_ count: Int) -> [Byte] { (0..<count).map { Byte(UInt8(truncatingIfNeeded: $0 &* 31)) } }

    @Test(arguments: [
        (0, [24]), (1, [47]), (16_384, [16_430]), (16_385, [16_406, 47]), (32_769, [16_406, 16_406, 47]),
    ]) func `the last piece of the data goes out in one write with the end`(count: Int, writes: [Int]) async throws {
        let ends = Stream.Memory.pair(capacity: 65_536)
        let ledger = TLS.Fixture.Ledger()
        let below = TLS.Fixture.Ledger.Writer(base: ends.first.writer, ledger: ledger)
        let writer = TLS.Writer(below, cipher: try Base.cipher(1), link: TLS.Link())
        var reader = Base.Reader(ends.second.reader, cipher: try Base.cipher(1), link: TLS.Link())
        let content = Self.octets(count)
        try await writer.finish(content.span, ())
        var read: [UInt8] = []
        while let octets = try await reader.octets() { read += octets }
        #expect(read == content.map(\.underlying))
        #expect(ledger.writes == writes)
    }

    @Test func `data longer than a record goes out a record at a time`() async throws {
        let ends = Stream.Memory.pair(capacity: 65_536)
        let ledger = TLS.Fixture.Ledger()
        let below = TLS.Fixture.Ledger.Writer(base: ends.first.writer, ledger: ledger)
        var writer = TLS.Writer(below, cipher: try Base.cipher(1), link: TLS.Link())
        var reader = Base.Reader(ends.second.reader, cipher: try Base.cipher(1), link: TLS.Link())
        let content = Self.octets(40_000)
        try await writer.write(content.span)
        try await writer.finish()
        var read: [UInt8] = []
        while let octets = try await reader.octets() { read += octets }
        #expect(read == content.map(\.underlying))
        #expect(ledger.writes == [16_406, 16_406, 7254, 24])
    }

    @Test func `a connection that ends at the limit of its keys tells the other side`() async throws {
        let pair = try Base.pair()
        var writer = pair.first.writer
        var reader = pair.second.reader
        writer.updates = IETF.RFC.`9846`.Handshake.KeyUpdate.maxCount
        writer.cipher?.sequence = Base.records - 2
        reader.records.decoder.cipher?.sequence = Base.records - 2
        await #expect(throws: Failure.self) { try await writer.send([1]) }
        await writer.close()
        #expect(await Base.refusal(of: &reader) == .alert(.internalError))
    }

    @Test func `a handshake that fails, and a reader that is closed, close the stream below`() async throws {
        let refusing = Stream.Memory.pair()
        var server = refusing.second.writer
        try await server.send([21, 3, 3, 0, 2, 2, 40])
        let ledger = TLS.Fixture.Ledger()
        let below = Stream.Duplex(reader: TLS.Fixture.Ledger.Reader(base: refusing.first.reader, ledger: ledger), writer: refusing.first.writer)
        let client = TLS.Client(verification: .unverified, random: TLS.Fixture.Counter(), time: { nil })
        let reference = IETF.RFC.`9525`.Reference.dns(try IETF.RFC.`1123`.Domain("server.test"))
        var refusal: TLS.Error?
        do throws(Failure) {
            let connection = try await client.connect(below, to: reference)
            await connection.stream.close()
        } catch {
            refusal = error.right
        }
        #expect(refusal == .alert(.handshakeFailure))
        #expect(ledger.closed == 1)
    }

    static func isCut(_ failure: Failure?, below: Bool) -> Bool {
        switch failure {
        case .left(.cut): below
        case .right(.cut): !below
        default: false
        }
    }

    @Test func `after a write that failed below nothing more is written, and the stream below is closed`() async throws {
        let ledger = TLS.Fixture.Ledger()
        var writer = TLS.Writer(TLS.Fixture.Ledger.Broken(ledger: ledger), cipher: try Base.cipher(1), link: TLS.Link())
        var failures: [Failure] = []
        for _ in 0..<2 {
            do throws(Failure) { try await writer.send([1]) } catch { failures.append(error) }
        }
        #expect(Self.isCut(failures.first, below: true))
        #expect(Self.isCut(failures.last, below: false))
        await writer.close()
        #expect(ledger.closed == 1)
        #expect(ledger.writes == [])
    }

    @Test func `an end that fails below gives the failure below`() async throws {
        let ledger = TLS.Fixture.Ledger()
        let writer = TLS.Writer(TLS.Fixture.Ledger.Broken(ledger: ledger), cipher: try Base.cipher(1), link: TLS.Link())
        var failure: Failure?
        do throws(Failure) { try await writer.finish([Byte(1 as UInt8)].span, ()) } catch { failure = error }
        #expect(Self.isCut(failure, below: true))
        #expect(ledger.writes == [47])
    }

    @Test func `an end after a fault gives the fault, and tells the other side`() async throws {
        let ledger = TLS.Fixture.Ledger()
        let link = TLS.Link()
        link.fail(.aborted(.decodeError))
        let writer = TLS.Writer(TLS.Fixture.Ledger.Broken(ledger: ledger), cipher: try Base.cipher(1), link: link)
        var failure: Failure?
        do throws(Failure) { try await writer.finish([Byte(1 as UInt8)].span, ()) } catch { failure = error }
        #expect(failure?.right == .aborted(.decodeError))
        #expect(ledger.writes == [24])
    }

    @Test func `where the alert cannot be sealed the stream below is closed without it`() async throws {
        let ledger = TLS.Fixture.Ledger()
        let link = TLS.Link()
        link.fail(.aborted(.decodeError))
        let cipher = try TLS.Cipher(key: [Byte](repeating: Byte(1 as UInt8), count: 16), salt: [])
        await TLS.Writer(TLS.Fixture.Ledger.Broken(ledger: ledger), cipher: cipher, link: link).close()
        #expect(ledger.closed == 1)
        #expect(ledger.writes == [])
    }
}
