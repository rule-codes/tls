import IETF_RFC_5246
import IETF_RFC_9846
import NIST_SP_800_38D
import Standard_Library_Extensions_Test_Support
import Stream
import Stream_Test_Support
import Testing

@testable import TLS

extension `TLS.Connection Tests` {
    @Suite(.hang) struct Refusals {}
}

extension `TLS.Connection Tests`.Refusals {
    typealias Base = `TLS.Connection Tests`

    static func bytes(_ octets: [UInt8]) -> [Byte] { octets.map { Byte($0) } }

    static func message(of reader: inout Base.Reader) async -> TLS.Error? {
        do throws(Base.Failure) { _ = try await reader.message() } catch { return error.right }
        return nil
    }

    static func data(
        after octets: [UInt8],
        of type: IETF.RFC.`9846`.ContentType,
        legacy: Bool = false
    ) async throws -> TLS.Error? {
        var pair = try Base.pair(legacy: legacy)
        try await pair.first.writer.send(bytes(octets), type: type)
        try await pair.first.writer.send(bytes([7]), type: .applicationData)
        return await Base.refusal(of: &pair.second.reader)
    }

    static func length(of bytes: [Byte], by decoder: inout TLS.Record.Decoder) throws(TLS.Error) -> Int? {
        guard case .message(let record, _) = try decoder.decode(bytes.span) else { return nil }
        return record.content.count
    }

    static func change(after records: [[UInt8]], pending: [UInt8] = []) async throws -> TLS.Error? {
        let ends = Stream.Memory.pair()
        var reader = Base.Reader(ends.first.reader, cipher: nil, link: TLS.Link())
        var writer = ends.second.writer
        reader.messages.append(bytes(pending))
        reader.records.decoder.skipsChange = false
        for record in records { try await writer.send(record) }
        let cipher = try Base.cipher(1)
        do throws(Base.Failure) { try await reader.change(to: cipher) } catch { return error.right }
        return nil
    }
}

extension `TLS.Connection Tests`.Refusals {
    @Test func `a handshake takes only handshake messages, of at most 128 KiB`() async throws {
        for (type, octets, refusal) in [
            (IETF.RFC.`9846`.ContentType.applicationData, [7] as [UInt8], TLS.Error.aborted(.unexpectedMessage)),
            (.handshake, [4, 2, 0, 1], .aborted(.illegalParameter)),
            (.alert, [2, 40], .alert(.handshakeFailure)),
            (.alert, [2], .aborted(.decodeError)),
        ] {
            var pair = try Base.pair()
            try await pair.first.writer.send(Self.bytes(octets), type: type)
            #expect(await Self.message(of: &pair.second.reader) == refusal)
            #expect(await Self.message(of: &pair.second.reader) == refusal)
        }
    }

    @Test func `a message of 128 KiB in many records is read`() async throws {
        var pair = try Base.pair(capacity: 1_048_576)
        let message = try IETF.RFC.`9846`.Handshake.Message(type: .certificate, body: [Byte](repeating: Byte(5 as UInt8), count: 131_072))
        try await pair.first.writer.send(message.bytes)
        #expect(try await pair.second.reader.message() == message)
    }

    @Test func `a change of keys comes alone, whole and between messages`() async throws {
        #expect(try await Self.change(after: [[20, 3, 3, 0, 1, 1]]) == nil)
        #expect(try await Self.change(after: [[20, 3, 3, 0, 1, 1]], pending: [20]) == .aborted(.unexpectedMessage))
        #expect(try await Self.change(after: [[20, 3, 3, 0, 1, 2]]) == .aborted(.decodeError))
        #expect(try await Self.change(after: [[21, 3, 3, 0, 2, 2, 40]]) == .alert(.handshakeFailure))
        #expect(try await Self.change(after: [[22, 3, 3, 0, 1, 1]]) == .aborted(.unexpectedMessage))
    }

    @Test(
        arguments: [
            ([4, 0, 0, 0], .handshake, nil),
            ([4, 0, 0], .handshake, .aborted(.unexpectedMessage)),
            ([1, 0, 0, 0], .handshake, .aborted(.unexpectedMessage)),
            ([24], .init(rawValue: 24), .aborted(.unexpectedMessage)),
            ([24, 0, 0, 0], .handshake, .aborted(.decodeError)),
            ([24, 0, 0, 1, 0, 4], .handshake, .aborted(.unexpectedMessage)),
            ([2, 80], .alert, .alert(.internalError)),
        ] as [([UInt8], IETF.RFC.`9846`.ContentType, TLS.Error?)]
    )
    func `after the handshake only data, tickets, key updates and alerts are taken`(
        octets: [UInt8],
        type: IETF.RFC.`9846`.ContentType,
        refusal: TLS.Error?
    ) async throws {
        #expect(try await Self.data(after: octets, of: type) == refusal)
    }

    @Test(
        arguments: [
            ([11, 0, 0, 0], .handshake, .aborted(.unexpectedMessage)),
            ([0, 0, 0, 0], .handshake, .aborted(IETF.RFC.`5246`.Alert.noRenegotiation)),
            ([1, 90], .alert, .alert(.userCanceled)),
        ] as [([UInt8], IETF.RFC.`9846`.ContentType, TLS.Error)]
    )
    func `after a TLS 1.2 handshake only data and the end are taken`(
        octets: [UInt8],
        type: IETF.RFC.`9846`.ContentType,
        refusal: TLS.Error
    ) async throws {
        #expect(try await Self.data(after: octets, of: type, legacy: true) == refusal)
    }

    @Test func `a record is read at its largest length, whole, and refused one octet longer`() async throws {
        let ends = Stream.Memory.pair(capacity: 65_536)
        var decoder = TLS.Record.Decoder(cipher: nil, finished: true)
        let longest = Self.bytes([23, 3, 3, 0x40, 0]) + [Byte](repeating: Byte(1 as UInt8), count: 16_384)
        for count in [0, 4, 5, 16_388] {
            #expect(try Self.length(of: Array(longest[..<count]), by: &decoder) == nil)
        }
        #expect(try Self.length(of: longest, by: &decoder) == 16_384)
        var reader = Base.Reader(ends.first.reader, cipher: nil, link: TLS.Link())
        var writer = ends.second.writer
        try await writer.send([23, 3, 3, 0x41, 1])
        #expect(await Base.refusal(of: &reader) == .aborted(.recordOverflow))
        #expect(throws: TLS.Error.aborted(.unexpectedMessage)) {
            var decoder = TLS.Record.Decoder(cipher: nil, finished: false)
            _ = try Self.length(of: Self.bytes([20, 3, 3, 0, 1, 2]), by: &decoder)
        }
        #expect(throws: TLS.Error.aborted(.badRecordMac)) {
            var decoder = TLS.Record.Decoder(cipher: try Base.cipher(1), finished: true)
            _ = try Self.length(of: Self.bytes([23, 3, 3, 0x41, 0]) + [Byte](repeating: Byte(1 as UInt8), count: 16_640), by: &decoder)
        }
    }
}

@Suite struct `TLS.Cipher Tests` {
    typealias Base = `TLS.Connection Tests`

    static func bytes(_ count: Int, _ octet: UInt8 = 0) -> [Byte] { [Byte](repeating: Byte(octet), count: count) }

    static func sealed(_ inner: [UInt8], by cipher: TLS.Cipher) throws -> [Byte] {
        guard case .tls1_3(let iv, _) = cipher.form else { return [] }
        let header = try IETF.RFC.`9846`.Record.Protection.additionalData(length: Cardinal(UInt(inner.count + 16)))
        let nonce = try IETF.RFC.`9846`.Record.Protection.nonce(writeIV: iv, sequenceNumber: 0)
        let box = try cipher.gcm.encrypt(inner, initializationVector: TLS.Suite.octets(nonce), authenticating: TLS.Suite.octets(header))
        return TLS.Suite.bytes(box.ciphertext + box.tag)
    }

    @Test(arguments: [false, true]) func `content of every length up to 16 KiB comes back, and one octet more is refused`(legacy: Bool) throws {
        var writer = try Base.cipher(1, legacy: legacy)
        var reader = try Base.cipher(1, legacy: legacy)
        for count in [0, 1, 16_383, 16_384] {
            let record = try writer.seal(Self.bytes(count, 7), type: .applicationData)
            #expect(record.count == 5 + count + (legacy ? 24 : 17))
            #expect(Int(record[3].underlying) << 8 | Int(record[4].underlying) == record.count - 5)
            let opened = try reader.open(Array(record.dropFirst(5)), type: .applicationData)
            #expect(opened.content == Self.bytes(count, 7))
            #expect(opened.type == .applicationData)
        }
        #expect(writer.sequence == 4)
        #expect(reader.sequence == 4)
    }

    @Test func `content that no record holds is an internal error`() throws {
        var cipher = try Base.cipher(1)
        #expect(throws: TLS.Error.aborted(.internalError)) { try cipher.seal(Self.bytes(16_641), type: .applicationData) }
        #expect(cipher.sequence == 0)
    }

    @Test func `a TLS 1.2 key or salt of another length is an internal error`() throws {
        #expect(throws: TLS.Error.aborted(.internalError)) { try TLS.Cipher(key: Self.bytes(3), salt: Self.bytes(4)) }
        var cipher = try TLS.Cipher(key: Self.bytes(16), salt: Self.bytes(3))
        #expect(throws: TLS.Error.aborted(.internalError)) { try cipher.seal([], type: .applicationData) }
    }

    @Test func `TLS 1.2 keys have no secret and no next keys`() throws {
        let cipher = try Base.cipher(1, legacy: true)
        #expect(cipher.secret == nil)
        #expect(throws: TLS.Error.aborted(.unexpectedMessage)) { try cipher.next() }
    }

    @Test func `a sealed TLS 1.3 record of another type, shorter than a tag or of padding alone is refused`() throws {
        var cipher = try Base.cipher(1)
        #expect(throws: TLS.Error.aborted(.unexpectedMessage)) { try cipher.open(Self.bytes(17), type: .handshake) }
        #expect(throws: TLS.Error.aborted(.decodeError)) { try cipher.open(Self.bytes(15), type: .applicationData) }
        #expect(throws: TLS.Error.aborted(.badRecordMac)) { try cipher.open(Self.bytes(16), type: .applicationData) }
        let padding = try Self.sealed([0, 0, 0], by: cipher)
        #expect(throws: TLS.Error.aborted(.unexpectedMessage)) { try cipher.open(padding, type: .applicationData) }
    }

    @Test func `a sealed TLS 1.2 record is as long as its nonce and tag, and no longer than 16 KiB of content`() throws {
        var cipher = try Base.cipher(1, legacy: true)
        #expect(throws: TLS.Error.aborted(.decodeError)) { try cipher.open(Self.bytes(23), type: .applicationData) }
        #expect(throws: TLS.Error.aborted(.badRecordMac)) { try cipher.open(Self.bytes(24), type: .applicationData) }
        #expect(throws: TLS.Error.aborted(.badRecordMac)) { try cipher.open(Self.bytes(16_384 + 24), type: .applicationData) }
        #expect(throws: TLS.Error.aborted(.recordOverflow)) { try cipher.open(Self.bytes(16_384 + 25), type: .applicationData) }
        #expect(cipher.sequence == 0)
    }
}
