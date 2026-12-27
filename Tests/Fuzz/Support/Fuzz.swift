public import Byte
internal import IETF_RFC_5246
internal import IETF_RFC_5280
internal import IETF_RFC_9846
internal import ISO_8824_1
internal import Stream
internal import Synchronization
internal import TLS
internal import _Concurrency

public enum Fuzz {
    public enum Target: Sendable {
        case records
        case serverHello
        case encryptedExtensions
        case certificateRequest
        case certificate
        case certificateVerify
        case serverKeyExchange
        case serverHelloDone
        case finished
        case newSessionTicket
        case keyUpdate
    }
}

extension Fuzz {
    struct Plan: Sendable {
        let target: Target
        let legacy: Bool
        let raw: Bool
        let piece: Int
        let input: [Byte]

        init(_ target: Target, _ bytes: [Byte]) {
            let flags = bytes.first.map(\.underlying) ?? 0
            let step = Int(flags >> 2)
            let versioned: Bool =
                switch target {
                case .records, .serverHello, .certificate, .certificateRequest, .finished: flags & 1 == 1
                case .serverKeyExchange, .serverHelloDone: true
                case .encryptedExtensions, .certificateVerify, .newSessionTicket, .keyUpdate: false
                }
            self.target = target
            self.legacy = versioned
            self.raw = target == .records && flags & 2 == 0
            self.piece = step == 0 ? Int.max : step
            self.input = Array(bytes.dropFirst())
        }

        func message(_ slot: Target, _ honest: [Byte]) -> [Byte] {
            slot == target ? input : honest
        }
    }
}

extension Fuzz {
    public static func run(_ target: Target, _ data: UnsafePointer<UInt8>?, _ size: Int) -> CInt {
        var bytes: [Byte] = []
        if let data = unsafe data {
            bytes = unsafe UnsafeBufferPointer(start: data, count: size).map { Byte($0) }
        }
        let plan = Plan(target, bytes)
        let completion = Completion()
        _ = Task.immediate {
            await connect(plan)
            completion.done.store(true, ordering: .relaxed)
        }
        precondition(completion.done.load(ordering: .relaxed), "the client waits on something the server never sends")
        return 0
    }

    static func connect(_ plan: Plan) async {
        let peer = Peer(plan)
        let client = TLS.Client(
            verification: .trusted(TLS.Trust(certificates: [Fixture.certificate(Fixture.root)])),
            identity: plan.target == .certificateRequest ? Fixture.identity() : nil,
            random: Fuzz.Counter(),
            time: { Fixture.time() }
        )
        let connection: TLS.Connection<Fuzz.Reader, Fuzz.Writer>
        do throws(TLS.Failure<Never>) {
            connection = try await client.connect(
                Stream.Duplex(reader: Fuzz.Reader(peer: peer), writer: Fuzz.Writer(peer: peer)),
                to: Fixture.reference()
            )
        } catch {
            return
        }
        check(plan, honest: peer.honest)
        var stream = connection.stream
        do throws(TLS.Failure<Never>) {
            try await stream.writer.write([Byte(bitPattern: 1)].span)
            var reads = 0
            while reads < 4096, try await drain(&stream.reader) {
                reads += 1
                try await stream.writer.write([Byte(bitPattern: 1)].span)
            }
        } catch {}
        await stream.writer.close()
        await stream.reader.close()
    }

    static func drain(_ reader: inout TLS.Reader<Fuzz.Reader>) async throws(TLS.Failure<Never>) -> Bool {
        let buffer = UnsafeMutableBufferPointer<Byte>.allocate(capacity: 4096)
        defer { unsafe buffer.deallocate() }
        var output = unsafe OutputSpan(buffer: buffer, initializedCount: 0)
        do throws(TLS.Failure<Never>) {
            let end: Void? = try await reader.read(into: &output)
            _ = unsafe output.finalize(for: buffer)
            return end == nil
        } catch {
            _ = unsafe output.finalize(for: buffer)
            throw error
        }
    }

    static func check(_ plan: Plan, honest: [Byte]) {
        switch plan.target {
        case .finished:
            precondition(plan.input.starts(with: honest), "a Finished the server did not compute is accepted")

        case .certificateVerify:
            precondition(
                plan.input.count > 5 && plan.input[4].underlying == 0x04 && plan.input[5].underlying == 0x03,
                "a signature scheme that the P-256 key cannot sign is accepted"
            )

        case .certificate:
            precondition(leaf(plan) == Fixture.leafSigned, "a certificate the root did not issue is accepted")

        case .serverKeyExchange:
            precondition(
                plan.input.count >= 40 && Array(plan.input[4..<40]) == Peer.parameters,
                "key exchange parameters the server did not sign are accepted"
            )

        case .records, .serverHello, .encryptedExtensions, .certificateRequest, .serverHelloDone, .newSessionTicket, .keyUpdate:
            return
        }
    }

    static func leaf(_ plan: Plan) -> [UInt8]? {
        guard plan.input.count > 4 else { return nil }
        let length = Int(plan.input[1].underlying) << 16 | Int(plan.input[2].underlying) << 8 | Int(plan.input[3].underlying)
        let body = Array(plan.input.dropFirst(4).prefix(length))
        let data: [Byte]?
        do {
            if plan.legacy {
                data = try IETF.RFC.`5246`.Handshake.Certificate(binary: body).certificates.first
            } else {
                data = try IETF.RFC.`9846`.Handshake.Certificate(binary: body).certificateList.first?.certificateData
            }
        } catch {
            return nil
        }
        guard let data else { return nil }
        do throws(ISO.`8824`.`1`.Error) {
            return try IETF.RFC.`5280`.Certificate(derEncoded: data.map(\.underlying)).tbsCertificateBytes
        } catch {
            return nil
        }
    }
}
