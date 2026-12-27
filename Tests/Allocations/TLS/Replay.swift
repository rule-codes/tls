#if (os(macOS) || os(Linux)) && !DEBUG
    import Byte
    import IETF_RFC_7468
    import ISO_8824_1
    import ISO_8825_1
    import Random
    import TLS

    enum Replay {
        struct Cut: Swift.Error {}

        struct Reader: Stream.Reader {
            let octets: [Byte]
            var position = 0

            mutating func read(into output: inout OutputSpan<Byte>) async throws(Cut) -> Void? {
                guard position < octets.count else { return () }
                while !output.isFull, position < octets.count {
                    output.append(octets[position])
                    position += 1
                }
                return nil
            }

            consuming func close() async {}
        }

        struct Writer: Stream.Writer {
            mutating func write(_ bytes: Span<Byte>) async throws(Cut) {}

            consuming func finish(_ bytes: Span<Byte>, _ end: Void) async throws(Cut) {}

            consuming func close() async {}
        }

        struct Counter: Random.Generator {
            var next: UInt8 = 0

            mutating func fill(_ bytes: inout MutableRawSpan) throws(Random.Error) {
                for index in 0..<bytes.byteCount {
                    bytes.storeBytes(of: next, toByteOffset: index, as: UInt8.self)
                    next &+= 1
                }
            }
        }

        final class Slot {
            var connection: TLS.Connection<Reader, Writer>?

            init(_ connection: consuming TLS.Connection<Reader, Writer>) { self.connection = consume connection }
        }

        final class Pool {
            static let runs = 32

            var slots: [Slot] = []

            init() async throws {
                let client = try Replay.client()
                let reference = try Replay.reference()
                slots.reserveCapacity(Self.runs)
                for _ in 0..<Self.runs { slots.append(Slot(try await client.connect(Replay.duplex(), to: reference))) }
            }

            func stream() -> Stream.Duplex<TLS.Reader<Reader>, TLS.Writer<Writer>> {
                guard let connection = slots.popLast()?.connection.take() else { preconditionFailure("a pool serves 32 runs") }
                return connection.stream
            }
        }

        static func reference() throws -> IETF.RFC.`9525`.Reference {
            .dns(try IETF.RFC.`1123`.Domain("server.test"))
        }

        static func duplex() -> Stream.Duplex<Reader, Writer> {
            Stream.Duplex(reader: Reader(octets: Fixture.server), writer: Writer())
        }

        static func certificate(_ pem: Swift.String) throws -> IETF.RFC.`5280`.Certificate {
            try IETF.RFC.`5280`.Certificate(derEncoded: IETF.RFC.`7468`.Message(ascii: pem).contents)
        }

        static func chain() throws -> [IETF.RFC.`5280`.Certificate] {
            [try certificate(Fixture.leaf), try certificate(Fixture.intermediate)]
        }

        static func trust() throws -> TLS.Trust {
            TLS.Trust(certificates: [try certificate(Fixture.root)])
        }

        static func time() -> IETF.RFC.`5280`.Time? {
            do {
                return try IETF.RFC.`5280`.Time(
                    ISO.`8824`.`1`.GeneralizedTime(year: 2027, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
                )
            } catch {
                return nil
            }
        }

        static func client() throws -> TLS.Client {
            TLS.Client(verification: .trusted(try trust()), random: Counter(), time: { Replay.time() })
        }
    }
#endif
