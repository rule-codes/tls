#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import Byte
    import Foundation
    import TLS
    import Testing

    extension Allocations {
        @Test(.timeLimit(.minutes(1)))
        func `TLS.Trust.init(anchors:distrusted:pins:policy:revocation:) keeps the array it is given`() throws {
            let anchors = try Replay.trust().anchors
            Self.record("TLS.Trust.init(anchors:distrusted:pins:policy:revocation:)", expected: 0) {
                Benchmark.consume(TLS.Trust(anchors: anchors))
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Trust.init(anchors:public:distrusted:pins:policy:revocation:) keeps the arrays it is given`() throws {
            let anchors = try Replay.trust().anchors
            Self.record("TLS.Trust.init(anchors:public:distrusted:pins:policy:revocation:)", expected: 0) {
                Benchmark.consume(TLS.Trust(anchors: anchors, public: anchors))
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Trust gives its own anchors where none is public`() throws {
            let trust = try Replay.trust()
            Self.record("TLS.Trust.anchors under which a wildcard over one label counts", expected: 0) {
                Benchmark.consume(trust.`anchors under which a wildcard over one label counts`)
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Trust.init(certificates:) keeps an anchor of each certificate`() throws {
            let certificates = try Replay.chain()
            // CEILING: the array of anchors, and the DER parser for the critical extensions of each certificate and for the limits an anchor keeps from them.
            Self.record("TLS.Trust.init(certificates:)", expected: 12) {
                Benchmark.consume(TLS.Trust(certificates: certificates))
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Trust.init(pem:) parses each certificate of a PEM text`() {
            let pem = Array((Fixture.root + "\n" + Fixture.intermediate).utf8)
            // CEILING: the PEM and DER parsers read two certificates into the anchors the trust keeps.
            Self.record("TLS.Trust.init(pem:)", expected: 2441) {
                do { Benchmark.consume(try TLS.Trust(pem: pem)) } catch {}
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Trust.platform(store:) reads and parses the bundle of a store`() throws {
            let directory = NSTemporaryDirectory() + "tls-allocations-\(UInt64.random(in: 0...UInt64.max))"
            try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(atPath: directory) }
            try (Fixture.root + "\n" + Fixture.intermediate).write(toFile: "\(directory)/bundle.crt", atomically: true, encoding: .utf8)
            let store = TLS.Trust.Store(bundles: ["\(directory)/bundle.crt"])
            // CEILING: reading the file, and the PEM and DER parsers, for two certificates.
            Self.record("TLS.Trust.platform(store:)", expected: 1254) {
                do { Benchmark.consume(try TLS.Trust.platform(store: store)) } catch {}
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Trust.validate(_:for:at:) builds and checks the path of a chain`() throws {
            let trust = try Replay.trust()
            let chain = try Replay.chain()
            let reference = try Replay.reference()
            let time = try #require(Replay.time())
            // CEILING: the search for a path, and the DER parser for the extensions, keys and signatures of two certificates.
            Self.record("TLS.Trust.validate(_:for:at:)", expected: 95) {
                do { try trust.validate(chain, for: reference, at: time) } catch {}
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Client.Identity.init(chain:key:) parses a PEM chain and key`() {
            let chain = Array(Fixture.clientCertificate.utf8)
            let key = Array(Fixture.clientKey.utf8)
            // CEILING: the PEM and DER parsers read the leaf and the key; the identity keeps the chain.
            Self.record("TLS.Client.Identity.init(chain:key:)", expected: 1901) {
                do { Benchmark.consume(try TLS.Client.Identity(chain: chain, key: key)) } catch {}
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Client.Identity.init(certificates:key:) checks the key against the leaf`() throws {
            let identity = try TLS.Client.Identity(chain: Array(Fixture.clientCertificate.utf8), key: Array(Fixture.clientKey.utf8))
            let certificates = identity.certificates
            let key = identity.key
            // CEILING: the DER parser reads the leaf to find its public key.
            Self.record("TLS.Client.Identity.init(certificates:key:)", expected: 44) {
                do { Benchmark.consume(try TLS.Client.Identity(certificates: certificates, key: key)) } catch {}
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Client.init(verification:protocols:identity:random:time:) keeps its generator inline`() {
            Self.record("TLS.Client.init(verification:protocols:identity:random:time:)", expected: 0) {
                Benchmark.consume(TLS.Client(verification: .unverified, random: Replay.Counter(), time: { nil }))
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Client.connect(_:to:) runs a TLS 1.3 handshake`() async throws {
            let client = try Replay.client()
            let reference = try Replay.reference()
            // CEILING: the handshake's messages, keys, transcript and the server's chain.
            await Self.record("TLS.Client.connect(_:to:)", expected: 562) {
                do { Benchmark.consume(try await client.connect(Replay.duplex(), to: reference).negotiated) } catch {}
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Reader.read(into:) opens the server's reply`() async throws {
            let pool = try await Replay.Pool()
            let buffer = UnsafeMutableBufferPointer<Byte>.allocate(capacity: 64)
            defer { unsafe buffer.deallocate() }
            // CEILING: the reader decrypts the session tickets and the reply into the records it reads.
            await Self.record("TLS.Reader.read(into:)", expected: 44) {
                var stream = pool.stream()
                var output = unsafe OutputSpan(buffer: buffer, initializedCount: 0)
                do { Benchmark.consume(try await stream.reader.read(into: &output)) } catch {}
                _ = unsafe output.finalize(for: buffer)
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Reader.close() closes the stream below`() async throws {
            let pool = try await Replay.Pool()
            // CEILING: the reader takes its stream below back from the record decoder to close it.
            await Self.record("TLS.Reader.close()", expected: 3) {
                let stream = pool.stream()
                await stream.reader.close()
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Writer.write(_:) seals one record`() async throws {
            let pool = try await Replay.Pool()
            let bytes = Array("hello\n".utf8).map { Byte($0) }
            // CEILING: the sealed record.
            await Self.record("TLS.Writer.write(_:)", expected: 16) {
                var stream = pool.stream()
                do { try await stream.writer.write(bytes.span) } catch {}
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Writer.finish(_:_:) seals the last record and close_notify`() async throws {
            let pool = try await Replay.Pool()
            let bytes = Array("hello\n".utf8).map { Byte($0) }
            // CEILING: the sealed records.
            await Self.record("TLS.Writer.finish(_:_:)", expected: 33) {
                let stream = pool.stream()
                do { try await stream.writer.finish(bytes.span, ()) } catch {}
            }
        }

        @Test(.timeLimit(.minutes(1)))
        func `TLS.Writer.close() closes the stream below`() async throws {
            let pool = try await Replay.Pool()
            // CEILING: the writer reads the fault its link holds before it closes the stream below.
            await Self.record("TLS.Writer.close()", expected: 5) {
                let stream = pool.stream()
                await stream.writer.close()
            }
        }
    }
#endif
