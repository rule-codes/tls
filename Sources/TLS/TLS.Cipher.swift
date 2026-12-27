internal import CPU
internal import Cardinal
internal import IETF_RFC_5288
internal import IETF_RFC_9846
internal import NIST_FIPS_197
internal import NIST_SP_800_38D

extension TLS {
    struct Cipher: Sendable {
        let gcm: NIST.SP.`800`.`38D`.GCM
        let form: Form
        var sequence: UInt64 = 0

        init(secret: [Byte]) throws(TLS.Error) {
            do {
                var key = try IETF.RFC.`9846`.KeySchedule.writeKey(TLS.Suite.witness, secret: secret, keyLength: TLS.Suite.keyLength)
                var octets = TLS.Suite.octets(key)
                defer {
                    CPU.Secret.wipe(&key)
                    CPU.Secret.wipe(&octets)
                }
                let iv = try IETF.RFC.`9846`.KeySchedule.writeIV(TLS.Suite.witness, secret: secret, ivLength: TLS.Suite.ivLength)
                self.gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(octets))
                self.form = .tls1_3(iv: iv, secret: CPU.Secret.Buffer(copying: secret))
            } catch {
                throw .aborted(.internalError)
            }
        }

        init(key: [Byte], salt: [Byte]) throws(TLS.Error) {
            do {
                var octets = TLS.Suite.octets(key)
                defer { CPU.Secret.wipe(&octets) }
                self.gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(octets))
                self.form = .tls1_2(salt: salt)
            } catch {
                throw .aborted(.internalError)
            }
        }
    }
}

extension TLS.Cipher {

    var secret: [Byte]? {
        guard case .tls1_3(_, let secret) = form else { return nil }
        return secret.elements
    }

    func next() throws(TLS.Error) -> Self {
        guard var current = secret else { throw .aborted(.unexpectedMessage) }
        var next: [Byte] = []
        defer {
            CPU.Secret.wipe(&current)
            CPU.Secret.wipe(&next)
        }
        do throws(IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error) {
            next = try IETF.RFC.`9846`.KeySchedule.nextApplicationTrafficSecret(TLS.Suite.witness, secret: current)
        } catch {
            throw .aborted(.internalError)
        }
        return try Self(secret: next)
    }

    mutating func seal(_ content: [Byte], type: IETF.RFC.`9846`.ContentType) throws(TLS.Error) -> [Byte] {
        let sealed: [Byte]
        switch form {
        case .tls1_3(let iv, _):
            do {
                let inner = try IETF.RFC.`9846`.Record.InnerPlaintext(content: content, type: type).bytes
                let header = try IETF.RFC.`9846`.Record.Protection.additionalData(length: Cardinal(UInt(inner.count + TLS.Suite.tagLength)))
                let nonce = try IETF.RFC.`9846`.Record.Protection.nonce(writeIV: iv, sequenceNumber: sequence)
                let box = try gcm.encrypt(
                    TLS.Suite.octets(inner),
                    initializationVector: TLS.Suite.octets(nonce),
                    authenticating: TLS.Suite.octets(header)
                )
                sealed = header + TLS.Suite.bytes(box.ciphertext + box.tag)
            } catch {
                throw .aborted(.internalError)
            }

        case .tls1_2(let salt):
            do {
                let nonce = try IETF.RFC.`5288`.Nonce(salt: salt, sequenceNumber: sequence)
                let box = try gcm.encrypt(
                    TLS.Suite.octets(content),
                    initializationVector: TLS.Suite.octets(nonce.bytes),
                    authenticating: TLS.Suite.octets(try Self.additionalData(sequence, type: type, length: content.count))
                )
                let fragment = nonce.explicit + TLS.Suite.bytes(box.ciphertext + box.tag)
                sealed = try Self.header(type, length: fragment.count) + fragment
            } catch {
                throw .aborted(.internalError)
            }
        }
        sequence += 1
        return sealed
    }

    mutating func open(_ fragment: [Byte], type: IETF.RFC.`9846`.ContentType) throws(TLS.Error) -> TLS.Record {
        switch form {
        case .tls1_3(let iv, _):
            guard type == .applicationData else { throw .aborted(.unexpectedMessage) }
            guard fragment.count >= TLS.Suite.tagLength else { throw .aborted(.decodeError) }
            let plaintext: [UInt8]
            do {
                let header = try IETF.RFC.`9846`.Record.Protection.additionalData(length: Cardinal(UInt(fragment.count)))
                let nonce = try IETF.RFC.`9846`.Record.Protection.nonce(writeIV: iv, sequenceNumber: sequence)
                plaintext = try decrypt(TLS.Suite.octets(fragment), nonce: TLS.Suite.octets(nonce), header: TLS.Suite.octets(header))
            } catch {
                throw .aborted(.badRecordMac)
            }
            sequence += 1
            do throws(IETF.RFC.`9846`.Record.InnerPlaintext.Error) {
                let inner = try IETF.RFC.`9846`.Record.InnerPlaintext(binary: TLS.Suite.bytes(plaintext))
                return TLS.Record(type: inner.type, content: inner.content)
            } catch {
                switch error {
                case .contentTooLarge, .tooLarge: throw .aborted(.recordOverflow)
                default: throw .aborted(.unexpectedMessage)
                }
            }

        case .tls1_2(let salt):
            let explicit = IETF.RFC.`5288`.Nonce.explicitLength
            guard fragment.count >= explicit + TLS.Suite.tagLength else { throw .aborted(.decodeError) }
            let length = fragment.count - explicit - TLS.Suite.tagLength
            guard length <= IETF.RFC.`9846`.Record.Limits.maxPlaintextLength else { throw .aborted(.recordOverflow) }
            let plaintext: [UInt8]
            do {
                let nonce = try IETF.RFC.`5288`.Nonce(salt: salt, fragment: fragment)
                plaintext = try decrypt(
                    TLS.Suite.octets(Array(fragment.dropFirst(explicit))),
                    nonce: TLS.Suite.octets(nonce.bytes),
                    header: TLS.Suite.octets(try Self.additionalData(sequence, type: type, length: length))
                )
            } catch {
                throw .aborted(.badRecordMac)
            }
            sequence += 1
            return TLS.Record(type: type, content: TLS.Suite.bytes(plaintext))
        }
    }

    private func decrypt(_ octets: [UInt8], nonce: [UInt8], header: [UInt8]) throws(NIST.SP.`800`.`38D`.Error) -> [UInt8] {
        let split = octets.count - TLS.Suite.tagLength
        return try gcm.decrypt(
            NIST.SP.`800`.`38D`.Sealed(ciphertext: Array(octets[..<split]), tag: Array(octets[split...])),
            initializationVector: nonce,
            authenticating: header
        )
    }

    private static func header(_ type: IETF.RFC.`9846`.ContentType, length: Int) throws(IETF.RFC.`9846`.Record.Error) -> [Byte] {
        Array(try IETF.RFC.`9846`.Record(contentType: type, fragment: []).bytes.prefix(3))
            + [Byte(UInt8(truncatingIfNeeded: length >> 8)), Byte(UInt8(truncatingIfNeeded: length))]
    }

    private static func additionalData(
        _ sequence: UInt64,
        type: IETF.RFC.`9846`.ContentType,
        length: Int
    ) throws(IETF.RFC.`9846`.Record.Error) -> [Byte] {
        (0..<8).map { Byte(UInt8(truncatingIfNeeded: sequence >> (56 - 8 * $0))) } + (try header(type, length: length))
    }
}
