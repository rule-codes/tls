internal import Byte
internal import IETF_RFC_5288
internal import IETF_RFC_9846
internal import NIST_SP_800_38D

extension Fuzz {
    struct Keys: Sendable {
        enum Form: Sendable {
            case modern(secret: [Byte], iv: [Byte])
            case legacy(salt: [Byte])
        }

        let gcm: NIST.SP.`800`.`38D`.GCM
        let form: Form
        var sequence: UInt64 = 0
    }
}

extension Fuzz.Keys {
    init(secret: [Byte]) {
        do {
            let key = try IETF.RFC.`9846`.KeySchedule.writeKey(Fuzz.Crypto.witness, secret: secret, keyLength: 16)
            let iv = try IETF.RFC.`9846`.KeySchedule.writeIV(Fuzz.Crypto.witness, secret: secret, ivLength: 12)
            self.init(gcm: Fuzz.Crypto.gcm(key), form: .modern(secret: secret, iv: iv))
        } catch {
            preconditionFailure("the key schedule refuses a traffic secret")
        }
    }

    func next() -> Self {
        guard case .modern(let secret, _) = form else { return self }
        do {
            return Self(secret: try IETF.RFC.`9846`.KeySchedule.nextApplicationTrafficSecret(Fuzz.Crypto.witness, secret: secret))
        } catch {
            preconditionFailure("the key schedule refuses a key update")
        }
    }

    static func header(_ type: UInt8, length: Int) -> [Byte] {
        [Byte(type), Byte(3), Byte(3), Byte(UInt8(truncatingIfNeeded: length >> 8)), Byte(UInt8(truncatingIfNeeded: length))]
    }

    static func additional(_ sequence: UInt64, type: UInt8, length: Int) -> [Byte] {
        (0..<8).map { Byte(UInt8(truncatingIfNeeded: sequence >> (56 - 8 * $0))) } + header(type, length: length)
    }

    mutating func seal(_ content: [Byte], type: UInt8) -> [Byte] {
        defer { sequence += 1 }
        do {
            switch form {
            case .modern(_, let iv):
                let inner = content + [Byte(type)]
                let header = Self.header(23, length: inner.count + 16)
                let nonce = try IETF.RFC.`9846`.Record.Protection.nonce(writeIV: iv, sequenceNumber: sequence)
                let box = try gcm.encrypt(
                    Fuzz.Crypto.octets(inner),
                    initializationVector: Fuzz.Crypto.octets(nonce),
                    authenticating: Fuzz.Crypto.octets(header)
                )
                return header + Fuzz.Crypto.bytes(box.ciphertext + box.tag)

            case .legacy(let salt):
                let nonce = try IETF.RFC.`5288`.Nonce(salt: salt, sequenceNumber: sequence)
                let box = try gcm.encrypt(
                    Fuzz.Crypto.octets(content),
                    initializationVector: Fuzz.Crypto.octets(nonce.bytes),
                    authenticating: Fuzz.Crypto.octets(Self.additional(sequence, type: type, length: content.count))
                )
                let fragment = nonce.explicit + Fuzz.Crypto.bytes(box.ciphertext + box.tag)
                return Self.header(type, length: fragment.count) + fragment
            }
        } catch {
            preconditionFailure("a record cannot be sealed")
        }
    }

    mutating func open(_ fragment: [Byte], type: UInt8) -> [Byte]? {
        guard case .legacy(let salt) = form, fragment.count >= 24 else { return nil }
        do {
            let nonce = try IETF.RFC.`5288`.Nonce(salt: salt, fragment: fragment)
            let body = Array(fragment.dropFirst(8))
            let plaintext = try gcm.decrypt(
                NIST.SP.`800`.`38D`.Sealed(
                    ciphertext: Fuzz.Crypto.octets(Array(body.dropLast(16))),
                    tag: Fuzz.Crypto.octets(Array(body.suffix(16)))
                ),
                initializationVector: Fuzz.Crypto.octets(nonce.bytes),
                authenticating: Fuzz.Crypto.octets(Self.additional(sequence, type: type, length: body.count - 16))
            )
            sequence += 1
            return Fuzz.Crypto.bytes(plaintext)
        } catch {
            return nil
        }
    }
}
