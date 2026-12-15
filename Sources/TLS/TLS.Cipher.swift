internal import IETF_RFC_8446
internal import NIST_FIPS_197
internal import NIST_SP_800_38D

extension TLS {
    struct Cipher: Sendable {
        let gcm: NIST.SP.`800`.`38D`.GCM
        let iv: [Byte]
        let secret: [Byte]
        var sequence: UInt64 = 0

        init(secret: [Byte]) throws(TLS.Error) {
            do {
                let key = try IETF.RFC.`8446`.KeySchedule.writeKey(TLS.Suite.witness, secret: secret, keyLength: TLS.Suite.keyLength)
                self.iv = try IETF.RFC.`8446`.KeySchedule.writeIV(TLS.Suite.witness, secret: secret, ivLength: TLS.Suite.ivLength)
                self.gcm = NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(TLS.Suite.octets(key)))
                self.secret = secret
            } catch {
                throw .aborted(.internalError)
            }
        }
    }
}

extension TLS.Cipher {
    func next() throws(TLS.Error) -> Self {
        let next: [Byte]
        do throws(IETF.RFC.`8446`.KeySchedule.HkdfLabel.Error) {
            next = try IETF.RFC.`8446`.KeySchedule.nextApplicationTrafficSecret(TLS.Suite.witness, secret: secret)
        } catch {
            throw .aborted(.internalError)
        }
        return try Self(secret: next)
    }

    mutating func seal(_ content: [Byte], type: IETF.RFC.`8446`.ContentType) throws(TLS.Error) -> [Byte] {
        do {
            let inner = try IETF.RFC.`8446`.Record.InnerPlaintext(content: content, type: type).bytes
            let header = try IETF.RFC.`8446`.Record.Protection.additionalData(length: inner.count + TLS.Suite.tagLength)
            let nonce = try IETF.RFC.`8446`.Record.Protection.nonce(writeIV: iv, sequenceNumber: sequence)
            let sealed = try gcm.encrypt(
                TLS.Suite.octets(inner),
                initializationVector: TLS.Suite.octets(nonce),
                authenticating: TLS.Suite.octets(header)
            )
            sequence += 1
            return header + TLS.Suite.bytes(sealed.ciphertext + sealed.tag)
        } catch {
            throw .aborted(.internalError)
        }
    }

    mutating func open(_ fragment: [Byte]) throws(TLS.Error) -> IETF.RFC.`8446`.Record.InnerPlaintext {
        guard fragment.count > TLS.Suite.tagLength else { throw .aborted(.decodeError) }
        let plaintext: [UInt8]
        do {
            let header = try IETF.RFC.`8446`.Record.Protection.additionalData(length: fragment.count)
            let nonce = try IETF.RFC.`8446`.Record.Protection.nonce(writeIV: iv, sequenceNumber: sequence)
            let octets = TLS.Suite.octets(fragment)
            let split = octets.count - TLS.Suite.tagLength
            plaintext = try gcm.decrypt(
                NIST.SP.`800`.`38D`.Sealed(ciphertext: Array(octets[..<split]), tag: Array(octets[split...])),
                initializationVector: TLS.Suite.octets(nonce),
                authenticating: TLS.Suite.octets(header)
            )
        } catch {
            throw .aborted(.badRecordMac)
        }
        sequence += 1
        do throws(IETF.RFC.`8446`.Record.InnerPlaintext.Error) {
            return try IETF.RFC.`8446`.Record.InnerPlaintext(binary: TLS.Suite.bytes(plaintext))
        } catch {
            throw .aborted(.unexpectedMessage)
        }
    }
}
