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
            unsafe CPU.Secret.mark(secret.span.bytes)
            var key = try TLS.Error.internally { () throws(IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error) in
                try IETF.RFC.`9846`.KeySchedule.writeKey(TLS.Suite.witness, secret: secret, keyLength: TLS.Suite.keyLength)
            }
            defer { CPU.Secret.wipe(&key) }
            unsafe CPU.Secret.mark(key.span.bytes)
            let iv = try TLS.Error.internally { () throws(IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error) in
                try IETF.RFC.`9846`.KeySchedule.writeIV(TLS.Suite.witness, secret: secret, ivLength: TLS.Suite.ivLength)
            }
            unsafe CPU.Secret.mark(iv.span.bytes)
            gcm = try Self.gcm(key)
            form = .tls1_3(iv: iv, secret: CPU.Secret.Buffer(copying: secret))
        }

        init(key: [Byte], salt: [Byte]) throws(TLS.Error) {
            unsafe CPU.Secret.mark(key.span.bytes)
            unsafe CPU.Secret.mark(salt.span.bytes)
            gcm = try Self.gcm(key)
            form = .tls1_2(salt: salt)
        }
    }
}

extension TLS.Cipher {
    static var tagLength: Int { 16 }

    private static func gcm(_ key: [Byte]) throws(TLS.Error) -> NIST.SP.`800`.`38D`.GCM {
        var octets = TLS.Suite.octets(key)
        defer { CPU.Secret.wipe(&octets) }
        CPU.Secret.mark(octets.span.bytes)
        return try TLS.Error.internally { () throws(NIST.FIPS.`197`.Error) in
            NIST.SP.`800`.`38D`.GCM(key: try NIST.FIPS.`197`.Key(octets))
        }
    }

    var secret: [Byte]? {
        guard case .tls1_3(_, let secret) = form else { return nil }
        return secret.elements
    }

    func next() throws(TLS.Error) -> Self {
        guard var current = secret else { throw .aborted(.unexpectedMessage) }
        defer { CPU.Secret.wipe(&current) }
        unsafe CPU.Secret.mark(current.span.bytes)
        var next = try TLS.Error.internally { () throws(IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error) in
            try IETF.RFC.`9846`.KeySchedule.nextApplicationTrafficSecret(TLS.Suite.witness, secret: current)
        }
        defer { CPU.Secret.wipe(&next) }
        unsafe CPU.Secret.mark(next.span.bytes)
        return try Self(secret: next)
    }

    mutating func seal(_ content: [Byte], type: IETF.RFC.`9846`.ContentType) throws(TLS.Error) -> [Byte] {
        let sealed: [Byte]
        switch form {
        case .tls1_3(let iv, _):
            unsafe CPU.Secret.mark(iv.span.bytes)
            do {
                let inner = try IETF.RFC.`9846`.Record.InnerPlaintext(content: content, type: type).bytes
                let header = try IETF.RFC.`9846`.Record.Protection.additionalData(
                    length: Cardinal(UInt(clamping: inner.count &+ Self.tagLength))
                )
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
            unsafe CPU.Secret.mark(salt.span.bytes)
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
        Self.release(sealed)
        sequence += 1
        return sealed
    }

    mutating func open(_ fragment: [Byte], type: IETF.RFC.`9846`.ContentType) throws(TLS.Error) -> TLS.Record {
        switch form {
        case .tls1_3(let iv, _):
            unsafe CPU.Secret.mark(iv.span.bytes)
            guard type == .applicationData else { throw .aborted(.unexpectedMessage) }
            guard fragment.count >= Self.tagLength else { throw .aborted(.decodeError) }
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
                if inner.type == .handshake || inner.type == .alert { Self.release(inner.content) }
                return TLS.Record(type: inner.type, content: inner.content)
            } catch {
                switch error {
                case .contentTooLarge, .tooLarge: throw .aborted(.recordOverflow)
                default: throw .aborted(.unexpectedMessage)
                }
            }

        case .tls1_2(let salt):
            unsafe CPU.Secret.mark(salt.span.bytes)
            let explicit = IETF.RFC.`5288`.Nonce.explicitLength
            let sealed = fragment.dropFirst(explicit)
            guard sealed.count >= Self.tagLength else { throw .aborted(.decodeError) }
            let length = sealed.count &- Self.tagLength
            guard length <= TLS.Record.longest else { throw .aborted(.recordOverflow) }
            let plaintext: [UInt8]
            do {
                let nonce = try IETF.RFC.`5288`.Nonce(salt: salt, fragment: fragment)
                plaintext = try decrypt(
                    TLS.Suite.octets(Array(sealed)),
                    nonce: TLS.Suite.octets(nonce.bytes),
                    header: TLS.Suite.octets(try Self.additionalData(sequence, type: type, length: length))
                )
            } catch {
                throw .aborted(.badRecordMac)
            }
            sequence += 1
            let content = TLS.Suite.bytes(plaintext)
            if type == .handshake || type == .alert { Self.release(content) }
            return TLS.Record(type: type, content: content)
        }
    }

    private static func release(_ bytes: [Byte]) {
        unsafe CPU.Secret.release(bytes.span.bytes)
    }

    private func decrypt(_ octets: [UInt8], nonce: [UInt8], header: [UInt8]) throws(NIST.SP.`800`.`38D`.Error) -> [UInt8] {
        try gcm.decrypt(
            NIST.SP.`800`.`38D`.Sealed(
                ciphertext: Array(octets.dropLast(Self.tagLength)),
                tag: Array(octets.suffix(Self.tagLength))
            ),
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
