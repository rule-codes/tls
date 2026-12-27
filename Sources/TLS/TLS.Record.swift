internal import IETF_RFC_9846

extension TLS {
    struct Record: Sendable {
        let type: IETF.RFC.`9846`.ContentType
        let content: [Byte]
    }
}

extension TLS.Record {
    static let longest = 16_384
}
