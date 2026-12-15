internal import IETF_RFC_8446

extension TLS {
    struct Record: Sendable {
        let type: IETF.RFC.`8446`.ContentType
        let content: [Byte]
    }
}
