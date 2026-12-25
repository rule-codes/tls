internal import IETF_RFC_5280
internal import IETF_RFC_6066
internal import IETF_RFC_7301
internal import IETF_RFC_7748
internal import IETF_RFC_9525
internal import IETF_RFC_9846
internal import ISO_8824_1
internal import ISO_8825_1
internal import Random
internal import Stream

extension TLS.Handshake {
    struct Agreed {
        let secret: [Byte]
        let client: [Byte]
        let server: [Byte]
    }
}
