internal import IETF_RFC_5246
internal import IETF_RFC_5280
internal import IETF_RFC_5289
internal import IETF_RFC_5746
internal import IETF_RFC_7301
internal import IETF_RFC_7627
internal import IETF_RFC_8422
internal import IETF_RFC_9846
internal import Stream

extension TLS.Handshake.Legacy {
    struct Keys {
        let messages: [[Byte]]
        let primary: IETF.RFC.`5246`.MasterSecret
        let client: TLS.Cipher
        let server: TLS.Cipher
    }
}
