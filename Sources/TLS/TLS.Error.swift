public import IETF_RFC_8446
public import Random
public import Socket

extension TLS {
    public enum Error: Swift.Error, Sendable {
        case socket(Socket.Error)
        case random(Random.Error)
        case closed
        case alert(IETF.RFC.`8446`.Alert.Description)
        case aborted(IETF.RFC.`8446`.Alert.Description)
        case certificate(TLS.Trust.Error)
    }
}
