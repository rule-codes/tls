public import IETF_RFC_5480
public import ISO_8824_1

extension TLS.Client.Identity {
    public enum Kind: Sendable, Hashable {
        case rsa
        case curve(IETF.RFC.`5480`.Curve)
        case algorithm(ISO.`8824`.`1`.ObjectIdentifier)
    }
}
