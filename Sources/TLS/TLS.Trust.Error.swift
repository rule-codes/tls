public import IETF_RFC_5280
public import ISO_8824_1

extension TLS.Trust {
    public enum Error: Swift.Error, Hashable {
        case empty
        case malformed(ISO.`8824`.`1`.Error)
        case unknownIssuer
        case distrusted
        case exhausted
        case path(IETF.RFC.`5280`.Path.Error)
        case identity
        case purpose
        case unsupported
        case signature
        case unpinned(seen: [TLS.Trust.Key])
    }
}
