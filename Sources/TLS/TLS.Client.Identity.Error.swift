public import IETF_RFC_7468
public import ISO_8824_1
public import NIST_FIPS_186

extension TLS.Client.Identity {
    public enum Error: Swift.Error {
        case pem(IETF.RFC.`7468`.Error)
        case malformed(ISO.`8824`.`1`.Error)
        case certificate
        case missing
        case key(NIST.FIPS.`186`.ECDSA.P256.Error)
        case unsupported(Kind)
        case mismatch
    }
}

extension TLS.Client.Identity.Error: Swift.Equatable {}
extension TLS.Client.Identity.Error: Swift.Hashable {}
