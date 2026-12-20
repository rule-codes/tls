internal import Byte
internal import IETF_RFC_3279
internal import IETF_RFC_5280
internal import IETF_RFC_5480
internal import IETF_RFC_5758
internal import IETF_RFC_8017
internal import IETF_RFC_8446
internal import ISO_8824
internal import ISO_8825
internal import NIST_FIPS_180_4
internal import NIST_FIPS_186_5

extension TLS.Signature {

    enum Failure: Swift.Error {
        case malformed
        case unsupported
        case invalid
    }
}
