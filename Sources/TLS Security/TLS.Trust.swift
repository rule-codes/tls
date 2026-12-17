#if os(macOS)
    internal import CoreFoundation
    public import TLS
    internal import IETF_RFC_5280
    internal import ISO_8824
    internal import ISO_8825
    internal import Security

    extension TLS.Trust {
        public static func system() -> TLS.Trust? {
            var anchors: CFArray?
            guard unsafe SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess, let anchors else { return nil }
            var certificates: [IETF.RFC.`5280`.Certificate] = []
            certificates.reserveCapacity(CFArrayGetCount(anchors))
            for index in 0..<CFArrayGetCount(anchors) {
                let certificate = unsafe unsafeBitCast(CFArrayGetValueAtIndex(anchors, index), to: SecCertificate.self)
                let data = SecCertificateCopyData(certificate)
                let bytes = unsafe Array(UnsafeBufferPointer(start: CFDataGetBytePtr(data), count: CFDataGetLength(data)))
                do throws(ISO.`8824`.Error) {
                    certificates.append(try IETF.RFC.`5280`.Certificate(derEncoded: bytes))
                } catch {
                    continue
                }
            }
            return TLS.Trust(certificates: certificates)
        }
    }
#endif
