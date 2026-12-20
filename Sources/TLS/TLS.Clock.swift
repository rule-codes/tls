public import IETF_RFC_5280
internal import ISO_8824
internal import ISO_9945_Kernel_Time
internal import Kernel
internal import Time

extension TLS {
    public enum Clock {}
}

extension TLS.Clock {
    @Sendable
    public static func now() -> IETF.RFC.`5280`.Time? {
        do throws(ISO.`8824`.Error) {
            return try IETF.RFC.`5280`.Time(Time.Instant.realtime())
        } catch {
            return nil
        }
    }
}
