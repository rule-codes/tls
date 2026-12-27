public import IETF_RFC_5280
internal import ISO_8824_1
internal import Kernel
internal import Time

extension TLS {
    public enum Clock {}
}

extension TLS.Clock {
    @Sendable
    public static func now() -> IETF.RFC.`5280`.Time? { time(at: Time.Instant.realtime()) }

    static func time(at instant: Time.Instant) -> IETF.RFC.`5280`.Time? {
        do throws(ISO.`8824`.`1`.Error) {
            return try IETF.RFC.`5280`.Time(instant)
        } catch {
            return nil
        }
    }
}
