internal import Calendar_Gregorian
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
        guard
            let moment = try? Time.Instant.realtime().gregorian(),
            let generalized = try? ISO.`8824`.GeneralizedTime(
                year: Int(moment.year),
                month: Int(moment.month),
                day: Int(moment.day),
                hours: Int(moment.hour.value),
                minutes: Int(moment.minute.value),
                seconds: Int(moment.second.value),
                fractionalSeconds: 0
            )
        else { return nil }
        return try? IETF.RFC.`5280`.Time(generalized)
    }
}
