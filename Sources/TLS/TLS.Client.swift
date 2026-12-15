public import IETF_RFC_5280
public import IETF_RFC_7301
public import Random

extension TLS {
    public struct Client: Sendable {
        public var verification: Verification

        public var protocols: [IETF.RFC.`7301`.ProtocolIdentifier]

        public var random: any Random.Generator

        public var time: @Sendable () -> IETF.RFC.`5280`.Time?

        public init(
            verification: Verification,
            protocols: [IETF.RFC.`7301`.ProtocolIdentifier] = [.http1_1],
            random: any Random.Generator = TLS.Entropy(),
            time: @escaping @Sendable () -> IETF.RFC.`5280`.Time? = TLS.Clock.now
        ) {
            self.verification = verification
            self.protocols = protocols
            self.random = random
            self.time = time
        }
    }
}
