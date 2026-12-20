public import IETF_RFC_5280
public import IETF_RFC_7301
internal import Kernel
public import Random

extension TLS {
    public struct Client: Sendable {
        public var verification: Verification

        public var protocols: [IETF.RFC.`7301`.ProtocolIdentifier]

        public var identity: Identity?

        public var random: any Random.Generator

        public var time: @Sendable () -> IETF.RFC.`5280`.Time?

        public init<Generator: Random.Generator>(
            verification: Verification,
            protocols: [IETF.RFC.`7301`.ProtocolIdentifier] = [.http1_1],
            identity: Identity? = nil,
            random: Generator,
            time: @escaping @Sendable () -> IETF.RFC.`5280`.Time? = TLS.Clock.now
        ) {
            self.verification = verification
            self.protocols = protocols
            self.identity = identity
            self.random = random
            self.time = time
        }
    }
}

extension TLS.Client {
    public init(
        verification: Verification,
        protocols: [IETF.RFC.`7301`.ProtocolIdentifier] = [.http1_1],
        identity: Identity? = nil,
        time: @escaping @Sendable () -> IETF.RFC.`5280`.Time? = TLS.Clock.now
    ) {
        self.init(verification: verification, protocols: protocols, identity: identity, random: Random.System(), time: time)
    }
}
