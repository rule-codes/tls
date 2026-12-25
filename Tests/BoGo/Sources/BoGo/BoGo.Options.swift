public import IETF_RFC_7301
public import IETF_RFC_768

extension BoGo {
    public struct Options: Sendable {
        public var port = IETF.RFC.`768`.Port(0)
        public var identifier: UInt64 = 0
        public var isIPv6 = false
        public var connections = 1
        public var expectsMiss = false
        public var protocols: [IETF.RFC.`7301`.ProtocolIdentifier] = []
        public var expectedProtocol: IETF.RFC.`7301`.ProtocolIdentifier?
        public var host: Swift.String?
        public var chain: Swift.String?
        public var key: Swift.String?
        public var dripsReads = false
        public var writesFirst = false
        public var shutsDown = false
        public var checksClose = false
    }
}

extension BoGo.Options {
    public init(_ arguments: [Swift.String]) throws(BoGo.Failure) {
        self.init()
        var rest = arguments[...]
        while let option = rest.popFirst() {
            try take(option, &rest)
        }
        guard connections == 1 || expectsMiss else { throw .unsupported(option: "-resume-count") }
        guard (chain == nil) == (key == nil) else { throw .missing(option: chain == nil ? "-cert-file" : "-key-file") }
    }

    private mutating func take(_ option: Swift.String, _ rest: inout ArraySlice<Swift.String>) throws(BoGo.Failure) {
        switch option {
        case "-port": port = IETF.RFC.`768`.Port(try Self.number(option, &rest))
        case "-shim-id": identifier = try Self.number(option, &rest)
        case "-ipv6": isIPv6 = true
        case "-trust-cert": _ = try Self.value(option, &rest)
        case "-resume-count": connections += try Self.number(option, &rest) as Int
        case "-expect-session-miss": expectsMiss = true
        case "-advertise-alpn": protocols = try Self.protocols(option, &rest)
        case "-expect-alpn": expectedProtocol = try Self.identifier(option, Array(try Self.value(option, &rest).utf8))
        case "-host-name": host = try Self.value(option, &rest)
        case "-cert-file": chain = try Self.value(option, &rest)
        case "-key-file": key = try Self.value(option, &rest)
        case "-async": dripsReads = true
        case "-shim-writes-first": writesFirst = true
        case "-shim-shuts-down": shutsDown = true
        case "-check-close-notify": checksClose = true
        case "-no-tls1", "-no-tls11", "-expect-extended-master-secret": break
        case "-min-version": try Self.require(option, try Self.number(option, &rest) <= 0x0303)
        case "-max-version": try Self.require(option, try Self.number(option, &rest) == 0x0304)
        default: throw .unsupported(option: option)
        }
    }

    private static func require(_ option: Swift.String, _ holds: Bool) throws(BoGo.Failure) {
        guard holds else { throw .unsupported(option: option) }
    }

    private static func value(_ option: Swift.String, _ rest: inout ArraySlice<Swift.String>) throws(BoGo.Failure) -> Swift.String {
        guard let value = rest.popFirst() else { throw .missing(option: option) }
        return value
    }

    private static func number<Number: FixedWidthInteger>(
        _ option: Swift.String,
        _ rest: inout ArraySlice<Swift.String>
    ) throws(BoGo.Failure) -> Number {
        guard let number = Number(try value(option, &rest)) else { throw .missing(option: option) }
        return number
    }

    private static func protocols(
        _ option: Swift.String,
        _ rest: inout ArraySlice<Swift.String>
    ) throws(BoGo.Failure) -> [IETF.RFC.`7301`.ProtocolIdentifier] {
        var octets = Array(try value(option, &rest).utf8)[...]
        var protocols: [IETF.RFC.`7301`.ProtocolIdentifier] = []
        while let count = octets.popFirst() {
            guard octets.count >= Int(count) else { throw .missing(option: option) }
            protocols.append(try identifier(option, Array(octets.prefix(Int(count)))))
            octets = octets.dropFirst(Int(count))
        }
        return protocols
    }

    private static func identifier(
        _ option: Swift.String,
        _ octets: [UInt8]
    ) throws(BoGo.Failure) -> IETF.RFC.`7301`.ProtocolIdentifier {
        do {
            return try IETF.RFC.`7301`.ProtocolIdentifier(rawValue: octets.map { Byte($0) })
        } catch {
            throw .missing(option: option)
        }
    }
}
