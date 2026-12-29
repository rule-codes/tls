import Byte
import IETF_RFC_1123
import IETF_RFC_4291
import IETF_RFC_5280
import IETF_RFC_7468
import IETF_RFC_791
import IETF_RFC_8259
import IETF_RFC_9525
import ISO_8824_1
import ISO_8825_1
import TLS
import Testing

extension Limbo {
    struct Case {
        let id: String
        let isValid: Bool
        let trusted: String
        let certificates: [[Byte]]
        let lists: [IETF.RFC.`5280`.CertificateList]
        let peer: (kind: String, value: String)?
        let time: IETF.RFC.`5280`.Time
    }
}

extension Limbo.Case {
    init(_ value: IETF.RFC.`8259`.Value) throws {
        self.id = try #require(value["id"]?.string)
        self.isValid = try #require(value["expected_result"]?.string) == "SUCCESS"
        self.trusted = try Self.texts(value["trusted_certs"]).joined(separator: "\n")
        self.certificates = try ([#require(value["peer_certificate"]?.string)] + Self.texts(value["untrusted_intermediates"])).map(Self.contents)
        self.lists =
            try value["crls"].map(Self.texts)?.map { pem in
                try IETF.RFC.`5280`.CertificateList(derEncoded: IETF.RFC.`7468`.Message(ascii: pem).contents)
            } ?? []
        self.peer = try value["expected_peer_name"]?.object.map { peer in
            (kind: try #require(peer["kind"]?.string), value: try #require(peer["value"]?.string))
        }
        self.time = try Self.time(value["validation_time"]?.string ?? Limbo.committed)
    }

    private static func texts(_ value: IETF.RFC.`8259`.Value?) throws -> [String] {
        try #require(value?.array).map { try #require($0.string) }
    }

    private static func contents(_ pem: String) throws -> [Byte] {
        try IETF.RFC.`7468`.Message(ascii: pem).contents.map { Byte($0) }
    }

    private static func time(_ text: String) throws -> IETF.RFC.`5280`.Time {
        let parts = try text.prefix(19).split { !$0.isNumber }.map { try #require(Int($0)) }
        try #require(parts.count == 6)
        return try IETF.RFC.`5280`.Time(
            ISO.`8824`.`1`.GeneralizedTime(
                year: parts[0],
                month: parts[1],
                day: parts[2],
                hours: parts[3],
                minutes: parts[4],
                seconds: parts[5],
                fractionalSeconds: 0
            )
        )
    }
}

extension Limbo.Case {
    func answer() throws -> Limbo.Answer {
        guard let reference = try reference() else { return .unasked }
        let anchors = try TLS.Trust(pem: trusted.utf8).anchors
        var trust = TLS.Trust(anchors: anchors, public: anchors)
        if !lists.isEmpty { trust.revocation = IETF.RFC.`5280`.Revocation(lists: lists) }
        do throws(TLS.Trust.Error) {
            try trust.validate(encoded: certificates, for: reference, at: time)
            return .accepted
        } catch {
            return .refused(error)
        }
    }

    private func reference() throws -> IETF.RFC.`9525`.Reference? {
        guard let peer else { return nil }
        switch peer.kind {
        case "DNS":
            do throws(IETF.RFC.`1123`.Domain.Error) {
                return .dns(try IETF.RFC.`1123`.Domain(peer.value))
            } catch {
                return nil
            }

        case "IP" where peer.value.contains(":"):
            return .ipv6(try IETF.RFC.`4291`.IPv6.Address(ascii: peer.value.utf8.map { Byte($0) }))

        case "IP":
            return .ipv4(try IETF.RFC.`791`.IPv4.Address(peer.value))

        default:
            Issue.record("\(id) names a peer of the kind \(peer.kind)")
            return nil
        }
    }
}
