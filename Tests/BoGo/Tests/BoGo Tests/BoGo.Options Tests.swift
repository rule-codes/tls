import BoGo
import Testing

@Suite struct `BoGo.Options Tests` {
    @Test func `an option the client has no feature for is named`() {
        #expect(throws: BoGo.Failure.unsupported(option: "-server")) { try BoGo.Options(["-port", "4433", "-server"]) }
        #expect(throws: BoGo.Failure.unsupported(option: "-resume-count")) { try BoGo.Options(["-resume-count", "1"]) }
    }

    @Test func `a protocol list is read with its lengths`() throws {
        let options = try BoGo.Options(["-advertise-alpn", "\u{3}foo\u{3}bar"])
        #expect(options.protocols.count == 2)
        #expect(throws: BoGo.Failure.missing(option: "-advertise-alpn")) { try BoGo.Options(["-advertise-alpn", "\u{4}foo"]) }
    }
}
