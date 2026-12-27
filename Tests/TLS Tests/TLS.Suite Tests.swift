import IETF_RFC_9846
import Testing
@testable import TLS

@Suite struct `TLS.Suite Tests` {
    @Test func `a key longer than 255 blocks of SHA-256 is refused`() {
        #expect(throws: IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error.invalidLength(8161)) {
            try IETF.RFC.`9846`.KeySchedule.writeKey(TLS.Suite.witness, secret: [], keyLength: 8161)
        }
    }

    @Test func `a key of a negative length is refused`() {
        #expect(throws: IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error.invalidLength(-1)) {
            try TLS.Suite.witness.expand([], [], -1)
        }
    }

    @Test func `a record is at most a header and 16 KiB with the room its protection takes`() {
        #expect(TLS.Record.Decoder.limit == 16_645)
        #expect(TLS.Record.longest == IETF.RFC.`9846`.Record.Limits.maxPlaintextLength)
    }
}
