import IETF_RFC_9846
import Testing
@testable import TLS

@Suite struct `TLS.Suite Tests` {
    @Test func `a key longer than 255 blocks of SHA-256 is refused`() {
        #expect(throws: IETF.RFC.`9846`.KeySchedule.HkdfLabel.Error.invalidLength(8161)) {
            try IETF.RFC.`9846`.KeySchedule.writeKey(TLS.Suite.witness, secret: [], keyLength: 8161)
        }
    }
}
