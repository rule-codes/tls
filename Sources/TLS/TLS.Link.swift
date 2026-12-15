internal import Synchronization

extension TLS {
    final class Link: Sendable {
        struct State {
            var owesUpdate = false
            var fault: TLS.Error?
        }

        private let state = Mutex(State())
    }
}

extension TLS.Link {
    var fault: TLS.Error? { state.withLock { $0.fault } }

    func fail(_ error: TLS.Error) { state.withLock { if $0.fault == nil { $0.fault = error } } }

    func requestUpdate() { state.withLock { $0.owesUpdate = true } }

    func takeUpdate() -> Bool {
        state.withLock { state in
            defer { state.owesUpdate = false }
            return state.owesUpdate
        }
    }
}
