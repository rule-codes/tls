internal import Synchronization

extension TLS {
    final class Link: Sendable {
        // SAFETY: a lock, since the reader and the writer share this state from separate tasks and each access is one short change; an actor would make both wait on a hop.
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
