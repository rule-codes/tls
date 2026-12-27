internal import Synchronization

extension Fuzz {
    final class Completion: Sendable {
        let done = Atomic(false)
    }
}
