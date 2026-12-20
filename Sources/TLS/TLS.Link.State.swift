internal import Synchronization

extension TLS.Link {
    struct State {
        var owesUpdate = false
        var fault: TLS.Error?
    }
}
