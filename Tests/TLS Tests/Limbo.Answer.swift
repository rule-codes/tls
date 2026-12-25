import TLS

extension Limbo {
    enum Answer: Hashable {
        case accepted
        case refused(TLS.Trust.Error)
        case unasked
    }
}

extension Limbo.Answer {
    func agrees(withValid isValid: Bool) -> Bool {
        isValid == (self == .accepted)
    }
}
