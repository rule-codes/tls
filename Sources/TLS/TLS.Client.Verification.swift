extension TLS.Client {
    public enum Verification: Sendable, Hashable {
        case trusted(TLS.Trust)
        case unverified
    }
}
