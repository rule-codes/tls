extension BoGo {
    public enum Failure: Swift.Error, Hashable {
        case unsupported(option: Swift.String)
        case missing(option: Swift.String)
        case identity(Swift.String)
        case connection(Swift.String)
        case expectation(Swift.String)
    }
}
