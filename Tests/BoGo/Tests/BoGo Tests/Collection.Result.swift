extension Collection {
    enum Result: String {
        case passed = "PASS"
        case failed = "FAIL"
        case unsupported = "SKIP"
    }
}

extension Collection.Result {
    init(_ text: String) throws {
        guard let result = Self(rawValue: text) else { throw Collection.Failed(description: "an unknown result: \(text)") }
        self = result
    }
}
