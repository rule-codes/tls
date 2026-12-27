extension Collection {
    enum Result: String {
        case passed = "STRICTLY_SUCCEEDED"
        case conceptuallyPassed = "CONCEPTUALLY_SUCCEEDED"
        case partiallyFailed = "PARTIALLY_FAILED"
        case failed = "FULLY_FAILED"
        case broken = "TEST_SUITE_ERROR"
        case unsupported = "DISABLED"
    }
}

extension Collection.Result {
    init(_ text: String) throws {
        guard let result = Self(rawValue: text) else { throw Collection.Failed(description: "an unknown result: \(text)") }
        self = result
    }
}
