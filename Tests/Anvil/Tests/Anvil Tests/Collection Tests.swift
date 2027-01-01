import File_System
import Testing

@Suite struct `Collection Tests` {
    @Test(.timeLimit(.minutes(60)), .bug("https://github.com/rule-codes/Issues/issues/439"))
    func `each client test of TLS-Anvil passes, or is listed with a reason`() throws {
        let directory = String(try File.Path.Temporary.unique(prefix: "anvil-", suffix: ""))
        defer { try? File.Directory(validating: directory).delete.recursive() }
        try Collection.fetch(into: directory)
        let results = try Collection.results(in: directory)
        #expect(results.count == 452)
        let failures: Set<Collection.Result> = [.partiallyFailed, .failed, .broken]
        for (list, outcomes) in [("failing", failures), ("unsupported", [.unsupported])] {
            let found = Set(results.filter { outcomes.contains($0.value) }.keys)
            let listed = Set(try Collection.listed(list).values.joined())
            #expect(found.subtracting(listed).sorted() == [], "not in \(list).json")
            #expect(listed.subtracting(found).sorted() == [], "in \(list).json, and no longer so")
        }
        let passed = results.values.count { $0 == .passed || $0 == .conceptuallyPassed }
        print("tests \(results.count), passed \(passed)")
    }

    @Test func `each test is listed once, under one reason`() throws {
        let tests = try ["failing", "unsupported"].flatMap { try Collection.listed($0).values.joined() }
        #expect(tests.count == Set(tests).count)
    }
}
