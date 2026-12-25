import File_System
import Testing

@Suite struct `Collection Tests` {
    @Test func `each case of BoGo ends as expected, or as the lists of differences say`() throws {
        let directory = String(try File.Path.Temporary.unique(prefix: "bogo-", suffix: ""))
        defer { try? File.Directory(validating: directory).delete.recursive() }
        try Collection.fetch(into: directory)
        let results = try Collection.results(in: directory)
        #expect(results.count == 8167)
        for (list, result) in [("failing", Collection.Result.failed), ("unsupported", .unsupported)] {
            let found = Set(results.filter { $0.value == result }.keys)
            let listed = Set(try Collection.listed(list).values.joined())
            #expect(found.subtracting(listed).sorted() == [], "not in \(list).json")
            #expect(listed.subtracting(found).sorted() == [], "in \(list).json, and no longer so")
        }
    }

    @Test func `each case is listed once, under one reason`() throws {
        let cases = try ["failing", "unsupported"].flatMap { try Collection.listed($0).values.joined() }
        #expect(cases.count == Set(cases).count)
    }
}
