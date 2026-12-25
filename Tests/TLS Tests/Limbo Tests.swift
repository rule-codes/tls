import TLS
import Testing

@Suite struct `Limbo Tests` {
    struct Difference: Hashable {
        let id: String
        let answer: Limbo.Answer
    }

    static func listed(where isIncluded: (Limbo.Reason) -> Bool = { _ in true }) -> [Difference] {
        Limbo.differences.filter { isIncluded($0.key) }.values.flatMap { answers in
            answers.flatMap { answer, ids in ids.map { Difference(id: $0, answer: answer) } }
        }
    }

    @Test
    func `the client judges every server case as expected, or as the list of differences says`() throws {
        let cases = try Limbo.servers()
        var differences: Set<Difference> = []
        for item in cases {
            let answer = try item.answer()
            guard !answer.agrees(withValid: item.isValid) else { continue }
            differences.insert(Difference(id: item.id, answer: answer))
        }
        let listed = Set(Self.listed())
        #expect(differences.subtracting(listed) == [])
        #expect(listed.subtracting(differences) == [])
        #expect(cases.count == 9800)
        #expect(cases.count - differences.count == 9717)
    }

    @Test
    func `each case is listed once, under a reason`() {
        let ids = Self.listed().map(\.id)
        #expect(ids.count == Set(ids).count)
        #expect(Set(Limbo.differences.keys) == Set(Limbo.Reason.allCases))
    }

    @Test
    func `the faults that are left are known in number`() {
        let faults = Self.listed(where: \.isFault)
        #expect(faults.filter { $0.answer == .accepted }.count == 33)
        #expect(faults.filter { $0.answer != .accepted }.count == 0)
    }
}
