import TLS
import Testing

@Suite struct `Limbo Tests` {
    @Test
    func `the client judges every server case as expected, but for the cases it judges otherwise on purpose`() throws {
        let cases = try Limbo.servers()
        var differences: [Limbo.Answer: Set<String>] = [:]
        for item in cases {
            let answer = try item.answer()
            guard !answer.agrees(withValid: item.isValid) else { continue }
            differences[answer, default: []].insert(item.id)
        }
        for answer in Set(differences.keys).union(Limbo.differences.keys) {
            let found = differences[answer, default: []]
            let expected = Limbo.differences[answer, default: []]
            #expect(found.subtracting(expected) == [], "newly \(answer)")
            #expect(expected.subtracting(found) == [], "no longer \(answer)")
        }
        #expect(cases.count == 9800)
        #expect(Set(cases.map(\.id)).count == cases.count)
    }
}
