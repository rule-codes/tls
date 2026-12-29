import Byte
import Foundation
import IETF_RFC_8259
import Testing

enum Limbo {
    static let repository = "https://github.com/C2SP/x509-limbo"
    static let commit = "815c1fbd1e84768bfb7d4b830f358a3e234a0901"
    static let licence = "Apache-2.0, a copy in Fixtures/x509-limbo LICENSE"
    static let committed = "2026-12-22T17:16:08Z"
    static let reviewed =
        "27 December 2026, the differences, and 29 December 2026, the reason publicSuffix, by Claude Code agents that did not write them"
}

extension Limbo {
    static func servers() throws -> [Case] {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures/limbo.json")
        let suite = try IETF.RFC.`8259`.Decode.parse(Data(contentsOf: file).map { Byte($0) })
        return try #require(suite["testcases"]?.array)
            .filter { $0["validation_kind"]?.string == "SERVER" }
            .map(Case.init)
    }
}
