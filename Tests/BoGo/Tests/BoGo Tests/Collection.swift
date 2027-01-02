import Byte
import File_System
import IETF_RFC_8259
import Process
import Testing

enum Collection {
    static let repository = "https://github.com/google/boringssl"
    static let commit = "9ad24e37bd811266de61a78e96e79b115c74ce1a"
    static let licence = "Apache-2.0; the check fetches the collection and copies nothing of it"
    static let go = "go1.27.4"
    static let reviewed = "27 December 2026, both lists of differences, by a Claude Code session that did not write them; not yet HelloRetryRequestVersionMismatch-TLS13, added on 2 January 2027"
}

extension Collection {
    struct Failed: Swift.Error, CustomStringConvertible {
        let description: String
    }

    static func execute(_ executable: String, _ arguments: [String], in directory: String? = nil, ending codes: Set<Int32> = [0]) throws {
        let line = [executable] + arguments
        let output = try Process.Spawn.run(
            .init(
                executable: "env",
                arguments: (directory.map { ["--chdir=\($0)"] } ?? []) + ["GOTOOLCHAIN=\(go)"] + line,
                stdout: .pipe,
                stderr: .pipe
            )
        )
        guard case .exited(let code) = output.status, codes.contains(code) else {
            let text = [output.stdout, output.stderr].map { String(decoding: ($0 ?? []).suffix(4000), as: UTF8.self) }
            throw Failed(description: "\(line.joined(separator: " ")) ended with \(output.status)\n\(text.joined(separator: "\n"))")
        }
    }

    static func fetch(into directory: String) throws {
        let folders = ["/go.mod", "/go.sum", "/ssl/test/runner/", "/util/testresult/"]
        try execute("git", ["init", "--quiet", directory])
        try execute("git", ["-C", directory, "remote", "add", "origin", repository])
        try execute("git", ["-C", directory, "sparse-checkout", "set", "--no-cone"] + folders)
        try execute("git", ["-C", directory, "fetch", "--quiet", "--depth", "1", "--filter=blob:none", "origin", commit])
        try execute("git", ["-C", directory, "checkout", "--quiet", "FETCH_HEAD"])
        try execute("go", ["test", "-c", "-o", "\(directory)/collection", "."], in: "\(directory)/ssl/test/runner")
    }

    static func results(in directory: String) throws -> [String: Result] {
        let program = CommandLine.arguments[0]
        let shim = program[..<(try #require(program.lastIndex(of: "/")))] + "/BoGo Shim"
        try execute(
            "\(directory)/collection",
            [
                "-shim-path", String(shim), "-shim-config", fixture("errors"), "-allow-unimplemented", "-pipe",
                "-json-output", "\(directory)/results.json",
            ],
            in: "\(directory)/ssl/test/runner",
            ending: [0, 1]
        )
        return try #require(value(at: "\(directory)/results.json")["tests"]?.object).reduce(into: [:]) { results, member in
            results[member.key] = try Result(#require(member.value["actual"]?.string))
        }
    }

    static func listed(_ name: String) throws -> [String: [String]] {
        try #require(value(at: fixture(name)).object).reduce(into: [:]) { reasons, member in
            reasons[member.key] = try #require(member.value.array).map { try #require($0.string) }
        }
    }

    static func fixture(_ name: String) -> String {
        let parts = #filePath.split(separator: "/").dropLast(3)
        return "/" + parts.joined(separator: "/") + "/Fixtures/\(name).json"
    }

    private static func value(at location: String) throws -> IETF.RFC.`8259`.Value {
        try IETF.RFC.`8259`.Decode.parse(File(File.Path(location)).read.bytes())
    }
}
