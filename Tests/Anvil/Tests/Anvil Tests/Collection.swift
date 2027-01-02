import Byte
import File_System
import IETF_RFC_8259
import Process
import Testing

enum Collection {
    static let repository = "https://github.com/tls-attacker/TLS-Anvil"
    static let version = "1.7.1"
    static let commit = "bf8bd1bb563423ef00eb9b08fd262eb33f871750"
    static let licence = "Apache-2.0; the check fetches the collection, patches it and copies nothing else of it"
    static let reviewed = "2 January 2027, the reasons of both lists, by two Claude Code sessions that did not write the lists"
    static let strength = 2
    static let port = 8443
}

extension Collection {
    struct Failed: Swift.Error, CustomStringConvertible {
        let description: String
    }

    static func execute(_ executable: String, _ arguments: [String], in directory: String) throws {
        let line = [executable] + arguments
        let output = try Process.Spawn.run(
            .init(
                executable: "env",
                arguments: ["--chdir=\(directory)"] + line,
                stdout: .pipe,
                stderr: .pipe
            )
        )
        guard case .exited(0) = output.status else {
            let text = [output.stdout, output.stderr].map { String(decoding: ($0 ?? []).suffix(4000), as: UTF8.self) }
            throw Failed(description: "\(line.joined(separator: " ")) ended with \(output.status)\n\(text.joined(separator: "\n"))")
        }
    }

    static func fetch(into directory: String) throws {
        try execute("git", ["init", "--quiet", directory], in: "/")
        try execute("git", ["remote", "add", "origin", repository], in: directory)
        try execute("git", ["fetch", "--quiet", "--depth", "1", "origin", commit], in: directory)
        try execute("git", ["checkout", "--quiet", "FETCH_HEAD"], in: directory)
        try execute("git", ["apply", fixture("anvil.patch")], in: directory)
        try execute("mvn", ["-q", "-B", "-DskipTests", "-Dspotless.apply.skip", "-Dspotless.check.skip", "package"], in: directory)
    }

    static func results(in directory: String) throws -> [String: Result] {
        let program = CommandLine.arguments[0]
        let client = program[..<(try #require(program.lastIndex(of: "/")))] + "/Anvil Client"
        try execute(
            "java",
            [
                "-jar", "apps/TLS-Anvil.jar", "-outputFolder", "\(directory)/results", "-ignoreCache", "-disableTcpDump",
                "-parallelHandshakes", "4", "-strength", "\(strength)",
                "client", "-port", "\(port)", "-triggerScript", String(client), "\(port)",
            ],
            in: directory
        )
        let runs = File.Path("\(directory)/results/results")
        return try File.Directory.Contents.list(at: File.Directory(validating: String(runs))).reduce(into: [:]) { results, entry in
            guard entry.type == .directory else { return }
            let run = try value(at: "\(String(try entry.path()))/_testRun.json")
            let identifier = try #require(run["TestId"]?.string)
            results[identifier] = try Result(#require(run["Result"]?.string))
        }
    }

    static func listed(_ name: String) throws -> [String: [String]] {
        try #require(value(at: fixture("\(name).json")).object).reduce(into: [:]) { reasons, member in
            reasons[member.key] = try #require(member.value.array).map { entry in
                let text = try #require(entry.string)
                return String(text.prefix { $0 != " " })
            }
        }
    }

    static func fixture(_ name: String) -> String {
        let parts = #filePath.split(separator: "/").dropLast(3)
        return "/" + parts.joined(separator: "/") + "/Fixtures/\(name)"
    }

    private static func value(at location: String) throws -> IETF.RFC.`8259`.Value {
        try IETF.RFC.`8259`.Decode.parse(File(File.Path(location)).read.bytes())
    }
}
