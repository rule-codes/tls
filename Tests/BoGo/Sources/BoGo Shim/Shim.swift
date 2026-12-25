import BoGo
import Console
import Effect_Exit_Dependency

@main
struct Shim {
    static let unsupported: Int32 = 89

    static func main() async {
        let arguments = Array(CommandLine.arguments.dropFirst())
        guard arguments != ["-is-handshaker-supported"] else { return print("No") }
        do throws(BoGo.Failure) {
            try await BoGo.Session(BoGo.Options(arguments)).run()
        } catch {
            Console.Output.error("\(error)\n")
            guard case .unsupported = error else { await Effect.Exit.perform(code: 1) }
            await Effect.Exit.perform(code: unsupported)
        }
    }
}
