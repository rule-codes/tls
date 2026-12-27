public import Either
public import IETF_RFC_9846
public import Random

extension TLS {
    public enum Error: Swift.Error {
        case random(Random.Error)
        case cut
        case alert(IETF.RFC.`9846`.Alert.Description)
        case aborted(IETF.RFC.`9846`.Alert.Description)
        case certificate(TLS.Trust.Error)
    }

    public typealias Failure<Below: Swift.Error> = Either<Below, TLS.Error>
}

extension TLS.Error {
    var alert: IETF.RFC.`9846`.Alert.Description? {
        switch self {
        case .aborted(let description): description

        case .certificate(let failure):
            switch failure {
            case .unknownIssuer: .unknownCA
            case .signature: .decryptError
            case .unsupported: .unsupportedCertificate
            case .path(.expired), .path(.notYetValid): .certificateExpired
            case .unpinned, .distrusted: .certificateUnknown
            case .empty, .malformed, .path, .identity, .purpose, .exhausted: .badCertificate
            }

        case .random, .cut, .alert: nil
        }
    }
}

extension TLS.Error {
    static func internally<Value, Failure: Swift.Error>(_ body: () throws(Failure) -> Value) throws(Self) -> Value {
        do throws(Failure) { return try body() } catch { throw .aborted(.internalError) }
    }
}

extension Either where Right == TLS.Error, Left: Swift.Error {
    static func lifting<Value>(_ body: () throws(TLS.Error) -> Value) throws(Self) -> Value {
        do throws(TLS.Error) { return try body() } catch { throw .right(error) }
    }
}

extension TLS.Error: Swift.Equatable {}
extension TLS.Error: Swift.Hashable {}
