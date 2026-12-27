internal import Byte
internal import IETF_RFC_9846

extension Fuzz {
    final class Peer {
        enum Stage {
            case hello
            case retry
            case client(Fuzz.Legacy)
            case closed
        }

        let plan: Fuzz.Plan
        var received: [Byte] = []
        var parsed = 0
        var outbox: [Byte] = []
        var sent = 0
        var stage = Stage.hello
        var transcript: [Byte] = []
        var honest: [Byte] = []

        init(_ plan: Fuzz.Plan) {
            self.plan = plan
            if plan.raw {
                outbox = plan.input
                stage = .closed
            }
        }
    }
}

extension Fuzz.Peer {
    func queued() -> Byte? {
        guard sent < outbox.count else { return nil }
        defer { sent += 1 }
        return outbox[sent]
    }

    func next() -> Byte? {
        if let byte = queued() { return byte }
        advance()
        return queued()
    }

    func record() -> (type: UInt8, fragment: [Byte])? {
        guard received.count >= parsed + 5 else { return nil }
        let length = Int(received[parsed + 3].underlying) << 8 | Int(received[parsed + 4].underlying)
        guard received.count >= parsed + 5 + length else { return nil }
        defer { parsed += 5 + length }
        return (received[parsed].underlying, Array(received[(parsed + 5)..<(parsed + 5 + length)]))
    }

    func clientHello() -> (bytes: [Byte], hello: IETF.RFC.`9846`.Handshake.ClientHello)? {
        while let record = record() {
            guard record.type == 22, record.fragment.count > 4 else { continue }
            do {
                return (record.fragment, try IETF.RFC.`9846`.Handshake.ClientHello(binary: Array(record.fragment.dropFirst(4))))
            } catch {
                preconditionFailure("the client sends a ClientHello that does not read")
            }
        }
        return nil
    }

    func plain(_ type: UInt8, _ content: [Byte], piece: Int) {
        var start = 0
        repeat {
            let end = start + min(piece, content.count - start, 16_384)
            outbox += Fuzz.Keys.header(type, length: end - start) + content[start..<end]
            start = end
        } while start < content.count
    }

    func sealed(_ type: UInt8, _ content: [Byte], _ keys: inout Fuzz.Keys, piece: Int) {
        var start = 0
        repeat {
            let end = start + min(piece, content.count - start, 16_384)
            outbox += keys.seal(Array(content[start..<end]), type: type)
            start = end
        } while start < content.count
    }

    func inner(_ keys: inout Fuzz.Keys) {
        var rest = plan.input[...]
        while rest.count >= 2 {
            let type = rest.removeFirst().underlying
            let count = Int(rest.removeFirst().underlying)
            let content = Array(rest.prefix(count))
            rest = rest.dropFirst(count)
            outbox += keys.seal(content, type: type)
        }
    }

    func advance() {
        switch stage {
        case .hello, .retry: if plan.legacy { legacy() } else { modern() }
        case .client(let state): finish(state)
        case .closed: return
        }
    }
}
