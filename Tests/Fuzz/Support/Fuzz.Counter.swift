internal import Random

extension Fuzz {
    struct Counter: Random.Generator {
        var next: UInt8 = 0

        mutating func fill(_ bytes: inout MutableRawSpan) throws(Random.Error) {
            for index in 0..<bytes.byteCount {
                bytes.storeBytes(of: next, toByteOffset: index, as: UInt8.self)
                next &+= 1
            }
        }
    }
}
