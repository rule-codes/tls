internal import Kernel
public import Random

extension TLS {
    public struct Entropy: Random.Generator {
        public init() {}

        public mutating func fill(_ bytes: inout MutableRawSpan) throws(Random.Error) {
            try Random.fill(&bytes)
        }
    }
}
