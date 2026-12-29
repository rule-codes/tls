extension Limbo {
    enum Reason: String, CaseIterable {
        case issuance = "RFC 5280 section 4 asks this of the authority that issues, and the path validation of section 6 does not check it."
        case baseline = "The CA/Browser Forum asks this of public authorities; the client also serves private ones."
        case commonName = "The client never reads the common name (RFC 9525 section 2), so a wrong one misleads nobody."
        case publicSuffix = "Refused only with a public suffix list, which the client does not hold (rule-codes/Issues#397)."
        case depth = "The client has one fixed depth of 10 certificates and takes no other."
        case postQuantum = "The client offers no ML-DSA signature, so it takes no ML-DSA key."
        case usage = "The leaf's keyUsage holds keyCertSign alone, and a TLS server must sign with its key."
        case laterList = "The list was issued after the moment judged; RFC 5280 section 6.3.3 asks only that its nextUpdate has not passed."
        case peerless = "The case names no host, and the client always asks for one."
    }
}

extension Limbo.Reason {
    var isFault: Bool {
        switch self {
        case .issuance, .baseline, .commonName, .publicSuffix, .depth, .postQuantum, .usage, .laterList, .peerless: false
        }
    }
}
