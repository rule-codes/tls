import TLS

extension Limbo {
    static let differences: [Reason: [Answer: [String]]] = [
        .anchorLimits: [
            .accepted: [
                "pathological::nc-dos-1",
                "pathological::nc-dos-2",
                "rfc5280::ca-empty-subject",
                "rfc5280::nc::excluded-dns-match-second",
                "rfc5280::nc::excluded-ipv4-match",
                "rfc5280::nc::excluded-ipv6-match",
                "rfc5280::nc::excluded-match-permitted-and-excluded",
                "rfc5280::nc::excluded-self-issued-leaf",
                "rfc5280::nc::intermediate-with-san-rejected-by-root-nc",
                "rfc5280::nc::invalid-dnsname-leading-period",
                "rfc5280::nc::invalid-dnsname-wildcard",
                "rfc5280::nc::invalid-ipv4-address",
                "rfc5280::nc::invalid-ipv6-address",
                "rfc5280::nc::permitted-ip-mismatch",
                "rfc5280::root-inconsistent-ca-extensions",
                "rfc5280::root-missing-basic-constraints",
                "rfc5280::unknown-critical-extension-root",
                "rfc5280::validity::expired-root",
            ]
        ],
        .revocation: [
            .accepted: [
                "rfc5280::crl::crl-invalid-signature",
                "rfc5280::crl::crl-unknown-critical-extension",
                "rfc5280::crl::crl-validity-no-overlap",
                "rfc5280::crl::crl-wrong-signing-key",
                "rfc5280::crl::crlnumber-critical",
                "rfc5280::crl::crlnumber-missing",
                "rfc5280::crl::entry-unknown-critical-extension",
                "rfc5280::crl::entry-unknown-noncritical-extension",
                "rfc5280::crl::issuer-missing-crlsign",
                "rfc5280::crl::next-update-in-past",
                "rfc5280::crl::revocation-date-before-not-before",
                "rfc5280::crl::revocation-date-in-future",
                "rfc5280::crl::revoked-certificate-with-crl",
                "rfc5280::crl::this-update-in-future",
                "webpki::crl::crl-duplicate-revoked-serial",
            ]
        ],
        .issuance: [
            .accepted: [
                "rfc5280::aki::critical-aki",
                "rfc5280::aki::cross-signed-root-missing-aki",
                "rfc5280::aki::intermediate-missing-aki",
                "rfc5280::aki::leaf-missing-aki",
                "rfc5280::ee-critical-aia-invalid",
                "rfc5280::leaf-ku-keycertsign",
                "rfc5280::nc::not-allowed-in-ee-critical",
                "rfc5280::nc::not-allowed-in-ee-noncritical",
                "rfc5280::nc::permitted-dns-match-noncritical",
                "rfc5280::pc::ica-noncritical-pc",
                "rfc5280::root-non-critical-basic-constraints",
                "rfc5280::san::noncritical-with-empty-subject",
                "rfc5280::serial::too-long",
                "rfc5280::serial::zero",
                "rfc5280::ski::critical-ski",
                "rfc5280::ski::intermediate-missing-ski",
                "rfc5280::ski::root-missing-ski",
            ]
        ],
        .baseline: [
            .accepted: [
                "webpki::aki::root-with-aki-all-fields",
                "webpki::aki::root-with-aki-authoritycertissuer",
                "webpki::aki::root-with-aki-authoritycertserialnumber",
                "webpki::aki::root-with-aki-missing-keyidentifier",
                "webpki::aki::root-with-aki-ski-mismatch",
                "webpki::ee-basicconstraints-ca",
                "webpki::eku::ee-anyeku",
                "webpki::eku::ee-critical-eku",
                "webpki::eku::ee-without-eku",
                "webpki::eku::root-has-eku",
                "webpki::forbidden-rsa-key-not-divisible-by-8-in-leaf",
                "webpki::forbidden-rsa-not-divisible-by-8-in-root",
                "webpki::malformed-aia",
                "webpki::san::san-critical-with-nonempty-subject",
            ]
        ],
        .commonName: [
            .accepted: [
                "webpki::cn::case-mismatch",
                "webpki::cn::ipv4-hex-mismatch",
                "webpki::cn::ipv4-leading-zeros-mismatch",
                "webpki::cn::ipv6-non-rfc5952-mismatch",
                "webpki::cn::ipv6-uncompressed-mismatch",
                "webpki::cn::ipv6-uppercase-mismatch",
                "webpki::cn::not-in-san",
                "webpki::cn::punycode-not-in-san",
                "webpki::cn::utf8-vs-punycode-mismatch",
            ]
        ],
        .publicSuffix: [
            .accepted: [
                "webpki::san::public-suffix-multi-label-wildcard-san",
                "webpki::san::public-suffix-wildcard-san",
            ]
        ],
        .depth: [
            .accepted: [
                "pathlen::max-chain-depth-0-exhausted",
                "pathlen::max-chain-depth-1-exhausted",
            ]
        ],
        .postQuantum: [
            .refused(.unsupported): [
                "rfc9881::ml-dsa-44",
                "rfc9881::ml-dsa-65",
                "rfc9881::ml-dsa-87",
            ]
        ],
        .usage: [
            .refused(.purpose): [
                "pathlen::validation-ignores-pathlen-in-leaf",
                "rfc5280::ca-as-leaf",
            ]
        ],
        .peerless: [
            .unasked: [
                "rfc5280::nc::permitted-dn-match"
            ]
        ],
    ]
}
