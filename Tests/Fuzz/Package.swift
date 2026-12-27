// swift-tools-version: 6.4

import PackageDescription

let names = [
    "Fuzz Records",
    "Fuzz Server Hello",
    "Fuzz Encrypted Extensions",
    "Fuzz Certificate Request",
    "Fuzz Certificate",
    "Fuzz Certificate Verify",
    "Fuzz Server Key Exchange",
    "Fuzz Server Hello Done",
    "Fuzz Finished",
    "Fuzz New Session Ticket",
    "Fuzz Key Update",
]

let external = [
    "byte": ["Byte"],
    "stream": ["Stream"],
    "random": ["Random"],
    "ietf-rfc-1123": ["IETF RFC 1123"],
    "ietf-rfc-2104": ["IETF RFC 2104"],
    "ietf-rfc-3279": ["IETF RFC 3279"],
    "ietf-rfc-5246": ["IETF RFC 5246"],
    "ietf-rfc-5280": ["IETF RFC 5280"],
    "ietf-rfc-5288": ["IETF RFC 5288"],
    "ietf-rfc-5289": ["IETF RFC 5289"],
    "ietf-rfc-5746": ["IETF RFC 5746"],
    "ietf-rfc-5869": ["IETF RFC 5869"],
    "ietf-rfc-7301": ["IETF RFC 7301"],
    "ietf-rfc-7468": ["IETF RFC 7468"],
    "ietf-rfc-7627": ["IETF RFC 7627"],
    "ietf-rfc-7748": ["IETF RFC 7748"],
    "ietf-rfc-8422": ["IETF RFC 8422"],
    "ietf-rfc-9525": ["IETF RFC 9525"],
    "ietf-rfc-9846": ["IETF RFC 9846"],
    "iso-8824-1": ["ISO 8824-1"],
    "iso-8825-1": ["ISO 8825-1"],
    "nist-fips-186": ["NIST FIPS 186"],
    "nist-fips-197": ["NIST FIPS 197"],
    "nist-sp-800-38d": ["NIST SP 800-38D"],
]

let dependencies: [Target.Dependency] =
    [.product(name: "TLS", package: "tls")]
    + external.sorted { $0.key < $1.key }.flatMap { package, products in
        products.map { .product(name: $0, package: package) }
    }

let package = Package(
    name: "fuzz",
    platforms: [.macOS(.v27)],
    dependencies: [.package(path: "../..")]
        + external.keys.sorted().map { .package(url: "https://github.com/rule-codes/\($0)", branch: "main") },
    targets: [
        .target(name: "Fuzz Support", dependencies: dependencies, path: "Support")
    ]
        + names.map { name in
            .executableTarget(
                name: name,
                dependencies: ["Fuzz Support"],
                path: "Sources/\(name)",
                swiftSettings: [.unsafeFlags(["-parse-as-library"])],
                linkerSettings: [.unsafeFlags(["-sanitize=fuzzer"])]
            )
        },
    swiftLanguageModes: [.v6]
)
