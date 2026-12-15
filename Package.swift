// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "tls",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "TLS", targets: ["TLS"])
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/stream", branch: "main"),
        .package(url: "https://github.com/rule-codes/either", branch: "main"),
        .package(url: "https://github.com/rule-codes/cardinal", branch: "main"),
        .package(url: "https://github.com/rule-codes/kernel", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8446", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-5280", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-6066", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-7301", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-7748", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-5869", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-2104", branch: "main"),
        .package(url: "https://github.com/rule-codes/nist-fips-197", branch: "main"),
        .package(url: "https://github.com/rule-codes/nist-sp-800-38d", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8017", branch: "main"),
        .package(url: "https://github.com/rule-codes/nist-fips-186-5", branch: "main"),
        .package(url: "https://github.com/rule-codes/nist-fips-180-4", branch: "main"),
        .package(url: "https://github.com/rule-codes/byte", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-7468", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-5915", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-5958", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-9525", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-5480", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-3279", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-5758", branch: "main"),
        .package(url: "https://github.com/rule-codes/iso-8824", branch: "main"),
        .package(url: "https://github.com/rule-codes/iso-8825", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-1123", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-791", branch: "main"),
        .package(url: "https://github.com/rule-codes/random", branch: "main"),
        .package(url: "https://github.com/rule-codes/time", branch: "main"),
        .package(url: "https://github.com/rule-codes/calendar", branch: "main", traits: ["Gregorian"]),
        .package(url: "https://github.com/rule-codes/file-system", branch: "main"),
        .package(url: "https://github.com/rule-codes/iso-9945", branch: "main"),
    ],
    targets: [
        .target(
            name: "TLS",
            dependencies: [
                .product(name: "Stream", package: "stream"),
                .product(name: "Either", package: "either"),
                .product(name: "Cardinal", package: "cardinal"),
                .product(name: "Kernel", package: "kernel"),
                .product(name: "IETF RFC 8446", package: "ietf-rfc-8446"),
                .product(name: "IETF RFC 5280", package: "ietf-rfc-5280"),
                .product(name: "IETF RFC 6066", package: "ietf-rfc-6066"),
                .product(name: "IETF RFC 7301", package: "ietf-rfc-7301"),
                .product(name: "IETF RFC 7748", package: "ietf-rfc-7748"),
                .product(name: "IETF RFC 5869", package: "ietf-rfc-5869"),
                .product(name: "IETF RFC 2104", package: "ietf-rfc-2104"),
                .product(name: "NIST FIPS 197", package: "nist-fips-197"),
                .product(name: "NIST SP 800-38D", package: "nist-sp-800-38d"),
                .product(name: "IETF RFC 8017", package: "ietf-rfc-8017"),
                .product(name: "NIST FIPS 186-5", package: "nist-fips-186-5"),
                .product(name: "FIPS 180-4", package: "nist-fips-180-4"),
                .product(name: "Byte", package: "byte"),
                .product(name: "IETF RFC 7468", package: "ietf-rfc-7468"),
                .product(name: "IETF RFC 5915", package: "ietf-rfc-5915"),
                .product(name: "IETF RFC 5958", package: "ietf-rfc-5958"),
                .product(name: "IETF RFC 9525", package: "ietf-rfc-9525"),
                .product(name: "IETF RFC 5480", package: "ietf-rfc-5480"),
                .product(name: "IETF RFC 3279", package: "ietf-rfc-3279"),
                .product(name: "IETF RFC 5758", package: "ietf-rfc-5758"),
                .product(name: "ISO 8824", package: "iso-8824"),
                .product(name: "ISO 8825", package: "iso-8825"),
                .product(name: "IETF RFC 1123", package: "ietf-rfc-1123"),
                .product(name: "Random", package: "random"),
                .product(name: "Time", package: "time"),
                .product(name: "Calendar Gregorian", package: "calendar"),
                .product(name: "File System", package: "file-system"),
                .product(name: "ISO 9945 Kernel Time", package: "iso-9945"),
            ]
        ),
        .testTarget(
            name: "TLS Tests",
            dependencies: [
                .target(name: "TLS"),
                .product(name: "Stream", package: "stream"),
                .product(name: "Stream Test Support", package: "stream"),
                .product(name: "Either", package: "either"),
                .product(name: "Byte", package: "byte"),
                .product(name: "IETF RFC 8446", package: "ietf-rfc-8446"),
                .product(name: "Random", package: "random"),
                .product(name: "IETF RFC 7468", package: "ietf-rfc-7468"),
                .product(name: "IETF RFC 791", package: "ietf-rfc-791"),
                .product(name: "ISO 8824", package: "iso-8824"),
                .product(name: "ISO 8825", package: "iso-8825"),
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
