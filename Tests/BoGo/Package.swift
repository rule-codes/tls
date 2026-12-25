// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "bogo",
    platforms: [.macOS(.v27)],
    dependencies: [
        .package(path: "../.."),
        .package(url: "https://github.com/rule-codes/byte", branch: "main"),
        .package(url: "https://github.com/rule-codes/console", branch: "main"),
        .package(url: "https://github.com/rule-codes/effect-exit", branch: "main", traits: ["Dependency"]),
        .package(url: "https://github.com/rule-codes/environment", branch: "main"),
        .package(url: "https://github.com/rule-codes/either", branch: "main"),
        .package(url: "https://github.com/rule-codes/io", branch: "main"),
        .package(url: "https://github.com/rule-codes/file-system", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-1123", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-4291", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-7301", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-768", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-791", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8259", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8446", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-9525", branch: "main"),
        .package(url: "https://github.com/rule-codes/process", branch: "main", traits: ["IO"]),
        .package(url: "https://github.com/rule-codes/socket", branch: "main", traits: ["Event"]),
        .package(url: "https://github.com/rule-codes/stream", branch: "main"),
    ],
    targets: [
        .target(
            name: "BoGo",
            dependencies: [
                .product(name: "TLS", package: "tls"),
                .product(name: "Byte", package: "byte"),
                .product(name: "Either", package: "either"),
                .product(name: "File System", package: "file-system"),
                .product(name: "IO", package: "io"),
                .product(name: "IETF RFC 1123", package: "ietf-rfc-1123"),
                .product(name: "IETF RFC 4291", package: "ietf-rfc-4291"),
                .product(name: "IETF RFC 7301", package: "ietf-rfc-7301"),
                .product(name: "IETF RFC 768", package: "ietf-rfc-768"),
                .product(name: "IETF RFC 791", package: "ietf-rfc-791"),
                .product(name: "IETF RFC 8446", package: "ietf-rfc-8446"),
                .product(name: "IETF RFC 9525", package: "ietf-rfc-9525"),
                .product(name: "Socket", package: "socket"),
                .product(name: "Socket Event", package: "socket"),
                .product(name: "Stream", package: "stream"),
            ]
        ),
        .executableTarget(
            name: "BoGo Shim",
            dependencies: [
                .target(name: "BoGo"),
                .product(name: "Console", package: "console"),
                .product(name: "Effect Exit Dependency", package: "effect-exit"),
            ]
        ),
        .testTarget(
            name: "BoGo Tests",
            dependencies: [
                .target(name: "BoGo"),
                .target(name: "BoGo Shim"),
                .product(name: "Byte", package: "byte"),
                .product(name: "Environment", package: "environment"),
                .product(name: "File System", package: "file-system"),
                .product(name: "IETF RFC 8259", package: "ietf-rfc-8259"),
                .product(name: "Process", package: "process"),
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets {
    target.swiftSettings = [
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
