// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "anvil",
    platforms: [.macOS(.v27)],
    dependencies: [
        .package(path: "../.."),
        .package(url: "https://github.com/rule-codes/byte", branch: "main"),
        .package(url: "https://github.com/rule-codes/console", branch: "main"),
        .package(url: "https://github.com/rule-codes/file-system", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-1123", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-768", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-791", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8259", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-9525", branch: "main"),
        .package(url: "https://github.com/rule-codes/io", branch: "main"),
        .package(url: "https://github.com/rule-codes/process", branch: "main", traits: ["IO"]),
        .package(url: "https://github.com/rule-codes/socket", branch: "main", traits: ["Event"]),
        .package(url: "https://github.com/rule-codes/stream", branch: "main"),
    ],
    targets: [
        .executableTarget(
            name: "Anvil Client",
            dependencies: [
                .product(name: "TLS", package: "tls"),
                .product(name: "Byte", package: "byte"),
                .product(name: "Console", package: "console"),
                .product(name: "IETF RFC 1123", package: "ietf-rfc-1123"),
                .product(name: "IETF RFC 768", package: "ietf-rfc-768"),
                .product(name: "IETF RFC 791", package: "ietf-rfc-791"),
                .product(name: "IETF RFC 9525", package: "ietf-rfc-9525"),
                .product(name: "IO", package: "io"),
                .product(name: "Socket", package: "socket"),
                .product(name: "Socket Event", package: "socket"),
                .product(name: "Stream", package: "stream"),
            ]
        ),
        .testTarget(
            name: "Anvil Tests",
            dependencies: [
                .target(name: "Anvil Client"),
                .product(name: "Byte", package: "byte"),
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
