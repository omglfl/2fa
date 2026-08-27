// swift-tools-version: 5.10

import PackageDescription

let package = Package(
    name: "TwoFaMacOS",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "TwoFaMacOS", targets: ["TwoFaMacOS"])
    ],
    targets: [
        .systemLibrary(
            name: "CSQLite3",
            path: "Sources/CSQLite3"
        ),
        .target(
            name: "CTwoFaCore",
            path: "Sources/CTwoFaCore",
            publicHeadersPath: "include"
        ),
        .target(
            name: "TwoFaCoreBridge",
            dependencies: ["CTwoFaCore"],
            path: "Sources/TwoFaCoreBridge"
        ),
        .target(
            name: "TwoFaSecureStorage",
            dependencies: ["CSQLite3", "TwoFaCoreBridge"],
            path: "Sources/TwoFaSecureStorage"
        ),
        .target(
            name: "CoreVectorValidation",
            dependencies: ["TwoFaCoreBridge"],
            path: "Tests/CoreVectorValidation"
        ),
        .target(
            name: "SecureStorageValidation",
            dependencies: ["TwoFaSecureStorage"],
            path: "Tests/SecureStorageValidation"
        ),
        .executableTarget(
            name: "TwoFaMacOS",
            dependencies: ["TwoFaCoreBridge", "TwoFaSecureStorage"],
            path: "Sources/TwoFaMacOS"
        ),
        .executableTarget(
            name: "TwoFaCoreBridgeCheck",
            dependencies: ["CoreVectorValidation"],
            path: "Tools/TwoFaCoreBridgeCheck"
        ),
        .executableTarget(
            name: "TwoFaStorageCheck",
            dependencies: ["SecureStorageValidation"],
            path: "Tools/TwoFaStorageCheck"
        ),
        .testTarget(
            name: "TwoFaCoreBridgeTests",
            dependencies: ["CoreVectorValidation", "SecureStorageValidation"],
            path: "Tests/TwoFaCoreBridgeTests"
        )
    ]
)
