// swift-tools-version: 6.0
//
// PadVault — One-Time Pad vaults for the post-computational-hardness worst case.
// Build:  swift build -c release      Test: swift test      App bundle: make app

import PackageDescription

let strictSettings: [SwiftSetting] = [
    .enableUpcomingFeature("ExistentialAny"),
    .enableUpcomingFeature("InternalImportsByDefault"),
]

let package = Package(
    name: "PadVault",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "PadVault", targets: ["PadVault"]),
        .library(name: "PadVaultCore", targets: ["PadVaultCore"]),
    ],
    targets: [
        // Pure engine: OTP streaming, Wegman–Carter MAC, Shamir over GF(2^8),
        // entropy sources + health tests, key ledger, RAM disk + tar orchestration.
        // No dependencies beyond Foundation/Darwin — deliberately.
        .target(
            name: "PadVaultCore",
            swiftSettings: strictSettings
        ),
        // SwiftUI front end.
        .executableTarget(
            name: "PadVault",
            dependencies: ["PadVaultCore"],
            swiftSettings: strictSettings
        ),
        .testTarget(
            name: "PadVaultCoreTests",
            dependencies: ["PadVaultCore"],
            swiftSettings: strictSettings
        ),
    ]
)
