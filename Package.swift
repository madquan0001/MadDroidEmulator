// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "MadDroidEmulator",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "MadDroidDomain", targets: ["MadDroidDomain"]),
        .library(name: "MadDroidLocalization", targets: ["MadDroidLocalization"]),
        .library(name: "MadDroidProfile", targets: ["MadDroidProfile"]),
        .library(name: "MadDroidInput", targets: ["MadDroidInput"]),
        .library(name: "MadDroidStealth", targets: ["MadDroidStealth"]),
        .library(name: "MadDroidKernel", targets: ["MadDroidKernel"]),
        .library(name: "MadDroidInfrastructure", targets: ["MadDroidInfrastructure"]),
        .library(name: "MadDroidRenderer", targets: ["MadDroidRenderer"]),
        .library(name: "MadDroidUI", targets: ["MadDroidUI"]),
        .executable(name: "maddroid-cli", targets: ["MadDroidCLI"]),
        .executable(name: "MadDroidApp", targets: ["MadDroidApp"])
    ],
    targets: [
        .target(
            name: "MadDroidDomain"
        ),
        .target(
            name: "MadDroidLocalization",
            dependencies: ["MadDroidDomain"],
            resources: [
                .copy("Resources")
            ]
        ),
        .target(
            name: "MadDroidProfile",
            dependencies: ["MadDroidDomain"],
            resources: [
                .copy("Resources")
            ]
        ),
        .target(
            name: "MadDroidInput",
            dependencies: ["MadDroidDomain"],
            resources: [
                .copy("Resources")
            ]
        ),
        .target(
            name: "MadDroidStealth",
            dependencies: ["MadDroidDomain", "MadDroidProfile"]
        ),
        .target(
            name: "MadDroidKernel",
            dependencies: ["MadDroidDomain", "MadDroidStealth"]
        ),
        .target(
            name: "MadDroidInfrastructure",
            dependencies: ["MadDroidDomain", "MadDroidProfile", "MadDroidStealth", "MadDroidKernel"]
        ),
        .target(
            name: "MadDroidRenderer",
            dependencies: ["MadDroidDomain"],
            resources: [
                .process("Shaders")
            ]
        ),
        .target(
            name: "MadDroidUI",
            dependencies: [
                "MadDroidDomain",
                "MadDroidLocalization",
                "MadDroidProfile",
                "MadDroidInput",
                "MadDroidStealth",
                "MadDroidKernel",
                "MadDroidInfrastructure",
                "MadDroidRenderer"
            ]
        ),
        .executableTarget(
            name: "MadDroidCLI",
            dependencies: [
                "MadDroidDomain",
                "MadDroidLocalization",
                "MadDroidProfile",
                "MadDroidStealth",
                "MadDroidKernel",
                "MadDroidInfrastructure"
            ]
        ),
        .executableTarget(
            name: "MadDroidApp",
            dependencies: [
                "MadDroidDomain",
                "MadDroidLocalization",
                "MadDroidProfile",
                "MadDroidInput",
                "MadDroidStealth",
                "MadDroidKernel",
                "MadDroidInfrastructure",
                "MadDroidRenderer",
                "MadDroidUI"
            ]
        ),
        .testTarget(
            name: "MadDroidDomainTests",
            dependencies: ["MadDroidDomain"]
        ),
        .testTarget(
            name: "MadDroidLocalizationTests",
            dependencies: ["MadDroidDomain", "MadDroidLocalization"]
        ),
        .testTarget(
            name: "MadDroidProfileTests",
            dependencies: ["MadDroidDomain", "MadDroidProfile"]
        ),
        .testTarget(
            name: "MadDroidInputTests",
            dependencies: ["MadDroidDomain", "MadDroidInput"]
        ),
        .testTarget(
            name: "MadDroidStealthTests",
            dependencies: ["MadDroidDomain", "MadDroidProfile", "MadDroidStealth"]
        ),
        .testTarget(
            name: "MadDroidKernelTests",
            dependencies: ["MadDroidDomain", "MadDroidProfile", "MadDroidStealth", "MadDroidKernel", "MadDroidInfrastructure"]
        ),
        .testTarget(
            name: "MadDroidInfrastructureTests",
            dependencies: ["MadDroidDomain", "MadDroidProfile", "MadDroidStealth", "MadDroidKernel", "MadDroidInfrastructure"]
        ),
        .testTarget(
            name: "MadDroidRendererTests",
            dependencies: ["MadDroidDomain", "MadDroidRenderer"]
        )
    ]
)
