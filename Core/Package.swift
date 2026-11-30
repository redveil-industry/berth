// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "BerthCore",
    platforms: [.macOS(.v15)],
    products: [.library(name: "BerthCore", targets: ["BerthCore"])],
    targets: [
        .target(name: "BerthCore", swiftSettings: [.unsafeFlags(["-warnings-as-errors"])]),
        .testTarget(name: "BerthCoreTests", dependencies: ["BerthCore"]),
    ]
)
