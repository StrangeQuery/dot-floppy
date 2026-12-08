// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FloppynetKit",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "FloppynetKit", targets: ["FloppynetKit"]),
    ],
    targets: [
        .target(name: "FloppynetKit"),
        .testTarget(name: "FloppynetKitTests", dependencies: ["FloppynetKit"]),
    ]
)
