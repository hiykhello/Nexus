// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let configuredRel = ProcessInfo.processInfo.environment["NEXUS_CORE_XCFRAMEWORK_PATH"]?
    .trimmingCharacters(in: .whitespacesAndNewlines)
let xcframeworkRel = (configuredRel?.isEmpty == false) ? configuredRel! : "Frameworks/NexusCore.xcframework"
let xcframeworkURL = packageDir.appendingPathComponent(xcframeworkRel)
let hasNativeXCFramework = FileManager.default.fileExists(atPath: xcframeworkURL.path)

var coreBridgeDeps: [Target.Dependency] = []
var targets: [Target] = []

if hasNativeXCFramework {
    // Self-contained dynamic NexusCoreC.framework slices already link all transitive C++/crypto dependencies.
    coreBridgeDeps.append("NexusCoreC")
    targets.append(.binaryTarget(name: "NexusCoreC", path: xcframeworkRel))
}

targets.append(contentsOf: [
    .target(
        name: "NexusCoreBridge",
        dependencies: coreBridgeDeps,
        path: "Sources/NexusCoreBridge"
    ),
    .target(
        name: "NexusSharedUI",
        dependencies: ["NexusCoreBridge"],
        path: "Sources/NexusSharedUI"
    ),
    .executableTarget(
        name: "NexusMenuBarApp",
        dependencies: ["NexusCoreBridge", "NexusSharedUI"],
        path: "Sources/NexusMenuBarApp"
    ),
    .testTarget(
        name: "NexusCoreBridgeTests",
        dependencies: ["NexusCoreBridge"],
        path: "Tests/NexusCoreBridgeTests"
    ),
])

let package = Package(
    name: "NexusApple",
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
    ],
    products: [
        .library(name: "NexusCoreBridge", targets: ["NexusCoreBridge"]),
        .library(name: "NexusSharedUI", targets: ["NexusSharedUI"]),
        .executable(name: "NexusMenuBarApp", targets: ["NexusMenuBarApp"]),
    ],
    targets: targets
)
