// swift-tools-version: 6.0
// SPDX-License-Identifier: BUSL-1.1
import PackageDescription

// The agent's logic that can be tested unsigned (plan D1, D24, D30). The app shell in `Agent/` depends only
// on the product `PPAgentCore`; the test fakes in `PPAgentTestSupport` are not a product and never ship.
let package = Package(
    name: "PPAgentCore",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "PPAgentCore", targets: ["PPAgentCore"]),
    ],
    targets: [
        .target(name: "PPAgentCore"),
        .target(name: "PPAgentTestSupport", dependencies: ["PPAgentCore"]),
        .testTarget(name: "PPAgentCoreTests", dependencies: ["PPAgentCore", "PPAgentTestSupport"]),
    ],
    swiftLanguageModes: [.v5]
)
