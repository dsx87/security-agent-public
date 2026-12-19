// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AgentCore",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "PolicyModel", targets: ["PolicyModel"]),
        .library(name: "PolicyEngine", targets: ["PolicyEngine"]),
        .library(name: "FlowAggregation", targets: ["FlowAggregation"]),
        .library(name: "AgentIPC", targets: ["AgentIPC"]),
        .library(name: "DaemonCore", targets: ["DaemonCore"]),
        .library(name: "FilterCore", targets: ["FilterCore"]),
    ],
    targets: [
        .target(name: "PolicyModel"),
        .target(name: "PolicyEngine", dependencies: ["PolicyModel"]),
        .target(name: "FlowAggregation", dependencies: ["PolicyEngine", "PolicyModel"]),
        .target(name: "AgentIPC", dependencies: ["PolicyModel", "PolicyEngine", "FlowAggregation"]),
        .target(name: "DaemonCore", dependencies: ["AgentIPC", "PolicyModel", "PolicyEngine", "FlowAggregation"]),
        .target(name: "FilterCore", dependencies: ["AgentIPC", "PolicyEngine", "PolicyModel", "FlowAggregation"]),
        .testTarget(name: "PolicyModelTests", dependencies: ["PolicyModel"], resources: [.copy("Fixtures")]),
        .testTarget(name: "PolicyEngineTests", dependencies: ["PolicyEngine", "PolicyModel"]),
        .testTarget(name: "FlowAggregationTests", dependencies: ["FlowAggregation", "PolicyEngine", "PolicyModel"]),
        .testTarget(name: "AgentIPCTests", dependencies: ["AgentIPC", "PolicyModel", "PolicyEngine", "FlowAggregation"]),
        .testTarget(name: "DaemonCoreTests", dependencies: ["DaemonCore", "AgentIPC", "PolicyModel", "PolicyEngine", "FlowAggregation"],
            resources: [.copy("Fixtures")]),
        .testTarget(name: "FilterCoreTests", dependencies: ["FilterCore", "AgentIPC", "PolicyModel", "PolicyEngine", "FlowAggregation"],
            exclude: ["Fixtures"]),
    ],
    swiftLanguageModes: [.v6]
)
