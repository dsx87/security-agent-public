import Foundation
import PolicyModel
import Testing

// MARK: - Locating Examples/policies

/// The repo root is the nearest ancestor of this file that holds `Packages/AgentCore/Package.swift`.
private func repoRoot(from file: String = #filePath) -> URL? {
    var dir = URL(fileURLWithPath: file).deletingLastPathComponent()
    while dir.path != "/" {
        if FileManager.default.fileExists(atPath: dir.appendingPathComponent("Packages/AgentCore/Package.swift").path) {
            return dir
        }
        dir = dir.deletingLastPathComponent()
    }
    return nil
}

private func examplePolicyData(_ name: String) throws -> Data {
    let root = try #require(repoRoot(), "could not find the repo root from \(#filePath)")
    return try Data(contentsOf: root.appendingPathComponent("Examples/policies/\(name)"))
}

private func decodeExample(_ name: String) throws -> Policy {
    let data = try examplePolicyData(name)
    do {
        return try PolicyCodec.decode(data)
    } catch {
        Issue.record("\(name) failed to decode: \(error.message)")
        throw error
    }
}

// MARK: - Every example decodes

@Test func examplePoliciesDecode() throws {
    let root = try #require(repoRoot(), "could not find the repo root from \(#filePath)")
    let directory = root.appendingPathComponent("Examples/policies", isDirectory: true)

    var isDirectory: ObjCBool = false
    let exists = FileManager.default.fileExists(atPath: directory.path, isDirectory: &isDirectory)
    #expect(exists && isDirectory.boolValue, "\(directory.path) is missing or not a directory")
    guard exists, isDirectory.boolValue else { return }

    let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        .filter { $0.pathExtension == "json" }
        .sorted { $0.lastPathComponent < $1.lastPathComponent }
    #expect(!files.isEmpty, "\(directory.path) holds no .json files")

    for file in files {
        do {
            _ = try PolicyCodec.decode(Data(contentsOf: file))
        } catch let error as PolicyDecodeError {
            Issue.record("\(file.lastPathComponent) failed to decode: \(error.message)")
        } catch {
            Issue.record("\(file.lastPathComponent) could not be read: \(error)")
        }
    }
}

// MARK: - Shapes the M1 check script relies on

@Test func blockCurlCidrPolicyBlocksCurlToOneOneOneOne() throws {
    let p = try decodeExample("block-curl-1.1.1.1.json")

    #expect(p.target.match == [.path("/usr/bin/curl", cdhash: nil)])
    #expect(p.networkRules.count == 1)
    let n = try #require(p.networkRules.first)
    #expect(n.action == .block)
    #expect(n.dest.cidrs == ["1.1.1.1/32"])
    #expect(n.dest.hosts.isEmpty)
}

@Test func blockExampleComPolicyTargetsCurlAndNscurlByHostOnly() throws {
    let p = try decodeExample("block-example-com.json")

    #expect(p.target.match == [
        .path("/usr/bin/curl", cdhash: nil),
        .path("/usr/bin/nscurl", cdhash: nil),
    ])
    #expect(p.networkRules.count == 1)
    let n = try #require(p.networkRules.first)
    #expect(n.action == .block)
    #expect(n.dest.hosts == ["example.com"])
    #expect(n.dest.cidrs.isEmpty)
}

@Test func askDefaultBlockPolicyTargetsCurlAndNcAsksWithFiveSecondsAndBlocksByDefault() throws {
    let p = try decodeExample("ask-default-block.json")

    #expect(p.target.match == [
        .path("/usr/bin/curl", cdhash: nil),
        .path("/usr/bin/nc", cdhash: nil),
    ])
    #expect(p.networkRules.count == 1)
    let n = try #require(p.networkRules.first)
    #expect(n.action == .ask)
    #expect(n.ask == AskSettings(timeoutSeconds: 5, defaultAnswer: .block))
    #expect(n.dest.cidrs == ["1.0.0.1/32", "9.9.9.9/32"])
}

@Test func sniBlockOpensslPolicyBlocksOpensslBySniHostOnly() throws {
    let p = try decodeExample("sni-block-openssl.json")

    #expect(p.target.match == [.path("/usr/bin/openssl", cdhash: nil)])
    #expect(p.networkRules.count == 1)
    let n = try #require(p.networkRules.first)
    #expect(n.id == "block-sni-check")
    #expect(n.action == .block)
    #expect(n.dest.hosts == ["sni-check.example"])
    #expect(n.dest.cidrs.isEmpty)
}
