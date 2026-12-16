import Foundation
import PolicyModel

public struct CompiledFileRules: Sendable {
    private struct Entry: Sendable {
        let ref: RuleRef
        let targets: [TargetMatch]
        let ops: Set<FileOp>
        let paths: [PathGlob]
        let except: [PathGlob]
    }

    private let entries: [Entry]

    /// Keeps enabled policies' file rules. A rule with an unparseable glob, which validation rejects, is skipped.
    public init(policies: [Policy]) {
        entries = policies.filter(\.enabled).flatMap { policy in
            let targets = policy.target.match.map { target -> TargetMatch in
                if case .path(let path, let cdhash?) = target { .path(path, cdhash: cdhash.lowercased()) } else { target }
            }
            return policy.fileRules.compactMap { rule -> Entry? in
                let paths = rule.paths.compactMap(PathGlob.init)
                let except = rule.except.compactMap(PathGlob.init)
                guard paths.count == rule.paths.count, except.count == rule.except.count else { return nil }
                return Entry(
                    ref: RuleRef(policyID: policy.id, policyName: policy.name, ruleID: rule.id),
                    targets: targets, ops: Set(rule.ops), paths: paths, except: except)
            }
        }
    }

    /// One ref per matching rule: its target matches the process or its app, `op` is listed, and `path` matches one of
    /// its paths and none of its exceptions.
    public func matches(origin: FlowOrigin, op: FileOp, path: String, home: String?) -> [RuleRef] {
        entries.filter { entry in
            entry.ops.contains(op)
                && entry.targets.contains { $0.matches(origin) }
                && entry.paths.contains { $0.matches(path, home: home) }
                && !entry.except.contains { $0.matches(path, home: home) }
        }.map(\.ref)
    }
}
