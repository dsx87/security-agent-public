import Foundation
import PolicyEngine
import PolicyModel

/// What an audit file rule made from a Monitor Files row can target and match.
public struct FileRuleDraft: Sendable {
    public struct Scope: Equatable, Sendable {
        public enum Kind: Sendable {
            case file, folder, custom
        }

        public let kind: Kind
        /// For `custom`, the text the pattern field starts with.
        public let pattern: String
    }

    /// The entry a new policy targets; existing policies are offered when their target contains it.
    public let targetEntry: TargetMatch
    /// A new policy for a platform binary must set `acknowledge_platform`.
    public var isPlatform: Bool {
        if case .platform = targetEntry { true } else { false }
    }
    public let appName: String
    /// This file, this folder (omitted when the folder is `/`), then a custom pattern. A path under `home` is written
    /// as `~/…`.
    public let scopes: [Scope]
    /// The row's op, the default for the rule's ops.
    public let op: FileOp

    /// Nil for a folded row or an identity without a signing id or path. A helper's row targets its responsible app.
    /// `home` is the home of the row's process user.
    public init?(key: FileKey, home: String?) {
        guard !key.isFolded else { return nil }
        let identity = key.origin.app ?? key.origin.process
        guard let targetEntry = identity.targetEntry else { return nil }
        self.targetEntry = targetEntry
        appName = DisplayName.forIdentity(identity)
        op = key.op
        let homeParts = home.map(Self.components) ?? []
        let parts = Self.components(key.path)
        // A literal `*` in a path acts as a wildcard, since `PathGlob` has no escape. Rules are audit only, and the
        // sheet shows the exact pattern it saves.
        let file = Scope(kind: .file, pattern: Self.written(parts, home: homeParts))
        let folder = parts.count > 1
            ? Scope(kind: .folder, pattern: Self.written(Array(parts.dropLast()), home: homeParts) + "/**") : nil
        scopes = [file] + (folder.map { [$0] } ?? []) + [Scope(kind: .custom, pattern: (folder ?? file).pattern)]
    }

    public func existingPolicies(in policies: [Policy]) -> [Policy] {
        policies.filter { $0.target.match.contains(targetEntry) }
    }

    /// An audit block rule; its id is unique within `policy`.
    public func rule(paths: [String], ops: [FileOp], in policy: Policy?) -> FileRule {
        FileRule(
            id: RuleDraft.uniqueID(label: "file", in: policy), paths: paths, ops: ops, action: .block, audit: true)
    }

    public func newPolicy(id: UUID, name: String, rule: FileRule) -> Policy {
        Policy(
            id: id, name: name, acknowledgePlatform: isPlatform, target: Target(match: [targetEntry]),
            fileRules: [rule])
    }

    private static func components(_ path: String) -> [Substring] {
        path.split(separator: "/")
    }

    /// `~` and the rest when `parts` start with every component of a non-root home, else the absolute path.
    private static func written(_ parts: [Substring], home: [Substring]) -> String {
        guard !home.isEmpty, parts.starts(with: home) else { return "/" + parts.joined(separator: "/") }
        return (["~"] + parts.dropFirst(home.count)).joined(separator: "/")
    }
}
