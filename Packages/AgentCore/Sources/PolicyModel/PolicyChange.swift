import Foundation

/// What a policy change did, stored as an audit entry's detail. Rule ids are sorted.
public struct PolicyChangeSummary: Codable, Equatable, Sendable {
    public var addedRules: [String]
    public var removedRules: [String]
    /// Rules that differ in anything other than `audit`; an `audit` flip is listed in
    /// `auditToEnforce` / `enforceToAudit` instead.
    public var changedRules: [String]
    /// On edit, the new state only when it changed; on create, the new state; on delete, nil.
    public var enabled: Bool?
    public var auditToEnforce: [String]
    public var enforceToAudit: [String]
    /// Only on edit; false on create and delete.
    public var targetChanged: Bool
    public var name: String

    public init(
        addedRules: [String] = [], removedRules: [String] = [], changedRules: [String] = [], enabled: Bool? = nil,
        auditToEnforce: [String] = [], enforceToAudit: [String] = [], targetChanged: Bool = false, name: String
    ) {
        self.addedRules = addedRules
        self.removedRules = removedRules
        self.changedRules = changedRules
        self.enabled = enabled
        self.auditToEnforce = auditToEnforce
        self.enforceToAudit = enforceToAudit
        self.targetChanged = targetChanged
        self.name = name
    }

    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
}

public enum PolicyChange {
    private enum Rule: Equatable {
        case file(FileRule)
        case network(NetworkRule)
    }

    /// `old` nil is a create, `new` nil a delete.
    public static func summary(old: Policy?, new: Policy?) -> PolicyChangeSummary {
        let before = rules(old)
        let after = rules(new)
        var changed: [String] = []
        var auditToEnforce: [String] = []
        var enforceToAudit: [String] = []
        for (id, was) in before {
            guard let now = after[id] else { continue }
            if was.rule != now.rule { changed.append(id) }
            if was.audit && !now.audit { auditToEnforce.append(id) }
            if !was.audit && now.audit { enforceToAudit.append(id) }
        }
        let enabled: Bool? =
            switch (old, new) {
            case (let old?, let new?): old.enabled == new.enabled ? nil : new.enabled
            case (nil, let new?): new.enabled
            default: nil
            }
        return PolicyChangeSummary(
            addedRules: after.keys.filter { before[$0] == nil }.sorted(),
            removedRules: before.keys.filter { after[$0] == nil }.sorted(),
            changedRules: changed.sorted(),
            enabled: enabled,
            auditToEnforce: auditToEnforce.sorted(),
            enforceToAudit: enforceToAudit.sorted(),
            targetChanged: old != nil && new != nil && old?.target != new?.target,
            name: new?.name ?? old?.name ?? "")
    }

    /// Each rule with `audit` cleared, so `rule` compares everything else.
    private static func rules(_ policy: Policy?) -> [String: (audit: Bool, rule: Rule)] {
        guard let policy else { return [:] }
        let file = policy.fileRules.map { rule in
            var cleared = rule
            cleared.audit = false
            return (rule.id, (audit: rule.audit, rule: Rule.file(cleared)))
        }
        let network = policy.networkRules.map { rule in
            var cleared = rule
            cleared.audit = false
            return (rule.id, (audit: rule.audit, rule: Rule.network(cleared)))
        }
        return Dictionary(file + network, uniquingKeysWith: { first, _ in first })
    }
}
