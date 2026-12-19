import Foundation
import PolicyEngine
import PolicyModel

/// How many history flows a rule would have blocked, judged by each row's label.
public enum RuleMatchCounter {
    /// Rows store no IP beside a hostname; it only fills `FlowFacts.ip`, and host rows are only judged by rules that
    /// never read it.
    private static let placeholderIP = IPAddress("0.0.0.0")!

    /// Host patterns are tested only against host-labelled rows and CIDRs only against IP-labelled rows. Folded rows
    /// never count. The counter takes single-kind drafts (hosts or CIDRs) without exceptions, as `RuleDraft.rule`
    /// produces.
    public static func count(rule: NetworkRule, target: Target, rows: [FlowDelta]) -> UInt64 {
        let rules = compile(rule, target: target)
        var total: UInt64 = 0
        for row in rows where !row.key.isFolded {
            let address = IPAddress(row.key.endpoint)
            guard (address == nil) == rule.dest.cidrs.isEmpty else { continue }
            let flow = FlowFacts(
                hostname: address == nil ? row.key.endpoint : nil, ip: address ?? placeholderIP, port: row.key.port,
                transport: row.key.transport, direction: row.key.direction)
            guard case .block = rules.evaluate(origin: row.key.origin, flow: flow).verdict else { continue }
            total = total.addingSaturating(row.stats.allowedFlows)
                .addingSaturating(row.stats.blockedFlows)
                .addingSaturating(row.stats.wouldBlockFlows)
        }
        return total
    }

    private static func compile(_ rule: NetworkRule, target: Target) -> CompiledPolicySet {
        var enforcing = rule
        enforcing.action = .block
        enforcing.ask = nil
        enforcing.audit = false
        return CompiledPolicySet(policies: [
            Policy(id: UUID(), name: "count", target: target, networkRules: [enforcing]),
        ])
    }
}

/// How many history file events a file rule would have matched.
public enum FileRuleMatchCounter {
    /// Folded rows never count. `home` gives the home of a row's process user, for `~` patterns.
    public static func count(rule: FileRule, target: Target, rows: [FileRow], home: (UInt32) -> String?) -> UInt64 {
        let rules = CompiledFileRules(policies: [Policy(id: UUID(), name: "count", target: target, fileRules: [rule])])
        var total: UInt64 = 0
        for row in rows where !row.key.isFolded {
            let key = row.key
            guard !rules.matches(origin: key.origin, op: key.op, path: key.path, home: home(key.origin.process.uid))
                .isEmpty
            else { continue }
            total = total.addingSaturating(row.stats.count)
        }
        return total
    }
}
