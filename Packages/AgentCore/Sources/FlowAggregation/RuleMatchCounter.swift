import Foundation
import PolicyEngine
import PolicyModel

/// How many history flows a rule would have blocked, judged by each row's label.
public enum RuleMatchCounter {
    /// Rows store no IP beside a hostname; it only fills `FlowFacts.ip`, and host rows are only judged by rules that
    /// never read it.
    private static let placeholderIP = IPAddress("0.0.0.0")!

    /// Host patterns are tested only against host-labelled rows and CIDRs only against IP-labelled rows, so a rule with
    /// neither counts nothing. A rule with CIDR exceptions counts no host rows, since their IP is unknown. Folded rows
    /// never count.
    public static func count(rule: NetworkRule, target: Target, rows: [FlowDelta]) -> UInt64 {
        let hostRules = rule.dest.hosts.isEmpty || rule.except?.cidrs.isEmpty == false
            ? nil : compile(rule, hosts: rule.dest.hosts, cidrs: [], target: target)
        let cidrRules = rule.dest.cidrs.isEmpty ? nil : compile(rule, hosts: [], cidrs: rule.dest.cidrs, target: target)
        var total: UInt64 = 0
        for row in rows where !row.key.isFolded {
            let address = IPAddress(row.key.endpoint)
            guard let rules = address == nil ? hostRules : cidrRules else { continue }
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

    private static func compile(_ rule: NetworkRule, hosts: [String], cidrs: [String], target: Target) -> CompiledPolicySet {
        var enforcing = rule
        enforcing.dest.hosts = hosts
        enforcing.dest.cidrs = cidrs
        enforcing.action = .block
        enforcing.ask = nil
        enforcing.audit = false
        return CompiledPolicySet(policies: [
            Policy(id: UUID(), name: "count", target: target, networkRules: [enforcing]),
        ])
    }
}
