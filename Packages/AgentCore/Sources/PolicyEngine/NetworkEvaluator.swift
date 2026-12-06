import Foundation
import PolicyModel

public struct RuleRef: Hashable, Codable, Sendable {
    public var policyID: UUID
    public var policyName: String
    public var ruleID: String

    public init(policyID: UUID, policyName: String, ruleID: String) {
        self.policyID = policyID
        self.policyName = policyName
        self.ruleID = ruleID
    }
}

public enum NetworkVerdict: Equatable, Sendable {
    case allow
    case block(RuleRef)
    case ask(RuleRef, AskSettings)
}

public struct NetworkDecision: Equatable, Sendable {
    public var verdict: NetworkVerdict
    public var auditHits: [RuleRef]
}

public struct CompiledPolicySet: Sendable {
    private struct Entry: Sendable {
        let ref: RuleRef
        let targets: [TargetMatch]
        let rule: CompiledRule
    }

    private let entries: [Entry]

    /// Keeps enabled policies and pre-parses their patterns. Rules with an unparseable pattern or an `ask` rule
    /// without settings, which validation rejects, are skipped.
    public init(policies: [Policy]) {
        entries = policies.filter(\.enabled).flatMap { policy in
            let targets = policy.target.match.map { target -> TargetMatch in
                if case .path(let path, let cdhash?) = target { .path(path, cdhash: cdhash.lowercased()) } else { target }
            }
            return policy.networkRules.compactMap(CompiledRule.init).map { rule in
                Entry(
                    ref: RuleRef(policyID: policy.id, policyName: policy.name, ruleID: rule.id),
                    targets: targets, rule: rule)
            }
        }.sorted {
            // The policy id only orders policies that share a name, so input order never matters.
            ($0.ref.policyName, $0.ref.ruleID, $0.ref.policyID.uuidString)
                < ($1.ref.policyName, $1.ref.ruleID, $1.ref.policyID.uuidString)
        }
    }

    /// Default allow; among matching enforcing rules `block` beats `ask`, ties go to the smallest policy name, then
    /// rule id. Matching audit rules are only reported, in that same order.
    public func evaluate(origin: FlowOrigin, flow: FlowFacts) -> NetworkDecision {
        var block: RuleRef?
        var ask: (RuleRef, AskSettings)?
        var auditHits: [RuleRef] = []
        for entry in entries where entry.rule.matches(flow) && entry.targets.contains(where: { $0.matches(origin) }) {
            if entry.rule.audit {
                auditHits.append(entry.ref)
                continue
            }
            switch entry.rule.action {
            case .block:
                if block == nil { block = entry.ref }
            case .ask(let settings):
                if ask == nil { ask = (entry.ref, settings) }
            }
        }
        let verdict: NetworkVerdict =
            if let block { .block(block) } else if let ask { .ask(ask.0, ask.1) } else { .allow }
        return NetworkDecision(verdict: verdict, auditHits: auditHits)
    }
}

private extension TargetMatch {
    func matches(_ origin: FlowOrigin) -> Bool {
        matches(origin.process) || origin.app.map(matches) == true
    }

    func matches(_ identity: ProcessIdentity) -> Bool {
        switch self {
        case .signed(let signingID, let teamID):
            identity.signingID == signingID && identity.teamID == teamID
        case .platform(let signingID):
            identity.isPlatform && identity.signingID == signingID
        case .path(let path, let cdhash):
            !identity.path.isEmpty && identity.path == path && (cdhash == nil || identity.cdhash?.lowercased() == cdhash)
        }
    }
}

private struct AddressPortMatcher: Sendable {
    let hosts: [HostPattern]
    let cidrs: [CIDR]
    let ports: [Int]

    init?(hosts: [String], cidrs: [String], ports: [Int]) {
        let parsedHosts = hosts.compactMap(HostPattern.init)
        let parsedCIDRs = cidrs.compactMap(CIDR.init)
        guard parsedHosts.count == hosts.count, parsedCIDRs.count == cidrs.count else { return nil }
        self.hosts = parsedHosts
        self.cidrs = parsedCIDRs
        self.ports = ports
    }

    func matches(_ flow: FlowFacts) -> Bool {
        // A DNS lookup carries the queried name, but the flow's destination is the resolver: treat the host as unknown,
        // or a host rule would block the resolver lookup (mDNSResponder's, attributed to the app) instead of the connection.
        let hostname = flow.port == 53 ? nil : flow.hostname
        let addressMatches = (hosts.isEmpty && cidrs.isEmpty)
            || hosts.contains { $0.matches(optional: hostname) }
            || cidrs.contains { $0.contains(flow.ip) }
        return addressMatches && (ports.isEmpty || ports.contains(flow.port))
    }
}

private struct CompiledRule: Sendable {
    enum Action: Sendable {
        case block
        case ask(AskSettings)
    }

    let id: String
    let dest: AddressPortMatcher
    let except: AddressPortMatcher?
    let transport: TransportProtocol
    let direction: TrafficDirection
    let action: Action
    let audit: Bool

    init?(_ rule: NetworkRule) {
        guard let dest = AddressPortMatcher(hosts: rule.dest.hosts, cidrs: rule.dest.cidrs, ports: rule.dest.ports)
        else { return nil }
        if let except = rule.except {
            guard let matcher = AddressPortMatcher(hosts: except.hosts, cidrs: except.cidrs, ports: except.ports)
            else { return nil }
            self.except = matcher
        } else {
            self.except = nil
        }
        switch rule.action {
        case .block:
            action = .block
        case .ask:
            guard let settings = rule.ask else { return nil }
            action = .ask(settings)
        }
        id = rule.id
        self.dest = dest
        transport = rule.dest.transport
        direction = rule.direction
        audit = rule.audit
    }

    func matches(_ flow: FlowFacts) -> Bool {
        let transportMatches = switch (transport, flow.transport) {
        case (.any, _), (.tcp, .tcp), (.udp, .udp): true
        default: false
        }
        let directionMatches = switch (direction, flow.direction) {
        case (.any, _), (.outbound, .outbound), (.inbound, .inbound): true
        default: false
        }
        return transportMatches && directionMatches && dest.matches(flow) && except?.matches(flow) != true
    }
}
