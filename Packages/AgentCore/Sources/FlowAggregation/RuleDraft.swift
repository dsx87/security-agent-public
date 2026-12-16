import Foundation
import PolicyEngine
import PolicyModel

/// What a rule made from a Monitor row can target and block.
public struct RuleDraft: Sendable {
    public struct DestinationChoice: Equatable, Sendable {
        public enum Kind: Sendable {
            case host, domain, address, network
        }

        public let kind: Kind
        public let dest: Destination
    }

    /// The entry a new policy targets; existing policies are offered when their target contains it.
    public let targetEntry: TargetMatch
    /// A new policy for a platform binary must set `acknowledge_platform`.
    public var isPlatform: Bool {
        if case .platform = targetEntry { true } else { false }
    }
    public let appName: String
    /// Empty when the endpoint is neither an IP nor an acceptable host pattern.
    public let destinations: [DestinationChoice]
    let direction: TrafficDirection

    /// Nil for a folded row or an identity without a signing id or path. A helper's row targets its responsible app.
    public init?(key: FlowKey) {
        guard !key.isFolded else { return nil }
        let identity = key.origin.app ?? key.origin.process
        if identity.isPlatform, let signingID = identity.signingID, !signingID.isEmpty {
            targetEntry = .platform(signingID: signingID)
        } else if !identity.isPlatform, let signingID = identity.signingID, !signingID.isEmpty,
                  let teamID = identity.teamID, !teamID.isEmpty {
            targetEntry = .signed(signingID: signingID, teamID: teamID)
        } else if !identity.path.isEmpty {
            targetEntry = .path(identity.path, cdhash: nil)
        } else {
            return nil
        }
        appName = DisplayName.forIdentity(identity)
        destinations = Self.destinationChoices(endpoint: key.endpoint)
        direction = switch key.direction {
        case .outbound: .outbound
        case .inbound: .inbound
        }
    }

    public func existingPolicies(in policies: [Policy]) -> [Policy] {
        policies.filter { $0.target.match.contains(targetEntry) }
    }

    /// An audit rule for any port and protocol; its id is unique within `policy`.
    public func rule(_ choice: DestinationChoice, action: NetworkAction, in policy: Policy?) -> NetworkRule {
        NetworkRule(
            id: Self.uniqueID(for: choice, in: policy), dest: choice.dest, direction: direction, action: action,
            ask: action == .ask ? AskSettings(timeoutSeconds: 30, defaultAnswer: .block) : nil, audit: true)
    }

    public func newPolicy(id: UUID, name: String, rule: NetworkRule) -> Policy {
        Policy(
            id: id, name: name, acknowledgePlatform: isPlatform, target: Target(match: [targetEntry]),
            networkRules: [rule])
    }

    private static func destinationChoices(endpoint: String) -> [DestinationChoice] {
        if let address = IPAddress(endpoint) {
            let isV4 = address.bytes.count == 4
            var choices = [DestinationChoice(kind: .address, dest: Destination(cidrs: ["\(address)/\(isV4 ? 32 : 128)"]))]
            if let network = networkText(address) {
                choices.append(DestinationChoice(kind: .network, dest: Destination(cidrs: [network])))
            }
            return choices
        }
        guard HostPattern(endpoint) != nil, endpoint != "*", !endpoint.hasPrefix("*.") else { return [] }
        let labels = endpoint.split(separator: ".")
        let domain = labels.count >= 3 ? labels.dropFirst().joined(separator: ".") : endpoint
        return [
            DestinationChoice(kind: .host, dest: Destination(hosts: [endpoint])),
            DestinationChoice(kind: .domain, dest: Destination(hosts: [domain, "*.\(domain)"])),
        ]
    }

    /// The /24 or /64 holding `address`, written as its network address.
    private static func networkText(_ address: IPAddress) -> String? {
        let bytes = address.bytes
        if bytes.count == 4 {
            return "\(bytes[0]).\(bytes[1]).\(bytes[2]).0/24"
        }
        let groups = stride(from: 0, to: 8, by: 2).map { String(UInt16(bytes[$0]) << 8 | UInt16(bytes[$0 + 1]), radix: 16) }
        // Round trip through IPAddress for the canonical (compressed) IPv6 text.
        return IPAddress(groups.joined(separator: ":") + "::").map { "\($0)/64" }
    }

    private static func uniqueID(for choice: DestinationChoice, in policy: Policy?) -> String {
        let pattern = choice.dest.hosts.first ?? choice.dest.cidrs.first ?? ""
        let sanitized = String(String.UnicodeScalarView(pattern.lowercased().unicodeScalars.map { scalar in
            scalar.isASCII && (scalar.properties.isAlphabetic || ("0"..."9").contains(scalar) || scalar == "." || scalar == "-")
                ? scalar : "-"
        }))
        let base = "sel-\(sanitized)"
        let taken = Set((policy?.networkRules.map(\.id) ?? []) + (policy?.fileRules.map(\.id) ?? []))
        guard taken.contains(base) else { return base }
        var suffix = 2
        while taken.contains("\(base)-\(suffix)") { suffix += 1 }
        return "\(base)-\(suffix)"
    }
}
