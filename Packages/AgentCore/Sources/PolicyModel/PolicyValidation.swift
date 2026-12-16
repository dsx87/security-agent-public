import Foundation

public enum PolicyValidationError: Error, Equatable {
    case unsupportedSchemaVersion(Int), emptyName, emptyTarget, platformNotAcknowledged
    case duplicateRuleID(String), unsupported(String)
    case fileRuleMustBeAudit(rule: String), emptyPaths(rule: String), emptyOps(rule: String), invalidGlob(rule: String, String)
    case askSettingsMissing(rule: String), askTimeoutOutOfRange(rule: String, Int)
    case invalidCIDR(rule: String, String), invalidPort(rule: String, Int), invalidHostPattern(rule: String, String)
    case emptyException(rule: String)
    case invalidCDHash(String)
}

extension PolicyDocument {
    func validationErrors() -> [PolicyValidationError] {
        var errors: [PolicyValidationError] = []
        if policy.schemaVersion != 1 { errors.append(.unsupportedSchemaVersion(policy.schemaVersion)) }
        if policy.name.isEmpty { errors.append(.emptyName) }
        if policy.target.match.isEmpty && !hasFenceEntry { errors.append(.emptyTarget) }
        let hasPlatformEntry = policy.target.match.contains { if case .platform = $0 { true } else { false } }
        if hasPlatformEntry && !policy.acknowledgePlatform { errors.append(.platformNotAcknowledged) }
        for case .path(_, let cdhash?) in policy.target.match
        where cdhash.utf8.count != 40 || !cdhash.allSatisfy({ $0.isASCII && $0.isHexDigit }) {
            errors.append(.invalidCDHash(cdhash))
        }
        if locked { errors.append(.unsupported("locked")) }
        if hasFenceEntry { errors.append(.unsupported("fence target")) }

        var seen: Set<String> = []
        var reported: Set<String> = []
        for id in policy.fileRules.map(\.id) + policy.networkRules.map(\.id) where !seen.insert(id).inserted {
            if reported.insert(id).inserted { errors.append(.duplicateRuleID(id)) }
        }

        for (index, rule) in policy.fileRules.enumerated() {
            if isAlertFileRule.indices.contains(index), isAlertFileRule[index] { errors.append(.unsupported("alert action")) }
            if !rule.audit { errors.append(.fileRuleMustBeAudit(rule: rule.id)) }
            if rule.paths.isEmpty { errors.append(.emptyPaths(rule: rule.id)) }
            if rule.ops.isEmpty { errors.append(.emptyOps(rule: rule.id)) }
            for glob in rule.paths + rule.except where !isValidGlob(glob) {
                errors.append(.invalidGlob(rule: rule.id, glob))
            }
        }

        for (index, rule) in policy.networkRules.enumerated() {
            if isAlertNetworkRule.indices.contains(index), isAlertNetworkRule[index] { errors.append(.unsupported("alert action")) }
            errors += addressErrors(rule: rule.id, hosts: rule.dest.hosts, cidrs: rule.dest.cidrs, ports: rule.dest.ports)
            if let except = rule.except {
                if except.hosts.isEmpty && except.cidrs.isEmpty && except.ports.isEmpty {
                    errors.append(.emptyException(rule: rule.id))
                }
                errors += addressErrors(rule: rule.id, hosts: except.hosts, cidrs: except.cidrs, ports: except.ports)
            }
            if rule.action == .ask {
                if let ask = rule.ask {
                    if !(5...60).contains(ask.timeoutSeconds) {
                        errors.append(.askTimeoutOutOfRange(rule: rule.id, ask.timeoutSeconds))
                    }
                } else {
                    errors.append(.askSettingsMissing(rule: rule.id))
                }
            }
        }
        return errors
    }

    private func addressErrors(rule: String, hosts: [String], cidrs: [String], ports: [Int]) -> [PolicyValidationError] {
        hosts.filter { HostPattern($0) == nil }.map { .invalidHostPattern(rule: rule, $0) }
            + cidrs.filter { CIDR($0) == nil }.map { .invalidCIDR(rule: rule, $0) }
            + ports.filter { !(1...65535).contains($0) }.map { .invalidPort(rule: rule, $0) }
    }
}

func isValidGlob(_ glob: String) -> Bool {
    let anchored = glob == "~" || glob == "**" || glob.hasPrefix("/") || glob.hasPrefix("~/") || glob.hasPrefix("**/")
    return anchored && glob.split(separator: "/", omittingEmptySubsequences: false).allSatisfy {
        $0 == "**" || !$0.contains("**")
    }
}
