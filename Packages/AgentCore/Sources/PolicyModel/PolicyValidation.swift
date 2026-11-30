import Foundation
import Network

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
        hosts.filter { !isValidHostPattern($0) }.map { .invalidHostPattern(rule: rule, $0) }
            + cidrs.filter { !isValidCIDR($0) }.map { .invalidCIDR(rule: rule, $0) }
            + ports.filter { !(1...65535).contains($0) }.map { .invalidPort(rule: rule, $0) }
    }
}

private func isValidGlob(_ glob: String) -> Bool {
    !glob.isEmpty && glob.split(separator: "/", omittingEmptySubsequences: false).allSatisfy {
        $0 == "**" || !$0.contains("**")
    }
}

private func isValidHostPattern(_ pattern: String) -> Bool {
    if pattern == "*" { return true }
    let name = pattern.hasPrefix("*.") ? pattern.utf8.dropFirst(2) : pattern.utf8[...]
    guard (1...253).contains(name.count) else { return false }
    let allowed = name.allSatisfy { byte in
        switch byte {
        case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"),
             UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "-"), UInt8(ascii: "."): true
        default: false
        }
    }
    return allowed && !name.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false).contains { $0.isEmpty }
}

private func isValidCIDR(_ cidr: String) -> Bool {
    let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
    guard (1...2).contains(parts.count), let address = parts.first else { return false }
    let maxPrefix: Int
    if address.contains(":") {
        // IPv6Address also accepts a "%interface" zone and stops at NUL; the allowlist rejects both, as the engine does.
        guard address.allSatisfy({ $0.isASCII && ($0.isHexDigit || $0 == ":" || $0 == ".") }),
              IPv6Address(String(address)) != nil
        else { return false }
        maxPrefix = 128
    } else {
        // IPv4Address accepts inet_aton shorthands ("10.0.0", "1", "0x7f.0.0.1"); require four decimal parts.
        let octets = address.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4, octets.allSatisfy({ (1...3).contains($0.count) && $0.allSatisfy(\.isASCIIDigit) }),
              IPv4Address(String(address)) != nil
        else { return false }
        maxPrefix = 32
    }
    guard parts.count == 2 else { return true }
    let prefix = parts[1]
    guard (1...3).contains(prefix.count), prefix.allSatisfy(\.isASCIIDigit), let bits = Int(prefix) else { return false }
    return bits <= maxPrefix
}

private extension Character {
    var isASCIIDigit: Bool { isASCII && isNumber }
}
