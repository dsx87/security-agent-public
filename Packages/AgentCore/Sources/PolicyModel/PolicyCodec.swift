import Foundation

public enum PolicyDecodeError: Error, Equatable {
    case tooLarge
    case malformed(String)
    case invalid([PolicyValidationError])

    /// Shown to the user, whichever side rejects the file.
    public var message: String {
        switch self {
        case .tooLarge: "The policy is larger than 1 MiB."
        case .malformed(let detail): "The policy is not valid JSON: \(detail)"
        case .invalid(let errors): "The policy is invalid: " + errors.map { String(describing: $0) }.joined(separator: "; ")
        }
    }
}

public enum PolicyEncodeError: Error, Equatable {
    /// The output would exceed `PolicyCodec.maxBytes`, so `decode` could not read it back.
    case tooLarge
}

public enum PolicyCodec {
    public static let maxBytes = 1_048_576

    public static func decode(_ data: Data) throws(PolicyDecodeError) -> Policy {
        guard data.count <= maxBytes else { throw .tooLarge }
        let document: PolicyDocument
        do {
            document = try JSONDecoder().decode(PolicyDocument.self, from: data)
        } catch let error as DecodingError {
            throw .malformed(describe(error))
        } catch {
            throw .malformed(error.localizedDescription)
        }
        let errors = document.validationErrors()
        guard errors.isEmpty else { throw .invalid(errors) }
        return document.policy
    }

    public static func encode(_ policy: Policy) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(policy)
        guard data.count <= maxBytes else { throw PolicyEncodeError.tooLarge }
        return data
    }

    private static func describe(_ error: DecodingError) -> String {
        func path(_ codingPath: [any CodingKey]) -> String {
            codingPath.isEmpty ? "the top level" : codingPath.map { $0.intValue.map(String.init) ?? $0.stringValue }.joined(separator: ".")
        }
        switch error {
        case .keyNotFound(let key, let context):
            return "Missing key \"\(key.stringValue)\" at \(path(context.codingPath))."
        case .typeMismatch(_, let context), .valueNotFound(_, let context), .dataCorrupted(let context):
            return "\(context.debugDescription) At \(path(context.codingPath))."
        @unknown default:
            return error.localizedDescription
        }
    }
}

/// The policy as written on disk. It also accepts the base-spec features the MVP rejects
/// (`locked: true`, `fence` match entries, the `alert` action), so validation can report them
/// as `.unsupported` alongside every other error instead of failing the whole decode.
struct PolicyDocument: Decodable {
    var policy: Policy
    var locked: Bool
    var hasFenceEntry: Bool
    /// Parallel to `policy.fileRules` and `policy.networkRules`; an alert rule carries `.block` as a placeholder action.
    var isAlertFileRule: [Bool]
    var isAlertNetworkRule: [Bool]

    private enum ExtraKeys: String, CodingKey {
        case locked
    }

    private enum MatchEntry: Decodable {
        case target(TargetMatch)
        case fence

        private enum Keys: String, CodingKey { case fence }

        init(from decoder: any Decoder) throws {
            if try decoder.container(keyedBy: Keys.self).contains(.fence) {
                self = .fence
            } else {
                self = try .target(TargetMatch(from: decoder))
            }
        }
    }

    private struct FileRuleEntry: Decodable {
        var rule: FileRule
        var isAlert: Bool

        private enum WireAction: String, Decodable { case block, alert }

        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: FileRule.CodingKeys.self)
            isAlert = try c.decode(WireAction.self, forKey: .action) == .alert
            rule = try FileRule(c, action: .block)
        }
    }

    private struct NetworkRuleEntry: Decodable {
        var rule: NetworkRule
        var isAlert: Bool

        private enum WireAction: String, Decodable { case block, ask, alert }

        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: NetworkRule.CodingKeys.self)
            let action = try c.decode(WireAction.self, forKey: .action)
            isAlert = action == .alert
            rule = try NetworkRule(c, action: action == .ask ? .ask : .block)
        }
    }

    private struct WireTarget: Decodable {
        var match: [MatchEntry]
    }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: Policy.CodingKeys.self)
        let entries = try c.decode(WireTarget.self, forKey: .target).match
        let fileRules = try c.decodeIfPresent([FileRuleEntry].self, forKey: .fileRules) ?? []
        let networkRules = try c.decodeIfPresent([NetworkRuleEntry].self, forKey: .networkRules) ?? []
        policy = try Policy(
            c,
            target: Target(match: entries.compactMap { if case .target(let m) = $0 { m } else { nil } }),
            fileRules: fileRules.map(\.rule),
            networkRules: networkRules.map(\.rule))
        locked = try decoder.container(keyedBy: ExtraKeys.self).decodeIfPresent(Bool.self, forKey: .locked) ?? false
        hasFenceEntry = entries.contains { if case .fence = $0 { true } else { false } }
        isAlertFileRule = fileRules.map(\.isAlert)
        isAlertNetworkRule = networkRules.map(\.isAlert)
    }
}
