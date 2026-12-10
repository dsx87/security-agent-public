import Foundation

public struct Policy: Codable, Sendable, Equatable {
    public var schemaVersion: Int
    public var id: UUID
    public var name: String
    public var revision: Int
    public var enabled: Bool
    public var acknowledgePlatform: Bool
    public var target: Target
    public var fileRules: [FileRule]
    public var networkRules: [NetworkRule]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case id, name, revision, enabled
        case acknowledgePlatform = "acknowledge_platform"
        case target
        case fileRules = "file_rules"
        case networkRules = "network_rules"
    }

    public init(
        schemaVersion: Int = 1, id: UUID, name: String, revision: Int = 1, enabled: Bool = true,
        acknowledgePlatform: Bool = false, target: Target, fileRules: [FileRule] = [], networkRules: [NetworkRule] = []
    ) {
        self.schemaVersion = schemaVersion
        self.id = id
        self.name = name
        self.revision = revision
        self.enabled = enabled
        self.acknowledgePlatform = acknowledgePlatform
        self.target = target
        self.fileRules = fileRules
        self.networkRules = networkRules
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            c,
            target: c.decode(Target.self, forKey: .target),
            fileRules: c.decodeIfPresent([FileRule].self, forKey: .fileRules) ?? [],
            networkRules: c.decodeIfPresent([NetworkRule].self, forKey: .networkRules) ?? [])
    }

    /// Shared with `PolicyDocument`, which decodes `target` and the rules through wider wire types.
    init(
        _ c: KeyedDecodingContainer<CodingKeys>, target: Target, fileRules: [FileRule], networkRules: [NetworkRule]
    ) throws {
        schemaVersion = try c.decode(Int.self, forKey: .schemaVersion)
        id = try c.decode(UUID.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        revision = try c.decodeIfPresent(Int.self, forKey: .revision) ?? 1
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        acknowledgePlatform = try c.decodeIfPresent(Bool.self, forKey: .acknowledgePlatform) ?? false
        self.target = target
        self.fileRules = fileRules
        self.networkRules = networkRules
    }
}

public struct Target: Codable, Sendable, Equatable {
    public var match: [TargetMatch]

    public init(match: [TargetMatch]) {
        self.match = match
    }
}

public enum TargetMatch: Codable, Sendable, Equatable {
    case signed(signingID: String, teamID: String)
    case platform(signingID: String)
    case path(String, cdhash: String?)

    enum CodingKeys: String, CodingKey {
        case signingID = "signing_id"
        case teamID = "team_id"
        case platform, path, cdhash
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if c.contains(.path) {
            self = try .path(c.decode(String.self, forKey: .path), cdhash: c.decodeIfPresent(String.self, forKey: .cdhash))
            return
        }
        let signingID = try c.decode(String.self, forKey: .signingID)
        if try c.decodeIfPresent(Bool.self, forKey: .platform) == true {
            self = .platform(signingID: signingID)
        } else {
            self = try .signed(signingID: signingID, teamID: c.decode(String.self, forKey: .teamID))
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .signed(let signingID, let teamID):
            try c.encode(signingID, forKey: .signingID)
            try c.encode(teamID, forKey: .teamID)
        case .platform(let signingID):
            try c.encode(signingID, forKey: .signingID)
            try c.encode(true, forKey: .platform)
        case .path(let path, let cdhash):
            try c.encode(path, forKey: .path)
            try c.encodeIfPresent(cdhash, forKey: .cdhash)
        }
    }
}
