import Foundation

public enum FileOp: String, Codable, Sendable, Equatable {
    case read, write, create, delete, rename, exec
}

public enum FileAction: String, Codable, Sendable, Equatable {
    case block
}

public struct FileRule: Codable, Sendable, Equatable {
    public var id: String
    public var paths: [String]
    public var except: [String]
    public var ops: [FileOp]
    public var action: FileAction
    public var audit: Bool

    enum CodingKeys: String, CodingKey {
        case id, paths, except, ops, action, audit
    }

    public init(id: String, paths: [String], except: [String] = [], ops: [FileOp], action: FileAction, audit: Bool) {
        self.id = id
        self.paths = paths
        self.except = except
        self.ops = ops
        self.action = action
        self.audit = audit
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(c, action: c.decode(FileAction.self, forKey: .action))
    }

    /// Shared with `PolicyDocument`, which decodes `action` through a wider wire enum.
    init(_ c: KeyedDecodingContainer<CodingKeys>, action: FileAction) throws {
        id = try c.decode(String.self, forKey: .id)
        paths = try c.decode([String].self, forKey: .paths)
        except = try c.decodeIfPresent([String].self, forKey: .except) ?? []
        ops = try c.decode([FileOp].self, forKey: .ops)
        self.action = action
        audit = try c.decodeIfPresent(Bool.self, forKey: .audit) ?? false
    }
}

public enum TrafficDirection: String, Codable, Sendable, Equatable {
    case outbound, inbound, any
}

public enum TransportProtocol: String, Codable, Sendable, Equatable {
    case tcp, udp, any
}

public struct Destination: Codable, Sendable, Equatable {
    public var hosts: [String]
    public var cidrs: [String]
    public var ports: [Int]
    public var transport: TransportProtocol

    enum CodingKeys: String, CodingKey {
        case hosts, cidrs, ports
        case transport = "protocol"
    }

    public init(hosts: [String] = [], cidrs: [String] = [], ports: [Int] = [], transport: TransportProtocol = .any) {
        self.hosts = hosts
        self.cidrs = cidrs
        self.ports = ports
        self.transport = transport
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        hosts = try c.decodeIfPresent([String].self, forKey: .hosts) ?? []
        cidrs = try c.decodeIfPresent([String].self, forKey: .cidrs) ?? []
        ports = try c.decodeIfPresent([Int].self, forKey: .ports) ?? []
        transport = try c.decodeIfPresent(TransportProtocol.self, forKey: .transport) ?? .any
    }
}

public struct DestinationException: Codable, Sendable, Equatable {
    public var hosts: [String]
    public var cidrs: [String]
    public var ports: [Int]

    enum CodingKeys: String, CodingKey {
        case hosts, cidrs, ports
    }

    public init(hosts: [String] = [], cidrs: [String] = [], ports: [Int] = []) {
        self.hosts = hosts
        self.cidrs = cidrs
        self.ports = ports
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        hosts = try c.decodeIfPresent([String].self, forKey: .hosts) ?? []
        cidrs = try c.decodeIfPresent([String].self, forKey: .cidrs) ?? []
        ports = try c.decodeIfPresent([Int].self, forKey: .ports) ?? []
    }
}

public enum NetworkAction: String, Codable, Sendable, Equatable {
    case block, ask
}

public enum AskAnswer: String, Codable, Sendable, Equatable {
    case block, allow
}

public struct AskSettings: Codable, Sendable, Equatable {
    public var timeoutSeconds: Int
    public var defaultAnswer: AskAnswer

    enum CodingKeys: String, CodingKey {
        case timeoutSeconds = "timeout_s"
        case defaultAnswer = "default"
    }

    public init(timeoutSeconds: Int, defaultAnswer: AskAnswer) {
        self.timeoutSeconds = timeoutSeconds
        self.defaultAnswer = defaultAnswer
    }
}

public struct NetworkRule: Codable, Sendable, Equatable {
    public var id: String
    public var dest: Destination
    public var except: DestinationException?
    public var direction: TrafficDirection
    public var action: NetworkAction
    public var ask: AskSettings?
    public var audit: Bool

    enum CodingKeys: String, CodingKey {
        case id, dest, except, direction, action, ask, audit
    }

    public init(
        id: String, dest: Destination, except: DestinationException? = nil, direction: TrafficDirection = .outbound,
        action: NetworkAction, ask: AskSettings? = nil, audit: Bool = false
    ) {
        self.id = id
        self.dest = dest
        self.except = except
        self.direction = direction
        self.action = action
        self.ask = ask
        self.audit = audit
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(c, action: c.decode(NetworkAction.self, forKey: .action))
    }

    /// Shared with `PolicyDocument`, which decodes `action` through a wider wire enum.
    init(_ c: KeyedDecodingContainer<CodingKeys>, action: NetworkAction) throws {
        id = try c.decode(String.self, forKey: .id)
        dest = try c.decode(Destination.self, forKey: .dest)
        except = try c.decodeIfPresent(DestinationException.self, forKey: .except)
        direction = try c.decodeIfPresent(TrafficDirection.self, forKey: .direction) ?? .outbound
        self.action = action
        ask = try c.decodeIfPresent(AskSettings.self, forKey: .ask)
        audit = try c.decodeIfPresent(Bool.self, forKey: .audit) ?? false
    }
}
