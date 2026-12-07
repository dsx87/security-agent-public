import Foundation
import PolicyEngine

public struct FlowKey: Codable, Hashable, Sendable {
    static let otherEndpoint = "(other)"

    public var origin: FlowOrigin
    /// Host, else IP, else "(other)".
    public var endpoint: String
    public var port: Int
    public var transport: FlowTransport
    public var direction: FlowDirection

    public init(origin: FlowOrigin, endpoint: String, port: Int, transport: FlowTransport, direction: FlowDirection) {
        self.origin = origin
        self.endpoint = endpoint
        self.port = port
        self.transport = transport
        self.direction = direction
    }

    var isFolded: Bool { endpoint == Self.otherEndpoint }

    public var folded: FlowKey {
        FlowKey(origin: origin, endpoint: Self.otherEndpoint, port: 0, transport: transport, direction: direction)
    }
}

public enum FlowOutcome: String, Codable, Sendable {
    case allowed, blocked, wouldBlock
}
