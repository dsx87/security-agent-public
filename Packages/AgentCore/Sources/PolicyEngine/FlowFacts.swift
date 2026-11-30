import Foundation
import PolicyModel

public enum FlowTransport: String, Codable, Sendable {
    case tcp, udp
}

public enum FlowDirection: String, Codable, Sendable {
    case outbound, inbound
}

public struct FlowFacts: Sendable {
    public var hostname: String?
    public var ip: IPAddress
    public var port: Int
    public var transport: FlowTransport
    public var direction: FlowDirection

    public init(hostname: String?, ip: IPAddress, port: Int, transport: FlowTransport, direction: FlowDirection) {
        self.hostname = hostname
        self.ip = ip
        self.port = port
        self.transport = transport
        self.direction = direction
    }
}
