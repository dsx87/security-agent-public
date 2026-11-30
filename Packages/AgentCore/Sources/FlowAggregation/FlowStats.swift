import Foundation

public struct FlowStats: Codable, Equatable, Sendable {
    public var bytesOut: UInt64
    public var bytesIn: UInt64
    public var allowedFlows: UInt64
    public var blockedFlows: UInt64
    public var wouldBlockFlows: UInt64
    public var firstSeen: Date
    public var lastSeen: Date

    public init(
        bytesOut: UInt64, bytesIn: UInt64, allowedFlows: UInt64, blockedFlows: UInt64, wouldBlockFlows: UInt64,
        firstSeen: Date, lastSeen: Date
    ) {
        self.bytesOut = bytesOut
        self.bytesIn = bytesIn
        self.allowedFlows = allowedFlows
        self.blockedFlows = blockedFlows
        self.wouldBlockFlows = wouldBlockFlows
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
    }

    public mutating func merge(_ other: FlowStats) {
        bytesOut = bytesOut.addingSaturating(other.bytesOut)
        bytesIn = bytesIn.addingSaturating(other.bytesIn)
        allowedFlows = allowedFlows.addingSaturating(other.allowedFlows)
        blockedFlows = blockedFlows.addingSaturating(other.blockedFlows)
        wouldBlockFlows = wouldBlockFlows.addingSaturating(other.wouldBlockFlows)
        firstSeen = min(firstSeen, other.firstSeen)
        lastSeen = max(lastSeen, other.lastSeen)
    }
}

public struct FlowDelta: Codable, Sendable, Equatable {
    public var key: FlowKey
    public var stats: FlowStats

    public init(key: FlowKey, stats: FlowStats) {
        self.key = key
        self.stats = stats
    }
}
