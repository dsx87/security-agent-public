import Foundation

/// The Monitor's outcome segment: which rows to show.
public enum OutcomeFilter: CaseIterable, Sendable {
    case all, active, blocked, wouldBlock

    /// A row counts as active for this long after its last activity.
    static let activeWindow: TimeInterval = 60

    public func matches(_ stats: FlowStats, now: Date) -> Bool {
        switch self {
        case .all: true
        case .active: now.timeIntervalSince(stats.lastSeen) <= Self.activeWindow
        case .blocked: stats.blockedFlows > 0
        case .wouldBlock: stats.wouldBlockFlows > 0
        }
    }
}
