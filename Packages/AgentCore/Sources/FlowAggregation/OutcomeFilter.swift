import Foundation

/// The Monitor's outcome segment: which rows to show.
public enum OutcomeFilter: CaseIterable, Sendable {
    case all, active, blocked, wouldBlock, sensitive

    /// A row counts as active for this long after its last activity.
    static let activeWindow: TimeInterval = 60

    public func matches(_ stats: FlowStats, now: Date) -> Bool {
        switch self {
        case .all: true
        case .active: now.timeIntervalSince(stats.lastSeen) <= Self.activeWindow
        case .blocked: stats.blockedFlows > 0
        case .wouldBlock: stats.wouldBlockFlows > 0
        case .sensitive: false
        }
    }

    /// File rules are audit-only, so no file row is ever blocked.
    public func matches(_ stats: FileStats, now: Date) -> Bool {
        switch self {
        case .all: true
        case .active: now.timeIntervalSince(stats.lastSeen) <= Self.activeWindow
        case .blocked: false
        case .wouldBlock: stats.wouldBlock > 0
        case .sensitive: stats.sensitive > 0
        }
    }
}
