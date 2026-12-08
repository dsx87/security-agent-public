import AgentIPC
import FlowAggregation
import Foundation
import PolicyEngine

/// Reports held while the daemon is unreachable. A report merges into the last one while that one shares its
/// wall-clock minute and holds fewer than `deltaLimit` deltas, so immediate block reports do not evict delta batches
/// and history keeps its minutes. Past `capacity` reports, `deltaTotalLimit` deltas or `decisionLimit` decisions, the
/// oldest reports are dropped whole; a lone report over `decisionLimit` keeps its most recent decisions.
public struct ReportBuffer: Sendable {
    private let capacity: Int
    private let deltaLimit: Int
    private let deltaTotalLimit: Int
    private let decisionLimit: Int
    private var reports: [FilterReport] = []

    public init(capacity: Int = 600, deltaLimit: Int = 20_000, deltaTotalLimit: Int = 200_000, decisionLimit: Int = 20_000) {
        self.capacity = capacity
        self.deltaLimit = deltaLimit
        self.deltaTotalLimit = deltaTotalLimit
        self.decisionLimit = decisionLimit
    }

    public mutating func append(_ report: FilterReport) {
        if report.isEmpty { return }
        if let last = reports.last, last.deltas.count < deltaLimit, Self.minute(last.at) == Self.minute(report.at) {
            reports[reports.count - 1] = Self.merged(last, report)
        } else {
            reports.append(report)
        }
        trim()
    }

    /// Oldest first; empties the buffer.
    public mutating func takeAll() -> [FilterReport] {
        defer { reports = [] }
        return reports
    }

    private mutating func trim() {
        var deltas = reports.reduce(0) { $0 + $1.deltas.count }
        var decisions = reports.reduce(0) { $0 + $1.decisions.count }
        var drop = 0
        while reports.count - drop > 1,
            reports.count - drop > capacity || deltas > deltaTotalLimit || decisions > decisionLimit
        {
            deltas -= reports[drop].deltas.count
            decisions -= reports[drop].decisions.count
            drop += 1
        }
        reports.removeFirst(drop)
        if reports.count == 1, decisions > decisionLimit {
            reports[0].decisions = Array(reports[0].decisions.suffix(max(decisionLimit, 0)))
        }
    }

    private static func minute(_ date: Date) -> Double { (date.timeIntervalSince1970 / 60).rounded(.down) }

    private static func merged(_ last: FilterReport, _ new: FilterReport) -> FilterReport {
        var result = last
        result.at = max(last.at, new.at)
        var deltaIndex = Dictionary(result.deltas.enumerated().map { ($1.key, $0) }, uniquingKeysWith: { a, _ in a })
        for delta in new.deltas {
            if let index = deltaIndex[delta.key] {
                result.deltas[index].stats.merge(delta.stats)
            } else {
                deltaIndex[delta.key] = result.deltas.count
                result.deltas.append(delta)
            }
        }
        result.decisions += new.decisions
        var auditIndex = Dictionary(
            result.auditCounts.enumerated().map { ($1.rule, $0) }, uniquingKeysWith: { a, _ in a })
        for audit in new.auditCounts {
            if let index = auditIndex[audit.rule] {
                let (sum, overflow) = result.auditCounts[index].count.addingReportingOverflow(audit.count)
                result.auditCounts[index].count = overflow ? .max : sum
            } else {
                auditIndex[audit.rule] = result.auditCounts.count
                result.auditCounts.append(audit)
            }
        }
        return result
    }
}
