import Foundation
import AgentIPC
import DaemonCore
import FlowAggregation
import PolicyEngine
import PolicyModel
import Testing

// Times are whole seconds on an exact minute boundary unless a test says otherwise, so a bucket's minute is the same
// whether an implementation reads it from `minute` or from `last_seen`.
private let hour0: Double = 1_699_999_200
private let minute0: Int64 = 28_333_320  // hour0 / 60

private func historyURL(_ dir: TempDir) -> URL { dir.sub("history.sqlite") }

private func uuid(_ n: UInt8) -> UUID {
    UUID(uuid: (0xAB, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, n))
}

private func ruleRef(_ policy: UInt8 = 1, name: String = "Policy A", rule: String = "r1") -> RuleRef {
    RuleRef(policyID: uuid(policy), policyName: name, ruleID: rule)
}

private func makeReport(
    _ at: Double, deltas: [FlowDelta] = [], decisions: [DecisionEvent] = [], audit: [AuditCount] = []
) -> FilterReport {
    FilterReport(at: ts(at), deltas: deltas, decisions: decisions, auditCounts: audit)
}

private func decision(
    _ at: Double, _ key: FlowKey = flowKey(), kind: DecisionKind = .blocked, rule: RuleRef = ruleRef()
) -> DecisionEvent {
    DecisionEvent(at: ts(at), key: key, kind: kind, rule: rule)
}

private func counts(_ url: URL, _ table: String) throws -> Int64 {
    try sqlInt(url, "SELECT count(*) FROM \(table)")
}

private func garbage(seed: UInt64, count: Int = 5_000) -> Data {
    var generator = SeededGenerator(seed: seed)
    return Data((0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) })
}

private func plant(_ data: Data, at url: URL) {
    FileManager.default.createFile(atPath: url.path, contents: data, attributes: [.posixPermissions: 0o600])
}

private func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }

private func sibling(_ url: URL, _ suffix: String) -> URL {
    URL(fileURLWithPath: url.path + suffix)
}

// MARK: - Buckets and ranges

@Test func deltasBucketByMinuteOfLastSeen() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let key = flowKey()
    try store.record(
        makeReport(hour0 + 55, deltas: [
            delta(key, flowStats(out: 1, in: 10, allowed: 1, first: hour0 + 10, last: hour0 + 10)),
            delta(key, flowStats(out: 2, in: 20, blocked: 1, first: hour0 + 40, last: hour0 + 50)),
        ]), now: ts(hour0 + 55))
    try store.record(
        makeReport(hour0 + 70, deltas: [
            delta(key, flowStats(out: 4, in: 40, wouldBlock: 1, first: hour0 + 65, last: hour0 + 65))
        ]), now: ts(hour0 + 70))

    let buckets = try sqlRows(
        url,
        """
        SELECT minute, bytes_out, bytes_in, allowed, blocked, would_block,
               CAST(first_seen AS REAL), CAST(last_seen AS REAL)
        FROM flow_buckets ORDER BY minute
        """)
    #expect(buckets == [
        [.int(minute0), .int(3), .int(30), .int(1), .int(1), .int(0), .real(hour0 + 10), .real(hour0 + 50)],
        [.int(minute0 + 1), .int(4), .int(40), .int(0), .int(0), .int(1), .real(hour0 + 65), .real(hour0 + 65)],
    ])

    let rows = try store.rows(.fiveMinutes, now: ts(hour0 + 120), for: .admin)
    #expect(rows == [
        LiveRow(
            key: key,
            stats: flowStats(out: 7, in: 70, allowed: 1, blocked: 1, wouldBlock: 1, first: hour0 + 10, last: hour0 + 65))
    ])
}

@Test func bucketFollowsLastSeenNotReportTimeOrNow() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    // first_seen lies in an earlier minute than last_seen; the report is built and recorded much later.
    try store.record(
        makeReport(hour0 + 600, deltas: [
            delta(flowKey(), flowStats(out: 1, first: hour0 + 10, last: hour0 + 130))
        ]), now: ts(hour0 + 700))
    #expect(try sqlRows(url, "SELECT minute FROM flow_buckets") == [[.int(minute0 + 2)]])
}

@Test func minuteIsTheFloorOfUnixSeconds() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    // `now` sits just after the epoch so no record-time retention pass can treat the 1970 buckets as expired.
    let now = ts(100)
    try store.record(
        makeReport(hour0, deltas: [
            delta(flowKey("last-in-minute"), flowStats(out: 1, first: hour0, last: hour0 + 59.75)),
            delta(flowKey("first-of-next"), flowStats(out: 1, first: hour0 + 60, last: hour0 + 60)),
            delta(flowKey("before-epoch"), flowStats(out: 1, first: -30, last: -30)),
            delta(flowKey("epoch"), flowStats(out: 1, first: 0, last: 0)),
        ]), now: now)
    let minutes = try sqlRows(url, "SELECT endpoint, minute FROM flow_buckets ORDER BY endpoint")
    #expect(minutes == [
        [.text("before-epoch"), .int(-1)],
        [.text("epoch"), .int(0)],
        [.text("first-of-next"), .int(minute0 + 1)],
        [.text("last-in-minute"), .int(minute0)],
    ])
}

@Test func fractionalSecondsSurviveARoundTrip() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let stats = flowStats(out: 5, first: hour0 + 0.25, last: hour0 + 59.75)
    try store.record(makeReport(hour0 + 60, deltas: [delta(flowKey(), stats)]), now: ts(hour0 + 60))
    #expect(try store.rows(.fiveMinutes, now: ts(hour0 + 90), for: .admin) == [LiveRow(key: flowKey(), stats: stats)])
}

@Test func rangeExcludesOlderBuckets() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let now = hour0 + 7_200 + 30
    let old = flowKey("old.example")
    let middle = flowKey("middle.example")
    let recent = flowKey("recent.example")
    try store.record(makeReport(now - 7_200, deltas: [delta(old, flowStats(out: 1, first: now - 7_200, last: now - 7_200))]), now: ts(now))
    try store.record(makeReport(now - 1_800, deltas: [delta(middle, flowStats(out: 2, first: now - 1_800, last: now - 1_800))]), now: ts(now))
    try store.record(makeReport(now - 20, deltas: [delta(recent, flowStats(out: 4, first: now - 20, last: now - 20))]), now: ts(now))

    func keys(_ range: HistoryRange) throws -> Set<String> {
        Set(try store.rows(range, now: ts(now), for: .admin).map(\.key.endpoint))
    }
    #expect(try keys(.fiveMinutes) == ["recent.example"])
    #expect(try keys(.oneHour) == ["recent.example", "middle.example"])
    #expect(try keys(.day) == ["recent.example", "middle.example", "old.example"])
}

@Test func dataOlderThanADayIsNotReturnedForAnyRange() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let now = hour0 + 3 * 86_400
    let at = now - 2 * 86_400
    try store.record(makeReport(at, deltas: [delta(flowKey(), flowStats(out: 1, first: at, last: at))]), now: ts(at))
    for range in HistoryRange.allCases {
        #expect(try store.rows(range, now: ts(now), for: .admin).isEmpty, "range \(range)")
    }
}

@Test func freshStoreHasNoRows() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    for range in HistoryRange.allCases {
        #expect(try store.rows(range, now: ts(hour0), for: .admin).isEmpty)
    }
}

@Test func emptyReportWritesNothing() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try store.record(makeReport(hour0), now: ts(hour0))
    for table in ["origins", "flow_buckets", "decisions", "rule_hits"] {
        #expect(try counts(url, table) == 0, "table \(table)")
    }
}

@Test func distinctKeyPartsStayDistinctRows() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let process = processIdentity("curl")
    let plain = FlowOrigin(process: process, app: nil)
    let withApp = FlowOrigin(process: process, app: processIdentity("browser"))
    func key(_ origin: FlowOrigin, _ endpoint: String = "example.com", _ port: Int = 443,
             _ transport: FlowTransport = .tcp, _ direction: FlowDirection = .outbound) -> FlowKey {
        FlowKey(origin: origin, endpoint: endpoint, port: port, transport: transport, direction: direction)
    }
    let keys = [
        key(plain), key(plain, "Example.com"), key(plain, "example.com", 80), key(plain, "example.com", 443, .udp),
        key(plain, "example.com", 443, .tcp, .inbound), key(withApp),
    ]
    try store.record(
        makeReport(hour0, deltas: keys.enumerated().map { delta($1, flowStats(out: UInt64($0 + 1), first: hour0, last: hour0)) }),
        now: ts(hour0))
    try store.record(
        makeReport(hour0, deltas: keys.enumerated().map { delta($1, flowStats(out: UInt64($0 + 1), first: hour0, last: hour0)) }),
        now: ts(hour0))
    let rows = byKey(try store.rows(.day, now: ts(hour0 + 60), for: .admin))
    #expect(rows.count == keys.count)
    for (index, key) in keys.enumerated() {
        #expect(rows[key]?.bytesOut == UInt64(2 * (index + 1)), "key #\(index) \(key.endpoint) \(key.port)")
    }
}

@Test func portsAtIntExtremesRoundTrip() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let ports = [Int.min, -1, 0, 65_535, Int.max]
    try store.record(
        makeReport(hour0, deltas: ports.map { delta(flowKey("h", port: $0), flowStats(out: 1, first: hour0, last: hour0)) }),
        now: ts(hour0))
    let stored = try store.rows(.day, now: ts(hour0 + 60), for: .admin).map(\.key.port)
    #expect(Set(stored) == Set(ports) && stored.count == ports.count)
}

// MARK: - Scoping

@Test func rowsAreScopedByProcessUID() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let k501 = flowKey("a.example", uid: 501)
    let k502 = flowKey("b.example", uid: 502)
    let appOf501 = flowKey("c.example", uid: 502, appUID: 501)
    let huge = flowKey("d.example", uid: UInt32.max)
    try store.record(
        makeReport(hour0, deltas: [k501, k502, appOf501, huge].map { delta($0, flowStats(out: 1, first: hour0, last: hour0)) }),
        now: ts(hour0))
    func hosts(_ viewer: Viewer) throws -> Set<String> {
        Set(try store.rows(.day, now: ts(hour0 + 60), for: viewer).map(\.key.endpoint))
    }
    #expect(try hosts(.user(501)) == ["a.example"])
    #expect(try hosts(.user(502)) == ["b.example", "c.example"], "scoping follows the process uid, not the app uid")
    #expect(try hosts(.user(UInt32.max)) == ["d.example"])
    #expect(try hosts(.user(503)).isEmpty)
    #expect(try hosts(.admin) == ["a.example", "b.example", "c.example", "d.example"])
    #expect(try Set(sqlRows(url, "SELECT uid FROM origins")) == [[.int(501)], [.int(502)], [.int(Int64(UInt32.max))]])
}

// MARK: - Origins

@Test func originsAreStoredOnceAsSortedKeyJSON() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let plain = flowKey("a.example", uid: 501, name: "curl")
    let withApp = flowKey("a.example", uid: 501, name: "curl", appUID: 501)
    for at in [hour0, hour0 + 10] {
        try store.record(
            makeReport(at, deltas: [plain, withApp].map { delta($0, flowStats(out: 1, first: at, last: at)) }),
            now: ts(at))
    }
    let stored = try sqlRows(url, "SELECT origin, uid FROM origins ORDER BY length(origin)")
    #expect(stored.count == 2, "one row per distinct origin, however many reports mention it")
    guard case .text(let plainJSON) = stored[0][0], case .text(let appJSON) = stored[1][0] else {
        Issue.record("origin column is not text: \(stored)")
        return
    }
    #expect(try JSONDecoder().decode(FlowOrigin.self, from: Data(plainJSON.utf8)) == plain.origin)
    #expect(try JSONDecoder().decode(FlowOrigin.self, from: Data(appJSON.utf8)) == withApp.origin)
    #expect(stored.map { $0[1] } == [.int(501), .int(501)])

    let positions = ["isPlatform", "path", "signingID", "teamID", "uid"].map { plainJSON.range(of: "\"\($0)\"")?.lowerBound }
    #expect(positions.allSatisfy { $0 != nil }, "\(plainJSON)")
    #expect(positions.compactMap { $0 } == positions.compactMap { $0 }.sorted(), "keys are sorted: \(plainJSON)")
    let app = appJSON.range(of: "\"app\"")?.lowerBound
    let process = appJSON.range(of: "\"process\"")?.lowerBound
    #expect(app != nil && process != nil && app! < process!, "keys are sorted: \(appJSON)")
}

@Test func pruneDeletesOrphanOriginsButKeepsReferencedOnes() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let old = hour0
    let recent = hour0 + 86_000
    let now = hour0 + 90_000
    let oldBucketOnly = flowKey("a", uid: 501)
    let recentBucket = flowKey("b", uid: 502)
    let oldDecisionOnly = flowKey("c", uid: 503)
    let recentDecisionOnly = flowKey("d", uid: 504)
    try store.record(
        makeReport(old, deltas: [delta(oldBucketOnly, flowStats(out: 1, first: old, last: old))],
                   decisions: [decision(old, oldDecisionOnly)]),
        now: ts(old))
    try store.record(
        makeReport(recent, deltas: [delta(recentBucket, flowStats(out: 1, first: recent, last: recent))],
                   decisions: [decision(recent, recentDecisionOnly)]),
        now: ts(recent))
    try store.prune(now: ts(now))
    #expect(try sqlRows(url, "SELECT uid FROM origins ORDER BY uid") == [[.int(502)], [.int(504)]])
    #expect(try counts(url, "decisions") == 1)
    #expect(try sqlRows(url, "SELECT endpoint, o.uid FROM decisions d JOIN origins o ON o.id = d.origin_id")
        == [[.text("d"), .int(504)]])
    #expect(Set(try store.rows(.day, now: ts(now), for: .admin).map(\.key.endpoint)) == ["b"])
}

// MARK: - Decisions

@Test func decisionsAreRecordedWithRule() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let key = FlowKey(
        origin: FlowOrigin(process: processIdentity("curl", uid: 501), app: nil),
        endpoint: "example.com", port: 8443, transport: .udp, direction: .inbound)
    let kinds: [DecisionKind] = [.blocked, .askAllowed, .askBlocked, .askTimedOutAllowed, .askTimedOutBlocked]
    let rule = ruleRef(1, name: "Policy A", rule: "r7")
    try store.record(
        makeReport(hour0 + 90, decisions: kinds.enumerated().map {
            decision(hour0 + Double(5 + $0), key, kind: $1, rule: rule)
        }),
        now: ts(hour0 + 90))
    let rows = try sqlRows(
        url,
        """
        SELECT CAST(d.at AS REAL), d.endpoint, d.port, d.transport, d.direction, d.kind,
               d.policy_id, d.policy_name, d.rule_id, o.origin, o.uid
        FROM decisions d JOIN origins o ON o.id = d.origin_id ORDER BY d.at
        """)
    #expect(rows.count == 5)
    for (index, kind) in kinds.enumerated() where index < rows.count {
        let row = rows[index]
        #expect(Array(row[0..<9]) == [
            .real(hour0 + Double(5 + index)), .text("example.com"), .int(8443), .text("udp"), .text("inbound"),
            .text(kind.rawValue), .text("AB000000-0000-4000-8000-000000000001"), .text("Policy A"), .text("r7"),
        ], "decision #\(index)")
        guard case .text(let originJSON) = row[9] else {
            Issue.record("origin is not text")
            continue
        }
        #expect(try JSONDecoder().decode(FlowOrigin.self, from: Data(originJSON.utf8)) == key.origin)
        #expect(row[10] == .int(501))
    }
}

@Test func decisionsAloneCreateNoFlowBuckets() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try store.record(makeReport(hour0, decisions: [decision(hour0), decision(hour0 + 1, kind: .askBlocked)]), now: ts(hour0))
    #expect(try counts(url, "flow_buckets") == 0, "blocked flows are counted by deltas; decisions must not count them twice")
    #expect(try store.rows(.day, now: ts(hour0 + 60), for: .admin).isEmpty)
}

@Test func auditCountsCreateNoDecisionRecords() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try store.record(makeReport(hour0, audit: [AuditCount(rule: ruleRef(), count: 9)]), now: ts(hour0))
    #expect(try counts(url, "decisions") == 0)
    #expect(try counts(url, "flow_buckets") == 0)
}

@Test func decisionLimitDropsOldestRecords() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, decisionLimit: 3)
    for step in 1...5 {
        let at = hour0 + Double(step * 10)
        try store.record(makeReport(at, decisions: [decision(at)]), now: ts(at))
        #expect(try counts(url, "decisions") <= 3, "after record \(step)")
    }
    #expect(try sqlRows(url, "SELECT CAST(at AS REAL) FROM decisions ORDER BY at")
        == [[.real(hour0 + 30)], [.real(hour0 + 40)], [.real(hour0 + 50)]])
    #expect(try sqlRows(url, "SELECT enforced FROM rule_hits") == [[.int(5)]], "rule_hits keep counting evicted decisions")
}

// MARK: - Rule hits

@Test func ruleHitsCountEnforcedAndAuditPerRule() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let ruleA = ruleRef(1, name: "Policy A", rule: "r1")
    let ruleB = ruleRef(1, name: "Policy A", rule: "r2")
    let ruleC = ruleRef(1, name: "Policy A", rule: "r3")
    let otherPolicySameRuleID = ruleRef(2, name: "Policy B", rule: "r1")
    try store.record(
        makeReport(
            hour0 + 100,
            decisions: [decision(hour0 + 90, rule: ruleA), decision(hour0 + 91, kind: .askBlocked, rule: ruleA),
                        decision(hour0 + 92, rule: otherPolicySameRuleID)],
            audit: [AuditCount(rule: ruleB, count: 2), AuditCount(rule: ruleA, count: 1), AuditCount(rule: ruleC, count: 7)]),
        now: ts(hour0 + 100))
    let renamed = ruleRef(1, name: "Policy A renamed", rule: "r1")
    try store.record(
        makeReport(hour0 + 200, decisions: [decision(hour0 + 190, rule: renamed)], audit: [AuditCount(rule: ruleB, count: 3)]),
        now: ts(hour0 + 200))
    let hits = try sqlRows(
        url, "SELECT policy_id, rule_id, enforced, audit, CAST(last_at AS REAL) FROM rule_hits ORDER BY policy_id, rule_id")
    let a = "AB000000-0000-4000-8000-000000000001"
    let b = "AB000000-0000-4000-8000-000000000002"
    #expect(hits == [
        [.text(a), .text("r1"), .int(3), .int(1), .real(hour0 + 200)],
        [.text(a), .text("r2"), .int(0), .int(5), .real(hour0 + 200)],
        [.text(a), .text("r3"), .int(0), .int(7), .real(hour0 + 100)],
        [.text(b), .text("r1"), .int(1), .int(0), .real(hour0 + 100)],
    ])
}

@Test func ruleHitsSurviveRetentionPruneOfTheirEvents() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let key = flowKey()
    try store.record(
        makeReport(
            hour0 + 10,
            deltas: [delta(key, flowStats(out: 1, blocked: 1, first: hour0, last: hour0))],
            decisions: [decision(hour0, key)],
            audit: [AuditCount(rule: ruleRef(1, rule: "audit-rule"), count: 4)]),
        now: ts(hour0 + 10))
    try store.prune(now: ts(hour0 + 30 * 86_400))
    #expect(try counts(url, "decisions") == 0)
    #expect(try counts(url, "flow_buckets") == 0)
    #expect(try sqlRows(url, "SELECT rule_id, enforced, audit FROM rule_hits ORDER BY rule_id")
        == [[.text("audit-rule"), .int(0), .int(4)], [.text("r1"), .int(1), .int(0)]])
}

@Test func auditCountsIncrementRuleHitsAcrossReports() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let rule = ruleRef()
    try store.record(makeReport(hour0 + 10, audit: [AuditCount(rule: rule, count: 2)]), now: ts(hour0 + 10))
    try store.record(makeReport(hour0 + 70, audit: [AuditCount(rule: rule, count: 3)]), now: ts(hour0 + 80))
    #expect(try sqlRows(url, "SELECT audit, enforced, CAST(last_at AS REAL) FROM rule_hits")
        == [[.int(5), .int(0), .real(hour0 + 70)]], "last_at is the report's at, not the recording time")
}

@Test func auditCountClampsInsteadOfOverflowing() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try store.record(makeReport(hour0, audit: [AuditCount(rule: ruleRef(), count: UInt64.max)]), now: ts(hour0))
    try store.record(makeReport(hour0 + 1, audit: [AuditCount(rule: ruleRef(), count: 5)]), now: ts(hour0 + 1))
    #expect(try sqlRows(url, "SELECT audit FROM rule_hits") == [[.int(Int64.max)]])
}

@Test func ruleHitsReturnsCountersAndLastAt() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let ruleA = ruleRef(1, rule: "r1")
    let ruleB = ruleRef(1, rule: "r2")
    let otherPolicy = ruleRef(2, name: "Policy B", rule: "r1")
    // Recorded out of key order, so the result order cannot be insertion order.
    try store.record(
        makeReport(
            hour0 + 100,
            decisions: [decision(hour0 + 90, rule: otherPolicy), decision(hour0 + 91, rule: ruleB),
                        decision(hour0 + 92, kind: .askBlocked, rule: ruleA)],
            audit: [AuditCount(rule: ruleB, count: 4)]),
        now: ts(hour0 + 100))
    try store.record(
        makeReport(hour0 + 200.5, decisions: [decision(hour0 + 190, rule: ruleA)], audit: [AuditCount(rule: ruleA, count: 2)]),
        now: ts(hour0 + 201))
    #expect(try store.ruleHits() == [
        RuleHits(policyID: uuid(1), ruleID: "r1", enforced: 2, audit: 2, lastAt: ts(hour0 + 200.5)),
        RuleHits(policyID: uuid(1), ruleID: "r2", enforced: 1, audit: 4, lastAt: ts(hour0 + 100)),
        RuleHits(policyID: uuid(2), ruleID: "r1", enforced: 1, audit: 0, lastAt: ts(hour0 + 100)),
    ])
}

@Test func ruleHitsAreOrderedByPolicyIDThenRuleID() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let rules = [ruleRef(3, rule: "b"), ruleRef(2, rule: "c"), ruleRef(3, rule: "a"), ruleRef(1, rule: "z"), ruleRef(2, rule: "a")]
    try store.record(makeReport(hour0, audit: rules.map { AuditCount(rule: $0, count: 1) }), now: ts(hour0))
    #expect(try store.ruleHits().map { "\($0.policyID.uuidString.suffix(1))\($0.ruleID)" } == ["1z", "2a", "2c", "3a", "3b"])
}

@Test func ruleHitsSurvivePrune() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let key = flowKey()
    try store.record(
        makeReport(
            hour0 + 10,
            deltas: [delta(key, flowStats(out: 1, blocked: 1, first: hour0, last: hour0))],
            decisions: [decision(hour0, key)],
            audit: [AuditCount(rule: ruleRef(1, rule: "audit-rule"), count: 4)]),
        now: ts(hour0 + 10))
    let before = try store.ruleHits()
    #expect(before.count == 2)
    try store.prune(now: ts(hour0 + 30 * 86_400))
    #expect(try store.ruleHits() == before)
    #expect(before.map(\.ruleID) == ["audit-rule", "r1"])
    #expect(before.map(\.audit) == [4, 0])
    #expect(before.map(\.enforced) == [0, 1])
}

@Test func ruleHitsEmpty() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    #expect(try store.ruleHits() == [])
    try store.record(makeReport(hour0), now: ts(hour0))
    #expect(try store.ruleHits() == [], "a report with no decisions or audit counts adds no rule rows")
}

@Test func ruleHitsClampAtTheLargestCounterValue() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    try store.record(makeReport(hour0, audit: [AuditCount(rule: ruleRef(), count: UInt64.max)]), now: ts(hour0))
    #expect(try store.ruleHits().map(\.audit) == [UInt64(Int64.max)])
}

@Test func forgetRuleHitsDeletesOnlyNamedRules() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let audit = [
        AuditCount(rule: ruleRef(1, rule: "r1"), count: 1), AuditCount(rule: ruleRef(1, rule: "r2"), count: 2),
        AuditCount(rule: ruleRef(1, rule: "r3"), count: 3), AuditCount(rule: ruleRef(2, rule: "r1"), count: 4),
        AuditCount(rule: ruleRef(2, rule: "r2"), count: 5),
    ]
    try store.record(makeReport(hour0, audit: audit), now: ts(hour0))
    try store.forgetRuleHits(policyID: uuid(1), ruleIDs: ["r1", "r3"])
    #expect(try store.ruleHits().map { "\($0.policyID.uuidString.suffix(1))\($0.ruleID)=\($0.audit)" }
        == ["1r2=2", "2r1=4", "2r2=5"])
}

@Test func forgetRuleHitsOfUnknownIDsChangesNothing() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    try store.forgetRuleHits(policyID: uuid(1), ruleIDs: ["r1"])
    #expect(try store.ruleHits() == [])
    try store.record(
        makeReport(hour0, audit: [AuditCount(rule: ruleRef(1, rule: "r1"), count: 1)]), now: ts(hour0))
    let before = try store.ruleHits()
    try store.forgetRuleHits(policyID: uuid(1), ruleIDs: ["missing", "R1", "r1 ", ""])
    try store.forgetRuleHits(policyID: uuid(9), ruleIDs: ["r1"])
    try store.forgetRuleHits(policyID: uuid(1), ruleIDs: [])
    #expect(try store.ruleHits() == before)
}

@Test func forgetRuleHitsTwiceOrWithDuplicateIDsIsHarmless() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    try store.record(
        makeReport(hour0, audit: [AuditCount(rule: ruleRef(1, rule: "r1"), count: 1), AuditCount(rule: ruleRef(1, rule: "r2"), count: 2)]),
        now: ts(hour0))
    try store.forgetRuleHits(policyID: uuid(1), ruleIDs: ["r1", "r1"])
    try store.forgetRuleHits(policyID: uuid(1), ruleIDs: ["r1"])
    #expect(try store.ruleHits().map(\.ruleID) == ["r2"])
}

@Test func forgottenRuleHitsStartCountingFromZeroAgain() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let rule = ruleRef(1, rule: "r1")
    try store.record(makeReport(hour0, audit: [AuditCount(rule: rule, count: 9)]), now: ts(hour0))
    try store.forgetRuleHits(policyID: uuid(1), ruleIDs: ["r1"])
    try store.record(makeReport(hour0 + 60, audit: [AuditCount(rule: rule, count: 2)]), now: ts(hour0 + 60))
    #expect(try store.ruleHits() == [RuleHits(policyID: uuid(1), ruleID: "r1", enforced: 0, audit: 2, lastAt: ts(hour0 + 60))])
}

@Test func forgetRuleHitsTreatsQuotesAndUnicodeInRuleIDsAsData() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let odd = "r'1\"; DROP TABLE rule_hits;-- 🙂"
    try store.record(
        makeReport(hour0, audit: [AuditCount(rule: ruleRef(1, rule: odd), count: 1), AuditCount(rule: ruleRef(1, rule: "keep"), count: 1)]),
        now: ts(hour0))
    try store.forgetRuleHits(policyID: uuid(1), ruleIDs: [odd])
    #expect(try store.ruleHits().map(\.ruleID) == ["keep"])
}

// MARK: - Per-origin key folding

@Test func keysBeyondTheLimitFoldIntoOther() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir), keysPerOriginMinute: 2)
    let origin = FlowOrigin(process: processIdentity("curl"), app: nil)
    func key(_ endpoint: String, _ port: Int, _ transport: FlowTransport = .tcp, _ direction: FlowDirection = .outbound,
             origin: FlowOrigin? = nil) -> FlowKey {
        FlowKey(origin: origin ?? FlowOrigin(process: processIdentity("curl"), app: nil),
                endpoint: endpoint, port: port, transport: transport, direction: direction)
    }
    func send(_ key: FlowKey, out: UInt64, minute: Double = 0) throws {
        let at = hour0 + minute * 60 + 5
        try store.record(makeReport(at, deltas: [delta(key, flowStats(out: out, first: at, last: at))]), now: ts(at))
    }
    let a = key("a.example", 443), b = key("b.example", 443)
    try send(a, out: 1)
    try send(b, out: 2)
    try send(key("c.example", 80, .udp, .inbound), out: 4)
    try send(key("d.example", 81, .udp, .inbound), out: 8)
    try send(a, out: 16)  // an existing key at the limit still merges into its own row

    let rows = byKey(try store.rows(.day, now: ts(hour0 + 120), for: .admin))
    let other = FlowKey(origin: origin, endpoint: "(other)", port: 0, transport: .udp, direction: .inbound)
    #expect(rows == [
        a: flowStats(out: 17, first: hour0 + 5, last: hour0 + 5),
        b: flowStats(out: 2, first: hour0 + 5, last: hour0 + 5),
        other: flowStats(out: 12, first: hour0 + 5, last: hour0 + 5),
    ])
}

@Test func foldingQuotaIsPerOriginAndPerMinute() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir), keysPerOriginMinute: 2)
    var step = 0.0
    func send(_ key: FlowKey, minute: Int) throws {
        let at = hour0 + Double(minute) * 60 + 5 + step
        step += 1
        try store.record(makeReport(at, deltas: [delta(key, flowStats(out: 1, first: at, last: at))]), now: ts(at))
    }
    for host in ["a", "b", "c"] { try send(flowKey(host, name: "curl"), minute: 0) }
    for host in ["x", "y"] { try send(flowKey(host, name: "ssh"), minute: 0) }
    for host in ["e", "f"] { try send(flowKey(host, name: "curl"), minute: 1) }
    let endpoints = Set(try store.rows(.day, now: ts(hour0 + 300), for: .admin).map { "\($0.key.origin.process.path)|\($0.key.endpoint)" })
    #expect(endpoints == [
        "/usr/bin/curl|a", "/usr/bin/curl|b", "/usr/bin/curl|(other)",
        "/usr/bin/ssh|x", "/usr/bin/ssh|y",
        "/usr/bin/curl|e", "/usr/bin/curl|f",
    ])
}

@Test func otherKeyDoesNotConsumeTheQuotaAndIsStoredWithPortZero() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir), keysPerOriginMinute: 2)
    let origin = FlowOrigin(process: processIdentity("curl"), app: nil)
    func key(_ endpoint: String, _ port: Int) -> FlowKey {
        FlowKey(origin: origin, endpoint: endpoint, port: port, transport: .tcp, direction: .outbound)
    }
    // One report: the repeated "a" merges into one named key, so "b" is the second and "c" folds with "(other)".
    try store.record(
        makeReport(hour0, deltas: [
            delta(key("(other)", 7), flowStats(out: 1, first: hour0, last: hour0)),
            delta(key("a", 1), flowStats(out: 2, first: hour0, last: hour0)),
            delta(key("a", 1), flowStats(out: 4, first: hour0, last: hour0)),
            delta(key("b", 1), flowStats(out: 8, first: hour0, last: hour0)),
            delta(key("c", 1), flowStats(out: 16, first: hour0, last: hour0)),
        ]), now: ts(hour0))
    let rows = byKey(try store.rows(.day, now: ts(hour0 + 60), for: .admin))
    #expect(rows == [
        key("a", 1): flowStats(out: 6, first: hour0, last: hour0),
        key("b", 1): flowStats(out: 8, first: hour0, last: hour0),
        key("(other)", 0): flowStats(out: 17, first: hour0, last: hour0),
    ])
}

// MARK: - Row limits

@Test func rowsReturnTheMostRecentRowsFirstAndAreLimited() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let limited = try HistoryStore(url: historyURL(dir), rowLimit: 2)
    let unlimited = try HistoryStore(url: dir.sub("other.sqlite"))
    for store in [limited, unlimited] {
        for (index, host) in ["a", "b", "c", "d"].enumerated() {
            let at = hour0 + Double(index + 1) * 10
            try store.record(makeReport(at, deltas: [delta(flowKey(host), flowStats(out: 1, first: at, last: at))]), now: ts(at))
        }
    }
    #expect(try unlimited.rows(.day, now: ts(hour0 + 60), for: .admin).map(\.key.endpoint) == ["d", "c", "b", "a"])
    #expect(try limited.rows(.day, now: ts(hour0 + 60), for: .admin).map(\.key.endpoint) == ["d", "c"])
}

@Test func rowLimitCountsMergedRowsNotBuckets() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir), rowLimit: 2)
    let spread = flowKey("spread")
    for (minute, host) in [(0.0, spread), (1.0, spread), (2.0, spread)] {
        let at = hour0 + minute * 60 + 10
        try store.record(makeReport(at, deltas: [delta(host, flowStats(out: 1, first: at, last: at))]), now: ts(at))
    }
    for (offset, host) in [(100.0, "y"), (40.0, "z")] {
        let at = hour0 + offset
        try store.record(makeReport(at, deltas: [delta(flowKey(host), flowStats(out: 1, first: at, last: at))]), now: ts(at))
    }
    // spread last seen at +130, y at +100, z at +40: the limit keeps spread (all three buckets summed) and y.
    let rows = try store.rows(.day, now: ts(hour0 + 300), for: .admin)
    #expect(rows.map(\.key.endpoint) == ["spread", "y"])
    #expect(rows.first?.stats.bytesOut == 3)
}

@Test func bucketRowCapDropsOldestMinutesFirst() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, bucketRowLimit: 3)
    let at0 = hour0 + 10, at1 = hour0 + 70, at2 = hour0 + 130
    try store.record(
        makeReport(at0, deltas: [
            delta(flowKey("a1"), flowStats(out: 1, first: at0, last: at0)),
            delta(flowKey("a2"), flowStats(out: 1, first: at0, last: at0)),
        ], decisions: [decision(at0)]),
        now: ts(at0))
    try store.record(makeReport(at1, deltas: [delta(flowKey("b"), flowStats(out: 1, first: at1, last: at1))]), now: ts(at1))
    #expect(try counts(url, "flow_buckets") == 3, "a count at the limit is kept")
    try store.record(makeReport(at2, deltas: [delta(flowKey("c"), flowStats(out: 1, first: at2, last: at2))]), now: ts(at2))
    #expect(try sqlRows(url, "SELECT DISTINCT minute FROM flow_buckets ORDER BY minute")
        == [[.int(minute0 + 1)], [.int(minute0 + 2)]])
    #expect(try counts(url, "decisions") == 1)
    #expect(try counts(url, "rule_hits") == 1)
}

// MARK: - Retention

@Test func pruneDropsOldBucketsAndDecisionsAtTheRetentionBoundary() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let oldKey = flowKey("old")
    let newKey = flowKey("new")
    let newer = hour0 + 3_600
    try store.record(
        makeReport(hour0, deltas: [delta(oldKey, flowStats(out: 1, first: hour0, last: hour0))],
                   decisions: [decision(hour0, oldKey)]),
        now: ts(hour0))
    try store.record(
        makeReport(newer, deltas: [delta(newKey, flowStats(out: 1, first: newer, last: newer))],
                   decisions: [decision(newer, newKey)]),
        now: ts(newer))

    try store.prune(now: ts(hour0 + 86_400 - 1))
    #expect(try counts(url, "flow_buckets") == 2)
    #expect(try counts(url, "decisions") == 2)

    try store.prune(now: ts(hour0 + 86_400 + 1))
    #expect(try sqlRows(url, "SELECT endpoint FROM flow_buckets") == [[.text("new")]])
    #expect(try sqlRows(url, "SELECT endpoint FROM decisions") == [[.text("new")]])
}

@Test func pruneHonoursACustomRetention() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, retention: 600)
    try store.record(
        makeReport(hour0, deltas: [delta(flowKey(), flowStats(out: 1, first: hour0, last: hour0))],
                   decisions: [decision(hour0)]),
        now: ts(hour0))
    try store.prune(now: ts(hour0 + 599))
    #expect(try counts(url, "flow_buckets") == 1)
    #expect(try counts(url, "decisions") == 1)
    try store.prune(now: ts(hour0 + 601))
    #expect(try counts(url, "flow_buckets") == 0)
    #expect(try counts(url, "decisions") == 0)
}

@Test func pruneOnAnEmptyStoreAndTwiceIsHarmless() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try store.prune(now: ts(hour0))
    try store.record(makeReport(hour0, deltas: [delta(flowKey(), flowStats(out: 1, first: hour0, last: hour0))]), now: ts(hour0))
    try store.prune(now: ts(hour0 + 60))
    try store.prune(now: ts(hour0 + 60))
    #expect(try counts(url, "flow_buckets") == 1)
}

// MARK: - Counter clamping

@Test func everyCounterClampsAtInt64Max() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let key = flowKey()
    let maxed = flowStats(out: .max, in: .max, allowed: .max, blocked: .max, wouldBlock: .max, first: hour0, last: hour0)
    try store.record(makeReport(hour0, deltas: [delta(key, maxed)]), now: ts(hour0))
    #expect(try sqlRows(url, "SELECT bytes_out, bytes_in, allowed, blocked, would_block FROM flow_buckets")
        == [Array(repeating: .int(Int64.max), count: 5)])
    let rows = try store.rows(.day, now: ts(hour0 + 60), for: .admin)
    let clamped = UInt64(Int64.max)
    #expect(rows == [LiveRow(
        key: key, stats: flowStats(out: clamped, in: clamped, allowed: clamped, blocked: clamped, wouldBlock: clamped, first: hour0, last: hour0))])
}

@Test func countersAddingPastInt64MaxInOneBucketStayClamped() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let key = flowKey()
    func stats(_ out: UInt64) -> FlowStats { flowStats(out: out, first: hour0, last: hour0) }
    try store.record(makeReport(hour0, deltas: [delta(key, stats(UInt64.max)), delta(key, stats(UInt64.max))]), now: ts(hour0))
    try store.record(makeReport(hour0, deltas: [delta(key, stats(5))]), now: ts(hour0))
    #expect(try sqlRows(url, "SELECT bytes_out FROM flow_buckets") == [[.int(Int64.max)]])

    let nearMax = flowKey("near")
    try store.record(makeReport(hour0, deltas: [delta(nearMax, stats(UInt64(Int64.max) - 1))]), now: ts(hour0))
    try store.record(makeReport(hour0, deltas: [delta(nearMax, stats(5))]), now: ts(hour0))
    #expect(try sqlRows(url, "SELECT bytes_out FROM flow_buckets WHERE endpoint = 'near'") == [[.int(Int64.max)]])
}

@Test func countersSummedAcrossBucketsClampWithoutThrowing() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let clamped = UInt64(Int64.max)
    let maxKey = flowKey("max"), bigKey = flowKey("big"), fineKey = flowKey("fine")
    for minute in 0..<2 {
        let at = hour0 + Double(minute) * 60
        try store.record(
            makeReport(at, deltas: [
                delta(maxKey, flowStats(out: clamped, first: at, last: at)),
                delta(bigKey, flowStats(out: 6_000_000_000_000_000_000, first: at, last: at)),
                delta(fineKey, flowStats(out: 1_000, first: at, last: at)),
            ]), now: ts(at))
    }
    let rows = byKey(try store.rows(.day, now: ts(hour0 + 300), for: .admin))
    #expect(rows[maxKey]?.bytesOut == clamped)
    #expect(rows[bigKey]?.bytesOut == clamped)
    #expect(rows[fineKey]?.bytesOut == 2_000)
}

// MARK: - Files and schema

@Test func databaseSchemaMatchesTheDocumentedColumns() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try store.record(makeReport(hour0), now: ts(hour0))
    let expected: [String: Set<String>] = [
        "origins": ["id", "origin", "uid"],
        "flow_buckets": [
            "minute", "origin_id", "endpoint", "port", "transport", "direction", "bytes_out", "bytes_in", "allowed",
            "blocked", "would_block", "first_seen", "last_seen",
        ],
        "decisions": [
            "id", "at", "origin_id", "endpoint", "port", "transport", "direction", "kind", "policy_id", "policy_name",
            "rule_id",
        ],
        "rule_hits": ["policy_id", "rule_id", "enforced", "audit", "last_at"],
    ]
    for (table, columns) in expected {
        let actual = Set(try sqlRows(url, "SELECT name FROM pragma_table_info('\(table)')").compactMap { row -> String? in
            if case .text(let name) = row[0] { name } else { nil }
        })
        #expect(actual == columns, "table \(table)")
    }
}

@Test func databaseIsWALWithUserVersionThree() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try store.record(makeReport(hour0), now: ts(hour0))
    #expect(try sqlRows(url, "PRAGMA journal_mode") == [[.text("wal")]])
    #expect(try sqlInt(url, "PRAGMA user_version") == 3)
}

@Test func recordIsCommittedBeforeItReturns() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try store.record(
        makeReport(hour0, deltas: [delta(flowKey(), flowStats(out: 1, first: hour0, last: hour0))], decisions: [decision(hour0)]),
        now: ts(hour0))
    // A second connection sees the data while the store is still open.
    #expect(try counts(url, "flow_buckets") == 1)
    #expect(try counts(url, "decisions") == 1)
}

@Test func databaseFilesAreOwnerOnly() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try store.record(
        makeReport(hour0, deltas: [delta(flowKey(), flowStats(out: 1, first: hour0, last: hour0))]), now: ts(hour0))
    #expect(mode(url) == 0o600)
    for suffix in ["-wal", "-shm"] where exists(sibling(url, suffix)) {
        #expect((mode(sibling(url, suffix)) ?? 0o777) & 0o077 == 0, "history.sqlite\(suffix) is accessible to group or others")
    }
}

@Test func existingLooseDatabaseModeIsTightened() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    do {
        let first = try HistoryStore(url: url)
        try first.record(makeReport(hour0), now: ts(hour0))
    }
    try setMode(0o644, url)
    let store = try HistoryStore(url: url)
    try store.record(makeReport(hour0 + 1), now: ts(hour0 + 1))
    #expect(mode(url) == 0o600)
}

@Test func reopenKeepsDataAndDoesNotMoveItAside() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let key = flowKey()
    let stats = flowStats(out: 5, in: 6, allowed: 1, first: hour0 + 5, last: hour0 + 30)
    do {
        let first = try HistoryStore(url: url)
        try first.record(
            makeReport(hour0 + 30, deltas: [delta(key, stats)], decisions: [decision(hour0 + 30)],
                       audit: [AuditCount(rule: ruleRef(1, rule: "a"), count: 2)]),
            now: ts(hour0 + 30))
    }
    let second = try HistoryStore(url: url)
    #expect(try second.rows(.day, now: ts(hour0 + 60), for: .admin) == [LiveRow(key: key, stats: stats)])
    #expect(try counts(url, "decisions") == 1)
    #expect(try counts(url, "rule_hits") == 2)
    #expect(!exists(sibling(url, ".old")))
    try second.record(
        makeReport(hour0 + 40, deltas: [delta(key, flowStats(out: 1, first: hour0 + 40, last: hour0 + 40))]), now: ts(hour0 + 40))
    #expect(try second.rows(.day, now: ts(hour0 + 60), for: .admin).first?.stats.bytesOut == 6)
}

@Test func emptyExistingFileIsInitialised() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    plant(Data(), at: url)
    let store = try HistoryStore(url: url)
    try store.record(
        makeReport(hour0, deltas: [delta(flowKey(), flowStats(out: 1, first: hour0, last: hour0))]), now: ts(hour0))
    #expect(try sqlInt(url, "PRAGMA user_version") == 3)
    #expect(try store.rows(.day, now: ts(hour0 + 60), for: .admin).count == 1)
}

@Test func unknownSchemaVersionIsMovedAside() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let old = sibling(url, ".old")
    try sqlExec(url, "CREATE TABLE marker(x INTEGER); INSERT INTO marker VALUES (42); PRAGMA user_version = 4;")
    let store = try HistoryStore(url: url)
    #expect(try sqlInt(old, "PRAGMA user_version") == 4)
    #expect(try sqlInt(old, "SELECT x FROM marker") == 42, "the old data is kept, not deleted")
    #expect(!exists(sibling(url, ".old-wal")) && !exists(sibling(url, ".old-shm")))
    #expect(try sqlInt(url, "PRAGMA user_version") == 3)
    try store.record(
        makeReport(hour0, deltas: [delta(flowKey(), flowStats(out: 1, first: hour0, last: hour0))]), now: ts(hour0))
    #expect(try store.rows(.day, now: ts(hour0 + 60), for: .admin).count == 1)
    #expect(mode(url) == 0o600)
}

@Test func corruptFileIsMovedAside() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let junk = garbage(seed: 11)
    plant(junk, at: url)
    plant(garbage(seed: 12, count: 600), at: sibling(url, "-wal"))
    plant(garbage(seed: 13, count: 600), at: sibling(url, "-shm"))
    let store = try HistoryStore(url: url)
    #expect(FileManager.default.contents(atPath: sibling(url, ".old").path) == junk)
    #expect(!exists(sibling(url, ".old-wal")) && !exists(sibling(url, ".old-shm")))
    try store.record(
        makeReport(hour0, deltas: [delta(flowKey(), flowStats(out: 3, first: hour0, last: hour0))]), now: ts(hour0))
    #expect(try store.rows(.day, now: ts(hour0 + 60), for: .admin).map(\.stats.bytesOut) == [3])
    #expect(try sqlInt(url, "PRAGMA user_version") == 3)
    #expect(mode(url) == 0o600)
}

@Test func textFileThatIsNotADatabaseIsMovedAside() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let text = Data(String(repeating: "this is not a database\n", count: 400).utf8)
    plant(text, at: url)
    let store = try HistoryStore(url: url)
    #expect(FileManager.default.contents(atPath: sibling(url, ".old").path) == text)
    try store.record(makeReport(hour0), now: ts(hour0))
}

@Test func aSecondCorruptionReplacesTheEarlierMovedAsideFile() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    plant(garbage(seed: 21), at: url)
    do { _ = try HistoryStore(url: url) }
    let second = garbage(seed: 22)
    for suffix in ["-wal", "-shm"] { try? FileManager.default.removeItem(at: sibling(url, suffix)) }
    plant(second, at: url)
    _ = try HistoryStore(url: url)
    #expect(FileManager.default.contents(atPath: sibling(url, ".old").path) == second)
}

// MARK: - Hostile and extreme input

@Test func hostileStringsRoundTripVerbatim() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let endpoints = [
        "quote'd \"double\" `tick`", "'; DROP TABLE flow_buckets; --", "x' OR '1'='1", "ünïcödé 日本語 🙂 e\u{301}",
        "", "  padded  ", "UPPER.Example", "line\nbreak\ttab", "%_\\", String(repeating: "x", count: 100_000),
    ]
    let hostilePath = "/tmp/it's \"x\"; DROP TABLE origins; --/日本語"
    var process = processIdentity("curl")
    process.path = hostilePath
    process.signingID = "com.example.'; DROP TABLE decisions;--"
    let origin = FlowOrigin(process: process, app: nil)
    let keys = endpoints.map { FlowKey(origin: origin, endpoint: $0, port: 443, transport: .tcp, direction: .outbound) }
    let rule = RuleRef(policyID: uuid(1), policyName: "na'me\"; DROP TABLE rule_hits;--🙂", ruleID: "r'1\"")
    try store.record(
        makeReport(
            hour0,
            deltas: keys.map { delta($0, flowStats(out: 1, first: hour0, last: hour0)) },
            decisions: [decision(hour0, keys[1], rule: rule)],
            audit: [AuditCount(rule: rule, count: 1)]),
        now: ts(hour0))

    let rows = try store.rows(.day, now: ts(hour0 + 60), for: .admin)
    #expect(Set(rows.map { Array($0.key.endpoint.utf8) }) == Set(endpoints.map { Array($0.utf8) }))
    #expect(rows.count == endpoints.count)
    #expect(rows.allSatisfy { Array($0.key.origin.process.path.utf8) == Array(hostilePath.utf8) })
    #expect(rows.allSatisfy { $0.key.origin == origin })

    let stored = try sqlRows(url, "SELECT policy_name, rule_id, endpoint FROM decisions")
    #expect(stored == [[.text(rule.policyName), .text("r'1\""), .text("'; DROP TABLE flow_buckets; --")]])
    #expect(try sqlRows(url, "SELECT rule_id FROM rule_hits") == [[.text("r'1\"")]])
    for table in ["origins", "flow_buckets", "decisions", "rule_hits"] {
        #expect(try counts(url, table) >= 1, "table \(table) lost its rows")
    }
}

@Test func canonicallyEquivalentUnicodeEndpointsStayDistinct() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let composed = "caf\u{e9}.example"
    let decomposed = "cafe\u{301}.example"
    try store.record(
        makeReport(hour0, deltas: [composed, decomposed].map { delta(flowKey($0), flowStats(out: 1, first: hour0, last: hour0)) }),
        now: ts(hour0))
    let rows = try store.rows(.day, now: ts(hour0 + 60), for: .admin)
    #expect(Set(rows.map { Array($0.key.endpoint.utf8) }) == [Array(composed.utf8), Array(decomposed.utf8)])
}

@Test(arguments: [
    Double.nan, .infinity, -.infinity, 1e300, -1e300, 1e19, -1e19, Date.distantFuture.timeIntervalSince1970,
    Date.distantPast.timeIntervalSince1970,
])
func nonsenseTimesNeverCrashAndNeverHalfCommit(time: Double) throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let report = makeReport(
        hour0,
        deltas: [
            delta(flowKey("good"), flowStats(out: 1, first: hour0, last: hour0)),
            delta(flowKey("bad"), FlowStats(
                bytesOut: 1, bytesIn: 0, allowedFlows: 0, blockedFlows: 0, wouldBlockFlows: 0,
                firstSeen: Date(timeIntervalSince1970: time), lastSeen: Date(timeIntervalSince1970: time))),
        ],
        decisions: [DecisionEvent(at: Date(timeIntervalSince1970: time), key: flowKey("bad"), kind: .blocked, rule: ruleRef())])
    var recorded = true
    do { try store.record(report, now: ts(hour0)) } catch { recorded = false }
    if !recorded {
        #expect(try counts(url, "flow_buckets") == 0, "a failed record must roll back completely")
        #expect(try counts(url, "decisions") == 0)
        #expect(try counts(url, "rule_hits") == 0)
    }
    _ = try store.rows(.day, now: ts(hour0 + 60), for: .admin)
    try store.record(
        makeReport(hour0 + 1, deltas: [delta(flowKey("after"), flowStats(out: 1, first: hour0, last: hour0))]), now: ts(hour0 + 1))
    #expect(try store.rows(.day, now: ts(hour0 + 60), for: .admin).map(\.key.endpoint).contains("after"))
}

// MARK: - Concurrency

@Test func concurrentRecordsAreAllCounted() async throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let key = flowKey()
    let tasks = 8, perTask = 25
    let succeeded = await withTaskGroup(of: Int.self) { group in
        for _ in 0..<tasks {
            group.addTask {
                var ok = 0
                for _ in 0..<perTask {
                    let report = makeReport(
                        hour0 + 10, deltas: [delta(key, flowStats(out: 1, allowed: 1, first: hour0 + 10, last: hour0 + 10))],
                        decisions: [decision(hour0 + 10, key)])
                    if (try? store.record(report, now: ts(hour0 + 10))) != nil { ok += 1 }
                    _ = try? store.rows(.day, now: ts(hour0 + 60), for: .admin)
                }
                return ok
            }
        }
        return await group.reduce(0, +)
    }
    #expect(succeeded == tasks * perTask)
    let rows = try store.rows(.day, now: ts(hour0 + 60), for: .admin)
    #expect(rows.count == 1)
    #expect(rows.first?.stats.bytesOut == UInt64(tasks * perTask))
    #expect(rows.first?.stats.allowedFlows == UInt64(tasks * perTask))
}

// MARK: - Sequence test against a model

@Test func randomRecordSequencesMatchAModel() throws {
    let seed: UInt64 = 0x5EED_0008
    var rng = SeededGenerator(seed: seed)
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let now = hour0 + 90_000
    let origins = [processIdentity("curl", uid: 501), processIdentity("ssh", uid: 501), processIdentity("nc", uid: 502)]
    let hosts = ["a.example", "b.example", "10.0.0.1", "c.example"]
    // Ages stay at least two minutes away from the 5 m, 1 h and 24 h cut-offs, so bucket rounding cannot matter.
    let ageBands: [Range<Int>] = [0..<180, 420..<3_480, 3_720..<86_280, 86_520..<89_000]

    var events: [(key: FlowKey, stats: FlowStats)] = []
    func expected(_ range: HistoryRange, _ viewer: Viewer) -> [FlowKey: FlowStats] {
        var result: [FlowKey: FlowStats] = [:]
        for (key, stats) in events where stats.lastSeen.timeIntervalSince1970 >= now - range.seconds {
            if case .user(let uid) = viewer, key.origin.process.uid != uid { continue }
            guard var total = result[key] else {
                result[key] = stats
                continue
            }
            total.bytesOut += stats.bytesOut
            total.bytesIn += stats.bytesIn
            total.allowedFlows += stats.allowedFlows
            total.blockedFlows += stats.blockedFlows
            total.wouldBlockFlows += stats.wouldBlockFlows
            total.firstSeen = min(total.firstSeen, stats.firstSeen)
            total.lastSeen = max(total.lastSeen, stats.lastSeen)
            result[key] = total
        }
        return result
    }
    func check(_ step: Int) throws {
        for range in HistoryRange.allCases {
            for viewer in [Viewer.admin, .user(501), .user(502), .user(999)] {
                let rows = try store.rows(range, now: ts(now), for: viewer)
                #expect(rows.count == expected(range, viewer).count, "seed \(seed) step \(step) \(range) \(viewer): row count")
                #expect(byKey(rows) == expected(range, viewer), "seed \(seed) step \(step) \(range) \(viewer)")
            }
        }
    }

    for step in 1...60 {
        var deltas: [FlowDelta] = []
        for _ in 0..<rng.int(1..<5) {
            let band = rng.pick(ageBands)
            let last = now - Double(rng.int(band))
            let first = last - Double(rng.int(0..<100))
            let key = FlowKey(
                origin: FlowOrigin(process: rng.pick(origins), app: nil), endpoint: rng.pick(hosts),
                port: rng.pick([443, 80]), transport: rng.pick([.tcp, .udp]), direction: .outbound)
            let stats = flowStats(
                out: UInt64(rng.int(0..<1_000)), in: UInt64(rng.int(0..<1_000)), allowed: UInt64(rng.int(0..<3)),
                blocked: UInt64(rng.int(0..<3)), wouldBlock: UInt64(rng.int(0..<3)), first: first, last: last)
            deltas.append(delta(key, stats))
            events.append((key, stats))
        }
        try store.record(makeReport(now - Double(rng.int(0..<100)), deltas: deltas), now: ts(now))
        if step % 10 == 0 { try check(step) }
    }
}

// MARK: - Rollback and open failures

@Test func rolledBackReportRestoresTheBucketCountForTheCap() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, bucketRowLimit: 3)
    let bad = FlowStats(
        bytesOut: 1, bytesIn: 0, allowedFlows: 0, blockedFlows: 0, wouldBlockFlows: 0,
        firstSeen: ts(hour0), lastSeen: Date(timeIntervalSince1970: .nan))
    #expect(throws: (any Error).self) {
        try store.record(
            makeReport(hour0, deltas: [
                delta(flowKey("g1"), flowStats(out: 1, first: hour0, last: hour0)),
                delta(flowKey("g2"), flowStats(out: 1, first: hour0, last: hour0)),
                delta(flowKey("nan"), bad),
            ]), now: ts(hour0))
    }
    #expect(try counts(url, "flow_buckets") == 0)
    // If the failed report left its two inserts in the in-memory count, the cap would see 5 rows here and delete good ones.
    for minute in 0..<3 {
        let at = hour0 + Double(minute) * 60 + 5
        try store.record(
            makeReport(at, deltas: [delta(flowKey("ok\(minute)"), flowStats(out: 1, first: at, last: at))]), now: ts(at))
    }
    #expect(try counts(url, "flow_buckets") == 3)
}

@Test func rolledBackReportRestoresTheDecisionCountForTheCap() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, decisionLimit: 3)
    #expect(throws: (any Error).self) {
        try store.record(
            makeReport(hour0, decisions: [
                decision(hour0 + 1), decision(hour0 + 2), decision(.nan),
            ]), now: ts(hour0))
    }
    #expect(try counts(url, "decisions") == 0)
    for step in 1...3 {
        let at = hour0 + 100 + Double(step)
        try store.record(makeReport(at, decisions: [decision(at)]), now: ts(at))
    }
    #expect(try counts(url, "decisions") == 3, "a stale in-memory count would have evicted valid decisions")
}

@Test func transientLockOnOpenDoesNotMoveTheFileAside() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let key = flowKey()
    let stats = flowStats(out: 7, allowed: 1, first: hour0 + 5, last: hour0 + 5)
    do {
        let first = try HistoryStore(url: url)
        try first.record(makeReport(hour0 + 5, deltas: [delta(key, stats)]), now: ts(hour0 + 5))
    }
    let lock = try SQLiteLock(url: url, write: "INSERT INTO origins(origin, uid) VALUES ('lock-marker', 1);")
    defer { lock.release() }
    do {
        _ = try sqlRows(url, "SELECT count(*) FROM flow_buckets")
        Issue.record("the exclusive lock does not block a second reader, so this test would prove nothing")
        return
    } catch {}

    #expect(throws: (any Error).self) { _ = try HistoryStore(url: url) }
    #expect(!exists(sibling(url, ".old")), "a locked database is not a damaged one")
    #expect(!exists(sibling(url, ".old-wal")) && !exists(sibling(url, ".old-shm")))

    lock.release()
    let store = try HistoryStore(url: url)
    #expect(try store.rows(.day, now: ts(hour0 + 60), for: .admin) == [LiveRow(key: key, stats: stats)])
    #expect(!exists(sibling(url, ".old")))
}

@Test(arguments: ["origins", "flow_buckets", "file_buckets", "decisions", "rule_hits"])
func currentVersionFileWithADamagedTablePageIsMovedAside(table: String) throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    var rootPage: Int64 = 0
    var pageSize: Int64 = 0
    do {
        let store = try HistoryStore(url: url, keysPerOriginMinute: 1_000)
        let origins = (0..<5).map { flowKey("x", uid: 501, name: "app\($0)").origin }
        let deltas = (0..<300).map { index in
            delta(
                FlowKey(origin: origins[index % 5], endpoint: "host-\(index).example", port: 443, transport: .tcp, direction: .outbound),
                flowStats(out: 1, first: hour0, last: hour0))
        }
        let decisions = (0..<60).map { decision(hour0 + Double($0), flowKey("d\($0)"), rule: ruleRef(1, rule: "r\($0)")) }
        let audit = (0..<60).map { AuditCount(rule: ruleRef(2, rule: "a\($0)"), count: 1) }
        try store.record(makeReport(hour0 + 100, deltas: deltas, decisions: decisions, audit: audit), now: ts(hour0 + 100))
        let fileRows = (0..<300).map { index in
            fileRow(fileKey("/Users/alice/file-\(index)", uid: 501, name: "app\(index % 5)"),
                    fileStats(count: 1, first: hour0 + 100, last: hour0 + 100))
        }
        try store.recordFiles(fileRows, auditCounts: [], now: ts(hour0 + 100))
        rootPage = try sqlInt(url, "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = '\(table)'")
        pageSize = try sqlInt(url, "PRAGMA page_size")
    }
    // The store is closed, so everything is in the main file; make sure of it before editing that file.
    try sqlExec(url, "PRAGMA wal_checkpoint(TRUNCATE);")
    #expect(rootPage >= 2 && pageSize >= 512)
    let handle = try FileHandle(forUpdating: url)
    try handle.seek(toOffset: UInt64((rootPage - 1) * pageSize))
    try handle.write(contentsOf: Data(repeating: 0xFF, count: Int(pageSize)))
    try handle.close()
    let damaged = try #require(FileManager.default.contents(atPath: url.path))
    #expect(damaged.prefix(16) == Data("SQLite format 3\0".utf8), "the header must stay intact")

    let store = try HistoryStore(url: url)
    #expect(FileManager.default.contents(atPath: sibling(url, ".old").path) == damaged)
    try store.record(
        makeReport(hour0, deltas: [delta(flowKey(), flowStats(out: 3, first: hour0, last: hour0))]), now: ts(hour0))
    #expect(try store.rows(.day, now: ts(hour0 + 60), for: .admin).map(\.stats.bytesOut) == [3])
    #expect(try sqlInt(url, "PRAGMA user_version") == 3)
    #expect(mode(url) == 0o600)
}

// MARK: - Retention setter

@Test func pruneUsesNewRetention() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, retention: 86_400)
    let old = hour0
    let middle = hour0 + 1_200
    let recent = hour0 + 3_000
    let now = hour0 + 3_600
    for (name, at) in [("old", old), ("middle", middle), ("recent", recent)] {
        try store.record(
            makeReport(at, deltas: [delta(flowKey(name), flowStats(out: 1, first: at, last: at))]), now: ts(at))
    }
    try store.prune(now: ts(now))
    #expect(try counts(url, "flow_buckets") == 3)
    store.setRetention(1_800)
    try store.prune(now: ts(now))
    #expect(try counts(url, "flow_buckets") == 1)
    #expect(Set(try store.rows(.day, now: ts(now), for: .admin).map(\.key.endpoint)) == ["recent"])
}

@Test func pruneUsesALongerRetentionSetAfterInit() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, retention: 600)
    try store.record(
        makeReport(hour0, deltas: [delta(flowKey("old"), flowStats(out: 1, first: hour0, last: hour0))]), now: ts(hour0))
    store.setRetention(86_400)
    try store.prune(now: ts(hour0 + 3_600))
    #expect(try counts(url, "flow_buckets") == 1)
    store.setRetention(1_800)
    try store.prune(now: ts(hour0 + 3_600))
    #expect(try counts(url, "flow_buckets") == 0)
}

@Test func pruneUsesNewRetentionForDecisions() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, retention: 86_400)
    try store.record(makeReport(hour0, decisions: [decision(hour0, flowKey("old"))]), now: ts(hour0))
    try store.record(
        makeReport(hour0 + 3_000, decisions: [decision(hour0 + 3_000, flowKey("recent"))]), now: ts(hour0 + 3_000))
    store.setRetention(1_800)
    try store.prune(now: ts(hour0 + 3_600))
    #expect(try sqlRows(url, "SELECT endpoint FROM decisions") == [[.text("recent")]])
}

// MARK: - File buckets

private func sendFile(
    _ store: HistoryStore, _ key: FileKey, count: UInt64 = 1, wouldBlock: UInt64 = 0, sensitive: UInt64 = 0, at: Double
) throws {
    try store.recordFiles(
        [fileRow(key, FileStats(count: count, wouldBlock: wouldBlock, sensitive: sensitive, firstSeen: ts(at), lastSeen: ts(at)))],
        auditCounts: [], now: ts(at))
}

private func fileStatsAt(_ count: UInt64, _ wouldBlock: UInt64 = 0, _ first: Double, _ last: Double? = nil) -> FileStats {
    fileStats(count: count, wouldBlock: wouldBlock, first: first, last: last ?? first)
}

@Test func versionOneFileIsMovedAside() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let old = sibling(url, ".old")
    try sqlExec(url, "CREATE TABLE marker(x INTEGER); INSERT INTO marker VALUES (42); PRAGMA user_version = 1;")
    let store = try HistoryStore(url: url)
    #expect(try sqlInt(old, "PRAGMA user_version") == 1)
    #expect(try sqlInt(old, "SELECT x FROM marker") == 42, "the old data is kept, not deleted")
    #expect(try sqlInt(url, "PRAGMA user_version") == 3)
    try sendFile(store, fileKey(), at: hour0)
    #expect(try store.fileRows(.day, now: ts(hour0 + 60), for: .admin).count == 1)
}

@Test func versionTwoFileIsMovedAside() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let old = sibling(url, ".old")
    try sqlExec(url, "CREATE TABLE marker(x INTEGER); INSERT INTO marker VALUES (42); PRAGMA user_version = 2;")
    let store = try HistoryStore(url: url)
    #expect(try sqlInt(old, "PRAGMA user_version") == 2)
    #expect(try sqlInt(old, "SELECT x FROM marker") == 42, "the old data is kept, not deleted")
    #expect(try sqlInt(url, "PRAGMA user_version") == 3)
    try sendFile(store, fileKey(), sensitive: 1, at: hour0)
    #expect(try store.fileRows(.day, now: ts(hour0 + 60), for: .admin).map(\.stats.sensitive) == [1])
}

@Test func fileBucketsTableHasTheDocumentedColumns() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try sendFile(store, fileKey(), at: hour0)
    let columns = Set(try sqlRows(url, "SELECT name FROM pragma_table_info('file_buckets')").compactMap { row -> String? in
        if case .text(let name) = row[0] { name } else { nil }
    })
    #expect(
        columns == ["minute", "origin_id", "path", "op", "count", "would_block", "first_seen", "last_seen", "sensitive"])
    let primaryKey = try sqlRows(url, "SELECT name FROM pragma_table_info('file_buckets') WHERE pk > 0 ORDER BY pk")
    #expect(primaryKey == [[.text("minute")], [.text("origin_id")], [.text("path")], [.text("op")]])
}

@Test func fileBucketsPerMinute() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let key = fileKey("/Users/alice/a")
    try sendFile(store, key, count: 2, wouldBlock: 1, at: hour0 + 10)
    try sendFile(store, key, count: 3, at: hour0 + 70)
    try sendFile(store, key, count: 4, wouldBlock: 2, at: hour0 + 75)
    try sendFile(store, fileKey("/Users/alice/a", op: .write), count: 5, at: hour0 + 80)
    #expect(try sqlRows(url, "SELECT minute, path, op, count, would_block FROM file_buckets ORDER BY minute, op") == [
        [.int(minute0), .text("/Users/alice/a"), .text("read"), .int(2), .int(1)],
        [.int(minute0 + 1), .text("/Users/alice/a"), .text("read"), .int(7), .int(2)],
        [.int(minute0 + 1), .text("/Users/alice/a"), .text("write"), .int(5), .int(0)],
    ], "one bucket per minute, key and op; the same minute adds up")
    #expect(try counts(url, "flow_buckets") == 0)
}

@Test func fileRowsMergedPerKey() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let a = fileKey("/Users/alice/a"), aWrite = fileKey("/Users/alice/a", op: .write), b = fileKey("/Users/alice/b")
    try sendFile(store, a, count: 1, at: hour0 + 5)
    try sendFile(store, a, count: 2, wouldBlock: 1, at: hour0 + 65)
    try sendFile(store, a, count: 4, wouldBlock: 1, at: hour0 + 605)
    try sendFile(store, aWrite, count: 8, at: hour0 + 66)
    try sendFile(store, b, count: 16, wouldBlock: 16, at: hour0 + 5)

    let now = ts(hour0 + 705)
    let day = try store.fileRows(.day, now: now, for: .admin)
    #expect(fileByKey(day) == [
        a: fileStatsAt(7, 2, hour0 + 5, hour0 + 605),
        aWrite: fileStatsAt(8, 0, hour0 + 66),
        b: fileStatsAt(16, 16, hour0 + 5),
    ])
    #expect(day.count == 3, "one row per key, not per bucket")
    #expect(day.first?.key == a, "most recent last_seen first")
    #expect(try store.fileRows(.oneHour, now: now, for: .admin).count == 3)
    let recent = try store.fileRows(.fiveMinutes, now: now, for: .admin)
    #expect(fileByKey(recent) == [a: fileStatsAt(4, 1, hour0 + 605)], "only buckets inside the range are merged")
}

@Test func fileBucketsStoreSensitiveCount() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let key = fileKey("/Users/alice/.ssh/id_ed25519")
    try sendFile(store, key, count: 2, sensitive: 2, at: hour0 + 10)
    try sendFile(store, key, count: 3, sensitive: 1, at: hour0 + 20)
    try sendFile(store, key, count: 4, at: hour0 + 70)
    try sendFile(store, fileKey("/Users/alice/notes"), count: 5, at: hour0 + 80)
    #expect(try sqlRows(url, "SELECT minute, path, count, sensitive FROM file_buckets ORDER BY minute, path") == [
        [.int(minute0), .text("/Users/alice/.ssh/id_ed25519"), .int(5), .int(3)],
        [.int(minute0 + 1), .text("/Users/alice/.ssh/id_ed25519"), .int(4), .int(0)],
        [.int(minute0 + 1), .text("/Users/alice/notes"), .int(5), .int(0)],
    ], "the count adds up inside a bucket and stays 0 where nothing was sensitive")
}

@Test func fileRowsMergeSensitiveCount() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let a = fileKey("/Users/alice/a"), b = fileKey("/Users/alice/b")
    try sendFile(store, a, count: 1, sensitive: 1, at: hour0 + 5)
    try sendFile(store, a, count: 2, sensitive: 2, at: hour0 + 65)
    try sendFile(store, a, count: 4, at: hour0 + 605)
    try sendFile(store, a, count: 8, sensitive: 8, at: hour0 + 665)
    try sendFile(store, b, count: 16, at: hour0 + 5)
    let now = ts(hour0 + 705)
    let day = fileByKey(try store.fileRows(.day, now: now, for: .admin))
    #expect(day[a]?.sensitive == 11)
    #expect(day[a]?.count == 15)
    #expect(day[b]?.sensitive == 0)
    let recent = fileByKey(try store.fileRows(.fiveMinutes, now: now, for: .admin))
    #expect(recent[a]?.sensitive == 8, "only buckets inside the range are merged")
}

@Test func fileBucketsFoldKeepsSensitiveCount() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: historyURL(dir), keysPerOriginMinute: 2)
    let t = hour0 + 5
    func path(_ name: String, _ op: FileOp = .read) -> FileKey { fileKey("/Users/alice/\(name)", op: op) }
    try sendFile(store, path("a1"), count: 1, sensitive: 1, at: t)
    try sendFile(store, path("a2"), count: 2, at: t)
    try sendFile(store, path("a3"), count: 4, sensitive: 3, at: t)
    try sendFile(store, path("a4"), count: 8, sensitive: 5, at: t)
    try sendFile(store, path("a5", .write), count: 16, sensitive: 16, at: t)
    try sendFile(store, fileKey("(other)"), count: 32, sensitive: 7, at: t)
    try sendFile(store, path("a1"), count: 64, sensitive: 2, at: t)

    let rows = fileByKey(try store.fileRows(.day, now: ts(hour0 + 300), for: .admin))
    #expect(rows[path("a1")]?.sensitive == 3, "a key at the quota keeps merging")
    #expect(rows[path("a2")]?.sensitive == 0)
    #expect(rows[fileKey("(other)")]?.sensitive == 15, "a3 + a4 + an already folded row")
    #expect(rows[fileKey("(other)", op: .write)]?.sensitive == 16, "the fold keeps the op")
    #expect(try sqlInt(url, "SELECT sum(sensitive) FROM file_buckets") == 1 + 3 + 5 + 16 + 7 + 2, "nothing is lost")
}

@Test func sensitiveCountClampsAtInt64Max() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let key = fileKey("/Users/alice/a")
    try sendFile(store, key, sensitive: .max, at: hour0 + 5)
    try sendFile(store, key, sensitive: 5, at: hour0 + 6)
    #expect(try sqlInt(url, "SELECT sensitive FROM file_buckets") == Int64.max, "the bucket clamps instead of wrapping")
    try sendFile(store, key, sensitive: .max, at: hour0 + 65)
    let merged = fileByKey(try store.fileRows(.day, now: ts(hour0 + 300), for: .admin))
    #expect(merged[key]?.sensitive == UInt64(Int64.max))
}

@Test func fileBucketsFoldPastPerOriginMinuteCap() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir), keysPerOriginMinute: 2)
    let t = hour0 + 5
    func path(_ name: String, _ op: FileOp = .read, ssh: Bool = false) -> FileKey {
        fileKey("/Users/alice/\(name)", op: op, name: ssh ? "ssh" : "cat")
    }
    // Flows at their own quota must not fold files.
    for host in ["f1", "f2", "f3"] {
        try store.record(
            makeReport(t, deltas: [delta(flowKey(host, name: "cat"), flowStats(out: 1, first: t, last: t))]), now: ts(t))
    }
    try sendFile(store, path("a1"), count: 1, wouldBlock: 1, at: t)
    try sendFile(store, path("a2"), count: 2, at: t)
    try sendFile(store, path("a3"), count: 4, wouldBlock: 1, at: t)
    try sendFile(store, path("a4", .write), count: 8, at: t)
    try sendFile(store, path("a1"), count: 16, at: t)
    try sendFile(store, fileKey("(other)", op: .read), count: 32, wouldBlock: 2, at: t)
    try sendFile(store, path("b1", ssh: true), at: t)
    try sendFile(store, path("b2", ssh: true), at: t)
    try sendFile(store, path("a3"), count: 64, at: t + 60)

    let rows = fileByKey(try store.fileRows(.day, now: ts(hour0 + 300), for: .admin))
    #expect(rows == [
        path("a1"): fileStatsAt(17, 1, t),
        path("a2"): fileStatsAt(2, 0, t),
        fileKey("(other)", op: .read): fileStatsAt(36, 3, t),
        fileKey("(other)", op: .write): fileStatsAt(8, 0, t),
        path("a3"): fileStatsAt(64, 0, t + 60),
        path("b1", ssh: true): fileStatsAt(1, 0, t),
        path("b2", ssh: true): fileStatsAt(1, 0, t),
    ])
}

@Test func fileBucketCapKeepsAnExistingKeyMergingAtTheLimitInOneBatch() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir), keysPerOriginMinute: 1)
    let t = hour0 + 5
    try store.recordFiles(
        [
            fileRow(fileKey("/a"), fileStatsAt(1, 0, t)), fileRow(fileKey("/b"), fileStatsAt(2, 1, t)),
            fileRow(fileKey("/a"), fileStatsAt(4, 0, t)),
        ], auditCounts: [], now: ts(t))
    #expect(fileByKey(try store.fileRows(.day, now: ts(hour0 + 60), for: .admin)) == [
        fileKey("/a"): fileStatsAt(5, 0, t), fileKey("(other)"): fileStatsAt(2, 1, t),
    ])
}

@Test func fileBucketRowLimitDropsOldestMinuteWithoutTouchingFlows() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let minuteOf: (Int) -> Double = { hour0 + Double($0) * 60 + 5 }
    let flowAt = minuteOf(-5)
    do {
        let store = try HistoryStore(url: url, fileBucketRowLimit: 3)
        try store.record(
            makeReport(flowAt, deltas: [
                delta(flowKey("f1"), flowStats(out: 1, first: flowAt, last: flowAt)),
                delta(flowKey("f2"), flowStats(out: 1, first: flowAt, last: flowAt)),
            ], decisions: [decision(flowAt)]), now: ts(flowAt))
        try sendFile(store, fileKey("/a1"), at: minuteOf(0))
        try sendFile(store, fileKey("/a2"), at: minuteOf(0))
        try sendFile(store, fileKey("/b"), at: minuteOf(1))
        #expect(try counts(url, "file_buckets") == 3, "a count at the limit is kept")
        try sendFile(store, fileKey("/c"), at: minuteOf(2))
        #expect(try sqlRows(url, "SELECT DISTINCT minute FROM file_buckets ORDER BY minute")
            == [[.int(minute0 + 1)], [.int(minute0 + 2)]], "the whole oldest minute goes")
        #expect(try counts(url, "file_buckets") == 2)
        #expect(try counts(url, "flow_buckets") == 2, "flow history is untouched")
        #expect(try counts(url, "decisions") == 1)
    }

    // The count is read back from the file, so the limit still holds in a new process.
    let reopened = try HistoryStore(url: url, fileBucketRowLimit: 3)
    try sendFile(reopened, fileKey("/d1"), at: minuteOf(3))
    try sendFile(reopened, fileKey("/d2"), at: minuteOf(3))
    #expect(try sqlRows(url, "SELECT DISTINCT minute FROM file_buckets ORDER BY minute")
        == [[.int(minute0 + 2)], [.int(minute0 + 3)]])
    #expect(try counts(url, "file_buckets") == 3)
    #expect(try counts(url, "flow_buckets") == 2)
}

@Test func flowBucketCapNeverTouchesFileBuckets() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, bucketRowLimit: 1)
    for minute in 0..<5 {
        try sendFile(store, fileKey("/f\(minute)"), at: hour0 + Double(minute) * 60 + 5)
    }
    for minute in 5..<8 {
        let at = hour0 + Double(minute) * 60 + 5
        try store.record(
            makeReport(at, deltas: [delta(flowKey("h\(minute)"), flowStats(out: 1, first: at, last: at))]), now: ts(at))
    }
    #expect(try counts(url, "flow_buckets") == 1)
    #expect(try counts(url, "file_buckets") == 5)
}

@Test func recordFilesAddsRuleHitsInOneTransaction() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try store.recordFiles(
        [fileRow(fileKey(), fileStatsAt(3, 3, hour0 + 5))],
        auditCounts: [AuditCount(rule: ruleRef(1, rule: "f1"), count: 3), AuditCount(rule: ruleRef(1, rule: "f2"), count: 1)],
        now: ts(hour0 + 5))
    try store.recordFiles(
        [], auditCounts: [AuditCount(rule: ruleRef(1, rule: "f1"), count: 2)], now: ts(hour0 + 100))
    try store.record(
        makeReport(hour0 + 200, audit: [AuditCount(rule: ruleRef(1, rule: "f1"), count: 1)]), now: ts(hour0 + 200))
    let hits = try store.ruleHits()
    #expect(hits.map(\.ruleID) == ["f1", "f2"])
    #expect(hits.map(\.audit) == [6, 1], "file audit counts add up with each other and with flow ones")
    #expect(hits.map(\.enforced) == [0, 0], "file rules are audit-only")
    #expect(hits.map(\.lastAt) == [ts(hour0 + 200), ts(hour0 + 5)])
    #expect(try counts(url, "file_buckets") == 1)
    #expect(try counts(url, "decisions") == 0)
}

@Test func failedRecordFilesLeavesNeitherBucketsNorRuleHits() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let bad = FileStats(count: 1, wouldBlock: 0, firstSeen: ts(hour0), lastSeen: Date(timeIntervalSince1970: .nan))
    #expect(throws: (any Error).self) {
        try store.recordFiles(
            [fileRow(fileKey("/g1"), fileStatsAt(1, 0, hour0)), fileRow(fileKey("/g2"), fileStatsAt(1, 0, hour0)),
             fileRow(fileKey("/nan"), bad)],
            auditCounts: [AuditCount(rule: ruleRef(1, rule: "f1"), count: 9)], now: ts(hour0))
    }
    #expect(try counts(url, "file_buckets") == 0)
    #expect(try counts(url, "rule_hits") == 0)
    #expect(try counts(url, "origins") == 0)
    #expect(try store.fileRows(.day, now: ts(hour0 + 60), for: .admin).isEmpty)
}

@Test func rolledBackFileReportRestoresTheFileBucketCountForTheCap() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, fileBucketRowLimit: 3)
    let bad = FileStats(count: 1, wouldBlock: 0, firstSeen: ts(hour0), lastSeen: Date(timeIntervalSince1970: .nan))
    #expect(throws: (any Error).self) {
        try store.recordFiles(
            [fileRow(fileKey("/g1"), fileStatsAt(1, 0, hour0)), fileRow(fileKey("/g2"), fileStatsAt(1, 0, hour0)),
             fileRow(fileKey("/nan"), bad)], auditCounts: [], now: ts(hour0))
    }
    // A stale in-memory count would make the cap see 5 rows here and delete good ones.
    for minute in 0..<3 {
        try sendFile(store, fileKey("/ok\(minute)"), at: hour0 + Double(minute) * 60 + 5)
    }
    #expect(try counts(url, "file_buckets") == 3)
}

@Test func pruneDeletesOldFileBuckets() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    try sendFile(store, fileKey("/old"), at: hour0)
    try sendFile(store, fileKey("/new"), at: hour0 + 3_600)
    try store.recordFiles([], auditCounts: [AuditCount(rule: ruleRef(1, rule: "f1"), count: 1)], now: ts(hour0))

    try store.prune(now: ts(hour0 + 86_400 - 1))
    #expect(try counts(url, "file_buckets") == 2)
    try store.prune(now: ts(hour0 + 86_400 + 1))
    #expect(try sqlRows(url, "SELECT path FROM file_buckets") == [[.text("/new")]])
    #expect(try store.fileRows(.day, now: ts(hour0 + 86_400 + 1), for: .admin).map(\.key.path) == ["/new"])
    #expect(try store.ruleHits().count == 1, "rule hits stay")
}

@Test func pruneHonoursACustomRetentionForFileBuckets() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, retention: 600)
    try sendFile(store, fileKey(), at: hour0)
    try store.prune(now: ts(hour0 + 599))
    #expect(try counts(url, "file_buckets") == 1)
    try store.prune(now: ts(hour0 + 601))
    #expect(try counts(url, "file_buckets") == 0)
}

@Test func pruneFreesFileRowsForTheCap() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url, fileBucketRowLimit: 2)
    try sendFile(store, fileKey("/old1"), at: hour0 + 5)
    try sendFile(store, fileKey("/old2"), at: hour0 + 5)
    try store.prune(now: ts(hour0 + 90_000))
    #expect(try counts(url, "file_buckets") == 0)
    try sendFile(store, fileKey("/new1"), at: hour0 + 90_005)
    try sendFile(store, fileKey("/new2"), at: hour0 + 90_005)
    #expect(try counts(url, "file_buckets") == 2, "a stale count would make the cap delete the new rows")
}

@Test func pruneKeepsFileOnlyOrigin() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let old = hour0, recent = hour0 + 86_000, now = hour0 + 90_000
    try sendFile(store, fileKey("/recent", uid: 501), at: recent)
    try sendFile(store, fileKey("/old", uid: 502), at: old)
    try store.record(
        makeReport(recent, deltas: [delta(flowKey("flows", uid: 503), flowStats(out: 1, first: recent, last: recent))]),
        now: ts(recent))
    try store.record(
        makeReport(old, deltas: [delta(flowKey("old-flows", uid: 504), flowStats(out: 1, first: old, last: old))]),
        now: ts(old))
    try store.prune(now: ts(now))
    #expect(try sqlRows(url, "SELECT uid FROM origins ORDER BY uid") == [[.int(501)], [.int(503)]])
    #expect(try store.fileRows(.day, now: ts(now), for: .admin).map(\.key.path) == ["/recent"])
}

@Test func fileRowsScopedByUID() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let own = fileKey("/own", uid: 501)
    let viaApp = fileKey("/via-app", uid: 502, appUID: 501, launcherUID: 501)
    let huge = fileKey("/huge", uid: UInt32.max)
    for key in [own, viaApp, huge] { try sendFile(store, key, at: hour0) }
    func paths(_ viewer: Viewer) throws -> Set<String> {
        Set(try store.fileRows(.day, now: ts(hour0 + 60), for: viewer).map(\.key.path))
    }
    #expect(try paths(.user(501)) == ["/own"], "the app's and the launcher's uid do not grant access")
    #expect(try paths(.user(502)) == ["/via-app"])
    #expect(try paths(.user(UInt32.max)) == ["/huge"])
    #expect(try paths(.user(503)).isEmpty)
    #expect(try paths(.admin) == ["/own", "/via-app", "/huge"])
    #expect(try Set(sqlRows(url, "SELECT uid FROM origins")) == [[.int(501)], [.int(502)], [.int(Int64(UInt32.max))]])
}

@Test func fileRowsScopedPerViewerDoNotMixFlowRows() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    try sendFile(store, fileKey("/file"), at: hour0)
    try store.record(
        makeReport(hour0, deltas: [delta(flowKey("flow.example"), flowStats(out: 1, first: hour0, last: hour0))]),
        now: ts(hour0))
    #expect(try store.fileRows(.day, now: ts(hour0 + 60), for: .admin).map(\.key.path) == ["/file"])
    #expect(try store.rows(.day, now: ts(hour0 + 60), for: .admin).map(\.key.endpoint) == ["flow.example"])
}

@Test func fileRowsSplitByLauncherAndKeepItThroughStorage() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let plain = fileKey("/f"), launched = fileKey("/f", launcherUID: 501)
    try sendFile(store, plain, count: 1, at: hour0)
    try sendFile(store, launched, count: 2, at: hour0)
    try sendFile(store, launched, count: 4, at: hour0 + 1)
    #expect(fileByKey(try store.fileRows(.day, now: ts(hour0 + 60), for: .admin)) == [
        plain: fileStatsAt(1, 0, hour0), launched: fileStatsAt(6, 0, hour0, hour0 + 1),
    ])
    let stored = try sqlRows(url, "SELECT origin FROM origins ORDER BY length(origin)")
    guard case .text(let plainJSON) = stored[0][0] else {
        Issue.record("origin column is not text: \(stored)")
        return
    }
    #expect(!plainJSON.contains("launchedBy"), "a nil launcher is not stored: \(plainJSON)")
    #expect(stored.count == 2)
}

@Test func fileRowsAreLimitedMostRecentFirst() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir), rowLimit: 2)
    for (index, name) in ["a", "b", "c", "d"].enumerated() {
        try sendFile(store, fileKey("/\(name)"), at: hour0 + Double(index + 1) * 10)
    }
    #expect(try store.fileRows(.day, now: ts(hour0 + 60), for: .admin).map(\.key.path) == ["/d", "/c"])
}

@Test func hostilePathsRoundTripVerbatim() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let paths = [
        "/Users/alice/it's \"quoted\"; DROP TABLE file_buckets;--", "/Users/alice/ünï/日本語/🙂", "/tmp/new\nline",
        "/tmp/caf\u{00E9}", "/tmp/cafe\u{0301}", "/tmp/" + String(repeating: "long/", count: 4_000), "(other)x", " /padded ",
    ]
    for path in paths { try sendFile(store, fileKey(path), at: hour0) }
    let stored = try store.fileRows(.day, now: ts(hour0 + 60), for: .admin).map(\.key.path)
    #expect(stored.count == paths.count)
    #expect(Set(stored) == Set(paths), "canonically equivalent spellings stay distinct")
}

@Test func fileCountersClampAtInt64Max() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let store = try HistoryStore(url: url)
    let key = fileKey()
    try store.recordFiles(
        [fileRow(key, fileStats(count: .max, wouldBlock: .max, first: hour0, last: hour0)),
         fileRow(key, fileStats(count: .max, wouldBlock: 5, first: hour0, last: hour0))], auditCounts: [], now: ts(hour0))
    try sendFile(store, key, count: 3, wouldBlock: 3, at: hour0)
    #expect(try sqlRows(url, "SELECT count, would_block FROM file_buckets") == [[.int(Int64.max), .int(Int64.max)]])
    let clamped = UInt64(Int64.max)
    #expect(try store.fileRows(.day, now: ts(hour0 + 60), for: .admin)
        == [fileRow(key, fileStats(count: clamped, wouldBlock: clamped, first: hour0, last: hour0))])

    let other = fileKey("/big")
    for minute in 0..<2 {
        try sendFile(store, other, count: 6_000_000_000_000_000_000, at: hour0 + Double(minute) * 60)
    }
    #expect(try store.fileRows(.day, now: ts(hour0 + 300), for: .admin).first { $0.key == other }?.stats.count == clamped)
}

@Test func fileRowsSurviveReopen() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = historyURL(dir)
    let key = fileKey("/kept", launcherUID: 501)
    do {
        let first = try HistoryStore(url: url)
        try first.recordFiles(
            [fileRow(key, fileStatsAt(3, 2, hour0 + 5, hour0 + 30))],
            auditCounts: [AuditCount(rule: ruleRef(1, rule: "f1"), count: 2)], now: ts(hour0 + 30))
    }
    let second = try HistoryStore(url: url)
    #expect(try second.fileRows(.day, now: ts(hour0 + 60), for: .admin) == [fileRow(key, fileStatsAt(3, 2, hour0 + 5, hour0 + 30))])
    #expect(!exists(sibling(url, ".old")))
    #expect(try second.ruleHits().map(\.audit) == [2])
}

@Test func randomFileSequencesMatchAModel() throws {
    let seed: UInt64 = 0x5EED_0105
    var rng = SeededGenerator(seed: seed)
    let dir = try TempDir()
    defer { dir.remove() }
    let store = try HistoryStore(url: historyURL(dir))
    let now = hour0 + 90_000
    let names = ["cat", "ssh", "nc"]
    let paths = ["/Users/alice/a", "/Users/alice/b", "/tmp/c", "(other)"]
    // Ages stay at least two minutes away from the 5 m, 1 h and 24 h cut-offs, so bucket rounding cannot matter.
    let ageBands: [Range<Int>] = [0..<180, 420..<3_480, 3_720..<86_280, 86_520..<89_000]

    var events: [(key: FileKey, stats: FileStats)] = []
    func expected(_ range: HistoryRange, _ viewer: Viewer) -> [FileKey: FileStats] {
        var result: [FileKey: FileStats] = [:]
        for (key, stats) in events where stats.lastSeen.timeIntervalSince1970 >= now - range.seconds {
            if case .user(let uid) = viewer, key.origin.process.uid != uid { continue }
            guard var total = result[key] else {
                result[key] = stats
                continue
            }
            total.count += stats.count
            total.wouldBlock += stats.wouldBlock
            total.firstSeen = min(total.firstSeen, stats.firstSeen)
            total.lastSeen = max(total.lastSeen, stats.lastSeen)
            result[key] = total
        }
        return result
    }
    func check(_ step: Int) throws {
        for range in HistoryRange.allCases {
            for viewer in [Viewer.admin, .user(501), .user(502), .user(999)] {
                let rows = try store.fileRows(range, now: ts(now), for: viewer)
                #expect(rows.count == expected(range, viewer).count, "seed \(seed) step \(step) \(range) \(viewer): row count")
                #expect(fileByKey(rows) == expected(range, viewer), "seed \(seed) step \(step) \(range) \(viewer)")
            }
        }
    }

    for step in 1...60 {
        var batch: [FileRow] = []
        for _ in 0..<rng.int(1..<5) {
            let last = now - Double(rng.int(rng.pick(ageBands)))
            let first = last - Double(rng.int(0..<100))
            let key = fileKey(
                rng.pick(paths), op: rng.pick([.read, .write, .rename]), uid: rng.pick([501, 502]), name: rng.pick(names),
                launcherUID: rng.chance(30) ? 501 : nil)
            let stats = fileStats(count: UInt64(rng.int(1..<50)), wouldBlock: UInt64(rng.int(0..<3)), first: first, last: last)
            batch.append(fileRow(key, stats))
            events.append((key, stats))
        }
        try store.recordFiles(batch, auditCounts: [], now: ts(now))
        if step % 10 == 0 { try check(step) }
    }
}
