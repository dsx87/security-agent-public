import Foundation
import AgentIPC
import DaemonCore
import FlowAggregation
import Testing

private func keys(_ rows: [LiveRow]) -> Set<FlowKey> { Set(rows.map(\.key)) }

// MARK: - Rows

@Test func liveStateStartsEmpty() {
    let live = LiveState()
    #expect(live.rows(for: .admin).isEmpty)
    #expect(live.changes(since: 0, for: .admin).rows.isEmpty)
}

@Test func mergedDeltaAppearsAsARow() {
    let live = LiveState()
    let key = flowKey()
    let stats = flowStats(out: 10, in: 20, allowed: 1, first: 5, last: 6)
    live.merge([delta(key, stats)])
    #expect(live.rows(for: .admin) == [LiveRow(key: key, stats: stats)])
}

@Test func mergingTheSameKeyAccumulatesItsStats() {
    let live = LiveState()
    let key = flowKey()
    live.merge([delta(key, flowStats(out: 10, in: 1, allowed: 1, first: 5, last: 6))])
    live.merge([delta(key, flowStats(out: 5, in: 2, blocked: 1, wouldBlock: 3, first: 2, last: 9))])
    #expect(live.rows(for: .admin) == [
        LiveRow(key: key, stats: flowStats(out: 15, in: 3, allowed: 1, blocked: 1, wouldBlock: 3, first: 2, last: 9))
    ])
}

@Test func mergeSaturatesCountersInsteadOfWrapping() {
    let live = LiveState()
    let key = flowKey()
    live.merge([delta(key, flowStats(out: .max - 1, in: .max))])
    live.merge([delta(key, flowStats(out: 5, in: 5))])
    let stats = live.rows(for: .admin).first?.stats
    #expect(stats?.bytesOut == .max)
    #expect(stats?.bytesIn == .max)
}

@Test func twoDeltasForTheSameKeyInOneMergeAccumulate() {
    let live = LiveState()
    let key = flowKey()
    live.merge([delta(key, flowStats(out: 1)), delta(key, flowStats(out: 2))])
    #expect(live.rows(for: .admin).map(\.stats.bytesOut) == [3])
}

@Test func distinctKeysStaySeparateRows() {
    let live = LiveState()
    live.merge([
        delta(flowKey("a.example", port: 443), flowStats(out: 1)),
        delta(flowKey("a.example", port: 80), flowStats(out: 2)),
        delta(flowKey("b.example", port: 443), flowStats(out: 4)),
    ])
    #expect(live.rows(for: .admin).map(\.stats.bytesOut).sorted() == [1, 2, 4])
}

// MARK: - Viewers

@Test func userSeesOnlyOwnRows() {
    let live = LiveState()
    let mine = flowKey("mine.example", uid: 501)
    let root = flowKey("root.example", uid: 0)
    live.merge([delta(mine, flowStats(out: 1)), delta(root, flowStats(out: 2))])
    #expect(keys(live.rows(for: .user(501))) == [mine])
    #expect(keys(live.rows(for: .user(0))) == [root])
}

@Test func adminSeesEveryRow() {
    let live = LiveState()
    let mine = flowKey("mine.example", uid: 501)
    let root = flowKey("root.example", uid: 0)
    let other = flowKey("other.example", uid: 502)
    live.merge([delta(mine, flowStats()), delta(root, flowStats()), delta(other, flowStats())])
    #expect(keys(live.rows(for: .admin)) == [mine, root, other])
}

@Test func userWithNoFlowsSeesNothing() {
    let live = LiveState()
    live.merge([delta(flowKey(uid: 501), flowStats())])
    #expect(live.rows(for: .user(999)).isEmpty)
}

@Test func userViewerMatchesTheProcessUIDNotTheResponsibleAppUID() {
    let live = LiveState()
    let helperOfRootApp = flowKey("a.example", uid: 501, appUID: 0)
    let rootHelperOfUserApp = flowKey("b.example", uid: 0, appUID: 501)
    live.merge([delta(helperOfRootApp, flowStats()), delta(rootHelperOfUserApp, flowStats())])
    #expect(keys(live.rows(for: .user(501))) == [helperOfRootApp])
    #expect(keys(live.rows(for: .user(0))) == [rootHelperOfUserApp])
}

// MARK: - Changes

@Test func changesSinceZeroReturnsEveryRowWithALatestAboveZero() {
    let live = LiveState()
    live.merge([delta(flowKey("a.example"), flowStats(out: 1)), delta(flowKey("b.example"), flowStats(out: 2))])
    let result = live.changes(since: 0, for: .admin)
    #expect(byKey(result.rows) == byKey(live.rows(for: .admin)))
    #expect(result.rows.count == 2)
    #expect(result.latest > 0)
}

@Test func changesSinceReturnsOnlyUpdatedRows() {
    let live = LiveState()
    let a = flowKey("a.example")
    let b = flowKey("b.example")
    live.merge([delta(a, flowStats(out: 1)), delta(b, flowStats(out: 10))])
    let baseline = live.changes(since: 0, for: .admin).latest
    live.merge([delta(a, flowStats(out: 2))])
    let result = live.changes(since: baseline, for: .admin)
    #expect(result.rows == [LiveRow(key: a, stats: flowStats(out: 3))])
    #expect(result.latest > baseline)
}

@Test func changesSinceLatestIsEmpty() {
    let live = LiveState()
    live.merge([delta(flowKey(), flowStats(out: 1))])
    let latest = live.changes(since: 0, for: .admin).latest
    let again = live.changes(since: latest, for: .admin)
    #expect(again.rows.isEmpty)
    #expect(again.latest >= latest)
}

@Test func changesSinceAFutureSequenceIsEmptyAndDoesNotTrap() {
    let live = LiveState()
    live.merge([delta(flowKey(), flowStats(out: 1))])
    #expect(live.changes(since: .max, for: .admin).rows.isEmpty)
    #expect(live.changes(since: .max - 1, for: .admin).rows.isEmpty)
}

@Test func latestGrowsWithEveryMergeThatTouchesAKey() {
    let live = LiveState()
    let key = flowKey()
    var previous = live.changes(since: 0, for: .admin).latest
    for _ in 0..<5 {
        live.merge([delta(key, flowStats(out: 1))])
        let latest = live.changes(since: 0, for: .admin).latest
        #expect(latest > previous)
        previous = latest
    }
}

@Test func anEmptyMergeChangesNothing() {
    let live = LiveState()
    live.merge([delta(flowKey(), flowStats(out: 1))])
    let latest = live.changes(since: 0, for: .admin).latest
    live.merge([])
    #expect(live.changes(since: latest, for: .admin).rows.isEmpty)
    #expect(live.rows(for: .admin).count == 1)
}

@Test func updatedRowReportsItsCumulativeStatsNotTheLastDelta() {
    let live = LiveState()
    let key = flowKey()
    live.merge([delta(key, flowStats(out: 100, allowed: 1, first: 1, last: 1))])
    let baseline = live.changes(since: 0, for: .admin).latest
    live.merge([delta(key, flowStats(out: 1, first: 2, last: 2))])
    #expect(live.changes(since: baseline, for: .admin).rows.map(\.stats.bytesOut) == [101])
    #expect(live.changes(since: baseline, for: .admin).rows.map(\.stats.allowedFlows) == [1])
}

@Test func changesApplyTheViewerFilter() {
    let live = LiveState()
    let mine = flowKey("mine.example", uid: 501)
    let root = flowKey("root.example", uid: 0)
    live.merge([delta(mine, flowStats(out: 1)), delta(root, flowStats(out: 1))])
    #expect(keys(live.changes(since: 0, for: .user(501)).rows) == [mine])
    #expect(keys(live.changes(since: 0, for: .user(0)).rows) == [root])
    #expect(keys(live.changes(since: 0, for: .admin).rows) == [mine, root])
}

@Test func anotherUsersUpdateDoesNotShowUpInAUserViewersChanges() {
    let live = LiveState()
    live.merge([delta(flowKey("mine.example", uid: 501), flowStats(out: 1))])
    let latest = live.changes(since: 0, for: .user(501)).latest
    live.merge([delta(flowKey("root.example", uid: 0), flowStats(out: 1))])
    #expect(live.changes(since: latest, for: .user(501)).rows.isEmpty)
    #expect(live.changes(since: latest, for: .admin).rows.count == 1)
}

// MARK: - Caps

@Test func aKeyFoldedByThePerOriginCapIsReportedAsTheFoldedRow() {
    let live = LiveState(aggregator: FlowAggregator(perOriginLimit: 1))
    live.merge([delta(flowKey("first.example"), flowStats(out: 1, first: 1, last: 1))])
    let baseline = live.changes(since: 0, for: .admin).latest
    live.merge([delta(flowKey("second.example", port: 8080), flowStats(out: 7, first: 2, last: 2))])
    let rows = live.changes(since: baseline, for: .admin).rows
    #expect(rows.map(\.key.endpoint) == ["(other)"])
    #expect(rows.map(\.stats.bytesOut) == [7])
    #expect(live.rows(for: .admin).count == 2)
}

@Test func evictedKeysLeaveBothRowsAndChanges() {
    let live = LiveState(aggregator: FlowAggregator(perOriginLimit: 200, globalLimit: 2, openFlowLimit: 10))
    for n in 1...4 {
        live.merge([delta(flowKey("host\(n).example"), flowStats(out: UInt64(n), first: Double(n), last: Double(n)))])
    }
    let rows = live.rows(for: .admin)
    #expect(rows.count == 2)
    #expect(Set(rows.map(\.key.endpoint)) == ["host3.example", "host4.example"])
    #expect(keys(live.changes(since: 0, for: .admin).rows) == keys(rows))
}

@Test func aSlotEvictedLaterInTheSameBatchIsNotReportedAsChanged() {
    let live = LiveState(aggregator: FlowAggregator(perOriginLimit: 200, globalLimit: 2, openFlowLimit: 10))
    let touchedThenEvicted = flowKey("a.example"), kept = flowKey("b.example"), newest = flowKey("c.example")
    live.merge([delta(touchedThenEvicted, flowStats(out: 1, first: 5, last: 5)), delta(kept, flowStats(first: 6, last: 6))])
    let baseline = live.changes(since: 0, for: .admin).latest
    // The first delta updates the oldest entry; the second adds a third key, which evicts that entry again.
    live.merge([delta(touchedThenEvicted, flowStats(out: 1, first: 5, last: 5)), delta(newest, flowStats(first: 9, last: 9))])
    #expect(keys(live.rows(for: .admin)) == [kept, newest])
    #expect(keys(live.changes(since: baseline, for: .admin).rows) == [newest])
    #expect(keys(live.changes(since: 0, for: .admin).rows) == [kept, newest])
}

// MARK: - Concurrency

@Test func concurrentMergesLoseNoCounts() async {
    let live = LiveState()
    let key = flowKey()
    await withTaskGroup(of: Void.self) { group in
        for _ in 0..<8 {
            group.addTask {
                for _ in 0..<100 { live.merge([delta(key, flowStats(out: 1, allowed: 1))]) }
            }
        }
    }
    let stats = live.rows(for: .admin).first?.stats
    #expect(live.rows(for: .admin).count == 1)
    #expect(stats?.bytesOut == 800)
    #expect(stats?.allowedFlows == 800)
}

@Test func readersAndWritersRunTogetherWithoutTearingRows() async {
    let live = LiveState()
    let key = flowKey()
    await withTaskGroup(of: Void.self) { group in
        group.addTask { for _ in 0..<200 { live.merge([delta(key, flowStats(out: 1, in: 1))]) } }
        group.addTask {
            for _ in 0..<200 {
                for row in live.rows(for: .admin) { #expect(row.stats.bytesOut == row.stats.bytesIn) }
                _ = live.changes(since: 0, for: .user(501))
            }
        }
    }
    #expect(live.rows(for: .admin).first?.stats.bytesOut == 200)
}

// MARK: - Sequence test against a model

@Test func incrementalChangesReproduceTheFullTable() {
    let pool: [FlowKey] = (0..<6).map { n in flowKey("host\(n).example", port: 443 + n % 2, uid: n % 3 == 0 ? 0 : 501) }
    for seed: UInt64 in [11, 12, 13, 14] {
        var rng = SeededGenerator(seed: seed)
        let live = LiveState()
        var model: [FlowKey: FlowStats] = [:]
        var client: [FlowKey: FlowStats] = [:]
        var cursor: UInt64 = 0
        for step in 0..<120 {
            let context = "seed \(seed) step \(step)"
            var touched: Set<FlowKey> = []
            var batch: [FlowDelta] = []
            for _ in 0..<rng.int(0..<4) {
                let key = rng.pick(pool)
                let time = Double(rng.int(1..<1000))
                let d = flowStats(
                    out: UInt64(rng.int(0..<50)), in: UInt64(rng.int(0..<50)), allowed: UInt64(rng.int(0..<2)),
                    first: time, last: time)
                batch.append(delta(key, d))
                touched.insert(key)
                if var existing = model[key] {
                    existing.bytesOut += d.bytesOut
                    existing.bytesIn += d.bytesIn
                    existing.allowedFlows += d.allowedFlows
                    existing.firstSeen = min(existing.firstSeen, d.firstSeen)
                    existing.lastSeen = max(existing.lastSeen, d.lastSeen)
                    model[key] = existing
                } else {
                    model[key] = d
                }
            }
            live.merge(batch)
            let update = live.changes(since: cursor, for: .admin)
            #expect(keys(update.rows) == touched, "\(context): changes are exactly the touched keys")
            #expect(update.latest >= cursor, "\(context)")
            for row in update.rows { client[row.key] = row.stats }
            cursor = update.latest
            #expect(byKey(live.rows(for: .admin)) == model, "\(context): table equals the model")
            #expect(client == model, "\(context): incremental client equals the model")
            #expect(
                byKey(live.rows(for: .user(501))) == model.filter { $0.key.origin.process.uid == 501 },
                "\(context): user view")
        }
    }
}

// MARK: - File rows

private func fileTable(perOriginLimit: Int = 200, globalLimit: Int = 20_000) -> LiveTable<FileKey, FileStats> {
    LiveTable(table: KeyTable(perOriginLimit: perOriginLimit, globalLimit: globalLimit))
}

@Test func fileTableAccumulatesRowsAndKeepsWouldBlock() {
    let live = fileTable()
    let key = fileKey("/Users/alice/a")
    live.merge([fileRow(key, fileStats(count: 2, wouldBlock: 1, first: 5, last: 6))])
    live.merge([fileRow(key, fileStats(count: 3, wouldBlock: 2, first: 2, last: 9)), fileRow(key, fileStats(count: 1, first: 7, last: 7))])
    #expect(live.rows(for: .admin) == [fileRow(key, fileStats(count: 6, wouldBlock: 3, first: 2, last: 9))])
}

@Test func foldedFileRowsKeepWouldBlockInTheLiveTable() {
    let live = fileTable(perOriginLimit: 1)
    live.merge([
        fileRow(fileKey("/a"), fileStats(count: 1, wouldBlock: 1, first: 1, last: 1)),
        fileRow(fileKey("/b"), fileStats(count: 2, wouldBlock: 2, first: 2, last: 2)),
        fileRow(fileKey("/c"), fileStats(count: 4, wouldBlock: 0, first: 3, last: 3)),
    ])
    #expect(fileByKey(live.rows(for: .admin)) == [
        fileKey("/a"): fileStats(count: 1, wouldBlock: 1, first: 1, last: 1),
        fileKey("(other)"): fileStats(count: 6, wouldBlock: 2, first: 2, last: 3),
    ])
}

@Test func fileTableScopesRowsAndChangesByProcessUID() {
    let live = fileTable()
    let own = fileKey("/own", uid: 501), other = fileKey("/other", uid: 502)
    let viaApp = fileKey("/via-app", uid: 502, appUID: 501, launcherUID: 501)
    live.merge([own, other, viaApp].map { fileRow($0, fileStats(first: 1, last: 1)) })
    #expect(Set(live.rows(for: .user(501)).map(\.key.path)) == ["/own"])
    #expect(Set(live.rows(for: .user(502)).map(\.key.path)) == ["/other", "/via-app"])
    #expect(live.rows(for: .user(503)).isEmpty)
    #expect(Set(live.rows(for: .admin).map(\.key.path)) == ["/own", "/other", "/via-app"])
    #expect(Set(live.changes(since: 0, for: .user(501)).rows.map(\.key.path)) == ["/own"])
}

@Test func fileTableChangesReturnOnlyRowsMergedAfterTheSequence() {
    let live = fileTable()
    let a = fileKey("/a"), b = fileKey("/b")
    live.merge([fileRow(a, fileStats(first: 1, last: 1)), fileRow(b, fileStats(first: 1, last: 1))])
    let baseline = live.changes(since: 0, for: .admin)
    #expect(Set(baseline.rows.map(\.key)) == [a, b])
    live.merge([fileRow(b, fileStats(count: 4, first: 2, last: 2))])
    let delta = live.changes(since: baseline.latest, for: .admin)
    #expect(delta.rows.map(\.key) == [b])
    #expect(delta.rows.first?.stats.count == 5, "a changed row carries its full stats, not the increment")
    #expect(live.changes(since: delta.latest, for: .admin).rows.isEmpty)
}

@Test func flowAndFileTablesAreIndependent() {
    let flows = LiveState()
    let files = fileTable()
    flows.merge([delta(flowKey(), flowStats(out: 1))])
    files.merge([fileRow(fileKey(), fileStats())])
    #expect(flows.rows(for: .admin).count == 1)
    #expect(files.rows(for: .admin).count == 1)
}
