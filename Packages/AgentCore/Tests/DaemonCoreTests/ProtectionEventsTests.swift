import Foundation
import AgentIPC
import DaemonCore
import Testing

enum ProtectionBackend: CaseIterable, CustomTestStringConvertible {
    case sqlite, recorded
    var testDescription: String { self == .sqlite ? "AuditLog" : "RecordedAudit" }
}

struct ProtectionRig {
    let dir: TempDir
    let log: any AuditRecording
    let recorded: RecordedAudit?
    let clock = TestClock()
    let events: ProtectionEvents

    init(_ backend: ProtectionBackend) throws {
        dir = try TempDir()
        switch backend {
        case .sqlite:
            log = try AuditLog(url: dir.sub("audit.sqlite"))
            recorded = nil
        case .recorded:
            let audit = RecordedAudit()
            log = audit
            recorded = audit
        }
        events = Self.make(log, clock)
    }

    static func make(_ log: any AuditRecording, _ clock: TestClock) -> ProtectionEvents {
        ProtectionEvents(log: log, now: { clock.now })
    }

    func remove() { dir.remove() }

    /// Oldest first.
    func entries() throws -> [AuditEntry] { try log.entries(viewer: .admin).reversed() }
    func actions() throws -> [String] { try entries().map(\.action) }
}

private func detailObject(_ entry: AuditEntry) throws -> [String: Any] {
    let object = try JSONSerialization.jsonObject(with: Data(entry.detail.utf8))
    return try #require(object as? [String: Any], "detail is not a JSON object: \(entry.detail)")
}

// MARK: - Daemon start and stop

@Test(arguments: ProtectionBackend.allCases)
func firstStartWritesStartOnly(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.daemonStarted(version: "1.2.3")
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["daemonStart"])
    let start = try #require(entries.first)
    #expect(try detailObject(start) as NSDictionary == ["version": "1.2.3"])
    #expect(start.at == TestClock.start)
    #expect(start.result == .ok)
    #expect(start.target == nil && start.revBefore == nil && start.revAfter == nil)
}

@Test(arguments: ProtectionBackend.allCases)
func startAfterStartWritesUncleanStop(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.daemonStarted(version: "1")
    rig.clock.advance(by: 3_600)
    rig.events.daemonStarted(version: "2")
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["daemonStart", "daemonUncleanStop", "daemonStart"])
    let unclean = entries[1]
    let detail = try detailObject(unclean)
    #expect(Set(detail.keys) == ["startSeq", "startAt"])
    #expect((detail["startSeq"] as? NSNumber)?.int64Value == entries[0].seq)
    let startAt = try #require(detail["startAt"] as? String)
    #expect(ISO8601DateFormatter().date(from: startAt) == TestClock.start, "names the previous start's time: \(startAt)")
    #expect(unclean.at == TestClock.start.addingTimeInterval(3_600), "the stop is recorded when it is noticed")
    #expect(try detailObject(entries[2]) as NSDictionary == ["version": "2"])
}

@Test(arguments: ProtectionBackend.allCases)
func uncleanStopNamesTheLatestPreviousStartNotTheFirst(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.daemonStarted(version: "1")
    rig.clock.advance(by: 60)
    rig.events.daemonStarted(version: "2")
    rig.clock.advance(by: 60)
    rig.events.daemonStarted(version: "3")
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["daemonStart", "daemonUncleanStop", "daemonStart", "daemonUncleanStop", "daemonStart"])
    let second = try detailObject(entries[3])
    #expect((second["startSeq"] as? NSNumber)?.int64Value == entries[2].seq)
    let startAt = try #require(second["startAt"] as? String)
    #expect(ISO8601DateFormatter().date(from: startAt) == TestClock.start.addingTimeInterval(60))
}

@Test(arguments: ProtectionBackend.allCases)
func startAfterStopWritesStartOnly(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.daemonStarted(version: "1")
    rig.events.daemonStopping()
    rig.events.daemonStarted(version: "2")
    #expect(try rig.actions() == ["daemonStart", "daemonStop", "daemonStart"])
}

@Test(arguments: ProtectionBackend.allCases)
func startAfterACleanStopAndThenAKillReportsTheLastStart(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.daemonStarted(version: "1")
    rig.events.daemonStopping()
    rig.events.daemonStarted(version: "2")
    rig.events.daemonStarted(version: "3")
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["daemonStart", "daemonStop", "daemonStart", "daemonUncleanStop", "daemonStart"])
    #expect((try detailObject(entries[3])["startSeq"] as? NSNumber)?.int64Value == entries[2].seq)
}

@Test(arguments: ProtectionBackend.allCases)
func startIgnoresUnrelatedEntriesBetweenStartAndNextStart(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    let system = AuditActor(uid: nil, name: nil, authenticatedAs: nil)
    rig.events.daemonStarted(version: "1")
    for action in ["edit", "filterStopped", "filterStarted"] {
        try rig.log.append(
            AuditDraft(actor: system, action: action, target: nil, revBefore: nil, revAfter: nil, result: .ok, detail: Data("{}".utf8)),
            at: TestClock.start)
    }
    rig.events.daemonStarted(version: "2")
    #expect(try rig.actions() == ["daemonStart", "edit", "filterStopped", "filterStarted", "daemonUncleanStop", "daemonStart"])
    #expect((try detailObject(try rig.entries()[4])["startSeq"] as? NSNumber)?.int64Value == 1)
}

@Test(arguments: ProtectionBackend.allCases)
func daemonStoppingWritesDaemonStopEvenWithoutAStart(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.daemonStopping()
    rig.events.daemonStopping()
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["daemonStop", "daemonStop"], "an unconditional append")
    #expect(try entries.map { try detailObject($0).isEmpty } == [true, true])
}

@Test func startAfterStartAcrossAReopenedLogWritesUncleanStop() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = dir.sub("audit.sqlite")
    let clock = TestClock()
    do { ProtectionRig.make(try AuditLog(url: url), clock).daemonStarted(version: "1") }
    clock.advance(by: 10)
    let log = try AuditLog(url: url)
    ProtectionRig.make(log, clock).daemonStarted(version: "1")
    #expect(try log.entries(viewer: .admin).reversed().map(\.action) == ["daemonStart", "daemonUncleanStop", "daemonStart"])
}

@Test func startAfterACleanStopAcrossAReopenedLogWritesStartOnly() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = dir.sub("audit.sqlite")
    let clock = TestClock()
    do {
        let events = ProtectionRig.make(try AuditLog(url: url), clock)
        events.daemonStarted(version: "1")
        events.daemonStopping()
    }
    let log = try AuditLog(url: url)
    ProtectionRig.make(log, clock).daemonStarted(version: "1")
    #expect(try log.entries(viewer: .admin).reversed().map(\.action) == ["daemonStart", "daemonStop", "daemonStart"])
}

// MARK: - Filter

@Test(arguments: ProtectionBackend.allCases)
func filterStopWritesOneStopWithTheReason(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterStopped(reason: "userDisabled")
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["filterStopped"])
    #expect(try detailObject(entries[0]) as NSDictionary == ["reason": "userDisabled"])
    #expect(entries[0].result == .ok)
}

@Test(arguments: ProtectionBackend.allCases)
func filterStopThenConnectionLossWritesOneStop(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterStopped(reason: "userDisabled")
    rig.events.filterStopped(reason: "connection lost")
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["filterStopped"])
    #expect(try detailObject(entries[0]) as NSDictionary == ["reason": "userDisabled"], "the first reason is kept")
}

@Test(arguments: ProtectionBackend.allCases)
func connectionLossAloneWritesOneStopAndRepeatsWriteNothing(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    for _ in 0..<4 { rig.events.filterStopped(reason: "connection lost") }
    #expect(try rig.actions() == ["filterStopped"])
}

@Test(arguments: ProtectionBackend.allCases)
func registerAfterStopWritesStarted(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterStopped(reason: "r")
    rig.clock.advance(by: 5)
    rig.events.filterStarted()
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["filterStopped", "filterStarted"])
    #expect(entries[1].at == TestClock.start.addingTimeInterval(5))
    #expect(try detailObject(entries[1]).isEmpty)
}

@Test(arguments: ProtectionBackend.allCases)
func registerWhileRunningWritesNothing(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterStopped(reason: "r")
    rig.events.filterStarted()
    rig.events.filterStarted()
    rig.events.filterStarted()
    #expect(try rig.actions() == ["filterStopped", "filterStarted"])
}

@Test(arguments: ProtectionBackend.allCases)
func daemonRestartWhileTheFilterRanWritesNoFilterEntries(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.daemonStarted(version: "1")
    rig.events.filterStopped(reason: "r")
    rig.events.filterStarted()
    rig.events.daemonStopping()
    rig.events.daemonStarted(version: "1")
    rig.events.filterStarted()
    #expect(try rig.actions() == ["daemonStart", "filterStopped", "filterStarted", "daemonStop", "daemonStart"])
}

@Test(arguments: ProtectionBackend.allCases)
func registerOnEmptyLogWritesNothing(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterStarted()
    #expect(try rig.entries().isEmpty)
}

@Test(arguments: ProtectionBackend.allCases)
func registerAfterOnlyNonFilterEntriesWritesNothing(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.daemonStarted(version: "1")
    rig.events.daemonStopping()
    rig.events.filterStarted()
    #expect(try rig.actions() == ["daemonStart", "daemonStop"])
}

@Test(arguments: ProtectionBackend.allCases)
func registerAfterAStopWithOtherEntriesBetweenStillWritesStarted(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterStopped(reason: "r")
    rig.events.daemonStopping()
    rig.events.daemonStarted(version: "1")
    rig.events.filterStarted()
    #expect(try rig.actions() == ["filterStopped", "daemonStop", "daemonStart", "filterStarted"])
}

@Test(arguments: ProtectionBackend.allCases)
func stopStartStopCyclesEachWriteOneEntry(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    for _ in 0..<3 {
        rig.events.filterStopped(reason: "r")
        rig.events.filterStarted()
    }
    #expect(try rig.actions() == Array(repeating: ["filterStopped", "filterStarted"], count: 3).flatMap { $0 })
}

@Test func filterEntriesPersistAcrossAReopenedLog() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = dir.sub("audit.sqlite")
    let clock = TestClock()
    do { ProtectionRig.make(try AuditLog(url: url), clock).filterStopped(reason: "r") }
    let log = try AuditLog(url: url)
    let events = ProtectionRig.make(log, clock)
    events.filterStopped(reason: "connection lost")
    events.filterStarted()
    events.filterStarted()
    #expect(try log.entries(viewer: .admin).reversed().map(\.action) == ["filterStopped", "filterStarted"])
}

// MARK: - Filter state at connect

@Test(arguments: ProtectionBackend.allCases)
func connectRunningAfterStopWritesStarted(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterStopped(reason: "r")
    rig.events.filterConnected(running: true)
    #expect(try rig.actions() == ["filterStopped", "filterStarted"])
}

@Test(arguments: ProtectionBackend.allCases)
func connectRunningWhileRunningOrOnEmptyLogWritesNothing(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterConnected(running: true)
    #expect(try rig.entries().isEmpty)
    rig.events.filterStopped(reason: "r")
    rig.events.filterStarted()
    rig.events.filterConnected(running: true)
    rig.events.filterConnected(running: true)
    #expect(try rig.actions() == ["filterStopped", "filterStarted"])
}

@Test(arguments: ProtectionBackend.allCases)
func connectNotRunningAfterStartWritesOneStopWithTheReason(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterStopped(reason: "r")
    rig.events.filterStarted()
    rig.events.filterConnected(running: false)
    rig.events.filterConnected(running: false)
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["filterStopped", "filterStarted", "filterStopped"])
    #expect(try detailObject(entries[2]) as NSDictionary == ["reason": "not running at connect"])
    #expect(entries[2].result == .ok && entries[2].actorUID == nil)
}

@Test(arguments: ProtectionBackend.allCases)
func connectNotRunningOnEmptyLogWritesAStop(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterConnected(running: false)
    #expect(try rig.actions() == ["filterStopped"], "the last filter entry is not a stop, so a stop is recorded")
}

@Test(arguments: ProtectionBackend.allCases)
func connectNotRunningAfterStopWritesNothing(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterStopped(reason: "userDisabled")
    rig.events.filterConnected(running: false)
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["filterStopped"])
    #expect(try detailObject(entries[0]) as NSDictionary == ["reason": "userDisabled"])
}

@Test(arguments: ProtectionBackend.allCases)
func connectWithUnknownStateWritesNothing(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.filterConnected(running: nil)
    #expect(try rig.entries().isEmpty)
    rig.events.filterStopped(reason: "r")
    rig.events.filterConnected(running: nil)
    #expect(try rig.actions() == ["filterStopped"])
    rig.events.filterStarted()
    rig.events.filterConnected(running: nil)
    #expect(try rig.actions() == ["filterStopped", "filterStarted"])
}

@Test(arguments: ProtectionBackend.allCases)
func stopThenDaemonRestartThenConnectNotRunningThenRegisterWritesStarted(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.daemonStarted(version: "1")
    rig.events.filterStopped(reason: "userDisabled")
    rig.events.daemonStopping()
    rig.events.daemonStarted(version: "1")
    rig.events.filterConnected(running: false)
    #expect(try rig.actions() == ["daemonStart", "filterStopped", "daemonStop", "daemonStart"], "no filterStarted for a stopped filter")
    rig.events.filterStarted()
    #expect(try rig.actions() == ["daemonStart", "filterStopped", "daemonStop", "daemonStart", "filterStarted"])
}

// MARK: - Full Disk Access

@Test(arguments: ProtectionBackend.allCases)
func fdaEntriesDedupe(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.fullDiskAccess(granted: false)
    rig.events.fullDiskAccess(granted: false)
    #expect(try rig.actions() == ["fullDiskAccessLost"], "a first install without access records one entry")
    rig.events.fullDiskAccess(granted: true)
    rig.events.fullDiskAccess(granted: true)
    rig.events.fullDiskAccess(granted: true)
    #expect(try rig.actions() == ["fullDiskAccessLost", "fullDiskAccessRestored"])
    rig.events.fullDiskAccess(granted: false)
    rig.events.fullDiskAccess(granted: false)
    rig.events.fullDiskAccess(granted: true)
    #expect(
        try rig.actions()
            == ["fullDiskAccessLost", "fullDiskAccessRestored", "fullDiskAccessLost", "fullDiskAccessRestored"])
}

@Test(arguments: ProtectionBackend.allCases)
func firstGrantOnAnEmptyLogWritesNothing(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.fullDiskAccess(granted: true)
    rig.events.fullDiskAccess(granted: true)
    #expect(try rig.entries().isEmpty)
}

@Test(arguments: ProtectionBackend.allCases)
func fdaEntriesAreSystemEntriesWithAnEmptyDetail(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.fullDiskAccess(granted: false)
    rig.clock.advance(by: 7)
    rig.events.fullDiskAccess(granted: true)
    let entries = try rig.entries()
    #expect(entries.map(\.action) == ["fullDiskAccessLost", "fullDiskAccessRestored"])
    #expect(entries[0].at == TestClock.start)
    #expect(entries[1].at == TestClock.start.addingTimeInterval(7))
    for entry in entries {
        #expect(entry.actorUID == nil && entry.actorName == nil && entry.authenticatedAs == nil)
        #expect(entry.result == .ok && entry.target == nil && entry.revBefore == nil && entry.revAfter == nil)
        #expect(try detailObject(entry).isEmpty)
    }
}

@Test(arguments: ProtectionBackend.allCases)
func fdaEntriesIgnoreOtherProtectionEntries(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.fullDiskAccess(granted: false)
    rig.events.daemonStarted(version: "1")
    rig.events.filterStopped(reason: "r")
    rig.events.filterStarted()
    rig.events.daemonStopping()
    rig.events.fullDiskAccess(granted: false)
    #expect(try rig.actions().filter { $0.hasPrefix("fullDiskAccess") } == ["fullDiskAccessLost"])
    rig.events.daemonStarted(version: "1")
    rig.events.fullDiskAccess(granted: true)
    rig.events.fullDiskAccess(granted: true)
    #expect(try rig.actions().filter { $0.hasPrefix("fullDiskAccess") } == ["fullDiskAccessLost", "fullDiskAccessRestored"])
}

@Test(arguments: ProtectionBackend.allCases)
func fdaEntriesDoNotDisturbTheFilterAndDaemonEntries(backend: ProtectionBackend) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    rig.events.daemonStarted(version: "1")
    rig.events.fullDiskAccess(granted: false)
    rig.events.daemonStarted(version: "1")
    rig.events.filterStarted()
    rig.events.filterStopped(reason: "r")
    rig.events.fullDiskAccess(granted: true)
    rig.events.filterStarted()
    #expect(
        try rig.actions() == [
            "daemonStart", "fullDiskAccessLost", "daemonUncleanStop", "daemonStart", "filterStopped",
            "fullDiskAccessRestored", "filterStarted",
        ])
}

@Test func fdaStateSurvivesAReopenedLog() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = dir.sub("audit.sqlite")
    let clock = TestClock()
    do { ProtectionRig.make(try AuditLog(url: url), clock).fullDiskAccess(granted: false) }
    let log = try AuditLog(url: url)
    let events = ProtectionRig.make(log, clock)
    events.fullDiskAccess(granted: false)
    events.fullDiskAccess(granted: true)
    events.fullDiskAccess(granted: true)
    #expect(try log.entries(viewer: .admin).reversed().map(\.action) == ["fullDiskAccessLost", "fullDiskAccessRestored"])
}

@Test func fdaEntriesAreVisibleToEveryUser() throws {
    let rig = try ProtectionRig(.sqlite)
    defer { rig.remove() }
    rig.events.fullDiskAccess(granted: false)
    #expect(try rig.log.entries(viewer: .user(501)).map(\.action) == ["fullDiskAccessLost"])
}

@Test func fdaAppendFailureWritesNothingAndTheNextChangeIsStillRecorded() throws {
    let audit = RecordedAudit()
    let events = ProtectionRig.make(audit, TestClock())
    audit.setFailing(true)
    events.fullDiskAccess(granted: false)
    #expect(audit.entries.isEmpty)
    audit.setFailing(false)
    events.fullDiskAccess(granted: false)
    #expect(audit.entries.map(\.draft.action) == ["fullDiskAccessLost"], "the failed write left no trace, so the loss is still new")
}

@Test func fdaCallsDoNotThrowOnAnUnavailableOrUnreadableLog() {
    ProtectionRig.make(UnavailableAuditLog(), TestClock()).fullDiskAccess(granted: false)
    ProtectionRig.make(UnavailableAuditLog(), TestClock()).fullDiskAccess(granted: true)
    let audit = RecordedAudit()
    let events = ProtectionRig.make(FailingReads(inner: audit), TestClock())
    events.fullDiskAccess(granted: false)
    events.fullDiskAccess(granted: true)
    #expect(audit.entries.isEmpty, "an unreadable log cannot tell a change from a repeat")
}

// MARK: - Unavailable log

private struct FailingReads: AuditRecording {
    let inner: RecordedAudit

    func append(_ draft: AuditDraft, at: Date) throws { try inner.append(draft, at: at) }
    func entries(viewer: Viewer) throws -> [AuditEntry] { throw AuditLogError.unavailable }
    func last(_ a: String, _ b: String) throws -> AuditEntry? { throw AuditLogError.unavailable }
}

@Test func unavailableLogDoesNotThrow() {
    let events = ProtectionRig.make(UnavailableAuditLog(), TestClock())
    events.daemonStarted(version: "1")
    events.daemonStopping()
    events.filterStopped(reason: "r")
    events.filterStarted()
}

@Test func failingAppendsWriteNothingAndTheEventsRecoverWhenTheLogDoes() throws {
    let audit = RecordedAudit()
    let events = ProtectionRig.make(audit, TestClock())
    audit.setFailing(true)
    events.daemonStarted(version: "1")
    events.daemonStopping()
    events.filterStopped(reason: "r")
    #expect(audit.entries.isEmpty)
    audit.setFailing(false)
    events.daemonStarted(version: "2")
    #expect(audit.entries.map(\.draft.action) == ["daemonStart"], "nothing was written before, so no unclean stop")
}

@Test func daemonStartIsStillWrittenWhenTheLogCannotBeRead() throws {
    let audit = RecordedAudit()
    let events = ProtectionRig.make(FailingReads(inner: audit), TestClock())
    events.daemonStarted(version: "1")
    #expect(audit.entries.map(\.draft.action) == ["daemonStart"])
    events.daemonStopping()
    #expect(audit.entries.map(\.draft.action) == ["daemonStart", "daemonStop"])
}

// MARK: - Sequence test

private enum Operation: CaseIterable {
    case start, stop, filterStop, filterStart, connectRunning, connectNotRunning, connectUnknown
}

/// The expected log after each operation, written from the plan's rules, not from the implementation.
private struct Model {
    var actions: [String] = []

    mutating func apply(_ operation: Operation) {
        switch operation {
        case .start:
            if actions.last(where: { $0 == "daemonStart" || $0 == "daemonStop" }) == "daemonStart" {
                actions.append("daemonUncleanStop")
            }
            actions.append("daemonStart")
        case .stop:
            actions.append("daemonStop")
        case .filterStop:
            if actions.last(where: { $0 == "filterStopped" || $0 == "filterStarted" }) != "filterStopped" {
                actions.append("filterStopped")
            }
        case .filterStart, .connectRunning:
            if actions.last(where: { $0 == "filterStopped" || $0 == "filterStarted" }) == "filterStopped" {
                actions.append("filterStarted")
            }
        case .connectNotRunning:
            if actions.last(where: { $0 == "filterStopped" || $0 == "filterStarted" }) != "filterStopped" {
                actions.append("filterStopped")
            }
        case .connectUnknown:
            break
        }
    }
}

@Test(arguments: ProtectionBackend.allCases, [UInt64(21), 22, 23])
func randomSequencesMatchTheModelAndEveryEntryIsFromTheSystem(backend: ProtectionBackend, seed: UInt64) throws {
    let rig = try ProtectionRig(backend)
    defer { rig.remove() }
    var generator = SeededGenerator(seed: seed)
    var model = Model()
    var trace: [Operation] = []
    for step in 0..<150 {
        let operation = generator.pick(Operation.allCases)
        trace.append(operation)
        switch operation {
        case .start: rig.events.daemonStarted(version: "v\(step)")
        case .stop: rig.events.daemonStopping()
        case .filterStop: rig.events.filterStopped(reason: generator.int(0..<2) == 0 ? "connection lost" : "stopped")
        case .filterStart: rig.events.filterStarted()
        case .connectRunning: rig.events.filterConnected(running: true)
        case .connectNotRunning: rig.events.filterConnected(running: false)
        case .connectUnknown: rig.events.filterConnected(running: nil)
        }
        model.apply(operation)
        rig.clock.advance(by: 1)
        let actions = try rig.actions()
        guard actions == model.actions else {
            Issue.record("seed \(seed) step \(step) diverged after \(trace.suffix(6)): got \(actions.suffix(4)), want \(model.actions.suffix(4))")
            return
        }
    }
    let entries = try rig.entries()
    #expect(entries.allSatisfy { $0.actorUID == nil && $0.actorName == nil && $0.authenticatedAs == nil }, "seed \(seed)")
    #expect(entries.allSatisfy { $0.result == .ok && $0.target == nil }, "seed \(seed)")
    let filter = entries.map(\.action).filter { $0 == "filterStopped" || $0 == "filterStarted" }
    #expect(filter.first != "filterStarted", "seed \(seed): a start with no recorded stop")
    #expect(zip(filter, filter.dropFirst()).allSatisfy { $0 != $1 }, "seed \(seed): filter entries must alternate")
    #expect(entries.map(\.seq) == Array(1...Int64(entries.count)), "seed \(seed)")
}

@Test func everyEntryHasNoActor() throws {
    let rig = try ProtectionRig(.sqlite)
    defer { rig.remove() }
    rig.events.daemonStarted(version: "1")
    rig.events.daemonStarted(version: "1")
    rig.events.filterStopped(reason: "r")
    rig.events.filterStarted()
    rig.events.daemonStopping()
    let entries = try rig.log.entries(viewer: .admin)
    #expect(entries.count == 6)
    #expect(entries.allSatisfy { $0.actorUID == nil && $0.actorName == nil && $0.authenticatedAs == nil })
    #expect(try rig.log.entries(viewer: .user(501)).count == 6, "system entries are visible to every user")
}
