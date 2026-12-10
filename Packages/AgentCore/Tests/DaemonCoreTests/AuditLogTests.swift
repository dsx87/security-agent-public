import Foundation
import DaemonCore
import Testing

private let day: Double = 86_400
// Whole seconds, so every `at` and cutoff is exact in a Double.
private let now0: Double = 2_000_000_000

private let systemActor = AuditActor(uid: nil, name: nil, authenticatedAs: nil)

private func auditURL(_ dir: TempDir) -> URL { dir.sub("audit.sqlite") }

private func draft(
    actor: AuditActor = systemActor, action: String = "policy.update", target: String? = nil, revBefore: Int? = nil,
    revAfter: Int? = nil, result: AuditResult = .ok, detail: String = "{}"
) -> AuditDraft {
    AuditDraft(
        actor: actor, action: action, target: target, revBefore: revBefore, revAfter: revAfter, result: result,
        detail: Data(detail.utf8))
}

private let allColumns = """
    SELECT seq, at, actor_uid, actor_name, authenticated_as, action, target, rev_before, rev_after, result, detail,
           hex(detail)
    FROM entries ORDER BY seq
    """

private func hex(_ data: Data) -> String { data.map { String(format: "%02X", $0) }.joined() }

private func optionalInt<T: BinaryInteger>(_ value: T?) -> Cell { value.map { .int(Int64($0)) } ?? .null }
private func optionalText(_ value: String?) -> Cell { value.map { .text($0) } ?? .null }

/// The row `allColumns` should return for `draft` stored as entry `seq` at `at`.
private func expectedRow(_ seq: Int64, _ at: Double, _ draft: AuditDraft) -> [Cell] {
    [
        .int(seq), .real(at), optionalInt(draft.actor.uid), optionalText(draft.actor.name),
        optionalText(draft.actor.authenticatedAs), .text(draft.action), optionalText(draft.target),
        optionalInt(draft.revBefore), optionalInt(draft.revAfter), .text(draft.result.rawValue),
        .text(String(decoding: draft.detail, as: UTF8.self)), .text(hex(draft.detail)),
    ]
}

private func plant(_ data: Data, at url: URL) {
    FileManager.default.createFile(atPath: url.path, contents: data, attributes: [.posixPermissions: 0o600])
}

private func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }

private func sibling(_ url: URL, _ suffix: String) -> URL { URL(fileURLWithPath: url.path + suffix) }

private func garbage(seed: UInt64, count: Int = 5_000) -> Data {
    var generator = SeededGenerator(seed: seed)
    return Data((0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) })
}

/// Names in `dir` that are moved-aside copies of `audit.sqlite` (the main file only, not `-wal` or `-shm`).
private func asideNames(_ dir: TempDir) throws -> [String] {
    try FileManager.default.contentsOfDirectory(atPath: dir.url.path)
        .filter { $0.hasPrefix("audit.sqlite.") && !$0.hasSuffix("-wal") && !$0.hasSuffix("-shm") }
        .sorted()
}

private func utcStamp(_ date: Date) -> String {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.calendar = Calendar(identifier: .gregorian)
    formatter.timeZone = TimeZone(secondsFromGMT: 0)
    formatter.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
    return formatter.string(from: date)
}

private func stamps(from start: Date, seconds: ClosedRange<Int>) -> [String] {
    seconds.map { utcStamp(start.addingTimeInterval(Double($0))) }
}

// MARK: - Append

@Test func appendAssignsIncreasingSeq() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    for n in 0..<5 { try log.append(draft(action: "a\(n)"), at: ts(now0 + Double(n))) }
    let rows = try sqlRows(url, "SELECT seq, action FROM entries ORDER BY rowid")
    #expect(rows == (1...5).map { [.int(Int64($0)), .text("a\($0 - 1)")] })
}

@Test func appendStoresAllFields() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    let actor = AuditActor(uid: 501, name: "alice", authenticatedAs: "root-admin")
    try log.append(
        AuditDraft(
            actor: actor, action: "policy.update", target: "policy:ABC", revBefore: 3, revAfter: 4, result: .denied,
            detail: Data(#"{"k":"v"}"#.utf8)),
        at: ts(1_700_000_000.25))
    #expect(try sqlRows(url, allColumns) == [
        [
            .int(1), .real(1_700_000_000.25), .int(501), .text("alice"), .text("root-admin"), .text("policy.update"),
            .text("policy:ABC"), .int(3), .int(4), .text("denied"), .text(#"{"k":"v"}"#),
            .text(hex(Data(#"{"k":"v"}"#.utf8))),
        ]
    ])
}

@Test(arguments: [(AuditResult.ok, "ok"), (.denied, "denied"), (.failed, "failed")])
func appendStoresEachResultAsItsRawName(result: AuditResult, name: String) throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    try AuditLog(url: url).append(draft(result: result), at: ts(now0))
    #expect(try sqlRows(url, "SELECT result FROM entries") == [[.text(name)]])
}

@Test func systemActorStoresNullActorFields() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    try AuditLog(url: url).append(draft(actor: systemActor, target: nil), at: ts(now0))
    #expect(try sqlRows(url, "SELECT actor_uid, actor_name, authenticated_as, target, rev_before, rev_after FROM entries")
        == [[.null, .null, .null, .null, .null, .null]])
}

@Test func nullableFieldsAreStoredIndependently() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    try log.append(draft(actor: AuditActor(uid: 0, name: nil, authenticatedAs: nil), revBefore: 0), at: ts(now0))
    try log.append(draft(actor: AuditActor(uid: nil, name: "n", authenticatedAs: "a"), revAfter: 0), at: ts(now0))
    #expect(try sqlRows(url, "SELECT actor_uid, actor_name, authenticated_as, rev_before, rev_after FROM entries ORDER BY seq")
        == [
            [.int(0), .null, .null, .int(0), .null],
            [.null, .text("n"), .text("a"), .null, .int(0)],
        ])
}

@Test func extremeNumbersRoundTrip() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    let extreme = draft(actor: AuditActor(uid: UInt32.max, name: nil, authenticatedAs: nil), revBefore: Int.min, revAfter: Int.max)
    try log.append(extreme, at: ts(-86_400.5))
    #expect(try sqlRows(url, allColumns) == [expectedRow(1, -86_400.5, extreme)])
}

@Test func emptyStringsAreStoredAsEmptyNotNull() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let empty = draft(
        actor: AuditActor(uid: 1, name: "", authenticatedAs: ""), action: "", target: "", detail: "")
    try AuditLog(url: url).append(empty, at: ts(now0))
    #expect(try sqlRows(url, allColumns) == [expectedRow(1, now0, empty)])
}

// MARK: - Detail

@Test func detailIsStoredVerbatim() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    let details = [
        #"{"a":1,  "b" : [1, 2,3]}"#, "  leading and trailing  \n", "'; DROP TABLE entries; --", "ünïcödé 日本語 🙂 e\u{301}",
        String(repeating: "x", count: 100_000), #"{"nested":{"k":"\"quoted\""}}"#, "\r\n\t",
    ]
    for detail in details { try log.append(draft(detail: detail), at: ts(now0)) }
    let stored = try sqlRows(url, "SELECT hex(detail), typeof(detail) FROM entries ORDER BY seq")
    #expect(stored == details.map { [.text(hex(Data($0.utf8))), .text("text")] })
}

@Test func detailBytesThatAreNotValidUTF8OrContainNULAreStoredExactly() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    let payloads: [Data] = [
        Data([0xFF, 0xFE, 0x41]), Data([0x41, 0x00, 0x42]), Data([0x00]), Data([0xC3, 0x28]), Data([0xED, 0xA0, 0x80]),
    ]
    for payload in payloads {
        try log.append(
            AuditDraft(actor: systemActor, action: "a", target: nil, revBefore: nil, revAfter: nil, result: .ok, detail: payload),
            at: ts(now0))
    }
    let stored = try sqlRows(url, "SELECT hex(detail), length(CAST(detail AS BLOB)), typeof(detail) FROM entries ORDER BY seq")
    #expect(stored == payloads.map { [.text(hex($0)), .int(Int64($0.count)), .text("text")] })
}

@Test func emptyDetailIsStoredAsEmptyTextNotNull() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    try AuditLog(url: url).append(
        AuditDraft(actor: systemActor, action: "a", target: nil, revBefore: nil, revAfter: nil, result: .ok, detail: Data()),
        at: ts(now0))
    #expect(try sqlRows(url, "SELECT typeof(detail), length(CAST(detail AS BLOB)) FROM entries") == [[.text("text"), .int(0)]])
}

@Test func hostileStringsInEveryTextFieldRoundTrip() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    let hostile = "x'); DROP TABLE entries; --\"`é日本語🙂"
    let entry = draft(
        actor: AuditActor(uid: 7, name: hostile, authenticatedAs: hostile + "2"), action: hostile + "3", target: hostile + "4",
        detail: hostile + "5")
    try log.append(entry, at: ts(now0))
    try log.append(draft(action: "after"), at: ts(now0))
    #expect(try sqlRows(url, allColumns).first == expectedRow(1, now0, entry))
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 2)
}

// MARK: - Time

@Test(arguments: [Double.nan, .infinity, -.infinity])
func appendWithNonFiniteTimeThrowsAndStoresNothing(time: Double) throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    #expect(throws: Error.self) { try log.append(draft(), at: ts(time)) }
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 0)
    try log.append(draft(), at: ts(now0))
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 1)
}

// MARK: - Prune

@Test func pruneDropsOlderThan90Days() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    let cutoff = now0 - 90 * day
    let ages: [(label: String, at: Double)] = [
        ("epoch", 0), ("ancient", cutoff - 365 * day), ("one-second-too-old", cutoff - 1), ("half-second-too-old", cutoff - 0.5),
        ("exactly-90-days", cutoff), ("half-second-inside", cutoff + 0.5), ("one-second-inside", cutoff + 1),
        ("yesterday", now0 - day), ("now", now0), ("future", now0 + 30 * day),
    ]
    for entry in ages { try log.append(draft(action: entry.label), at: ts(entry.at)) }
    try log.prune(now: ts(now0))
    #expect(try sqlRows(url, "SELECT action FROM entries ORDER BY seq") == [
        .text("exactly-90-days"), .text("half-second-inside"), .text("one-second-inside"), .text("yesterday"), .text("now"),
        .text("future"),
    ].map { [$0] })
}

@Test func pruneKeepsAnEntryExactlyAtTheBoundaryAndDropsItOneSecondLater() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    try log.append(draft(action: "boundary"), at: ts(now0 - 90 * day))
    try log.prune(now: ts(now0))
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 1)
    try log.prune(now: ts(now0 + 1))
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 0)
}

@Test func pruneOnEmptyLogAndTwiceIsHarmless() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    try log.prune(now: ts(now0))
    try log.append(draft(action: "keep"), at: ts(now0))
    try log.prune(now: ts(now0))
    try log.prune(now: ts(now0))
    #expect(try sqlRows(url, "SELECT action FROM entries") == [[.text("keep")]])
}

@Test func pruneWithNonFiniteNowThrowsAndDeletesNothing() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    try log.append(draft(), at: ts(0))
    for bad in [Double.nan, .infinity, -.infinity] {
        #expect(throws: Error.self) { try log.prune(now: ts(bad)) }
    }
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 1)
}

@Test func seqKeepsIncreasingAfterEveryEntryIsPruned() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    for _ in 0..<3 { try log.append(draft(), at: ts(0)) }
    try log.prune(now: ts(now0))
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 0)
    try log.append(draft(), at: ts(now0))
    #expect(try sqlRows(url, "SELECT seq FROM entries") == [[.int(4)]], "a pruned seq must not be reused")
}

@Test func seqIsNotReusedAfterPruningTheNewestEntryAcrossReopen() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    do {
        let log = try AuditLog(url: url)
        try log.append(draft(action: "old"), at: ts(now0 - 200 * day))
        try log.append(draft(action: "kept"), at: ts(now0))
        try log.append(draft(action: "newest-but-old"), at: ts(now0 - 100 * day))
        try log.prune(now: ts(now0))
    }
    let log = try AuditLog(url: url)
    try log.append(draft(action: "next"), at: ts(now0))
    #expect(try sqlRows(url, "SELECT seq, action FROM entries ORDER BY seq") == [[.int(2), .text("kept")], [.int(4), .text("next")]])
}

// MARK: - File layout, modes

@Test func newLogCreatesTheSchemaOnly() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    _ = try AuditLog(url: url)
    #expect(try sqlInt(url, "PRAGMA user_version") == 1)
    #expect(try sqlRows(url, "PRAGMA journal_mode") == [[.text("wal")]])
    #expect(try sqlRows(url, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        == [[.text("entries")], [.text("sqlite_sequence")]])
    let columns = try sqlRows(url, "SELECT name, type, \"notnull\", pk FROM pragma_table_info('entries') ORDER BY cid")
    let expectedColumns: [[Cell]] = [
        [.text("seq"), .text("INTEGER"), .int(0), .int(1)],
        [.text("at"), .text("REAL"), .int(1), .int(0)],
        [.text("actor_uid"), .text("INTEGER"), .int(0), .int(0)],
        [.text("actor_name"), .text("TEXT"), .int(0), .int(0)],
        [.text("authenticated_as"), .text("TEXT"), .int(0), .int(0)],
        [.text("action"), .text("TEXT"), .int(1), .int(0)],
        [.text("target"), .text("TEXT"), .int(0), .int(0)],
        [.text("rev_before"), .text("INTEGER"), .int(0), .int(0)],
        [.text("rev_after"), .text("INTEGER"), .int(0), .int(0)],
        [.text("result"), .text("TEXT"), .int(1), .int(0)],
        [.text("detail"), .text("TEXT"), .int(1), .int(0)],
    ]
    #expect(columns == expectedColumns)
}

@Test func freshLogHasNoEntriesAndNoResetEntry() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    _ = try AuditLog(url: url)
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 0)
    #expect(try asideNames(dir).isEmpty)
}

@Test func fileModeIs0600AndDirectory0700() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let folder = dir.sub("daemon-data")
    let url = folder.appendingPathComponent("audit.sqlite")
    let log = try AuditLog(url: url)
    try log.append(draft(), at: ts(now0))
    #expect(mode(url) == 0o600)
    #expect(mode(folder) == 0o700)
    for suffix in ["-wal", "-shm"] where exists(sibling(url, suffix)) {
        #expect((mode(sibling(url, suffix)) ?? 0o777) & 0o077 == 0, "audit.sqlite\(suffix) is accessible to group or others")
    }
}

@Test func missingIntermediateDirectoriesAreCreated() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let folder = dir.sub("a/b/c")
    let url = folder.appendingPathComponent("audit.sqlite")
    let log = try AuditLog(url: url)
    try log.append(draft(), at: ts(now0))
    #expect(mode(folder) == 0o700)
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 1)
}

@Test func existingLooseDirectoryAndFileModesAreTightened() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let folder = dir.sub("loose")
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o755])
    let url = folder.appendingPathComponent("audit.sqlite")
    do {
        let first = try AuditLog(url: url)
        try first.append(draft(), at: ts(now0))
    }
    try setMode(0o755, folder)
    try setMode(0o644, url)
    let log = try AuditLog(url: url)
    try log.append(draft(), at: ts(now0))
    #expect(mode(folder) == 0o700)
    #expect(mode(url) == 0o600)
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 2)
}

// MARK: - Reopen

@Test func reopenKeepsEntriesAndSeq() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let first = draft(actor: AuditActor(uid: 501, name: "alice", authenticatedAs: nil), target: "t", revBefore: 1, revAfter: 2)
    do {
        let log = try AuditLog(url: url)
        try log.append(first, at: ts(now0))
        try log.append(draft(action: "second"), at: ts(now0 + 1))
    }
    let log = try AuditLog(url: url)
    try log.append(draft(action: "third"), at: ts(now0 + 2))
    let rows = try sqlRows(url, allColumns)
    #expect(rows.count == 3)
    #expect(rows[0] == expectedRow(1, now0, first))
    #expect(rows.map { $0[0] } == [.int(1), .int(2), .int(3)])
    #expect(rows.map { $0[5] } == [.text("policy.update"), .text("second"), .text("third")])
    #expect(try asideNames(dir).isEmpty, "a healthy file must not be moved aside")
}

@Test func reopeningManyTimesNeverAddsEntries() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    for _ in 0..<5 { _ = try AuditLog(url: url) }
    #expect(try sqlInt(url, "SELECT count(*) FROM entries") == 0)
    #expect(try asideNames(dir).isEmpty)
}

@Test func emptyExistingFileIsInitialisedWithoutResetEntry() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    plant(Data(), at: url)
    let log = try AuditLog(url: url)
    try log.append(draft(), at: ts(now0))
    #expect(try sqlInt(url, "PRAGMA user_version") == 1)
    #expect(try sqlRows(url, "SELECT seq, action FROM entries") == [[.int(1), .text("policy.update")]])
    #expect(try asideNames(dir).isEmpty)
}

// MARK: - Corruption

@Test func corruptFileIsMovedAsideAndResetEntryWritten() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let junk = garbage(seed: 31)
    plant(junk, at: url)
    plant(garbage(seed: 32, count: 600), at: sibling(url, "-wal"))
    plant(garbage(seed: 33, count: 600), at: sibling(url, "-shm"))

    let before = Date().timeIntervalSince1970
    let log = try AuditLog(url: url)
    let after = Date().timeIntervalSince1970

    let asides = try asideNames(dir)
    #expect(asides.count == 1, "expected exactly one moved-aside file, found \(asides)")
    let aside = dir.sub(try #require(asides.first))
    #expect(FileManager.default.contents(atPath: aside.path) == junk, "the damaged bytes are kept, not deleted")
    // SQLite itself truncates and rewrites an unusable -wal/-shm while the failed open reads them, so only their
    // presence beside the moved file is checked, not their bytes.
    #expect(exists(sibling(aside, "-wal")) && exists(sibling(aside, "-shm")), "-wal and -shm must move with the file")

    #expect(try sqlInt(url, "PRAGMA user_version") == 1)
    #expect(mode(url) == 0o600)
    let rows = try sqlRows(url, allColumns)
    #expect(rows.count == 1)
    let reset = try #require(rows.first)
    #expect(reset[0] == .int(1))
    guard case .real(let at) = reset[1] else {
        Issue.record("reset entry has no REAL timestamp: \(reset[1])")
        return
    }
    #expect(at >= before - 1 && at <= after + 1, "reset entry time \(at) is not within [\(before), \(after)]")
    #expect(Array(reset[2...]) == [
        .null, .null, .null, .text("auditLogReset"), .null, .null, .null, .text("ok"), .text("{}"), .text(hex(Data("{}".utf8))),
    ])

    try log.append(draft(action: "next"), at: ts(now0))
    #expect(try sqlRows(url, "SELECT seq, action FROM entries ORDER BY seq") == [[.int(1), .text("auditLogReset")], [.int(2), .text("next")]])
}

@Test func movedAsideNameIsTheUTCTimestampOfTheReset() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    plant(garbage(seed: 34), at: url)
    let before = utcStamp(Date())
    _ = try AuditLog(url: url)
    let after = utcStamp(Date())
    let name = try #require(try asideNames(dir).first)
    #expect(name.hasPrefix("audit.sqlite."))
    let stamp = String(name.dropFirst("audit.sqlite.".count))
    #expect(stamp.range(of: #"^\d{8}T\d{6}Z$"#, options: .regularExpression) != nil, "unexpected name \(name)")
    #expect(stamp >= before && stamp <= after, "\(stamp) is not within [\(before), \(after)] in UTC")
}

@Test func resetAfterResetKeepsOneEntryAndEveryEarlierFile() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let first = garbage(seed: 41)
    let second = garbage(seed: 42)
    plant(first, at: url)
    do { _ = try AuditLog(url: url) }
    plant(second, at: url)
    _ = try AuditLog(url: url)

    let asides = try asideNames(dir)
    #expect(asides.count == 2, "found \(asides)")
    let contents = Set(asides.compactMap { FileManager.default.contents(atPath: dir.sub($0).path) })
    #expect(contents == [first, second], "an earlier moved-aside file was overwritten")
    #expect(try sqlRows(url, "SELECT seq, action FROM entries") == [[.int(1), .text("auditLogReset")]])
}

@Test(arguments: [2, 3])
func movedAsideNameGetsANumberedSuffixWhenTheNameIsTaken(taken: Int) throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let marker = Data("existing aside".utf8)
    // The reset time is unknown in advance, so occupy the names for every second it could plausibly fall in.
    var occupied: [URL] = []
    for stamp in stamps(from: Date(), seconds: -2...20) {
        occupied.append(dir.sub("audit.sqlite.\(stamp)"))
        for n in stride(from: 2, to: taken, by: 1) { occupied.append(dir.sub("audit.sqlite.\(stamp).\(n)")) }
    }
    for file in occupied { plant(marker, at: file) }
    let junk = garbage(seed: 51)
    plant(junk, at: url)

    _ = try AuditLog(url: url)

    let created = try asideNames(dir).filter { name in !occupied.contains { $0.lastPathComponent == name } }
    #expect(created.count == 1, "expected one new aside file, found \(created)")
    let name = try #require(created.first)
    #expect(name.hasSuffix(".\(taken)"), "\(name) should end in .\(taken)")
    #expect(FileManager.default.contents(atPath: dir.sub(name).path) == junk)
    for file in occupied { #expect(FileManager.default.contents(atPath: file.path) == marker, "\(file.lastPathComponent) was changed") }
}

@Test func auditLogTextFileThatIsNotADatabaseIsMovedAside() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let text = Data(String(repeating: "this is not a database\n", count: 400).utf8)
    plant(text, at: url)
    _ = try AuditLog(url: url)
    let name = try #require(try asideNames(dir).first)
    #expect(FileManager.default.contents(atPath: dir.sub(name).path) == text)
    #expect(try sqlRows(url, "SELECT action FROM entries") == [[.text("auditLogReset")]])
}

@Test func unknownSchemaVersionIsMovedAsideWithItsData() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    try sqlExec(url, "CREATE TABLE marker(x INTEGER); INSERT INTO marker VALUES (42); PRAGMA user_version = 2;")
    _ = try AuditLog(url: url)
    let name = try #require(try asideNames(dir).first)
    let aside = dir.sub(name)
    #expect(try sqlInt(aside, "PRAGMA user_version") == 2)
    #expect(try sqlInt(aside, "SELECT x FROM marker") == 42)
    #expect(try sqlInt(url, "PRAGMA user_version") == 1)
    #expect(try sqlRows(url, "SELECT action FROM entries") == [[.text("auditLogReset")]])
}

@Test func damagePastTheHeaderIsCaughtAndMovedAside() throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    do {
        let log = try AuditLog(url: url)
        let filler = String(repeating: "padding", count: 40)
        for n in 0..<200 { try log.append(draft(action: "entry-\(n)", detail: filler), at: ts(now0)) }
    }
    let walSize = (try? FileManager.default.attributesOfItem(atPath: url.path + "-wal")[.size] as? Int) ?? 0
    #expect(walSize == 0, "closing the log is expected to checkpoint everything into the main file")
    var bytes = try Data(contentsOf: url)
    let page = 4096
    #expect(bytes.count >= 4 * page, "fixture too small to damage an inner page")
    // Leave the header page and the schema intact; overwrite a later b-tree page with bytes that are not a valid page.
    bytes.replaceSubrange(page..<(2 * page), with: Data(repeating: 0xFF, count: page))
    try bytes.write(to: url)

    _ = try AuditLog(url: url)
    let name = try #require(try asideNames(dir).first)
    #expect(try Data(contentsOf: dir.sub(name)) == bytes, "the damaged file is kept byte for byte")
    #expect(try sqlRows(url, "SELECT seq, action FROM entries") == [[.int(1), .text("auditLogReset")]])
}

// MARK: - Unavailable log

@Test func unavailableLogAlwaysThrows() {
    let log: any AuditRecording = UnavailableAuditLog()
    for n in 0..<3 {
        #expect(throws: AuditLogError.unavailable) { try log.append(draft(action: "a\(n)"), at: ts(now0)) }
    }
    #expect(throws: AuditLogError.unavailable) { try log.append(draft(result: .denied), at: Date.distantPast) }
}

// MARK: - Concurrency

@Test func concurrentAppendsAreAllStoredWithDistinctSeq() async throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    let tasks = 4
    let perTask = 25
    try await withThrowingTaskGroup(of: Void.self) { group in
        for task in 0..<tasks {
            group.addTask {
                for n in 0..<perTask { try log.append(draft(action: "t\(task)-\(n)"), at: ts(now0)) }
            }
        }
        try await group.waitForAll()
    }
    let rows = try sqlRows(url, "SELECT seq, action FROM entries ORDER BY seq")
    #expect(rows.map { $0[0] } == (1...(tasks * perTask)).map { .int(Int64($0)) })
    for task in 0..<tasks {
        let own = rows.compactMap { row -> String? in
            if case .text(let action) = row[1], action.hasPrefix("t\(task)-") { return action }
            return nil
        }
        #expect(own == (0..<perTask).map { "t\(task)-\($0)" }, "task \(task) entries are missing or out of order")
    }
}

// MARK: - Property and sequence tests

@Test(arguments: [UInt64(1), 2, 3])
func randomDraftsRoundTripFieldForField(seed: UInt64) throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    let log = try AuditLog(url: url)
    var generator = SeededGenerator(seed: seed)
    let strings = [
        "", "a", "  padded  ", "UPPER lower", "'; DROP TABLE entries; --", "quote\"d `tick`", "ünïcödé 日本語 🙂 e\u{301}",
        "line\nbreak\ttab", "%_\\", String(repeating: "y", count: 5_000),
    ]
    let optionalStrings: [String?] = [nil] + strings.map { Optional($0) }
    let uids: [UInt32?] = [nil, 0, 1, 501, 65_535, UInt32.max]
    let revisions: [Int?] = [nil, 0, 1, -1, 1_000_000, Int.max, Int.min]
    let results: [AuditResult] = [.ok, .denied, .failed]
    var expected: [[Cell]] = []
    for n in 0..<120 {
        var detail = Data((0..<generator.int(0..<40)).map { _ in UInt8.random(in: 0...255, using: &generator) })
        if generator.int(0..<2) == 0 { detail = Data(generator.pick(strings).utf8) }
        let entry = AuditDraft(
            actor: AuditActor(
                uid: generator.pick(uids), name: generator.pick(optionalStrings),
                authenticatedAs: generator.pick(optionalStrings)),
            action: generator.pick(strings), target: generator.pick(optionalStrings),
            revBefore: generator.pick(revisions), revAfter: generator.pick(revisions), result: generator.pick(results),
            detail: detail)
        let at = Double(generator.int(0..<4_000_000_000)) - 1_000_000_000 + Double(generator.int(0..<4)) / 4
        try log.append(entry, at: ts(at))
        expected.append(expectedRow(Int64(n + 1), at, entry))
    }
    let stored = try sqlRows(url, allColumns)
    #expect(stored.count == expected.count, "seed \(seed)")
    for (index, (got, want)) in zip(stored, expected).enumerated() where got != want {
        // The text column of invalid UTF-8 is compared through its hex column only.
        if Array(got[0..<10]) == Array(want[0..<10]) && got[11] == want[11] { continue }
        Issue.record("seed \(seed): entry \(index + 1) differs\n got  \(got)\n want \(want)")
    }
}

@Test(arguments: [UInt64(11), 12, 13])
func randomAppendPruneReopenSequenceMatchesAModel(seed: UInt64) throws {
    let dir = try TempDir()
    defer { dir.remove() }
    let url = auditURL(dir)
    var log: AuditLog? = try AuditLog(url: url)
    var generator = SeededGenerator(seed: seed)
    var model: [(seq: Int64, at: Double)] = []
    var nextSeq: Int64 = 1
    var trace: [String] = []

    for step in 0..<120 {
        switch generator.int(0..<10) {
        case 0..<6:
            let at = now0 + Double(generator.int(-120 * 86_400..<(10 * 86_400)))
            try log?.append(draft(action: "s\(step)"), at: ts(at))
            model.append((nextSeq, at))
            nextSeq += 1
            trace.append("append \(at)")
        case 6..<9:
            let now = now0 + Double(generator.int(0..<(30 * 86_400)))
            try log?.prune(now: ts(now))
            model.removeAll { $0.at < now - 90 * day }
            trace.append("prune \(now)")
        default:
            log = nil
            log = try AuditLog(url: url)
            trace.append("reopen")
        }
        let stored = try sqlRows(url, "SELECT seq, at FROM entries ORDER BY seq")
        #expect(
            stored == model.map { [.int($0.seq), .real($0.at)] },
            "seed \(seed) step \(step) diverged after: \(trace.suffix(5))")
        if stored != model.map({ [.int($0.seq), .real($0.at)] }) { return }
    }
    #expect(nextSeq > 1)
}
