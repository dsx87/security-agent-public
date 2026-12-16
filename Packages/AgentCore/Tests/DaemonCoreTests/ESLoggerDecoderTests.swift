import Foundation
import DaemonCore
import PolicyEngine
import PolicyModel
import Testing

// Fixtures are raw lines from `eslogger` on macOS 15. Expected epochs are hand-converted from the fixtures' ISO
// timestamps (UTC), not computed by the decoder.

private func decodedEvent(_ data: Data, sourceLocation: SourceLocation = #_sourceLocation) -> FileEvent? {
    let result = ESLoggerDecoder.decode(data)
    guard case .event(let event) = result else {
        Issue.record("expected an event, got \(result)", sourceLocation: sourceLocation)
        return nil
    }
    return event
}

private func fixtureEvent(_ name: String, sourceLocation: SourceLocation = #_sourceLocation) throws -> FileEvent? {
    decodedEvent(try eslogFixture(name), sourceLocation: sourceLocation)
}

/// Within one `Double` step at today's epoch: a parser that drops the microseconds or nanoseconds is off by far more.
private func at(_ date: Date, _ epoch: Double) -> Bool {
    abs(date.timeIntervalSince1970 - epoch) <= 3e-7
}

private func identity(
    _ signingID: String?, team: String? = nil, cdhash: String?, platform: Bool, path: String, uid: UInt32
) -> ProcessIdentity {
    ProcessIdentity(signingID: signingID, teamID: team, cdhash: cdhash, isPlatform: platform, path: path, uid: uid)
}

private let parsecd = identity(
    "com.apple.parsecd", cdhash: "febb631ecb88b33ef78dcc08fcc3605e11429a80", platform: true,
    path: "/System/Library/PrivateFrameworks/CoreParsec.framework/parsecd", uid: 501)

private let deviceDB = "/Users/admin/Library/Group Containers/group.com.apple.PegasusConfiguration/local/device.db"

private let bashCaller = identity(
    "com.apple.bash", cdhash: "d30f8f3284756c53f3ebad39904670577766404b", platform: true, path: "/bin/bash", uid: 501)

private let touchTarget = identity(
    "com.apple.touch", cdhash: "2fc774847d73fd2eacbaa374198f22f72a5047dc", platform: true, path: "/usr/bin/touch",
    uid: 501)

private func kindKey(_ root: [String: Any]) -> String? {
    (root["event"] as? [String: Any])?.keys.first
}

// MARK: - Fixtures

private enum Expected: Equatable {
    case ignored
    case event(FileOp, [String])
}

/// The expectation read straight from the JSON with the key paths the spec names.
private func expectation(for root: [String: Any]) -> Expected? {
    guard let kind = kindKey(root) else { return nil }
    func string(_ path: [String]) -> String? { jsonValue(root, ["event", kind] + path) as? String }
    func destination() -> String? {
        let type = (jsonValue(root, ["event", kind, "destination_type"]) as? NSNumber)?.intValue
        if type == 0 { return string(["destination", "existing_file", "path"]) }
        guard type == 1, let dir = string(["destination", "new_path", "dir", "path"]),
              let name = string(["destination", "new_path", "filename"])
        else { return nil }
        return dir + "/" + name
    }
    switch kind {
    case "open":
        guard let flags = (jsonValue(root, ["event", "open", "fflag"]) as? NSNumber)?.int64Value else { return nil }
        guard flags & 1 != 0 else { return .ignored }
        return string(["file", "path"]).map { .event(.read, [$0]) }
    case "close":
        guard let modified = (jsonValue(root, ["event", "close", "modified"]) as? NSNumber)?.boolValue else { return nil }
        guard modified else { return .ignored }
        return string(["target", "path"]).map { .event(.write, [$0]) }
    case "create": return destination().map { .event(.create, [$0]) }
    case "unlink": return string(["target", "path"]).map { .event(.delete, [$0]) }
    case "rename":
        guard let source = string(["source", "path"]), let target = destination() else { return nil }
        return .event(.rename, [source, target])
    case "exec": return string(["target", "executable", "path"]).map { .event(.exec, [$0]) }
    default: return nil
    }
}

@Test func decodesEveryEventKindOn15And26() throws {
    let versions = try eslogFixtureVersions()
    #expect(versions.contains("15"), "the macOS 15 fixtures are required: \(versions)")
    for version in versions {
        var ops: Set<FileOp> = []
        var ignored = 0
        let names = try eslogFixtureNames(version: version)
        #expect(!names.isEmpty, "no fixtures for macOS \(version)")
        for name in names {
            let data = try eslogFixture(name, version: version)
            let root = try jsonObject(data)
            let label = "\(version)/\(name)"
            guard let expected = expectation(for: root) else {
                Issue.record("\(label): the test cannot derive an expectation from this fixture")
                continue
            }
            switch (expected, ESLoggerDecoder.decode(data)) {
            case (.ignored, .ignored):
                ignored += 1
            case (.event(let op, let paths), .event(let event)):
                ops.insert(op)
                #expect(event.op == op, "\(label)")
                #expect(event.paths == paths, "\(label)")
                #expect(event.process.pid == (jsonValue(root, ["process", "audit_token", "pid"]) as? NSNumber)?.int32Value, "\(label)")
                #expect(
                    event.process.pidversion
                        == (jsonValue(root, ["process", "audit_token", "pidversion"]) as? NSNumber)?.uint32Value, "\(label)")
                #expect(
                    event.parent.pid == (jsonValue(root, ["process", "parent_audit_token", "pid"]) as? NSNumber)?.int32Value,
                    "\(label)")
                #expect(event.identity.uid == (jsonValue(root, ["process", "audit_token", "euid"]) as? NSNumber)?.uint32Value, "\(label)")
                #expect(event.identity.signingID == jsonValue(root, ["process", "signing_id"]) as? String, "\(label)")
                if let cdhash = jsonValue(root, ["process", "cdhash"]) as? String, cdhash.contains(where: { $0 != "0" }) {
                    #expect(event.identity.cdhash == cdhash.lowercased(), "\(label)")
                }
                #expect(event.identity.isPlatform == (jsonValue(root, ["process", "is_platform_binary"]) as? Bool), "\(label)")
                if let path = jsonValue(root, ["process", "executable", "path"]) as? String, !path.contains(".app/") {
                    #expect(event.identity.path == path, "\(label)")
                }
                #expect((event.execTarget != nil) == (op == .exec), "\(label)")
            case (_, let actual):
                Issue.record("\(label): expected \(expected), decoded \(actual)")
            }
        }
        for op in [FileOp.read, .write, .create, .delete, .rename, .exec] {
            #expect(ops.contains(op), "macOS \(version) has no fixture that decodes to \(op)")
        }
        #expect(ignored > 0, "macOS \(version) has no fixture that must be ignored")
    }
}

@Test func decodeDoesNotDependOnKeyOrderOrWhitespace() throws {
    for version in try eslogFixtureVersions() {
        for name in try eslogFixtureNames(version: version) {
            let original = try eslogFixture(name, version: version)
            let object = try jsonObject(original)
            let sorted = ESLoggerDecoder.decode(try jsonBytes(object))
            let pretty = ESLoggerDecoder.decode(try jsonBytes(object, pretty: true))
            #expect(sorted == ESLoggerDecoder.decode(original), "\(version)/\(name) reserialized sorted")
            #expect(pretty == ESLoggerDecoder.decode(original), "\(version)/\(name) pretty-printed")
        }
    }
}

// MARK: - Exact values from the macOS 15 fixtures

@Test func openForReadYieldsReadWithFullIdentityAndTimes() throws {
    let event = try #require(try fixtureEvent("open_read.json"))
    #expect(event.op == .read)
    #expect(event.paths == [deviceDB])
    #expect(event.identity == parsecd)
    #expect(event.process == ProcKey(pid: 430, pidversion: 1067))
    #expect(event.parent == ProcKey(pid: 1, pidversion: 7))
    #expect(at(event.at, 1_797_436_483.394_492_857))
    #expect(at(event.processStart, 1_797_436_352.435_967))
    #expect(event.execTarget == nil)
}

@Test(arguments: [
    (flags: 0, read: false), (flags: 2, read: false), (flags: 0x4000_0000, read: false),
    (flags: 1_074_790_400, read: false), (flags: 1, read: true), (flags: 3, read: true),
    (flags: 150_995_203, read: true), (flags: 0x4000_0001, read: true),
])
func openIsReadOnlyWhenFreadIsSet(flags: Int, read: Bool) throws {
    let data = try editedJSON(try eslogFixture("open_read.json")) { setJSON(&$0, ["event", "open", "fflag"], to: flags) }
    if read {
        #expect(try #require(decodedEvent(data)).op == .read, "fflag \(flags)")
    } else {
        #expect(ESLoggerDecoder.decode(data) == .ignored, "fflag \(flags)")
    }
}

@Test func openWithoutReadIsIgnored() throws {
    #expect(ESLoggerDecoder.decode(try eslogFixture("open_write_only.json")) == .ignored)
}

@Test func modifiedCloseYieldsWriteOnTheTarget() throws {
    let event = try #require(try fixtureEvent("close_modified.json"))
    #expect(event.op == .write)
    #expect(event.paths == [
        "/Users/admin/Library/Caches/com.apple.nsurlsessiond/Downloads/com.apple.bird/CFNetworkDownload_v16KnJ.tmp"
    ])
    #expect(event.identity == identity(
        "com.apple.nsurlsessiond", cdhash: "cd247562d1707b12349731504ed2b4960c3567e6", platform: true,
        path: "/usr/libexec/nsurlsessiond", uid: 501))
    #expect(event.process == ProcKey(pid: 358, pidversion: 859))
    #expect(at(event.at, 1_797_436_500.907_297_834))
    #expect(at(event.processStart, 1_797_436_349.698_393))
}

@Test func closeUnmodifiedIsIgnored() throws {
    #expect(ESLoggerDecoder.decode(try eslogFixture("close_unmodified.json")) == .ignored)
}

@Test func closeTurnsIntoWriteOnlyWhenModifiedFlips() throws {
    let data = try editedJSON(try eslogFixture("close_unmodified.json")) {
        setJSON(&$0, ["event", "close", "modified"], to: true)
    }
    let event = try #require(decodedEvent(data))
    #expect(event.op == .write)
    #expect(event.paths == ["/Users/admin/Library/Group Containers/group.com.apple.PegasusConfiguration/local/device.db"])
}

@Test func unlinkYieldsDeleteOfTheTargetNotTheParentDirectory() throws {
    let event = try #require(try fixtureEvent("unlink.json"))
    #expect(event.op == .delete)
    #expect(event.paths == ["/Users/admin/Documents/x"])
    #expect(event.identity.signingID == "com.apple.rm")
    #expect(event.identity.path == "/bin/rm")
}

@Test func createWithExistingFileTakesItsPath() throws {
    let event = try #require(try fixtureEvent("create_existing_file.json"))
    #expect(event.op == .create)
    #expect(event.paths == ["/Users/admin/Documents/x"])
    #expect(event.identity.signingID == "com.apple.touch")
    #expect(event.process == ProcKey(pid: 822, pidversion: 2144))
    #expect(event.parent == ProcKey(pid: 821, pidversion: 2142))
}

@Test func createNewPathJoinsDirAndName() throws {
    let data = try editedJSON(try eslogFixture("create_existing_file.json")) {
        setJSON(&$0, ["event", "create", "destination_type"], to: 1)
        setJSON(
            &$0, ["event", "create", "destination"],
            to: [
                "new_path": [
                    "dir": ["path": "/Users/admin/Documents/Projects", "path_truncated": false],
                    "filename": "new file (1).txt",
                ]
            ])
    }
    let event = try #require(decodedEvent(data))
    #expect(event.op == .create)
    #expect(event.paths == ["/Users/admin/Documents/Projects/new file (1).txt"])
}

@Test func renameYieldsSourceAndDestination() throws {
    let existing = try #require(try fixtureEvent("rename_existing_file.json"))
    #expect(existing.op == .rename)
    #expect(existing.paths == [
        "/private/var/folders/9m/b94f0mqn0d327g6_m6p0x0br0000gn/T/TemporaryItems/com.apple.xpc.activity2.plist.cIUKjPI",
        "/Users/admin/Library/Preferences/com.apple.xpc.activity2.plist",
    ])
    #expect(existing.identity.signingID == "com.apple.cfprefsd")
    #expect(at(existing.at, 1_797_436_486.804_031_385))

    let newPath = try #require(try fixtureEvent("rename_new_path.json"))
    #expect(newPath.op == .rename)
    #expect(newPath.paths == [
        "/private/var/folders/9m/b94f0mqn0d327g6_m6p0x0br0000gn/T/com.apple.tipsd/CFNetworkDownload_FtyX2j.tmp",
        "/Users/admin/Library/Group Containers/group.com.apple.tips/Library/Caches/JSON/content/documents",
    ])
    #expect(newPath.process == ProcKey(pid: 878, pidversion: 2284))
    #expect(at(newPath.at, 1_797_436_536.458_750_409))
    #expect(at(newPath.processStart, 1_797_436_535.778_247))
}

// MARK: - exec

@Test func execAttributedToCaller() throws {
    let event = try #require(try fixtureEvent("exec.json"))
    #expect(event.op == .exec)
    #expect(event.identity == bashCaller)
    #expect(event.process == ProcKey(pid: 822, pidversion: 2143))
    #expect(event.paths == ["/usr/bin/touch"])
    #expect(at(event.at, 1_797_436_487.104_537_975))
}

@Test func execCarriesTargetAndParent() throws {
    let event = try #require(try fixtureEvent("exec.json"))
    #expect(event.execTarget == ExecTarget(process: ProcKey(pid: 822, pidversion: 2144), identity: touchTarget))
    #expect(event.parent == ProcKey(pid: 821, pidversion: 2142))
    #expect(at(event.processStart, 1_797_436_487.103_994))
}

@Test func execParentAndStartTimeComeFromTheCallerNotTheTarget() throws {
    let data = try editedJSON(try eslogFixture("exec.json")) {
        setJSON(&$0, ["event", "exec", "target", "parent_audit_token", "pid"], to: 99)
        setJSON(&$0, ["event", "exec", "target", "parent_audit_token", "pidversion"], to: 98)
        setJSON(&$0, ["event", "exec", "target", "start_time"], to: "2026-12-16T15:54:48.500000Z")
        setJSON(&$0, ["event", "exec", "target", "audit_token", "euid"], to: 777)
        setJSON(&$0, ["event", "exec", "target", "audit_token", "pid"], to: 900)
        setJSON(&$0, ["event", "exec", "target", "audit_token", "pidversion"], to: 5)
        setJSON(&$0, ["event", "exec", "target", "signing_id"], to: "com.example.target")
        setJSON(&$0, ["event", "exec", "target", "team_id"], to: "TEAMID1234")
        setJSON(&$0, ["event", "exec", "target", "cdhash"], to: "ABCDEF0123456789ABCDEF0123456789ABCDEF01")
        setJSON(&$0, ["event", "exec", "target", "is_platform_binary"], to: false)
    }
    let event = try #require(decodedEvent(data))
    #expect(event.parent == ProcKey(pid: 821, pidversion: 2142))
    #expect(at(event.processStart, 1_797_436_487.103_994))
    #expect(event.identity == bashCaller)
    #expect(event.execTarget == ExecTarget(
        process: ProcKey(pid: 900, pidversion: 5),
        identity: identity(
            "com.example.target", team: "TEAMID1234", cdhash: "abcdef0123456789abcdef0123456789abcdef01",
            platform: false, path: "/usr/bin/touch", uid: 777)))
}

@Test func execNormalizesBothIdentityPathsButKeepsTheTargetFilePath() throws {
    let callerExecutable = "/Applications/Claude.app/Contents/MacOS/Claude"
    let targetExecutable = "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper"
    let data = try editedJSON(try eslogFixture("exec.json")) {
        setJSON(&$0, ["process", "executable", "path"], to: callerExecutable)
        setJSON(&$0, ["event", "exec", "target", "executable", "path"], to: targetExecutable)
    }
    let event = try #require(decodedEvent(data))
    #expect(event.identity.path == "/Applications/Claude.app")
    #expect(event.execTarget?.identity.path == "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app")
    #expect(event.paths == [targetExecutable])
}

@Test func identityPathOfAnyEventIsTheNormalizedBundle() throws {
    let data = try editedJSON(try eslogFixture("open_read.json")) {
        setJSON(&$0, ["process", "executable", "path"], to: "/Applications/Safari.app/Contents/MacOS/Safari")
    }
    #expect(try #require(decodedEvent(data)).identity.path == "/Applications/Safari.app")
}

// MARK: - Identity fields

private func openRead(_ edit: (inout [String: Any]) -> Void) throws -> Data {
    try editedJSON(try eslogFixture("open_read.json"), edit)
}

@Test func cdhashLowercased() throws {
    let event = try #require(try fixtureEvent("open_read.json"))
    #expect(event.identity.cdhash == "febb631ecb88b33ef78dcc08fcc3605e11429a80")
    let mixed = try openRead { setJSON(&$0, ["process", "cdhash"], to: "AbCdEf0123456789aBcDeF0123456789AbCdEf01") }
    #expect(try #require(decodedEvent(mixed)).identity.cdhash == "abcdef0123456789abcdef0123456789abcdef01")
}

@Test func emptyTeamIsNil() throws {
    for value in [NSNull() as Any, "" as Any] {
        let data = try openRead { setJSON(&$0, ["process", "team_id"], to: value) }
        #expect(try #require(decodedEvent(data)).identity.teamID == nil, "team_id \(value)")
    }
    let missing = try openRead { setJSON(&$0, ["process", "team_id"], to: nil) }
    #expect(try #require(decodedEvent(missing)).identity.teamID == nil)
}

@Test func emptySigningIDIsNil() throws {
    for value in [NSNull() as Any, "" as Any] {
        let data = try openRead { setJSON(&$0, ["process", "signing_id"], to: value) }
        #expect(try #require(decodedEvent(data)).identity.signingID == nil, "signing_id \(value)")
    }
}

@Test func teamAndSigningIDsAreKeptVerbatim() throws {
    let data = try openRead {
        setJSON(&$0, ["process", "team_id"], to: "EQHXZ8M8AV")
        setJSON(&$0, ["process", "signing_id"], to: "com.Google.Chrome.Helper")
    }
    let id = try #require(decodedEvent(data)).identity
    #expect(id.teamID == "EQHXZ8M8AV")
    #expect(id.signingID == "com.Google.Chrome.Helper")
}

@Test func platformFlagFollowsIsPlatformBinary() throws {
    for flag in [true, false] {
        let data = try openRead { setJSON(&$0, ["process", "is_platform_binary"], to: flag) }
        #expect(try #require(decodedEvent(data)).identity.isPlatform == flag)
    }
}

@Test func uidIsTheEffectiveUIDNotTheRealOrAuditUID() throws {
    let data = try openRead {
        setJSON(&$0, ["process", "audit_token", "euid"], to: 502)
        setJSON(&$0, ["process", "audit_token", "ruid"], to: 503)
        setJSON(&$0, ["process", "audit_token", "auid"], to: 504)
        setJSON(&$0, ["process", "audit_token", "egid"], to: 505)
    }
    #expect(try #require(decodedEvent(data)).identity.uid == 502)
}

@Test func keysComeFromAuditTokenAndParentAuditToken() throws {
    let data = try openRead {
        setJSON(&$0, ["process", "audit_token", "pid"], to: 2_147_483_647)
        setJSON(&$0, ["process", "audit_token", "pidversion"], to: 4_294_967_295)
        setJSON(&$0, ["process", "parent_audit_token", "pid"], to: 77)
        setJSON(&$0, ["process", "parent_audit_token", "pidversion"], to: 0)
        setJSON(&$0, ["process", "ppid"], to: 12345)
        setJSON(&$0, ["process", "original_ppid"], to: 54321)
    }
    let event = try #require(decodedEvent(data))
    #expect(event.process == ProcKey(pid: Int32.max, pidversion: UInt32.max))
    #expect(event.parent == ProcKey(pid: 77, pidversion: 0))
}

@Test func timestampsKeepSubSecondPrecision() throws {
    let data = try openRead {
        setJSON(&$0, ["time"], to: "2026-12-16T15:54:43.000001Z")
        setJSON(&$0, ["process", "start_time"], to: "2026-12-16T15:52:32.999999Z")
    }
    let event = try #require(decodedEvent(data))
    #expect(at(event.at, 1_797_436_483.000_001))
    #expect(at(event.processStart, 1_797_436_352.999_999))
}

@Test func unicodeAndSpacesInPathsSurvive() throws {
    let path = "/Users/админ/Документы/日本語 ファイル/é🙂 \"quoted\" \\back.txt"
    let data = try openRead { setJSON(&$0, ["event", "open", "file", "path"], to: path) }
    #expect(try #require(decodedEvent(data)).paths == [path])
}

@Test func veryLongPathIsKeptWhole() throws {
    let path = "/" + String(repeating: "d", count: 200_000)
    let data = try openRead { setJSON(&$0, ["event", "open", "file", "path"], to: path) }
    #expect(try #require(decodedEvent(data)).paths == [path])
}

@Test func decodesADataSliceWithANonZeroStartIndex() throws {
    let line = try eslogFixture("rename_existing_file.json")
    var padded = Data("garbage{".utf8)
    let offset = padded.count
    padded.append(line)
    padded.append(Data("}trailing".utf8))
    let slice = padded[offset..<(offset + line.count)]
    #expect(slice.startIndex == offset)
    #expect(ESLoggerDecoder.decode(slice) == ESLoggerDecoder.decode(line))
    #expect(ESLoggerDecoder.decode(slice) != .failed)
}

// MARK: - Tolerance

@Test(arguments: ["open_read.json", "close_modified.json", "create_existing_file.json", "unlink.json",
                  "rename_existing_file.json", "rename_new_path.json", "exec.json"])
func unknownFieldsIgnored(fixture: String) throws {
    let original = try eslogFixture(fixture)
    let baseline = try #require(decodedEvent(original))
    let kind = try #require(kindKey(try jsonObject(original)))
    let data = try editedJSON(original) {
        setJSON(&$0, ["future_top_level"], to: ["nested": [1, 2, 3]])
        setJSON(&$0, ["event", kind, "future_field"], to: "x")
        setJSON(&$0, ["process", "future_field"], to: NSNull())
        setJSON(&$0, ["process", "audit_token", "future_field"], to: 1)
        setJSON(&$0, ["process", "executable", "future_field"], to: [String]())
        setJSON(&$0, ["version"], to: 99)
        setJSON(&$0, ["schema_version"], to: 7)
    }
    #expect(ESLoggerDecoder.decode(data) == .event(baseline))
}

@Test(arguments: ["fork", "exit", "mmap", "btm_launch_item_add", "setattrlist", "future_kind_9"])
func unknownEventKindIsIgnored(kind: String) throws {
    let data = try openRead { setJSON(&$0, ["event"], to: [kind: ["something": 1]]) }
    #expect(ESLoggerDecoder.decode(data) == .ignored)
}

private let requiredPaths: [(fixture: String, path: String)] = {
    let common = [
        "process.audit_token", "process.audit_token.pid", "process.audit_token.pidversion", "process.audit_token.euid",
        "process.parent_audit_token", "process.parent_audit_token.pid", "process.parent_audit_token.pidversion",
        "process.executable", "process.executable.path", "process.start_time", "time",
    ]
    var cases = common.map { (fixture: "open_read.json", path: $0) }
    cases += [
        ("open_read.json", "event.open.file"), ("open_read.json", "event.open.file.path"),
        ("open_read.json", "event.open.fflag"),
        ("close_modified.json", "event.close.modified"), ("close_modified.json", "event.close.target"),
        ("close_modified.json", "event.close.target.path"),
        ("unlink.json", "event.unlink.target"), ("unlink.json", "event.unlink.target.path"),
        ("create_existing_file.json", "event.create.destination_type"),
        ("create_existing_file.json", "event.create.destination"),
        ("create_existing_file.json", "event.create.destination.existing_file.path"),
        ("rename_existing_file.json", "event.rename.source"), ("rename_existing_file.json", "event.rename.source.path"),
        ("rename_existing_file.json", "event.rename.destination_type"),
        ("rename_existing_file.json", "event.rename.destination.existing_file.path"),
        ("rename_new_path.json", "event.rename.destination.new_path.dir.path"),
        ("rename_new_path.json", "event.rename.destination.new_path.filename"),
        ("exec.json", "event.exec.target"), ("exec.json", "event.exec.target.audit_token"),
        ("exec.json", "event.exec.target.audit_token.pid"), ("exec.json", "event.exec.target.executable.path"),
        ("exec.json", "process.audit_token"),
    ]
    return cases
}()

@Test(arguments: requiredPaths)
func missingRequiredFieldFails(fixture: String, path: String) throws {
    let keys = path.split(separator: ".").map(String.init)
    let removed = try editedJSON(try eslogFixture(fixture)) { setJSON(&$0, keys, to: nil) }
    #expect(ESLoggerDecoder.decode(removed) == .failed, "\(fixture) without \(path)")
    let nulled = try editedJSON(try eslogFixture(fixture)) { setJSON(&$0, keys, to: NSNull()) }
    #expect(ESLoggerDecoder.decode(nulled) == .failed, "\(fixture) with \(path) null")
}

/// `literal` is JSON text, so a case can say `"430"` (a string) where the field wants a number.
@Test(arguments: [
    (fixture: "open_read.json", path: "process.audit_token.pid", literal: "\"430\""),
    (fixture: "open_read.json", path: "process.audit_token.euid", literal: "\"501\""),
    (fixture: "open_read.json", path: "process.audit_token.pid", literal: "[430]"),
    (fixture: "open_read.json", path: "event.open.fflag", literal: "\"1\""),
    (fixture: "open_read.json", path: "event.open.file.path", literal: "5"),
    (fixture: "open_read.json", path: "event.open.file.path", literal: "{}"),
    (fixture: "open_read.json", path: "time", literal: "1797436483"),
    (fixture: "open_read.json", path: "process.start_time", literal: "1797436352"),
    (fixture: "close_modified.json", path: "event.close.modified", literal: "\"yes\""),
    (fixture: "open_read.json", path: "time", literal: "\"yesterday\""),
    (fixture: "open_read.json", path: "time", literal: "\"2026-13-45T25:61:61.1Z\""),
    (fixture: "open_read.json", path: "time", literal: "\"2026-12-16T15:54:43.394492857\""),
    (fixture: "open_read.json", path: "process.start_time", literal: "\"\""),
])
func wrongTypeOrMalformedRequiredFieldFails(fixture: String, path: String, literal: String) throws {
    let keys = path.split(separator: ".").map(String.init)
    let value = try JSONSerialization.jsonObject(with: Data(literal.utf8), options: [.fragmentsAllowed])
    let data = try editedJSON(try eslogFixture(fixture)) { setJSON(&$0, keys, to: value) }
    #expect(ESLoggerDecoder.decode(data) == .failed, "\(fixture) with \(path) = \(literal)")
}

@Test func garbageFails() throws {
    var valid = try eslogFixture("close_modified.json")
    while valid.last == 0x0A { valid.removeLast() }
    let inputs: [(String, Data)] = [
        ("empty", Data()),
        ("whitespace", Data("   \n".utf8)),
        ("text", Data("not json at all".utf8)),
        ("array", Data("[]".utf8)),
        ("null", Data("null".utf8)),
        ("number", Data("42".utf8)),
        ("string", Data("\"event\"".utf8)),
        ("lone brace", Data("{".utf8)),
        ("invalid utf-8", Data([0xFF, 0xFE, 0x7B, 0x7D])),
        ("only continuation bytes", Data(repeating: 0x80, count: 64)),
        ("truncated line", valid.prefix(valid.count / 2)),
        ("line minus closing brace", valid.dropLast()),
        ("two lines", valid + Data("\n".utf8) + valid),
        ("NUL bytes", Data(repeating: 0, count: 100)),
    ]
    for (label, data) in inputs {
        #expect(ESLoggerDecoder.decode(data) == .failed, "\(label)")
    }
}

@Test func invalidUTF8InsideAPathFails() throws {
    var line = try eslogFixture("unlink.json")
    let range = try #require(line.range(of: Data("/Users/admin/Documents/x".utf8)))
    line.replaceSubrange(range, with: Data("/Users/admin/".utf8) + Data([0xC3, 0x28]))
    #expect(ESLoggerDecoder.decode(line) == .failed)
}

// MARK: - LineSplitter

private let mebibyte = 1 << 20

private func line(_ count: Int, _ byte: UInt8 = 0x61) -> Data { Data(repeating: byte, count: count) }

@Test func splitterJoinsPartialChunks() {
    var splitter = LineSplitter()
    var result = splitter.append(Data("ab".utf8))
    #expect(result.lines.isEmpty && result.overlong == 0)
    result = splitter.append(Data("c\nde".utf8))
    #expect(result.lines == [Data("abc".utf8)])
    result = splitter.append(Data("f".utf8))
    #expect(result.lines.isEmpty)
    result = splitter.append(Data("\n".utf8))
    #expect(result.lines == [Data("def".utf8)])
    #expect(result.overlong == 0)
}

@Test func splitterReturnsEveryLineOfOneChunkInOrder() {
    var splitter = LineSplitter()
    let result = splitter.append(Data("one\ntwo\nthree\nfou".utf8))
    #expect(result.lines == [Data("one".utf8), Data("two".utf8), Data("three".utf8)])
    #expect(splitter.append(Data("r\n".utf8)).lines == [Data("four".utf8)])
}

@Test func splitterDoesNotEmitAnUnterminatedLine() {
    var splitter = LineSplitter()
    let result = splitter.append(Data("{\"event\":1}".utf8))
    #expect(result.lines.isEmpty)
    #expect(result.overlong == 0)
}

@Test func splitterKeepsALineOfExactlyOneMebibyteAndDropsOneByteMore() {
    var splitter = LineSplitter()
    let exact = splitter.append(line(mebibyte) + Data("\n".utf8))
    #expect(exact.lines.count == 1)
    #expect(exact.lines.first?.count == mebibyte)
    #expect(exact.overlong == 0)

    let over = splitter.append(line(mebibyte + 1) + Data("\nok\n".utf8))
    #expect(over.overlong == 1)
    #expect(over.lines == [Data("ok".utf8)])
}

@Test func splitterDropsOverlongLine() {
    var splitter = LineSplitter()
    let result = splitter.append(Data("first\n".utf8) + line(3 * mebibyte) + Data("\nsecond\n".utf8))
    #expect(result.lines == [Data("first".utf8), Data("second".utf8)])
    #expect(result.overlong == 1)
}

@Test func splitterCountsAnOverlongLineSpreadOverManyChunksOnce() {
    var splitter = LineSplitter()
    var lines: [Data] = []
    var overlong = 0
    let chunk = line(64 * 1024)
    for _ in 0..<40 {
        let result = splitter.append(chunk)
        lines += result.lines
        overlong += result.overlong
    }
    let tail = splitter.append(Data("\nnext\n".utf8))
    lines += tail.lines
    overlong += tail.overlong
    #expect(overlong == 1)
    #expect(lines == [Data("next".utf8)])
}

@Test func splitterDropsALineThatOnlyTurnsOverlongInTheChunkWithTheNewline() {
    var splitter = LineSplitter()
    #expect(splitter.append(line(mebibyte - 10)).overlong == 0)
    let result = splitter.append(line(20) + Data("\nok\n".utf8))
    #expect(result.overlong == 1)
    #expect(result.lines == [Data("ok".utf8)])
}

@Test func splitterRecoversForTheNextLineAfterAnOverlongOneAcrossChunks() {
    var splitter = LineSplitter()
    var overlong = splitter.append(line(mebibyte + 5)).overlong
    overlong += splitter.append(line(1000)).overlong
    let result = splitter.append(Data("\nA\nB".utf8))
    overlong += result.overlong
    #expect(result.lines == [Data("A".utf8)])
    #expect(overlong == 1)
    #expect(splitter.append(Data("\n".utf8)).lines == [Data("B".utf8)])
}

@Test func splitterCountsEachOverlongLineSeparately() {
    var splitter = LineSplitter()
    let big = line(mebibyte + 1) + Data("\n".utf8)
    let result = splitter.append(big + Data("ok\n".utf8) + big + big)
    #expect(result.overlong == 3)
    #expect(result.lines == [Data("ok".utf8)])
}

@Test func splitterAcceptsADataSliceWithANonZeroStartIndex() {
    var splitter = LineSplitter()
    let padded = Data("xxxx".utf8) + Data("ab\ncd\ne".utf8) + Data("yyyy".utf8)
    let slice = padded[4..<11]
    #expect(slice.startIndex == 4)
    let result = splitter.append(slice)
    #expect(result.lines == [Data("ab".utf8), Data("cd".utf8)])
    #expect(splitter.append(Data("\n".utf8)).lines == [Data("e".utf8)])
}

@Test func splitterYieldsTheSameLinesWhateverTheChunking() {
    var rng = SeededGenerator(seed: 0x5011_77E2_0001)
    for round in 0..<200 {
        let expected = (0..<rng.int(1..<12)).map { _ in
            Data((0..<rng.int(1..<300)).map { _ in UInt8(rng.int(0x20..<0x7F)) })
        }
        let stream = expected.reduce(into: Data()) { $0.append($1); $0.append(0x0A) }
        var splitter = LineSplitter()
        var lines: [Data] = []
        var overlong = 0
        var position = 0
        while position < stream.count {
            let size = min(rng.int(1..<400), stream.count - position)
            let result = splitter.append(Data(stream[position..<(position + size)]))
            lines += result.lines
            overlong += result.overlong
            position += size
        }
        #expect(lines == expected, "round \(round), seed 0x501177E20001")
        #expect(overlong == 0, "round \(round)")
    }
}
