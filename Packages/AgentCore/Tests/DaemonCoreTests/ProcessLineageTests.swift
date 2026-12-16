import Darwin
import Foundation
import DaemonCore
import PolicyEngine
import PolicyModel
import Synchronization
import Testing

// Expected launchers are written out per scenario from the "Launched by" rules, never read back from the code.

private let lineageStart = Date(timeIntervalSinceReferenceDate: 800_000_000)

private func pk(_ pid: Int32, _ pidversion: UInt32 = 1) -> ProcKey {
    ProcKey(pid: pid, pidversion: pidversion)
}

private func program(_ name: String, platform: Bool = false, path: String? = nil, uid: UInt32 = 501) -> ProcessIdentity {
    ProcessIdentity(
        signingID: "test.\(name)", teamID: platform ? nil : "TEAM123456", cdhash: nil, isPlatform: platform,
        path: path ?? (platform ? "/bin/\(name)" : "/opt/\(name)/\(name)"), uid: uid)
}

private func fileEvent(
    _ process: ProcKey, parent: ProcKey, _ identity: ProcessIdentity, op: FileOp = .read,
    execTarget: (ProcKey, ProcessIdentity)? = nil, start: Date = lineageStart
) -> FileEvent {
    FileEvent(
        process: process, parent: parent, identity: identity, op: execTarget == nil ? op : .exec,
        paths: ["/tmp/x"], at: lineageStart, execTarget: execTarget.map { ExecTarget(process: $0.0, identity: $0.1) },
        processStart: start)
}

/// The injected world: live processes for `lookup`, the code identities `identity` resolves, enclosing apps, and logs
/// of what the lineage asked for.
private final class LineageRig: Sendable {
    private struct World {
        var live: [Int32: LiveProcess] = [:]
        var identities: [String: ProcessIdentity] = [:]
        var apps: [String: ProcessIdentity] = [:]
        var lookups: [Int32] = []
        var identityCalls: [[String]] = []
        var uids: [UInt32] = []
    }

    private let world = Mutex(World())

    func live(
        _ pid: Int32, ppid: Int32, started: Date, as identity: ProcessIdentity, rawPath: String? = nil
    ) {
        let path = rawPath ?? identity.path
        world.withLock {
            $0.live[pid] = LiveProcess(ppid: ppid, started: started, path: path, uid: identity.uid)
            $0.identities[path] = identity
        }
    }

    /// A live process whose path no identity resolves.
    func liveWithoutIdentity(_ pid: Int32, ppid: Int32, started: Date, path: String = "/unreadable") {
        world.withLock { $0.live[pid] = LiveProcess(ppid: ppid, started: started, path: path, uid: 501) }
    }

    func app(_ bundle: String, _ identity: ProcessIdentity) {
        world.withLock { $0.apps[bundle] = identity }
    }

    func lineage(limit: Int = 8192) -> ProcessLineage {
        ProcessLineage(
            limit: limit,
            apps: EnclosingAppCache { [self] bundle, _ in world.withLock { $0.apps[bundle] } },
            lookup: { [self] pid in
                world.withLock {
                    $0.lookups.append(pid)
                    return $0.live[pid]
                }
            },
            identity: { [self] path, uid in
                world.withLock {
                    $0.identityCalls.append([path])
                    $0.uids.append(uid)
                    return $0.identities[path]
                }
            })
    }

    func lookups(of pid: Int32) -> Int { world.withLock { $0.lookups.filter { $0 == pid }.count } }
    var lookedUp: [Int32] { world.withLock { $0.lookups } }
    var identityPaths: [String] { world.withLock { $0.identityCalls.flatMap { $0 } } }
    var identityUIDs: [UInt32] { world.withLock { $0.uids } }
}

private let tool = program("claude")
private let shell = program("sh", platform: true)
private let bash = program("bash", platform: true)

/// Makes `process` (a non-platform program with an unknown parent) known, with no launcher.
private func seedTool(_ lineage: ProcessLineage, _ process: ProcKey = pk(100), as identity: ProcessIdentity = tool) {
    lineage.record(fileEvent(process, parent: pk(1), identity))
}

// MARK: - Inheritance through events

@Test func inheritsThroughShellsToFirstNonPlatformAncestor() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    seedTool(lineage)
    lineage.record(fileEvent(pk(200), parent: pk(100), shell))
    lineage.record(fileEvent(pk(300), parent: pk(200), bash))
    lineage.record(fileEvent(pk(400), parent: pk(300), program("rm", platform: true)))
    #expect(lineage.launchedBy(pk(100)) == nil)
    for pid: Int32 in [200, 300, 400] {
        #expect(lineage.launchedBy(pk(pid)) == tool, "pid \(pid)")
    }
    #expect(rig.lookups(of: 100) == 0 && rig.lookups(of: 200) == 0 && rig.lookups(of: 300) == 0)
}

@Test func nonPlatformAncestorBelowTheToolBecomesTheLauncher() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    let node = program("node")
    seedTool(lineage)
    lineage.record(fileEvent(pk(200), parent: pk(100), node))
    lineage.record(fileEvent(pk(300), parent: pk(200), shell))
    #expect(lineage.launchedBy(pk(200)) == tool)
    #expect(lineage.launchedBy(pk(300)) == node, "the nearest non-platform ancestor wins, not the farthest")
}

@Test func allPlatformChainGivesNil() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    let login = program("login", platform: true)
    lineage.record(fileEvent(pk(100), parent: pk(1), login))
    lineage.record(fileEvent(pk(200), parent: pk(100), shell))
    lineage.record(fileEvent(pk(300), parent: pk(200), program("rm", platform: true)))
    for pid: Int32 in [100, 200, 300] {
        #expect(lineage.launchedBy(pk(pid)) == nil, "pid \(pid)")
    }
}

@Test func ancestorReportedAsEnclosingApp() {
    let rig = LineageRig()
    let helper = program(
        "helper", path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app", uid: 501)
    rig.app("/Applications/Foo.app", program("foo", path: "/Applications/Foo.app", uid: 0))
    let lineage = rig.lineage()
    seedTool(lineage, as: helper)
    lineage.record(fileEvent(pk(200), parent: pk(100), shell))
    let launcher = lineage.launchedBy(pk(200))
    #expect(launcher?.path == "/Applications/Foo.app")
    #expect(launcher?.signingID == "test.foo")
    #expect(launcher?.uid == 501, "the cache stamps the process's uid, not the uid of whoever filled it")
}

@Test func ancestorWithoutEnclosingAppIsReportedAsItself() {
    let rig = LineageRig()
    let inBundleWithoutIdentity = program("helper", path: "/Applications/Bar.app/Contents/MacOS/Bar")
    let lineage = rig.lineage()
    seedTool(lineage, as: inBundleWithoutIdentity)
    lineage.record(fileEvent(pk(200), parent: pk(100), shell))
    #expect(lineage.launchedBy(pk(200)) == inBundleWithoutIdentity)
}

@Test func appBundleExecutableIsReportedAsItself() {
    let rig = LineageRig()
    let app = program("foo", path: "/Applications/Foo.app")
    rig.app("/Applications/Foo.app", program("other", path: "/Applications/Foo.app"))
    let lineage = rig.lineage()
    seedTool(lineage, as: app)
    lineage.record(fileEvent(pk(200), parent: pk(100), shell))
    #expect(lineage.launchedBy(pk(200)) == app, "a path that is the bundle itself needs no app lookup")
}

@Test func platformBinaryInsideAnAppIsNotALauncher() {
    let rig = LineageRig()
    let inside = program("agenthelper", platform: true, path: "/Applications/Foo.app/Contents/MacOS/helper")
    rig.app("/Applications/Foo.app", program("foo", path: "/Applications/Foo.app"))
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(100), parent: pk(1), inside))
    lineage.record(fileEvent(pk(200), parent: pk(100), shell))
    #expect(lineage.launchedBy(pk(200)) == nil)
}

// MARK: - Exec

@Test func execTargetTakesCallerAsLauncher() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    seedTool(lineage)
    lineage.record(fileEvent(pk(200), parent: pk(100), shell, execTarget: (pk(200, 2), bash)))
    #expect(lineage.launchedBy(pk(200, 2)) == tool)
    #expect(lineage.launchedBy(pk(200)) == tool)
}

@Test func execTargetOfNonPlatformCallerIsLaunchedByTheCaller() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    seedTool(lineage)
    lineage.record(fileEvent(pk(100), parent: pk(1), tool, execTarget: (pk(100, 2), program("git", platform: true))))
    #expect(lineage.launchedBy(pk(100, 2)) == tool, "the caller is itself the launcher of the image it execs")
    #expect(lineage.launchedBy(pk(100)) == nil, "the caller's own entry is unchanged")
}

@Test func execTargetIsKeyedByItsNewPidversion() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    seedTool(lineage)
    lineage.record(fileEvent(pk(200), parent: pk(100), shell, execTarget: (pk(200, 2), bash)))
    #expect(lineage.launchedBy(pk(200, 3)) == nil)
    #expect(lineage.launchedBy(pk(201, 2)) == nil)
}

@Test func execChainFromTheSpikeKeepsTheToolAsLauncherOfTouch() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    let touch = program("touch", platform: true)
    seedTool(lineage, pk(800))
    // The tool forks (821, 2139), still the tool image; it execs sh, then bash, then bash again in place.
    lineage.record(fileEvent(pk(821, 2139), parent: pk(800), tool, execTarget: (pk(821, 2140), shell)))
    lineage.record(fileEvent(pk(821, 2140), parent: pk(800), shell, execTarget: (pk(821, 2141), bash)))
    lineage.record(fileEvent(pk(821, 2141), parent: pk(800), bash, execTarget: (pk(821, 2142), bash)))
    // bash forks (822, 2143), which execs touch.
    lineage.record(fileEvent(pk(822, 2143), parent: pk(821, 2142), bash, execTarget: (pk(822, 2144), touch)))
    // touch's own later events.
    lineage.record(fileEvent(pk(822, 2144), parent: pk(821, 2142), touch, op: .create))
    #expect(lineage.launchedBy(pk(822, 2144)) == tool)
    #expect(lineage.launchedBy(pk(822, 2143)) == tool)
    #expect(lineage.launchedBy(pk(821, 2142)) == tool)
    #expect(rig.lookedUp.isEmpty || rig.lookedUp == [1], "everything came from events; only the tool's launchd parent was asked")
}

@Test func laterEventsKeepExecInheritedLauncher() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    let other = program("other")
    seedTool(lineage)
    lineage.record(fileEvent(pk(500), parent: pk(1), other))
    lineage.record(fileEvent(pk(821, 1), parent: pk(100), tool, execTarget: (pk(821, 2), shell)))
    // After an in-place exec the event's parent token names the grandparent, here a different non-platform process.
    lineage.record(fileEvent(pk(821, 2), parent: pk(500), shell, op: .write))
    lineage.record(fileEvent(pk(821, 2), parent: pk(500), shell, op: .write))
    #expect(lineage.launchedBy(pk(821, 2)) == tool)
}

@Test func laterEventsNeverResolveTheirParent() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    seedTool(lineage)
    lineage.record(fileEvent(pk(821, 1), parent: pk(100), tool, execTarget: (pk(821, 2), shell)))
    let before = rig.lookedUp.count
    lineage.record(fileEvent(pk(821, 2), parent: pk(777, 9), shell))
    #expect(rig.lookedUp.count == before)
    #expect(lineage.launchedBy(pk(777, 9)) == nil, "no entry is invented for a parent of a known process")
}

@Test func recordingTheSameEventTwiceChangesNothing() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    seedTool(lineage)
    let event = fileEvent(pk(200), parent: pk(100), shell, execTarget: (pk(200, 2), bash))
    lineage.record(event)
    lineage.record(event)
    #expect(lineage.launchedBy(pk(200)) == tool)
    #expect(lineage.launchedBy(pk(200, 2)) == tool)
}

@Test func existingEntryIsNotRewrittenByAnEventWithAnotherParent() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    let other = program("other")
    seedTool(lineage)
    lineage.record(fileEvent(pk(500), parent: pk(1), other))
    lineage.record(fileEvent(pk(200), parent: pk(100), shell))
    lineage.record(fileEvent(pk(200), parent: pk(500), shell))
    #expect(lineage.launchedBy(pk(200)) == tool)
}

// MARK: - Keys

@Test func reusedPidDoesNotInheritParent() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    seedTool(lineage)
    lineage.record(fileEvent(pk(200, 5), parent: pk(100), shell))
    #expect(lineage.launchedBy(pk(200, 5)) == tool)
    // pid 200 comes back with a new pidversion under an unknown parent; pid 100 comes back too.
    lineage.record(fileEvent(pk(200, 6), parent: pk(50, 1), shell))
    lineage.record(fileEvent(pk(300, 1), parent: pk(100, 2), shell))
    #expect(lineage.launchedBy(pk(200, 6)) == nil, "the old (200, 5) entry is not this process")
    #expect(lineage.launchedBy(pk(300, 1)) == nil, "the old (100, 1) entry is not this parent")
    #expect(lineage.launchedBy(pk(200, 5)) == tool)
}

// MARK: - sysctl fallback

@Test func unknownParentLookedUpOnceAndCached() {
    let rig = LineageRig()
    rig.live(50, ppid: 1, started: lineageStart - 100, as: tool)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    lineage.record(fileEvent(pk(201), parent: pk(50), shell))
    lineage.record(fileEvent(pk(202), parent: pk(50), shell))
    #expect(rig.lookups(of: 50) == 1)
    #expect(rig.lookups(of: 200) == 0 && rig.lookups(of: 201) == 0, "only the parent is resolved, never the process")
    for pid: Int32 in [200, 201, 202] {
        #expect(lineage.launchedBy(pk(pid)) == tool, "pid \(pid)")
    }
}

@Test func failedParentLookupIsCached() {
    let rig = LineageRig()
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    // The parent appears later; the cached failure still stands.
    rig.live(50, ppid: 1, started: lineageStart - 100, as: tool)
    lineage.record(fileEvent(pk(201), parent: pk(50), shell))
    #expect(rig.lookups(of: 50) == 1)
    #expect(lineage.launchedBy(pk(200)) == nil)
    #expect(lineage.launchedBy(pk(201)) == nil)
}

@Test func parentWhoseCodeIdentityCannotBeReadIsCachedAsFailed() {
    let rig = LineageRig()
    rig.liveWithoutIdentity(50, ppid: 1, started: lineageStart - 100)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    lineage.record(fileEvent(pk(201), parent: pk(50), shell))
    #expect(rig.lookups(of: 50) == 1)
    #expect(lineage.launchedBy(pk(200)) == nil)
}

@Test func knownParentIsNeverLookedUp() {
    let rig = LineageRig()
    rig.live(100, ppid: 1, started: lineageStart - 100, as: program("impostor"))
    let lineage = rig.lineage()
    seedTool(lineage)
    let before = rig.lookups(of: 100)
    lineage.record(fileEvent(pk(200), parent: pk(100), shell))
    #expect(rig.lookups(of: 100) == before)
    #expect(lineage.launchedBy(pk(200)) == tool)
}

@Test func fallbackAcceptsEqualStartRejectsLater() {
    let tick = Date(timeIntervalSinceReferenceDate: lineageStart.timeIntervalSinceReferenceDate + 0.000_001)

    func launcher(parentStarted: Date) -> ProcessIdentity? {
        let rig = LineageRig()
        rig.live(50, ppid: 1, started: parentStarted, as: tool)
        let lineage = rig.lineage()
        lineage.record(fileEvent(pk(200), parent: pk(50), shell, start: lineageStart))
        return lineage.launchedBy(pk(200))
    }
    #expect(launcher(parentStarted: lineageStart - 1) == tool)
    #expect(launcher(parentStarted: lineageStart) == tool, "equal start times are accepted: timestamps are coarse")
    #expect(launcher(parentStarted: tick) == nil, "a parent that started after its child is a reused pid")
    #expect(launcher(parentStarted: lineageStart + 3600) == nil)
}

@Test func rejectedParentIsCachedAsFailed() {
    let rig = LineageRig()
    rig.live(50, ppid: 1, started: lineageStart + 10, as: tool)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    lineage.record(fileEvent(pk(201), parent: pk(50), shell))
    #expect(rig.lookups(of: 50) == 1)
    #expect(lineage.launchedBy(pk(201)) == nil)
}

@Test func fallbackNonPlatformParentGetsAncestorAsLauncher() {
    let rig = LineageRig()
    let terminal = program("terminal")
    rig.live(50, ppid: 40, started: lineageStart - 10, as: tool)
    rig.live(40, ppid: 1, started: lineageStart - 100, as: terminal)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(50)) == terminal, "the parent's own launcher is its first non-platform ancestor")
    #expect(lineage.launchedBy(pk(200)) == tool, "its child inherits the parent itself")
}

@Test func fallbackPlatformParentInheritsAncestor() {
    let rig = LineageRig()
    rig.live(50, ppid: 40, started: lineageStart - 10, as: bash)
    rig.live(40, ppid: 30, started: lineageStart - 20, as: shell)
    rig.live(30, ppid: 1, started: lineageStart - 30, as: tool)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), program("rm", platform: true)))
    #expect(lineage.launchedBy(pk(50)) == tool)
    #expect(lineage.launchedBy(pk(200)) == tool, "a platform parent passes its launcher on")
}

@Test func fallbackPlatformParentWithNoNonPlatformAncestorGivesNil() {
    let rig = LineageRig()
    rig.live(50, ppid: 40, started: lineageStart - 10, as: bash)
    rig.live(40, ppid: 1, started: lineageStart - 20, as: shell)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(50)) == nil)
    #expect(lineage.launchedBy(pk(200)) == nil)
}

@Test func fallbackAncestorReportedAsEnclosingApp() {
    let rig = LineageRig()
    let helper = program("helper", path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app")
    rig.app("/Applications/Foo.app", program("foo", path: "/Applications/Foo.app", uid: 0))
    rig.live(50, ppid: 40, started: lineageStart - 10, as: bash)
    rig.live(40, ppid: 1, started: lineageStart - 20, as: helper)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(200))?.path == "/Applications/Foo.app")
    #expect(lineage.launchedBy(pk(200))?.uid == 501)
}

@Test func fallbackNonPlatformParentInAnAppIsReportedAsItsApp() {
    let rig = LineageRig()
    let helper = program("helper", path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app")
    rig.app("/Applications/Foo.app", program("foo", path: "/Applications/Foo.app", uid: 0))
    rig.live(50, ppid: 1, started: lineageStart - 10, as: helper)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(200))?.path == "/Applications/Foo.app")
}

@Test func fallbackPassesRawPathAndEffectiveUIDToIdentity() {
    let rig = LineageRig()
    let raw = "/Applications/Foo.app/Contents/MacOS/Foo"
    let normalized = program("foo", path: "/Applications/Foo.app", uid: 502)
    rig.live(50, ppid: 40, started: lineageStart - 10, as: normalized, rawPath: raw)
    let ancestorRaw = "/Applications/Bar.app/Contents/MacOS/Bar"
    rig.live(40, ppid: 1, started: lineageStart - 20, as: program("bar", platform: true, uid: 503), rawPath: ancestorRaw)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(rig.identityPaths.first == raw, "proc_pidpath's path is passed unnormalized")
    #expect(rig.identityPaths.contains(ancestorRaw))
    #expect(rig.identityUIDs.first == 502)
    #expect(rig.identityUIDs.contains(503))
}

@Test func walkedAncestorsAreNotCached() {
    let rig = LineageRig()
    rig.live(50, ppid: 40, started: lineageStart - 10, as: bash)
    rig.live(40, ppid: 1, started: lineageStart - 20, as: tool)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(rig.lookups(of: 40) == 1)
    // Pid 40 now shows up as a parent: no entry exists for it, so it is resolved on its own.
    lineage.record(fileEvent(pk(300), parent: pk(40, 7), shell, start: lineageStart))
    #expect(rig.lookups(of: 40) == 2)
}

/// Platform chain below the parent: ancestor `i` has pid `1000 - i` and the parent is pid 1000.
private func chainRig(nonPlatformAt depth: Int, platformDepth: Int = 12) -> (LineageRig, ProcessLineage) {
    let rig = LineageRig()
    rig.live(1000, ppid: 999, started: lineageStart - 1, as: bash)
    for i in 1...platformDepth {
        let identity = i == depth ? tool : program("p\(i)", platform: true)
        rig.live(Int32(1000 - i), ppid: Int32(999 - i), started: lineageStart - 1 - Double(i), as: identity)
    }
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(2000), parent: pk(1000), shell))
    return (rig, lineage)
}

@Test(arguments: [1, 2, 7, 8])
func fallbackWalkReachesUpToEightAncestors(depth: Int) {
    let (_, lineage) = chainRig(nonPlatformAt: depth)
    #expect(lineage.launchedBy(pk(1000)) == tool)
    #expect(lineage.launchedBy(pk(2000)) == tool)
}

@Test(arguments: [9, 10, 12])
func fallbackWalkStopsBeyondEightAncestors(depth: Int) {
    let (_, lineage) = chainRig(nonPlatformAt: depth)
    #expect(lineage.launchedBy(pk(1000)) == nil)
    #expect(lineage.launchedBy(pk(2000)) == nil)
}

@Test(arguments: [Int32(1), 0])
func fallbackWalkStopsAtPid1(pid: Int32) {
    let rig = LineageRig()
    rig.live(50, ppid: pid, started: lineageStart - 10, as: bash)
    rig.live(pid, ppid: 0, started: lineageStart - 100, as: tool)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(50)) == nil, "pid \(pid) is never a launcher")
    #expect(lineage.launchedBy(pk(200)) == nil)
    #expect(rig.lookups(of: pid) == 0)
}

@Test func fallbackWalkStopsWhenAnAncestorStartedAfterItsChild() {
    let rig = LineageRig()
    rig.live(50, ppid: 40, started: lineageStart - 10, as: bash)
    rig.live(40, ppid: 30, started: lineageStart - 5, as: shell)
    rig.live(30, ppid: 1, started: lineageStart - 100, as: tool)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(50)) == nil, "pid 40 started after pid 50, so it is not its parent")
}

@Test func fallbackWalkStopsWhenAnAncestorIsItselfTooLate() {
    let rig = LineageRig()
    rig.live(50, ppid: 40, started: lineageStart - 10, as: bash)
    rig.live(40, ppid: 1, started: lineageStart - 5, as: tool)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(50)) == nil, "a non-platform ancestor that fails the start check is not used")
}

@Test func fallbackWalkAcceptsAnAncestorWithEqualStart() {
    let rig = LineageRig()
    rig.live(50, ppid: 40, started: lineageStart - 10, as: bash)
    rig.live(40, ppid: 30, started: lineageStart - 10, as: shell)
    rig.live(30, ppid: 1, started: lineageStart - 10, as: tool)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(50)) == tool)
}

@Test func fallbackWalkStopsWhenAnAncestorCannotBeLookedUp() {
    let rig = LineageRig()
    rig.live(50, ppid: 40, started: lineageStart - 10, as: bash)
    rig.live(30, ppid: 1, started: lineageStart - 100, as: tool)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(50)) == nil)
}

@Test func fallbackWalkStopsWhenAnAncestorsCodeCannotBeRead() {
    let rig = LineageRig()
    rig.live(50, ppid: 40, started: lineageStart - 10, as: bash)
    rig.liveWithoutIdentity(40, ppid: 30, started: lineageStart - 20)
    rig.live(30, ppid: 1, started: lineageStart - 100, as: tool)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(50)) == nil)
}

@Test func fallbackParentThenItsEventsFeedLaterChildren() {
    let rig = LineageRig()
    rig.live(50, ppid: 1, started: lineageStart - 10, as: bash)
    let lineage = rig.lineage()
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    // The parent's own event arrives later: its entry already exists and is not rewritten.
    lineage.record(fileEvent(pk(50), parent: pk(1), bash))
    lineage.record(fileEvent(pk(300), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(300)) == nil)
    #expect(rig.lookups(of: 50) == 1)
}

// MARK: - Eviction

@Test func evictsLeastRecentPastCap() {
    let rig = LineageRig()
    let lineage = rig.lineage(limit: 3)
    func touchParent() { seedTool(lineage) }
    touchParent()
    lineage.record(fileEvent(pk(201), parent: pk(100), shell))
    touchParent()
    lineage.record(fileEvent(pk(202), parent: pk(100), shell))
    #expect(lineage.launchedBy(pk(201)) == tool && lineage.launchedBy(pk(202)) == tool)
    // An event for 201 makes 202 the least recent.
    lineage.record(fileEvent(pk(201), parent: pk(100), shell))
    touchParent()
    lineage.record(fileEvent(pk(203), parent: pk(100), shell))
    #expect(lineage.launchedBy(pk(202)) == nil, "the least recently recorded entry is evicted")
    #expect(lineage.launchedBy(pk(201)) == tool)
    #expect(lineage.launchedBy(pk(203)) == tool)
}

@Test func readingLaunchedByDoesNotRefreshRecency() {
    let rig = LineageRig()
    let lineage = rig.lineage(limit: 3)
    seedTool(lineage)
    lineage.record(fileEvent(pk(201), parent: pk(100), shell))
    seedTool(lineage)
    lineage.record(fileEvent(pk(202), parent: pk(100), shell))
    for _ in 0..<5 { #expect(lineage.launchedBy(pk(201)) == tool) }
    seedTool(lineage)
    lineage.record(fileEvent(pk(203), parent: pk(100), shell))
    #expect(lineage.launchedBy(pk(201)) == nil, "201 was only read, so it is still the oldest")
    #expect(lineage.launchedBy(pk(202)) == tool)
    #expect(lineage.launchedBy(pk(203)) == tool)
}

@Test func evictedEntryIsRebuiltFromItsParentOnTheNextEvent() {
    let rig = LineageRig()
    let lineage = rig.lineage(limit: 3)
    seedTool(lineage)
    lineage.record(fileEvent(pk(201), parent: pk(100), shell))
    seedTool(lineage)
    lineage.record(fileEvent(pk(202), parent: pk(100), shell))
    seedTool(lineage)
    lineage.record(fileEvent(pk(203), parent: pk(100), shell))
    #expect(lineage.launchedBy(pk(201)) == nil)
    lineage.record(fileEvent(pk(201), parent: pk(100), shell))
    #expect(lineage.launchedBy(pk(201)) == tool)
}

@Test func tableNeverHoldsMoreThanTheCap() {
    let rig = LineageRig()
    let lineage = rig.lineage(limit: 4)
    seedTool(lineage)
    for pid in Int32(200)..<260 {
        seedTool(lineage)
        lineage.record(fileEvent(pk(pid), parent: pk(100), shell))
    }
    let present = (Int32(200)..<260).filter { lineage.launchedBy(pk($0)) != nil }
    #expect(present.count <= 4, "\(present)")
    #expect(present.contains(259))
}

@Test func limitOfOneKeepsTheNewestEntry() {
    let rig = LineageRig()
    rig.live(50, ppid: 1, started: lineageStart - 10, as: tool)
    let lineage = rig.lineage(limit: 1)
    lineage.record(fileEvent(pk(200), parent: pk(50), shell))
    #expect(lineage.launchedBy(pk(200)) == tool, "the process is written last, so it survives its parent")
    lineage.record(fileEvent(pk(200), parent: pk(50), shell, execTarget: (pk(200, 2), bash)))
    #expect(lineage.launchedBy(pk(200, 2)) == tool, "the target is computed from the caller even though it evicts it")
}

// MARK: - Sequence test

@Test func randomEventSequencesMatchAModel() {
    let seedText = "0x11AE46E"
    var rng = SeededGenerator(seed: 0x11AE_46E)
    let identities = [
        program("a"), program("b"), program("c", platform: true), program("d", platform: true),
        program("e"), program("f", platform: true),
    ]
    func identity(of key: ProcKey) -> ProcessIdentity { identities[Int(key.pid) % identities.count] }

    for round in 0..<150 {
        let rig = LineageRig()
        let lineage = rig.lineage()
        typealias Values = (launchedBy: ProcessIdentity?, inherit: ProcessIdentity?)
        var model: [ProcKey: Values] = [:]
        var seen: [ProcKey] = []
        var nextVersion: UInt32 = 100
        func remember(_ key: ProcKey) { if !seen.contains(key) { seen.append(key) } }
        func values(_ id: ProcessIdentity, _ launcher: ProcessIdentity?) -> Values {
            (launcher, id.isPlatform ? launcher : id)
        }

        for step in 0..<30 {
            let process = pk(Int32(rng.int(10..<16)), UInt32(rng.int(1..<3)))
            var parent = pk(Int32(rng.int(10..<16)), UInt32(rng.int(1..<3)))
            if parent == process { parent = pk(parent.pid + 10, parent.pidversion) }
            var target: (ProcKey, ProcessIdentity)?
            if rng.int(0..<3) == 0 {
                nextVersion += 1
                target = (pk(Int32(rng.int(10..<16)), nextVersion), rng.pick(identities))
            }
            lineage.record(fileEvent(process, parent: parent, identity(of: process), execTarget: target))

            let own: Values
            if let known = model[process] {
                own = known
            } else {
                let up = model[parent] ?? (nil, nil)
                if model[parent] == nil { model[parent] = up }
                own = values(identity(of: process), up.inherit)
                model[process] = own
            }
            if let target, model[target.0] == nil { model[target.0] = values(target.1, own.inherit) }
            for key in [process, parent] + (target.map { [$0.0] } ?? []) { remember(key) }

            for key in seen {
                #expect(
                    lineage.launchedBy(key) == model[key]?.launchedBy,
                    "round \(round) step \(step) seed \(seedText) key \(key)")
            }
        }
    }
}

// MARK: - Concurrency

@Test func concurrentRecordsFromManyTasksStayConsistent() async {
    let rig = LineageRig()
    rig.live(50, ppid: 1, started: lineageStart - 10, as: tool)
    let lineage = rig.lineage()
    await withTaskGroup(of: Void.self) { group in
        for worker in 0..<8 {
            group.addTask {
                for i in 0..<100 {
                    let pid = Int32(1000 + worker * 100 + i)
                    lineage.record(fileEvent(pk(pid), parent: pk(50), shell, execTarget: (pk(pid, 2), bash)))
                }
            }
        }
    }
    for worker in 0..<8 {
        for i in 0..<100 {
            let pid = Int32(1000 + worker * 100 + i)
            #expect(lineage.launchedBy(pk(pid)) == tool)
            #expect(lineage.launchedBy(pk(pid, 2)) == tool)
        }
    }
}

// MARK: - LiveProcess

@Test func lookUpOfThisProcessReportsItsParentStartAndPath() {
    let before = Date()
    let live = LiveProcess.lookUp(pid: getpid())
    #expect(live?.ppid == getppid())
    #expect(live?.uid == geteuid())
    #expect(live.map { $0.started <= before } == true, "started \(String(describing: live?.started)) vs \(before)")
    #expect(live.map { $0.started > before - 86_400 } == true, "a wrong epoch would be decades off")
    #expect(live?.path.hasPrefix("/") == true)
}

@Test func lookUpOfAChildMatchesItsLaunch() throws {
    let before = Date()
    let child = Process()
    child.executableURL = URL(fileURLWithPath: "/bin/sleep")
    child.arguments = ["60"]
    try child.run()
    defer {
        child.terminate()
        child.waitUntilExit()
    }
    let after = Date()
    let live = LiveProcess.lookUp(pid: child.processIdentifier)
    #expect(live?.ppid == getpid())
    #expect(live?.path.hasSuffix("/sleep") == true, "\(String(describing: live?.path))")
    #expect(live.map { $0.started >= before - 5 && $0.started <= after + 5 } == true)
}

@Test func lookUpOfAPidThatIsNotRunningIsNil() {
    #expect(LiveProcess.lookUp(pid: Int32.max) == nil)
}

@Test func lookUpOfAnExitedChildIsNil() throws {
    let child = Process()
    child.executableURL = URL(fileURLWithPath: "/usr/bin/true")
    try child.run()
    child.waitUntilExit()
    #expect(LiveProcess.lookUp(pid: child.processIdentifier) == nil)
}
