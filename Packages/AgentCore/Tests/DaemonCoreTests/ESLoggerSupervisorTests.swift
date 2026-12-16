import Foundation
import AgentIPC
import DaemonCore
import Synchronization
import Testing

// Expected values come from the M3A plan ("Missing Full Disk Access is recognized", "Source and supervision",
// "Status and monitoring gaps", "Full Disk Access audit entries"), not from the supervisor.

private let notPermitted =
    "Failed to create ES client: Not permitted to create an ES Client, responsible process needs TCC Full Disk Access authorization (ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED)"

private final class MonotonicClock: Sendable {
    private let seconds = Mutex<TimeInterval>(1_000)
    var now: TimeInterval { seconds.withLock { $0 } }
    func advance(by delta: TimeInterval) { seconds.withLock { $0 += delta } }
}

private struct Rig {
    let clock = MonotonicClock()
    var supervisor: ESLoggerSupervisor

    init() {
        let clock = clock
        supervisor = ESLoggerSupervisor(now: { clock.now })
    }

    var status: ActivityStatus { supervisor.status }

    /// `start()` and `launched()`.
    mutating func startAndLaunch() {
        _ = supervisor.start()
        _ = supervisor.launched()
    }

    /// An exit, then ten seconds, then the relaunch the supervisor asks for.
    @discardableResult
    mutating func exit(stderr: String, thenRelaunch: Bool = true) -> ESLoggerSupervisor.Step {
        let step = supervisor.exited(status: 1, stderrTail: stderr)
        if thenRelaunch {
            clock.advance(by: 10)
            #expect(supervisor.tick().action == .launch)
            _ = supervisor.launched()
        }
        return step
    }

    mutating func line(_ lines: Int = 1, failed: Int = 0) -> ESLoggerSupervisor.Step {
        supervisor.observe(lines: lines, failed: failed)
    }
}

private func isLaunch(_ action: ESLoggerSupervisor.Action) -> Bool { action == .launch }

// MARK: - Relaunch

@Test func startAsksForALaunchAndReportsStartingWithNoCounters() {
    var rig = Rig()
    #expect(rig.supervisor.start() == ESLoggerSupervisor.Step(action: .launch))
    #expect(rig.status == ActivityStatus(state: .starting, detail: nil, restarts: 0, decodeFailures: 0))
}

@Test func startTwiceLaunchesOnce() {
    var rig = Rig()
    _ = rig.supervisor.start()
    #expect(rig.supervisor.start().action == .wait)
}

@Test func relaunchAfterTenSeconds() {
    var rig = Rig()
    rig.startAndLaunch()
    rig.clock.advance(by: 3)
    let exit = rig.supervisor.exited(status: 1, stderrTail: "")
    #expect(exit.action == .launchAfter(10))
    #expect(exit.fullDiskAccess == nil)
    rig.clock.advance(by: 9.5)
    #expect(!isLaunch(rig.supervisor.tick().action), "9.5 s after the exit")
    rig.clock.advance(by: 0.5)
    #expect(rig.supervisor.tick().action == .launch, "10 s after the exit")
}

@Test func relaunchDelayIsMeasuredFromTheExitNotFromTheLaunch() {
    var rig = Rig()
    rig.startAndLaunch()
    rig.clock.advance(by: 600)
    _ = rig.supervisor.exited(status: 0, stderrTail: "")
    rig.clock.advance(by: 9.9)
    #expect(!isLaunch(rig.supervisor.tick().action))
    rig.clock.advance(by: 0.1)
    #expect(rig.supervisor.tick().action == .launch)
}

@Test func tickBeforeTheDelayNamesTheRemainingWait() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.supervisor.exited(status: 1, stderrTail: "")
    rig.clock.advance(by: 6)
    #expect(rig.supervisor.tick().action == .launchAfter(4))
}

@Test func tickWithoutAPendingRelaunchWaits() {
    var rig = Rig()
    #expect(rig.supervisor.tick().action == .wait, "before start")
    rig.startAndLaunch()
    rig.clock.advance(by: 100)
    #expect(rig.supervisor.tick().action == .wait, "while the child runs")
}

@Test func theRelaunchIsAskedForOnceUntilTheNextExit() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.supervisor.exited(status: 1, stderrTail: "")
    rig.clock.advance(by: 10)
    #expect(rig.supervisor.tick().action == .launch)
    #expect(rig.supervisor.tick().action == .wait, "a second tick before `launched` must not launch again")
    _ = rig.supervisor.launched()
    rig.clock.advance(by: 100)
    #expect(rig.supervisor.tick().action == .wait)
}

@Test func launchFailureRelaunches() {
    var rig = Rig()
    _ = rig.supervisor.start()
    let failed = rig.supervisor.launchFailed()
    #expect(failed.action == .launchAfter(10))
    #expect(failed.fullDiskAccess == nil)
    #expect(rig.status.state == .starting)
    #expect(rig.status.detail != nil, "the failure is reported")
    rig.clock.advance(by: 9.9)
    #expect(!isLaunch(rig.supervisor.tick().action))
    rig.clock.advance(by: 0.1)
    #expect(rig.supervisor.tick().action == .launch)
}

@Test func repeatedLaunchFailuresKeepRelaunchingEveryTenSeconds() {
    var rig = Rig()
    _ = rig.supervisor.start()
    for _ in 0..<5 {
        #expect(rig.supervisor.launchFailed().action == .launchAfter(10))
        rig.clock.advance(by: 10)
        #expect(rig.supervisor.tick().action == .launch)
    }
    #expect(rig.status.state == .starting)
}

@Test func launchFailureNeverReportsFullDiskAccess() {
    var rig = Rig()
    _ = rig.supervisor.start()
    #expect(rig.supervisor.launchFailed().fullDiskAccess == nil)
    rig.exit(stderr: notPermitted, thenRelaunch: false)
    rig.clock.advance(by: 10)
    _ = rig.supervisor.tick()
    #expect(rig.supervisor.launchFailed().fullDiskAccess == nil, "no entry for a failed retry")
}

// MARK: - Full Disk Access

@Test func noFullDiskAccessIsNotARestart() {
    var rig = Rig()
    rig.startAndLaunch()
    let step = rig.supervisor.exited(status: 1, stderrTail: notPermitted + "\n")
    #expect(step.action == .launchAfter(10), "still retries, so a grant is noticed")
    #expect(step.fullDiskAccess == false)
    #expect(rig.status.state == .noFullDiskAccess)
    #expect(rig.status.restarts == 0)
    #expect(rig.status.detail?.contains("ERR_NOT_PERMITTED") == true, "the last exit is the detail")
}

@Test func retryLaunchStaysNoFullDiskAccess() {
    var rig = Rig()
    rig.startAndLaunch()
    rig.exit(stderr: notPermitted)
    #expect(rig.status.state == .noFullDiskAccess, "launched, no line yet")
    let again = rig.supervisor.exited(status: 1, stderrTail: notPermitted)
    #expect(again.fullDiskAccess == nil, "only the entry reports `false`")
    #expect(again.action == .launchAfter(10))
    #expect(rig.status.state == .noFullDiskAccess)
    #expect(rig.status.restarts == 0)
}

@Test func manyNotPermittedRetriesNeitherCountNorReportAgain() {
    var rig = Rig()
    rig.startAndLaunch()
    var reports: [Bool?] = []
    for _ in 0..<20 {
        reports.append(rig.exit(stderr: notPermitted).fullDiskAccess)
    }
    #expect(reports == [false] + Array(repeating: nil, count: 19))
    #expect(rig.status.restarts == 0)
    #expect(rig.status.state == .noFullDiskAccess)
}

@Test func theMarkerCountsAnywhereInTheStderrTail() {
    var rig = Rig()
    rig.startAndLaunch()
    let step = rig.supervisor.exited(
        status: 1, stderrTail: "warning: something\n\(notPermitted)\ntrailing note\n")
    #expect(step.fullDiskAccess == false)
    #expect(rig.status.state == .noFullDiskAccess)
}

@Test func anExitWithoutTheMarkerIsARestart() {
    var rig = Rig()
    rig.startAndLaunch()
    for stderr in ["", "eslogger: bad argument", "not permitted", "err_not_permitted", "ERR_NOT_PERMIT"] {
        let before = rig.status.restarts
        let step = rig.exit(stderr: stderr)
        #expect(step.fullDiskAccess == nil, "\(stderr.debugDescription)")
        #expect(rig.status.state == .starting, "\(stderr.debugDescription)")
        #expect(rig.status.restarts == before + 1, "\(stderr.debugDescription)")
    }
}

@Test func firstLineAfterNoFullDiskAccessIsRunningAndRestoresAccess() {
    var rig = Rig()
    rig.startAndLaunch()
    rig.exit(stderr: notPermitted)
    let step = rig.line()
    #expect(step.fullDiskAccess == true)
    #expect(rig.status.state == .running)
    #expect(rig.status.restarts == 0)
}

@Test func aNonFullDiskAccessExitFromNoFullDiskAccessIsStartingAndCounted() {
    var rig = Rig()
    rig.startAndLaunch()
    rig.exit(stderr: notPermitted)
    let step = rig.exit(stderr: "segfault")
    #expect(step.fullDiskAccess == nil)
    #expect(rig.status.state == .starting)
    #expect(rig.status.restarts == 1)
}

@Test func revokedWhileRunningEntersNoFullDiskAccessWithoutARestart() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line()
    #expect(rig.status.state == .running)
    let step = rig.supervisor.exited(status: 1, stderrTail: notPermitted)
    #expect(step.fullDiskAccess == false)
    #expect(rig.status.state == .noFullDiskAccess)
    #expect(rig.status.restarts == 0)
}

@Test func failedRetryNeverReportsGranted() {
    var rig = Rig()
    rig.startAndLaunch()
    var reports: [Bool?] = [rig.supervisor.exited(status: 1, stderrTail: notPermitted).fullDiskAccess]
    for _ in 0..<3 {
        rig.clock.advance(by: 10)
        _ = rig.supervisor.tick()
        _ = rig.supervisor.launched()
        reports.append(rig.supervisor.exited(status: 1, stderrTail: notPermitted).fullDiskAccess)
    }
    #expect(reports == [false, nil, nil, nil])
}

@Test func aRetryThatRunsButProducesNoLineDoesNotReportGranted() {
    var rig = Rig()
    rig.startAndLaunch()
    rig.exit(stderr: notPermitted)
    // Launched, then killed before any line: no evidence of access.
    let step = rig.supervisor.exited(status: 9, stderrTail: "")
    #expect(step.fullDiskAccess == nil)
    #expect(rig.status.state == .starting)
}

@Test func grantedReportedOnFirstRunningAfterStart() {
    var rig = Rig()
    rig.startAndLaunch()
    #expect(rig.line().fullDiskAccess == true, "a grant made while the daemon was down")
    #expect(rig.status.state == .running)
}

@Test func grantedIsReportedOncePerLaunch() {
    var rig = Rig()
    rig.startAndLaunch()
    #expect(rig.line().fullDiskAccess == true)
    #expect(rig.line().fullDiskAccess == nil)
    #expect(rig.line(50).fullDiskAccess == nil)
    rig.exit(stderr: "crash")
    #expect(rig.line().fullDiskAccess == true, "each launch's first line")
    #expect(rig.line().fullDiskAccess == nil)
}

@Test func grantedOnFirstLineEvenIfDegraded() {
    var rig = Rig()
    rig.startAndLaunch()
    let step = rig.line(100, failed: 100)
    #expect(rig.status.state == .degraded)
    #expect(step.fullDiskAccess == true)
    #expect(rig.line(10, failed: 10).fullDiskAccess == nil)
}

@Test func anEmptyBatchIsNotAFirstLine() {
    var rig = Rig()
    rig.startAndLaunch()
    let empty = rig.line(0)
    #expect(empty == ESLoggerSupervisor.Step(action: .wait))
    #expect(rig.status.state == .starting)
    #expect(rig.line().fullDiskAccess == true)
}

@Test func crashOrStopReportsNothing() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line()
    #expect(rig.supervisor.exited(status: 139, stderrTail: "").fullDiskAccess == nil)
    rig.clock.advance(by: 10)
    _ = rig.supervisor.tick()
    _ = rig.supervisor.launched()
    rig.supervisor.stop()
    #expect(rig.supervisor.exited(status: 15, stderrTail: "").fullDiskAccess == nil, "the child ends because of the stop")
    #expect(rig.supervisor.exited(status: 15, stderrTail: notPermitted).fullDiskAccess == nil)
    #expect(rig.supervisor.observe(lines: 5, failed: 0).fullDiskAccess == nil)
}

@Test func linesBeforeALaunchOrAfterAnExitChangeNothing() {
    var rig = Rig()
    _ = rig.supervisor.start()
    #expect(rig.line(10, failed: 3) == ESLoggerSupervisor.Step(action: .wait), "no child yet")
    #expect(rig.status == ActivityStatus(state: .starting, detail: nil, restarts: 0, decodeFailures: 0))
    _ = rig.supervisor.launched()
    _ = rig.line()
    _ = rig.supervisor.exited(status: 1, stderrTail: "")
    let before = rig.status
    #expect(rig.line(10, failed: 3) == ESLoggerSupervisor.Step(action: .wait), "a late batch from a dead child")
    #expect(rig.status == before)
}

// MARK: - Running, starting, degraded

@Test func runningOnFirstLine() {
    var rig = Rig()
    rig.startAndLaunch()
    #expect(rig.status.state == .starting, "launched is not running")
    _ = rig.line()
    #expect(rig.status.state == .running)
    #expect(rig.status.restarts == 0)
}

@Test func startingUntilFirstLine() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line()
    _ = rig.supervisor.exited(status: 1, stderrTail: "boom")
    #expect(rig.status.state == .starting)
    rig.clock.advance(by: 10)
    _ = rig.supervisor.tick()
    _ = rig.supervisor.launched()
    #expect(rig.status.state == .starting, "a relaunch is not running until a line arrives")
    _ = rig.line()
    #expect(rig.status.state == .running)
    #expect(rig.status.restarts == 1)
}

@Test func startingAfterALaunchFailureUntilTheFirstLine() {
    var rig = Rig()
    _ = rig.supervisor.start()
    _ = rig.supervisor.launchFailed()
    rig.clock.advance(by: 10)
    _ = rig.supervisor.tick()
    _ = rig.supervisor.launched()
    #expect(rig.status.state == .starting)
    #expect(rig.line().fullDiskAccess == true)
    #expect(rig.status.state == .running)
}

@Test func degradedAboveFivePercentSinceLaunch() {
    // (lines, failed, expected degraded): at least 100 lines and failed * 20 > lines.
    let cases: [(Int, Int, Bool)] = [
        (100, 5, false), (100, 6, true), (119, 5, false), (119, 6, true), (120, 6, false), (121, 7, true),
        (99, 99, false), (100, 100, true), (1_000, 50, false), (1_000, 51, true), (100, 0, false), (101, 6, true),
    ]
    for (lines, failed, degraded) in cases {
        var rig = Rig()
        rig.startAndLaunch()
        _ = rig.line(lines, failed: failed)
        #expect(
            rig.status.state == (degraded ? .degraded : .running), "\(lines) lines, \(failed) failed")
    }
}

@Test func degradedAccumulatesAcrossBatchesOfTheSameLaunch() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line(60, failed: 6)
    #expect(rig.status.state == .running, "below 100 lines")
    _ = rig.line(40, failed: 0)
    #expect(rig.status.state == .degraded, "100 lines, 6 failed")
    _ = rig.line(20, failed: 0)
    #expect(rig.status.state == .running, "120 lines, 6 failed is exactly 5 %")
}

@Test func degradedRecoversWhenTheRatioFalls() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line(100, failed: 10)
    #expect(rig.status.state == .degraded)
    _ = rig.line(400, failed: 0)
    #expect(rig.status.state == .running)
}

@Test func degradedResetsPerLaunch() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line(60, failed: 6)
    rig.exit(stderr: "crash")
    _ = rig.line(40, failed: 0)
    #expect(rig.status.state == .running, "40 clean lines in the new launch; carried over it would be 100 lines, 6 failed")
    rig.exit(stderr: "crash")
    _ = rig.line(100, failed: 0)
    rig.exit(stderr: "crash")
    _ = rig.line(100, failed: 6)
    #expect(rig.status.state == .degraded, "clean lines of an earlier launch must not dilute this one")
}

@Test func degradedLaunchIsRunningAgainWhenTheNextLaunchStartsClean() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line(200, failed: 200)
    #expect(rig.status.state == .degraded)
    rig.exit(stderr: "crash")
    #expect(rig.status.state == .starting)
    _ = rig.line(1)
    #expect(rig.status.state == .running)
}

@Test func overlongLinesAreDecodeFailures() {
    var rig = Rig()
    rig.startAndLaunch()
    // The adapter reports an overlong line as a line and as failed; `lines` includes `failed`.
    _ = rig.line(1, failed: 1)
    #expect(rig.status.decodeFailures == 1)
    #expect(rig.status.state == .running, "one line is far below the 100-line floor")
    _ = rig.line(98, failed: 98)
    #expect(rig.status.state == .running, "99 lines in total, still below the floor; adding failed to lines would reach 198")
    #expect(rig.status.decodeFailures == 99)
    _ = rig.line(1, failed: 1)
    #expect(rig.status.state == .degraded, "100 lines, all failed")
    #expect(rig.status.decodeFailures == 100)
}

@Test func decodeFailuresAccumulateAcrossLaunches() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line(10, failed: 2)
    rig.exit(stderr: "crash")
    _ = rig.line(10, failed: 3)
    rig.exit(stderr: notPermitted)
    _ = rig.line(5, failed: 0)
    #expect(rig.status.decodeFailures == 5, "counted since the daemon started, not per launch")
}

@Test func cleanLinesDoNotChangeDecodeFailures() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line(500)
    #expect(rig.status.decodeFailures == 0)
}

@Test func countersSaturateInsteadOfTrapping() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line(Int.max, failed: Int.max)
    _ = rig.line(Int.max, failed: Int.max)
    _ = rig.line(Int.max, failed: Int.max)
    _ = rig.line(Int.max, failed: Int.max)
    #expect(rig.status.decodeFailures > UInt64(Int.max))
    #expect(rig.status.state == .degraded)
}

// MARK: - Stop

@Test func stopPreventsRelaunch() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.supervisor.exited(status: 1, stderrTail: "")
    rig.supervisor.stop()
    rig.clock.advance(by: 60)
    #expect(rig.supervisor.tick().action == .wait, "a pending relaunch is cancelled")
}

@Test func stopWhileRunningThenExitDoesNotRelaunch() {
    var rig = Rig()
    rig.startAndLaunch()
    _ = rig.line()
    rig.supervisor.stop()
    let before = rig.status
    let exit = rig.supervisor.exited(status: 15, stderrTail: "")
    #expect(exit == ESLoggerSupervisor.Step(action: .wait))
    rig.clock.advance(by: 60)
    #expect(rig.supervisor.tick().action == .wait)
    #expect(rig.status == before, "the stop's own exit is not a restart")
}

@Test func stopThenLaunchFailureOrStartDoesNothing() {
    var rig = Rig()
    rig.supervisor.stop()
    #expect(rig.supervisor.start().action == .wait)
    #expect(rig.supervisor.launchFailed().action == .wait)
    rig.clock.advance(by: 60)
    #expect(rig.supervisor.tick().action == .wait)
    #expect(rig.status == ActivityStatus(state: .starting, detail: nil, restarts: 0, decodeFailures: 0))
}

@Test func stopThenNotPermittedExitRecordsNothing() {
    var rig = Rig()
    rig.startAndLaunch()
    rig.supervisor.stop()
    let step = rig.supervisor.exited(status: 1, stderrTail: notPermitted)
    #expect(step == ESLoggerSupervisor.Step(action: .wait))
    #expect(rig.status.state != .noFullDiskAccess)
}

@Test func stopTwiceIsHarmless() {
    var rig = Rig()
    rig.startAndLaunch()
    rig.supervisor.stop()
    rig.supervisor.stop()
    #expect(rig.supervisor.tick().action == .wait)
}

@Test func linesAfterStopChangeNothing() {
    var rig = Rig()
    rig.startAndLaunch()
    rig.supervisor.stop()
    #expect(rig.line(500, failed: 500) == ESLoggerSupervisor.Step(action: .wait))
    #expect(rig.status.decodeFailures == 0)
    #expect(rig.status.state == .starting)
}

// MARK: - Sequences

private enum Op {
    case lines(Int, failed: Int)
    case exit(permitted: Bool)
    case tick(after: TimeInterval)
    case stop
}

/// Written from the plan's rules: what the status and the Full Disk Access call must be after each input.
private struct Model {
    var state = ActivityStatus.State.starting
    var restarts: UInt64 = 0
    var decodeFailures: UInt64 = 0
    var lines: UInt64 = 0
    var failed: UInt64 = 0
    var childAlive = false
    var relaunchAt: TimeInterval?
    var stopped = false

    mutating func launched() {
        guard !stopped else { return }
        childAlive = true
        lines = 0
        failed = 0
    }

    mutating func lines(_ batch: Int, failed batchFailed: Int) -> Bool? {
        guard childAlive, !stopped, batch > 0 else { return nil }
        let first = lines == 0
        lines += UInt64(batch)
        failed += UInt64(batchFailed)
        decodeFailures += UInt64(batchFailed)
        state = lines >= 100 && failed * 20 > lines ? .degraded : .running
        return first ? true : nil
    }

    mutating func exit(permitted: Bool, at time: TimeInterval) -> Bool? {
        childAlive = false
        guard !stopped else { return nil }
        relaunchAt = time + 10
        if permitted {
            defer { state = .noFullDiskAccess }
            return state == .noFullDiskAccess ? nil : false
        }
        restarts += 1
        state = .starting
        return nil
    }

    /// Whether the tick asks for a launch now.
    mutating func tick(at time: TimeInterval) -> Bool {
        guard !stopped, let due = relaunchAt, time >= due else { return false }
        relaunchAt = nil
        return true
    }

    mutating func stop() {
        stopped = true
        relaunchAt = nil
    }
}

@Test(arguments: [UInt64(31), 32, 33, 34, 35, 36])
func randomSequencesMatchTheModel(seed: UInt64) {
    var generator = SeededGenerator(seed: seed)
    var rig = Rig()
    var model = Model()
    _ = rig.supervisor.start()
    _ = rig.supervisor.launched()
    model.launched()
    var trace: [String] = []
    for step in 0..<300 {
        let operation: Op
        if model.stopped {
            operation = generator.pick([.lines(5, failed: 5), .exit(permitted: false), .tick(after: 20)])
        } else if model.childAlive {
            switch generator.int(0..<10) {
            case 0..<6:
                let batch = generator.pick([0, 1, 5, 30, 99, 100, 250])
                operation = .lines(batch, failed: batch == 0 ? 0 : generator.int(0..<(batch + 1)) / generator.pick([1, 4, 20, 100]))
            case 6..<9: operation = .exit(permitted: generator.int(0..<2) == 0)
            default: operation = generator.int(0..<8) == 0 ? .stop : .tick(after: 3)
            }
        } else {
            operation = generator.int(0..<30) == 0 ? .stop : .tick(after: generator.pick([0, 4.5, 9.5, 10, 12]))
        }
        trace.append("\(operation)")
        var wantReport: Bool?
        var wantAction: ESLoggerSupervisor.Action?
        let got: ESLoggerSupervisor.Step
        switch operation {
        case .lines(let batch, let failed):
            wantReport = model.lines(batch, failed: failed)
            got = rig.supervisor.observe(lines: batch, failed: failed)
            wantAction = .wait
        case .exit(let permitted):
            wantReport = model.exit(permitted: permitted, at: rig.clock.now)
            got = rig.supervisor.exited(status: 1, stderrTail: permitted ? notPermitted : "crash")
            wantAction = model.stopped ? .wait : .launchAfter(10)
        case .tick(let delay):
            rig.clock.advance(by: delay)
            let launch = model.tick(at: rig.clock.now)
            got = rig.supervisor.tick()
            if launch {
                wantAction = .launch
                _ = rig.supervisor.launched()
                model.launched()
            } else {
                #expect(got.action != .launch, "seed \(seed) step \(step), last ops \(trace.suffix(6)): launched too early")
            }
        case .stop:
            model.stop()
            rig.supervisor.stop()
            continue
        }
        let diagnosis = "seed \(seed) step \(step), last ops \(trace.suffix(6))"
        if let wantAction { #expect(got.action == wantAction, "\(diagnosis)") }
        #expect(got.fullDiskAccess == wantReport, "\(diagnosis)")
        #expect(
            rig.status.state == model.state && rig.status.restarts == model.restarts
                && rig.status.decodeFailures == model.decodeFailures,
            "\(diagnosis): got \(rig.status), want \(model.state) restarts \(model.restarts) failures \(model.decodeFailures)")
    }
}
