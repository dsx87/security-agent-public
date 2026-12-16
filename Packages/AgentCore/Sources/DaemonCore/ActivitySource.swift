import AgentIPC
import Foundation

/// A producer of file activity for `FileActivityPipeline`; `eslogger` now, Endpoint Security later.
public protocol ActivitySource: Sendable {
    func start()
    func stop()
    var status: ActivityStatus { get }
}

/// The `eslogger` child's supervision: when to relaunch, the reported state and counters, and the Full Disk Access
/// changes to record. Pure; its owner confines it to one queue and performs the returned steps.
public struct ESLoggerSupervisor: Sendable {
    public enum Action: Equatable, Sendable {
        case launch
        /// Call `tick` after this many seconds.
        case launchAfter(TimeInterval)
        case wait
    }

    public struct Step: Equatable, Sendable {
        public var action: Action
        /// For `ProtectionEvents.fullDiskAccess(granted:)`; nil records nothing.
        public var fullDiskAccess: Bool?

        public init(action: Action, fullDiskAccess: Bool? = nil) {
            self.action = action
            self.fullDiskAccess = fullDiskAccess
        }
    }

    public static let relaunchDelay: TimeInterval = 10
    /// In `eslogger`'s stderr when the responsible process lacks Full Disk Access.
    public static let notPermittedMarker = "ERR_NOT_PERMITTED"
    private static let degradedMinimumLines: UInt64 = 100
    private static let maxDetailLength = 512

    public private(set) var status = ActivityStatus(state: .starting, detail: nil, restarts: 0, decodeFailures: 0)

    private let now: @Sendable () -> TimeInterval
    private var stopped = false
    private var childRunning = false
    private var started = false
    private var relaunchAt: TimeInterval?
    /// Since the current launch.
    private var lines: UInt64 = 0
    private var failed: UInt64 = 0

    /// `now` must be monotonic.
    public init(now: @escaping @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.now = now
    }

    public mutating func start() -> Step {
        guard !stopped, !started else { return Step(action: .wait) }
        started = true
        return Step(action: .launch)
    }

    /// No relaunch after this; a later exit or line changes nothing and records nothing.
    public mutating func stop() {
        stopped = true
        relaunchAt = nil
    }

    public mutating func launched() -> Step {
        guard !stopped else { return Step(action: .wait) }
        childRunning = true
        lines = 0
        failed = 0
        return Step(action: .wait)
    }

    public mutating func launchFailed() -> Step {
        childRunning = false
        guard !stopped else { return Step(action: .wait) }
        status.restarts = Self.adding(1, to: status.restarts)
        status.state = .starting
        status.detail = "could not launch eslogger"
        return scheduleRelaunch()
    }

    public mutating func exited(status code: Int32, stderrTail: String) -> Step {
        childRunning = false
        guard !stopped else { return Step(action: .wait) }
        let lastLine = stderrTail.split(whereSeparator: \.isNewline).last.map {
            String($0.trimmingCharacters(in: .whitespaces).prefix(Self.maxDetailLength))
        }
        status.detail = "eslogger exited with status \(code)" + (lastLine.map { ": " + $0 } ?? "")
        var step = scheduleRelaunch()
        if stderrTail.contains(Self.notPermittedMarker) {
            if status.state != .noFullDiskAccess { step.fullDiskAccess = false }
            status.state = .noFullDiskAccess
        } else {
            status.restarts = Self.adding(1, to: status.restarts)
            status.state = .starting
        }
        return step
    }

    /// `lines` counts every line of the batch, including the `failed` ones; overlong lines count in both.
    public mutating func observe(lines batchLines: Int, failed batchFailed: Int) -> Step {
        guard childRunning, !stopped, batchLines > 0 else { return Step(action: .wait) }
        let firstLine = lines == 0
        lines = Self.adding(UInt64(batchLines), to: lines)
        failed = Self.adding(UInt64(max(0, batchFailed)), to: failed)
        status.decodeFailures = Self.adding(UInt64(max(0, batchFailed)), to: status.decodeFailures)
        // More than 5 % failed: failed * 20 > lines, without overflow.
        status.state = lines >= Self.degradedMinimumLines && failed > lines / 20 ? .degraded : .running
        return Step(action: .wait, fullDiskAccess: firstLine ? true : nil)
    }

    public mutating func tick() -> Step {
        guard !stopped, let relaunchAt else { return Step(action: .wait) }
        let remaining = relaunchAt - now()
        guard remaining <= 0 else { return Step(action: .launchAfter(remaining)) }
        self.relaunchAt = nil
        return Step(action: .launch)
    }

    private mutating func scheduleRelaunch() -> Step {
        relaunchAt = now() + Self.relaunchDelay
        return Step(action: .launchAfter(Self.relaunchDelay))
    }

    private static func adding(_ value: UInt64, to total: UInt64) -> UInt64 {
        let (sum, overflow) = total.addingReportingOverflow(value)
        return overflow ? .max : sum
    }
}
