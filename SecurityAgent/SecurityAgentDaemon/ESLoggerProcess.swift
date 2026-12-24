import AgentIPC
import DaemonCore
import Foundation
import os
import Synchronization

/// Runs `/usr/bin/eslogger` as the file activity source and feeds its lines to the pipeline. The supervisor, the line
/// splitter and decoding are confined to `queue`, so `pipeline.handle` sees the stream in order.
final class ESLoggerProcess: ActivitySource, @unchecked Sendable {
    private struct Child {
        var stopped = false
        var process: Process?
    }

    private static let executable = URL(fileURLWithPath: "/usr/bin/eslogger")
    private static let arguments = ["exec", "open", "close", "create", "unlink", "rename"]
    private static let readSize = 64 * 1024
    private static let stderrLimit = 4096
    private static let failureLogInterval: TimeInterval = 60

    private let pipeline: FileActivityPipeline
    private let events: ProtectionEvents
    private let queue: DispatchQueue
    /// Shared with `stop`, which must signal the child from the caller's thread: the daemon exits right after it.
    private let child = Mutex(Child())
    /// A copy of the supervisor's status, so a status request never waits behind decoding on `queue`.
    private let published: Mutex<ActivityStatus>

    private var supervisor = ESLoggerSupervisor()
    private var splitter = LineSplitter()
    private var lastFailureLog: TimeInterval?

    init(ids: AgentIdentifiers, pipeline: FileActivityPipeline, events: ProtectionEvents) {
        self.pipeline = pipeline
        self.events = events
        queue = DispatchQueue(label: ids.prefix + ".activity", qos: .utility)
        published = Mutex(ESLoggerSupervisor().status)
    }

    var status: ActivityStatus { published.withLock { $0 } }

    func start() {
        queue.async { self.perform(self.supervisor.start()) }
    }

    /// Non-blocking: sends SIGTERM to a running child and prevents relaunch.
    func stop() {
        child.withLock { child in
            child.stopped = true
            if let process = child.process, process.isRunning { process.terminate() }
        }
        queue.async { self.supervisor.stop() }
    }

    // MARK: Queue-confined

    private func perform(_ step: ESLoggerSupervisor.Step) {
        let before = published.withLock { $0.state }
        let status = supervisor.status
        published.withLock { $0 = status }
        if status.state != before {
            switch status.state {
            case .running: daemonLog.info("eslogger running")
            case .degraded: daemonLog.info("eslogger degraded: over 5 % of its lines since launch failed to decode")
            case .noFullDiskAccess: daemonLog.info("eslogger lacks Full Disk Access; retrying every 10 s")
            case .starting: break
            }
        }
        if let granted = step.fullDiskAccess { events.fullDiskAccess(granted: granted) }
        switch step.action {
        case .launch:
            launch()
        case .launchAfter(let delay):
            queue.asyncAfter(deadline: .now() + delay) { self.perform(self.supervisor.tick()) }
        case .wait:
            break
        }
    }

    private func launch() {
        let process = Process()
        process.executableURL = Self.executable
        process.arguments = Self.arguments
        process.environment = [:]
        process.standardInput = FileHandle.nullDevice
        let output = Pipe()
        let errors = Pipe()
        process.standardOutput = output
        process.standardError = errors

        // The exit is reported once, after the process ended and stdout and stderr reached EOF, so a fast exit keeps
        // its stderr and no line arrives after it. Not `waitUntilExit`: it can miss the exit and block forever.
        let finished = DispatchGroup()
        let exit = Mutex((status: Int32(0), stderrTail: ""))
        finished.enter()
        process.terminationHandler = { process in
            exit.withLock { $0.status = process.terminationStatus }
            finished.leave()
        }
        let launched: Bool
        do {
            launched = try child.withLock { child in
                guard !child.stopped else { return false }
                try process.run()
                child.process = process
                return true
            }
        } catch {
            finished.leave()
            daemonLog.error("could not launch eslogger")
            daemonLog.debug("eslogger launch failure: \(String(describing: error), privacy: .private)")
            perform(supervisor.launchFailed())
            return
        }
        guard launched else {
            finished.leave()
            return
        }
        splitter = LineSplitter()
        perform(supervisor.launched())

        finished.enter()
        finished.enter()
        let descriptor = output.fileHandleForReading.fileDescriptor
        let reader = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
        reader.setEventHandler {
            if !self.readOutput(descriptor) { reader.cancel() }
        }
        reader.setCancelHandler {
            try? output.fileHandleForReading.close()
            finished.leave()
        }
        reader.activate()
        DispatchQueue.global(qos: .utility).async {
            var tail = Data()
            while let chunk = try? errors.fileHandleForReading.read(upToCount: Self.stderrLimit), !chunk.isEmpty {
                tail.append(chunk)
                if tail.count > Self.stderrLimit { tail = tail.suffix(Self.stderrLimit) }
            }
            try? errors.fileHandleForReading.close()
            exit.withLock { $0.stderrTail = String(decoding: tail, as: UTF8.self) }
            finished.leave()
        }
        finished.notify(queue: queue) {
            let (status, stderrTail) = exit.withLock { $0 }
            self.exited(status: status, stderrTail: stderrTail)
        }
    }

    /// False at EOF or on a read error.
    private func readOutput(_ descriptor: Int32) -> Bool {
        var chunk = Data(count: Self.readSize)
        let count = chunk.withUnsafeMutableBytes { read(descriptor, $0.baseAddress, $0.count) }
        if count < 0 { return errno == EINTR || errno == EAGAIN }
        guard count > 0 else { return false }
        chunk.count = count
        let (lines, overlong) = splitter.append(chunk)
        var decoded: [FileEvent] = []
        var failed = overlong
        for line in lines {
            switch ESLoggerDecoder.decode(line) {
            case .event(let event): decoded.append(event)
            case .ignored: break
            case .failed: failed += 1
            }
        }
        if !decoded.isEmpty { pipeline.handle(decoded, now: Date()) }
        let total = lines.count + overlong
        guard total > 0 else { return true }
        let step = supervisor.observe(lines: total, failed: failed)
        let uptime = ProcessInfo.processInfo.systemUptime
        if failed > 0, lastFailureLog.map({ uptime - $0 >= Self.failureLogInterval }) ?? true {
            lastFailureLog = uptime
            daemonLog.info("""
                eslogger lines failed to decode: \(failed) of \(total) in a batch; \
                \(self.supervisor.status.decodeFailures) since the daemon started
                """)
        }
        perform(step)
        return true
    }

    private func exited(status: Int32, stderrTail: String) {
        child.withLock { $0.process = nil }
        daemonLog.debug("eslogger stderr: \(stderrTail, privacy: .private)")
        let restarts = supervisor.status.restarts
        let step = supervisor.exited(status: status, stderrTail: stderrTail)
        if supervisor.status.restarts != restarts {
            daemonLog.info("""
                eslogger exited with status \(status); relaunching in 10 s, restart \(self.supervisor.status.restarts)
                """)
        }
        perform(step)
    }
}
