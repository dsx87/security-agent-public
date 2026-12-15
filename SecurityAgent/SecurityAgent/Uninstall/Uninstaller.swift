import AgentIPC
import NetworkExtension
import Observation
import os
import ServiceManagement
import SystemExtensions

/// Removes the daemon's data, the filter configuration, the extension, the daemon and launch at login, in that
/// order. A failed step stops the run; `run()` resumes from it. One instance per presentation of the sheet.
@MainActor @Observable
final class Uninstaller: NSObject, Identifiable {
    enum Step: Int, CaseIterable {
        case data, filter, systemExtension, daemon, launchAtLogin

        var title: String {
            switch self {
            case .data: "Policies, history and change log"
            case .filter: "Filter configuration"
            case .systemExtension: "Network extension"
            case .daemon: "Daemon"
            case .launchAtLogin: "Launch at login"
            }
        }
    }

    /// Steps before this index are done.
    private(set) var completed = 0
    private(set) var isRunning = false
    private(set) var failure: String?
    private(set) var notes: [Step: String] = [:]
    /// Set when the admin prompt for step 1 was cancelled: nothing changed, and the sheet closes.
    private(set) var isAbandoned = false
    /// The daemon's state directory, when it is still there after step 4.
    private(set) var leftoverData: String?

    @ObservationIgnored private let client: DaemonClient
    @ObservationIgnored private let ids: AgentIdentifiers
    @ObservationIgnored private let log: Logger
    /// True once the daemon accepted `uninstall` in this run, so its deletion is armed.
    @ObservationIgnored private var isArmed = false
    @ObservationIgnored private var isClosed = false
    @ObservationIgnored private var deactivation: OSSystemExtensionRequest?
    @ObservationIgnored private var deactivationResult: CheckedContinuation<String?, any Error>?

    init(client: DaemonClient, ids: AgentIdentifiers) {
        self.client = client
        self.ids = ids
        log = Logger(subsystem: ids.prefix, category: "app")
    }

    var isDone: Bool { completed == Step.allCases.count }

    func state(of step: Step) -> StepState {
        let index = step.rawValue
        if index < completed { return StepState(isOK: true, detail: notes[step] ?? "Removed") }
        guard index == completed else { return StepState(isOK: false, detail: "Waiting") }
        if isRunning { return StepState(isOK: false, detail: "Removing…") }
        return StepState(isOK: false, detail: failure ?? "Waiting")
    }

    func run() async {
        guard !isRunning, !isClosed else { return }
        isRunning = true
        failure = nil
        defer { isRunning = false }
        defer { if isClosed { Task { await disarm() } } }
        while !isClosed, let step = Step(rawValue: completed) {
            do {
                if let note = try await perform(step) { notes[step] = note }
                completed += 1
            } catch let error as XPCError where step == .data && error.code == .notAuthorized {
                isAbandoned = true
                return
            } catch {
                let message = (error as? XPCError)?.message ?? error.localizedDescription
                log.error("uninstall step \(String(describing: step), privacy: .public) failed: \(message, privacy: .public)")
                failure = message
                return
            }
        }
    }

    /// Called once when the sheet closes. A run in progress stops after its current step and disarms then.
    func close() async {
        isClosed = true
        if !isRunning { await disarm() }
    }

    /// Cancels an armed deletion while the daemon is still registered, so the data stays.
    private func disarm() async {
        guard isArmed, completed <= Step.daemon.rawValue else { return }
        isArmed = false
        do throws(XPCError) {
            try await client.cancelUninstall()
        } catch {
            log.error("cancelUninstall failed: \(error.message, privacy: .public)")
        }
    }

    /// Returns a note for the step's row, or nil for the default.
    private func perform(_ step: Step) async throws -> String? {
        switch step {
        case .data:
            let status = SMAppService.daemon(plistName: "\(ids.daemon).plist").status
            if status == .notRegistered || status == .notFound { return "Skipped: the daemon is not installed" }
            try await client.uninstall()
            isArmed = true
            return "Deleted when the daemon stops"
        case .filter:
            let manager = NEFilterManager.shared()
            try await manager.loadFromPreferences()
            if manager.providerConfiguration != nil {
                try await manager.removeFromPreferences()
            }
            return nil
        case .systemExtension:
            return try await deactivateExtension()
        case .daemon:
            let service = SMAppService.daemon(plistName: "\(ids.daemon).plist")
            if service.status != .notRegistered, service.status != .notFound {
                try await service.unregister()
            }
            // The same path as the daemon's main.swift. Root 0700, but its existence is visible to the app.
            let stateDirectory = "/Library/Application Support/\(ids.prefix)"
            leftoverData = FileManager.default.fileExists(atPath: stateDirectory) ? stateDirectory : nil
            return nil
        case .launchAtLogin:
            let service = SMAppService.mainApp
            if service.status == .enabled || service.status == .requiresApproval {
                try await service.unregister()
                return nil
            }
            return "Was off"
        }
    }

    private func deactivateExtension() async throws -> String? {
        try await withCheckedThrowingContinuation { continuation in
            let request = OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: ids.filter, queue: .main)
            request.delegate = self
            deactivation = request
            deactivationResult = continuation
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    private func finishDeactivation(_ result: Result<String?, any Error>) {
        deactivation = nil
        deactivationResult?.resume(with: result)
        deactivationResult = nil
    }
}

extension Uninstaller: @preconcurrency OSSystemExtensionRequestDelegate {
    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .cancel
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        guard request === deactivation else { return }
        finishDeactivation(.success(result == .willCompleteAfterReboot ? "Removed after the Mac restarts" : nil))
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) {
        guard request === deactivation else { return }
        if (error as? OSSystemExtensionError)?.code == .extensionNotFound {
            finishDeactivation(.success("Was not installed"))
        } else {
            finishDeactivation(.failure(error))
        }
    }
}
