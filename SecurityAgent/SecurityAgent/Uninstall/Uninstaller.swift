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
    private(set) var needsRestart = false
    /// The daemon's state directory, when it is still there after step 4.
    private(set) var leftoverData: String?

    @ObservationIgnored private let client: DaemonClient
    @ObservationIgnored private let ids: AgentIdentifiers
    @ObservationIgnored private let steps: InstallSteps
    @ObservationIgnored private let log: Logger
    /// True once the daemon accepted `uninstall` in this run, so its deletion is armed.
    @ObservationIgnored private var isArmed = false
    @ObservationIgnored private var isClosed = false
    @ObservationIgnored private var deactivation: OSSystemExtensionRequest?
    @ObservationIgnored private var deactivationResult: CheckedContinuation<Void, any Error>?

    init(client: DaemonClient, ids: AgentIdentifiers, steps: InstallSteps) {
        self.client = client
        self.ids = ids
        self.steps = steps
        log = Logger(subsystem: ids.prefix, category: "app")
    }

    var isDone: Bool { completed == Step.allCases.count }

    func state(of step: Step) -> StepState {
        let index = step.rawValue
        if index < completed { return StepState(isOK: true, detail: "Removed") }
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
                try await perform(step)
                completed += 1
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

    private func perform(_ step: Step) async throws {
        switch step {
        case .data:
            // Mid-replacement the daemon looks uninstalled, and is then registered again with its data.
            while steps.isReplacingDaemon { try await Task.sleep(for: .milliseconds(100)) }
            let status = SMAppService.daemon(plistName: "\(ids.daemon).plist").status
            if status == .notRegistered || status == .notFound { return }
            try await client.uninstall()
            isArmed = true
        case .filter:
            let manager = NEFilterManager.shared()
            try await manager.loadFromPreferences()
            if manager.providerConfiguration != nil {
                try await manager.removeFromPreferences()
            }
        case .systemExtension:
            try await deactivateExtension()
        case .daemon:
            let service = SMAppService.daemon(plistName: "\(ids.daemon).plist")
            if service.status != .notRegistered, service.status != .notFound {
                try await service.unregister()
            }
            UserDefaults.standard.removeObject(forKey: InstallSteps.replacingDaemonKey)
            // The same path as the daemon's main.swift. Root 0700, but its existence is visible to the app.
            let stateDirectory = "/Library/Application Support/\(ids.prefix)"
            leftoverData = FileManager.default.fileExists(atPath: stateDirectory) ? stateDirectory : nil
        case .launchAtLogin:
            let service = SMAppService.mainApp
            if service.status == .enabled || service.status == .requiresApproval {
                try await service.unregister()
            }
        }
    }

    private func deactivateExtension() async throws {
        try await withCheckedThrowingContinuation { continuation in
            let request = OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: ids.filter, queue: .main)
            request.delegate = self
            deactivation = request
            deactivationResult = continuation
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    private func finishDeactivation(_ result: Result<Void, any Error>) {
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
        if result == .willCompleteAfterReboot { needsRestart = true }
        finishDeactivation(.success(()))
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) {
        guard request === deactivation else { return }
        if (error as? OSSystemExtensionError)?.code == .extensionNotFound {
            finishDeactivation(.success(()))
        } else {
            finishDeactivation(.failure(error))
        }
    }
}
