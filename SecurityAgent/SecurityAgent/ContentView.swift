import AgentIPC
import NetworkExtension
import Observation
import os
import ServiceManagement
import SwiftUI
import SystemExtensions

struct ContentView: View {
    @State private var setup = SkeletonSetup()

    var body: some View {
        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 12) {
            GridRow {
                Button("Register daemon") { setup.registerDaemon() }
                Text(setup.daemonStatus)
            }
            GridRow {
                Button("Activate extension") { setup.activateExtension() }
                Text(setup.extensionStatus)
            }
            GridRow {
                Button("Enable filter") { setup.enableFilter() }
                Text(setup.filterStatus)
            }
        }
        .padding()
        .frame(minWidth: 480, alignment: .leading)
    }
}

@MainActor @Observable
final class SkeletonSetup: NSObject {
    private(set) var daemonStatus = "Not registered"
    private(set) var extensionStatus = "Not activated"
    private(set) var filterStatus = "Not enabled"

    @ObservationIgnored private let ids = AgentIdentifiers.fromMainBundle()
    @ObservationIgnored private lazy var log = Logger(subsystem: ids?.prefix ?? "SecurityAgent", category: "app")

    private static let missingIdentifiers = "Info.plist lacks SATeamID or SABundlePrefix"

    func registerDaemon() {
        guard let ids else { daemonStatus = Self.missingIdentifiers; return }
        let service = SMAppService.daemon(plistName: "\(ids.daemon).plist")
        do {
            try service.register()
            daemonStatus = "Registered (\(Self.describe(service.status)))"
        } catch {
            log.error("daemon register failed: \(error.localizedDescription, privacy: .public)")
            daemonStatus = "Failed: \(error.localizedDescription) (\(Self.describe(service.status)))"
        }
        if service.status == .requiresApproval {
            SMAppService.openSystemSettingsLoginItems()
        }
    }

    func activateExtension() {
        guard let ids else { extensionStatus = Self.missingIdentifiers; return }
        let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: ids.filter, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
        extensionStatus = "Requested"
    }

    func enableFilter() {
        guard let ids else { filterStatus = Self.missingIdentifiers; return }
        filterStatus = "Saving…"
        Task {
            let manager = NEFilterManager.shared()
            do {
                try await manager.loadFromPreferences()
            } catch {
                filterFailed("load", error)
                return
            }
            let configuration = NEFilterProviderConfiguration()
            configuration.filterSockets = true
            configuration.filterPackets = false
            configuration.filterDataProviderBundleIdentifier = ids.filter
            manager.providerConfiguration = configuration
            manager.isEnabled = true
            do {
                try await manager.saveToPreferences()
                filterStatus = "Enabled"
            } catch {
                filterFailed("save", error)
            }
        }
    }

    private func filterFailed(_ step: String, _ error: Error) {
        log.error("filter \(step, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
        filterStatus = "Failed to \(step): \(error.localizedDescription)"
    }

    private static func describe(_ status: SMAppService.Status) -> String {
        switch status {
        case .notRegistered: "not registered"
        case .enabled: "enabled"
        case .requiresApproval: "requires approval in Login Items"
        case .notFound: "not found"
        @unknown default: "unknown status \(status.rawValue)"
        }
    }
}

extension SkeletonSetup: @preconcurrency OSSystemExtensionRequestDelegate {
    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        extensionStatus = "Needs approval in System Settings"
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        extensionStatus = result == .completed ? "Activated" : "Activated after reboot"
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        log.error("extension activation failed: \(error.localizedDescription, privacy: .public)")
        extensionStatus = "Failed: \(error.localizedDescription)"
    }
}

#Preview {
    ContentView()
}
