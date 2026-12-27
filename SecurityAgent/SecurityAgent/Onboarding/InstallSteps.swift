import AgentIPC
import AppKit
import NetworkExtension
import Observation
import os
import ServiceManagement
import SystemExtensions

struct StepState: Equatable {
    var isOK: Bool
    var detail: String

    static let checking = StepState(isOK: false, detail: "Checking…")

    /// Keeps the last failure of a step's action visible until that action is retried or succeeds.
    func noting(_ failure: String?) -> StepState {
        guard !isOK, let failure else { return self }
        return StepState(isOK: false, detail: "\(detail) (\(failure))")
    }
}

/// Install steps 1–4 of base spec §4.1 and their live state.
@MainActor @Observable
final class InstallSteps: NSObject {
    private(set) var daemon = StepState.checking
    private(set) var systemExtension = StepState.checking
    private(set) var filter = StepState.checking
    private(set) var moveError: String?

    @ObservationIgnored private let ids: AgentIdentifiers
    @ObservationIgnored private let log: Logger
    @ObservationIgnored private let daemonService: SMAppService
    /// Read from the daemon's executable: Debug builds stamp a new build version into the app's Info.plist only.
    /// Read each time: another user's session can update the app and the daemon while this copy runs.
    var bundledDaemonVersion: String? {
        let executable = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/SecurityAgentDaemon")
        return AgentIdentifiers.version(inInfo: CFBundleCopyInfoDictionaryForURL(executable as CFURL) as? [String: Any])
    }
    @ObservationIgnored private var daemonError: String?
    @ObservationIgnored private var extensionError: String?
    @ObservationIgnored private var filterError: String?
    /// Delegate callbacks for any other request come from a properties request.
    @ObservationIgnored private var activation: OSSystemExtensionRequest?
    /// Set only by `install()`, so an update never turns on a filter the user turned off.
    @ObservationIgnored private var enablesFilterWhenActive = false

    @ObservationIgnored private(set) var isReplacingDaemon = false

    /// Set from before `replaceOutdatedDaemon` unregisters the daemon until it is registered again, so a quit or a
    /// failure in between does not look like an uninstall.
    static let replacingDaemonKey = "replacingDaemon"
    private static let extensionApproval =
        "Turn on SecurityAgent in System Settings → General → Login Items & Extensions → Network Extensions"

    init(ids: AgentIdentifiers) {
        self.ids = ids
        log = Logger(subsystem: ids.prefix, category: "app")
        daemonService = SMAppService.daemon(plistName: "\(ids.daemon).plist")
    }

    var isInApplications: Bool {
        Bundle.main.bundleURL.standardizedFileURL.path.hasPrefix("/Applications/")
    }

    var location: StepState {
        isInApplications
            ? StepState(isOK: true, detail: "In /Applications")
            : StepState(isOK: false, detail: moveError ?? "Running from \(Bundle.main.bundlePath)")
    }

    /// Re-submits the activation request (installs updates) and re-registers the daemon if needed.
    /// Skipped outside /Applications: a registration there would point at the bundle about to move. Skipped while
    /// the daemon is not registered: nothing is installed (or it was uninstalled), and Onboarding does the first install.
    /// A replacement that the last run did not finish is the exception; `replaceOutdatedDaemon` registers that daemon.
    func performLaunchMaintenance() {
        let status = daemonService.status
        let isRegistered = status == .enabled || status == .requiresApproval
        guard isInApplications, isRegistered || UserDefaults.standard.bool(forKey: Self.replacingDaemonKey) else { return }
        if status == .requiresApproval {
            registerDaemon(openingSettings: false)
        }
        submitActivation()
    }

    func refresh() async {
        refreshDaemon()
        refreshExtension()
        await refreshFilter()
    }

    /// Setup's one button: does whatever is not ok yet. The filter follows once the extension is active.
    func install() {
        enablesFilterWhenActive = !filter.isOK
        if !daemon.isOK { registerDaemon(openingSettings: true) }
        if systemExtension.isOK {
            enableFilterIfRequested()
        } else if activation == nil {
            activateExtension()
        } else {
            SMAppService.openSystemSettingsLoginItems()
        }
    }

    private func enableFilterIfRequested() {
        guard enablesFilterWhenActive else { return }
        enablesFilterWhenActive = false
        Task { await enableFilter() }
    }

    // MARK: Step 1: Location

    /// Copies the bundle in under a temporary name and swaps it into place, so a failure leaves
    /// /Applications as it was. The source stays: it may be a read-only translocated mount.
    func moveToApplications() {
        let fileManager = FileManager.default
        let source = Bundle.main.bundleURL
        let applications = URL(fileURLWithPath: "/Applications", isDirectory: true)
        let destination = applications.appendingPathComponent(source.lastPathComponent)
        let staging = applications.appendingPathComponent(".\(UUID().uuidString)-\(source.lastPathComponent)")
        do {
            try fileManager.copyItem(at: source, to: staging)
            // A quarantined copy that Finder did not move is translocated again on launch.
            if removexattr(staging.path, "com.apple.quarantine", XATTR_NOFOLLOW) != 0, errno != ENOATTR {
                log.error("could not clear quarantine on the copy: errno \(errno)")
            }
            if fileManager.fileExists(atPath: destination.path) {
                _ = try fileManager.replaceItemAt(destination, withItemAt: staging)
            } else {
                try fileManager.moveItem(at: staging, to: destination)
            }
        } catch {
            try? fileManager.removeItem(at: staging)
            log.error("copy to /Applications failed")
            log.debug("copy failure: \(String(describing: error), privacy: .private)")
            moveError = "Could not copy the app: \(error.localizedDescription) Move it to /Applications in Finder."
            return
        }
        let configuration = NSWorkspace.OpenConfiguration()
        // Without this, Launch Services may just activate this running copy instead of the new one.
        configuration.createsNewApplicationInstance = true
        // NSWorkspace calls this on its own queue; `@Sendable` keeps it from inheriting main-actor isolation.
        NSWorkspace.shared.openApplication(at: destination, configuration: configuration) { @Sendable _, error in
            let message = error?.localizedDescription
            Task { @MainActor in
                if let message {
                    self.moveError = "Copied, but could not relaunch: \(message) Open it from /Applications."
                } else {
                    NSApp.terminate(nil)
                }
            }
        }
    }

    // MARK: Step 2: Daemon

    func registerDaemon(openingSettings: Bool) {
        do {
            try daemonService.register()
            daemonError = nil
        } catch {
            log.error("daemon register failed: \(error.localizedDescription, privacy: .public)")
            // `register()` also throws "Operation not permitted" while it only waits for the user's approval.
            daemonError = daemonService.status == .requiresApproval ? nil : error.localizedDescription
        }
        if [.enabled, .requiresApproval].contains(daemonService.status) {
            UserDefaults.standard.removeObject(forKey: Self.replacingDaemonKey)
        }
        refreshDaemon()
        if openingSettings, daemonService.status == .requiresApproval {
            SMAppService.openSystemSettingsLoginItems()
        }
    }

    /// launchd keeps the old daemon running after the app is replaced, and the registration stays `.enabled`.
    /// `unregister()` returns once that daemon has exited; the filter keeps enforcing its saved rules meanwhile.
    func replaceOutdatedDaemon(client: DaemonClient) async {
        guard isInApplications, !isReplacingDaemon else { return }
        isReplacingDaemon = true
        defer {
            isReplacingDaemon = false
            refreshDaemon()
        }
        if daemonService.status == .enabled {
            guard let bundledDaemonVersion, let running = try? await client.status().version,
                  running != bundledDaemonVersion
            else { return }
            log.info("replacing daemon \(running, privacy: .public) with \(bundledDaemonVersion, privacy: .public)")
            UserDefaults.standard.set(true, forKey: Self.replacingDaemonKey)
            do {
                try await daemonService.unregister()
            } catch {
                log.error("daemon unregister failed: \(error.localizedDescription, privacy: .public)")
                UserDefaults.standard.removeObject(forKey: Self.replacingDaemonKey)
                return
            }
        } else {
            guard UserDefaults.standard.bool(forKey: Self.replacingDaemonKey) else { return }
        }
        // Right after `unregister()` macOS can refuse with "Operation not permitted", although the approval is kept.
        for _ in 0..<10 {
            registerDaemon(openingSettings: false)
            if [.enabled, .requiresApproval].contains(daemonService.status) { return }
            try? await Task.sleep(for: .seconds(1))
        }
    }

    private func refreshDaemon() {
        // The gap is not a missing install: `.checking` keeps Setup closed and its button disabled.
        guard !isReplacingDaemon else {
            daemon = .checking
            return
        }
        let status = daemonService.status
        let detail = switch status {
        case .enabled: "Registered"
        case .requiresApproval: "Turn on SecurityAgent in System Settings → General → Login Items & Extensions"
        // macOS reports `.notFound`, not `.notRegistered`, before the first registration.
        case .notRegistered, .notFound: "Not installed"
        @unknown default: "Unknown status \(status.rawValue)"
        }
        daemon = StepState(isOK: status == .enabled, detail: detail).noting(daemonError)
    }

    // MARK: Step 3: Extension

    func activateExtension() {
        extensionError = nil
        if !systemExtension.isOK {
            systemExtension = StepState(isOK: false, detail: "Activation requested…")
        }
        submitActivation()
    }

    private func submitActivation() {
        let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: ids.filter, queue: .main)
        request.delegate = self
        activation = request
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    private func refreshExtension() {
        let request = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: ids.filter, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    // MARK: Step 4: Filter

    func enableFilter() async {
        filterError = nil
        let manager = NEFilterManager.shared()
        do {
            try await manager.loadFromPreferences()
        } catch {
            filterError = filterFailure("load", error)
            filter = StepState(isOK: false, detail: "Not enabled").noting(filterError)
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
        } catch {
            filterError = filterFailure("save", error)
            filter = StepState(isOK: false, detail: "Not enabled").noting(filterError)
            return
        }
        filter = filterState(manager)
    }

    private func refreshFilter() async {
        let manager = NEFilterManager.shared()
        do {
            try await manager.loadFromPreferences()
        } catch {
            filter = StepState(isOK: false, detail: filterFailure("load", error))
            return
        }
        filter = filterState(manager).noting(filterError)
    }

    private func filterState(_ manager: NEFilterManager) -> StepState {
        guard manager.providerConfiguration?.filterDataProviderBundleIdentifier == ids.filter else {
            return StepState(isOK: false, detail: "Not configured")
        }
        return manager.isEnabled
            ? StepState(isOK: true, detail: "Enabled")
            : StepState(isOK: false, detail: "Disabled")
    }

    private func filterFailure(_ step: String, _ error: any Error) -> String {
        log.error("filter \(step, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
        return "Could not \(step) the configuration: \(error.localizedDescription)"
    }
}

extension InstallSteps: @preconcurrency OSSystemExtensionRequestDelegate {
    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        // sysextd replaces even an identical version, which restarts the filter and drops every filtered connection.
        existing.bundleVersion == ext.bundleVersion && existing.bundleShortVersion == ext.bundleShortVersion
            ? .cancel : .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        systemExtension = StepState(isOK: false, detail: Self.extensionApproval)
        // Otherwise `registerDaemon` has already opened it.
        if enablesFilterWhenActive, daemonService.status == .enabled {
            SMAppService.openSystemSettingsLoginItems()
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        guard request === activation else { return }
        activation = nil
        extensionError = nil
        systemExtension = switch result {
        case .completed: StepState(isOK: true, detail: "Active")
        case .willCompleteAfterReboot: StepState(isOK: false, detail: "Restart the Mac to finish activation")
        @unknown default: StepState(isOK: false, detail: "Unknown activation result \(result.rawValue)")
        }
        if systemExtension.isOK { enableFilterIfRequested() }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) {
        if request === activation {
            activation = nil
            // The replacement delegate cancels when this version is already installed.
            if (error as? OSSystemExtensionError)?.code == .requestCanceled {
                extensionError = nil
                refreshExtension()
                return
            }
            log.error("extension activation failed: \(error.localizedDescription, privacy: .public)")
            enablesFilterWhenActive = false
            extensionError = "Activation failed: \(error.localizedDescription)"
            systemExtension = StepState(isOK: false, detail: "Not active").noting(extensionError)
        } else if activation == nil {
            log.error("extension properties request failed: \(error.localizedDescription, privacy: .public)")
            systemExtension = StepState(isOK: false, detail: "Could not read the state: \(error.localizedDescription)")
                .noting(extensionError)
        }
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        let state = if let active = properties.first(where: {
            $0.isEnabled && !$0.isUninstalling && !$0.isAwaitingUserApproval
        }) {
            StepState(isOK: true, detail: "Active, version \(active.bundleShortVersion) (\(active.bundleVersion))")
        } else if properties.contains(where: \.isAwaitingUserApproval) {
            StepState(isOK: false, detail: Self.extensionApproval)
        } else {
            StepState(isOK: false, detail: "Not installed")
        }
        systemExtension = state.noting(extensionError)
        if systemExtension.isOK { enableFilterIfRequested() }
    }
}
