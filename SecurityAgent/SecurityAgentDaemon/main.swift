import AgentIPC
import DaemonCore
import Foundation
import os

guard let ids = AgentIdentifiers.fromMainBundle() else {
    daemonLog.fault("Info.plist lacks SATeamID or SABundlePrefix")
    exit(EXIT_FAILURE)
}

let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown"
daemonLog.info("daemon started: version \(version, privacy: .public), pid \(getpid()), ppid \(getppid())")

let stateDirectory = URL(fileURLWithPath: "/Library/Application Support", isDirectory: true)
    .appendingPathComponent(ids.prefix, isDirectory: true)

let store: PolicyStore
do {
    store = try PolicyStore(directory: stateDirectory)
} catch {
    daemonLog.fault("could not open the policy store")
    daemonLog.debug("policy store failure: \(String(describing: error), privacy: .private)")
    exit(EXIT_FAILURE)
}

let snapshots = SnapshotState()

do {
    _ = snapshots.next(policies: try store.all())
} catch {
    daemonLog.fault("could not publish the startup policy snapshot")
    daemonLog.debug("startup snapshot failure: \(String(describing: error), privacy: .private)")
    exit(EXIT_FAILURE)
}

let live = LiveState()
let auth = SystemAuthorizationChecker(ids: ids)
let link = ExtensionLink(ids: ids, snapshots: snapshots, live: live)
let commands = DaemonCommands(
    store: store, snapshots: snapshots, live: live, auth: auth, ids: ids,
    publish: { [link] _ in link.snapshotPublished() })
let listenerDelegate = DaemonListenerDelegate(commands: commands, live: live, link: link, ids: ids, version: version)
let listener = NSXPCListener(machServiceName: ids.daemonMachService)
listener.setConnectionCodeSigningRequirement(ids.requirement(forSigningID: ids.app))
listener.delegate = listenerDelegate

signal(SIGTERM, SIG_IGN)
let termination = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
termination.setEventHandler {
    daemonLog.info("daemon stopping: SIGTERM")
    exit(EXIT_SUCCESS)
}
termination.activate()

link.start()
listener.activate()
dispatchMain()
