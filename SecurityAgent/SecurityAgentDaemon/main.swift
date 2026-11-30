import AgentIPC
import DaemonCore
import Foundation
import os

guard let ids = AgentIdentifiers.fromMainBundle() else {
    Logger(subsystem: "SecurityAgentDaemon", category: "daemon")
        .fault("Info.plist lacks SATeamID or SABundlePrefix")
    exit(EXIT_FAILURE)
}

let log = Logger(subsystem: ids.prefix, category: "daemon")
let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown"
log.info("daemon started: version \(version, privacy: .public), pid \(getpid()), ppid \(getppid())")

let stateDirectory = URL(fileURLWithPath: "/Library/Application Support", isDirectory: true)
    .appendingPathComponent(ids.prefix, isDirectory: true)

do {
    try FileManager.default.createDirectory(
        at: stateDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: stateDirectory.path)
} catch {
    log.fault("could not create the state directory")
    log.debug("state directory failure: \(String(describing: error), privacy: .private)")
    exit(EXIT_FAILURE)
}

let store: PolicyStore
do {
    store = try PolicyStore(directory: stateDirectory)
} catch {
    log.fault("could not open the policy store")
    log.debug("policy store failure: \(String(describing: error), privacy: .private)")
    exit(EXIT_FAILURE)
}

func openSnapshotState() -> SnapshotState {
    do {
        return try SnapshotState(directory: stateDirectory)
    } catch {
        log.fault("snapshot state unreadable; moving it aside and restarting revisions at 0")
        log.debug("snapshot state failure: \(String(describing: error), privacy: .private)")
    }
    let file = stateDirectory.appendingPathComponent("state.json")
    let aside = stateDirectory.appendingPathComponent("state.json.corrupt")
    // rename(2) replaces an older state.json.corrupt, which FileManager.moveItem refuses to do.
    if rename(file.path, aside.path) != 0 {
        log.error("could not move the snapshot state aside: errno \(errno)")
    }
    do {
        return try SnapshotState(directory: stateDirectory)
    } catch {
        log.fault("snapshot state still unreadable; exiting")
        log.debug("snapshot state failure: \(String(describing: error), privacy: .private)")
        exit(EXIT_FAILURE)
    }
}

let snapshots = openSnapshotState()

do {
    _ = try snapshots.next(policies: store.all())
} catch {
    log.fault("could not publish the startup policy snapshot")
    log.debug("startup snapshot failure: \(String(describing: error), privacy: .private)")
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
    log.info("daemon stopping: SIGTERM")
    exit(EXIT_SUCCESS)
}
termination.activate()

link.start()
listener.activate()
dispatchMain()
