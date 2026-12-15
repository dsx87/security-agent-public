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

let settings = SettingsStore(directory: stateDirectory)

let history: HistoryStore?
do {
    history = try HistoryStore(
        url: stateDirectory.appendingPathComponent("history.sqlite"),
        retention: TimeInterval(settings.historyRetentionHours) * 3600)
} catch {
    daemonLog.error("could not open the history database; running without history")
    daemonLog.debug("history open failure: \(String(describing: error), privacy: .private)")
    history = nil
}

let auditLog: AuditLog?
do {
    auditLog = try AuditLog(url: stateDirectory.appendingPathComponent("audit.sqlite"))
} catch {
    daemonLog.fault("could not open the audit log; every policy change will fail")
    daemonLog.debug("audit log open failure: \(String(describing: error), privacy: .private)")
    auditLog = nil
}

let events = ProtectionEvents(log: auditLog ?? UnavailableAuditLog(), now: { Date() })
events.daemonStarted(version: version)

let pruneTimer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
pruneTimer.schedule(deadline: .now(), repeating: .seconds(600))
// @Sendable: top-level code is main-actor isolated, but this runs on a utility queue.
pruneTimer.setEventHandler { @Sendable [history, auditLog] in
    let now = Date()
    do {
        try history?.prune(now: now)
    } catch {
        daemonLog.error("could not prune history")
        daemonLog.debug("history prune failure: \(String(describing: error), privacy: .private)")
    }
    do {
        try auditLog?.prune(now: now)
    } catch {
        daemonLog.error("could not prune the audit log")
        daemonLog.debug("audit log prune failure: \(String(describing: error), privacy: .private)")
    }
}
pruneTimer.activate()

let live = LiveState()
let prompts = PromptHub()
let auth = SystemAuthorizationChecker(ids: ids)
let link = ExtensionLink(ids: ids, snapshots: snapshots, live: live, history: history, prompts: prompts, events: events)
let commands = DaemonCommands(
    store: store, snapshots: snapshots, live: live, auth: auth, ids: ids,
    publish: { [link] _ in link.snapshotPublished() }, audit: auditLog ?? UnavailableAuditLog(), now: { Date() },
    rulesChanged: { [history] policyID, ruleIDs in
        do {
            try history?.forgetRuleHits(policyID: policyID, ruleIDs: ruleIDs)
        } catch {
            daemonLog.error("could not clear rule hits")
            daemonLog.debug("rule hits clear failure: \(String(describing: error), privacy: .private)")
        }
    },
    settings: settings, retentionChanged: { [history] hours in history?.setRetention(TimeInterval(hours) * 3600) })
let listenerDelegate = DaemonListenerDelegate(
    commands: commands, live: live, link: link, prompts: prompts, history: history, ids: ids, version: version)
let listener = NSXPCListener(machServiceName: ids.daemonMachService)
listener.setConnectionCodeSigningRequirement(ids.requirement(forSigningID: ids.app))
listener.delegate = listenerDelegate

signal(SIGTERM, SIG_IGN)
let termination = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
termination.setEventHandler {
    daemonLog.info("daemon stopping: SIGTERM")
    events.daemonStopping()
    if commands.pendingUninstall {
        do {
            try StateDirectory.sweep(stateDirectory)
        } catch {
            daemonLog.error("could not delete the state directory for uninstall")
            daemonLog.debug("state directory sweep failure: \(String(describing: error), privacy: .private)")
        }
    }
    exit(EXIT_SUCCESS)
}
termination.activate()

link.start()
listener.activate()
dispatchMain()
