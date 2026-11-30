import AgentIPC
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

var filterConnection: NSXPCConnection?

@MainActor func pingFilter() {
    filterConnection?.invalidate()
    let connection = NSXPCConnection(machServiceName: ids.filterMachService, options: [])
    connection.setCodeSigningRequirement(ids.requirement(forSigningID: ids.filter))
    connection.remoteObjectInterface = NSXPCInterface(with: FilterPingProtocol.self)
    connection.activate()
    filterConnection = connection

    let proxy = connection.remoteObjectProxyWithErrorHandler { error in
        log.error("filter ping failed: \(error.localizedDescription, privacy: .public)")
    }
    guard let filter = proxy as? FilterPingProtocol else {
        log.error("filter proxy does not conform to FilterPingProtocol")
        return
    }
    filter.ping { reply in
        log.info("filter replied: \(reply, privacy: .public)")
    }
}

let timer = DispatchSource.makeTimerSource(queue: .main)
timer.schedule(deadline: .now(), repeating: .seconds(10))
timer.setEventHandler {
    MainActor.assumeIsolated { pingFilter() }
}
timer.activate()
dispatchMain()
