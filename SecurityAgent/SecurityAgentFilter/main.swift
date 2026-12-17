import AgentIPC
import FilterCore
import Foundation
import NetworkExtension
import os

autoreleasepool {
    NEProvider.startSystemExtensionMode()
}

let listenerDelegate = FilterXPCListener(
    engine: FilterDataProvider.engine, link: FilterDataProvider.link, snapshotURL: FilterDataProvider.snapshotURL)
var listener: NSXPCListener?

// Before the listener starts, so a snapshot the daemon sends can't be overwritten by this older file.
if let snapshot = SnapshotFile.load(from: FilterDataProvider.snapshotURL) {
    FilterDataProvider.engine.apply(snapshot)
    filterLog.info("loaded saved policy snapshot revision \(snapshot.revision)")
}

if let ids = AgentIdentifiers.fromMainBundle() {
    let machService = AgentIdentifiers.filterMachService(inInfo: Bundle.main.infoDictionary) ?? ids.filterMachService
    let daemonListener = NSXPCListener(machServiceName: machService)
    daemonListener.setConnectionCodeSigningRequirement(ids.requirement(forSigningID: ids.daemon))
    daemonListener.delegate = listenerDelegate
    daemonListener.activate()
    listener = daemonListener
    filterLog.info("filter extension started, pid \(getpid())")
} else {
    // Keep running without the listener: the filter itself must stay up and allow traffic.
    filterLog.fault("Info.plist lacks SATeamID or SABundlePrefix; XPC listener not started")
}

dispatchMain()
