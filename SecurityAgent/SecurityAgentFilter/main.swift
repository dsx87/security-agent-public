import AgentIPC
import Foundation
import NetworkExtension
import os

final class FilterService: NSObject, FilterServiceProtocol {
    func register(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse.ok(FilterHello(appliedRevision: nil, pid: getpid(), lastStopReason: nil))))
    }

    func applySnapshot(_ data: Data, reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<Empty>.failure(XPCError(code: .unavailable, message: "snapshots not supported yet"))))
    }
}

final class PingListenerDelegate: NSObject, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        newConnection.exportedInterface = XPCInterfaces.filterService()
        newConnection.exportedObject = FilterService()
        newConnection.activate()
        return true
    }
}

autoreleasepool {
    NEProvider.startSystemExtensionMode()
}

let pingListenerDelegate = PingListenerDelegate()
var pingListener: NSXPCListener?

if let ids = AgentIdentifiers.fromMainBundle() {
    let listener = NSXPCListener(machServiceName: ids.filterMachService)
    listener.setConnectionCodeSigningRequirement(ids.requirement(forSigningID: ids.daemon))
    listener.delegate = pingListenerDelegate
    listener.activate()
    pingListener = listener
    Logger(subsystem: ids.prefix, category: "ne").info("filter extension started, pid \(getpid())")
} else {
    // Keep running without the listener: the filter itself must stay up and allow traffic.
    Logger(subsystem: "SecurityAgentFilter", category: "ne")
        .fault("Info.plist lacks SATeamID or SABundlePrefix; XPC listener not started")
}

dispatchMain()
