import Foundation
import AgentIPC
import FlowAggregation
import PolicyModel
import Synchronization
import Testing

// Conforming classes compile only while every method has the contract's name, labels and Data/Bool/String types.

private final class FilterSide: NSObject, FilterServiceProtocol {
    var hello = FilterHello(appliedRevision: 9, pid: 321, lastStopReason: "crash")
    var snapshots: [Data] = []

    func register(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse.ok(hello)))
    }

    func applySnapshot(_ data: Data, reply: @escaping @Sendable (Data) -> Void) {
        snapshots.append(data)
        if let error = decodeFailure(PolicySnapshot.self, data) {
            reply(XPCCodec.encode(XPCResponse<Empty>.failure(error)))
        } else {
            reply(XPCCodec.encode(XPCResponse.ok(Empty())))
        }
    }
}

private final class DaemonSide: NSObject, FilterEventsProtocol {
    var batches: [Data] = []
    var stopReasons: [String] = []
    func flowDeltas(_ data: Data) { batches.append(data) }
    func filterStopping(_ reason: String) { stopReasons.append(reason) }
}

private final class HostApp: NSObject, HostAppCallbackProtocol {
    var updates: [Data] = []
    func liveUpdate(_ data: Data) { updates.append(data) }
}

private final class Daemon: NSObject, DaemonServiceProtocol {
    var live: [(allUsers: Bool, authorization: Data)] = []
    var unsubscribes = 0

    func status(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse.ok(makeStatus())))
    }
    func listPolicies(_ reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<[Policy]>.ok([])))
    }
    func importPolicy(_ json: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        if authorization.isEmpty {
            reply(XPCCodec.encode(XPCResponse<Policy>.failure(XPCError(code: .notAuthorized, message: "no authorization"))))
        } else if let policy = try? PolicyCodec.decode(json) {
            reply(XPCCodec.encode(XPCResponse.ok(policy)))
        } else {
            reply(XPCCodec.encode(XPCResponse<Policy>.failure(XPCError(code: .invalidInput, message: "bad policy"))))
        }
    }
    func deletePolicy(_ id: String, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        reply(XPCCodec.encode(XPCResponse<Empty>.ok(Empty())))
    }
    func subscribeLive(allUsers: Bool, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        live.append((allUsers, authorization))
        reply(XPCCodec.encode(XPCResponse.ok(LiveUpdate(rows: [], isFullSnapshot: true))))
    }
    func unsubscribeLive() { unsubscribes += 1 }
}

/// Collects replies that the stubs deliver synchronously.
private final class Reply: Sendable {
    private let values = Mutex<[Data]>([])
    var received: [Data] { values.withLock { $0 } }
    var handler: @Sendable (Data) -> Void { { [self] data in values.withLock { $0.append(data) } } }
}

@Test func filterServiceRegisterRepliesWithAFilterHelloResponse() throws {
    let service: any FilterServiceProtocol = FilterSide()
    let reply = Reply()
    service.register(reply.handler)
    let data = try #require(reply.received.first)
    let hello = try #require(okValue(try unwrap(decoded(XPCResponse<FilterHello>.self, data))))
    expectSame(hello, FilterHello(appliedRevision: 9, pid: 321, lastStopReason: "crash"))
}

@Test func filterServiceApplySnapshotCarriesAPolicySnapshotAndRepliesEmpty() throws {
    let side = FilterSide()
    let service: any FilterServiceProtocol = side
    let snapshot = PolicySnapshot(revision: 3, policies: [try makePolicy()])
    let reply = Reply()
    service.applySnapshot(XPCCodec.encode(snapshot), reply: reply.handler)
    #expect(try #require(decoded(PolicySnapshot.self, try unwrap(side.snapshots.first))) == snapshot)
    let response = try #require(decoded(XPCResponse<Empty>.self, try unwrap(reply.received.first)))
    #expect(okValue(response) != nil)
}

@Test func filterServiceApplySnapshotCanReplyWithAFailure() throws {
    let service: any FilterServiceProtocol = FilterSide()
    let reply = Reply()
    service.applySnapshot(Data("garbage".utf8), reply: reply.handler)
    let response = try #require(decoded(XPCResponse<Empty>.self, try unwrap(reply.received.first)))
    #expect(failureValue(response)?.code == .invalidInput)
}

@Test func filterEventsCarryFlowDeltasAndAStopReason() throws {
    let side = DaemonSide()
    let events: any FilterEventsProtocol = side
    let deltas = [FlowDelta(key: flowKey("a"), stats: flowStats(out: 1))]
    events.flowDeltas(XPCCodec.encode(deltas))
    events.filterStopping("system sleep")
    events.filterStopping("")
    expectSame(try #require(decoded([FlowDelta].self, try unwrap(side.batches.first))), deltas)
    #expect(side.stopReasons == ["system sleep", ""])
}

@Test func hostAppCallbackCarriesALiveUpdate() throws {
    let app = HostApp()
    let callback: any HostAppCallbackProtocol = app
    let update = LiveUpdate(rows: [LiveRow(key: flowKey("a"), stats: flowStats(out: 4))], isFullSnapshot: false)
    callback.liveUpdate(XPCCodec.encode(update))
    let back = try #require(decoded(LiveUpdate.self, try unwrap(app.updates.first)))
    #expect(back.rows == update.rows)
    #expect(!back.isFullSnapshot)
}

@Test func daemonServiceMethodsTakeDataBoolAndStringAndReplyWithData() throws {
    let daemon = Daemon()
    let service: any DaemonServiceProtocol = daemon
    let reply = Reply()

    service.status(reply.handler)
    service.listPolicies(reply.handler)
    service.importPolicy(policyJSON(), authorization: Data([1]), reply: reply.handler)
    service.importPolicy(policyJSON(), authorization: Data(), reply: reply.handler)
    service.deletePolicy("6f1c2e0a-5b3d-4e7a-9c11-2a8b7d4f0e33", authorization: Data([1]), reply: reply.handler)
    service.subscribeLive(allUsers: true, authorization: Data([2, 3]), reply: reply.handler)
    service.subscribeLive(allUsers: false, authorization: Data(), reply: reply.handler)
    service.unsubscribeLive()

    let received = reply.received
    #expect(received.count == 7)
    #expect(okValue(try #require(decoded(XPCResponse<DaemonStatus>.self, received[0]))) != nil)
    #expect(okValue(try #require(decoded(XPCResponse<[Policy]>.self, received[1]))) == [])
    #expect(okValue(try #require(decoded(XPCResponse<Policy>.self, received[2]))) == (try makePolicy()))
    #expect(failureValue(try #require(decoded(XPCResponse<Policy>.self, received[3])))?.code == .notAuthorized)
    #expect(okValue(try #require(decoded(XPCResponse<Empty>.self, received[4]))) != nil)
    #expect(okValue(try #require(decoded(XPCResponse<LiveUpdate>.self, received[5]))) != nil)
    #expect(okValue(try #require(decoded(XPCResponse<LiveUpdate>.self, received[6]))) != nil)
    #expect(daemon.live.map(\.allUsers) == [true, false])
    #expect(daemon.live.map(\.authorization) == [Data([2, 3]), Data()])
    #expect(daemon.unsubscribes == 1)
}

// MARK: - XPCInterfaces

@Test func daemonServiceInterfaceUsesDaemonServiceProtocol() {
    #expect(NSStringFromProtocol(XPCInterfaces.daemonService().protocol) == NSStringFromProtocol(DaemonServiceProtocol.self))
}

@Test func hostAppCallbackInterfaceUsesHostAppCallbackProtocol() {
    #expect(NSStringFromProtocol(XPCInterfaces.hostAppCallback().protocol) == NSStringFromProtocol(HostAppCallbackProtocol.self))
}

@Test func filterServiceInterfaceUsesFilterServiceProtocol() {
    #expect(NSStringFromProtocol(XPCInterfaces.filterService().protocol) == NSStringFromProtocol(FilterServiceProtocol.self))
}

@Test func filterEventsInterfaceUsesFilterEventsProtocol() {
    #expect(NSStringFromProtocol(XPCInterfaces.filterEvents().protocol) == NSStringFromProtocol(FilterEventsProtocol.self))
}

@Test func interfacesForDifferentProtocolsAreDistinct() {
    let names = [
        XPCInterfaces.daemonService(), XPCInterfaces.hostAppCallback(), XPCInterfaces.filterService(), XPCInterfaces.filterEvents(),
    ].map { NSStringFromProtocol($0.protocol) }
    #expect(Set(names).count == 4)
}

// MARK: - Source guards

private let sourceDirectory = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .appendingPathComponent("Sources/AgentIPC")

private func agentIPCSources() throws -> [(name: String, text: String)] {
    let files = try FileManager.default.contentsOfDirectory(at: sourceDirectory, includingPropertiesForKeys: nil)
        .filter { $0.pathExtension == "swift" }
    return try files.map { ($0.lastPathComponent, try String(contentsOf: $0, encoding: .utf8)) }
}

@Test func skeletonProtocolsAreGone() throws {
    let sources = try agentIPCSources()
    #expect(sources.map(\.name).contains("Identifiers.swift"), "source directory not found: \(sourceDirectory.path)")
    #expect(!sources.map(\.name).contains("SkeletonProtocols.swift"))
    for source in sources {
        #expect(!source.text.contains("FilterPingProtocol"), "\(source.name) still mentions FilterPingProtocol")
    }
}
