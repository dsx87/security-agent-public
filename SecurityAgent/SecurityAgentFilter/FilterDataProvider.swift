import AgentIPC
import FilterCore
import Foundation
import Network
import NetworkExtension
import os
import PolicyEngine
import PolicyModel
import Synchronization

final class FilterDataProvider: NEFilterDataProvider {
    // NetworkExtension creates the provider, and the daemon can connect before it does, so these are process-wide.
    static let link = DaemonLink()
    static let paused = PausedFlows()
    static let engine = FilterEngine(
        resolve: IdentityResolver.resolve,
        resume: { paused.resume($0, with: $1) },
        sendNow: { link.send($0) },
        prompt: { filterLog.info("ask prompt \($0.id.uuidString, privacy: .public) opened, no host app relay yet") },
        promptClosed: { filterLog.info("ask prompt \($0.uuidString, privacy: .public) closed") },
        schedule: { delay, action in
            let (seconds, attoseconds) = delay.components
            DispatchQueue.global(qos: .utility).asyncAfter(
                deadline: .now() + Double(seconds) + Double(attoseconds) / 1e18, execute: action)
        })
    /// Inside the extension's sandbox container.
    static let snapshotURL = URL.applicationSupportDirectory.appending(path: "snapshot.json")

    private var drainTimer: DispatchSourceTimer?

    override func startFilter() async throws {
        do {
            try await apply(NEFilterSettings(rules: [], defaultAction: .filterData))
        } catch {
            filterLog.error("applying filter settings failed: \(error.localizedDescription, privacy: .public)")
            throw error
        }
        // Flows before this point pass unfiltered; the VM check waits for this line after a reboot.
        filterLog.notice("content filter started")
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1))
        timer.setEventHandler { Self.link.send(Self.engine.drainReport()) }
        timer.activate()
        drainTimer?.cancel()
        drainTimer = timer
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        filterLog.info("filter stopping, reason \(reason.rawValue)")
        drainTimer?.cancel()
        drainTimer = nil
        Self.link.stopping("\(reason)", report: Self.engine.drainReport())
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow, let facts = Self.facts(of: socketFlow) else {
            return .allow()
        }
        let tokens = FlowTokens(
            processToken: flow.sourceProcessAuditToken ?? Data(), appToken: flow.sourceAppAuditToken)
        Self.paused.register(flow, facts: facts, provider: self)
        let request = FlowRequest(id: flow.identifier, tokens: tokens, facts: facts, hostnameFinal: true)
        switch Self.engine.newFlow(request) {
        case .decided(let verdict):
            Self.paused.remove(flow.identifier)
            return decided(verdict, facts)
        case .pending:
            if let verdict = Self.paused.returnedPaused(flow.identifier) { return decided(verdict, facts) }
            return .pause()
        }
    }

    override func handle(_ report: NEFilterReport) {
        guard let id = report.flow?.identifier else { return }
        let totalIn = UInt64(clamping: report.bytesInboundCount)
        let totalOut = UInt64(clamping: report.bytesOutboundCount)
        switch report.event {
        case .statistics: Self.engine.statistics(id: id, totalIn: totalIn, totalOut: totalOut)
        case .flowClosed: Self.engine.flowClosed(id: id, totalIn: totalIn, totalOut: totalOut)
        default: break
        }
    }

    fileprivate func resume(_ flow: NEFilterFlow, facts: FlowFacts, with verdict: EngineVerdict) {
        resumeFlow(flow, with: decided(verdict, facts))
    }

    private func decided(_ verdict: EngineVerdict, _ facts: FlowFacts) -> NEFilterNewFlowVerdict {
        filterLog.debug("""
            flow to \(facts.hostname ?? facts.ip.description, privacy: .private) port \(facts.port) \
            \(facts.transport.rawValue, privacy: .public): \(verdict == .allow ? "allow" : "drop", privacy: .public)
            """)
        guard verdict == .allow else { return .drop() }
        let allow = NEFilterNewFlowVerdict.allow()
        // Flow-closed reports, which carry the final byte totals, need shouldReport.
        allow.statisticsReportFrequency = .medium
        allow.shouldReport = true
        return allow
    }

    /// Nil for protocols other than TCP and UDP and for remote endpoints that are not an IP address.
    private static func facts(of flow: NEFilterSocketFlow) -> FlowFacts? {
        let transport: FlowTransport
        switch flow.socketProtocol {
        case IPPROTO_TCP: transport = .tcp
        case IPPROTO_UDP: transport = .udp
        default: return nil
        }
        let address: String?
        let endpointPort: NWEndpoint.Port?
        switch flow.remoteFlowEndpoint {
        case .hostPort(.ipv4(let ipv4), let port):
            address = "\(ipv4)"
            endpointPort = port
        case .hostPort(.ipv6(let ipv6), let port):
            address = "\(ipv6)"
            endpointPort = port
        default:
            address = nil
            endpointPort = nil
        }
        // Link-local addresses carry a "%zone" suffix, which IPAddress rejects.
        guard let address, let port = endpointPort, let ip = IPAddress(String(address.prefix { $0 != "%" })) else {
            filterLog.debug("allowed a \(transport.rawValue, privacy: .public) flow without an IP remote endpoint")
            return nil
        }
        return FlowFacts(
            hostname: flow.remoteHostname, ip: ip, port: Int(port.rawValue), transport: transport,
            direction: flow.direction == .inbound ? .inbound : .outbound)
    }
}

/// Flows the engine answered `.pending` for. `resume` can run before `newFlow` returns, so a flow is registered
/// before `newFlow`; a verdict that arrives first is handed back to `handleNewFlow` instead of pausing the flow.
final class PausedFlows: Sendable {
    /// Swift 6 rejects storing a non-Sendable callback argument in a Mutex. Both objects are only handed to
    /// `resumeFlow`, which is called off the callback thread, as Apple's SimpleFirewall sample does.
    private struct Target: @unchecked Sendable {
        let flow: NEFilterFlow
        let provider: FilterDataProvider
    }

    private struct Entry {
        let target: Target
        let facts: FlowFacts
        var returned = false
        var earlyVerdict: EngineVerdict?
    }

    /// Bounded by the engine's pending and ask limits: undecided entries wait in the engine, the rest are removed.
    private let entries: Mutex<[UUID: Entry]> = Mutex([:])

    func register(_ flow: NEFilterFlow, facts: FlowFacts, provider: FilterDataProvider) {
        let entry = Entry(target: Target(flow: flow, provider: provider), facts: facts)
        entries.withLock { $0[flow.identifier] = entry }
    }

    func remove(_ id: UUID) {
        _ = entries.withLock { $0.removeValue(forKey: id) }
    }

    /// The verdict if `resume` already ran; otherwise marks the flow as paused and returns nil.
    func returnedPaused(_ id: UUID) -> EngineVerdict? {
        entries.withLock { entries in
            if let verdict = entries[id]?.earlyVerdict {
                entries[id] = nil
                return verdict
            }
            entries[id]?.returned = true
            return nil
        }
    }

    func resume(_ id: UUID, with verdict: EngineVerdict) {
        let paused = entries.withLock { entries -> Entry? in
            guard let entry = entries[id] else { return nil }
            if entry.returned { return entries.removeValue(forKey: id) }
            entries[id]?.earlyVerdict = verdict
            return nil
        }
        if let paused { paused.target.provider.resume(paused.target.flow, facts: paused.facts, with: verdict) }
    }
}
