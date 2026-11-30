import AgentIPC
import Foundation
import NetworkExtension
import os
import Security

final class FilterDataProvider: NEFilterDataProvider {
    private let log = Logger(
        subsystem: AgentIdentifiers.fromMainBundle()?.prefix ?? "SecurityAgentFilter",
        category: "ne"
    )

    override func startFilter() async throws {
        do {
            try await apply(NEFilterSettings(rules: [], defaultAction: .filterData))
        } catch {
            log.error("applying filter settings failed: \(error.localizedDescription, privacy: .public)")
            throw error
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        log.info("filter stopped, reason \(reason.rawValue)")
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        if let socketFlow = flow as? NEFilterSocketFlow {
            logProbe(socketFlow)
        }
        let verdict = NEFilterNewFlowVerdict.allow()
        verdict.statisticsReportFrequency = .medium
        verdict.shouldReport = true
        return verdict
    }

    override func handle(_ report: NEFilterReport) {
        log.debug("""
            probe report: flow \(report.flow?.identifier.uuidString ?? "nil", privacy: .public) \
            event \(report.event.rawValue) \
            in \(report.bytesInboundCount) out \(report.bytesOutboundCount)
            """)
    }

    // Probe logging for the Task 1 platform checks; removed in Task 9.
    private func logProbe(_ flow: NEFilterSocketFlow) {
        let id = flow.identifier.uuidString
        log.debug("probe flow \(id, privacy: .public): remoteHostname \(flow.remoteHostname ?? "nil", privacy: .private)")
        for (label, token) in [("process", flow.sourceProcessAuditToken), ("app", flow.sourceAppAuditToken)] {
            guard let token else {
                log.debug("probe flow \(id, privacy: .public): \(label, privacy: .public) token absent")
                continue
            }
            let identity = Self.codeIdentity(auditToken: token)
            log.debug("""
                probe flow \(id, privacy: .public): \(label, privacy: .public) \
                path \(identity.path ?? "nil", privacy: .private) \
                signingID \(identity.signingID ?? "nil", privacy: .private)
                """)
        }
    }

    private static func codeIdentity(auditToken: Data) -> (path: String?, signingID: String?) {
        let attributes = [kSecGuestAttributeAudit: auditToken] as CFDictionary
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code else {
            return (nil, nil)
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else {
            return (nil, nil)
        }
        var url: CFURL?
        let path = SecCodeCopyPath(staticCode, [], &url) == errSecSuccess ? (url as URL?)?.path : nil
        var info: CFDictionary?
        let signingID: String? = if SecCodeCopySigningInformation(staticCode, [], &info) == errSecSuccess {
            (info as? [String: Any])?[kSecCodeInfoIdentifier as String] as? String
        } else {
            nil
        }
        return (path, signingID)
    }
}
