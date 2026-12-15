import AgentIPC
import FlowAggregation
import Foundation
import os
import PolicyEngine
import UserNotifications

/// Posts the daemon's block notices for the user's flows, rate-limited per app and rule by `BlockNotifier`.
@MainActor final class BlockNotifications: NSObject, UNUserNotificationCenterDelegate {
    private let client: DaemonClient
    private let log: Logger
    private var notifier = BlockNotifier()

    init(client: DaemonClient, ids: AgentIdentifiers) {
        self.client = client
        log = Logger(subsystem: ids.prefix, category: "app")
    }

    func start() {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        client.onBlocked = { [weak self] in self?.post($0) }
        let log = log
        // Posting does not wait for the answer: the user may allow notifications later in System Settings.
        center.requestAuthorization(options: [.alert, .sound]) { @Sendable _, error in
            if let error {
                log.error("notification authorization failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    /// Without this, no banner shows while a window of the app is frontmost.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping @Sendable (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }

    private func post(_ blocks: [DecisionEvent]) {
        let now = ContinuousClock.now
        for block in blocks {
            guard let suppressed = notifier.record(block.key, rule: block.rule, at: now) else { continue }
            let app = block.key.origin.app ?? block.key.origin.process
            let content = UNMutableNotificationContent()
            content.title = "Blocked \(DisplayName.forIdentity(app))"
            var body = "\(block.key.endpoint):\(block.key.port) · \(block.rule.policyName) · \(block.rule.ruleID)"
            if suppressed > 0 { body += " (+\(suppressed) since the last notice)" }
            content.body = body
            content.threadIdentifier = app.signingID ?? app.path
            content.sound = .default
            let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
            let log = log
            UNUserNotificationCenter.current().add(request) { @Sendable error in
                if let error {
                    log.error("could not post a block notice: \(error.localizedDescription, privacy: .public)")
                }
            }
        }
    }
}
