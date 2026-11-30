import AgentIPC
import AppKit
import os
import PolicyModel
import UniformTypeIdentifiers

/// Import Policy…: pick a JSON file, validate it locally, then authorize and send it to the daemon.
@MainActor enum PolicyImport {
    static func run(client: DaemonClient, ids: AgentIdentifiers) async {
        let log = Logger(subsystem: ids.prefix, category: "app")
        NSApp.activate()
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        log.debug("importing policy \(url.path, privacy: .private)")

        let data: Data
        do {
            let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
            guard size <= PolicyCodec.maxBytes else {
                showAlert("The policy was not imported.", PolicyDecodeError.tooLarge.message)
                return
            }
            data = try Data(contentsOf: url)
        } catch {
            showAlert("Could not read the policy file.", error.localizedDescription)
            return
        }

        do throws(PolicyDecodeError) {
            _ = try PolicyCodec.decode(data)
        } catch {
            showAlert("The policy was not imported.", error.message)
            return
        }

        do throws(XPCError) {
            let policy = try await client.importPolicy(data)
            showAlert("Policy imported.", "\"\(policy.name)\", revision \(policy.revision).", style: .informational)
        } catch {
            log.error("policy import failed: \(error.code.rawValue, privacy: .public)")
            showAlert("The policy was not imported.", error.message)
        }
    }

    private static func showAlert(_ message: String, _ detail: String, style: NSAlert.Style = .warning) {
        let alert = NSAlert()
        alert.alertStyle = style
        alert.messageText = message
        alert.informativeText = detail
        alert.runModal()
    }
}
