import NetworkExtension

// Placeholder; Task 1 adds filter settings and probe logging.
final class FilterDataProvider: NEFilterDataProvider {
    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        .allow()
    }
}
