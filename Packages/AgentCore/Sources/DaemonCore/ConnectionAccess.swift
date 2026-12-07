import AgentIPC
import Foundation

/// One per host-app connection; remembers a successful read-all check until the scope returns to the own user.
/// The admin right is checked once per connection because the daemon's authorization prompts on every check.
public struct ConnectionAccess: Sendable {
    private let callerUID: UInt32
    private var readAllGranted = false

    public init(callerUID: UInt32) {
        self.callerUID = callerUID
    }

    public mutating func viewer(allUsers: Bool, authorization: Data, commands: DaemonCommands) -> Result<Viewer, XPCError> {
        guard allUsers else {
            readAllGranted = false
            return .success(.user(callerUID))
        }
        if readAllGranted { return .success(.admin) }
        let result = commands.viewer(callerUID: callerUID, allUsers: true, authorization: authorization)
        if case .success(.admin) = result { readAllGranted = true }
        return result
    }
}
