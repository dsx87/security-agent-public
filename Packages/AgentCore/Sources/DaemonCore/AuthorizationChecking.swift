import Foundation

public struct AuthorizationGrant: Sendable, Equatable {
    /// The administrator who authenticated, when the system reports one.
    public var authenticatedAs: String?

    public init(authenticatedAs: String?) {
        self.authenticatedAs = authenticatedAs
    }
}

public protocol AuthorizationChecking: Sendable {
    /// Nil when the right is denied or the prompt is cancelled.
    func authorize(externalForm: Data, right: String) -> AuthorizationGrant?
}

public enum Viewer: Sendable, Equatable {
    case user(UInt32)
    case admin
}
