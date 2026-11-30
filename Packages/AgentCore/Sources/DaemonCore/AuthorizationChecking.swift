import Foundation

public protocol AuthorizationChecking: Sendable {
    func isAuthorized(externalForm: Data, right: String) -> Bool
}

public enum Viewer: Sendable, Equatable {
    case user(UInt32)
    case admin
}
