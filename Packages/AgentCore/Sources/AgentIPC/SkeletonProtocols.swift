import Foundation

@objc public protocol FilterPingProtocol {
    func ping(_ reply: @escaping @Sendable (String) -> Void)
}
