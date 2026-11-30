import Foundation

public struct ProcessIdentity: Codable, Hashable, Sendable {
    public var signingID: String?
    public var teamID: String?
    public var cdhash: String?
    public var isPlatform: Bool
    public var path: String
    public var uid: UInt32

    public static func unknown(uid: UInt32) -> ProcessIdentity {
        ProcessIdentity(signingID: nil, teamID: nil, cdhash: nil, isPlatform: false, path: "", uid: uid)
    }
}

public struct FlowOrigin: Codable, Hashable, Sendable {
    public var process: ProcessIdentity
    public var app: ProcessIdentity?

    public init(process: ProcessIdentity, app: ProcessIdentity?) {
        self.process = process
        self.app = app
    }
}
