import Foundation

public struct ProcessIdentity: Codable, Hashable, Sendable {
    public var signingID: String?
    public var teamID: String?
    public var cdhash: String?
    public var isPlatform: Bool
    public var path: String
    public var uid: UInt32

    public init(signingID: String?, teamID: String?, cdhash: String?, isPlatform: Bool, path: String, uid: UInt32) {
        self.signingID = signingID
        self.teamID = teamID
        self.cdhash = cdhash
        self.isPlatform = isPlatform
        self.path = path
        self.uid = uid
    }

    public static func unknown(uid: UInt32) -> ProcessIdentity {
        ProcessIdentity(signingID: nil, teamID: nil, cdhash: nil, isPlatform: false, path: "", uid: uid)
    }
}

public struct FlowOrigin: Codable, Hashable, Sendable {
    public var process: ProcessIdentity
    public var app: ProcessIdentity?
    /// The nearest non-platform ancestor, for file activity only. Nil is omitted when encoded, so network origins
    /// keep their stored form.
    public var launchedBy: ProcessIdentity?

    public init(process: ProcessIdentity, app: ProcessIdentity?, launchedBy: ProcessIdentity? = nil) {
        self.process = process
        self.app = app
        self.launchedBy = launchedBy
    }
}
