import Foundation
import PolicyModel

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

    /// The entry a rule or mute made for this identity targets: platform by signing id, else signed by signing id and
    /// team, else its path without a cdhash. Nil without a signing id or path. Pass an origin's `app ?? process`, so a
    /// helper's entry is its responsible app.
    public var targetEntry: TargetMatch? {
        if isPlatform, let signingID, !signingID.isEmpty {
            .platform(signingID: signingID)
        } else if !isPlatform, let signingID, !signingID.isEmpty, let teamID, !teamID.isEmpty {
            .signed(signingID: signingID, teamID: teamID)
        } else if !path.isEmpty {
            .path(path, cdhash: nil)
        } else {
            nil
        }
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
