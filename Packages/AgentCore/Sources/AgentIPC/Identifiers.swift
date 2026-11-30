import Foundation

public struct AgentIdentifiers: Sendable, Equatable {
    public let teamID: String
    public let prefix: String

    public init(teamID: String, prefix: String) {
        self.teamID = teamID
        self.prefix = prefix
    }

    public static func fromMainBundle() -> AgentIdentifiers? {
        let info = Bundle.main.infoDictionary
        guard let teamID = info?["SATeamID"] as? String, !teamID.isEmpty,
              let prefix = info?["SABundlePrefix"] as? String, !prefix.isEmpty
        else { return nil }
        return AgentIdentifiers(teamID: teamID, prefix: prefix)
    }

    public var app: String { prefix }
    public var daemon: String { prefix + ".daemon" }
    public var daemonMachService: String { prefix + ".daemon.xpc" }
    public var filter: String { prefix + ".filter" }
    public var filterMachService: String { teamID + "." + prefix + ".filter.xpc" }
    public var modifyRight: String { prefix + ".modify-protection" }
    public var readAllRight: String { prefix + ".read-all-activity" }

    public func requirement(forSigningID id: String) -> String {
        #"anchor apple generic and certificate leaf[subject.OU] = "\#(teamID)" and identifier "\#(id)""#
    }
}
