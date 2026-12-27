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
    /// The filter extension's Info.plist inside the app bundle that `daemonExecutable`
    /// (`<App>.app/Contents/MacOS/<daemon>`) runs from.
    public func filterInfoPlistURL(daemonExecutable: URL) -> URL {
        daemonExecutable.deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Library/SystemExtensions/\(filter).systemextension/Contents/Info.plist")
    }

    /// The filter's `NetworkExtension.NEMachServiceName`. It ends with the filter's short and build versions: after an in-place
    /// upgrade the old filter's job can still hold its name when launchd creates the new job, and a reused name
    /// leaves the new filter without a Mach endpoint until reboot.
    public static func filterMachService(inInfo info: [String: Any]?) -> String? {
        guard let extensionInfo = info?["NetworkExtension"] as? [String: Any],
              let name = extensionInfo["NEMachServiceName"] as? String, !name.isEmpty
        else { return nil }
        return name
    }

    /// `<short version> (<build>)`. The daemon reports it, and the app compares it with the daemon in its own bundle.
    public static func version(inInfo info: [String: Any]?) -> String? {
        guard let short = info?["CFBundleShortVersionString"] as? String,
              let build = info?["CFBundleVersion"] as? String
        else { return nil }
        return "\(short) (\(build))"
    }

    public var modifyRight: String { prefix + ".modify-protection" }
    public var readAllRight: String { prefix + ".read-all-activity" }

    public func requirement(forSigningID id: String) -> String {
        #"anchor apple generic and certificate leaf[subject.OU] = "\#(teamID)" and identifier "\#(id)""#
    }
}
