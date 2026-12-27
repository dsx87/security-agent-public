import Foundation
import AgentIPC
import Testing

private let sample = AgentIdentifiers(teamID: "ABCDE12345", prefix: "com.example.sa")

@Test func identifiersDeriveFromPrefixAndTeam() {
    let ids = AgentIdentifiers(teamID: "ABCDE12345", prefix: "com.example.sa")
    #expect(ids.filterMachService == "ABCDE12345.com.example.sa.filter.xpc")
    #expect(ids.requirement(forSigningID: ids.daemon) ==
        #"anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345" and identifier "com.example.sa.daemon""#)
}

@Test func everyDerivedIdentifierMatchesTheDocumentedScheme() {
    #expect(sample.teamID == "ABCDE12345")
    #expect(sample.prefix == "com.example.sa")
    #expect(sample.app == "com.example.sa")
    #expect(sample.daemon == "com.example.sa.daemon")
    #expect(sample.daemonMachService == "com.example.sa.daemon.xpc")
    #expect(sample.filter == "com.example.sa.filter")
    #expect(sample.filterMachService == "ABCDE12345.com.example.sa.filter.xpc")
    #expect(sample.modifyRight == "com.example.sa.modify-protection")
    #expect(sample.readAllRight == "com.example.sa.read-all-activity")
}

@Test func identifiersForTheShippedTeamAndPrefix() {
    let ids = AgentIdentifiers(teamID: "FCLYBXX3KC", prefix: "com.igorpivnyk.SecurityAgent")
    #expect(ids.app == "com.igorpivnyk.SecurityAgent")
    #expect(ids.daemon == "com.igorpivnyk.SecurityAgent.daemon")
    #expect(ids.daemonMachService == "com.igorpivnyk.SecurityAgent.daemon.xpc")
    #expect(ids.filter == "com.igorpivnyk.SecurityAgent.filter")
    #expect(ids.filterMachService == "FCLYBXX3KC.com.igorpivnyk.SecurityAgent.filter.xpc")
    #expect(ids.modifyRight == "com.igorpivnyk.SecurityAgent.modify-protection")
    #expect(ids.readAllRight == "com.igorpivnyk.SecurityAgent.read-all-activity")
}

@Test func daemonMachServiceDoesNotCarryTheTeamIDButFilterMachServiceDoes() {
    // The extension's Mach service must start with the app group (team ID + prefix); the daemon's must not.
    #expect(!sample.daemonMachService.hasPrefix(sample.teamID))
    #expect(sample.filterMachService.hasPrefix(sample.teamID + "." + sample.prefix))
}

@Test func requirementForEachSigningIDHasTheExactShape() {
    #expect(sample.requirement(forSigningID: sample.app) ==
        #"anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345" and identifier "com.example.sa""#)
    #expect(sample.requirement(forSigningID: sample.daemon) ==
        #"anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345" and identifier "com.example.sa.daemon""#)
    #expect(sample.requirement(forSigningID: sample.filter) ==
        #"anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345" and identifier "com.example.sa.filter""#)
}

@Test func requirementUsesTheTeamIDOfTheInstance() {
    let other = AgentIdentifiers(teamID: "ZZZZZ99999", prefix: "com.example.sa")
    #expect(other.requirement(forSigningID: "x") ==
        #"anchor apple generic and certificate leaf[subject.OU] = "ZZZZZ99999" and identifier "x""#)
    #expect(other.requirement(forSigningID: "x") != sample.requirement(forSigningID: "x"))
}

@Test func requirementEmbedsAnArbitrarySigningIDVerbatim() {
    #expect(sample.requirement(forSigningID: "com.apple.curl") ==
        #"anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345" and identifier "com.apple.curl""#)
}

@Test func derivedIdentifiersAreDistinct() {
    let all = [sample.app, sample.daemon, sample.daemonMachService, sample.filter, sample.filterMachService,
               sample.modifyRight, sample.readAllRight]
    #expect(Set(all).count == all.count)
}

@Test func identifiersAreEquatableByTeamAndPrefix() {
    #expect(sample == AgentIdentifiers(teamID: "ABCDE12345", prefix: "com.example.sa"))
    #expect(sample != AgentIdentifiers(teamID: "ABCDE12346", prefix: "com.example.sa"))
    #expect(sample != AgentIdentifiers(teamID: "ABCDE12345", prefix: "com.example.sb"))
}

@Test func identifiersFromTheTestRunnerBundleAreAbsent() {
    // The xctest host has no SATeamID / SABundlePrefix in its Info.plist.
    #expect(AgentIdentifiers.fromMainBundle() == nil)
}

@Test func filterInfoPlistURLPointsInsideTheAppsSystemExtensionsDirectory() {
    let daemon = URL(fileURLWithPath: "/Applications/A.app/Contents/MacOS/SecurityAgentDaemon")
    #expect(sample.filterInfoPlistURL(daemonExecutable: daemon).path ==
        "/Applications/A.app/Contents/Library/SystemExtensions/com.example.sa.filter.systemextension/Contents/Info.plist")
}

@Test func filterInfoPlistURLFollowsTheDaemonsAppNotAFixedLocation() {
    let daemon = URL(fileURLWithPath: "/tmp/build dir/Other.app/Contents/MacOS/SecurityAgentDaemon")
    #expect(sample.filterInfoPlistURL(daemonExecutable: daemon).path ==
        "/tmp/build dir/Other.app/Contents/Library/SystemExtensions/com.example.sa.filter.systemextension/Contents/Info.plist")
}

@Test func filterInfoPlistURLUsesThePrefixOfTheInstance() {
    let daemon = URL(fileURLWithPath: "/X/A.app/Contents/MacOS/SecurityAgentDaemon")
    let other = AgentIdentifiers(teamID: "ZZZZZ99999", prefix: "org.other.app")
    #expect(other.filterInfoPlistURL(daemonExecutable: daemon).path ==
        "/X/A.app/Contents/Library/SystemExtensions/org.other.app.filter.systemextension/Contents/Info.plist")
}

@Test func filterMachServiceInInfoReturnsTheNetworkExtensionName() {
    let info: [String: Any] = [
        "CFBundleIdentifier": "com.example.sa.filter",
        "NetworkExtension": ["NEMachServiceName": "ABCDE12345.com.example.sa.filter.xpc.42", "Other": 1] as [String: Any],
    ]
    #expect(AgentIdentifiers.filterMachService(inInfo: info) == "ABCDE12345.com.example.sa.filter.xpc.42")
}

@Test func filterMachServiceInInfoIsNilForANilDictionary() {
    #expect(AgentIdentifiers.filterMachService(inInfo: nil) == nil)
}

@Test func filterMachServiceInInfoIsNilForAnEmptyDictionary() {
    #expect(AgentIdentifiers.filterMachService(inInfo: [:]) == nil)
}

@Test func filterMachServiceInInfoIsNilWhenNetworkExtensionKeyIsMissing() {
    // The name at the top level must not be picked up.
    #expect(AgentIdentifiers.filterMachService(inInfo: ["NEMachServiceName": "ABCDE12345.x.xpc"]) == nil)
}

@Test func filterMachServiceInInfoIsNilWhenNetworkExtensionIsNotADictionary() {
    #expect(AgentIdentifiers.filterMachService(inInfo: ["NetworkExtension": "ABCDE12345.x.xpc"]) == nil)
    #expect(AgentIdentifiers.filterMachService(inInfo: ["NetworkExtension": ["NEMachServiceName"]]) == nil)
}

@Test func filterMachServiceInInfoIsNilWhenTheNameKeyIsMissing() {
    #expect(AgentIdentifiers.filterMachService(inInfo: ["NetworkExtension": ["NEProviderClasses": [:] as [String: Any]]]) == nil)
    #expect(AgentIdentifiers.filterMachService(inInfo: ["NetworkExtension": [:] as [String: Any]]) == nil)
}

@Test func filterMachServiceInInfoIsNilWhenTheNameIsNotAString() {
    #expect(AgentIdentifiers.filterMachService(inInfo: ["NetworkExtension": ["NEMachServiceName": 42]]) == nil)
    #expect(AgentIdentifiers.filterMachService(inInfo: ["NetworkExtension": ["NEMachServiceName": ["a"]]]) == nil)
}

@Test func filterMachServiceInInfoIsNilWhenTheNameIsEmpty() {
    #expect(AgentIdentifiers.filterMachService(inInfo: ["NetworkExtension": ["NEMachServiceName": ""]]) == nil)
}

@Test func filterMachServiceInInfoReadsAPropertyListRoundTrip() throws {
    let plist: [String: Any] = ["NetworkExtension": ["NEMachServiceName": "T.p.filter.xpc.7"] as [String: Any]]
    let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    let decoded = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
    #expect(AgentIdentifiers.filterMachService(inInfo: decoded) == "T.p.filter.xpc.7")
}

@Test func baseFilterMachServiceIsUnaffectedByTheInfoPlistLookup() {
    #expect(sample.filterMachService == "ABCDE12345.com.example.sa.filter.xpc")
}

@Test func versionJoinsShortVersionAndBuild() {
    let info = ["CFBundleShortVersionString": "1.2", "CFBundleVersion": "6"]
    #expect(AgentIdentifiers.version(inInfo: info) == "1.2 (6)")
}

@Test(arguments: ["CFBundleShortVersionString", "CFBundleVersion"])
func versionNeedsBothKeys(only key: String) {
    #expect(AgentIdentifiers.version(inInfo: [key: "1"]) == nil)
    #expect(AgentIdentifiers.version(inInfo: nil) == nil)
}
