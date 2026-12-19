import Foundation
import PolicyEngine
import Testing

private func sortedJSON(_ origin: FlowOrigin) throws -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return String(decoding: try encoder.encode(origin), as: UTF8.self)
}

private let curlJSON = #"{"cdhash":"00112233445566778899aabbccddeeff00112233","isPlatform":true,"path":"/usr/bin/curl","signingID":"com.apple.curl","teamID":"TEAM123456","uid":501}"#

private let curlIdentity = ProcessIdentity(
    signingID: "com.apple.curl", teamID: "TEAM123456", cdhash: "00112233445566778899aabbccddeeff00112233",
    isPlatform: true, path: "/usr/bin/curl", uid: 501)

private let agentIdentity = ProcessIdentity(
    signingID: "com.example.agent", teamID: nil, cdhash: nil, isPlatform: false, path: "/Applications/Agent.app",
    uid: 501)

private let agentJSON = #"{"isPlatform":false,"path":"/Applications/Agent.app","signingID":"com.example.agent","uid":501}"#

@Test func flowOriginWithoutLauncherEncodesAsBefore() throws {
    #expect(try sortedJSON(FlowOrigin(process: curlIdentity, app: nil)) == #"{"process":\#(curlJSON)}"#)
    #expect(
        try sortedJSON(FlowOrigin(process: curlIdentity, app: agentIdentity))
            == #"{"app":\#(agentJSON),"process":\#(curlJSON)}"#)
    #expect(try sortedJSON(FlowOrigin(process: curlIdentity, app: nil, launchedBy: nil)) == #"{"process":\#(curlJSON)}"#)
}

@Test func flowOriginWithoutLauncherHasNoLauncherKeyOrNull() throws {
    for origin in [FlowOrigin(process: curlIdentity, app: nil), FlowOrigin(process: curlIdentity, app: agentIdentity)] {
        let text = try sortedJSON(origin)
        #expect(!text.contains("launchedBy"), "\(text)")
        #expect(!text.contains("null"), "\(text)")
    }
}

@Test func flowOriginDecodesWithoutLauncher() throws {
    let withApp = #"{"app":\#(agentJSON),"process":\#(curlJSON)}"#
    let decoded = try JSONDecoder().decode(FlowOrigin.self, from: Data(withApp.utf8))
    #expect(decoded == FlowOrigin(process: curlIdentity, app: agentIdentity))
    #expect(decoded.launchedBy == nil)
    let bare = try JSONDecoder().decode(FlowOrigin.self, from: Data(#"{"process":\#(curlJSON)}"#.utf8))
    #expect(bare == FlowOrigin(process: curlIdentity, app: nil))
    #expect(bare.launchedBy == nil)
}

@Test func flowOriginDecodesAnExplicitNullLauncher() throws {
    let text = #"{"launchedBy":null,"process":\#(curlJSON)}"#
    #expect(try JSONDecoder().decode(FlowOrigin.self, from: Data(text.utf8)).launchedBy == nil)
}

@Test func flowOriginWithLauncherRoundTrips() throws {
    let origin = FlowOrigin(process: curlIdentity, app: nil, launchedBy: agentIdentity)
    let text = try sortedJSON(origin)
    #expect(text == #"{"launchedBy":\#(agentJSON),"process":\#(curlJSON)}"#)
    #expect(try JSONDecoder().decode(FlowOrigin.self, from: Data(text.utf8)) == origin)

    let full = FlowOrigin(process: curlIdentity, app: agentIdentity, launchedBy: agentIdentity)
    let fullText = try sortedJSON(full)
    #expect(fullText == #"{"app":\#(agentJSON),"launchedBy":\#(agentJSON),"process":\#(curlJSON)}"#)
    #expect(try JSONDecoder().decode(FlowOrigin.self, from: Data(fullText.utf8)) == full)
}

@Test func flowOriginsDifferingOnlyByLauncherAreDistinct() {
    let plain = FlowOrigin(process: curlIdentity, app: nil)
    let launched = FlowOrigin(process: curlIdentity, app: nil, launchedBy: agentIdentity)
    #expect(plain != launched)
    #expect(Set([plain, launched]).count == 2, "file rows split by launcher")
    #expect(launched == FlowOrigin(process: curlIdentity, app: nil, launchedBy: agentIdentity))
}

@Test func flowOriginLauncherDefaultsToNil() {
    #expect(FlowOrigin(process: curlIdentity, app: nil).launchedBy == nil)
}
