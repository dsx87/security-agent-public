import Foundation
import FlowAggregation
import PolicyEngine
import Testing

private func name(_ path: String, signingID: String? = nil) -> String {
    DisplayName.forIdentity(identity(path: path, signingID: signingID))
}

@Test func displayNameUsesEnclosingAppBundle() {
    #expect(name("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome") == "Google Chrome")
}

@Test func displayNameUsesTheInnermostAppForANestedHelper() {
    let helper =
        "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/Helpers/"
        + "Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
    #expect(name(helper) == "Google Chrome Helper")
}

@Test func displayNameUsesTheInnermostAppEvenWhenTheExecutableNameDiffers() {
    #expect(name("/Applications/Outer.app/Contents/Library/LoginItems/Inner.app/Contents/MacOS/launcher") == "Inner")
}

@Test func displayNameStripsOnlyTheFinalAppExtension() {
    #expect(name("/Applications/My.App.app/Contents/MacOS/x") == "My.App")
}

@Test func displayNameKeepsSpacesAndUnicode() {
    #expect(name("/Applications/Café 日本.app/Contents/MacOS/x") == "Café 日本")
}

@Test func displayNameForAPathEndingInTheAppItself() {
    #expect(name("/Applications/Safari.app") == "Safari")
    #expect(name("/Applications/Safari.app/") == "Safari")
}

@Test func displayNameFallsBackToTheLastPathComponentWithoutAnApp() {
    #expect(name("/usr/bin/curl") == "curl")
    #expect(name("/usr/bin/curl", signingID: "com.apple.curl") == "curl")
}

@Test func displayNameIgnoresDirectoriesThatMerelyContainApp() {
    #expect(name("/opt/Foo.app.bak/bin/tool") == "tool")
    #expect(name("/opt/app/bin/tool") == "tool")
    #expect(name("/opt/Foo.application/bin/tool") == "tool")
}

@Test func displayNameForARelativePathIsThatPath() {
    #expect(name("tool") == "tool")
}

@Test func displayNameToleratesRepeatedSlashes() {
    #expect(name("//usr//bin//curl") == "curl")
}

@Test func displayNameFallsBackToTheSigningIDForAnEmptyPath() {
    #expect(name("", signingID: "com.example.daemon") == "com.example.daemon")
}

@Test func displayNameFallsBackToTheSigningIDForTheRootPath() {
    #expect(name("/", signingID: "com.example.daemon") == "com.example.daemon")
}

@Test func displayNameIsUnknownForAnEmptyPathWithoutSigningID() {
    #expect(name("") == "unknown")
}

@Test func displayNameIsUnknownForTheRootPathWithoutSigningID() {
    #expect(name("/") == "unknown")
}

@Test func displayNameOfAnUnknownIdentityIsUnknown() {
    #expect(DisplayName.forIdentity(.unknown(uid: 0)) == "unknown")
}

@Test func displayNameWithUserAppendsTheAccountName() {
    #expect(DisplayName.withUser("Safari", uid: 503, userName: "tester") == "Safari — tester")
}

@Test func displayNameWithUserFallsBackToTheUID() {
    #expect(DisplayName.withUser("Safari", uid: 777, userName: nil) == "Safari — uid 777")
}

@Test func userNameResolvesRootAndRejectsAnUnknownUID() {
    #expect(DisplayName.userName(uid: 0) == "root")
    #expect(DisplayName.userName(uid: 4_000_000_000) == nil)
}
