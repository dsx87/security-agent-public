import Foundation
import Testing

@testable import PolicyEngine

private let chromeHelper =
    "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/Helpers/"
    + "Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)"

@Test(arguments: [
    (chromeHelper, "/Applications/Google Chrome.app"),
    ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Google Chrome.app"),
    ("/x/Foo.app", "/x/Foo.app"),
    ("/x/Foo.app/", "/x/Foo.app"),
    ("/x/Foo.app/Contents/MacOS/Foo", "/x/Foo.app"),
    ("/a.app/b.app/c", "/a.app"),
    ("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "/System/Applications/Utilities/Terminal.app"),
    ("/Applications/Ünï Çode.app/Contents/MacOS/x", "/Applications/Ünï Çode.app"),
    ("/x/Foo.APP/Contents/MacOS/Foo", "/x/Foo.APP"),
    ("/x/Foo.App/Contents/MacOS/Foo", "/x/Foo.App"),
    ("/x/Foo.aPp/Contents/MacOS/Foo", "/x/Foo.aPp"),
    ("/opt/tool/Helper.app/Contents/MacOS/x", "/opt/tool/Helper.app"),
    ("/x/plain/Foo.app/y/Bar.app/z", "/x/plain/Foo.app"),
])
func outermostFindsTheOutermostAppBundle(path: String, expected: String) {
    #expect(AppBundle.outermost(containing: path) == expected)
}

@Test(arguments: [
    "/usr/bin/curl",
    "",
    "/",
    "/x/Foo.application/Contents/MacOS/Foo",
    "/x/Foo.app.bak/Contents/MacOS/Foo",
    "/x/my.app.dir/tool",
    "/x/app/Contents/MacOS/Foo",
    "/x/Fooapp/Contents/MacOS/Foo",
    "/Applications/Utilities/Terminal",
])
func outermostIsNilWithoutAnAppComponent(path: String) {
    #expect(AppBundle.outermost(containing: path) == nil)
}

@Test func outermostPrefixIsTheLiteralPathPrefixAndKeepsTheCaseOfTheMatchedComponent() {
    let seed: UInt64 = 0xA99B
    var rng = SeededGenerator(seed: seed)
    let plain = ["usr", "Applications", "My Dir", "x.application", "tool.app.bak", "Ünï", "a b", "lib"]
    let suffixes = [".app", ".APP", ".App", ".aPP"]
    for step in 0..<300 {
        let prefix = (0..<Int.random(in: 0...3, using: &rng)).map { _ in rng.pick(plain) }
        let outer = "Outer\(step)" + rng.pick(suffixes)
        let tail = (0..<Int.random(in: 0...4, using: &rng)).map { _ in
            rng.chance(30) ? "Inner" + rng.pick(suffixes) : rng.pick(plain)
        }
        let bundle = "/" + (prefix + [outer]).joined(separator: "/")
        let path = ([bundle] + tail).joined(separator: "/")
        #expect(
            AppBundle.outermost(containing: path) == bundle,
            "seed \(seed) step \(step): \(path)")
        let without = "/" + (prefix + tail.filter { !$0.hasPrefix("Inner") }).joined(separator: "/")
        #expect(AppBundle.outermost(containing: without) == nil, "seed \(seed) step \(step): \(without)")
    }
}
