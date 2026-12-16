import Foundation
import DaemonCore
import PolicyEngine
import Synchronization
import Testing

// MARK: - CodePath.normalized

@Test(arguments: [
    ("/Applications/Safari.app/Contents/MacOS/Safari", "/Applications/Safari.app"),
    ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Google Chrome.app"),
    ("/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
     "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc"),
    ("/Applications/Foo.app/Contents/PlugIns/Share.appex/Contents/MacOS/Share",
     "/Applications/Foo.app/Contents/PlugIns/Share.appex"),
    ("/Library/SystemExtensions/ABC/com.example.ext.systemextension/Contents/MacOS/com.example.ext",
     "/Library/SystemExtensions/ABC/com.example.ext.systemextension"),
    ("/Users/админ/Приложения/Тест.app/Contents/MacOS/Тест", "/Users/админ/Приложения/Тест.app"),
])
func bundleMainExecutableBecomesBundle(executable: String, bundle: String) {
    #expect(CodePath.normalized(executable: executable) == bundle)
}

@Test func helperAppBecomesHelperBundle() {
    let helper = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/126/Helpers/Google Chrome Helper (Renderer).app"
    #expect(CodePath.normalized(executable: helper + "/Contents/MacOS/Google Chrome Helper (Renderer)") == helper)
}

@Test(arguments: [
    "/usr/bin/curl",
    "/bin/bash",
    "/opt/homebrew/bin/node",
    "/Applications/Foo.app/Contents/Resources/tool",
    "/Applications/Foo.app/Contents/MacOS",
    "/Applications/Foo.app/Contents/MacOS/",
    "/Applications/Foo.app/Contents/Info.plist",
    "/opt/Foo/Contents/MacOS/Foo",
    "/Applications/Foo.app/MacOS/Foo",
    "/Applications/Foo.app/Contents/Library/MacOS/Foo",
    "/Users/admin/Contents/MacOS/tool",
    "Foo.app",
    "/",
    "",
])
func plainBinaryUnchanged(path: String) {
    #expect(CodePath.normalized(executable: path) == path)
}

@Test func nestedContentsMacOSUsesInnermost() {
    #expect(CodePath.normalized(
        executable: "/Applications/Outer.app/Contents/Library/LoginItems/Inner Helper.app/Contents/MacOS/Inner Helper")
        == "/Applications/Outer.app/Contents/Library/LoginItems/Inner Helper.app")
    #expect(CodePath.normalized(executable: "/A.app/Contents/MacOS/B.app/Contents/MacOS/tool")
        == "/A.app/Contents/MacOS/B.app")
}

@Test func osCryptexPathsMapBackToTheirSystemPath() {
    let webContent = "System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc"
    for prefix in ["/System/Volumes/Preboot/Cryptexes/OS/", "/System/Volumes/Preboot/Cryptexes/Incoming/OS/"] {
        #expect(CodePath.normalized(executable: "\(prefix)\(webContent)/Contents/MacOS/com.apple.WebKit.WebContent")
            == "/\(webContent)", "\(prefix)")
        #expect(CodePath.normalized(executable: "\(prefix)usr/libexec/webinspectord") == "/usr/libexec/webinspectord",
                "\(prefix)")
    }
}

@Test func appCryptexIsNotRewritten() {
    #expect(CodePath.normalized(
        executable: "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari")
        == "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app")
    #expect(CodePath.normalized(executable: "/System/Volumes/Preboot/Cryptexes/App/usr/bin/tool")
        == "/System/Volumes/Preboot/Cryptexes/App/usr/bin/tool")
}

@Test(arguments: [
    "/System/Volumes/Preboot/Cryptexes/OS",
    "/System/Volumes/Preboot/Cryptexes/OSX/usr/bin/tool",
    "/System/Volumes/Preboot/Cryptexes/Incoming/OSX/usr/bin/tool",
    "/Users/admin/System/Volumes/Preboot/Cryptexes/OS/usr/bin/tool",
    "/System/Volumes/Preboot/Cryptexes/Incoming/App/usr/bin/tool",
])
func cryptexLookalikesAreNotRewritten(path: String) {
    #expect(CodePath.normalized(executable: path) == path)
}

@Test func bundlePathRuleHoldsForGeneratedPaths() {
    let seedText = "0xC0DE9A7"
    var rng = SeededGenerator(seed: 0xC0DE_9A7)
    let words = ["usr", "Applications", "My App", "тест", "日本", "a.b", "x y", "lib", "Library", "v1.2", "é", "Frameworks"]
    let extensions = ["app", "xpc", "appex", "systemextension", "App", "bundle"]
    func directory() -> String {
        "/" + (0..<rng.int(0..<5)).map { _ in rng.pick(words) }.joined(separator: "/")
    }
    for round in 0..<500 {
        let base = directory() == "/" ? "" : directory()
        let name = rng.pick(words).replacingOccurrences(of: ".", with: "_") + "." + rng.pick(extensions)
        let bundle = base + "/" + name
        let executable = rng.pick(words).replacingOccurrences(of: "/", with: "_")
        #expect(
            CodePath.normalized(executable: bundle + "/Contents/MacOS/" + executable) == bundle,
            "round \(round), seed \(seedText): \(bundle)")

        let unrelated = base + "/" + rng.pick(words) + "/" + executable
        #expect(CodePath.normalized(executable: unrelated) == unrelated, "round \(round), seed \(seedText): \(unrelated)")
    }
}

// MARK: - EnclosingAppCache

private final class LookupLog: Sendable {
    private let state = Mutex<[String: Int]>([:])
    private let argumentUIDs = Mutex<[UInt32]>([])
    func record(_ bundle: String, uid: UInt32) {
        state.withLock { $0[bundle, default: 0] += 1 }
        argumentUIDs.withLock { $0.append(uid) }
    }
    func calls(_ bundle: String) -> Int { state.withLock { $0[bundle] ?? 0 } }
    var total: Int { state.withLock { $0.values.reduce(0, +) } }
    var uids: [UInt32] { argumentUIDs.withLock { $0 } }
}

private func executable(in bundle: String, uid: UInt32 = 501) -> ProcessIdentity {
    let name = (bundle as NSString).lastPathComponent.replacingOccurrences(of: ".app", with: "")
    return ProcessIdentity(
        signingID: "com.test.\(name).helper", teamID: nil, cdhash: nil, isPlatform: false,
        path: bundle + "/Contents/MacOS/" + name, uid: uid)
}

private func appIdentity(_ bundle: String, uid: UInt32 = 0) -> ProcessIdentity {
    ProcessIdentity(
        signingID: "com.test.app", teamID: "ABCDE12345", cdhash: "00112233445566778899aabbccddeeff00112233",
        isPlatform: false, path: bundle, uid: uid)
}

@Test func appCacheStampsCallerUID() {
    let log = LookupLog()
    let cache = EnclosingAppCache { bundle, uid in
        log.record(bundle, uid: uid)
        return appIdentity(bundle, uid: 0)
    }
    let bundle = "/Applications/Foo.app"
    let first = cache.app(of: executable(in: bundle, uid: 501))
    let second = cache.app(of: executable(in: bundle, uid: 502))
    #expect(first == appIdentity(bundle, uid: 501))
    #expect(second == appIdentity(bundle, uid: 502))
    #expect(log.total == 1)
    #expect(log.uids == [501])
}

@Test func appCacheLooksUpTheOutermostApp() {
    let log = LookupLog()
    let cache = EnclosingAppCache { bundle, uid in
        log.record(bundle, uid: uid)
        return appIdentity(bundle)
    }
    let helper = ProcessIdentity(
        signingID: "com.test.helper", teamID: nil, cdhash: nil, isPlatform: false,
        path: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper", uid: 501)
    #expect(cache.app(of: helper)?.path == "/Applications/Foo.app")
    #expect(log.calls("/Applications/Foo.app") == 1)
    #expect(log.total == 1)
}

@Test func appCacheReturnsNilWithoutLookupForCodeOutsideAnyApp() {
    let log = LookupLog()
    let cache = EnclosingAppCache { bundle, uid in
        log.record(bundle, uid: uid)
        return appIdentity(bundle)
    }
    let curl = ProcessIdentity(signingID: "com.apple.curl", teamID: nil, cdhash: nil, isPlatform: true, path: "/usr/bin/curl", uid: 501)
    let theApp = ProcessIdentity(signingID: "com.test.app", teamID: nil, cdhash: nil, isPlatform: false, path: "/Applications/Foo.app", uid: 501)
    #expect(cache.app(of: curl) == nil)
    #expect(cache.app(of: theApp) == nil)
    #expect(log.total == 0)
}

@Test func appCacheKeepsOneEntryPerBundleNotPerProcess() {
    let log = LookupLog()
    let cache = EnclosingAppCache { bundle, uid in
        log.record(bundle, uid: uid)
        return appIdentity(bundle)
    }
    let bundle = "/Applications/Foo.app"
    let one = executable(in: bundle)
    var other = one
    other.path = bundle + "/Contents/XPCServices/Svc.xpc/Contents/MacOS/Svc"
    other.signingID = "com.test.svc"
    #expect(cache.app(of: one) != nil)
    #expect(cache.app(of: other) != nil)
    #expect(log.total == 1)
}

@Test func appCacheEvictsOldestPastCap() {
    let log = LookupLog()
    let cache = EnclosingAppCache(limit: 2) { bundle, uid in
        log.record(bundle, uid: uid)
        return appIdentity(bundle)
    }
    let a = executable(in: "/Applications/A.app")
    let b = executable(in: "/Applications/B.app")
    let c = executable(in: "/Applications/C.app")

    _ = cache.app(of: a)
    _ = cache.app(of: b)
    _ = cache.app(of: a)
    _ = cache.app(of: b)
    #expect(log.total == 2, "two bundles fit in a cache of two")

    _ = cache.app(of: c)
    #expect(log.total == 3)
    _ = cache.app(of: b)
    _ = cache.app(of: c)
    #expect(log.total == 3, "the two newest entries stay cached")
    _ = cache.app(of: a)
    #expect(log.calls("/Applications/A.app") == 2, "the oldest entry was evicted and is looked up again")
}

@Test func appCacheRemembersFailedLookup() {
    let log = LookupLog()
    let cache = EnclosingAppCache { bundle, uid in
        log.record(bundle, uid: uid)
        return nil
    }
    let bundle = "/Applications/Broken.app"
    #expect(cache.app(of: executable(in: bundle, uid: 501)) == nil)
    #expect(cache.app(of: executable(in: bundle, uid: 501)) == nil)
    #expect(cache.app(of: executable(in: bundle, uid: 502)) == nil)
    #expect(log.total == 1)
}

@Test func appCacheFailedLookupDoesNotPoisonOtherBundles() {
    let log = LookupLog()
    let cache = EnclosingAppCache { bundle, uid in
        log.record(bundle, uid: uid)
        return bundle.hasSuffix("Broken.app") ? nil : appIdentity(bundle)
    }
    #expect(cache.app(of: executable(in: "/Applications/Broken.app")) == nil)
    #expect(cache.app(of: executable(in: "/Applications/Fine.app"))?.path == "/Applications/Fine.app")
    #expect(cache.app(of: executable(in: "/Applications/Broken.app")) == nil)
    #expect(log.total == 2)
}

@Test func appCacheLooksUpAgainAfterTTL() {
    let log = LookupLog()
    let clock = Mutex(Date(timeIntervalSince1970: 1_000_000))
    let hashes = Mutex(["aa", "bb"])
    let cache = EnclosingAppCache(ttl: 600, now: { clock.withLock { $0 } }) { bundle, uid in
        log.record(bundle, uid: uid)
        var app = appIdentity(bundle)
        app.cdhash = hashes.withLock { $0.removeFirst() }
        return app
    }
    let process = executable(in: "/Applications/Foo.app")
    #expect(cache.app(of: process)?.cdhash == "aa")
    clock.withLock { $0 += 599 }
    #expect(cache.app(of: process)?.cdhash == "aa")
    #expect(log.total == 1)
    clock.withLock { $0 += 2 }
    #expect(cache.app(of: process)?.cdhash == "bb")
    #expect(log.total == 2)
}

@Test func appCacheRetriesFailedLookupAfterTTL() {
    let log = LookupLog()
    let clock = Mutex(Date(timeIntervalSince1970: 1_000_000))
    let cache = EnclosingAppCache(ttl: 600, now: { clock.withLock { $0 } }) { bundle, uid in
        log.record(bundle, uid: uid)
        return log.total == 1 ? nil : appIdentity(bundle)
    }
    let bundle = "/Applications/Foo.app"
    #expect(cache.app(of: executable(in: bundle)) == nil)
    clock.withLock { $0 += 599 }
    #expect(cache.app(of: executable(in: bundle)) == nil)
    #expect(log.total == 1)
    clock.withLock { $0 += 2 }
    #expect(cache.app(of: executable(in: bundle))?.path == bundle)
    #expect(log.total == 2)
}
