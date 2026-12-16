import Foundation
import DaemonCore
import PolicyEngine
import PolicyModel
import Testing

private func process(_ signingID: String?, platform: Bool) -> ProcessIdentity {
    ProcessIdentity(
        signingID: signingID, teamID: platform ? nil : "ABCDE12345", cdhash: nil, isPlatform: platform,
        path: "/usr/libexec/test", uid: 501)
}

private func event(_ identity: ProcessIdentity, op: FileOp = .read, _ paths: [String]) -> FileEvent {
    FileEvent(
        process: ProcKey(pid: 100, pidversion: 1), parent: ProcKey(pid: 1, pidversion: 1), identity: identity, op: op,
        paths: paths, at: Date(timeIntervalSince1970: 1_800_000_000), execTarget: nil,
        processStart: Date(timeIntervalSince1970: 1_799_999_000))
}

private let ordinaryFile = "/Users/admin/Documents/notes.txt"

@Test(arguments: [
    "com.apple.mds", "com.apple.mds_stores", "com.apple.mdworker_shared", "com.apple.mdsync",
    "com.apple.mdbulkimport", "com.apple.backupd",
    "com.apple.XProtectFramework.AnalysisService", "com.apple.XProtectFramework.PluginService",
    "com.apple.XProtectFramework.x", "com.apple.XprotectFramework.AnalysisService",
])
func builtInMuteMatchesSigningIDAndPath(signingID: String) {
    let muted = process(signingID, platform: true)
    #expect(MuteList.builtIn.mutes(event(muted, [ordinaryFile])), "\(signingID)")
    #expect(MuteList.builtIn.mutes(muted))
    for op in [FileOp.read, .write, .create, .delete, .exec] {
        #expect(MuteList.builtIn.mutes(event(muted, op: op, [ordinaryFile])), "\(signingID) \(op)")
    }
}

@Test(arguments: [
    "/dev/null", "/dev/ttys001", "/dev/fd/3", "/private/var/db/uuidtext/AB/CDEF0123456789",
    "/private/var/db/uuidtext/dsc/0123", "/private/var/db/uuidtext/x",
])
func builtInMuteMatchesPathForAnyProcess(path: String) {
    let ordinary = process("com.apple.cfprefsd", platform: true)
    let thirdParty = process("com.example.app", platform: false)
    #expect(MuteList.builtIn.mutes(event(ordinary, [path])), "\(path)")
    #expect(MuteList.builtIn.mutes(event(thirdParty, [path])), "\(path)")
    #expect(MuteList.builtIn.mutes(path: path))
}

@Test(arguments: [
    "/devices/x", "/developer/file", "/Users/admin/dev/null", "/private/var/db/uuidtext2/x",
    "/private/var/db/uuid", "/private/var/db/other/file", "/private/var/db", "/tmp/dev/x", ordinaryFile,
    "/private/var/db/dev/null",
])
func builtInMuteDoesNotMatchLookalikePaths(path: String) {
    #expect(!MuteList.builtIn.mutes(event(process("com.apple.cfprefsd", platform: true), [path])), "\(path)")
    #expect(!MuteList.builtIn.mutes(path: path))
}

@Test(arguments: [
    "com.apple.mds", "com.apple.mds_stores", "com.apple.mdworker_shared", "com.apple.mdsync",
    "com.apple.mdbulkimport", "com.apple.backupd", "com.apple.XProtectFramework.AnalysisService",
])
func nonPlatformBinaryWithAMutedSigningIDIsNotMuted(signingID: String) {
    let impostor = process(signingID, platform: false)
    #expect(!MuteList.builtIn.mutes(event(impostor, [ordinaryFile])), "\(signingID)")
    #expect(!MuteList.builtIn.mutes(impostor))
}

@Test(arguments: [
    "com.apple.cfprefsd", "com.apple.mds2", "com.apple.mds_stores2", "com.apple.mdworker", "com.apple.backupd.helper",
    "com.apple.XProtectFramework", "com.apple.XProtectFrameworkX", "mds", "backupd",
    "mds_stores", "mdworker_shared", "com.example.mds", "",
])
func builtInMuteDoesNotMatchOtherSigningIDs(signingID: String) {
    let other = process(signingID, platform: true)
    #expect(!MuteList.builtIn.mutes(event(other, [ordinaryFile])), "\(signingID)")
    #expect(!MuteList.builtIn.mutes(other))
}

@Test func platformBinaryWithoutSigningIDIsNotMuted() {
    #expect(!MuteList.builtIn.mutes(event(process(nil, platform: true), [ordinaryFile])))
}

@Test func renameIsMutedOnlyWhenEveryPathIsMuted() {
    let ordinary = process("com.apple.cfprefsd", platform: true)
    let mutedPath = "/dev/null"
    let otherMutedPath = "/private/var/db/uuidtext/AB/cd"
    func rename(_ paths: [String]) -> FileEvent { event(ordinary, op: .rename, paths) }

    #expect(MuteList.builtIn.mutes(rename([mutedPath, otherMutedPath])))
    #expect(!MuteList.builtIn.mutes(rename([mutedPath, ordinaryFile])))
    #expect(!MuteList.builtIn.mutes(rename([ordinaryFile, mutedPath])))
    #expect(!MuteList.builtIn.mutes(rename([ordinaryFile, "/Users/admin/other"])))
}

@Test func renameByAMutedIdentityIsMutedWhateverTheTargetPaths() {
    let spotlight = process("com.apple.mds", platform: true)
    #expect(MuteList.builtIn.mutes(event(spotlight, op: .rename, [ordinaryFile, "/Users/admin/other"])))
    let impostor = process("com.apple.mds", platform: false)
    #expect(!MuteList.builtIn.mutes(event(impostor, op: .rename, [ordinaryFile, "/Users/admin/other"])))
}

@Test func emptyMuteListMutesNothing() {
    let list = MuteList()
    #expect(!list.mutes(event(process("com.apple.mds", platform: true), ["/dev/null"])))
    #expect(!list.mutes(path: "/dev/null"))
}

@Test func customEntriesMuteBesideTheBuiltInOnes() throws {
    let glob = try #require(PathGlob("/Users/admin/Library/Caches/**"))
    let list = MuteList(signingIDs: ["com.apple.photoanalysisd"], signingIDPrefixes: ["com.apple.Spotlight."], paths: [glob])
    #expect(list.mutes(event(process("com.apple.photoanalysisd", platform: true), [ordinaryFile])))
    #expect(list.mutes(event(process("com.apple.Spotlight.Helper", platform: true), [ordinaryFile])))
    #expect(!list.mutes(event(process("com.apple.photoanalysisd", platform: false), [ordinaryFile])))
    #expect(list.mutes(event(process("com.example.app", platform: false), ["/Users/admin/Library/Caches/x/y"])))
    #expect(!list.mutes(event(process("com.example.app", platform: false), [ordinaryFile])))
    #expect(!list.mutes(event(process("com.apple.mds", platform: true), [ordinaryFile])))
}
