import Foundation
import Security

/// Code-signing identities of static code. Makes blocking Security calls.
public enum CodeIdentity {
    /// Nil when the code at `path` cannot be read or has no signing information.
    public static func identity(of path: String, uid: UInt32) -> ProcessIdentity? {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &staticCode) == errSecSuccess,
              let staticCode
        else { return nil }
        return identity(of: staticCode, uid: uid)
    }

    /// The outermost `.app` bundle around the process, if it is not the process itself.
    public static func enclosingApp(of process: ProcessIdentity) -> ProcessIdentity? {
        guard let bundle = AppBundle.outermost(containing: process.path), bundle != process.path else { return nil }
        return identity(of: bundle, uid: process.uid)
    }

    public static func identity(of code: SecStaticCode, uid: UInt32) -> ProcessIdentity? {
        var url: CFURL?
        var info: CFDictionary?
        guard SecCodeCopyPath(code, [], &url) == errSecSuccess, let path = (url as URL?)?.path,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
                == errSecSuccess,
              let info = info as? [String: Any]
        else { return nil }
        let cdhash = (info[kSecCodeInfoUnique as String] as? Data)?.map { String(format: "%02x", $0) }.joined()
        let platform = (info[kSecCodeInfoPlatformIdentifier as String] as? NSNumber).map { $0.intValue != 0 } ?? false
        return ProcessIdentity(
            signingID: info[kSecCodeInfoIdentifier as String] as? String,
            teamID: info[kSecCodeInfoTeamIdentifier as String] as? String,
            cdhash: cdhash, isPlatform: platform, path: path, uid: uid)
    }
}
