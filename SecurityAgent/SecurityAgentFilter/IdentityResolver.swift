import Darwin
import FilterCore
import Foundation
import os
import PolicyEngine
import Security

/// Code-signing identities for a flow's process and its responsible app. Makes blocking Security calls.
enum IdentityResolver {
    /// Nil when the process token cannot be resolved.
    static func resolve(_ tokens: FlowTokens) -> FlowOrigin? {
        guard let process = identity(auditToken: tokens.processToken) else {
            filterLog.debug("could not resolve a flow's process identity")
            return nil
        }
        let app: ProcessIdentity?
        if let appToken = tokens.appToken, let tokenApp = identity(auditToken: appToken), tokenApp != process {
            app = tokenApp
        } else {
            app = CodeIdentity.enclosingApp(of: process)
        }
        filterLog.debug("""
            resolved process \(process.signingID ?? "unsigned", privacy: .private) \
            team \(process.teamID ?? "none", privacy: .private) at \(process.path, privacy: .private); \
            app \(app?.signingID ?? "none", privacy: .private) team \(app?.teamID ?? "none", privacy: .private) \
            at \(app?.path ?? "none", privacy: .private)
            """)
        return FlowOrigin(process: process, app: app)
    }

    private static func identity(auditToken data: Data) -> ProcessIdentity? {
        guard data.count == MemoryLayout<audit_token_t>.size else { return nil }
        let token = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        var code: SecCode?
        let attributes = [kSecGuestAttributeAudit: data] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        return CodeIdentity.identity(of: staticCode, uid: audit_token_to_euid(token))
    }
}
