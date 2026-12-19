import AgentIPC
import DaemonCore
import Foundation
import os
import Security

/// Checks rights against the system authorization database, using the external form the app obtained.
final class SystemAuthorizationChecker: AuthorizationChecking {
    /// Rights whose definition this process wrote; any other right is denied.
    private let definedRights: Set<String>

    init(ids: AgentIdentifiers) {
        let rights = [
            (ids.modifyRight, "SecurityAgent wants to change its protection settings."),
            (ids.readAllRight, "SecurityAgent wants to show network and file activity of all users."),
        ]
        definedRights = Set(rights.compactMap { right, description in
            Self.define(right, description: description) ? right : nil
        })
    }

    func authorize(externalForm: Data, right: String) -> AuthorizationGrant? {
        guard definedRights.contains(right),
              externalForm.count == MemoryLayout<AuthorizationExternalForm>.size
        else { return nil }
        var form = AuthorizationExternalForm()
        withUnsafeMutableBytes(of: &form) { _ = externalForm.copyBytes(to: $0) }
        var authRef: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&form, &authRef) == errAuthorizationSuccess, let authRef else { return nil }
        // The credential belongs to the client; destroying rights here would revoke it.
        defer { AuthorizationFree(authRef, []) }
        let status = right.withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { items in
                var rights = AuthorizationRights(count: 1, items: items)
                return AuthorizationCopyRights(authRef, &rights, nil, [.extendRights, .interactionAllowed], nil)
            }
        }
        guard status == errAuthorizationSuccess else { return nil }
        // Only after CopyRights succeeded: on Cancel, CopyInfo still returns a name (docs/dev-setup.md).
        return AuthorizationGrant(authenticatedAs: Self.username(authRef))
    }

    /// The user who authenticated the rights, if the system reports one.
    private static func username(_ authRef: AuthorizationRef) -> String? {
        var info: UnsafeMutablePointer<AuthorizationItemSet>?
        let status = AuthorizationCopyInfo(authRef, kAuthorizationEnvironmentUsername, &info)
        guard let info else { return nil }
        defer { AuthorizationFreeItemSet(info) }
        guard status == errAuthorizationSuccess, let items = info.pointee.items else { return nil }
        for item in UnsafeBufferPointer(start: items, count: Int(info.pointee.count))
        where String(cString: item.name) == kAuthorizationEnvironmentUsername {
            guard let value = item.value, item.valueLength > 0 else { return nil }
            let bytes = UnsafeRawBufferPointer(start: value, count: item.valueLength)
            let name = String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
            return name.isEmpty ? nil : name
        }
        return nil
    }

    /// Always overwrites: `config.add.` allows any user, so an existing definition may have been planted as `allow`.
    private static func define(_ right: String, description: String) -> Bool {
        var authRef: AuthorizationRef?
        var status = AuthorizationCreate(nil, nil, [], &authRef)
        if status == errAuthorizationSuccess, let authRef {
            status = AuthorizationRightSet(
                authRef, right, kAuthorizationRuleAuthenticateAsAdmin as CFString, description as CFString, nil, nil)
            AuthorizationFree(authRef, [])
        }
        guard status == errAuthorizationSuccess else {
            daemonLog.fault("could not define authorization right \(right, privacy: .public): \(status); denying it")
            return false
        }
        return true
    }
}
