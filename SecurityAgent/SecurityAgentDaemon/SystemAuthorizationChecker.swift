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
        let log = Logger(subsystem: ids.prefix, category: "daemon")
        let rights = [
            (ids.modifyRight, "SecurityAgent wants to change protection policies."),
            (ids.readAllRight, "SecurityAgent wants to show network activity of all users."),
        ]
        definedRights = Set(rights.compactMap { right, description in
            Self.define(right, description: description, log: log) ? right : nil
        })
    }

    func isAuthorized(externalForm: Data, right: String) -> Bool {
        guard definedRights.contains(right),
              externalForm.count == MemoryLayout<AuthorizationExternalForm>.size
        else { return false }
        var form = AuthorizationExternalForm()
        withUnsafeMutableBytes(of: &form) { _ = externalForm.copyBytes(to: $0) }
        var authRef: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&form, &authRef) == errAuthorizationSuccess, let authRef else { return false }
        // The credential belongs to the client; destroying rights here would revoke it.
        defer { AuthorizationFree(authRef, []) }
        let status = right.withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { items in
                var rights = AuthorizationRights(count: 1, items: items)
                return AuthorizationCopyRights(authRef, &rights, nil, [.extendRights, .interactionAllowed], nil)
            }
        }
        return status == errAuthorizationSuccess
    }

    /// Always overwrites: `config.add.` allows any user, so an existing definition may have been planted as `allow`.
    private static func define(_ right: String, description: String, log: Logger) -> Bool {
        var authRef: AuthorizationRef?
        var status = AuthorizationCreate(nil, nil, [], &authRef)
        if status == errAuthorizationSuccess, let authRef {
            status = AuthorizationRightSet(
                authRef, right, kAuthorizationRuleAuthenticateAsAdmin as CFString, description as CFString, nil, nil)
            AuthorizationFree(authRef, [])
        }
        guard status == errAuthorizationSuccess else {
            log.fault("could not define authorization right \(right, privacy: .public): \(status); denying it")
            return false
        }
        return true
    }
}
