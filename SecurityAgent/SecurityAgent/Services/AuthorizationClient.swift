import Foundation
import Security
import Synchronization

enum AuthorizationClient {
    struct Failure: Error, LocalizedError {
        let status: OSStatus

        var errorDescription: String? {
            switch status {
            case errAuthorizationCanceled: "Authorization was cancelled."
            case errAuthorizationDenied: "Authorization was denied."
            default: "Authorization failed (\(status))."
            }
        }
    }

    /// One reference for the process lifetime: the external form only names it, so freeing it
    /// before the daemon reads the form would make the daemon's check fail.
    private static let session = Mutex<AuthorizationRef?>(nil)

    /// Pre-authorizes `right` and returns the external form for the daemon. Under `authenticate-admin`
    /// (timeout 0) this returns without UI; the daemon's `AuthorizationCopyRights` shows the admin prompt.
    static func externalForm(for right: String) throws -> Data {
        try session.withLock { session throws(Failure) -> Data in
            let authRef: AuthorizationRef
            if let existing = session {
                authRef = existing
            } else {
                var created: AuthorizationRef?
                let status = AuthorizationCreate(nil, nil, [], &created)
                guard status == errAuthorizationSuccess, let created else { throw Failure(status: status) }
                session = created
                authRef = created
            }
            let status = right.withCString { name in
                var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
                return withUnsafeMutablePointer(to: &item) { items in
                    var rights = AuthorizationRights(count: 1, items: items)
                    return AuthorizationCopyRights(
                        authRef, &rights, nil, [.interactionAllowed, .extendRights, .preAuthorize], nil)
                }
            }
            guard status == errAuthorizationSuccess else { throw Failure(status: status) }
            var form = AuthorizationExternalForm()
            let made = AuthorizationMakeExternalForm(authRef, &form)
            guard made == errAuthorizationSuccess else { throw Failure(status: made) }
            return withUnsafeBytes(of: &form) { Data($0) }
        }
    }
}
