import Foundation
import PolicyEngine

public enum DisplayName {
    /// The innermost enclosing ".app" bundle name without its extension, else the last path component, else the
    /// signing id, else "unknown".
    public static func forIdentity(_ id: ProcessIdentity) -> String {
        let components = id.path.split(separator: "/")
        for component in components.reversed() where component.suffix(4).lowercased() == ".app" {
            let stem = component.dropLast(4)
            if !stem.isEmpty { return String(stem) }
        }
        if let last = components.last { return String(last) }
        if let signingID = id.signingID, !signingID.isEmpty { return signingID }
        return "unknown"
    }
}
