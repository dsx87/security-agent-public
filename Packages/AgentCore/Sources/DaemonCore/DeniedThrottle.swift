import Foundation

/// Lets through one `denied` audit entry per (caller UID, action) per 60 seconds. UIDs come from the audit token
/// and actions are a fixed set, so the dictionary stays small.
public struct DeniedThrottle: Sendable {
    public static let window: Duration = .seconds(60)

    private struct Key: Hashable {
        let uid: UInt32?
        let action: String
    }

    private var lastRecorded: [Key: ContinuousClock.Instant] = [:]

    public init() {}

    /// True when an entry may be written now; then `now` starts a new window for this caller and action.
    public mutating func shouldRecord(uid: UInt32?, action: String, now: ContinuousClock.Instant) -> Bool {
        let key = Key(uid: uid, action: action)
        if let last = lastRecorded[key], now < last.advanced(by: Self.window) { return false }
        lastRecorded[key] = now
        return true
    }
}
