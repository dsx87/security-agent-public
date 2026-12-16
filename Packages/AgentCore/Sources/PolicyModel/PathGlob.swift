import Foundation

/// A file path pattern: `*` matches within one component, `**` as a whole component zero or more components, and a
/// leading `~` the given home. Case-insensitive; empty components (`//`, a trailing `/`) are ignored.
public struct PathGlob: Sendable {
    private enum Segment: Sendable {
        case anyComponents
        case glob([Character])
        case literal([Character])
    }

    private let startsAtHome: Bool
    private let segments: [Segment]

    /// Accepts the same patterns as policy validation.
    public init?(_ pattern: String) {
        guard isValidGlob(pattern) else { return nil }
        var parts = Self.components(pattern)
        startsAtHome = parts.first == "~"
        if startsAtHome { parts.removeFirst() }
        segments = parts.map { $0 == "**" ? .anyComponents : .glob(Array($0)) }
    }

    /// Without a home, a `~` pattern never matches. A pattern under `/tmp`, `/var` or `/etc` also matches the same path
    /// under `/private`, since `eslogger` reports resolved paths.
    public func matches(_ path: String, home: String?) -> Bool {
        var pattern = segments
        if startsAtHome {
            guard let home else { return false }
            pattern = Self.components(home).map { .literal(Array($0)) } + pattern
        }
        let parts = Self.components(path).map { Array($0) }
        if Self.matches(pattern[...], parts[...]) { return true }
        guard parts.first == Array("private"), let first = pattern.first, Self.isPrivateAliased(first) else { return false }
        return Self.matches(pattern[...], parts.dropFirst())
    }

    private static func components(_ text: String) -> [String] {
        text.lowercased().split(separator: "/").map(String.init)
    }

    private static func isPrivateAliased(_ segment: Segment) -> Bool {
        let name: [Character]
        switch segment {
        case .anyComponents: return false
        case .glob(let chars): name = chars
        case .literal(let chars): name = chars
        }
        return name == Array("tmp") || name == Array("var") || name == Array("etc")
    }

    /// `next[j]` is whether the rest of the pattern after the current segment matches `path[j...]`: O(segments × parts).
    private static func matches(_ pattern: ArraySlice<Segment>, _ path: ArraySlice<[Character]>) -> Bool {
        let path = Array(path)
        let count = path.count
        var next = [Bool](repeating: false, count: count + 1)
        next[count] = true
        for segment in pattern.reversed() {
            var current = [Bool](repeating: false, count: count + 1)
            switch segment {
            case .anyComponents:
                current[count] = next[count]
                for j in stride(from: count - 1, through: 0, by: -1) { current[j] = next[j] || current[j + 1] }
            case .glob(let chars):
                for j in 0..<count where next[j + 1] { current[j] = componentMatches(chars, path[j]) }
            case .literal(let chars):
                for j in 0..<count where next[j + 1] { current[j] = chars == path[j] }
            }
            next = current
        }
        return next[0]
    }

    /// Only `*` is special. Backtracks to the last `*` only, so the cost is O(pattern × name).
    private static func componentMatches(_ pattern: [Character], _ name: [Character]) -> Bool {
        var p = 0, n = 0
        var star: Int?
        var resume = 0
        while n < name.count {
            if p < pattern.count, pattern[p] == "*" {
                star = p
                resume = n
                p += 1
            } else if p < pattern.count, pattern[p] == name[n] {
                p += 1
                n += 1
            } else if let star {
                p = star + 1
                resume += 1
                n = resume
            } else {
                return false
            }
        }
        while p < pattern.count, pattern[p] == "*" { p += 1 }
        return p == pattern.count
    }
}
