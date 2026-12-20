import Foundation

/// A file path pattern: `*` matches within one component, `**` as a whole component zero or more components, and a
/// leading `~` the given home. Case-insensitive; empty components (`//`, a trailing `/`) are ignored.
public struct PathGlob: Sendable {
    private enum Segment: Sendable {
        case anyComponents
        case glob([Character])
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

    /// A path split and lowercased once, to match against many globs.
    public struct Prepared: Sendable {
        fileprivate let parts: [[Character]]

        public init(_ path: String) {
            parts = PathGlob.components(path).map { Array($0) }
        }
    }

    /// Without a home, a `~` pattern never matches. A pattern under `/tmp`, `/var` or `/etc` also matches the same path
    /// under `/private`, since `eslogger` reports resolved paths.
    public func matches(_ path: String, home: String?) -> Bool {
        matches(Prepared(path), home: home.map(Prepared.init))
    }

    public func matches(_ path: Prepared, home: Prepared?) -> Bool {
        var homeParts: [[Character]] = []
        if startsAtHome {
            guard let home else { return false }
            // A `*` in the home path is not supported: it acts as a wildcard.
            homeParts = home.parts
        }
        let parts = path.parts
        if mayMatch(homeParts, parts[...]), Self.matches(pattern(homeParts)[...], parts[...]) { return true }
        guard parts.first == Self.privateName, let first = homeParts.first.map(Segment.glob) ?? segments.first,
              Self.isPrivateAliased(first), mayMatch(homeParts, parts.dropFirst())
        else { return false }
        return Self.matches(pattern(homeParts)[...], parts.dropFirst())
    }

    private static let privateName = Array("private")

    private func pattern(_ homeParts: [[Character]]) -> [Segment] {
        homeParts.map { .glob($0) } + segments
    }

    /// A cheap necessary condition: each glob before the first `**` and after the last one matches the path component
    /// at the same offset from that end.
    private func mayMatch(_ homeParts: [[Character]], _ parts: ArraySlice<[Character]>) -> Bool {
        let count = homeParts.count + segments.count
        func segment(_ i: Int) -> Segment { i < homeParts.count ? .glob(homeParts[i]) : segments[i - homeParts.count] }
        var lead = 0
        while lead < count, case .glob(let chars) = segment(lead) {
            guard lead < parts.count, Self.componentMatches(chars, parts[parts.startIndex + lead]) else { return false }
            lead += 1
        }
        if lead == count { return parts.count == count }
        var trail = 0
        while trail < count - lead, case .glob(let chars) = segment(count - 1 - trail) {
            guard trail < parts.count - lead, Self.componentMatches(chars, parts[parts.endIndex - 1 - trail]) else {
                return false
            }
            trail += 1
        }
        return true
    }

    private static func components(_ text: String) -> [String] {
        text.lowercased().split(separator: "/").map(String.init)
    }

    private static func isPrivateAliased(_ segment: Segment) -> Bool {
        let name: [Character]
        switch segment {
        case .anyComponents: return false
        case .glob(let chars): name = chars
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
