import Foundation

/// `*` matches every name, `*.example.com` one or more leading labels, anything else one exact name; case-insensitive.
public struct HostPattern: Sendable {
    private enum Kind: Sendable {
        case any
        case subdomains(of: String)
        case exact(String)
    }

    private let kind: Kind

    /// Accepts the same patterns as policy validation.
    public init?(_ text: String) {
        if text == "*" {
            kind = .any
            return
        }
        let isWildcard = text.hasPrefix("*.")
        let name = isWildcard ? String(text.dropFirst(2)) : text
        let bytes = name.utf8
        guard (1...253).contains(bytes.count),
              bytes.allSatisfy({ $0.isASCIILetterOrDigit || $0 == UInt8(ascii: "-") || $0 == UInt8(ascii: ".") }),
              !bytes.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false).contains(where: \.isEmpty)
        else { return nil }
        let lowered = name.lowercased()
        kind = isWildcard ? .subdomains(of: lowered) : .exact(lowered)
    }

    /// One trailing dot (a fully qualified name) is ignored.
    public func matches(_ hostname: String) -> Bool {
        let host = (hostname.hasSuffix(".") ? String(hostname.dropLast()) : hostname).lowercased()
        switch kind {
        case .any:
            return true
        case .subdomains(let suffix):
            let dotted = "." + suffix
            return host.utf8.count > dotted.utf8.count && host.hasSuffix(dotted)
        case .exact(let name):
            return host == name
        }
    }

    /// A flow without a hostname matches only `*`.
    public func matches(optional hostname: String?) -> Bool {
        if case .any = kind { return true }
        guard let hostname else { return false }
        return matches(hostname)
    }
}

extension UInt8 {
    var isASCIIDigit: Bool { (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(self) }

    var isASCIILetterOrDigit: Bool {
        isASCIIDigit || (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(self)
            || (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(self)
    }
}
