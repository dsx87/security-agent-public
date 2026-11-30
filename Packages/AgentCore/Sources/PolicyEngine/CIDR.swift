import Foundation
import Network

/// An IPv4 (4 bytes) or IPv6 (16 bytes) address. IPv4-mapped IPv6 addresses are stored as their IPv4 form.
public struct IPAddress: Hashable, Codable, Sendable, CustomStringConvertible {
    public let bytes: [UInt8]

    private static let mappedPrefix: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]

    /// Strict dotted-quad IPv4 (leading zeros are decimal; no inet_aton shorthands) or IPv6 without a zone.
    public init?(_ text: String) {
        let utf8 = text.utf8
        if utf8.contains(UInt8(ascii: ":")) {
            // The allowlist also rejects a "%zone" and NUL, which IPv6Address accepts or silently truncates at.
            guard utf8.allSatisfy({ $0.isHexDigit || $0 == UInt8(ascii: ":") || $0 == UInt8(ascii: ".") }),
                  let v6 = IPv6Address(text)
            else { return nil }
            let raw = [UInt8](v6.rawValue)
            guard raw.count == 16 else { return nil }
            bytes = raw.starts(with: Self.mappedPrefix) ? Array(raw.suffix(4)) : raw
        } else {
            let parts = utf8.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
            guard parts.count == 4 else { return nil }
            var octets: [UInt8] = []
            for part in parts {
                guard (1...3).contains(part.count), part.allSatisfy(\.isASCIIDigit) else { return nil }
                let value = part.reduce(0) { $0 * 10 + Int($1 - UInt8(ascii: "0")) }
                guard value <= 255 else { return nil }
                octets.append(UInt8(value))
            }
            bytes = octets
        }
    }

    public var description: String {
        if bytes.count == 16, let v6 = IPv6Address(Data(bytes)) {
            return "\(v6)"
        }
        return bytes.map(String.init).joined(separator: ".")
    }

    public init(from decoder: any Decoder) throws {
        let text = try decoder.singleValueContainer().decode(String.self)
        guard let address = IPAddress(text) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "invalid IP address"))
        }
        self = address
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(description)
    }
}

/// An address range. A v4 range never contains a v6 address and vice versa.
public struct CIDR: Sendable {
    private let network: [UInt8]
    private let prefixLength: Int

    /// No prefix means a single host. Host bits set in the text are ignored.
    public init?(_ text: String) {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count), let address = IPAddress(String(parts[0])) else { return nil }
        let textMaxPrefix = parts[0].contains(":") ? 128 : 32
        var prefix = textMaxPrefix
        if parts.count == 2 {
            let digits = parts[1].utf8
            guard (1...3).contains(digits.count), digits.allSatisfy(\.isASCIIDigit) else { return nil }
            prefix = digits.reduce(0) { $0 * 10 + Int($1 - UInt8(ascii: "0")) }
            guard prefix <= textMaxPrefix else { return nil }
        }
        // An IPv4-mapped rule address was normalised to 4 bytes, so its v6-scale prefix shrinks to v4 scale.
        if textMaxPrefix == 128 && address.bytes.count == 4 {
            prefix = max(prefix - 96, 0)
        }
        prefixLength = prefix
        network = Self.masked(address.bytes, prefix: prefix)
    }

    public func contains(_ address: IPAddress) -> Bool {
        address.bytes.count == network.count && Self.masked(address.bytes, prefix: prefixLength) == network
    }

    private static func masked(_ bytes: [UInt8], prefix: Int) -> [UInt8] {
        bytes.enumerated().map { index, byte in
            let bitsInByte = min(max(prefix - index * 8, 0), 8)
            return bitsInByte == 0 ? 0 : byte & ~(UInt8.max >> bitsInByte)
        }
    }
}

private extension UInt8 {
    var isHexDigit: Bool {
        isASCIIDigit || (UInt8(ascii: "a")...UInt8(ascii: "f")).contains(self)
            || (UInt8(ascii: "A")...UInt8(ascii: "F")).contains(self)
    }
}
