import Foundation

public enum ClientHelloResult: Equatable, Sendable {
    /// The first record is incomplete; `total` is the byte count needed (header + record length).
    case needMore(total: Int)
    /// Lowercased, without a trailing dot, 1–253 characters of `[a-z0-9-.]` in labels of 1–63.
    case serverName(String)
    /// A ClientHello without a usable SNI.
    case noServerName
    case notClientHello
}

/// Reads the SNI host name from the first TLS record of a connection. Only that record is read; every length is
/// checked against the bytes left before it is used, so no input traps.
public enum TLSClientHello {
    public static let maxRecordPayload = 16_384

    private static let recordHeaderSize = 5
    private static let handshakeRecordType = 0x16
    private static let clientHelloType = 1
    private static let serverNameExtension = 0
    private static let hostNameType = 0
    private static let maxNameLength = 253
    private static let maxLabelLength = 63

    public static func parse(_ bytes: Data) -> ClientHelloResult {
        var header = Cursor(bytes, from: bytes.startIndex, to: bytes.endIndex)
        if let type = header.u8(), type != handshakeRecordType { return .notClientHello }
        if let major = header.u8(), major != 0x03 { return .notClientHello }
        guard header.skip(1), let length = header.u16() else { return .needMore(total: recordHeaderSize) }
        guard length <= maxRecordPayload else { return .notClientHello }
        guard header.remaining >= length else { return .needMore(total: recordHeaderSize + length) }

        var record = Cursor(bytes, from: header.index, to: header.index + length)
        guard let handshakeType = record.u8() else { return .noServerName }
        guard handshakeType == clientHelloType else { return .notClientHello }
        guard let handshakeLength = record.u24() else { return .noServerName }
        // A ClientHello split across records is read up to the end of the first one.
        var hello = Cursor(bytes, from: record.index, to: record.index + min(handshakeLength, record.remaining))
        return serverName(in: &hello).map { .serverName($0) } ?? .noServerName
    }

    private static func serverName(in hello: inout Cursor) -> String? {
        guard hello.skip(2 + 32),
            let sessionIDLength = hello.u8(), hello.skip(sessionIDLength),
            let cipherSuitesLength = hello.u16(), hello.skip(cipherSuitesLength),
            let compressionLength = hello.u8(), hello.skip(compressionLength),
            let extensionsLength = hello.u16()
        else { return nil }
        var extensions = Cursor(hello.data, from: hello.index, to: hello.index + min(extensionsLength, hello.remaining))
        while extensions.remaining > 0 {
            guard let type = extensions.u16(), let length = extensions.u16(), var body = extensions.sub(length) else {
                return nil
            }
            if type == serverNameExtension { return hostName(in: &body) }
        }
        return nil
    }

    private static func hostName(in body: inout Cursor) -> String? {
        guard let length = body.u16(), var list = body.sub(length) else { return nil }
        var found: Cursor?
        while list.remaining > 0 {
            guard let type = list.u8(), let length = list.u16(), let entry = list.sub(length) else { return nil }
            if type == hostNameType {
                guard found == nil else { return nil }
                found = entry
            }
        }
        return found.flatMap(validatedName)
    }

    private static func validatedName(_ entry: Cursor) -> String? {
        var name = entry.data[entry.index..<entry.end].map { (0x41...0x5A).contains($0) ? $0 + 0x20 : $0 }
        if name.last == 0x2E { name.removeLast() }
        guard (1...maxNameLength).contains(name.count) else { return nil }
        var labelLength = 0
        for byte in name {
            if byte == 0x2E {
                guard labelLength > 0 else { return nil }
                labelLength = 0
                continue
            }
            let allowed = (0x61...0x7A).contains(byte) || (0x30...0x39).contains(byte) || byte == 0x2D
            guard allowed else { return nil }
            labelLength += 1
            guard labelLength <= maxLabelLength else { return nil }
        }
        guard labelLength > 0 else { return nil }
        return String(decoding: name, as: UTF8.self)
    }
}

/// Big-endian reads within `index..<end` of `data`; indices are absolute, so slices with a non-zero start work.
private struct Cursor {
    let data: Data
    private(set) var index: Int
    let end: Int

    init(_ data: Data, from index: Int, to end: Int) {
        self.data = data
        self.index = index
        self.end = end
    }

    var remaining: Int { end - index }

    mutating func skip(_ count: Int) -> Bool {
        guard count >= 0, count <= remaining else { return false }
        index += count
        return true
    }

    mutating func u8() -> Int? { read(1) }
    mutating func u16() -> Int? { read(2) }
    mutating func u24() -> Int? { read(3) }

    /// The next `count` bytes as a cursor of their own; nil when they run past the end.
    mutating func sub(_ count: Int) -> Cursor? {
        guard count <= remaining else { return nil }
        defer { index += count }
        return Cursor(data, from: index, to: index + count)
    }

    private mutating func read(_ width: Int) -> Int? {
        guard width <= remaining else { return nil }
        var value = 0
        for offset in 0..<width { value = value << 8 | Int(data[index + offset]) }
        index += width
        return value
    }
}
