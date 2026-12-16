import Foundation
import PolicyEngine
import PolicyModel

/// A process instance: `pidversion` changes on every exec, so a reused pid never collides.
public struct ProcKey: Hashable, Sendable {
    public var pid: Int32
    public var pidversion: UInt32

    public init(pid: Int32, pidversion: UInt32) {
        self.pid = pid
        self.pidversion = pidversion
    }
}

/// The image an `exec` starts.
public struct ExecTarget: Equatable, Sendable {
    public var process: ProcKey
    public var identity: ProcessIdentity

    public init(process: ProcKey, identity: ProcessIdentity) {
        self.process = process
        self.identity = identity
    }
}

public struct FileEvent: Equatable, Sendable {
    public var process: ProcKey
    public var parent: ProcKey
    /// For `exec`, the image that called exec.
    public var identity: ProcessIdentity
    public var op: FileOp
    /// `[source, destination]` for `rename`; the target's executable for `exec`.
    public var paths: [String]
    public var at: Date
    public var execTarget: ExecTarget?
    public var processStart: Date

    public init(
        process: ProcKey, parent: ProcKey, identity: ProcessIdentity, op: FileOp, paths: [String], at: Date,
        execTarget: ExecTarget?, processStart: Date
    ) {
        self.process = process
        self.parent = parent
        self.identity = identity
        self.op = op
        self.paths = paths
        self.at = at
        self.execTarget = execTarget
        self.processStart = processStart
    }
}

/// Decodes one `eslogger` JSON line. Hostile input: never traps, reads only the fields it uses.
public enum ESLoggerDecoder {
    public enum Decoded: Equatable, Sendable {
        case event(FileEvent)
        case ignored
        case failed
    }

    private static let decoder = JSONDecoder()

    public static func decode(_ line: Data) -> Decoded {
        guard let envelope = try? decoder.decode(Envelope.self, from: line) else { return .failed }
        return envelope.event.map(Decoded.event) ?? .ignored
    }
}

/// Swift's JSONDecoder skips the keys a type does not declare, so `env`, `args` and `stat` are never materialized.
private struct Envelope: Decodable {
    let event: FileEvent?

    private enum Keys: String, CodingKey { case event, process, time }
    private enum Kind: String, CodingKey { case open, close, create, unlink, rename, exec }

    init(from decoder: any Decoder) throws {
        let line = try decoder.container(keyedBy: Keys.self)
        let kinds = try line.nestedContainer(keyedBy: Kind.self, forKey: .event)
        let op: FileOp
        var paths: [String]
        var target: ProcessRecord?
        if kinds.contains(.open) {
            let open = try kinds.decode(Open.self, forKey: .open)
            guard open.fflag & fread != 0 else { event = nil; return }
            (op, paths) = (.read, [open.file.path])
        } else if kinds.contains(.close) {
            let close = try kinds.decode(Close.self, forKey: .close)
            guard close.modified else { event = nil; return }
            (op, paths) = (.write, [close.target.path])
        } else if kinds.contains(.create) {
            (op, paths) = (.create, [try kinds.decode(Create.self, forKey: .create).destination.path])
        } else if kinds.contains(.unlink) {
            (op, paths) = (.delete, [try kinds.decode(Unlink.self, forKey: .unlink).target.path])
        } else if kinds.contains(.rename) {
            let rename = try kinds.decode(Rename.self, forKey: .rename)
            (op, paths) = (.rename, [rename.source.path, rename.destination.path])
        } else if kinds.contains(.exec) {
            let exec = try kinds.decode(Exec.self, forKey: .exec)
            (op, paths, target) = (.exec, [exec.target.executable.path], exec.target)
        } else {
            event = nil
            return
        }
        let process = try line.decode(ProcessRecord.self, forKey: .process)
        let at = try ISO8601Time.date(line.decode(String.self, forKey: .time), in: line, key: .time)
        event = FileEvent(
            process: process.key, parent: process.parentKey, identity: process.identity, op: op, paths: paths, at: at,
            execTarget: target.map { ExecTarget(process: $0.key, identity: $0.identity) },
            processStart: process.start)
    }
}

private let fread: Int64 = 0x1

private struct PathField: Decodable {
    let path: String
}

private struct Open: Decodable {
    let fflag: Int64
    let file: PathField
}

private struct Close: Decodable {
    let modified: Bool
    let target: PathField
}

private struct Unlink: Decodable {
    let target: PathField
}

private struct Create: Decodable {
    let destination: Destination

    private enum Keys: String, CodingKey { case destination, destinationType = "destination_type" }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        destination = try Destination(c, typeKey: .destinationType, valueKey: .destination)
    }
}

private struct Rename: Decodable {
    let source: PathField
    let destination: Destination

    private enum Keys: String, CodingKey { case source, destination, destinationType = "destination_type" }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        source = try c.decode(PathField.self, forKey: .source)
        destination = try Destination(c, typeKey: .destinationType, valueKey: .destination)
    }
}

/// `destination_type` 0 is `existing_file {path}`, 1 is `new_path {dir {path}, filename}`.
private struct Destination {
    let path: String

    private enum Keys: String, CodingKey { case existingFile = "existing_file", newPath = "new_path" }

    private struct NewPath: Decodable {
        let dir: PathField
        let filename: String
    }

    init<K: CodingKey>(_ container: KeyedDecodingContainer<K>, typeKey: K, valueKey: K) throws {
        let union = try container.nestedContainer(keyedBy: Keys.self, forKey: valueKey)
        switch try container.decode(Int.self, forKey: typeKey) {
        case 0:
            path = try union.decode(PathField.self, forKey: .existingFile).path
        case 1:
            let new = try union.decode(NewPath.self, forKey: .newPath)
            path = new.dir.path.hasSuffix("/") ? new.dir.path + new.filename : new.dir.path + "/" + new.filename
        default:
            throw DecodingError.dataCorruptedError(
                forKey: typeKey, in: container, debugDescription: "unknown destination_type")
        }
    }
}

private struct Exec: Decodable {
    let target: ProcessRecord
}

private struct ProcessRecord: Decodable {
    let key: ProcKey
    let parentKey: ProcKey
    let identity: ProcessIdentity
    let start: Date
    let executable: PathField

    private enum Keys: String, CodingKey {
        case auditToken = "audit_token", parentAuditToken = "parent_audit_token", executable
        case signingID = "signing_id", teamID = "team_id", cdhash, isPlatform = "is_platform_binary"
        case startTime = "start_time"
    }

    private struct Token: Decodable {
        let pid: Int32
        let pidversion: UInt32
        let euid: UInt32
    }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        let token = try c.decode(Token.self, forKey: .auditToken)
        let parent = try c.decode(Token.self, forKey: .parentAuditToken)
        executable = try c.decode(PathField.self, forKey: .executable)
        key = ProcKey(pid: token.pid, pidversion: token.pidversion)
        parentKey = ProcKey(pid: parent.pid, pidversion: parent.pidversion)
        start = try ISO8601Time.date(c.decode(String.self, forKey: .startTime), in: c, key: .startTime)
        identity = ProcessIdentity(
            signingID: try c.decodeIfPresent(String.self, forKey: .signingID).flatMap(Self.nonEmpty),
            teamID: try c.decodeIfPresent(String.self, forKey: .teamID).flatMap(Self.nonEmpty),
            cdhash: try c.decodeIfPresent(String.self, forKey: .cdhash).flatMap(Self.cdhash),
            isPlatform: try c.decode(Bool.self, forKey: .isPlatform),
            path: CodePath.normalized(executable: executable.path),
            uid: token.euid)
    }

    private static func nonEmpty(_ text: String) -> String? {
        text.isEmpty ? nil : text
    }

    /// ES's cdhash is a fixed 20-byte field, all zero for unsigned code; the NE has none then.
    private static func cdhash(_ text: String) -> String? {
        text.isEmpty || text.allSatisfy({ $0 == "0" }) ? nil : text.lowercased()
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.fraction]Z` in UTC, as `eslogger` writes it. Parsed by hand: a formatter per line is slow.
private enum ISO8601Time {
    static func date<K: CodingKey>(_ text: String, in container: KeyedDecodingContainer<K>, key: K) throws -> Date {
        guard let date = parse(text) else {
            throw DecodingError.dataCorruptedError(forKey: key, in: container, debugDescription: "bad timestamp")
        }
        return date
    }

    static func parse(_ text: String) -> Date? {
        var text = text
        return text.withUTF8 { bytes -> Date? in
            let count = bytes.count
            guard count >= 20, count <= 30, bytes[count - 1] == UInt8(ascii: "Z"),
                  bytes[4] == UInt8(ascii: "-"), bytes[7] == UInt8(ascii: "-"), bytes[10] == UInt8(ascii: "T"),
                  bytes[13] == UInt8(ascii: ":"), bytes[16] == UInt8(ascii: ":")
            else { return nil }
            func number(_ range: Range<Int>) -> Int? {
                var value = 0
                for index in range {
                    let digit = Int(bytes[index]) - Int(UInt8(ascii: "0"))
                    guard (0...9).contains(digit) else { return nil }
                    value = value * 10 + digit
                }
                return value
            }
            guard let year = number(0..<4), let month = number(5..<7), let day = number(8..<10),
                  let hour = number(11..<13), let minute = number(14..<16), let second = number(17..<19),
                  (1...12).contains(month), (1...31).contains(day), hour < 24, minute < 60, second <= 60
            else { return nil }
            var fraction = 0.0
            if count > 20 {
                let digits = 20..<(count - 1)
                guard bytes[19] == UInt8(ascii: "."), !digits.isEmpty, let value = number(digits) else { return nil }
                fraction = Double(value) / pow(10, Double(digits.count))
            }
            let seconds = days(year: year, month: month, day: day) * 86_400 + hour * 3_600 + minute * 60 + second
            // Relative to 2001, so the microseconds survive in a Double.
            return Date(timeIntervalSinceReferenceDate: Double(seconds - 978_307_200) + fraction)
        }
    }

    /// Days since 1970-01-01 in the proleptic Gregorian calendar (H. Hinnant's `days_from_civil`).
    private static func days(year: Int, month: Int, day: Int) -> Int {
        let y = month <= 2 ? year - 1 : year
        let era = y / 400
        let yearOfEra = y - era * 400
        let dayOfYear = (153 * (month > 2 ? month - 3 : month + 9) + 2) / 5 + day - 1
        let dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear
        return era * 146_097 + dayOfEra - 719_468
    }
}

/// Splits a byte stream into lines. A line longer than 1 MiB is dropped and counted once, also across chunks. Empty
/// lines are skipped.
public struct LineSplitter: Sendable {
    public static let limit = 1 << 20

    private var pending = Data()
    private var discarding = false

    public init() {}

    public mutating func append(_ data: Data) -> (lines: [Data], overlong: Int) {
        var lines: [Data] = []
        var overlong = 0
        var start = data.startIndex
        while start < data.endIndex {
            guard let newline = data[start...].firstIndex(of: 0x0A) else {
                if !discarding {
                    if pending.count + (data.endIndex - start) > Self.limit {
                        overlong += 1
                        discarding = true
                        pending = Data()
                    } else {
                        pending.append(data[start...])
                    }
                }
                break
            }
            let segment = data[start..<newline]
            start = newline + 1
            if discarding {
                discarding = false
            } else if pending.count + segment.count > Self.limit {
                overlong += 1
                pending = Data()
            } else if pending.isEmpty {
                if !segment.isEmpty { lines.append(Data(segment)) }
            } else {
                pending.append(segment)
                lines.append(pending)
                pending = Data()
            }
        }
        return (lines, overlong)
    }
}
