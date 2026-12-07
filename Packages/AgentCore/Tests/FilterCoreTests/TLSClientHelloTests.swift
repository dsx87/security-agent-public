import Foundation
import Testing
import FilterCore

// The parser is checked through the public contract only: ClientHelloResult and TLSClientHello.parse. Expected values
// come from the captures' known SNI (example.com / none) and from the TLS record layout, never from parser output.

// MARK: - Captures

private let fixturesDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .appendingPathComponent("Fixtures", isDirectory: true)

/// Each file is exactly the first TLS record a real client sent.
enum HelloCapture: String, CaseIterable, Sendable {
    case openssl = "clienthello-openssl"
    case curl = "clienthello-curl"
    case noSNI = "clienthello-no-sni"

    var data: Data {
        get throws { try Data(contentsOf: fixturesDirectory.appendingPathComponent(rawValue + ".bin")) }
    }

    var expected: ClientHelloResult {
        switch self {
        case .openssl, .curl: .serverName("example.com")
        case .noSNI: .noServerName
        }
    }
}

// MARK: - Synthetic ClientHello builder

func be16(_ value: Int) -> [UInt8] {
    [UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)]
}

func be24(_ value: Int) -> [UInt8] {
    [UInt8(truncatingIfNeeded: value >> 16), UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)]
}

func tlsExtension(type: Int, data: [UInt8]) -> [UInt8] { be16(type) + be16(data.count) + data }

func sniEntry(type: UInt8 = 0, name: [UInt8], lengthDelta: Int = 0) -> [UInt8] {
    [type] + be16(name.count + lengthDelta) + name
}

func sniExtension(entries: [[UInt8]], listLengthDelta: Int = 0) -> [UInt8] {
    let list = entries.flatMap { $0 }
    return tlsExtension(type: 0, data: be16(list.count + listLengthDelta) + list)
}

func sniExtension(_ name: String) -> [UInt8] { sniExtension(entries: [sniEntry(name: Array(name.utf8))]) }

func paddingExtension(dataCount: Int) -> [UInt8] {
    tlsExtension(type: 21, data: [UInt8](repeating: 0, count: dataCount))
}

/// An unrelated extension (supported_groups) to put around the SNI.
let groupsExtension: [UInt8] = tlsExtension(type: 10, data: be16(4) + [0x00, 0x1D, 0x00, 0x17])

/// A record of a ClientHello with lying length fields: each `…Delta` is added to the true length when written.
struct HelloSpec {
    var extensions: [[UInt8]] = [sniExtension("example.com")]
    var sessionID = [UInt8](repeating: 0xAB, count: 32)
    var recordType: UInt8 = 0x16
    var recordVersion: [UInt8] = [0x03, 0x01]
    var handshakeType: UInt8 = 0x01
    var recordLengthDelta = 0
    var handshakeLengthDelta = 0
    var extensionsLengthDelta = 0
}

func buildHello(_ spec: HelloSpec = HelloSpec()) -> Data {
    let extensionBytes = spec.extensions.flatMap { $0 }
    var body: [UInt8] = [0x03, 0x03]
    body += [UInt8](repeating: 0x42, count: 32)
    body += [UInt8(spec.sessionID.count)] + spec.sessionID
    body += be16(4) + [0x13, 0x01, 0x13, 0x02]
    body += [0x01, 0x00]
    body += be16(extensionBytes.count + spec.extensionsLengthDelta) + extensionBytes
    var handshake: [UInt8] = [spec.handshakeType]
    handshake += be24(body.count + spec.handshakeLengthDelta) + body
    var record: [UInt8] = [spec.recordType] + spec.recordVersion
    record += be16(handshake.count + spec.recordLengthDelta) + handshake
    return Data(record)
}

func sniHello(_ name: [UInt8]) -> Data {
    buildHello(HelloSpec(extensions: [sniExtension(entries: [sniEntry(name: name)])]))
}

func sniHello(_ name: String) -> Data { sniHello(Array(name.utf8)) }

/// The first record cut `dropLast` bytes short: its length field is rewritten, the handshake and extension lengths keep
/// claiming the whole message (a hello split across records). `trailing` is whatever follows on the wire.
func splitAfterFirstRecord(_ hello: Data, dropLast: Int, trailing: Data = Data()) -> Data {
    var bytes = Array(hello.dropLast(dropLast))
    let length = be16(bytes.count - 5)
    bytes[3] = length[0]
    bytes[4] = length[1]
    return Data(bytes) + trailing
}

/// A slice of a larger buffer, so `startIndex != 0` and bytes exist on both sides that a stray index would read.
func shifted(_ data: Data, lead: Int = 3, tail: Int = 2) -> Data {
    let big = Data(repeating: 0xFF, count: lead) + data + Data(repeating: 0xFF, count: tail)
    return big[lead..<(lead + data.count)]
}

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

/// A capture with one padding extension (type 21) appended so the record payload is exactly `payload` bytes; the record,
/// handshake and extension-block lengths are fixed up. The captures end with their extension block.
func capturePadded(_ capture: HelloCapture, toPayload payload: Int) throws -> Data {
    var bytes = Array(try capture.data)
    var position = 43
    position += 1 + Int(bytes[position])
    position += 2 + (Int(bytes[position]) << 8 | Int(bytes[position + 1]))
    position += 1 + Int(bytes[position])
    let extensionsLength = Int(bytes[position]) << 8 | Int(bytes[position + 1])
    try #require(position + 2 + extensionsLength == bytes.count, "fixture's extension block does not end the record")
    let extra = payload - (bytes.count - 5)
    try #require(extra >= 4, "payload \(payload) is below the capture's size")
    bytes += paddingExtension(dataCount: extra - 4)
    let record = be16(bytes.count - 5)
    bytes[3] = record[0]
    bytes[4] = record[1]
    let handshake = be24(bytes.count - 9)
    bytes[6] = handshake[0]
    bytes[7] = handshake[1]
    bytes[8] = handshake[2]
    let block = be16(extensionsLength + extra)
    bytes[position] = block[0]
    bytes[position + 1] = block[1]
    return Data(bytes)
}

// MARK: - Captures

@Test(arguments: HelloCapture.allCases)
func captureParsesToItsServerName(capture: HelloCapture) throws {
    #expect(TLSClientHello.parse(try capture.data) == capture.expected)
}

@Test func fixturesAreTheFirstRecordOnly() throws {
    for capture in HelloCapture.allCases {
        let bytes = try capture.data
        let length = Int(bytes[3]) << 8 | Int(bytes[4])
        #expect(bytes.count == 5 + length, "\(capture) holds more or less than one record")
    }
}

@Test(arguments: HelloCapture.allCases)
func everyPrefixOfACaptureNeedsMoreBytesUpToTheRecordEnd(capture: HelloCapture) throws {
    let bytes = try capture.data
    var wrong: [String] = []
    for count in 0..<bytes.count {
        let want = ClientHelloResult.needMore(total: count >= 5 ? bytes.count : 5)
        let plain = TLSClientHello.parse(bytes.prefix(count))
        let copied = TLSClientHello.parse(shifted(Data(bytes.prefix(count))))
        if plain != want { wrong.append("prefix \(count): \(plain), wanted \(want)") }
        if copied != want { wrong.append("shifted prefix \(count): \(copied), wanted \(want)") }
    }
    #expect(wrong.isEmpty, "\(wrong.count) wrong results, first: \(wrong.prefix(5))")
}

@Test(arguments: HelloCapture.allCases)
func bytesAfterTheFirstRecordAreIgnored(capture: HelloCapture) throws {
    let bytes = try capture.data
    let other = try (capture == .noSNI ? HelloCapture.openssl : HelloCapture.noSNI).data
    #expect(TLSClientHello.parse(bytes + other) == capture.expected)
    #expect(TLSClientHello.parse(bytes + Data(repeating: 0x00, count: 40_000)) == capture.expected)
    #expect(TLSClientHello.parse(bytes + [0x16]) == capture.expected)
}

@Test(arguments: HelloCapture.allCases)
func aSliceWithANonZeroStartIndexParsesLikeTheCopy(capture: HelloCapture) throws {
    let bytes = try capture.data
    for (lead, tail) in [(1, 0), (3, 2), (7, 100)] {
        let slice = shifted(bytes, lead: lead, tail: tail)
        #expect(slice.startIndex == lead)
        #expect(TLSClientHello.parse(slice) == capture.expected, "lead \(lead), tail \(tail)")
    }
}

@Test func aSliceOfALongerBufferDoesNotReadPastItsEnd() throws {
    let bytes = try HelloCapture.openssl.data
    let slice = bytes[0..<100]
    #expect(TLSClientHello.parse(slice) == .needMore(total: bytes.count))
}

// MARK: - Record size

@Test(arguments: HelloCapture.allCases, [4, 5, 100, 1_000])
func paddedHelloKeepsItsServerName(capture: HelloCapture, growth: Int) throws {
    let payload = try capture.data.count - 5 + growth
    let padded = try capturePadded(capture, toPayload: payload)
    #expect(padded.count == 5 + payload)
    #expect(TLSClientHello.parse(padded) == capture.expected)
    #expect(TLSClientHello.parse(shifted(padded)) == capture.expected, "shifted")
}

@Test(arguments: HelloCapture.allCases, [2_048, 4_096, 8_192, 14_000, 16_383, 16_384])
func paddedHelloUpToTheMaximumPayloadStillParses(capture: HelloCapture, payload: Int) throws {
    let padded = try capturePadded(capture, toPayload: payload)
    #expect(padded.count == 5 + payload)
    #expect(TLSClientHello.parse(padded) == capture.expected)
    #expect(TLSClientHello.parse(shifted(padded)) == capture.expected, "shifted")
}

@Test func theMaximumRecordPayloadIs16384() {
    #expect(TLSClientHello.maxRecordPayload == 16_384)
}

@Test(arguments: HelloCapture.allCases, [16_385, 16_386, 20_000, 30_000])
func aPayloadOverTheMaximumIsNotAClientHello(capture: HelloCapture, payload: Int) throws {
    let padded = try capturePadded(capture, toPayload: payload)
    #expect(padded.count == 5 + payload)
    #expect(TLSClientHello.parse(padded) == .notClientHello)
}

@Test func syntheticHelloPaddedBeforeTheNameParsesAtTheMaximumAndFailsOneOver() {
    func hello(payload: Int) -> Data {
        let unpadded = buildHello(HelloSpec(extensions: [sniExtension("example.com")]))
        let n = payload - (unpadded.count - 5) - 4
        return buildHello(HelloSpec(extensions: [paddingExtension(dataCount: n), sniExtension("example.com")]))
    }
    #expect(TLSClientHello.parse(hello(payload: 16_384)) == .serverName("example.com"))
    #expect(TLSClientHello.parse(hello(payload: 16_385)) == .notClientHello)
    #expect(TLSClientHello.parse(hello(payload: 16_383)) == .serverName("example.com"))
}

@Test func aHeaderAloneAsksForTheWholeRecordUpToTheMaximum() {
    #expect(TLSClientHello.parse(Data([0x16, 0x03, 0x01, 0x00, 0x20])) == .needMore(total: 37))
    #expect(TLSClientHello.parse(Data([0x16, 0x03, 0x01, 0x40, 0x00])) == .needMore(total: 16_389))
    #expect(TLSClientHello.parse(Data([0x16, 0x03, 0x03, 0x01, 0x00])) == .needMore(total: 261))
}

@Test(arguments: [[0x40, 0x01], [0x40, 0xFF], [0x7F, 0xFF], [0xFF, 0xFF]] as [[UInt8]])
func aHeaderAnnouncingMoreThanTheMaximumRejectsWithoutWaitingForTheBody(length: [UInt8]) {
    #expect(TLSClientHello.parse(Data([0x16, 0x03, 0x01] + length)) == .notClientHello)
}

@Test func aHeaderLyingLongerThanTheBytesSentAsksForTheAnnouncedTotal() {
    let hello = buildHello(HelloSpec(recordLengthDelta: 10))
    #expect(TLSClientHello.parse(hello) == .needMore(total: hello.count + 10))
    let far = buildHello(HelloSpec(recordLengthDelta: 5_000))
    #expect(TLSClientHello.parse(far) == .needMore(total: far.count + 5_000))
}

@Test func aHeaderLyingLongerThanTheMaximumIsNotAClientHello() {
    let hello = buildHello(HelloSpec(recordLengthDelta: 16_384))
    #expect(TLSClientHello.parse(hello) == .notClientHello)
}

// MARK: - Not TLS

@Test(arguments: [
    [0x53], [0x53, 0x53, 0x48, 0x2D], [0x47], [0x47, 0x45, 0x54, 0x20], [0x00], [0x80], [0xFF], [0x14], [0x15], [0x17],
    [0x16, 0x01], [0x16, 0x00], [0x16, 0x02], [0x16, 0x04], [0x16, 0xFF], [0x16, 0x01, 0x03, 0x00, 0x10],
] as [[UInt8]])
func bytesThatCannotStartAClientHelloAreRejectedAtOnce(bytes: [UInt8]) {
    #expect(TLSClientHello.parse(Data(bytes)) == .notClientHello, "bytes \(bytes)")
}

@Test func anIncompleteHeaderThatStillLooksLikeTLSWaitsForFiveBytes() {
    #expect(TLSClientHello.parse(Data()) == .needMore(total: 5))
    #expect(TLSClientHello.parse(Data([0x16])) == .needMore(total: 5))
    #expect(TLSClientHello.parse(Data([0x16, 0x03])) == .needMore(total: 5))
    #expect(TLSClientHello.parse(Data([0x16, 0x03, 0x01])) == .needMore(total: 5))
    #expect(TLSClientHello.parse(Data([0x16, 0x03, 0x01, 0x02])) == .needMore(total: 5))
}

@Test func applicationDataRecordWithAHelloLookingBodyIsNotAClientHello() {
    #expect(TLSClientHello.parse(buildHello(HelloSpec(recordType: 0x17))) == .notClientHello)
    #expect(TLSClientHello.parse(buildHello(HelloSpec(recordType: 0x15))) == .notClientHello)
    #expect(TLSClientHello.parse(buildHello(HelloSpec(recordType: 0x14))) == .notClientHello)
}

@Test(arguments: [0x00, 0x02, 0x0B, 0x10, 0x14, 0xFF] as [UInt8])
func aHandshakeThatIsNotAClientHelloIsRejected(handshakeType: UInt8) {
    #expect(TLSClientHello.parse(buildHello(HelloSpec(handshakeType: handshakeType))) == .notClientHello)
}

@Test(arguments: [[0x03, 0x01], [0x03, 0x03]] as [[UInt8]])
func commonRecordVersionsAreAccepted(version: [UInt8]) {
    #expect(TLSClientHello.parse(buildHello(HelloSpec(recordVersion: version))) == .serverName("example.com"))
}

@Test(arguments: [0, 1, 2, 3])
func aRecordTooShortForAHandshakeHeaderIsNeitherAHelloNorAName(payload: Int) {
    let record = Data([0x16, 0x03, 0x01] + be16(payload) + [UInt8](repeating: 0x01, count: payload))
    let result = TLSClientHello.parse(record)
    #expect(result == .noServerName || result == .notClientHello, "got \(result)")
}

// MARK: - Malformed hellos

struct MalformedCase: Sendable, CustomTestStringConvertible {
    let name: String
    let bytes: Data
    let expected: ClientHelloResult
    var testDescription: String { name }
}

private func malformedCases() -> [MalformedCase] {
    let name = Array("example.com".utf8)
    let sni = sniExtension("example.com")
    var cases: [MalformedCase] = []
    func add(_ title: String, _ bytes: Data, _ expected: ClientHelloResult) {
        cases.append(MalformedCase(name: title, bytes: bytes, expected: expected))
    }

    add("S of SSH-", Data([0x53]), .notClientHello)
    add("two bytes 16 01", Data([0x16, 0x01]), .notClientHello)
    add("record type 17", Data([0x17]), .notClientHello)
    add("record length 16385", Data([0x16, 0x03, 0x01, 0x40, 0x01]), .notClientHello)
    add("handshake type 2", buildHello(HelloSpec(handshakeType: 0x02)), .notClientHello)
    add("handshake header with no body", Data([0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00]), .noServerName)

    let list = be16(14) + [0x00] + be16(11) + name
    add(
        "extension length past the record end",
        buildHello(HelloSpec(extensions: [be16(0) + be16(list.count + 50) + list])), .noServerName)
    add(
        "SNI extension cut by the record end",
        splitAfterFirstRecord(buildHello(), dropLast: 3), .noServerName)
    add(
        "record ends inside the name",
        splitAfterFirstRecord(buildHello(), dropLast: 1), .noServerName)
    add(
        "record ends before the extensions",
        splitAfterFirstRecord(buildHello(), dropLast: sni.count + 2), .noServerName)
    add(
        "record ends inside the extension block length",
        splitAfterFirstRecord(buildHello(), dropLast: sni.count + 1), .noServerName)
    add(
        "declared extension block of zero with the SNI after it",
        buildHello(HelloSpec(extensionsLengthDelta: -sni.count)), .noServerName)
    add("no extensions", buildHello(HelloSpec(extensions: [])), .noServerName)
    add("no SNI among other extensions", buildHello(HelloSpec(extensions: [groupsExtension])), .noServerName)

    add(
        "two host_name entries in one extension",
        buildHello(HelloSpec(extensions: [
            sniExtension(entries: [sniEntry(name: Array("a.example".utf8)), sniEntry(name: Array("b.example".utf8))])
        ])), .noServerName)
    add(
        "only a name type other than host_name",
        buildHello(HelloSpec(extensions: [sniExtension(entries: [sniEntry(type: 1, name: name)])])),
        .noServerName)
    add("empty SNI extension", buildHello(HelloSpec(extensions: [tlsExtension(type: 0, data: [])])), .noServerName)
    add("SNI extension of one byte", buildHello(HelloSpec(extensions: [tlsExtension(type: 0, data: [0x00])])), .noServerName)
    add("empty server name list", buildHello(HelloSpec(extensions: [sniExtension(entries: [])])), .noServerName)
    add("entry without a name length", buildHello(HelloSpec(extensions: [tlsExtension(type: 0, data: be16(1) + [0x00])])), .noServerName)
    add("empty host name", sniHello([]), .noServerName)
    add(
        "name length one past the list",
        buildHello(HelloSpec(extensions: [sniExtension(entries: [sniEntry(name: name, lengthDelta: 1)])])),
        .noServerName)
    add(
        "name length far past the list",
        buildHello(HelloSpec(extensions: [sniExtension(entries: [sniEntry(name: name, lengthDelta: 60_000)])])),
        .noServerName)
    add(
        "list length past the extension",
        buildHello(HelloSpec(extensions: [sniExtension(entries: [sniEntry(name: name)], listLengthDelta: 40)])),
        .noServerName)
    add("name with a byte of 0x80 or more", sniHello(name + [0x80]), .noServerName)
    add("name of 254 bytes", sniHello(longName(total: 254)), .noServerName)
    add("name of 300 bytes", sniHello([UInt8](repeating: 0x61, count: 300)), .noServerName)
    add("label of 64 bytes", sniHello(String(repeating: "a", count: 64) + ".com"), .noServerName)
    add("name with characters outside the set", sniHello("exa mple.com"), .noServerName)
    add("two trailing dots", sniHello("example.com.."), .noServerName)
    add("empty label", sniHello("a..b"), .noServerName)
    return cases
}

@Test(arguments: malformedCases())
func rejectsMalformedHellos(testCase: MalformedCase) {
    #expect(TLSClientHello.parse(testCase.bytes) == testCase.expected, "\(testCase.name): \(hex(testCase.bytes))")
    #expect(
        TLSClientHello.parse(shifted(Data(testCase.bytes))) == testCase.expected, "shifted \(testCase.name)")
}

// MARK: - Hello split across records

@Test func serverNameFullyInsideTheFirstRecordSurvivesASplit() {
    let hello = buildHello(HelloSpec(extensions: [sniExtension("split.example"), paddingExtension(dataCount: 2_000)]))
    let rest = Data(repeating: 0, count: 2_004)
    #expect(TLSClientHello.parse(splitAfterFirstRecord(hello, dropLast: 2_004)) == .serverName("split.example"))
    #expect(
        TLSClientHello.parse(splitAfterFirstRecord(hello, dropLast: 2_004, trailing: Data([0x16, 0x03, 0x01]) + rest))
            == .serverName("split.example"))
}

@Test func splitBeforeTheServerNameGivesNoName() throws {
    let hello = buildHello(HelloSpec(extensions: [paddingExtension(dataCount: 2_000), sniExtension("split.example")]))
    let sniSize = sniExtension("split.example").count
    #expect(TLSClientHello.parse(splitAfterFirstRecord(hello, dropLast: sniSize)) == .noServerName)
    let withNextHello = splitAfterFirstRecord(hello, dropLast: sniSize, trailing: try HelloCapture.openssl.data)
    #expect(TLSClientHello.parse(withNextHello) == .noServerName)
}

@Test func splitInsideTheServerNameGivesNoName() {
    let hello = buildHello(HelloSpec(extensions: [paddingExtension(dataCount: 300), sniExtension("split.example")]))
    for cut in [1, 5, 9, 13, 14] {
        #expect(TLSClientHello.parse(splitAfterFirstRecord(hello, dropLast: cut)) == .noServerName, "cut \(cut)")
    }
}

@Test func splitInsideTheFixedFieldsGivesNoNameAndIgnoresTheNextRecord() throws {
    let hello = buildHello()
    let next = try HelloCapture.openssl.data
    for keep in [4, 5, 10, 20, 44, 60] {
        let cut = splitAfterFirstRecord(hello, dropLast: hello.count - 5 - keep, trailing: next)
        #expect(TLSClientHello.parse(cut) == .noServerName, "first record holds \(keep) payload bytes")
    }
}

// MARK: - Where the SNI sits

@Test func serverNameIsFoundBeforeBetweenAndAfterOtherExtensions() {
    let sni = sniExtension("example.com")
    let layouts: [[[UInt8]]] = [
        [sni], [sni, groupsExtension], [groupsExtension, sni], [groupsExtension, sni, groupsExtension],
        [paddingExtension(dataCount: 0), sni], [sni, paddingExtension(dataCount: 0)],
    ]
    for (index, extensions) in layouts.enumerated() {
        #expect(TLSClientHello.parse(buildHello(HelloSpec(extensions: extensions))) == .serverName("example.com"), "layout \(index)")
    }
}

@Test(arguments: [0, 1, 8, 32])
func serverNameIsFoundWithAnySessionIDLength(length: Int) {
    let hello = buildHello(HelloSpec(sessionID: [UInt8](repeating: 0x07, count: length)))
    #expect(TLSClientHello.parse(hello) == .serverName("example.com"))
}

@Test func firstOfTwoServerNameExtensionsWins() {
    let hello = buildHello(HelloSpec(extensions: [sniExtension("first.example"), sniExtension("second.example")]))
    #expect(TLSClientHello.parse(hello) == .serverName("first.example"))
}

// MARK: - Name validation

func longName(total: Int) -> [UInt8] {
    var name: [UInt8] = []
    for label in 0..<4 where name.count < total {
        if label > 0 { name.append(0x2E) }
        let room = total - name.count
        name += [UInt8](repeating: UInt8(0x61 + label), count: min(63, room))
    }
    return name
}

@Test func nameOf253BytesIsAcceptedAndOf254IsRejected() throws {
    let ok = longName(total: 253)
    try #require(ok.count == 253)
    #expect(TLSClientHello.parse(sniHello(ok)) == .serverName(String(decoding: ok, as: UTF8.self)))
    let tooLong = longName(total: 254)
    try #require(tooLong.count == 254)
    #expect(TLSClientHello.parse(sniHello(tooLong)) == .noServerName)
}

@Test func labelOf63BytesIsAcceptedAndOf64IsRejected() {
    let sixtyThree = String(repeating: "a", count: 63)
    #expect(TLSClientHello.parse(sniHello(sixtyThree + ".example.com")) == .serverName(sixtyThree + ".example.com"))
    #expect(TLSClientHello.parse(sniHello("www." + sixtyThree)) == .serverName("www." + sixtyThree))
    let sixtyFour = String(repeating: "a", count: 64)
    #expect(TLSClientHello.parse(sniHello(sixtyFour + ".example.com")) == .noServerName)
    #expect(TLSClientHello.parse(sniHello("www." + sixtyFour)) == .noServerName)
    #expect(TLSClientHello.parse(sniHello("www." + sixtyFour + ".com")) == .noServerName)
}

@Test(arguments: [
    ("example.com", "example.com"), ("EXAMPLE.COM", "example.com"), ("ExAmPlE.cOm", "example.com"),
    ("a", "a"), ("localhost", "localhost"), ("a-b.c-d.example", "a-b.c-d.example"),
    ("xn--bcher-kva.example", "xn--bcher-kva.example"), ("123.example.com", "123.example.com"),
    ("0-9.z", "0-9.z"), ("WWW.Example.COM", "www.example.com"), ("example.com.", "example.com"),
    ("EXAMPLE.COM.", "example.com"), ("a.", "a"),
])
func validNamesAreAcceptedAndLowercased(input: String, expected: String) {
    #expect(TLSClientHello.parse(sniHello(input)) == .serverName(expected))
}

@Test(arguments: [
    "", ".", "..", "...", ".example.com", "example.com..", "a..b", "a.b..", "a b.com", "a\tb.com", "example.com\n", "example.com\r\n",
    "_dmarc.example.com", "*.example.com", "a/b.com", "a:b.com", "example.com:443", "a@b.com", "a`b.com", "a{b.com",
    "a[b.com", "[::1]", "a%20b.com", "a,b.com", "a;b.com", "a+b.com", "a\u{7F}b.com", "a\u{1F}b.com", "a\u{0}b.com",
    "\u{E9}xample.com", "ex\u{FF41}mple.com", "\u{212A}.example.com", "\u{130}.example.com", "\u{1F600}.com",
    "example.com\u{0}", "\u{0}example.com",
])
func namesWithInvalidShapeOrCharactersAreRejected(input: String) {
    #expect(TLSClientHello.parse(sniHello(input)) == .noServerName, "name \(input.debugDescription)")
}

@Test func everySingleByteInsideANameIsAcceptedOnlyIfItIsInTheAllowedSet() {
    var wrong: [String] = []
    for byte in UInt8.min...UInt8.max {
        let isUpper = (0x41...0x5A).contains(byte)
        let isAllowed = (0x61...0x7A).contains(byte) || (0x30...0x39).contains(byte) || byte == 0x2D || byte == 0x2E
        let expected: ClientHelloResult =
            isAllowed || isUpper
            ? .serverName(String(decoding: [0x61, isUpper ? byte + 0x20 : byte, 0x61], as: UTF8.self))
            : .noServerName
        let result = TLSClientHello.parse(sniHello([0x61, byte, 0x61]))
        if result != expected { wrong.append("byte \(byte): got \(result), wanted \(expected)") }
    }
    #expect(wrong.isEmpty, "\(wrong.prefix(5))")
}

@Test func aTrailingDotIsStrippedSoItCannotSlipPastAHostRule() {
    #expect(TLSClientHello.parse(sniHello("example.com.")) == .serverName("example.com"))
    let sixtyThree = String(repeating: "a", count: 63)
    #expect(TLSClientHello.parse(sniHello(sixtyThree + ".")) == .serverName(sixtyThree))
}
