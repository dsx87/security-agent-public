import Foundation
import AgentIPC
import FlowAggregation
import PolicyModel
import Testing

// MARK: - Responses

@Test func responseRoundTrips() throws {
    let original = status(version: "1.2.3", revision: 42, connected: true, applied: 41, contact: ts(1_700_000_000.5), stopReason: "idle")
    let ok = try #require(roundTrip(XPCResponse.ok(original)))
    expectSame(try #require(okValue(ok)), original)
    #expect(failureValue(ok) == nil)

    let failed = try #require(roundTrip(XPCResponse<DaemonStatus>.failure(XPCError(code: .notAuthorized, message: "no"))))
    #expect(failureValue(failed) == XPCError(code: .notAuthorized, message: "no"))
    #expect(okValue(failed) == nil)
}

@Test func okResponseKeepsNilOptionalsNil() throws {
    let original = status(applied: nil, contact: nil, stopReason: nil)
    let back = try #require(okValue(try unwrap(roundTrip(XPCResponse.ok(original)))))
    #expect(back.extensionAppliedRevision == nil)
    #expect(back.lastExtensionContact == nil)
    #expect(back.lastFilterStopReason == nil)
    expectSame(back, original)
}

@Test func okResponseKeepsNonNilOptionalsAndDistinguishesZeroFromNil() throws {
    let original = status(applied: 0, contact: ts(0), stopReason: "")
    let back = try #require(okValue(try unwrap(roundTrip(XPCResponse.ok(original)))))
    #expect(back.extensionAppliedRevision == 0)
    #expect(back.lastExtensionContact == ts(0))
    #expect(back.lastFilterStopReason == "")
}

@Test(arguments: allErrorCodes)
func failureResponseRoundTripsEveryErrorCode(code: XPCError.Code) throws {
    let error = XPCError(code: code, message: "message for \(code.rawValue)")
    let back = try #require(roundTrip(XPCResponse<Empty>.failure(error)))
    #expect(failureValue(back) == error)
}

@Test func xpcErrorMessageSurvivesUnicodeEmptyAndLongText() throws {
    for message in ["", "Ünïcödé 日本語 😀", "quote \" slash \\ newline \n", String(repeating: "m", count: 100_000)] {
        let error = XPCError(code: .internalError, message: message)
        #expect(roundTrip(error) == error)
    }
}

@Test func errorCodeRawValuesAreTheCaseNames() {
    #expect(XPCError.Code.notAuthorized.rawValue == "notAuthorized")
    #expect(XPCError.Code.invalidInput.rawValue == "invalidInput")
    #expect(XPCError.Code.storageFailed.rawValue == "storageFailed")
    #expect(XPCError.Code.unavailable.rawValue == "unavailable")
    #expect(XPCError.Code.internalError.rawValue == "internalError")
}

@Test func xpcErrorEqualityComparesCodeAndMessage() {
    #expect(XPCError(code: .unavailable, message: "a") == XPCError(code: .unavailable, message: "a"))
    #expect(XPCError(code: .unavailable, message: "a") != XPCError(code: .unavailable, message: "b"))
    #expect(XPCError(code: .unavailable, message: "a") != XPCError(code: .storageFailed, message: "a"))
}

@Test func xpcErrorCanBeThrownAndCaughtAsItself() {
    func fail() throws { throw XPCError(code: .storageFailed, message: "disk") }
    do {
        try fail()
        Issue.record("expected a throw")
    } catch let error as XPCError {
        #expect(error == XPCError(code: .storageFailed, message: "disk"))
    } catch {
        Issue.record("wrong error type \(error)")
    }
}

@Test func failureBytesDecodeAsAnyResponsePayloadType() throws {
    let error = XPCError(code: .unavailable, message: "daemon is starting")
    let bytes = XPCCodec.encode(XPCResponse<DaemonStatus>.failure(error))
    #expect(failureValue(try #require(decoded(XPCResponse<[Policy]>.self, bytes))) == error)
    #expect(failureValue(try #require(decoded(XPCResponse<Empty>.self, bytes))) == error)
    #expect(failureValue(try #require(decoded(XPCResponse<LiveUpdate>.self, bytes))) == error)
}

@Test func responseCarriesEachPayloadTypeTheProtocolsUse() throws {
    let policy = try makePolicy()
    #expect(okValue(try #require(roundTrip(XPCResponse.ok(policy)))) == policy)
    #expect(okValue(try #require(roundTrip(XPCResponse.ok([policy, try makePolicy(id: "0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f", revision: 1)])))) ==
        [policy, try makePolicy(id: "0b7e5f0c-3d52-4c1a-8f46-9a1d2c3b4e5f", revision: 1)])
    #expect(okValue(try #require(roundTrip(XPCResponse<[Policy]>.ok([])))) == [])
    #expect(okValue(try #require(roundTrip(XPCResponse.ok(Empty())))) != nil)
    let hello = FilterHello(appliedRevision: 3, pid: 123, lastStopReason: "sigterm")
    expectSame(try #require(okValue(try unwrap(roundTrip(XPCResponse.ok(hello))))), hello)
    let live = LiveUpdate(rows: [LiveRow(key: flowKey("a.example"), stats: flowStats(out: 5))], isFullSnapshot: true)
    let liveBack = try #require(okValue(try unwrap(roundTrip(XPCResponse.ok(live)))))
    #expect(liveBack.rows == live.rows)
    #expect(liveBack.isFullSnapshot)
}

// MARK: - Encoding

@Test func encodedBytesAreValidJSON() throws {
    let samples: [Data] = [
        XPCCodec.encode(XPCResponse.ok(status())),
        XPCCodec.encode(XPCResponse<Empty>.failure(XPCError(code: .invalidInput, message: "x"))),
        XPCCodec.encode(PolicySnapshot(revision: 1, policies: [try makePolicy()])),
        XPCCodec.encode([FlowDelta(key: flowKey("a"), stats: flowStats())]),
        XPCCodec.encode(Empty()),
    ]
    for data in samples {
        #expect(!data.isEmpty)
        #expect((try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])) != nil)
    }
}

@Test func emptyDecodesFromItsOwnEncodingAndFromAnEmptyObject() {
    #expect(decoded(Empty.self, XPCCodec.encode(Empty())) != nil)
    #expect(decoded(Empty.self, json("{}")) != nil)
}

@Test func emptyRejectsJSONThatIsNotAnObject() {
    // A hand-written `Empty` (or synthesized Codable) may accept these; the rule is that every wrong shape is invalidInput.
    for text in ["[]", "null", "42", "\"x\"", "true", "[{}]"] {
        #expect(decodeFailure(Empty.self, json(text))?.code == .invalidInput, "Empty from \(text)")
    }
}

// MARK: - Decode failures

@Test func decodeGarbageThrowsInvalidInput() throws {
    let garbage: [Data] = [
        json("not json"), json("{"), json("}"), json("{\"a\":"), json("\u{0}\u{0}"), json("<xml/>"),
        Data([0xFF, 0xFE, 0xFD]), Data([0x00]), json("{'single': 'quotes'}"), json("{\"a\":1,}"),
    ]
    for data in garbage {
        let error = try #require(decodeFailure(XPCResponse<DaemonStatus>.self, data), "bytes: \(Array(data))")
        #expect(error.code == .invalidInput)
    }
}

@Test func decodeEmptyDataThrowsInvalidInput() throws {
    let error = try #require(decodeFailure(XPCResponse<DaemonStatus>.self, Data()))
    #expect(error.code == .invalidInput)
    #expect(decodeFailure(DaemonStatus.self, Data())?.code == .invalidInput)
    #expect(decodeFailure(PolicySnapshot.self, Data())?.code == .invalidInput)
    #expect(decodeFailure([FlowDelta].self, Data())?.code == .invalidInput)
    #expect(decodeFailure(Empty.self, Data())?.code == .invalidInput)
}

@Test func decodeWhitespaceOnlyThrowsInvalidInput() {
    #expect(decodeFailure(DaemonStatus.self, json("  \n\t "))?.code == .invalidInput)
}

@Test func decodeValidJSONOfTheWrongShapeThrowsInvalidInput() {
    let wrongShapes = ["null", "true", "42", "\"text\"", "[]", "[1,2,3]", "{}", "{\"unrelated\":1}", "[{\"version\":\"1\"}]"]
    for text in wrongShapes {
        #expect(decodeFailure(DaemonStatus.self, json(text))?.code == .invalidInput, "DaemonStatus from \(text)")
        #expect(decodeFailure(XPCResponse<DaemonStatus>.self, json(text))?.code == .invalidInput, "XPCResponse from \(text)")
        #expect(decodeFailure(PolicySnapshot.self, json(text))?.code == .invalidInput, "PolicySnapshot from \(text)")
        #expect(decodeFailure(LiveUpdate.self, json(text))?.code == .invalidInput, "LiveUpdate from \(text)")
    }
    for text in ["null", "true", "42", "\"text\"", "{}", "{\"key\":1}"] {
        #expect(decodeFailure([FlowDelta].self, json(text))?.code == .invalidInput, "[FlowDelta] from \(text)")
    }
}

@Test func decodeArrayWithOneBadElementThrowsInvalidInput() {
    let good = String(decoding: XPCCodec.encode(FlowDelta(key: flowKey("a"), stats: flowStats())), as: UTF8.self)
    #expect(decodeFailure([FlowDelta].self, json("[\(good), {\"key\": 1}]"))?.code == .invalidInput)
    #expect(decodeFailure([FlowDelta].self, json("[\(good), null]"))?.code == .invalidInput)
}

// Hand-written literals assume the wire keys equal the property names. Each mutation test first decodes its
// unmutated literal, so a wrong key name cannot make a rejection pass for the wrong reason.
private let validStatusJSON = #"{"version":"1","snapshotRevision":1,"extensionConnected":true}"#
private let validHelloJSON = #"{"pid":1}"#
private let validSnapshotJSON = #"{"revision":1,"policies":[]}"#
private let validLiveUpdateJSON = #"{"rows":[],"isFullSnapshot":false}"#
private let validErrorJSON = #"{"code":"notAuthorized","message":"m"}"#

private func expectRejected<T: Decodable>(
    _ type: T.Type, valid: String, mutations: [String], sourceLocation: SourceLocation = #_sourceLocation
) {
    #expect(decoded(type, json(valid), sourceLocation: sourceLocation) != nil, "control literal must decode", sourceLocation: sourceLocation)
    for text in mutations {
        #expect(decodeFailure(type, json(text))?.code == .invalidInput, "\(text)", sourceLocation: sourceLocation)
    }
}

@Test func decodeMissingRequiredFieldThrowsInvalidInput() {
    expectRejected(DaemonStatus.self, valid: validStatusJSON, mutations: [
        #"{"snapshotRevision":1,"extensionConnected":true}"#,
        #"{"version":"1","extensionConnected":true}"#,
        #"{"version":"1","snapshotRevision":1}"#,
    ])
    expectRejected(FilterHello.self, valid: validHelloJSON, mutations: [#"{"appliedRevision":1}"#, #"{}"#])
    expectRejected(PolicySnapshot.self, valid: validSnapshotJSON, mutations: [#"{"policies":[]}"#, #"{"revision":1}"#])
    expectRejected(LiveUpdate.self, valid: validLiveUpdateJSON, mutations: [#"{"rows":[]}"#, #"{"isFullSnapshot":true}"#])
}

@Test func decodeFieldOfTheWrongTypeThrowsInvalidInput() {
    expectRejected(DaemonStatus.self, valid: validStatusJSON, mutations: [
        #"{"version":5,"snapshotRevision":1,"extensionConnected":true}"#,
        #"{"version":"1","snapshotRevision":"1","extensionConnected":true}"#,
        #"{"version":"1","snapshotRevision":1,"extensionConnected":"yes"}"#,
        #"{"version":"1","snapshotRevision":1.5,"extensionConnected":true}"#,
        #"{"version":"1","snapshotRevision":1,"extensionConnected":true,"extensionAppliedRevision":"x"}"#,
        #"{"version":"1","snapshotRevision":1,"extensionConnected":true,"lastFilterStopReason":7}"#,
    ])
    expectRejected(LiveUpdate.self, valid: validLiveUpdateJSON, mutations: [
        #"{"rows":{},"isFullSnapshot":false}"#, #"{"rows":[],"isFullSnapshot":"no"}"#,
    ])
}

@Test func decodeOutOfRangeIntegersThrowsInvalidInput() {
    expectRejected(DaemonStatus.self, valid: validStatusJSON, mutations: [
        #"{"version":"1","snapshotRevision":-1,"extensionConnected":true}"#,
        #"{"version":"1","snapshotRevision":18446744073709551616,"extensionConnected":true}"#,
        #"{"version":"1","snapshotRevision":1,"extensionConnected":true,"extensionAppliedRevision":-1}"#,
    ])
    expectRejected(FilterHello.self, valid: validHelloJSON, mutations: [#"{"pid":2147483648}"#, #"{"pid":-2147483649}"#])
    expectRejected(PolicySnapshot.self, valid: validSnapshotJSON, mutations: [#"{"revision":-1,"policies":[]}"#])
}

@Test func decodeUnknownErrorCodeThrowsInvalidInput() {
    expectRejected(XPCError.self, valid: validErrorJSON, mutations: [
        #"{"code":"teapot","message":"x"}"#, #"{"code":"notAuthorized"}"#, #"{"message":"x"}"#, #"{"code":"","message":"x"}"#,
        #"{"code":"NotAuthorized","message":"x"}"#,
    ])
    #expect(decoded(XPCError.self, json(validErrorJSON)) == XPCError(code: .notAuthorized, message: "m"))
}

@Test func decodeTruncatedJSONThrowsInvalidInput() throws {
    let full = XPCCodec.encode(XPCResponse.ok(status(stopReason: "r")))
    #expect(decodeFailure(XPCResponse<DaemonStatus>.self, full) == nil)
    for length in 0..<full.count {
        let error = decodeFailure(XPCResponse<DaemonStatus>.self, full.prefix(length))
        #expect(error?.code == .invalidInput, "prefix of \(length) of \(full.count) bytes")
    }
}

@Test func decodeTruncatedArrayThrowsInvalidInput() throws {
    let full = XPCCodec.encode([FlowDelta(key: flowKey("a"), stats: flowStats()), FlowDelta(key: flowKey("b"), stats: flowStats())])
    for length in 0..<full.count {
        #expect(decodeFailure([FlowDelta].self, full.prefix(length))?.code == .invalidInput, "prefix of \(length) bytes")
    }
}

@Test func okBytesDecodedAsTheWrongPayloadTypeThrowInvalidInput() throws {
    let bytes = XPCCodec.encode(XPCResponse.ok(status()))
    #expect(decodeFailure(XPCResponse<[Policy]>.self, bytes)?.code == .invalidInput)
    #expect(decodeFailure(XPCResponse<FilterHello>.self, bytes)?.code == .invalidInput)
    #expect(decodeFailure(XPCResponse<Policy>.self, bytes)?.code == .invalidInput)
    #expect(decodeFailure(XPCResponse<LiveUpdate>.self, bytes)?.code == .invalidInput)
    #expect(decodeFailure(XPCResponse<[FlowDelta]>.self, bytes)?.code == .invalidInput)
}

@Test func payloadBytesDecodedAsAResponseThrowInvalidInput() {
    #expect(decodeFailure(XPCResponse<DaemonStatus>.self, XPCCodec.encode(status()))?.code == .invalidInput)
    #expect(decodeFailure(XPCResponse<[FlowDelta]>.self, XPCCodec.encode([FlowDelta]()))?.code == .invalidInput)
}

@Test func responseBytesDecodedAsABarePayloadThrowInvalidInput() {
    #expect(decodeFailure(DaemonStatus.self, XPCCodec.encode(XPCResponse.ok(status())))?.code == .invalidInput)
    #expect(decodeFailure(PolicySnapshot.self, XPCCodec.encode(XPCResponse.ok(status())))?.code == .invalidInput)
}

@Test func decodeIgnoresUnknownFieldsFromANewerPeer() throws {
    let back = try #require(decoded(
        DaemonStatus.self,
        json(#"{"version":"9","snapshotRevision":2,"extensionConnected":false,"futureField":{"a":[1,2]},"another":null}"#)))
    #expect(back.version == "9")
    #expect(back.snapshotRevision == 2)
    #expect(!back.extensionConnected)
    #expect(back.extensionAppliedRevision == nil)
    #expect(back.lastExtensionContact == nil)
    #expect(back.lastFilterStopReason == nil)
}

@Test func decodeAcceptsAbsentOptionalFields() throws {
    let hello = try #require(decoded(FilterHello.self, json(#"{"pid":77}"#)))
    #expect(hello.pid == 77)
    #expect(hello.appliedRevision == nil)
    #expect(hello.lastStopReason == nil)
    let explicitNulls = try #require(decoded(FilterHello.self, json(#"{"pid":77,"appliedRevision":null,"lastStopReason":null}"#)))
    #expect(explicitNulls.appliedRevision == nil)
    #expect(explicitNulls.lastStopReason == nil)
}

@Test func decodeIsIndependentOfKeyOrderAndWhitespace() throws {
    let back = try #require(decoded(
        FilterHello.self, json("\n {\n \"lastStopReason\" : \"x\" ,\t\"pid\":5, \"appliedRevision\": 9 }\n")))
    expectSame(back, FilterHello(appliedRevision: 9, pid: 5, lastStopReason: "x"))
}

// MARK: - Numbers and dates

@Test func maximumRevisionAndCountersSurviveARoundTrip() throws {
    let big: UInt64 = .max
    let s = status(revision: big, applied: big)
    let back = try #require(okValue(try unwrap(roundTrip(XPCResponse.ok(s)))))
    #expect(back.snapshotRevision == .max)
    #expect(back.extensionAppliedRevision == .max)

    let snapshot = try #require(roundTrip(PolicySnapshot(revision: .max, policies: [])))
    #expect(snapshot.revision == .max)

    let stats = flowStats(out: .max, in: .max, allowed: .max, blocked: .max, wouldBlock: .max)
    let rows = try #require(roundTrip([FlowDelta(key: flowKey("a"), stats: stats)]))
    #expect(rows.first?.stats == stats)
    #expect(rows.first?.stats.bytesOut == .max)
    #expect(rows.first?.stats.wouldBlockFlows == .max)
}

@Test func countersAboveTheDoublePrecisionLimitStayExact() throws {
    // 2^53 + 1 is the first integer a Double cannot hold, so a decoder that goes through Double rounds it.
    let counters: [UInt64] = [(1 << 53) + 1, (1 << 53) + 3, .max - 1, 1 << 63, (1 << 63) + 1]
    for value in counters {
        let stats = flowStats(out: value, in: value &- 1, allowed: value, blocked: value, wouldBlock: value)
        let back = try #require(roundTrip(LiveRow(key: flowKey("a"), stats: stats)))
        #expect(back.stats == stats, "counter \(value)")
        let back2 = try #require(okValue(try unwrap(roundTrip(XPCResponse.ok(status(revision: value, applied: value))))))
        #expect(back2.snapshotRevision == value, "revision \(value)")
        #expect(back2.extensionAppliedRevision == value, "applied \(value)")
    }
}

@Test func pidExtremesSurviveARoundTrip() throws {
    for pid in [Int32.min, -1, 0, 1, Int32.max] {
        let hello = FilterHello(appliedRevision: nil, pid: pid, lastStopReason: nil)
        expectSame(try #require(roundTrip(hello)), hello, "pid \(pid)")
    }
}

@Test func datesComeBackExactlyEqual() throws {
    let dates: [Date] = [
        Date(timeIntervalSinceReferenceDate: 12345.678901234),
        ts(1_700_000_000.123456), ts(0), ts(-1.5), ts(-62_135_769_600), Date.distantPast, Date.distantFuture,
        Date(timeIntervalSinceReferenceDate: 0), Date(timeIntervalSinceReferenceDate: 0.1),
    ]
    for date in dates {
        let s = status(contact: date)
        let back = try #require(okValue(try unwrap(roundTrip(XPCResponse.ok(s)))))
        #expect(back.lastExtensionContact == date, "date \(date.timeIntervalSinceReferenceDate)")
        #expect(back.lastExtensionContact?.timeIntervalSinceReferenceDate == date.timeIntervalSinceReferenceDate)

        let stats = flowStats(first: date, last: date)
        let row = try #require(roundTrip(LiveRow(key: flowKey("a"), stats: stats)))
        #expect(row.stats.firstSeen == date)
        #expect(row.stats.lastSeen == date)
    }
}

// MARK: - Properties (fixed seed)

@Test func randomStatusesRoundTripExactly() throws {
    let seed: UInt64 = 0x1BC5_0001
    var rng = SeededGenerator(seed: seed)
    for i in 0..<300 {
        let original = rng.status()
        let back = try #require(decoded(XPCResponse<DaemonStatus>.self, XPCCodec.encode(XPCResponse.ok(original))), "seed \(seed) case \(i)")
        expectSame(try #require(okValue(back)), original, "seed \(seed) case \(i)")
    }
}

@Test func randomFlowDeltaArraysRoundTripExactlyInOrder() throws {
    let seed: UInt64 = 0x1BC5_0002
    var rng = SeededGenerator(seed: seed)
    for i in 0..<200 {
        let original = rng.deltas()
        let back = try #require(decoded([FlowDelta].self, XPCCodec.encode(original)), "seed \(seed) case \(i)")
        expectSame(back, original, "seed \(seed) case \(i)")
    }
}

@Test func randomLiveUpdatesRoundTripExactly() throws {
    let seed: UInt64 = 0x1BC5_0003
    var rng = SeededGenerator(seed: seed)
    for i in 0..<200 {
        let rows = (0..<Int.random(in: 0...6, using: &rng)).map { _ in LiveRow(key: rng.key(), stats: rng.stats()) }
        let original = LiveUpdate(rows: rows, isFullSnapshot: rng.chance(50))
        let back = try #require(decoded(XPCResponse<LiveUpdate>.self, XPCCodec.encode(XPCResponse.ok(original))), "seed \(seed) case \(i)")
        let update = try #require(okValue(back))
        #expect(update.rows == original.rows, "seed \(seed) case \(i)")
        #expect(update.isFullSnapshot == original.isFullSnapshot, "seed \(seed) case \(i)")
    }
}

@Test func randomBytesNeverDecodeAndAlwaysReportInvalidInput() throws {
    let seed: UInt64 = 0x1BC5_0004
    var rng = SeededGenerator(seed: seed)
    for i in 0..<300 {
        let length = Int.random(in: 0...64, using: &rng)
        let bytes = Data((0..<length).map { _ in UInt8.random(in: 0...255, using: &rng) })
        let error = decodeFailure(XPCResponse<DaemonStatus>.self, bytes)
        #expect(error?.code == .invalidInput, "seed \(seed) case \(i) bytes \(Array(bytes))")
    }
}

@Test func randomlyCorruptedEncodingsNeverCrashAndReportInvalidInputWhenTheyFail() throws {
    let seed: UInt64 = 0x1BC5_0005
    var rng = SeededGenerator(seed: seed)
    for i in 0..<300 {
        var bytes = XPCCodec.encode(XPCResponse.ok(rng.status()))
        let index = Int.random(in: 0..<bytes.count, using: &rng)
        bytes[bytes.startIndex + index] = UInt8.random(in: 0...255, using: &rng)
        if let error = decodeFailure(XPCResponse<DaemonStatus>.self, bytes) {
            #expect(error.code == .invalidInput, "seed \(seed) case \(i)")
        }
    }
}

// MARK: - Size

@Test func manyRowsRoundTrip() throws {
    let rows = (0..<2000).map { LiveRow(key: flowKey("host\($0).example", port: $0 % 65536), stats: flowStats(out: UInt64($0))) }
    let back = try #require(roundTrip(LiveUpdate(rows: rows, isFullSnapshot: true)))
    #expect(back.rows == rows)
}
