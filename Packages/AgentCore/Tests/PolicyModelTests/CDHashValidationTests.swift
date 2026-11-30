import Foundation
import PolicyModel
import Testing

private let valid40 = "0123456789abcdef0123456789abcdef01234567"

private func policy(cdhash: String) -> Data {
    PolicyJSON.policy(matches: [#"{"path":"/opt/tool","cdhash":"\#(cdhash)"}"#])
}

@Test(arguments: [
    valid40,
    valid40.uppercased(),
    "0123456789ABCDEFabcdef0123456789abcdef01",
    String(repeating: "f", count: 40),
    String(repeating: "0", count: 40),
])
func acceptsFortyASCIIHexCharactersInEitherCase(cdhash: String) throws {
    let p = try #require(expectAccepted(policy(cdhash: cdhash)))
    #expect(p.target.match == [.path("/opt/tool", cdhash: cdhash)])
}

private let badCDHashes: [String] = {
    let short: String = String(valid40.dropLast())
    let withG: String = short + "g"
    let withZ: String = "z" + String(valid40.dropFirst())
    let withSpace: String = short + " "
    let withPrefix: String = "0x" + String(valid40.dropFirst(2))
    let fullwidth: String = String(repeating: "\u{FF41}", count: 40)
    let fullwidthLast: String = short + "\u{FF41}"
    let twoByteLast: String = String(valid40.dropLast(2)) + "\u{00E9}"
    let arabicDigits: String = String(valid40.dropLast(2)) + "\u{0661}\u{0662}"
    return [short, valid40 + "0", "", "abcd", withG, withZ, withSpace, withPrefix, fullwidth, fullwidthLast, twoByteLast, arabicDigits]
}()

@Test(arguments: badCDHashes)
func rejectsCDHashesThatAreNotFortyASCIIHexCharacters(cdhash: String) {
    expectInvalid(policy(cdhash: cdhash), [.invalidCDHash(cdhash)])
}

@Test func reportsEachBadCDHashOfOnePolicy() {
    let data = PolicyJSON.policy(matches: [
        #"{"path":"/opt/a","cdhash":"abcd"}"#,
        #"{"path":"/opt/b","cdhash":"\#(valid40)"}"#,
        #"{"path":"/opt/c","cdhash":"\#(valid40)0"}"#,
    ])
    expectInvalid(data, [.invalidCDHash("abcd"), .invalidCDHash(valid40 + "0")])
}

@Test func pathTargetWithoutCDHashIsStillAccepted() {
    expectAccepted(PolicyJSON.policy(matches: [#"{"path":"/opt/tool"}"#]))
}
