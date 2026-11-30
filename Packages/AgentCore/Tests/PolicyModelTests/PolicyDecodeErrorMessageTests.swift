import Foundation
import PolicyModel
import Testing

private func decodeError(_ data: Data) -> PolicyDecodeError? {
    guard case .failure(let error) = decodeOutcome(data) else { return nil }
    return error
}

@Test func tooLargeMessageNamesTheOneMiBLimit() throws {
    let error = try #require(decodeError(fixture("too-large")))

    #expect(error == .tooLarge)
    #expect(error.message == "The policy is larger than 1 MiB.")
}

@Test func malformedMessageEmbedsTheDecoderDetailAfterTheFixedPrefix() throws {
    let error = try #require(decodeError(Data("{not json".utf8)))

    guard case .malformed(let detail) = error else {
        Issue.record("expected .malformed, got \(error)")
        return
    }
    #expect(!detail.isEmpty)
    #expect(error.message == "The policy is not valid JSON: " + detail)
}

@Test func malformedMessageKeepsTheDetailVerbatim() {
    #expect(PolicyDecodeError.malformed("Missing key \"name\" at the top level.").message
        == "The policy is not valid JSON: Missing key \"name\" at the top level.")
}

@Test func invalidMessageJoinsEveryValidationErrorWithSemicolons() throws {
    let data = PolicyJSON.policy(
        name: "",
        networkRules: [PolicyJSON.networkRule(dest: PolicyJSON.dest(ports: [0]))])
    let error = try #require(decodeError(data))

    #expect(error == .invalid([.emptyName, .invalidPort(rule: "r2", 0)]))
    #expect(error.message == #"The policy is invalid: emptyName; invalidPort(rule: "r2", 0)"#)
}

@Test func invalidMessageForASingleErrorHasNoSeparator() throws {
    let error = try #require(decodeError(PolicyJSON.policy(name: "")))

    #expect(error.message == "The policy is invalid: emptyName")
}
