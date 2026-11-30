import Foundation
import PolicyModel
import Testing

// NUL reaches validation through the JSON escape \u0000: the builder quotes without escaping, so the text is passed verbatim.
@Test func rejectsCIDRContainingNUL() {
    let data = PolicyJSON.policy(networkRules: [
        PolicyJSON.networkRule(dest: PolicyJSON.dest(hosts: [], cidrs: [#"::1\u0000x"#]))])
    expectInvalid(data, [.invalidCIDR(rule: "r2", "::1\u{0}x")])
}

@Test func rejectsIPv6CIDRWithZoneAndPrefix() {
    let data = PolicyJSON.policy(networkRules: [
        PolicyJSON.networkRule(dest: PolicyJSON.dest(hosts: [], cidrs: ["fe80::1%en0/64"]))])
    expectInvalid(data, [.invalidCIDR(rule: "r2", "fe80::1%en0/64")])
}

@Test func rejectsZoneAndNULInExceptCIDRsToo() {
    let data = PolicyJSON.policy(networkRules: [
        PolicyJSON.networkRule(
            dest: PolicyJSON.dest(hosts: ["*"]),
            except: #"{"cidrs":["fe80::1%en0/64","::1\u0000x"]}"#)])
    expectInvalid(data, [.invalidCIDR(rule: "r2", "fe80::1%en0/64"), .invalidCIDR(rule: "r2", "::1\u{0}x")])
}
