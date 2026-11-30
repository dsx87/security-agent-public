import PolicyEngine
import PolicyModel
import Testing

@Test func wildcardMatchesSubdomainsNotApex() throws {
    let wildcard = try hostPattern("*.slack.com")
    #expect(wildcard.matches("a.b.slack.com"))
    #expect(wildcard.matches("a.slack.com"))
    #expect(!wildcard.matches("slack.com"))
    #expect(try hostPattern("Example.COM").matches("example.com"))
}

@Test func matchingIsCaseInsensitiveInBothDirections() throws {
    #expect(try hostPattern("example.com").matches("EXAMPLE.Com"))
    #expect(try hostPattern("*.Slack.COM").matches("API.slack.com"))
    #expect(try hostPattern("*.slack.com").matches("Api.SLACK.com"))
}

@Test(arguments: ["evilslack.com", "slack.com.evil.com", "xslack.com", "slack.co", "a.slack.com.au", ".slack.com", ""])
func wildcardRejectsLookalikes(host: String) throws {
    #expect(!(try hostPattern("*.slack.com").matches(host)), "matched \(host.debugDescription)")
}

@Test(arguments: ["www.example.com", "example.com.au", "xexample.com", "example.co", "example.com.evil.com"])
func exactNameMatchesOnlyItself(host: String) throws {
    let exact = try hostPattern("example.com")
    #expect(exact.matches("example.com"))
    #expect(!exact.matches(host), "matched \(host)")
}

@Test(arguments: ["example.com", "a.b.c.example.org", "EXAMPLE.COM", "localhost", "x"])
func starMatchesEveryName(host: String) throws {
    #expect(try hostPattern("*").matches(host))
}

@Test func wildcardWithDeepLabelsMatchesMoreThanOneLeadingLabel() throws {
    let deep = try hostPattern("*.cdn.example.com")
    #expect(deep.matches("a.cdn.example.com"))
    #expect(deep.matches("a.b.cdn.example.com"))
    #expect(!deep.matches("cdn.example.com"))
    #expect(!deep.matches("a.example.com"))
}

@Test func veryLongHostNameDoesNotBreakMatching() throws {
    let long = String(repeating: "a", count: 63) + "." + String(repeating: "b.", count: 100) + "slack.com"
    #expect(try hostPattern("*.slack.com").matches(long))
    #expect(!(try hostPattern("slack.com").matches(long)))
}

@Test func oneTrailingDotOnTheFlowHostIsIgnored() throws {
    #expect(try hostPattern("example.com").matches("example.com."))
    #expect(try hostPattern("example.com").matches("EXAMPLE.com."))
    #expect(try hostPattern("*.example.com").matches("a.example.com."))
    #expect(try hostPattern("*.example.com").matches("a.b.example.com."))
    #expect(try hostPattern("*").matches("example.com."))
}

@Test func trailingDotDoesNotLetTheApexMatchAWildcard() throws {
    #expect(!(try hostPattern("*.example.com").matches("example.com.")))
    #expect(!(try hostPattern("*.example.com").matches("example.com")))
}

@Test func onlyOneTrailingDotIsRemoved() throws {
    #expect(!(try hostPattern("example.com").matches("example.com..")))
    #expect(!(try hostPattern("*.example.com").matches("a.example.com..")))
}

@Test func aLoneDotMatchesOnlyStar() throws {
    #expect(try hostPattern("*").matches("."))
    #expect(!(try hostPattern("example.com").matches(".")))
    #expect(!(try hostPattern("*.example.com").matches(".")))
    #expect(!(try hostPattern("a").matches(".")))
}
