import Foundation
import PolicyEngine
import PolicyModel
import Testing

// MARK: - IPAddress

@Test func parsesIPv4IntoFourBytes() throws {
    #expect(try ip("10.1.2.3").bytes == [10, 1, 2, 3])
    #expect(try ip("0.0.0.0").bytes == [0, 0, 0, 0])
    #expect(try ip("255.255.255.255").bytes == [255, 255, 255, 255])
}

@Test func parsesIPv6IntoSixteenBytes() throws {
    #expect(try ip("2001:db8::1").bytes == [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    #expect(try ip("::1").bytes == [UInt8](repeating: 0, count: 15) + [1])
    #expect(try ip("::").bytes == [UInt8](repeating: 0, count: 16))
    #expect(try ip("FE80::ABCD").bytes == [0xfe, 0x80] + [UInt8](repeating: 0, count: 12) + [0xab, 0xcd])
}

@Test(arguments: [
    ("010.0.0.1", [10, 0, 0, 1]),
    ("08.0.0.1", [8, 0, 0, 1]),
    ("001.002.003.004", [1, 2, 3, 4]),
    ("192.168.000.001", [192, 168, 0, 1]),
] as [(String, [UInt8])])
func leadingZeroOctetsAreDecimalNotOctal(text: String, bytes: [UInt8]) throws {
    #expect(try ip(text).bytes == bytes)
}

@Test(arguments: [
    "", " ", "10.1", "1", "10.1.2", "0x7f.0.0.1", "0x7f000001", "2130706433", "256.0.0.1", "1.2.3.4.5", "1.2.3.",
    ".1.2.3", "-1.0.0.1", "10.0.0.1/8", " 10.0.0.1", "10.0.0.1 ", "10.0.0.1\n", "abc", "::g", ":::", "1:2:3:4:5:6:7:8:9",
    "\u{FF11}\u{FF10}.0.0.1", "1.2.3.\u{0664}",
])
func rejectsMalformedAddresses(text: String) {
    #expect(IPAddress(text) == nil, "accepted \(text.debugDescription)")
}

@Test func equalAddressesWrittenDifferentlyAreEqualAndHashEqual() throws {
    let a = try ip("010.0.0.1"), b = try ip("10.0.0.1")
    #expect(a == b)
    #expect(Set([a, b]).count == 1)
    #expect(try ip("2001:DB8::1") == ip("2001:db8:0:0:0:0:0:1"))
    #expect(try ip("10.0.0.1") != ip("10.0.0.2"))
}

@Test func descriptionRoundTripsThroughParsing() throws {
    for text in ["10.1.2.3", "255.0.0.1", "2001:db8::1", "::1", "::", "fe80::abcd"] {
        let address = try ip(text)
        #expect(IPAddress(address.description) == address, "description \(address.description) of \(text)")
    }
    #expect(try ip("10.1.2.3").description == "10.1.2.3")
}

@Test func addressSurvivesCodableRoundTrip() throws {
    for text in ["10.1.2.3", "2001:db8::1"] {
        let address = try ip(text)
        let data = try JSONEncoder().encode([address])
        #expect(try JSONDecoder().decode([IPAddress].self, from: data) == [address])
    }
}

@Test func ipv4MappedIPv6NormalisesToTheFourByteAddress() throws {
    for text in ["::ffff:10.1.2.3", "::FFFF:10.1.2.3", "::ffff:0a01:0203"] {
        let mapped = try ip(text)
        #expect(mapped.bytes == [10, 1, 2, 3], "\(text)")
        #expect(mapped == (try ip("10.1.2.3")), "\(text)")
        #expect(mapped.description == "10.1.2.3", "\(text)")
    }
}

@Test func mappedAddressWithLeadingZeroDottedOctetIsDecimal() throws {
    #expect(IPAddress("::ffff:010.1.2.3")?.bytes == [10, 1, 2, 3])
}

@Test func mappedCIDRWithLeadingZeroDottedOctetIsDecimal() throws {
    let rule = try cidr("::ffff:010.0.0.0/104")
    #expect(try rule.contains(ip("10.1.2.3")))
    #expect(try !rule.contains(ip("8.1.2.3")))
}

@Test func ipv6AddressesOutsideTheMappedRangeStaySixteenBytes() throws {
    #expect(try ip("::fffe:10.1.2.3").bytes.count == 16)
    #expect(try ip("::1").bytes.count == 16)
    #expect(try ip("2001:db8::ffff:a01:203").bytes.count == 16)
}

// MARK: - CIDR

@Test func cidrContainsV4AndV6() throws {
    #expect(try cidr("10.0.0.0/8").contains(ip("10.1.2.3")))
    #expect(try cidr("2001:db8::/32").contains(ip("2001:db8::1")))
    #expect(try !cidr("10.0.0.0/8").contains(ip("11.1.2.3")))
    #expect(try !cidr("2001:db8::/32").contains(ip("2001:db9::1")))
}

@Test func v4RuleNeverMatchesV6AndViceVersa() throws {
    #expect(try !cidr("0.0.0.0/0").contains(ip("::1")))
    #expect(try !cidr("0.0.0.0/0").contains(ip("2001:db8::1")))
    #expect(try !cidr("::/0").contains(ip("10.1.2.3")))
    #expect(try cidr("::/0").contains(ip("2001:db8::1")))
    #expect(try cidr("0.0.0.0/0").contains(ip("10.1.2.3")))
}

@Test func v4PrefixBoundaries() throws {
    let slash8 = try cidr("10.0.0.0/8")
    #expect(try slash8.contains(ip("10.0.0.0")))
    #expect(try slash8.contains(ip("10.255.255.255")))
    #expect(try !slash8.contains(ip("9.255.255.255")))
    #expect(try !slash8.contains(ip("11.0.0.0")))
}

@Test func slash32MatchesOnlyThatAddress() throws {
    let single = try cidr("1.1.1.1/32")
    #expect(try single.contains(ip("1.1.1.1")))
    #expect(try !single.contains(ip("1.1.1.0")))
    #expect(try !single.contains(ip("1.1.1.2")))
}

@Test func slash0MatchesEveryAddressOfItsFamily() throws {
    for text in ["0.0.0.0", "10.1.2.3", "255.255.255.255"] {
        #expect(try cidr("0.0.0.0/0").contains(ip(text)))
    }
    for text in ["::", "::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"] {
        #expect(try cidr("::/0").contains(ip(text)))
    }
}

@Test func prefixNotOnAByteBoundaryMasksBits() throws {
    let private172 = try cidr("172.16.0.0/12")
    #expect(try private172.contains(ip("172.16.0.0")))
    #expect(try private172.contains(ip("172.31.255.255")))
    #expect(try !private172.contains(ip("172.15.255.255")))
    #expect(try !private172.contains(ip("172.32.0.0")))

    let v6 = try cidr("2001:db8::/33")
    #expect(try v6.contains(ip("2001:db8:7fff::1")))
    #expect(try !v6.contains(ip("2001:db8:8000::")))
}

@Test func hostBitsSetInTheRuleAreIgnored() throws {
    let sloppy = try cidr("10.1.2.3/8")
    #expect(try sloppy.contains(ip("10.200.0.1")))
    #expect(try !sloppy.contains(ip("11.1.2.3")))
}

@Test func v6SingleAddressPrefix() throws {
    let single = try cidr("::1/128")
    #expect(try single.contains(ip("::1")))
    #expect(try !single.contains(ip("::2")))
}

@Test func ipv4MappedAddressIsContainedByTheV4CIDR() throws {
    #expect(try cidr("10.0.0.0/8").contains(ip("::ffff:10.1.2.3")))
    #expect(try !cidr("10.0.0.0/8").contains(ip("::ffff:11.1.2.3")))
    #expect(try cidr("1.1.1.1/32").contains(ip("::ffff:1.1.1.1")))
}

@Test func cidrWithoutPrefixIsASingleHost() throws {
    let v4 = try cidr("1.1.1.1")
    #expect(try v4.contains(ip("1.1.1.1")))
    #expect(try !v4.contains(ip("1.1.1.2")))
    #expect(try !v4.contains(ip("1.1.0.1")))
    let v6 = try cidr("2001:db8::1")
    #expect(try v6.contains(ip("2001:db8::1")))
    #expect(try !v6.contains(ip("2001:db8::2")))
}

@Test func leadingZeroCIDRIsDecimal() throws {
    let rule = try cidr("010.0.0.0/8")
    #expect(try rule.contains(ip("10.1.2.3")))
    #expect(try !rule.contains(ip("8.1.2.3")))
}

@Test(arguments: ["", "garbage", "10.0.0.0/33", "::1/129", "10.0.0.0/-1", "10.0.0.0/", "/8", "10.0.0.0/8/8", "10.1/8", "0x7f.0.0.1/8"])
func rejectsMalformedCIDRs(text: String) {
    #expect(CIDR(text) == nil, "accepted \(text.debugDescription)")
}

// MARK: - ProcessIdentity and wire types

@Test func unknownIdentityHasNoFactsAndKeepsUID() {
    let unknown = ProcessIdentity.unknown(uid: 0)
    #expect(unknown.path == "")
    #expect(unknown.signingID == nil)
    #expect(unknown.teamID == nil)
    #expect(unknown.cdhash == nil)
    #expect(!unknown.isPlatform)
    #expect(unknown.uid == 0)
    #expect(ProcessIdentity.unknown(uid: 501).uid == 501)
}

@Test func originAndRefSurviveCodableRoundTrip() throws {
    let origin = FlowOrigin(process: Who.chromeHelper, app: Who.chrome)
    let bare = FlowOrigin(process: Who.unknown, app: nil)
    let decoder = JSONDecoder()
    #expect(try decoder.decode(FlowOrigin.self, from: JSONEncoder().encode(origin)) == origin)
    #expect(try decoder.decode(FlowOrigin.self, from: JSONEncoder().encode(bare)) == bare)
    let r = ref(7, "Policy", "r9")
    #expect(try decoder.decode(RuleRef.self, from: JSONEncoder().encode(r)) == r)
}

@Test(arguments: ["\"10.1\"", "\"\"", "\"0x7f.0.0.1\"", "\"::1%en0\"", "\"not an ip\"", "\"10.0.0.1/8\"", "5", "null", "true", "[\"10.0.0.1\"]", "{}"])
func decodingAnInvalidIPAddressThrows(json: String) {
    #expect(throws: DecodingError.self, "decoded \(json)") {
        try JSONDecoder().decode(IPAddress.self, from: Data(json.utf8))
    }
}

@Test func decodingOneBadAddressFailsTheWholeArray() {
    #expect(throws: DecodingError.self) {
        try JSONDecoder().decode([IPAddress].self, from: Data(#"["10.0.0.1","10.1"]"#.utf8))
    }
}
