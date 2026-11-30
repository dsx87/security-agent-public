import Foundation
import PolicyEngine
import PolicyModel
import Testing

// Every construction of a PolicyEngine value goes through this file, so a signature mismatch is a one-place fix.
// Assumed: public memberwise inits for FlowOrigin, FlowFacts and RuleRef; ProcessIdentity is built through
// `unknown(uid:)` and its public vars.

func ip(_ text: String, sourceLocation: SourceLocation = #_sourceLocation) throws -> IPAddress {
    try #require(IPAddress(text), "unparseable IP literal \(text)", sourceLocation: sourceLocation)
}

func cidr(_ text: String, sourceLocation: SourceLocation = #_sourceLocation) throws -> CIDR {
    try #require(CIDR(text), "unparseable CIDR \(text)", sourceLocation: sourceLocation)
}

func hostPattern(_ text: String, sourceLocation: SourceLocation = #_sourceLocation) throws -> HostPattern {
    try #require(HostPattern(text), "unparseable host pattern \(text)", sourceLocation: sourceLocation)
}

enum Who {
    static let chromeSigningID = "com.google.Chrome"
    static let chromeTeam = "EQHXZ8M8AV"
    static let chromePath = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

    static func identity(
        signingID: String? = nil, teamID: String? = nil, cdhash: String? = nil, isPlatform: Bool = false,
        path: String = "", uid: UInt32 = 501
    ) -> ProcessIdentity {
        var p = ProcessIdentity.unknown(uid: uid)
        p.signingID = signingID
        p.teamID = teamID
        p.cdhash = cdhash
        p.isPlatform = isPlatform
        p.path = path
        return p
    }

    static var chrome: ProcessIdentity {
        identity(signingID: chromeSigningID, teamID: chromeTeam, path: chromePath)
    }

    static var chromeHelper: ProcessIdentity {
        identity(
            signingID: "com.google.Chrome.helper", teamID: chromeTeam,
            path: "/Applications/Google Chrome.app/Contents/Frameworks/Helper")
    }

    static var curl: ProcessIdentity {
        identity(signingID: "com.apple.curl", isPlatform: true, path: "/usr/bin/curl")
    }

    static var unknown: ProcessIdentity { ProcessIdentity.unknown(uid: 501) }
}

func flow(
    host: String? = nil, ip address: String = "93.184.215.14", port: Int = 443,
    transport: FlowTransport = .tcp, direction: FlowDirection = .outbound,
    sourceLocation: SourceLocation = #_sourceLocation
) throws -> FlowFacts {
    FlowFacts(
        hostname: host, ip: try ip(address, sourceLocation: sourceLocation), port: port,
        transport: transport, direction: direction)
}

func evaluate(
    _ policies: [Policy], process: ProcessIdentity = Who.chrome, app: ProcessIdentity? = nil, flow: FlowFacts
) -> NetworkDecision {
    CompiledPolicySet(policies: policies).evaluate(origin: FlowOrigin(process: process, app: app), flow: flow)
}

func ref(_ n: Int, _ policyName: String, _ ruleID: String) -> RuleRef {
    RuleRef(policyID: testUUID(n), policyName: policyName, ruleID: ruleID)
}
