import Foundation
import FlowAggregation
import Testing

private let now = ts(10_000)

@Test func outcomeFilterCasesIterateInDeclaredOrder() {
    #expect(OutcomeFilter.allCases == [.all, .active, .blocked, .wouldBlock, .sensitive])
}

@Test func allMatchesEveryStats() {
    let samples = [
        stats(),
        stats(allowed: 1, last: now),
        stats(blocked: 3, last: ts(0)),
        stats(wouldBlock: 2, last: ts(0)),
        stats(out: .max, in: .max, allowed: .max, blocked: .max, wouldBlock: .max, first: ts(0), last: ts(99_999)),
    ]
    for s in samples {
        #expect(OutcomeFilter.all.matches(s, now: now))
    }
}

@Test func activeMatchesLastSeenAtNow() {
    #expect(OutcomeFilter.active.matches(stats(last: now), now: now))
}

@Test func activeMatchesLastSeen59SecondsAgo() {
    #expect(OutcomeFilter.active.matches(stats(last: ts(10_000 - 59)), now: now))
}

@Test func activeMatchesLastSeenExactly60SecondsAgo() {
    #expect(OutcomeFilter.active.matches(stats(last: ts(10_000 - 60)), now: now))
}

@Test func activeRejectsLastSeen61SecondsAgo() {
    #expect(!OutcomeFilter.active.matches(stats(last: ts(10_000 - 61)), now: now))
}

@Test func activeRejectsJustPastTheBoundaryBySubSecond() {
    let s = stats(last: Date(timeIntervalSince1970: 10_000 - 60.001))
    #expect(!OutcomeFilter.active.matches(s, now: now))
}

@Test func activeMatchesJustInsideTheBoundaryBySubSecond() {
    let s = stats(last: Date(timeIntervalSince1970: 10_000 - 59.999))
    #expect(OutcomeFilter.active.matches(s, now: now))
}

@Test func activeUsesLastSeenNotFirstSeen() {
    let recentLast = stats(first: ts(0), last: ts(10_000 - 5))
    #expect(OutcomeFilter.active.matches(recentLast, now: now))
    let staleLast = stats(first: ts(10_000 - 5), last: ts(10_000 - 100))
    #expect(!OutcomeFilter.active.matches(staleLast, now: now))
}

@Test func activeIgnoresOutcomeCounters() {
    let old = ts(10_000 - 3600)
    #expect(!OutcomeFilter.active.matches(stats(allowed: 5, blocked: 5, wouldBlock: 5, last: old), now: now))
    #expect(OutcomeFilter.active.matches(stats(last: now), now: now))
}

@Test func activeIsRelativeToTheGivenNow() {
    let s = stats(last: ts(500))
    #expect(OutcomeFilter.active.matches(s, now: ts(560)))
    #expect(!OutcomeFilter.active.matches(s, now: ts(561)))
}

@Test func blockedMatchesWhenBlockedFlowsIsOne() {
    #expect(OutcomeFilter.blocked.matches(stats(blocked: 1), now: now))
}

@Test func blockedMatchesLargeCount() {
    #expect(OutcomeFilter.blocked.matches(stats(blocked: .max), now: now))
}

@Test func blockedRejectsZeroBlockedFlows() {
    #expect(!OutcomeFilter.blocked.matches(stats(allowed: 9, blocked: 0, wouldBlock: 9, last: now), now: now))
}

@Test func blockedIgnoresRecency() {
    #expect(OutcomeFilter.blocked.matches(stats(blocked: 1, last: ts(0)), now: now))
}

@Test func wouldBlockMatchesWhenWouldBlockFlowsIsOne() {
    #expect(OutcomeFilter.wouldBlock.matches(stats(wouldBlock: 1), now: now))
}

@Test func wouldBlockMatchesLargeCount() {
    #expect(OutcomeFilter.wouldBlock.matches(stats(wouldBlock: .max), now: now))
}

@Test func wouldBlockRejectsZeroWouldBlockFlows() {
    #expect(!OutcomeFilter.wouldBlock.matches(stats(allowed: 9, blocked: 9, wouldBlock: 0, last: now), now: now))
}

@Test func wouldBlockIgnoresRecency() {
    #expect(OutcomeFilter.wouldBlock.matches(stats(wouldBlock: 1, last: ts(0)), now: now))
}

@Test func blockedAndWouldBlockAreIndependent() {
    let onlyBlocked = stats(blocked: 1)
    let onlyWould = stats(wouldBlock: 1)
    #expect(OutcomeFilter.blocked.matches(onlyBlocked, now: now))
    #expect(!OutcomeFilter.wouldBlock.matches(onlyBlocked, now: now))
    #expect(OutcomeFilter.wouldBlock.matches(onlyWould, now: now))
    #expect(!OutcomeFilter.blocked.matches(onlyWould, now: now))
}

// Exhaustive grid compared against a hand-written table of the spec.
@Test func everyFilterAgreesWithTheSpecOverACounterAndAgeGrid() {
    let counts: [UInt64] = [0, 1, 2, .max]
    let ages: [Int] = [0, 1, 59, 60, 61, 3600]
    for blocked in counts {
        for would in counts {
            for age in ages {
                let s = stats(allowed: 1, blocked: blocked, wouldBlock: would, last: ts(10_000 - age))
                let expected: [OutcomeFilter: Bool] = [
                    .all: true, .active: age <= 60, .blocked: blocked > 0, .wouldBlock: would > 0, .sensitive: false,
                ]
                for f in OutcomeFilter.allCases {
                    #expect(
                        f.matches(s, now: now) == expected[f],
                        "\(f) blocked=\(blocked) wouldBlock=\(would) ageSeconds=\(age)")
                }
            }
        }
    }
}

// MARK: - File rows

private func fileStats(count: UInt64 = 1, wouldBlock: UInt64 = 0, sensitive: UInt64 = 0, last: Date = ts(0)) -> FileStats {
    FileStats(count: count, wouldBlock: wouldBlock, sensitive: sensitive, firstSeen: ts(0), lastSeen: last)
}

@Test func blockedNeverMatchesAFileRow() {
    let samples = [
        fileStats(), fileStats(count: .max, wouldBlock: .max, last: now), fileStats(wouldBlock: 1, last: now),
        fileStats(count: 9, last: ts(0)),
    ]
    for s in samples {
        #expect(!OutcomeFilter.blocked.matches(s, now: now), "count \(s.count) wouldBlock \(s.wouldBlock)")
    }
}

@Test func wouldBlockMatchesAFileRowWithWouldBlockAboveZero() {
    #expect(OutcomeFilter.wouldBlock.matches(fileStats(wouldBlock: 1), now: now))
    #expect(OutcomeFilter.wouldBlock.matches(fileStats(wouldBlock: .max, last: ts(0)), now: now))
    #expect(!OutcomeFilter.wouldBlock.matches(fileStats(count: .max, wouldBlock: 0, last: now), now: now))
}

@Test func allAndActiveFollowTheSameRulesForFileRows() {
    #expect(OutcomeFilter.all.matches(fileStats(count: 0), now: now))
    #expect(OutcomeFilter.active.matches(fileStats(last: ts(10_000 - 60)), now: now))
    #expect(!OutcomeFilter.active.matches(fileStats(wouldBlock: 5, last: ts(10_000 - 61)), now: now))
    #expect(!OutcomeFilter.active.matches(fileStats(last: Date(timeIntervalSince1970: 10_000 - 60.001)), now: now))
}

@Test func everyFilterAgreesWithTheSpecOverAFileRowGrid() {
    let counts: [UInt64] = [0, 1, 2, .max]
    let ages = [0, 1, 59, 60, 61, 3600]
    for count in counts {
        for would in counts {
            for sensitive in counts {
                for age in ages {
                    let s = fileStats(count: count, wouldBlock: would, sensitive: sensitive, last: ts(10_000 - age))
                    let expected: [OutcomeFilter: Bool] = [
                        .all: true, .active: age <= 60, .blocked: false, .wouldBlock: would > 0, .sensitive: sensitive > 0,
                    ]
                    for f in OutcomeFilter.allCases {
                        #expect(
                            f.matches(s, now: now) == expected[f],
                            "\(f) count=\(count) wouldBlock=\(would) sensitive=\(sensitive) age=\(age)")
                    }
                }
            }
        }
    }
}

@Test func outcomeSensitiveMatchesFileRowsOnly() {
    #expect(OutcomeFilter.sensitive.matches(fileStats(sensitive: 1), now: now))
    #expect(OutcomeFilter.sensitive.matches(fileStats(sensitive: .max, last: now), now: now))
    #expect(!OutcomeFilter.sensitive.matches(fileStats(count: .max, wouldBlock: .max, sensitive: 0, last: now), now: now))
    let networkSamples = [
        stats(), stats(allowed: 1, last: now), stats(blocked: 3, last: ts(0)), stats(wouldBlock: 2, last: now),
        stats(out: .max, in: .max, allowed: .max, blocked: .max, wouldBlock: .max, first: ts(0), last: now),
    ]
    for s in networkSamples {
        #expect(!OutcomeFilter.sensitive.matches(s, now: now), "network row \(s)")
    }
}

@Test func sensitiveIgnoresRecencyAndOtherCounters() {
    #expect(OutcomeFilter.sensitive.matches(fileStats(count: 1, wouldBlock: 0, sensitive: 1, last: ts(0)), now: now))
    #expect(!OutcomeFilter.sensitive.matches(fileStats(count: 9, wouldBlock: 9, sensitive: 0, last: now), now: now))
}
