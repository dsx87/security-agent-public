import Foundation
import PolicyEngine
import Testing

@testable import FilterCore

private func key(_ n: UInt8) -> FlowTokens { Fixtures.tokens(n) }

private func origin(_ uid: UInt32) -> FlowOrigin {
    FlowOrigin(process: Fixtures.identity(signingID: "com.test.\(uid)", uid: uid), app: nil)
}

@Test func cacheReturnsWhatWasPut() {
    let cache = IdentityCache(limit: 4)
    cache.put(key(1), origin(1))
    #expect(cache.get(key(1)) == origin(1))
}

@Test func cacheMissReturnsNil() {
    let cache = IdentityCache(limit: 4)
    #expect(cache.get(key(1)) == nil)
}

@Test func cacheDistinguishesTokensThatDifferOnlyInTheAppToken() {
    let cache = IdentityCache(limit: 4)
    cache.put(Fixtures.tokens(1), origin(1))
    cache.put(Fixtures.tokens(1, app: 2), origin(2))
    #expect(cache.get(Fixtures.tokens(1)) == origin(1))
    #expect(cache.get(Fixtures.tokens(1, app: 2)) == origin(2))
    #expect(cache.get(Fixtures.tokens(1, app: 3)) == nil)
}

@Test func cacheEvictsTheOldestInsertionAtTheLimit() {
    let cache = IdentityCache(limit: 3)
    for n in 1...3 { cache.put(key(UInt8(n)), origin(UInt32(n))) }
    for n in 1...3 { #expect(cache.get(key(UInt8(n))) == origin(UInt32(n))) }
    cache.put(key(4), origin(4))
    #expect(cache.get(key(1)) == nil)
    for n in 2...4 { #expect(cache.get(key(UInt8(n))) == origin(UInt32(n))) }
    cache.put(key(5), origin(5))
    #expect(cache.get(key(2)) == nil)
    for n in 3...5 { #expect(cache.get(key(UInt8(n))) == origin(UInt32(n))) }
}

@Test func cacheOfLimitOneKeepsOnlyTheNewest() {
    let cache = IdentityCache(limit: 1)
    cache.put(key(1), origin(1))
    cache.put(key(2), origin(2))
    #expect(cache.get(key(1)) == nil)
    #expect(cache.get(key(2)) == origin(2))
}

@Test func putOfAnExistingKeyReplacesTheValueAndMakesItNewest() {
    let cache = IdentityCache(limit: 3)
    for n in 1...3 { cache.put(key(UInt8(n)), origin(UInt32(n))) }
    cache.put(key(1), origin(100))
    #expect(cache.get(key(1)) == origin(100))
    cache.put(key(4), origin(4))
    #expect(cache.get(key(2)) == nil)
    #expect(cache.get(key(1)) == origin(100))
    #expect(cache.get(key(3)) == origin(3))
    #expect(cache.get(key(4)) == origin(4))
}

@Test func putOfAnExistingKeyDoesNotEvictAnythingWhenFull() {
    let cache = IdentityCache(limit: 2)
    cache.put(key(1), origin(1))
    cache.put(key(2), origin(2))
    cache.put(key(2), origin(22))
    #expect(cache.get(key(1)) == origin(1))
    #expect(cache.get(key(2)) == origin(22))
}

@Test func getDoesNotRefreshTheEntry() {
    let cache = IdentityCache(limit: 3)
    for n in 1...3 { cache.put(key(UInt8(n)), origin(UInt32(n))) }
    for _ in 0..<5 { #expect(cache.get(key(1)) == origin(1)) }
    cache.put(key(4), origin(4))
    #expect(cache.get(key(1)) == nil)
    #expect(cache.get(key(2)) == origin(2))
}

@Test func defaultLimitIs4096() {
    let cache = IdentityCache()
    func token(_ n: Int) -> FlowTokens { FlowTokens(processToken: Data("t\(n)".utf8), appToken: nil) }
    for n in 0..<4096 { cache.put(token(n), origin(UInt32(n))) }
    #expect(cache.get(token(0)) == origin(0))
    cache.put(token(4096), origin(4096))
    #expect(cache.get(token(0)) == nil)
    #expect(cache.get(token(1)) == origin(1))
    #expect(cache.get(token(4096)) == origin(4096))
}

@Test(arguments: [1, 2, 3, 5, 8])
func randomOperationsMatchAnInsertionOrderModel(limit: Int) {
    let seed = UInt64(0xC4C4E + limit)
    var rng = SeededGenerator(seed: seed)
    let cache = IdentityCache(limit: limit)
    var model: [(key: UInt8, uid: UInt32)] = []
    for step in 0..<500 {
        let k = UInt8(Int.random(in: 0..<12, using: &rng))
        if rng.chance(60) {
            let uid = UInt32(step)
            cache.put(key(k), origin(uid))
            model.removeAll { $0.key == k }
            model.append((k, uid))
            if model.count > limit { model.removeFirst(model.count - limit) }
        } else {
            let expected = model.first { $0.key == k }.map { origin($0.uid) }
            #expect(cache.get(key(k)) == expected, "seed \(seed) step \(step): get(\(k))")
        }
    }
    for k in UInt8(0)..<12 {
        let expected = model.first { $0.key == k }.map { origin($0.uid) }
        #expect(cache.get(key(k)) == expected, "seed \(seed) final: get(\(k))")
    }
}
