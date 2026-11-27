import Foundation
import Testing

@testable import PadVaultCore

@Suite("Wegman–Carter polynomial MAC")
struct PolyMACTests {
    func tag(_ key: [UInt8], _ chunks: [[UInt8]]) -> MACTag {
        var mac = key.withUnsafeBytes { PolyMAC(keyMaterial: $0) }
        for c in chunks { mac.update(c) }
        return mac.finalize()
    }

    @Test("mulmod matches 128-bit reference arithmetic")
    func mulmod() throws {
        guard #available(macOS 15, *) else { return }
        let p = PolyMAC.prime
        let samples: [UInt64] = [0, 1, 2, p - 1, p - 2, 1 << 60, 0x1234_5678_9ABC_DEF % p, (1 << 61) - 3]
        let rand = try randomBytes(8 * 64)
        let more = (0..<64).map { i in rand[(i * 8)..<(i * 8 + 8)].reduce(UInt64(0)) { $0 << 8 | UInt64($1) } & p % p }
        for a in samples + more {
            for b in samples + more.prefix(8) {
                let expected = UInt64((UInt128(a) * UInt128(b)) % UInt128(p))
                #expect(PolyMAC.mulmod(a, b) == expected)
            }
        }
    }

    @Test("Tag is independent of how the message is chunked")
    func chunking() throws {
        let key = try randomBytes(64)
        let msg = try randomBytes(1000)
        let whole = tag(key, [msg])
        for split in [1, 6, 7, 8, 13, 499, 999] {
            #expect(tag(key, [Array(msg[..<split]), Array(msg[split...])]) == whole, "split at \(split)")
        }
        #expect(tag(key, msg.map { [$0] }) == whole)
    }

    @Test("Any change, including appended zeros, changes the tag")
    func sensitivity() throws {
        let key = try randomBytes(64)
        let msg = try randomBytes(100)
        let base = tag(key, [msg])
        var flipped = msg; flipped[50] ^= 0x80
        #expect(tag(key, [flipped]) != base)
        #expect(tag(key, [msg + [0]]) != base, "length is authenticated")
        #expect(tag(key, [Array(msg.dropLast())]) != base)
        #expect(tag(key, [[]]) != tag(key, [[0]]))
    }

    @Test("Different one-time keys give unrelated tags")
    func keyed() throws {
        let msg = try randomBytes(64)
        #expect(tag(try randomBytes(64), [msg]) != tag(try randomBytes(64), [msg]))
    }
}

@Suite("Entropy health tests")
struct EntropyHealthTests {
    @Test("Cut-offs are sane for H = 8, α = 2^-50")
    func cutoffs() {
        #expect(HealthTests.repetitionCutoff == 8)
        // Independently computed: 1 + CRITBINOM(512, 2^-8, 1 − 2^-50) = 22.
        #expect(HealthTests.adaptiveProportionCutoff == 22)
    }

    @Test("Repetition count test trips on a stuck source")
    func rct() {
        var t = HealthTests.RepetitionCount()
        var failed = false
        for _ in 0..<20 where !t.feed(0x00) { failed = true }
        #expect(failed)
    }

    @Test("Adaptive proportion test trips on a biased source")
    func apt() {
        var t = HealthTests.AdaptiveProportion()
        var failed = false
        for i in 0..<512 where !t.feed(i % 3 == 0 ? 0xAA : UInt8(truncatingIfNeeded: i)) { failed = true }
        #expect(failed)
    }

    final class ConstantSource: EntropySource {
        let name = "constant"
        let isPhysical = true
        func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
            for i in 0..<buffer.count { buffer[i] = UInt8(truncatingIfNeeded: i) }  // a counter: looks "uniform"
        }
    }

    @Test("A counter (uniform histogram, zero entropy) is rejected at start-up")
    func counterRejected() {
        #expect(throws: PadVaultError.self) { _ = try HealthTestedSource(ConstantSource()) }
    }

    @Test("A raw stage fails when measured min-entropy drops below what it is credited")
    func rawStageUnderClaim() throws {
        // BiasedSource carries ≈ 3.3 bits/byte; crediting 6 must fail at start-up.
        #expect(throws: PadVaultError.self) {
            _ = try HealthTestedSource(BiasedSource(), assumedEntropyPerByte: 6)
        }
        _ = try HealthTestedSource(BiasedSource(), assumedEntropyPerByte: 1.5)
    }

    @Test("/dev/random passes start-up and a 1 MiB statistics window")
    func systemPasses() throws {
        let source = try HealthTestedSource(DeviceEntropySource(path: "/dev/random", isPhysical: false))
        var buf = [UInt8](repeating: 0, count: 1 << 20)
        try buf.withUnsafeMutableBytes { try source.fill($0) }
        let report = try #require(source.lastReport)
        #expect(report.passed)
        #expect(abs(report.chiSquareZ) < HealthTests.zLimit)
    }

    @Test("χ² of a perfectly flat histogram is far in the lower tail")
    func chiSquareTails() {
        let flat = [Int](repeating: 4096, count: 256)
        #expect(HealthTests.chiSquare(flat) == 0)
        #expect(HealthTests.chiSquareZ(0) < -HealthTests.zLimit)
    }

    @Test("Key and vault headers round-trip")
    func headers() throws {
        let id = KeyID(bytes: try randomBytes(16))
        let kh = KeyFileHeader(kind: .share, threshold: 3, shareCount: 5, x: 4, keyID: id, padLength: 123_456, createdAt: 99)
        #expect(try KeyFileHeader.decode(kh.encoded()) == kh)
        let vh = VaultHeader(
            keyID: id, capacity: 1 << 33, createdAt: 7,
            ciphertextTag: MACTag(lanes: [1, 2, 3, 4]), plaintextTag: MACTag(lanes: [5, 6, 7, 8]))
        #expect(try VaultHeader.decode(vh.encoded()) == vh)
        #expect(KeyID(hex: id.hex) == id)
    }
}
