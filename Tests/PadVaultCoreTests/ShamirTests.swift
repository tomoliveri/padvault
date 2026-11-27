import Foundation
import Testing

@testable import PadVaultCore

// (d) accurate K-of-N reconstruction.
@Suite("Shamir secret sharing over GF(2^8)")
struct ShamirTests {
    @Test("GF(256) field axioms")
    func field() {
        for a in 1...255 {
            let a = UInt8(a)
            #expect(GF256.mul(a, GF256.inv(a)) == 1)
            #expect(GF256.mul(a, 1) == a)
            #expect(GF256.mul(a, 0) == 0)
        }
        // Known AES value: 0x57 · 0x83 = 0xC1 (FIPS-197 §4.2).
        #expect(GF256.mul(0x57, 0x83) == 0xC1)
        // Distributivity spot check.
        for (a, b, c) in [(3, 7, 200), (255, 128, 1), (90, 91, 92)] as [(UInt8, UInt8, UInt8)] {
            #expect(GF256.mul(a, b ^ c) == GF256.mul(a, b) ^ GF256.mul(a, c))
        }
    }

    @Test("Every K-subset of N shares reconstructs the secret", arguments: [(2, 2), (2, 3), (3, 5), (4, 7), (5, 5)])
    func everySubset(k: Int, n: Int) throws {
        let secret = try randomBytes(777)
        let shares = try ShamirSecretSharing.split(secret: secret, threshold: k, shares: n, randomBytes: randomBytes)
        #expect(shares.count == n)
        for subset in combinations(of: Array(0..<n), k) {
            let got = try ShamirSecretSharing.combine(subset.map { shares[$0] })
            #expect(got == secret, "subset \(subset)")
        }
        // More than K shares also works.
        #expect(try ShamirSecretSharing.combine(shares) == secret)
    }

    @Test("K−1 shares are consistent with every possible secret (perfect secrecy)")
    func perfectSecrecy() throws {
        // K = 2: one share (x, y) and any candidate secret s determine a unique
        // coefficient a = (y ⊕ s) / x, so the share reveals nothing about s.
        let shares = try ShamirSecretSharing.split(secret: [0x42], threshold: 2, shares: 3, randomBytes: randomBytes)
        let s1 = shares[0]
        for candidate in 0...255 {
            let a = GF256.div(s1.y[0] ^ UInt8(candidate), s1.x)
            #expect(UInt8(candidate) ^ GF256.mul(a, s1.x) == s1.y[0])
        }
    }

    @Test("Fewer than K shares do not reconstruct")
    func belowThreshold() throws {
        let secret = try randomBytes(256)
        let shares = try ShamirSecretSharing.split(secret: secret, threshold: 3, shares: 5, randomBytes: randomBytes)
        #expect(try ShamirSecretSharing.combine(Array(shares.prefix(2))) != secret)
    }

    @Test("Invalid parameters are rejected")
    func invalid() {
        #expect(throws: PadVaultError.self) { try ShamirSecretSharing.validate(threshold: 1, shares: 3) }
        #expect(throws: PadVaultError.self) { try ShamirSecretSharing.validate(threshold: 4, shares: 3) }
        #expect(throws: PadVaultError.self) { try ShamirSecretSharing.validate(threshold: 2, shares: 256) }
        #expect(throws: PadVaultError.self) { try ShamirSecretSharing.Combiner(xs: [1, 1]) }
    }

    @Test("Share files: any K of N stream the identical pad and decrypt the vault")
    func shareFiles() throws {
        let dir = try TempDir()
        let urls = (1...4).map { dir.file("s\($0).key") }
        let dest = KeyDestination.shares(threshold: 3, urls: urls)
        let padLength: UInt64 = 5 * 1024 * 1024 + 17  // crosses a 4 MiB chunk boundary
        _ = try KeyGenerator.generate(destination: dest, padLength: padLength, entropy: systemEntropy())

        func pad(_ subset: [Int]) throws -> [UInt8] {
            let r = try KeyMaterial.shares(subset.map { urls[$0] }).openReader()
            var b = [UInt8](repeating: 0, count: Int(padLength))
            try b.withUnsafeMutableBytes { try r.read(into: $0.baseAddress!, count: Int(padLength)) }
            return b
        }
        let reference = try pad([0, 1, 2])
        for subset in combinations(of: [0, 1, 2, 3], 3) where subset != [0, 1, 2] {
            #expect(try pad(subset) == reference)
        }
        #expect(throws: PadVaultError.self) { _ = try KeyMaterial.shares([urls[0], urls[1]]).openReader() }

        let engine = OTPEngine(ledger: try KeyLedger(url: dir.file("ledger.jsonl")))
        let plaintext = try randomBytes(4000)
        let vault = dir.file("v.otp")
        try engine.encrypt(
            source: BytesSource(plaintext), capacity: 4096,
            pad: KeyMaterial.shares([urls[0], urls[2], urls[3]]).openReader(), to: vault)
        let out = try decryptToMemory(engine, vault, .shares([urls[3], urls[1], urls[2]]))
        #expect(Array(out.prefix(4000)) == plaintext)
    }
}

func combinations(of items: [Int], _ k: Int) -> [[Int]] {
    guard k > 0 else { return [[]] }
    guard items.count >= k else { return [] }
    let head = items[0], tail = Array(items.dropFirst())
    return combinations(of: tail, k - 1).map { [head] + $0 } + combinations(of: tail, k)
}
