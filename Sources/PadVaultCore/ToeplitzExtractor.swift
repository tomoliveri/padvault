import Foundation

/// A seeded randomness extractor built from a random Toeplitz matrix over GF(2).
///
/// Toeplitz hashing is a 2-universal family, so the Leftover Hash Lemma gives
/// an **information-theoretic** guarantee with no hardness assumption: if an
/// n-bit input block has min-entropy ≥ k (even conditioned on everything the
/// adversary knows), the m-bit output with m = k − 2s is within statistical
/// distance 2^-s of uniform, **even given the seed**. This is the same
/// privacy-amplification step used in quantum key distribution.
///
/// - The seed must be independent of the raw source. It does not have to be
///   secret, and it is never sent to the device. PadVault draws it from
///   `/dev/random` once per session.
/// - Errors add up over blocks: a pad built from B blocks is within B·2^-s of
///   uniform (for s = 64 and a 1 GiB key, about 2^-42). That's still
///   information-theoretic (statistical) security, just no longer *perfect*.
/// - All of this rests on the min-entropy estimate being right. See docs/ENTROPY.md.
public struct ToeplitzExtractor: Sendable {
    public static let defaultSecurityBits = 64

    public let inputBytes: Int
    public let outputBytes: Int
    private let inputWords: Int
    /// Row `s` holds seed bits [64w + s, 64w + s + 64) at index s·rowWords + w,
    /// so every Toeplitz row window is word-aligned.
    private let shifted: [UInt64]
    private let rowWords: Int

    /// Output size for an `inputBytes` block carrying `entropyPerByte` bits of min-entropy per byte.
    public static func outputBytes(
        inputBytes: Int, entropyPerByte: Double,
        securityBits: Int = defaultSecurityBits
    ) -> Int {
        let k = Int((Double(inputBytes) * entropyPerByte).rounded(.down))
        return max(0, (k - 2 * securityBits) / 64 * 8)  // whole 64-bit words
    }

    /// Seed bytes needed: n + m − 1 bits, plus one spare word.
    public static func seedBytes(inputBytes: Int, outputBytes: Int) -> Int {
        ((inputBytes + outputBytes) * 8 + 63) / 64 * 8 + 8
    }

    public init(inputBytes: Int, outputBytes: Int, seed: [UInt8]) throws {
        guard inputBytes > 0, inputBytes % 8 == 0 else {
            throw PadVaultError.entropyFailure("extractor input must be a positive multiple of 8 bytes")
        }
        guard outputBytes >= 8, outputBytes % 8 == 0, outputBytes < inputBytes else {
            throw PadVaultError.entropyFailure("source entropy too low to extract anything from \(inputBytes)-byte blocks")
        }
        let needed = Self.seedBytes(inputBytes: inputBytes, outputBytes: outputBytes)
        guard seed.count >= needed else {
            throw PadVaultError.entropyFailure("extractor seed too short (\(seed.count) < \(needed) bytes)")
        }
        self.inputBytes = inputBytes
        self.outputBytes = outputBytes
        inputWords = inputBytes / 8

        let words = needed / 8
        var base = [UInt64](repeating: 0, count: words + 1)
        for w in 0..<words {
            var v: UInt64 = 0
            for b in 0..<8 { v |= UInt64(seed[w * 8 + b]) << (8 * b) }
            base[w] = v
        }
        let rw = outputBytes / 8 + inputWords + 1
        rowWords = rw
        var table = [UInt64](repeating: 0, count: 64 * rw)
        for s in 0..<64 {
            for w in 0..<rw {
                table[s * rw + w] = s == 0 ? base[w] : (base[w] >> UInt64(s)) | (base[w + 1] << UInt64(64 - s))
            }
        }
        shifted = table
    }

    /// Output bit j = parity(⟨input, seed[j ..< j+n]⟩): row j of the Toeplitz matrix.
    public func extract(_ input: UnsafeRawPointer, into output: UnsafeMutableRawPointer) {
        let n = inputWords
        let m = outputBytes * 8
        let rw = rowWords
        var words = [UInt64](repeating: 0, count: n)
        for w in 0..<n { words[w] = UInt64(littleEndian: input.loadUnaligned(fromByteOffset: w * 8, as: UInt64.self)) }
        shifted.withUnsafeBufferPointer { table in
            words.withUnsafeBufferPointer { x in
                guard let t = table.baseAddress, let xp = x.baseAddress else { return }
                var word: UInt64 = 0
                for j in 0..<m {
                    let row = t + (j & 63) * rw + (j >> 6)
                    var acc: UInt64 = 0
                    for w in 0..<n { acc ^= xp[w] & row[w] }
                    word |= UInt64(acc.nonzeroBitCount & 1) << UInt64(j & 63)
                    if j & 63 == 63 {
                        output.storeBytes(of: word.littleEndian, toByteOffset: (j >> 6) * 8, as: UInt64.self)
                        word = 0
                    }
                }
            }
        }
        for w in 0..<n { words[w] = 0 }
    }

    /// Reference definition, one bit at a time (used by tests).
    func extractNaive(_ input: [UInt8], seed: [UInt8]) -> [UInt8] {
        func bit(_ a: [UInt8], _ i: Int) -> UInt8 { (a[i >> 3] >> UInt8(i & 7)) & 1 }
        var out = [UInt8](repeating: 0, count: outputBytes)
        for j in 0..<(outputBytes * 8) {
            var p: UInt8 = 0
            for i in 0..<(inputBytes * 8) { p ^= bit(input, i) & bit(seed, i + j) }
            out[j >> 3] |= p << UInt8(j & 7)
        }
        return out
    }
}

/// Turns a raw (biased, partially predictable) source into near-uniform bytes.
public final class ExtractedSource: EntropySource {
    public static let blockBytes = 1024

    private let inner: any EntropySource
    private let extractor: ToeplitzExtractor
    private let inBuf: SecureBuffer
    private let outBuf: SecureBuffer
    private var available = 0
    private var position = 0
    public let entropyPerByte: Double

    public var name: String { inner.name }
    public var isPhysical: Bool { inner.isPhysical }

    /// `seed` must come from a source independent of `inner`.
    public init(
        _ inner: any EntropySource, entropyPerByte: Double, seed: [UInt8],
        blockBytes: Int = ExtractedSource.blockBytes
    ) throws {
        self.inner = inner
        self.entropyPerByte = entropyPerByte
        let out = ToeplitzExtractor.outputBytes(inputBytes: blockBytes, entropyPerByte: entropyPerByte)
        extractor = try ToeplitzExtractor(inputBytes: blockBytes, outputBytes: out, seed: seed)
        inBuf = SecureBuffer(count: blockBytes)
        outBuf = SecureBuffer(count: out)
    }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress else { return }
        var done = 0
        while done < buffer.count {
            if position == available {
                try inner.fill(inBuf.buffer)
                extractor.extract(inBuf.base, into: outBuf.base)
                inBuf.wipe()
                available = extractor.outputBytes
                position = 0
            }
            let n = min(available - position, buffer.count - done)
            (base + done).copyMemory(from: outBuf.base + position, byteCount: n)
            position += n
            done += n
        }
        outBuf.wipe(position)
    }
}
