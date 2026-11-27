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

    /// Smallest input block (multiple of 8, between 1 KiB and 64 KiB) that
    /// yields at least `targetOutputBits` at the given entropy rate. Weak but
    /// real sources get bigger blocks: they cost more raw bytes and CPU per
    /// output byte, but the guarantee is unchanged.
    public static func blockBytes(
        entropyPerByte h: Double, targetOutputBits: Int = 512,
        securityBits: Int = defaultSecurityBits
    ) -> Int {
        guard h > 0 else { return maxBlockBytes }
        let needed = Int((Double(2 * securityBits + targetOutputBits) / h).rounded(.up))
        return min(maxBlockBytes, max(1024, (needed + 7) / 8 * 8))
    }

    public static let maxBlockBytes = 64 * 1024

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

    /// Blocks extracted per batch: one per core, up to 8.
    public static var defaultParallelism: Int { max(1, min(8, ProcessInfo.processInfo.activeProcessorCount)) }

    /// Extracts `count` consecutive blocks, in parallel across cores. Blocks are
    /// independent and the seed table is read-only, so this is safe and gives
    /// identical output to extracting them one by one.
    public func extract(blocks count: Int, from input: UnsafeRawPointer, into output: UnsafeMutableRawPointer) {
        guard count > 1 else {
            extract(input, into: output)
            return
        }
        let inAddress = UInt(bitPattern: input), outAddress = UInt(bitPattern: output)
        let inStride = UInt(inputBytes), outStride = UInt(outputBytes)
        DispatchQueue.concurrentPerform(iterations: count) { i in
            extract(
                UnsafeRawPointer(bitPattern: inAddress + UInt(i) * inStride)!,
                into: UnsafeMutableRawPointer(bitPattern: outAddress + UInt(i) * outStride)!)
        }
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

    private let inner: any EntropySource
    private let extractor: ToeplitzExtractor
    private let inBuf: SecureBuffer
    private let outBuf: SecureBuffer
    private var available = 0
    private var position = 0
    public let entropyPerByte: Double

    private let batch: Int

    public var name: String { inner.name }
    public var isPhysical: Bool { inner.isPhysical }

    /// `seed` must come from a source independent of `inner`. `parallelism`
    /// blocks are gathered per refill and extracted concurrently.
    public init(
        _ inner: any EntropySource, entropyPerByte: Double, seed: [UInt8],
        blockBytes: Int? = nil, parallelism: Int = ToeplitzExtractor.defaultParallelism
    ) throws {
        let blockBytes = blockBytes ?? ToeplitzExtractor.blockBytes(entropyPerByte: entropyPerByte)
        self.inner = inner
        self.entropyPerByte = entropyPerByte
        batch = max(1, parallelism)
        let out = ToeplitzExtractor.outputBytes(inputBytes: blockBytes, entropyPerByte: entropyPerByte)
        extractor = try ToeplitzExtractor(inputBytes: blockBytes, outputBytes: out, seed: seed)
        inBuf = SecureBuffer(count: blockBytes * batch)
        outBuf = SecureBuffer(count: out * batch)
    }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress else { return }
        var done = 0
        while done < buffer.count {
            if position == available {
                try inner.fill(inBuf.buffer)
                extractor.extract(blocks: batch, from: inBuf.base, into: outBuf.base)
                inBuf.wipe()
                available = extractor.outputBytes * batch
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

/// One Toeplitz extractor fed by several independent raw sources. Every input
/// block is the concatenation of a fixed-size slice from each source; slice
/// sizes follow measured throughput, so fast sources do most of the work and a
/// slow one never stalls the rest. For independent sources the min-entropy of
/// the concatenation is the sum of the slices' credited min-entropy.
///
/// **Self-healing:** if one source fails its continuous health test
/// mid-stream, the batch being assembled is discarded (the failing chunk never
/// reaches the extractor), that source is dropped, and the pool is rebuilt
/// from the remaining sources with a fresh seed. It fails only when the last
/// source fails.
public final class PooledExtractedSource: EntropySource {
    public static let targetOutputBits = 1024

    public typealias Input = (source: any EntropySource, entropyPerByte: Double, bytesPerSecond: Double)

    private var inputs: [Input]
    public private(set) var sliceBytes: [Int] = []
    private var extractor: ToeplitzExtractor
    private var inBuf: SecureBuffer
    private var outBuf: SecureBuffer
    private var available = 0
    private var position = 0
    private let batch: Int
    /// Sources dropped mid-stream, with the reason.
    public private(set) var dropped: [String] = []

    public var name: String { "pooled sensors" }
    public var isPhysical: Bool { inputs.contains { $0.source.isPhysical } }
    public var blockBytes: Int { sliceBytes.reduce(0, +) }
    public var outputBytes: Int { extractor.outputBytes }
    public var sourceCount: Int { inputs.count }

    /// Slice sizes (multiples of 8, ≥ 8) for one block from (entropy/byte, bytes/s) pairs.
    public static func slices(for sources: [(entropyPerByte: Double, bytesPerSecond: Double)]) -> [Int] {
        let needBits = Double(2 * ToeplitzExtractor.defaultSecurityBits + targetOutputBits)
        let bitRate = sources.reduce(0.0) { $0 + $1.entropyPerByte * max($1.bytesPerSecond, 1) }
        let seconds = needBits / max(bitRate, 1e-9)
        var sizes = sources.map { max(8, Int((max($0.bytesPerSecond, 1) * seconds / 8).rounded(.up)) * 8) }
        let total = sizes.reduce(0, +)
        if total > ToeplitzExtractor.maxBlockBytes {
            let scale = Double(ToeplitzExtractor.maxBlockBytes) / Double(total)
            sizes = sizes.map { max(8, Int((Double($0) * scale / 8).rounded(.down)) * 8) }
        }
        return sizes
    }

    private static func plan(_ inputs: [Input], batch: Int) throws -> (
        slices: [Int], extractor: ToeplitzExtractor, inBuf: SecureBuffer, outBuf: SecureBuffer
    ) {
        let slices = Self.slices(for: inputs.map { ($0.entropyPerByte, $0.bytesPerSecond) })
        let credited = zip(slices, inputs).reduce(0.0) { $0 + Double($1.0) * $1.1.entropyPerByte }
        let block = slices.reduce(0, +)
        let out = max(0, (Int(credited.rounded(.down)) - 2 * ToeplitzExtractor.defaultSecurityBits) / 64 * 8)
        let seed = try RawSourcePipeline.systemBytes(ToeplitzExtractor.seedBytes(inputBytes: block, outputBytes: out))
        let extractor = try ToeplitzExtractor(inputBytes: block, outputBytes: out, seed: seed)
        return (slices, extractor, SecureBuffer(count: block * batch), SecureBuffer(count: out * batch))
    }

    public init(_ sources: [Input], parallelism: Int = ToeplitzExtractor.defaultParallelism) throws {
        precondition(!sources.isEmpty)
        batch = max(1, parallelism)
        inputs = sources
        let p = try Self.plan(sources, batch: batch)
        sliceBytes = p.slices
        extractor = p.extractor
        inBuf = p.inBuf
        outBuf = p.outBuf
    }

    private func refill() throws {
        while true {
            var offset = 0
            var failure: (index: Int, error: any Error)?
            gather: for _ in 0..<batch {
                for (i, (input, size)) in zip(inputs, sliceBytes).enumerated() {
                    do {
                        try input.source.fill(UnsafeMutableRawBufferPointer(start: inBuf.base + offset, count: size))
                    } catch {
                        failure = (i, error)
                        break gather
                    }
                    offset += size
                }
            }
            guard let (index, error) = failure else {
                extractor.extract(blocks: batch, from: inBuf.base, into: outBuf.base)
                inBuf.wipe()
                available = extractor.outputBytes * batch
                position = 0
                return
            }
            // Discard everything gathered for this batch; drop the failing source.
            inBuf.wipe()
            guard inputs.count > 1, !(error is CancellationError) else { throw error }
            dropped.append("\(inputs[index].source.name) dropped during key generation: \(error.localizedDescription)")
            inputs.remove(at: index)
            let p = try Self.plan(inputs, batch: batch)
            sliceBytes = p.slices
            extractor = p.extractor
            inBuf = p.inBuf
            outBuf = p.outBuf
        }
    }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress else { return }
        var done = 0
        while done < buffer.count {
            if position == available { try refill() }
            let n = min(available - position, buffer.count - done)
            (base + done).copyMemory(from: outBuf.base + position, byteCount: n)
            position += n
            done += n
        }
        outBuf.wipe(position)
    }
}
