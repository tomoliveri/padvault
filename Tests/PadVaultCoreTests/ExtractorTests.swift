import Darwin
import Foundation
import Testing

@testable import PadVaultCore

/// Deliberately weak physical-style source for tests: each bit is 1 with
/// probability 1/4 (AND of two /dev/random bytes). Min-entropy ≈ 3.3 bits/byte.
final class BiasedSource: EntropySource {
    let name = "biased"
    let isPhysical = true
    private let random: DeviceEntropySource
    init() throws { random = try DeviceEntropySource(path: "/dev/random", isPhysical: false) }
    func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard buffer.count > 0 else { return }
        var other = [UInt8](repeating: 0, count: buffer.count)
        try random.fill(buffer)
        try other.withUnsafeMutableBytes { try random.fill($0) }
        for i in 0..<buffer.count { buffer[i] &= other[i] }
    }
}

/// Nearly constant output: should be refused outright.
final class StuckishSource: EntropySource {
    let name = "stuckish"
    let isPhysical = true
    private var i = 0
    func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        for j in 0..<buffer.count {
            i += 1
            buffer[j] = i % 997 == 0 ? UInt8(truncatingIfNeeded: i) : 0x10
        }
    }
}

@Suite("Toeplitz extractor and raw-source pipeline")
struct ExtractorTests {
    @Test("Word-parallel extractor matches the bit-by-bit Toeplitz definition", arguments: [(64, 16), (256, 64), (512, 104)])
    func matchesReference(inputBytes: Int, outputBytes: Int) throws {
        let seed = try randomBytes(ToeplitzExtractor.seedBytes(inputBytes: inputBytes, outputBytes: outputBytes))
        let ext = try ToeplitzExtractor(inputBytes: inputBytes, outputBytes: outputBytes, seed: seed)
        for _ in 0..<3 {
            let input = try randomBytes(inputBytes)
            var fast = [UInt8](repeating: 0, count: outputBytes)
            input.withUnsafeBytes { i in fast.withUnsafeMutableBytes { ext.extract(i.baseAddress!, into: $0.baseAddress!) } }
            #expect(fast == ext.extractNaive(input, seed: seed))
        }
    }

    @Test("Parallel batch extraction is bit-identical to extracting blocks one by one")
    func parallelMatchesSerial() throws {
        let seed = try randomBytes(ToeplitzExtractor.seedBytes(inputBytes: 512, outputBytes: 104))
        let ext = try ToeplitzExtractor(inputBytes: 512, outputBytes: 104, seed: seed)
        let input = try randomBytes(512 * 8)
        var parallel = [UInt8](repeating: 0, count: 104 * 8)
        var serial = [UInt8](repeating: 0, count: 104 * 8)
        input.withUnsafeBytes { i in
            parallel.withUnsafeMutableBytes { ext.extract(blocks: 8, from: i.baseAddress!, into: $0.baseAddress!) }
            serial.withUnsafeMutableBytes { o in
                for b in 0..<8 { ext.extract(i.baseAddress! + b * 512, into: o.baseAddress! + b * 104) }
            }
        }
        let same = parallel == serial
        #expect(same)
    }

    @Test("Extraction is linear over GF(2): E(a ⊕ b) = E(a) ⊕ E(b)")
    func linear() throws {
        let seed = try randomBytes(ToeplitzExtractor.seedBytes(inputBytes: 512, outputBytes: 128))
        let ext = try ToeplitzExtractor(inputBytes: 512, outputBytes: 128, seed: seed)
        func e(_ x: [UInt8]) -> [UInt8] {
            var o = [UInt8](repeating: 0, count: 128)
            x.withUnsafeBytes { i in o.withUnsafeMutableBytes { ext.extract(i.baseAddress!, into: $0.baseAddress!) } }
            return o
        }
        let a = try randomBytes(512), b = try randomBytes(512)
        #expect(e(zip(a, b).map { $0 ^ $1 }) == zip(e(a), e(b)).map { $0 ^ $1 })
        #expect(e([UInt8](repeating: 0, count: 512)).allSatisfy { $0 == 0 })
    }

    @Test("Output length follows the leftover hash lemma: m = k − 2s")
    func sizing() {
        // 1024 bytes × 2 bits/byte = 2048 bits; minus 128 → 1920 bits = 240 bytes.
        #expect(ToeplitzExtractor.outputBytes(inputBytes: 1024, entropyPerByte: 2) == 240)
        #expect(ToeplitzExtractor.outputBytes(inputBytes: 1024, entropyPerByte: 0.1) == 0)
        #expect(throws: PadVaultError.self) { try ToeplitzExtractor(inputBytes: 1024, outputBytes: 0, seed: []) }
    }

    @Test("Min-entropy estimate: uniform ≈ 8, constant = 0, biased in between")
    func mcv() throws {
        var uniform = [Int](repeating: 0, count: 256)
        for b in try randomBytes(1 << 20) { uniform[Int(b)] += 1 }
        #expect(HealthTests.mostCommonValueEstimate(uniform) > 7.5)
        var constant = [Int](repeating: 0, count: 256)
        constant[7] = 10_000
        #expect(HealthTests.mostCommonValueEstimate(constant) == 0)
        var biased = [Int](repeating: 0, count: 256)
        let src = try BiasedSource()
        var buf = [UInt8](repeating: 0, count: 1 << 18)
        try buf.withUnsafeMutableBytes { try src.fill($0) }
        for b in buf { biased[Int(b)] += 1 }
        let h = HealthTests.mostCommonValueEstimate(biased)
        #expect((2.9...3.5).contains(h), "expected ≈ −log2((3/4)^8) = 3.32, got \(h)")
    }

    @Test("Health-test cut-offs scale with the credited entropy")
    func scaledCutoffs() {
        #expect(HealthTests.repetitionCutoff(entropyPerByte: 1) == 51)
        #expect(HealthTests.adaptiveProportionCutoff(entropyPerByte: 1) > HealthTests.adaptiveProportionCutoff)
    }

    @Test("A biased raw source is extracted into output that passes full-entropy health tests")
    func biasedPipeline() throws {
        let pipeline = try RawSourcePipeline.build(raw: BiasedSource(), claimedEntropyPerByte: 2)
        var out = [UInt8](repeating: 0, count: 128 * 1024)
        try out.withUnsafeMutableBytes { try pipeline.fill($0) }
        let reports = pipeline.reports
        #expect(reports.count == 2)
        #expect(reports.allSatisfy { $0.passed })
        #expect(reports[0].isRawStage && reports[0].assumedEntropy <= 2)
        #expect(!reports[1].isRawStage)
        var counts = [Int](repeating: 0, count: 256)
        for b in out { counts[Int(b)] += 1 }
        #expect(abs(HealthTests.chiSquareZ(HealthTests.chiSquare(counts))) < HealthTests.zLimit)
    }

    @Test("A source with too little entropy is refused before use")
    func refusesLowEntropy() {
        #expect(throws: PadVaultError.self) {
            _ = try RawSourcePipeline.build(raw: StuckishSource(), claimedEntropyPerByte: 2)
        }
    }

    @Test("XOR of several sources")
    func multiMix() throws {
        let mix = XORMixSource([try BiasedSource(), try BiasedSource(), try BiasedSource()])
        #expect(mix.isPhysical)
        var b = [UInt8](repeating: 0, count: 4096)
        try b.withUnsafeMutableBytes { try mix.fill($0) }
        #expect(b.contains { $0 != 0 })
    }

    @Test("Entropy configuration round-trips and validates")
    func configuration() throws {
        let c = EntropyConfiguration.mixed(devicePath: "/dev/cu.usbmodem1", profile: .oneRNGRaw)
        let data = try JSONEncoder().encode(c)
        #expect(try JSONDecoder().decode(EntropyConfiguration.self, from: data) == c)
        #expect(c.isInformationTheoretic && c.isValid)
        #expect(!EntropyConfiguration.testingSystemOnly.isInformationTheoretic)
        #expect(
            !EntropyConfiguration(
                useSystem: true, useWebcam: false, useMicrophone: false, useTimingJitter: false, autoDetectHardware: false
            ).isValid)
        #expect(EntropyConfiguration(useSystem: true, useWebcam: true).relyOnExperimental)
    }

    @Test("OneRNG driver sends raw-mode commands and extracts from the device stream")
    func oneRNGOverPseudoTerminal() throws {
        var master: Int32 = -1, slave: Int32 = -1
        var name = [CChar](repeating: 0, count: 128)
        #expect(openpty(&master, &slave, &name, nil, nil) == 0)
        defer { close(master); close(slave) }
        // Raw mode on the slave before any data flows: with echo on, the
        // emulated device's bytes would bounce back and block tcdrain().
        var t = termios()
        tcgetattr(slave, &t)
        cfmakeraw(&t)
        tcsetattr(slave, TCSANOW, &t)
        let path = String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        _ = fcntl(master, F_SETFL, fcntl(master, F_GETFL) | O_NONBLOCK)

        // Emulated device: streams /dev/random bytes into the pty until stopped.
        let stop = FlagBox()
        let feeder = Thread { [master] in
            let rnd = try? DeviceEntropySource(path: "/dev/random", isPhysical: false)
            var chunk = [UInt8](repeating: 0, count: 4096)
            while !stop.value {
                chunk.withUnsafeMutableBytes { try? rnd?.fill($0) }
                _ = chunk.withUnsafeBytes { write(master, $0.baseAddress!, $0.count) }
                usleep(500)
            }
        }
        feeder.start()
        defer { stop.set(true) }

        let device = try OneRNGSource(path: path)
        var sent = [UInt8](repeating: 0, count: 64)
        let n = sent.withUnsafeMutableBytes { read(master, $0.baseAddress!, 64) }
        #expect(String(decoding: sent.prefix(max(0, n)), as: UTF8.self) == "cmdocmd4cmdWcmdO")

        let pipeline = try RawSourcePipeline.build(raw: device, claimedEntropyPerByte: 2)
        var out = [UInt8](repeating: 0, count: 4096)
        try out.withUnsafeMutableBytes { try pipeline.fill($0) }
        #expect(pipeline.reports.allSatisfy { $0.passed })
    }

    @Test("Block size grows as per-byte entropy shrinks (floor 0.01 bits/byte)")
    func adaptiveBlocks() {
        #expect(ToeplitzExtractor.blockBytes(entropyPerByte: 2) == 1024)
        #expect(ToeplitzExtractor.blockBytes(entropyPerByte: 0.5) == 1280)
        #expect(ToeplitzExtractor.blockBytes(entropyPerByte: 0.01) == 64000)
        #expect(ToeplitzExtractor.blockBytes(entropyPerByte: 0.001) == ToeplitzExtractor.maxBlockBytes)
        // At the floor, a 64 000-byte block still yields 512 bits after the 2 × 64-bit loss.
        #expect(ToeplitzExtractor.outputBytes(inputBytes: 64000, entropyPerByte: 0.01) == 64)
    }

    @Test("A very weak source (≈ 0.05 bits/byte) still extracts to unbiased output via big blocks")
    func weakSourceExtraction() throws {
        let weak = try WeakSource()
        var counts = [Int](repeating: 0, count: 256)
        var sample = [UInt8](repeating: 0, count: 1 << 17)
        try sample.withUnsafeMutableBytes { try weak.fill($0) }
        for b in sample { counts[Int(b)] += 1 }
        let estimate = HealthTests.mostCommonValueEstimate(counts)
        #expect((0.02...0.08).contains(estimate), "estimate \(estimate)")
        let h = estimate / 2
        let block = ToeplitzExtractor.blockBytes(entropyPerByte: h)
        #expect(block > 1024)
        let out = ToeplitzExtractor.outputBytes(inputBytes: block, entropyPerByte: h)
        let seed = try randomBytes(ToeplitzExtractor.seedBytes(inputBytes: block, outputBytes: out))
        let extracted = try ExtractedSource(weak, entropyPerByte: h, seed: seed, blockBytes: block)
        var bytes = [UInt8](repeating: 0, count: 1024)
        try bytes.withUnsafeMutableBytes { try extracted.fill($0) }
        let ones = bytes.reduce(0) { $0 + $1.nonzeroBitCount }
        #expect(abs(HealthTests.monobitZ(ones: ones, bits: 8192)) < HealthTests.zLimit)
    }

    @Test("Webcam scatter order is a permutation that spreads samples across the frame")
    func webcamScatter() {
        for n in [1_382_400, 3_110_400, 1000] {
            let step = WebcamEntropySource.scatterStride(for: n)
            var source = [UInt8](repeating: 0, count: n)
            for i in 0..<n { source[i] = UInt8(truncatingIfNeeded: i) }
            var out = [UInt8](repeating: 0, count: n)
            source.withUnsafeBufferPointer { src in
                out.withUnsafeMutableBufferPointer { dst in
                    WebcamEntropySource.scatter(src.baseAddress!, into: dst.baseAddress!, count: n, step: step)
                }
            }
            var visited = Set<Int>()
            var index = 0
            for _ in 0..<n {
                visited.insert(index)
                index = (index + step) % n
            }
            let isPermutation = visited.count == n
            let sameMultiset = out.sorted() == source.sorted()
            let spread = step > n / 2
            #expect(isPermutation)
            #expect(sameMultiset)
            #expect(spread)
        }
    }

    @Test("Global exposure shift is removed, leaving the noise")
    func globalShiftRemoval() throws {
        // A brightness step of +37 on every sample, plus small noise.
        let noise = try randomBytes(8192)
        var d = [UInt16](repeating: 0, count: 8192)
        for i in 0..<8192 { d[i] = UInt16((37 + Int(noise[i] % 3) - 1 + 1024) % 1024) }
        var out = [UInt8](repeating: 0, count: 8192)
        d.withUnsafeBufferPointer { src in
            out.withUnsafeMutableBufferPointer { dst in
                WebcamEntropySource.removeGlobalShift(src.baseAddress!, count: 8192, bits: 10, into: dst.baseAddress!)
            }
        }
        // The shift is gone: the most common output is 0, and only ±2 of noise remains.
        var counts = [Int](repeating: 0, count: 256)
        for b in out { counts[Int(b)] += 1 }
        let modeIsZero = counts.indices.max { counts[$0] < counts[$1] } == 0
        let allowed: Set<UInt8> = [254, 255, 0, 1, 2]
        let onlyNoiseLeft = Set(out).isSubset(of: allowed)
        #expect(modeIsZero)
        #expect(onlyNoiseLeft)
    }

    @Test("CPU timing jitter produces varying samples")
    func timingJitter() throws {
        let jitter = TimingJitterSource()
        var b = [UInt8](repeating: 0, count: 1 << 14)
        try b.withUnsafeMutableBytes { try jitter.fill($0) }
        #expect(Set(b).count >= 2)
        #expect(jitter.isPhysical)
    }

    @Test("Pool slices follow throughput, and the credited entropy covers the output")
    func poolSlices() {
        // A fast weak source and a slow strong one.
        let sizes = PooledExtractedSource.slices(for: [(0.02, 20_000_000), (2.0, 40_000)])
        #expect(sizes.allSatisfy { $0 % 8 == 0 && $0 >= 8 })
        #expect(sizes[0] > sizes[1] * 100, "fast source gets the bigger slice: \(sizes)")
        let credited = Double(sizes[0]) * 0.02 + Double(sizes[1]) * 2.0
        #expect(credited >= 1024 + 128)
        #expect(sizes.reduce(0, +) <= ToeplitzExtractor.maxBlockBytes)
    }

    @Test("Pooling two weak independent sources extracts unbiased output")
    func pooledExtraction() throws {
        let pooled = try PooledExtractedSource([(try WeakSource(), 0.02, 1_000_000), (try BiasedSource(), 1.5, 50_000)])
        #expect(pooled.outputBytes >= 8)
        var bytes = [UInt8](repeating: 0, count: 1024)
        try bytes.withUnsafeMutableBytes { try pooled.fill($0) }
        let ones = bytes.reduce(0) { $0 + $1.nonzeroBitCount }
        #expect(abs(HealthTests.monobitZ(ones: ones, bits: 8192)) < HealthTests.zLimit)
    }

    @Test("A pooled source failing mid-stream is dropped and the pool carries on")
    func poolSelfHeals() throws {
        let good = try DeviceEntropySource(path: "/dev/random", isPhysical: true)
        let pool = try PooledExtractedSource(
            [(try FlakySource(failAfter: 40_000), 0.5, 100_000), (good, 0.5, 100_000)], parallelism: 2)
        var out = [UInt8](repeating: 0, count: 64 * 1024)
        try out.withUnsafeMutableBytes { try pool.fill($0) }
        let droppedOne = pool.dropped.count == 1 && pool.sourceCount == 1
        let namesFlaky = pool.dropped.first?.hasPrefix("flaky dropped") ?? false
        #expect(droppedOne)
        #expect(namesFlaky)
    }

    @Test("The pool still fails when its last source fails")
    func poolLastSourceFails() throws {
        let pool = try PooledExtractedSource([(try FlakySource(failAfter: 10_000), 0.5, 100_000)], parallelism: 1)
        var out = [UInt8](repeating: 0, count: 64 * 1024)
        #expect(throws: PadVaultError.self) { try drain(pool, bytes: 64 * 1024) }
    }

    @Test("XOR drops a failed optional part but never the last physical one or a required one")
    func resilientXOR() throws {
        let good = try DeviceEntropySource(path: "/dev/random", isPhysical: true)
        let mix = XORMixSource(parts: [.init(try FlakySource(failAfter: 8192), required: false), .init(good, required: false)])
        var out = [UInt8](repeating: 0, count: 32 * 1024)
        try out.withUnsafeMutableBytes { try mix.fill($0) }
        let droppedOne = mix.dropped.count == 1
        #expect(droppedOne)

        let strict = XORMixSource(parts: [
            .init(try FlakySource(failAfter: 8192), required: true),
            .init(try DeviceEntropySource(path: "/dev/random", isPhysical: true), required: false),
        ])
        #expect(throws: PadVaultError.self) { try drain(strict, bytes: 64 * 1024) }

        let lastPhysical = XORMixSource(parts: [
            .init(try FlakySource(failAfter: 8192), required: false),
            .init(try DeviceEntropySource(path: "/dev/random", isPhysical: false), required: true),
        ])
        #expect(throws: PadVaultError.self) { try drain(lastPhysical, bytes: 64 * 1024) }
    }

    @Test("Best-effort pooling: weak optional sources are skipped, required ones are fatal")
    func assembly() throws {
        func working(_ name: String) -> EntropyConfiguration.Candidate {
            EntropyConfiguration.Candidate(name: name, required: false) {
                let m = try HealthTestedSource(DeviceEntropySource(path: "/dev/random", isPhysical: true))
                return EntropyPipeline(output: m, monitors: [m])
            }
        }
        func failing(_ name: String, required: Bool = false) -> EntropyConfiguration.Candidate {
            EntropyConfiguration.Candidate(name: name, required: required) {
                throw PadVaultError.entropyFailure("too little entropy")
            }
        }
        let pooled = try EntropyConfiguration.assemble(
            [failing("Webcam"), working("Microphone"), working("CPU jitter")], safetyNet: [], allowComputational: false)
        #expect(pooled.skipped.count == 1 && pooled.skipped[0].hasPrefix("Webcam skipped"))
        #expect(pooled.name.contains("skipped: Webcam"))
        #expect(pooled.monitors.count == 2)
        var out = [UInt8](repeating: 0, count: 64)
        try out.withUnsafeMutableBytes { try pooled.fill($0) }

        #expect(throws: PadVaultError.self) {
            _ = try EntropyConfiguration.assemble(
                [failing("Pinned TRNG", required: true), working("Microphone")], safetyNet: [], allowComputational: false)
        }
        #expect(throws: PadVaultError.self) {
            _ = try EntropyConfiguration.assemble(
                [failing("Webcam"), failing("Microphone")], safetyNet: [], allowComputational: false)
        }
    }
}

/// ≈ 0.05 bits/byte: one random byte in 32, zeros otherwise.
final class WeakSource: EntropySource {
    let name = "weak"
    let isPhysical = true
    private let random: DeviceEntropySource
    private var position = 0
    init() throws { random = try DeviceEntropySource(path: "/dev/random", isPhysical: false) }
    func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        var r = [UInt8](repeating: 0, count: buffer.count)
        try r.withUnsafeMutableBytes { try random.fill($0) }
        for i in 0..<buffer.count {
            position += 1
            buffer[i] = position % 32 == 0 ? r[i] : 0
        }
    }
}

/// Delivers random bytes, then fails like a tripped health test.
final class FlakySource: EntropySource {
    let name = "flaky"
    let isPhysical = true
    private let random: DeviceEntropySource
    private var remaining: Int
    init(failAfter bytes: Int) throws {
        random = try DeviceEntropySource(path: "/dev/random", isPhysical: false)
        remaining = bytes
    }
    func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard remaining >= buffer.count else {
            throw PadVaultError.entropyFailure("flaky: adaptive proportion test failed")
        }
        remaining -= buffer.count
        try random.fill(buffer)
    }
}

/// Pulls `bytes` from a source and discards them.
func drain(_ source: any EntropySource, bytes: Int) throws {
    var buffer = [UInt8](repeating: 0, count: bytes)
    try buffer.withUnsafeMutableBytes { try source.fill($0) }
}
