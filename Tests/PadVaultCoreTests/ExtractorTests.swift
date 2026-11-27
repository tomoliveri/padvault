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
            buffer[j] = i % 97 == 0 ? UInt8(truncatingIfNeeded: i) : 0x10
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
        #expect(!EntropyConfiguration(useSystem: true, useWebcam: false, autoDetectHardware: false).isValid)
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
}
