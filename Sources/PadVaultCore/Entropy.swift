import Darwin
import Foundation

/// A source of key bytes. PadVault never uses a user-space PRNG
/// (`arc4random`, `SystemRandomNumberGenerator`, …) for key material.
public protocol EntropySource: AnyObject {
    var name: String { get }
    /// True only when the bytes come from a physical noise source, i.e. when the
    /// resulting pad can be information-theoretically secure.
    var isPhysical: Bool { get }
    func fill(_ buffer: UnsafeMutableRawBufferPointer) throws
    /// Drops samples buffered before now (capture-based sources), so rate
    /// measurements reflect live throughput.
    func discardBuffered()
}

extension EntropySource {
    public func discardBuffered() {}
}

// MARK: - Devices

/// Reads a character device: `/dev/random`, or a USB hardware TRNG that
/// presents as a serial port (`/dev/cu.usbmodem*`). Serial devices are put in
/// raw mode with a 5 s read timeout so a stalled TRNG fails instead of hanging.
public class DeviceEntropySource: EntropySource {
    public let path: String
    public let isPhysical: Bool
    let handle: FileHandle

    public var name: String { (path as NSString).lastPathComponent }

    public init(path: String, isPhysical: Bool, writable: Bool = false) throws {
        self.path = path
        self.isPhysical = isPhysical
        let fd = Darwin.open(path, (writable ? O_RDWR : O_RDONLY) | O_NOCTTY | O_CLOEXEC)
        guard fd >= 0 else { throw PadVaultError.io("open entropy device \(path)", errno) }
        handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        if isatty(fd) == 1 {
            var t = termios()
            guard tcgetattr(fd, &t) == 0 else { throw PadVaultError.io("tcgetattr \(path)", errno) }
            cfmakeraw(&t)
            withUnsafeMutableBytes(of: &t.c_cc) { cc in
                cc[Int(VMIN)] = 0
                cc[Int(VTIME)] = 50  // deciseconds
            }
            guard tcsetattr(fd, TCSANOW, &t) == 0 else { throw PadVaultError.io("tcsetattr \(path)", errno) }
            tcflush(fd, TCIFLUSH)  // drop anything buffered before we took control
        }
    }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        let got = try RawIO.readFully(handle.fileDescriptor, into: base, count: buffer.count)
        guard got == buffer.count else {
            throw PadVaultError.entropyFailure(
                "\(path) delivered \(got) of \(buffer.count) bytes (device stalled or disconnected)")
        }
    }

    /// Sends an ASCII command (for devices with a command interface).
    func send(_ command: String) throws {
        try RawIO.writeFully(handle.fileDescriptor, bytes: Array(command.utf8))
    }
}

/// OneRNG (open-hardware avalanche/RF noise generator) in **raw avalanche mode**.
///
/// The OneRNG's built-in "whitener" is a CRC, and the stock Linux script adds
/// OpenSSL encryption on top. PadVault uses neither: it selects raw avalanche
/// noise (`cmd4`) and runs it through its own Toeplitz extractor instead.
/// Commands follow the OneRNG project's published `onerng.sh`.
public final class OneRNGSource: DeviceEntropySource {
    public init(path: String) throws {
        try super.init(path: path, isPhysical: true, writable: true)
        try send("cmdo")  // output off while reconfiguring
        try send("cmd4")  // avalanche noise, no whitening
        try send("cmdW")  // flush the device's entropy pool
        try send("cmdO")  // output on
        tcflush(handle.fileDescriptor, TCIFLUSH)
        let discard = SecureBuffer(count: 4096)  // let the noise source settle
        try super.fill(discard.buffer)
    }

    public override var name: String { "OneRNG raw (\((path as NSString).lastPathComponent))" }

    deinit { try? send("cmdo") }
}

// MARK: - Health monitoring

/// Wraps a source with continuous health tests. Any failure aborts the
/// operation, and the caller then destroys whatever partial key was written.
///
/// - Full-entropy stages (`assumedEntropyPerByte == 8`) get RCT/APT plus χ²
///   and monobit checks per MiB.
/// - Raw stages get RCT/APT tuned to their lower entropy, plus a check that
///   each window's min-entropy estimate stays at or above the assumption.
public final class HealthTestedSource: EntropySource {
    public static let statsWindow = 1 << 20
    public static let startupBytes = 64 * 1024

    private let inner: any EntropySource
    public let assumedEntropyPerByte: Double
    private var rct: HealthTests.RepetitionCount
    private var apt: HealthTests.AdaptiveProportion
    private var counts = [Int](repeating: 0, count: 256)
    private var ones = 0
    private var windowFill = 0
    private var windowStart = Date()
    public private(set) var lastReport: EntropyReport?
    private let label: String

    public var name: String { label }
    public var isPhysical: Bool { inner.isPhysical }
    private var isRaw: Bool { assumedEntropyPerByte < 8 }

    /// Runs the start-up test: `startupBytes` are drawn, tested and discarded.
    public init(
        _ inner: any EntropySource, assumedEntropyPerByte: Double = 8, label: String? = nil,
        startupBytes: Int = HealthTestedSource.startupBytes
    ) throws {
        self.inner = inner
        self.assumedEntropyPerByte = assumedEntropyPerByte
        self.label = label ?? inner.name
        rct = HealthTests.RepetitionCount(entropyPerByte: assumedEntropyPerByte)
        apt = HealthTests.AdaptiveProportion(entropyPerByte: assumedEntropyPerByte)
        let sample = SecureBuffer(count: startupBytes)
        let started = Date()
        try inner.fill(sample.buffer)
        try feed(UnsafeRawBufferPointer(sample.buffer))
        try evaluateWindow(started: started)
        sample.wipe()
    }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        try inner.fill(buffer)
        try feed(UnsafeRawBufferPointer(buffer))
    }

    public func discardBuffered() { inner.discardBuffered() }

    private func feed(_ bytes: UnsafeRawBufferPointer) throws {
        var i = 0
        while i < bytes.count {
            let take = min(bytes.count - i, Self.statsWindow - windowFill)
            for j in i..<(i + take) {
                let b = bytes[j]
                guard rct.feed(b) else {
                    throw PadVaultError.entropyFailure(
                        "\(name): repetition count test failed (\(rct.cutoff) identical bytes in a row)")
                }
                guard apt.feed(b) else {
                    throw PadVaultError.entropyFailure(
                        "\(name): adaptive proportion test failed (a byte value repeated ≥ \(apt.cutoff)× in \(apt.window))")
                }
                counts[Int(b)] += 1
                ones += b.nonzeroBitCount
            }
            windowFill += take
            i += take
            if windowFill == Self.statsWindow { try evaluateWindow(started: windowStart) }
        }
    }

    private func evaluateWindow(started: Date) throws {
        let n = windowFill
        guard n > 0 else { return }
        let chi = HealthTests.chiSquare(counts)
        let z = HealthTests.chiSquareZ(chi)
        let mz = HealthTests.monobitZ(ones: ones, bits: n * 8)
        let mcv = HealthTests.mostCommonValueEstimate(counts)
        let elapsed = max(Date().timeIntervalSince(started), 1e-6)
        let passed =
            isRaw
            ? mcv >= assumedEntropyPerByte
            : abs(z) <= HealthTests.zLimit && abs(mz) <= HealthTests.zLimit
        lastReport = EntropyReport(
            source: name, samples: n, chiSquare: chi, chiSquareZ: z, monobitZ: mz,
            repetitionCutoff: rct.cutoff, adaptiveProportionCutoff: apt.cutoff,
            minEntropyEstimate: mcv, assumedEntropy: assumedEntropyPerByte, isRawStage: isRaw,
            bytesPerSecond: Double(n) / elapsed, passed: passed)
        counts = [Int](repeating: 0, count: 256)
        ones = 0
        windowFill = 0
        windowStart = Date()
        guard passed else {
            if isRaw {
                throw PadVaultError.entropyFailure(
                    String(
                        format: "%@: min-entropy fell to %.2f bits/byte, below the %.2f assumed", name, mcv,
                        assumedEntropyPerByte))
            }
            throw PadVaultError.entropyFailure(
                String(format: "%@: statistics out of range (χ² z = %.2f, monobit z = %.2f)", name, z, mz))
        }
    }
}

// MARK: - Combining

/// XOR of independent sources. The result is at least as unpredictable as the
/// *best* input: with one honest physical source the pad is
/// information-theoretically secure, and a faulty or back-doored device can't
/// make it weaker than the others.
public final class XORMixSource: EntropySource {
    public struct Part {
        public let source: any EntropySource
        /// A required part aborts on failure. An optional part is dropped, and
        /// the rest carry on, as long as a physical part remains.
        public let required: Bool
        public init(_ source: any EntropySource, required: Bool) {
            self.source = source
            self.required = required
        }
    }

    private var parts: [Part]
    private var scratch = SecureBuffer(count: OTPEngine.chunkSize)
    /// Parts dropped mid-stream, with the reason.
    public private(set) var dropped: [String] = []

    public init(_ sources: [any EntropySource]) {
        precondition(!sources.isEmpty)
        parts = sources.map { Part($0, required: true) }
    }

    public init(parts: [Part]) {
        precondition(!parts.isEmpty)
        self.parts = parts
    }

    public var name: String { parts.map(\.source.name).joined(separator: " ⊕ ") }
    public var isPhysical: Bool { parts.contains { $0.source.isPhysical } }

    /// XOR can never be weaker than its remaining inputs, so dropping a failed
    /// optional part is safe. Bytes already produced already contained it.
    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        if scratch.count < buffer.count { scratch = SecureBuffer(count: buffer.count) }
        while true {
            base.initializeMemory(as: UInt8.self, repeating: 0, count: buffer.count)
            var failure: (index: Int, error: any Error)?
            for (i, part) in parts.enumerated() {
                do {
                    try part.source.fill(UnsafeMutableRawBufferPointer(start: scratch.base, count: buffer.count))
                } catch {
                    failure = (i, error)
                    break
                }
                RawIO.xorInPlace(base, scratch.base, count: buffer.count)
            }
            scratch.wipe(buffer.count)
            guard let (index, error) = failure else { return }
            let part = parts[index]
            let remainingPhysical = parts.enumerated().contains { $0.offset != index && $0.element.source.isPhysical }
            guard !part.required, remainingPhysical, !(error is CancellationError) else {
                _ = memset_s(base, buffer.count, 0, buffer.count)
                throw error
            }
            dropped.append("\(part.source.name) dropped during key generation: \(error.localizedDescription)")
            parts.remove(at: index)
            // Retry this chunk from scratch with the remaining parts.
        }
    }
}

/// A fully assembled source, plus the health monitors inside it (for reporting).
public final class EntropyPipeline: EntropySource {
    fileprivate let output: any EntropySource
    public let monitors: [HealthTestedSource]
    /// Optional sources that were unavailable or too weak, with the reason.
    public let skipped: [String]

    fileprivate let label: String?

    fileprivate let runtime: [() -> [String]]

    init(
        output: any EntropySource, monitors: [HealthTestedSource], skipped: [String] = [], label: String? = nil,
        runtime: [() -> [String]] = []
    ) {
        self.output = output
        self.monitors = monitors
        self.skipped = skipped
        self.label = label
        self.runtime = runtime
    }

    /// Sources dropped *during* generation (after a mid-stream health failure).
    public var runtimeNotes: [String] { runtime.flatMap { $0() } }

    /// Human-readable list of the sources in use, plus any that were skipped.
    public var name: String {
        let base = label ?? output.name
        let names = skipped.compactMap { $0.components(separatedBy: " skipped").first }
        return names.isEmpty ? base : "\(base) (skipped: \(names.joined(separator: ", ")))"
    }
    public var isPhysical: Bool { output.isPhysical }
    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws { try output.fill(buffer) }
    public var reports: [EntropyReport] { monitors.compactMap(\.lastReport) }
}

/// Builds the raw-source chain:
///
///     raw ─► estimate min-entropy (128 KiB, discarded)
///         ─► health tests at H_eff ─► Toeplitz extractor ─► health tests at H = 8
///
/// H_eff = min(claimed, ½ × most-common-value estimate). The factor ½ is a
/// margin for correlations the MCV estimator can't see.
public enum RawSourcePipeline {
    public static let estimationBytes = 128 * 1024
    /// Floor on credited entropy. With 64 KiB blocks this still yields > 512
    /// output bits per block after the 2 × 64-bit security loss.
    public static let minimumEntropyPerByte = 0.01

    /// A raw source that passed estimation, ready to extract from.
    public struct Measurement {
        public let name: String
        public let monitor: HealthTestedSource
        /// Credited min-entropy per byte (after cap and 2× margin).
        public let entropyPerByte: Double
        /// Live raw throughput.
        public let bytesPerSecond: Double
    }

    /// Estimates min-entropy, wraps the source in health tests tuned to the
    /// credited rate, and measures live throughput for 0.5 s.
    public static func measure(
        raw: any EntropySource, claimedEntropyPerByte: Double,
        estimationBytes: Int = RawSourcePipeline.estimationBytes
    ) throws -> Measurement {
        let sample = SecureBuffer(count: estimationBytes)
        try raw.fill(sample.buffer)
        let estimate = HealthTests.windowedMinEntropyEstimate(UnsafeRawBufferPointer(sample.buffer))
        sample.wipe()
        let h = min(claimedEntropyPerByte, estimate / 2)
        guard h >= minimumEntropyPerByte else {
            throw PadVaultError.entropyFailure(
                String(
                    format:
                        "%@ has too little entropy (worst-window estimate %.3f bits/byte; need ≥ %.3f before the 2× safety margin)",
                    raw.name, estimate, 2 * minimumEntropyPerByte))
        }
        let monitor = try HealthTestedSource(raw, assumedEntropyPerByte: h, label: "\(raw.name) [raw]")
        monitor.discardBuffered()
        let chunk = SecureBuffer(count: 4096)
        let start = Date()
        var drawn = 0
        while Date().timeIntervalSince(start) < 0.5 {
            try monitor.fill(chunk.buffer)
            drawn += chunk.count
        }
        chunk.wipe()
        let rate = Double(drawn) / max(Date().timeIntervalSince(start), 1e-3)
        return Measurement(name: raw.name, monitor: monitor, entropyPerByte: h, bytesPerSecond: rate)
    }

    /// Single raw source → extractor → full-entropy health tests.
    public static func build(
        raw: any EntropySource, claimedEntropyPerByte: Double,
        estimationBytes: Int = RawSourcePipeline.estimationBytes
    ) throws -> EntropyPipeline {
        try pool([measure(raw: raw, claimedEntropyPerByte: claimedEntropyPerByte, estimationBytes: estimationBytes)])
    }

    /// Several independent raw sources → **one** extractor. Each block takes a
    /// slice from every source sized to its measured throughput, and the
    /// credited min-entropy of the slices adds up (the sources are physically
    /// independent). Throughput is the sum of the sources, not the slowest one.
    public static func pool(_ inputs: [Measurement]) throws -> EntropyPipeline {
        guard !inputs.isEmpty else { throw PadVaultError.entropyFailure("no raw sources to extract from") }
        let extracted: any EntropySource
        let label: String
        if inputs.count == 1, let only = inputs.first {
            let block = ToeplitzExtractor.blockBytes(entropyPerByte: only.entropyPerByte)
            let seed = try systemBytes(
                ToeplitzExtractor.seedBytes(
                    inputBytes: block,
                    outputBytes: ToeplitzExtractor.outputBytes(inputBytes: block, entropyPerByte: only.entropyPerByte)))
            extracted = try ExtractedSource(only.monitor, entropyPerByte: only.entropyPerByte, seed: seed, blockBytes: block)
            label = only.name
        } else {
            extracted = try PooledExtractedSource(inputs.map { ($0.monitor, $0.entropyPerByte, $0.bytesPerSecond) })
            label = inputs.map(\.name).joined(separator: " + ")
        }
        let outMonitor = try HealthTestedSource(extracted, label: "\(label) [extracted]", startupBytes: 16 * 1024)
        let runtime: [() -> [String]] = (extracted as? PooledExtractedSource).map { pool in [{ pool.dropped }] } ?? []
        return EntropyPipeline(output: outMonitor, monitors: inputs.map(\.monitor) + [outMonitor], runtime: runtime)
    }

    /// Extractor seeds come from `/dev/random`: independent of the device, and
    /// they need not be secret (Toeplitz hashing is a *strong* extractor).
    static func systemBytes(_ n: Int) throws -> [UInt8] {
        let src = try DeviceEntropySource(path: EntropyConfiguration.systemDevicePath, isPhysical: false)
        var b = [UInt8](repeating: 0, count: n)
        try b.withUnsafeMutableBytes { try src.fill($0) }
        return b
    }
}

// MARK: - Configuration

/// How a USB hardware TRNG's output is treated.
public enum HardwareProfile: String, Codable, Sendable, CaseIterable, Identifiable {
    /// Device emits conditioned, full-entropy bytes (e.g. TrueRNG). Health-tested at H = 8.
    case conditioned
    /// OneRNG in raw avalanche mode → PadVault's own Toeplitz extractor.
    case oneRNGRaw
    /// Any other serial device emitting raw noise → estimate + Toeplitz extractor.
    case rawSerial

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .conditioned: return "Conditioned output (TrueRNG-class)"
        case .oneRNGRaw: return "OneRNG, raw avalanche → extractor"
        case .rawSerial: return "Other raw-noise device → extractor"
        }
    }

    /// Upper bound on the entropy credited to raw devices (bits/byte),
    /// before the measured estimate and safety margin are applied.
    var claimedEntropyPerByte: Double {
        switch self {
        case .conditioned: return 8
        case .oneRNGRaw: return 2
        case .rawSerial: return 2
        }
    }
}

/// Which sources feed new keys. Every enabled source is XORed together.
public struct EntropyConfiguration: Codable, Sendable, Hashable {
    public struct Hardware: Codable, Sendable, Hashable {
        public var devicePath: String
        public var profile: HardwareProfile
        public init(devicePath: String, profile: HardwareProfile) {
            self.devicePath = devicePath
            self.profile = profile
        }
    }

    /// A pinned hardware TRNG. If it fails, key generation fails.
    public var hardware: Hardware?
    /// When no device is pinned, use the best plugged-in known TRNG (see `TRNGDetector`).
    public var autoDetectHardware: Bool
    /// Image-sensor noise from the default camera.
    public var useWebcam: Bool
    /// The microphone's noise floor.
    public var useMicrophone: Bool
    /// CPU timing jitter (no permission needed).
    public var useTimingJitter: Bool
    /// XOR in macOS `/dev/random` as a **safety net** beneath the physical
    /// sources. It is the kernel CSPRNG (only computationally secure), so it is
    /// never used on its own: XORing it in can't weaken a key, but if a
    /// physical source's entropy is overestimated it keeps the key from being
    /// guessable.
    public var useSystem: Bool

    public init(
        hardware: Hardware? = nil, useSystem: Bool = true, useWebcam: Bool = true,
        useMicrophone: Bool = true, useTimingJitter: Bool = true, autoDetectHardware: Bool = true
    ) {
        self.hardware = hardware
        self.useSystem = useSystem
        self.useWebcam = useWebcam
        self.useMicrophone = useMicrophone
        self.useTimingJitter = useTimingJitter
        self.autoDetectHardware = autoDetectHardware
    }

    public static let systemDevicePath = "/dev/random"

    /// The default: every physical source a Mac has (webcam, microphone, CPU
    /// jitter, and any auto-detected TRNG), pooled by XOR, over a `/dev/random` safety net.
    public static let recommended = EntropyConfiguration()

    /// `/dev/random` alone. Not information-theoretic, and refused by
    /// `makeSource()`. Internal so only tests can use it, via the explicit bypass.
    static let testingSystemOnly = EntropyConfiguration(
        useWebcam: false, useMicrophone: false, useTimingJitter: false, autoDetectHardware: false)

    /// This configuration with an auto-detected TRNG filled in (if any).
    public func resolved(detected: [DetectedTRNG]? = nil) -> EntropyConfiguration {
        guard hardware == nil, autoDetectHardware,
            let d = (detected ?? TRNGDetector.detect()).first
        else { return self }
        var copy = self
        copy.hardware = Hardware(devicePath: d.devicePath, profile: d.profile)
        return copy
    }

    public static func hardware(devicePath: String, profile: HardwareProfile = .conditioned) -> EntropyConfiguration {
        EntropyConfiguration(
            hardware: Hardware(devicePath: devicePath, profile: profile), useSystem: false, useWebcam: false,
            useMicrophone: false, useTimingJitter: false, autoDetectHardware: false)
    }

    public static func mixed(devicePath: String, profile: HardwareProfile = .conditioned) -> EntropyConfiguration {
        EntropyConfiguration(
            hardware: Hardware(devicePath: devicePath, profile: profile), useSystem: true, useWebcam: false,
            useMicrophone: false, useTimingJitter: false, autoDetectHardware: false)
    }

    private var hasSensorSource: Bool { useWebcam || useMicrophone || useTimingJitter }

    /// At least one *physical* source is selected. `/dev/random` alone never counts.
    public var isValid: Bool {
        (hardware.map { !$0.devicePath.isEmpty } ?? false) || hasSensorSource || autoDetectHardware
    }

    public var title: String {
        var parts: [String] = []
        // Only name a TRNG that is actually in use; call `resolved()` first
        // to fill in an auto-detected device.
        if let h = hardware { parts.append("TRNG (\((h.devicePath as NSString).lastPathComponent))") }
        if useWebcam { parts.append("Webcam") }
        if useMicrophone { parts.append("Microphone") }
        if useTimingJitter { parts.append("CPU jitter") }
        if useSystem { parts.append("/dev/random safety net") }
        return parts.isEmpty ? "None" : parts.joined(separator: " ⊕ ")
    }

    /// Whether at least one physical source is configured (needed for
    /// information-theoretic keys). Whether each one actually delivers enough
    /// entropy is decided at run time, and too-weak sources are skipped.
    public var isInformationTheoretic: Bool { hardware != nil || hasSensorSource }

    /// True when there's no hardware TRNG and keys rely on the Mac's own sensors.
    public var relyOnExperimental: Bool { hardware == nil && hasSensorSource }

    /// Builds the pipeline, resolving auto-detection first. Refuses unless at
    /// least one physical source is available: PadVault never makes keys from
    /// `/dev/random` alone.
    public func makeSource() throws -> EntropyPipeline {
        try makeSource(allowComputational: false)
    }

    /// `allowComputational` exists only for the test suite (internal access).
    func makeSource(allowComputational: Bool) throws -> EntropyPipeline {
        let pinned = hardware != nil
        let config = resolved()
        guard config.isInformationTheoretic || allowComputational else {
            throw PadVaultError.computationalEntropyOnly(config.title)
        }
        return try config.buildPipeline(hardwareRequired: pinned, allowComputational: allowComputational)
    }

    /// One physical source to try. `required` sources abort on failure; others are skipped.
    struct Candidate {
        let name: String
        let required: Bool
        let build: () throws -> EntropyPipeline
    }

    private func buildPipeline(hardwareRequired: Bool, allowComputational: Bool) throws -> EntropyPipeline {
        var candidates: [Candidate] = []
        if let h = hardware {
            candidates.append(
                Candidate(name: "Hardware TRNG (\(h.devicePath))", required: hardwareRequired) {
                    switch h.profile {
                    case .conditioned:
                        let m = try HealthTestedSource(DeviceEntropySource(path: h.devicePath, isPhysical: true))
                        return EntropyPipeline(output: m, monitors: [m])
                    case .oneRNGRaw:
                        return try RawSourcePipeline.build(
                            raw: OneRNGSource(path: h.devicePath), claimedEntropyPerByte: h.profile.claimedEntropyPerByte)
                    case .rawSerial:
                        return try RawSourcePipeline.build(
                            raw: DeviceEntropySource(path: h.devicePath, isPhysical: true),
                            claimedEntropyPerByte: h.profile.claimedEntropyPerByte)
                    }
                })
        }
        if hasSensorSource {
            let webcam = useWebcam, microphone = useMicrophone, jitter = useTimingJitter
            candidates.append(
                Candidate(name: "Mac sensors", required: false) {
                    try Self.pooledSensors(webcam: webcam, microphone: microphone, jitter: jitter)
                })
        }
        var safetyNet: [EntropyPipeline] = []
        if useSystem {
            let m = try HealthTestedSource(DeviceEntropySource(path: Self.systemDevicePath, isPhysical: false))
            safetyNet.append(EntropyPipeline(output: m, monitors: [m], label: "/dev/random safety net"))
        }
        return try Self.assemble(candidates, safetyNet: safetyNet, allowComputational: allowComputational)
    }

    /// Builds each physical candidate, skipping optional ones that are
    /// unavailable or too weak, and XORs everything that works. Fails only if
    /// no physical source works (or a required one fails).
    static func assemble(
        _ candidates: [Candidate], safetyNet: [EntropyPipeline], allowComputational: Bool
    ) throws -> EntropyPipeline {
        var parts: [EntropyPipeline] = []
        var required: [Bool] = []
        var skipped: [String] = []
        for c in candidates {
            do {
                let p = try c.build()
                parts.append(p)
                required.append(c.required)
                skipped += p.skipped
            } catch {
                if c.required { throw error }
                skipped.append("\(c.name) skipped: \(error.localizedDescription)")
            }
        }
        guard !parts.isEmpty || allowComputational else {
            throw PadVaultError.entropyFailure(
                "no physical source produced usable entropy. "
                    + (skipped.isEmpty ? "None is enabled." : skipped.joined(separator: " · ")))
        }
        parts += safetyNet
        required += safetyNet.map { _ in true }  // the safety net is never silently dropped
        guard let first = parts.first else { throw PadVaultError.invalidRequest("Select at least one entropy source.") }
        let label = parts.map { $0.label ?? $0.output.name }.joined(separator: " ⊕ ")
        var runtime = parts.flatMap(\.runtime)
        let output: any EntropySource
        if parts.count == 1 {
            output = first
        } else {
            let mix = XORMixSource(parts: zip(parts, required).map { XORMixSource.Part($0, required: $1) })
            runtime.append { mix.dropped }
            output = mix
        }
        return EntropyPipeline(
            output: output, monitors: parts.flatMap(\.monitors), skipped: skipped, label: label, runtime: runtime)
    }

    /// Measures each enabled sensor, skips the unavailable or too-weak ones,
    /// and pools the rest into one extractor.
    static func pooledSensors(webcam: Bool, microphone: Bool, jitter: Bool) throws -> EntropyPipeline {
        var measured: [RawSourcePipeline.Measurement] = []
        var skipped: [String] = []
        func attempt(_ name: String, _ make: () throws -> RawSourcePipeline.Measurement) {
            do { measured.append(try make()) } catch { skipped.append("\(name) skipped: \(error.localizedDescription)") }
        }
        if webcam {
            do {
                try requestCaptureAccess(.video, device: "camera", settingsPane: "Camera")
                let cameras = WebcamEntropySource.availableCameras()
                if cameras.isEmpty { skipped.append("Webcam skipped: no camera found") }
                for camera in cameras {
                    attempt("Camera (\(camera.localizedName))") {
                        try RawSourcePipeline.measure(
                            raw: WebcamEntropySource(device: camera),
                            claimedEntropyPerByte: WebcamEntropySource.claimedEntropyPerByte,
                            estimationBytes: WebcamEntropySource.estimationBytes)
                    }
                }
            } catch {
                skipped.append("Webcam skipped: \(error.localizedDescription)")
            }
        }
        if microphone {
            do {
                try requestCaptureAccess(.audio, device: "microphone", settingsPane: "Microphone")
                let inputs = MicrophoneEntropySource.availableInputs()
                if inputs.isEmpty { skipped.append("Microphone skipped: no audio input found") }
                for input in inputs {
                    attempt("Audio (\(input.localizedName))") {
                        try RawSourcePipeline.measure(
                            raw: MicrophoneEntropySource(device: input),
                            claimedEntropyPerByte: MicrophoneEntropySource.claimedEntropyPerByte)
                    }
                }
            } catch {
                skipped.append("Microphone skipped: \(error.localizedDescription)")
            }
        }
        if jitter {
            attempt("CPU jitter") {
                try RawSourcePipeline.measure(
                    raw: TimingJitterSource(), claimedEntropyPerByte: TimingJitterSource.claimedEntropyPerByte)
            }
        }
        guard !measured.isEmpty else {
            throw PadVaultError.entropyFailure(skipped.joined(separator: " · "))
        }
        let pooled = try RawSourcePipeline.pool(measured)
        let label = measured.map(\.name).joined(separator: " + ")
        return EntropyPipeline(
            output: pooled, monitors: pooled.monitors, skipped: skipped, label: label, runtime: pooled.runtime)
    }

    /// Candidate TRNG device nodes (`/dev/cu.*`, excluding Bluetooth/debug ports).
    public static func availableSerialDevices() -> [String] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: "/dev")) ?? []
        return
            names
            .filter { $0.hasPrefix("cu.") && !$0.contains("Bluetooth") && !$0.contains("debug-console") }
            .sorted()
            .map { "/dev/" + $0 }
    }

    /// Builds the full pipeline, draws `bytes` of output, and reports every
    /// health monitor's statistics plus any skipped sources. Nothing drawn is kept.
    public func selfTest(bytes: Int = 128 * 1024) throws -> SelfTestResult {
        let pipeline = try makeSource()
        let buf = SecureBuffer(count: bytes)
        defer { buf.wipe() }
        try pipeline.fill(buf.buffer)
        return SelfTestResult(reports: pipeline.reports, skipped: pipeline.skipped)
    }
}

public struct SelfTestResult: Sendable {
    public var reports: [EntropyReport]
    public var skipped: [String]
}
