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
    private let sources: [any EntropySource]
    private var scratch = SecureBuffer(count: OTPEngine.chunkSize)

    public init(_ sources: [any EntropySource]) {
        precondition(!sources.isEmpty)
        self.sources = sources
    }

    public var name: String { sources.map(\.name).joined(separator: " ⊕ ") }
    public var isPhysical: Bool { sources.contains { $0.isPhysical } }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        try sources[0].fill(buffer)
        if scratch.count < buffer.count { scratch = SecureBuffer(count: buffer.count) }
        for s in sources.dropFirst() {
            try s.fill(UnsafeMutableRawBufferPointer(start: scratch.base, count: buffer.count))
            RawIO.xorInPlace(base, scratch.base, count: buffer.count)
        }
        scratch.wipe(buffer.count)
    }
}

/// A fully assembled source, plus the health monitors inside it (for reporting).
public final class EntropyPipeline: EntropySource {
    private let output: any EntropySource
    public let monitors: [HealthTestedSource]

    init(output: any EntropySource, monitors: [HealthTestedSource]) {
        self.output = output
        self.monitors = monitors
    }

    public var name: String { output.name }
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
    public static let minimumEntropyPerByte = 0.25

    public static func build(raw: any EntropySource, claimedEntropyPerByte: Double) throws -> EntropyPipeline {
        let sample = SecureBuffer(count: estimationBytes)
        try raw.fill(sample.buffer)
        var counts = [Int](repeating: 0, count: 256)
        for b in UnsafeRawBufferPointer(sample.buffer) { counts[Int(b)] += 1 }
        sample.wipe()
        let estimate = HealthTests.mostCommonValueEstimate(counts)
        let h = min(claimedEntropyPerByte, estimate / 2)
        guard h >= minimumEntropyPerByte else {
            throw PadVaultError.entropyFailure(
                String(
                    format: "%@ has too little entropy (estimated %.2f bits/byte; need ≥ %.2f after the safety margin)",
                    raw.name, estimate, 2 * minimumEntropyPerByte))
        }
        let rawMonitor = try HealthTestedSource(raw, assumedEntropyPerByte: h, label: "\(raw.name) [raw]")
        let seed = try systemBytes(
            ToeplitzExtractor.seedBytes(
                inputBytes: ExtractedSource.blockBytes,
                outputBytes: ToeplitzExtractor.outputBytes(inputBytes: ExtractedSource.blockBytes, entropyPerByte: h)))
        let extracted = try ExtractedSource(rawMonitor, entropyPerByte: h, seed: seed)
        let outMonitor = try HealthTestedSource(extracted, label: "\(raw.name) [extracted]")
        return EntropyPipeline(output: outMonitor, monitors: [rawMonitor, outMonitor])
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

    public var hardware: Hardware?
    /// XOR in macOS `/dev/random` as a **safety net** beneath the physical
    /// sources. It is the kernel CSPRNG (only computationally secure), so it is
    /// never used on its own: XORing it in can't weaken a key, but if a
    /// physical source's entropy is overestimated it keeps the key from being
    /// guessable.
    public var useSystem: Bool
    /// Image-sensor noise from the default camera (the default physical source).
    public var useWebcam: Bool
    /// When no device is pinned, use the best plugged-in known TRNG (see `TRNGDetector`).
    public var autoDetectHardware: Bool

    public init(
        hardware: Hardware? = nil, useSystem: Bool = true, useWebcam: Bool = true,
        autoDetectHardware: Bool = true
    ) {
        self.hardware = hardware
        self.useSystem = useSystem
        self.useWebcam = useWebcam
        self.autoDetectHardware = autoDetectHardware
    }

    public static let systemDevicePath = "/dev/random"

    /// The default: webcam noise ⊕ any auto-detected hardware TRNG ⊕ `/dev/random` safety net.
    public static let recommended = EntropyConfiguration()

    /// `/dev/random` alone. Not information-theoretic, and refused by
    /// `makeSource()`. Internal so only tests can use it, via the explicit bypass.
    static let testingSystemOnly = EntropyConfiguration(useWebcam: false, autoDetectHardware: false)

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
            autoDetectHardware: false)
    }

    public static func mixed(devicePath: String, profile: HardwareProfile = .conditioned) -> EntropyConfiguration {
        EntropyConfiguration(
            hardware: Hardware(devicePath: devicePath, profile: profile), useSystem: true, useWebcam: false,
            autoDetectHardware: false)
    }

    /// At least one *physical* source is selected. `/dev/random` alone never counts.
    public var isValid: Bool {
        (hardware.map { !$0.devicePath.isEmpty } ?? false) || useWebcam || autoDetectHardware
    }

    public var title: String {
        var parts: [String] = []
        // Only name a TRNG that is actually in use; call `resolved()` first
        // to fill in an auto-detected device.
        if let h = hardware { parts.append("TRNG (\((h.devicePath as NSString).lastPathComponent))") }
        if useWebcam { parts.append("Webcam noise") }
        if useSystem { parts.append("/dev/random safety net") }
        return parts.isEmpty ? "None" : parts.joined(separator: " ⊕ ")
    }

    /// Whether pads from this configuration can be information-theoretically secure.
    public var isInformationTheoretic: Bool { hardware != nil || useWebcam }

    /// True when the webcam is the only physical source (no hardware TRNG).
    public var relyOnExperimental: Bool { hardware == nil && useWebcam }

    /// Builds the pipeline, resolving auto-detection first. Refuses unless at
    /// least one physical source is available: PadVault never makes keys from
    /// `/dev/random` alone.
    public func makeSource() throws -> EntropyPipeline {
        try makeSource(allowComputational: false)
    }

    /// `allowComputational` exists only for the test suite (internal access).
    func makeSource(allowComputational: Bool) throws -> EntropyPipeline {
        let config = resolved()
        guard config.isInformationTheoretic || allowComputational else {
            throw PadVaultError.computationalEntropyOnly(config.title)
        }
        return try config.buildPipeline()
    }

    private func buildPipeline() throws -> EntropyPipeline {
        guard hardware != nil || useSystem || useWebcam else {
            throw PadVaultError.invalidRequest("Select at least one entropy source.")
        }
        var outputs: [any EntropySource] = []
        var monitors: [HealthTestedSource] = []
        if let h = hardware {
            switch h.profile {
            case .conditioned:
                let m = try HealthTestedSource(DeviceEntropySource(path: h.devicePath, isPhysical: true))
                outputs.append(m)
                monitors.append(m)
            case .oneRNGRaw:
                let p = try RawSourcePipeline.build(
                    raw: OneRNGSource(path: h.devicePath), claimedEntropyPerByte: h.profile.claimedEntropyPerByte)
                outputs.append(p)
                monitors += p.monitors
            case .rawSerial:
                let p = try RawSourcePipeline.build(
                    raw: DeviceEntropySource(path: h.devicePath, isPhysical: true),
                    claimedEntropyPerByte: h.profile.claimedEntropyPerByte)
                outputs.append(p)
                monitors += p.monitors
            }
        }
        if useWebcam {
            let p = try RawSourcePipeline.build(
                raw: WebcamEntropySource(), claimedEntropyPerByte: WebcamEntropySource.claimedEntropyPerByte)
            outputs.append(p)
            monitors += p.monitors
        }
        if useSystem {
            let m = try HealthTestedSource(DeviceEntropySource(path: Self.systemDevicePath, isPhysical: false))
            outputs.append(m)
            monitors.append(m)
        }
        let output: any EntropySource = outputs.count == 1 ? outputs[0] : XORMixSource(outputs)
        return EntropyPipeline(output: output, monitors: monitors)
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

    /// Draws `bytes` through the full pipeline and reports every health
    /// monitor's latest statistics. Nothing drawn is kept.
    public func selfTest(bytes: Int = 1 << 20) throws -> [EntropyReport] {
        let pipeline = try makeSource()
        let buf = SecureBuffer(count: bytes)
        defer { buf.wipe() }
        try pipeline.fill(buf.buffer)
        return pipeline.reports
    }
}
