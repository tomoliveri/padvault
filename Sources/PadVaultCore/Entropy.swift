import Darwin
import Foundation

/// A source of key bytes. PadVault never uses a user-space PRNG
/// (`arc4random`, `SystemRandomNumberGenerator`, …) for key material.
public protocol EntropySource: AnyObject {
    var name: String { get }
    /// True only when the bytes come from a physical noise source (a hardware
    /// TRNG), i.e. when the resulting pad can be information-theoretically secure.
    var isPhysical: Bool { get }
    func fill(_ buffer: UnsafeMutableRawBufferPointer) throws
}

/// Reads a character device: `/dev/random`, or a USB hardware TRNG that
/// presents as a serial port (`/dev/cu.usbmodem*`). Serial devices are put in
/// raw mode with a 5 s read timeout so a stalled TRNG fails instead of hanging.
public final class DeviceEntropySource: EntropySource {
    public let path: String
    public let isPhysical: Bool
    private let handle: FileHandle

    public var name: String { (path as NSString).lastPathComponent }

    public init(path: String, isPhysical: Bool) throws {
        self.path = path
        self.isPhysical = isPhysical
        let fd = Darwin.open(path, O_RDONLY | O_NOCTTY | O_CLOEXEC)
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
}

/// Wraps a raw source with continuous health tests. Any failure aborts the
/// operation — the caller then destroys whatever partial key was written.
public final class HealthTestedSource: EntropySource {
    public static let statsWindow = 1 << 20
    public static let startupBytes = 64 * 1024

    private let inner: any EntropySource
    private var rct = HealthTests.RepetitionCount()
    private var apt = HealthTests.AdaptiveProportion()
    private var counts = [Int](repeating: 0, count: 256)
    private var ones = 0
    private var windowFill = 0
    private var windowStart = Date()
    public private(set) var lastReport: EntropyReport?

    public var name: String { inner.name }
    public var isPhysical: Bool { inner.isPhysical }

    /// Runs the start-up test: `startupBytes` are drawn, tested and discarded.
    public init(_ inner: any EntropySource, startupBytes: Int = HealthTestedSource.startupBytes) throws {
        self.inner = inner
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
        let elapsed = max(Date().timeIntervalSince(started), 1e-6)
        let passed = abs(z) <= HealthTests.zLimit && abs(mz) <= HealthTests.zLimit
        lastReport = EntropyReport(
            source: name, samples: n, chiSquare: chi, chiSquareZ: z, monobitZ: mz,
            repetitionCutoff: rct.cutoff, adaptiveProportionCutoff: apt.cutoff,
            bytesPerSecond: Double(n) / elapsed, passed: passed)
        counts = [Int](repeating: 0, count: 256)
        ones = 0
        windowFill = 0
        windowStart = Date()
        guard passed else {
            throw PadVaultError.entropyFailure(
                String(format: "%@: statistics out of range (χ² z = %.2f, monobit z = %.2f)", name, z, mz))
        }
    }
}

/// XOR of two independent sources. The result is at least as unpredictable as
/// the *better* input: if the hardware TRNG is honest the pad is
/// information-theoretically secure; if it is faulty or back-doored the pad is
/// still as strong as the kernel CSPRNG.
public final class XORMixSource: EntropySource {
    private let primary: any EntropySource
    private let secondary: any EntropySource
    private var scratch = SecureBuffer(count: OTPEngine.chunkSize)

    public init(primary: any EntropySource, secondary: any EntropySource) {
        self.primary = primary
        self.secondary = secondary
    }

    public var name: String { "\(primary.name) ⊕ \(secondary.name)" }
    public var isPhysical: Bool { primary.isPhysical || secondary.isPhysical }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        try primary.fill(buffer)
        if scratch.count < buffer.count { scratch = SecureBuffer(count: buffer.count) }
        try secondary.fill(UnsafeMutableRawBufferPointer(start: scratch.base, count: buffer.count))
        RawIO.xorInPlace(base, scratch.base, count: buffer.count)
        scratch.wipe(buffer.count)
    }
}

/// User-selectable entropy configuration (persisted by the app).
public enum EntropyConfiguration: Codable, Sendable, Equatable, Hashable {
    /// macOS `/dev/random`. NOTE: on macOS this is the kernel's CSPRNG
    /// (seeded from hardware noise), *not* raw hardware entropy. Its output is
    /// only computationally secure — exactly what PadVault's threat model
    /// assumes may fail. Convenient for testing and small vaults.
    case system
    /// A dedicated USB hardware TRNG only.
    case hardware(devicePath: String)
    /// Hardware TRNG ⊕ `/dev/random` (recommended).
    case mixed(devicePath: String)

    public static let systemDevicePath = "/dev/random"

    public var title: String {
        switch self {
        case .system: return "System (/dev/random)"
        case let .hardware(p): return "Hardware TRNG (\((p as NSString).lastPathComponent))"
        case let .mixed(p): return "Hardware TRNG ⊕ System (\((p as NSString).lastPathComponent))"
        }
    }

    /// Whether pads from this configuration can be information-theoretically secure.
    public var isInformationTheoretic: Bool {
        if case .system = self { return false }
        return true
    }

    public func makeSource() throws -> any EntropySource {
        switch self {
        case .system:
            return try HealthTestedSource(DeviceEntropySource(path: Self.systemDevicePath, isPhysical: false))
        case let .hardware(path):
            return try HealthTestedSource(DeviceEntropySource(path: path, isPhysical: true))
        case let .mixed(path):
            return XORMixSource(
                primary: try HealthTestedSource(DeviceEntropySource(path: path, isPhysical: true)),
                secondary: try HealthTestedSource(DeviceEntropySource(path: Self.systemDevicePath, isPhysical: false))
            )
        }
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

    /// Draws `bytes` through the full health-tested pipeline and reports the
    /// statistics of each underlying source. Nothing drawn is kept.
    public func selfTest(bytes: Int = 1 << 20) throws -> [EntropyReport] {
        func run(_ source: HealthTestedSource) throws -> EntropyReport {
            let buf = SecureBuffer(count: bytes)
            defer { buf.wipe() }
            try source.fill(buf.buffer)
            guard let r = source.lastReport else { throw PadVaultError.entropyFailure("no report") }
            return r
        }
        switch self {
        case .system:
            return [try run(HealthTestedSource(DeviceEntropySource(path: Self.systemDevicePath, isPhysical: false)))]
        case let .hardware(p):
            return [try run(HealthTestedSource(DeviceEntropySource(path: p, isPhysical: true)))]
        case let .mixed(p):
            return [
                try run(HealthTestedSource(DeviceEntropySource(path: p, isPhysical: true))),
                try run(HealthTestedSource(DeviceEntropySource(path: Self.systemDevicePath, isPhysical: false))),
            ]
        }
    }
}
