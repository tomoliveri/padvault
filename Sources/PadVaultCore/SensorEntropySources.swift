import AVFoundation
import Darwin
public import Foundation

/// A bounded, page-locked byte ring filled by a capture callback and drained
/// by `fill`. Bytes are wiped as they are consumed. When full, new samples are
/// dropped (never blocking the capture thread).
final class SampleRing: @unchecked Sendable {
    let capacity: Int
    private let storage: SecureBuffer
    private let condition = NSCondition()
    private var head = 0
    private var count = 0

    init(capacity: Int) {
        self.capacity = capacity
        storage = SecureBuffer(count: capacity)
    }

    func append(_ source: UnsafeRawPointer, count n: Int) {
        condition.lock()
        defer { condition.unlock() }
        let take = min(n, capacity - count)
        guard take > 0 else { return }
        let write = (head + count) % capacity
        let first = min(take, capacity - write)
        (storage.base + write).copyMemory(from: source, byteCount: first)
        if take > first { storage.base.copyMemory(from: source + first, byteCount: take - first) }
        count += take
        condition.broadcast()
    }

    func drain() {
        condition.lock()
        _ = memset_s(storage.base, capacity, 0, capacity)
        head = 0
        count = 0
        condition.unlock()
    }

    func read(into p: UnsafeMutableRawPointer, count n: Int, timeout: TimeInterval, stalled: String) throws {
        condition.lock()
        defer { condition.unlock() }
        var done = 0
        while done < n {
            while count == 0 {
                guard condition.wait(until: Date().addingTimeInterval(timeout)) else {
                    throw PadVaultError.entropyFailure(stalled)
                }
            }
            let take = min(count, n - done, capacity - head)
            (p + done).copyMemory(from: storage.base + head, byteCount: take)
            _ = memset_s(storage.base + head, take, 0, take)
            head = (head + take) % capacity
            count -= take
            done += take
        }
    }
}

/// Blocks the calling (background) thread while macOS asks for capture permission.
func requestCaptureAccess(_ type: AVMediaType, device: String, settingsPane: String) throws {
    switch AVCaptureDevice.authorizationStatus(for: type) {
    case .authorized:
        return
    case .notDetermined:
        let done = DispatchSemaphore(value: 0)
        let granted = FlagBox()
        AVCaptureDevice.requestAccess(for: type) { ok in
            granted.set(ok)
            done.signal()
        }
        done.wait()
        guard granted.value else { throw PadVaultError.entropyFailure("\(device) access was denied") }
    default:
        throw PadVaultError.entropyFailure(
            "\(device) access is off. Enable it in System Settings → Privacy & Security → \(settingsPane)")
    }
}

final class FlagBox: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    func set(_ v: Bool) { lock.lock(); flag = v; lock.unlock() }
    var value: Bool { lock.lock(); defer { lock.unlock() }; return flag }
}

/// The microphone's **noise floor**: the least-significant byte of each audio
/// sample at 16-bit scale, where thermal and converter noise dominate. Audio is
/// never stored. Each buffer is reduced to its low bytes and wiped. Raw bytes
/// go through `RawSourcePipeline` (estimate → health tests → Toeplitz extractor).
///
/// Caveats: loud, predictable sound raises the measured spread without adding
/// secret noise, so use it in a quiet room. Some devices gate silence to
/// digital zero, which the estimate detects (and the source is then skipped).
public final class MicrophoneEntropySource: EntropySource, @unchecked Sendable {
    public static let claimedEntropyPerByte = 2.0

    public let name = "Microphone noise floor"
    public let isPhysical = true

    private let engine = AVAudioEngine()
    private let ring = SampleRing(capacity: 4 << 20)
    private let timeout: TimeInterval

    public init(timeout: TimeInterval = 10) throws {
        self.timeout = timeout
        try requestCaptureAccess(.audio, device: "microphone", settingsPane: "Microphone")
        let input = engine.inputNode
        let format = input.outputFormat(forBus: 0)
        guard format.sampleRate > 0, format.channelCount > 0 else {
            throw PadVaultError.entropyFailure("no microphone input available")
        }
        let ring = self.ring
        input.installTap(onBus: 0, bufferSize: 4096, format: format) { buffer, _ in
            guard let channels = buffer.floatChannelData else { return }
            let frames = Int(buffer.frameLength)
            guard frames > 0 else { return }
            let lowBytes = SecureBuffer(count: frames)
            let out = lowBytes.base.assumingMemoryBound(to: UInt8.self)
            let samples = channels[0]
            for i in 0..<frames {
                let v = Int32(max(-1, min(1, samples[i])) * 32767)
                out[i] = UInt8(truncatingIfNeeded: v)
            }
            ring.append(lowBytes.base, count: frames)
        }
        engine.prepare()
        do {
            try engine.start()
        } catch {
            input.removeTap(onBus: 0)
            throw PadVaultError.entropyFailure("microphone could not start: \(error.localizedDescription)")
        }
    }

    deinit {
        engine.inputNode.removeTap(onBus: 0)
        engine.stop()
    }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        try ring.read(into: base, count: buffer.count, timeout: timeout, stalled: "the microphone stopped delivering audio")
    }

    public func discardBuffered() { ring.drain() }
}

/// CPU timing jitter: the low byte of the time taken by a short memory walk,
/// as in Linux's *jitterentropy*. It needs no permission and works on every
/// Mac. The variation comes from clock jitter, cache, TLB and interrupt
/// timing. Some of that is physical, and some is microarchitectural state that
/// is very hard but not impossible to model. It's credited conservatively
/// (≤ 0.5 bits/byte before the 2× margin) and always pooled with other sources.
public final class TimingJitterSource: EntropySource {
    public static let claimedEntropyPerByte = 0.5
    static let arena = 1 << 20

    public let name = "CPU timing jitter"
    public let isPhysical = true

    private let memory: UnsafeMutableRawPointer
    private var offset = 0

    public init() {
        memory = UnsafeMutableRawPointer.allocate(byteCount: Self.arena, alignment: 64)
        memory.initializeMemory(as: UInt8.self, repeating: 0, count: Self.arena)
    }

    deinit { memory.deallocate() }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        var acc: UInt64 = 0
        for i in 0..<buffer.count {
            let start = mach_absolute_time()
            for _ in 0..<512 {
                offset = (offset &+ 4160) & (Self.arena - 8) & ~7  // stride across lines and pages
                acc = acc &+ memory.load(fromByteOffset: offset, as: UInt64.self) &+ 1
                memory.storeBytes(of: acc, toByteOffset: offset, as: UInt64.self)
            }
            let end = mach_absolute_time()
            buffer[i] = UInt8(truncatingIfNeeded: end &- start)
        }
    }
}
