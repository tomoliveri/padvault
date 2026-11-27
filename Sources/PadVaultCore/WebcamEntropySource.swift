public import AVFoundation
import CoreMedia
import CoreVideo
import Darwin
public import Foundation

/// Raw image-sensor noise from one camera (built-in, USB, or an iPhone via
/// Continuity Camera). Each camera is an independent source in the pool.
///
/// Per frame, for every sample of the luma and chroma planes:
///
///     d = (P_t − P_{t−1}) mod 2^bits        temporal difference (8- or 10-bit)
///     d' = d − mode(d over the plane)       removes global exposure / white-balance shifts
///     emit low byte of d', in scattered order across the whole frame
///
/// Reliability measures, so the camera keeps passing its health tests:
/// - **Warm-up:** the first 1.5 s of frames (auto-exposure converging) are ignored.
/// - **Locking:** exposure, white balance and focus are locked after warm-up where supported.
/// - **Shift removal:** subtracting each plane's most common difference strips
///   brightness changes that would otherwise make most samples identical.
/// - **Duplicate frames** (no change at all) are dropped.
/// - **Scattered order** spreads every run of samples across the frame, so no
///   extractor block can sit inside a flat or clipped region.
/// - **Best format:** highest resolution (up to 1080p) at the highest frame
///   rate, and 10-bit samples when the camera offers them.
///
/// Frames are never stored. Only difference bytes enter a locked ring buffer,
/// and they are wiped as they are consumed. **Nothing here is hashed.**
public final class WebcamEntropySource: NSObject, EntropySource, AVCaptureVideoDataOutputSampleBufferDelegate,
    @unchecked Sendable
{
    /// Upper bound credited per difference byte before measurement and margin.
    public static let claimedEntropyPerByte = 1.0
    /// Bytes drawn for the start-up entropy estimate (several frames).
    public static let estimationBytes = 4 << 20
    static let warmUp: TimeInterval = 1.5
    static let maxPixels = 1920 * 1080

    public let name: String
    public let isPhysical = true
    public private(set) var formatDescription = ""

    private let device: AVCaptureDevice
    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "padvault.camera-entropy")
    private let ring = SampleRing(capacity: 32 << 20)
    private let timeout: TimeInterval
    // Touched only on `queue`:
    private var previous: SecureBuffer?  // UInt16 per sample
    private var wide: SecureBuffer?  // UInt16 per sample (difference)
    private var narrow: SecureBuffer?  // UInt8 per sample
    private var scattered: SecureBuffer?
    private var stride = 1
    private var firstFrame: Date?
    private var locked = false
    public private(set) var droppedDuplicateFrames = 0

    /// All cameras PadVault can sample, each a physically separate sensor.
    /// Desk View is excluded: it is derived from the same iPhone camera.
    public static func availableCameras() -> [AVCaptureDevice] {
        let session = AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInWideAngleCamera, .external, .continuityCamera], mediaType: .video,
            position: .unspecified)
        var seen = Set<String>()
        return session.devices.filter { seen.insert($0.uniqueID).inserted }
    }

    public convenience init(timeout: TimeInterval = 10) throws {
        try requestCaptureAccess(.video, device: "camera", settingsPane: "Camera")
        guard let device = Self.availableCameras().first ?? AVCaptureDevice.default(for: .video) else {
            throw PadVaultError.entropyFailure("no camera found")
        }
        try self.init(device: device, timeout: timeout)
    }

    public init(device: AVCaptureDevice, timeout: TimeInterval = 10) throws {
        self.device = device
        self.timeout = timeout
        name = "Camera (\(device.localizedName))"
        super.init()
        try requestCaptureAccess(.video, device: "camera", settingsPane: "Camera")
        let input = try AVCaptureDeviceInput(device: device)
        let output = AVCaptureVideoDataOutput()
        let tenBit = kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
        let pixelFormat =
            output.availableVideoPixelFormatTypes.contains(tenBit) ? tenBit : kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
        output.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: pixelFormat]
        output.alwaysDiscardsLateVideoFrames = true
        output.setSampleBufferDelegate(self, queue: queue)
        session.beginConfiguration()
        guard session.canAddInput(input), session.canAddOutput(output) else {
            session.commitConfiguration()
            throw PadVaultError.entropyFailure("\(device.localizedName) cannot deliver uncompressed frames")
        }
        session.addInput(input)
        session.addOutput(output)
        formatDescription = Self.selectBestFormat(device) + (pixelFormat == tenBit ? ", 10-bit" : ", 8-bit")
        session.commitConfiguration()
        session.startRunning()
    }

    deinit {
        session.stopRunning()
    }

    /// Highest resolution (≤ 1080p) at its highest frame rate (≥ 15 fps).
    static func selectBestFormat(_ device: AVCaptureDevice) -> String {
        var best: (format: AVCaptureDevice.Format, pixels: Int, range: AVFrameRateRange)?
        for format in device.formats {
            let d = CMVideoFormatDescriptionGetDimensions(format.formatDescription)
            let pixels = Int(d.width) * Int(d.height)
            guard pixels <= maxPixels,
                let range = format.videoSupportedFrameRateRanges.max(by: { $0.maxFrameRate < $1.maxFrameRate }),
                range.maxFrameRate >= 15
            else { continue }
            if let b = best, (b.pixels, b.range.maxFrameRate) >= (pixels, range.maxFrameRate) { continue }
            best = (format, pixels, range)
        }
        guard let best, (try? device.lockForConfiguration()) != nil else { return "default format" }
        device.activeFormat = best.format
        device.activeVideoMinFrameDuration = best.range.minFrameDuration
        device.unlockForConfiguration()
        let d = CMVideoFormatDescriptionGetDimensions(best.format.formatDescription)
        return "\(d.width)×\(d.height) @ \(Int(best.range.maxFrameRate)) fps"
    }

    /// Freeze auto-exposure, white balance and focus once they have converged.
    private func lockAdjustments() {
        guard (try? device.lockForConfiguration()) != nil else { return }
        if device.isExposureModeSupported(.locked) { device.exposureMode = .locked }
        if device.isWhiteBalanceModeSupported(.locked) { device.whiteBalanceMode = .locked }
        if device.isFocusModeSupported(.locked) { device.focusMode = .locked }
        device.unlockForConfiguration()
    }

    // MARK: - Pure helpers (unit-tested)

    /// A step coprime to `n` near n/φ, so i·step mod n visits every index once
    /// and consecutive samples land far apart in the frame.
    static func scatterStride(for n: Int) -> Int {
        guard n > 2 else { return 1 }
        func gcd(_ a: Int, _ b: Int) -> Int { b == 0 ? a : gcd(b, a % b) }
        var step = Int(Double(n) * 0.6180339887)
        while gcd(step, n) != 1 { step += 1 }
        return step
    }

    /// Visits `source[0..<n]` in scattered order: out[k] = source[(k·step) mod n].
    static func scatter(_ source: UnsafePointer<UInt8>, into out: UnsafeMutablePointer<UInt8>, count n: Int, step: Int) {
        var index = 0
        for k in 0..<n {
            out[k] = source[index]
            index += step
            if index >= n { index -= n }
        }
    }

    /// Subtracts the most common difference (a global exposure / white-balance
    /// shift) from `d[0..<n]` (values in 0..<2^bits) and writes low bytes to `out`.
    static func removeGlobalShift(
        _ d: UnsafePointer<UInt16>, count n: Int, bits: Int, into out: UnsafeMutablePointer<UInt8>
    ) {
        let size = 1 << bits
        let mask = UInt16(size - 1)
        var histogram = [Int](repeating: 0, count: size)
        for i in 0..<n { histogram[Int(d[i])] += 1 }
        let mode = UInt16(histogram.indices.max { histogram[$0] < histogram[$1] } ?? 0)
        for i in 0..<n { out[i] = UInt8(truncatingIfNeeded: (d[i] &- mode) & mask) }
    }

    // MARK: - Capture

    public func captureOutput(
        _ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        guard let pb = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }

        let format = CVPixelBufferGetPixelFormatType(pb)
        let isTenBit =
            format == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
            || format == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
        let bits = isTenBit ? 10 : 8

        // Planes as (base, samples per row, rows, bytes per row). Chroma is interleaved CbCr.
        var planes: [(base: UnsafeMutableRawPointer, samples: Int, rows: Int, rowBytes: Int)] = []
        for plane in 0..<CVPixelBufferGetPlaneCount(pb) {
            guard let base = CVPixelBufferGetBaseAddressOfPlane(pb, plane) else { return }
            planes.append(
                (
                    base, CVPixelBufferGetWidthOfPlane(pb, plane) * (plane == 0 ? 1 : 2),
                    CVPixelBufferGetHeightOfPlane(pb, plane), CVPixelBufferGetBytesPerRowOfPlane(pb, plane)
                ))
        }
        let total = planes.reduce(0) { $0 + $1.samples * $1.rows }
        guard total > 0 else { return }

        @inline(__always) func sample(_ row: UnsafeMutableRawPointer, _ x: Int) -> UInt16 {
            isTenBit
                ? row.load(fromByteOffset: x * 2, as: UInt16.self) >> 6
                : UInt16(row.load(fromByteOffset: x, as: UInt8.self))
        }

        let now = Date()
        guard let prev = previous, prev.count == total * 2, let diff = wide, let low = narrow, let out = scattered
        else {
            let fresh = SecureBuffer(count: total * 2)
            let p = fresh.base.assumingMemoryBound(to: UInt16.self)
            var offset = 0
            for plane in planes {
                for y in 0..<plane.rows {
                    let row = plane.base + y * plane.rowBytes
                    for x in 0..<plane.samples { p[offset + y * plane.samples + x] = sample(row, x) }
                }
                offset += plane.samples * plane.rows
            }
            previous = fresh
            wide = SecureBuffer(count: total * 2)
            narrow = SecureBuffer(count: total)
            scattered = SecureBuffer(count: total)
            stride = Self.scatterStride(for: total)
            firstFrame = firstFrame ?? now
            return
        }

        let p = prev.base.assumingMemoryBound(to: UInt16.self)
        let d = diff.base.assumingMemoryBound(to: UInt16.self)
        let mask = UInt16((1 << bits) - 1)
        var changed = 0
        var offset = 0
        for plane in planes {
            for y in 0..<plane.rows {
                let row = plane.base + y * plane.rowBytes
                let base = offset + y * plane.samples
                for x in 0..<plane.samples {
                    let current = sample(row, x)
                    let delta = (current &- p[base + x]) & mask
                    d[base + x] = delta
                    p[base + x] = current
                    changed &+= delta == 0 ? 0 : 1
                }
            }
            offset += plane.samples * plane.rows
        }

        // Warm-up: let auto-exposure settle, then freeze it.
        if let start = firstFrame, now.timeIntervalSince(start) < Self.warmUp {
            diff.wipe()
            return
        }
        if !locked {
            locked = true
            lockAdjustments()
        }
        // A repeated frame carries no new noise (and would look like a stuck source).
        guard changed > 0 else {
            droppedDuplicateFrames += 1
            diff.wipe()
            return
        }
        // Remove each plane's global shift, then emit in scattered order.
        let l = low.base.assumingMemoryBound(to: UInt8.self)
        offset = 0
        for plane in planes {
            let n = plane.samples * plane.rows
            Self.removeGlobalShift(d + offset, count: n, bits: bits, into: l + offset)
            offset += n
        }
        diff.wipe()
        Self.scatter(l, into: out.base.assumingMemoryBound(to: UInt8.self), count: total, step: stride)
        low.wipe()
        ring.append(out.base, count: total)
        out.wipe()
    }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        try ring.read(
            into: base, count: buffer.count, timeout: timeout,
            stalled: "\(device.localizedName) stopped delivering frames")
    }

    public func discardBuffered() { ring.drain() }
}
