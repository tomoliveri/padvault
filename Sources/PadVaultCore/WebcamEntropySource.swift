public import AVFoundation
import CoreMedia
import CoreVideo
import Darwin
public import Foundation

/// Raw image-sensor noise from the default camera: PadVault's default physical source.
///
/// Each sample is the per-pixel *temporal difference* of the luma and chroma
/// planes between consecutive frames, `(P_t − P_{t−1}) mod 256`, emitted in a
/// **scattered order** that spreads every run of samples across the whole frame,
/// so no extractor block can sit entirely in a flat or clipped region. That cancels the
/// static scene and leaves mostly shot, thermal and read noise. These raw
/// samples are biased and correlated, so they go through `RawSourcePipeline`:
/// a min-entropy estimate with a 2× safety margin, health tests, then the
/// Toeplitz extractor, with block sizes that grow as the per-byte entropy
/// shrinks. **Nothing here is hashed.**
///
/// Caveats (see docs/ENTROPY.md):
/// - The camera's image processor applies temporal noise reduction, which
///   leaves little noise per pixel. The extractor compensates by consuming
///   more pixels per output byte.
/// - Camera firmware has to be trusted, and min-entropy estimation can't see
///   every correlation, hence the margin and the other pooled sources.
/// - Frames are never stored. Only difference bytes enter a locked ring
///   buffer, and they are wiped as they are consumed.
public final class WebcamEntropySource: NSObject, EntropySource, AVCaptureVideoDataOutputSampleBufferDelegate,
    @unchecked Sendable
{
    /// Upper bound credited per difference byte before measurement and margin.
    public static let claimedEntropyPerByte = 1.0
    /// Bytes drawn for the start-up entropy estimate: several frames' worth,
    /// cheap at camera data rates.
    public static let estimationBytes = 4 << 20

    public let name = "Webcam sensor noise"
    public let isPhysical = true

    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "padvault.webcam-entropy")
    private let ring = SampleRing(capacity: 32 << 20)
    private let timeout: TimeInterval
    // Touched only on `queue`:
    private var previous: SecureBuffer?
    private var raster: SecureBuffer?
    private var scattered: SecureBuffer?
    private var stride = 1
    public private(set) var droppedDuplicateFrames = 0

    public init(timeout: TimeInterval = 10) throws {
        self.timeout = timeout
        super.init()
        try requestCaptureAccess(.video, device: "camera", settingsPane: "Camera")
        guard let device = AVCaptureDevice.default(for: .video) else {
            throw PadVaultError.entropyFailure("no camera found")
        }
        let input = try AVCaptureDeviceInput(device: device)
        let output = AVCaptureVideoDataOutput()
        output.videoSettings = [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
        ]
        output.alwaysDiscardsLateVideoFrames = true
        output.setSampleBufferDelegate(self, queue: queue)
        session.beginConfiguration()
        guard session.canAddInput(input), session.canAddOutput(output) else {
            session.commitConfiguration()
            throw PadVaultError.entropyFailure("camera cannot deliver uncompressed frames")
        }
        session.addInput(input)
        session.addOutput(output)
        session.commitConfiguration()
        session.startRunning()
    }

    deinit {
        session.stopRunning()
    }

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

    public func captureOutput(
        _ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        guard let pb = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }

        // Both planes: luma (Y) and interleaved chroma (CbCr) carry independent sensor noise.
        var planes: [(base: UnsafeMutableRawPointer, width: Int, height: Int, rowBytes: Int)] = []
        for plane in 0..<CVPixelBufferGetPlaneCount(pb) {
            guard let base = CVPixelBufferGetBaseAddressOfPlane(pb, plane) else { return }
            let bytesPerPixel = plane == 0 ? 1 : 2
            planes.append(
                (
                    base, CVPixelBufferGetWidthOfPlane(pb, plane) * bytesPerPixel,
                    CVPixelBufferGetHeightOfPlane(pb, plane), CVPixelBufferGetBytesPerRowOfPlane(pb, plane)
                ))
        }
        let total = planes.reduce(0) { $0 + $1.width * $1.height }
        guard total > 0 else { return }

        guard let prev = previous, prev.count == total, let diff = raster, let out = scattered else {
            let fresh = SecureBuffer(count: total)
            var offset = 0
            for p in planes {
                for y in 0..<p.height {
                    (fresh.base + offset + y * p.width).copyMemory(from: p.base + y * p.rowBytes, byteCount: p.width)
                }
                offset += p.width * p.height
            }
            previous = fresh
            raster = SecureBuffer(count: total)
            scattered = SecureBuffer(count: total)
            stride = Self.scatterStride(for: total)
            return
        }

        let prevBytes = prev.base.assumingMemoryBound(to: UInt8.self)
        let d = diff.base.assumingMemoryBound(to: UInt8.self)
        var changed = 0
        var offset = 0
        for p in planes {
            for y in 0..<p.height {
                let row = (p.base + y * p.rowBytes).assumingMemoryBound(to: UInt8.self)
                let base = offset + y * p.width
                for x in 0..<p.width {
                    let current = row[x]
                    let delta = current &- prevBytes[base + x]
                    d[base + x] = delta
                    prevBytes[base + x] = current
                    changed &+= delta == 0 ? 0 : 1
                }
            }
            offset += p.width * p.height
        }
        // A repeated frame carries no new noise (and would look like a stuck source).
        guard changed > 0 else {
            droppedDuplicateFrames += 1
            diff.wipe()
            return
        }
        Self.scatter(d, into: out.base.assumingMemoryBound(to: UInt8.self), count: total, step: stride)
        diff.wipe()
        ring.append(out.base, count: total)
        out.wipe()
    }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        try ring.read(into: base, count: buffer.count, timeout: timeout, stalled: "the camera stopped delivering frames")
    }

    public func discardBuffered() { ring.drain() }
}
