public import AVFoundation
import CoreMedia
import CoreVideo
import Darwin
public import Foundation

/// Raw image-sensor noise from the default camera: PadVault's default physical source.
///
/// Each sample is the per-pixel *temporal difference* of the luma plane
/// between consecutive frames, `(Y_t − Y_{t−1}) mod 256`. That cancels the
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
    /// Bytes drawn for the start-up entropy estimate (cheap at camera data rates).
    public static let estimationBytes = 1 << 20

    public let name = "Webcam sensor noise"
    public let isPhysical = true

    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "padvault.webcam-entropy")
    private let ring = SampleRing(capacity: 16 << 20)
    private var previous: SecureBuffer?  // touched only on `queue`
    private var differences: SecureBuffer?  // touched only on `queue`
    private let timeout: TimeInterval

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

    public func captureOutput(
        _ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        guard let pb = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }
        guard let base = CVPixelBufferGetBaseAddressOfPlane(pb, 0) else { return }
        let width = CVPixelBufferGetWidthOfPlane(pb, 0)
        let height = CVPixelBufferGetHeightOfPlane(pb, 0)
        let rowBytes = CVPixelBufferGetBytesPerRowOfPlane(pb, 0)
        let pixels = width * height

        guard let prev = previous, prev.count == pixels, let diff = differences else {
            let fresh = SecureBuffer(count: pixels)
            for y in 0..<height { (fresh.base + y * width).copyMemory(from: base + y * rowBytes, byteCount: width) }
            previous = fresh
            differences = SecureBuffer(count: pixels)
            return
        }
        let prevBytes = prev.base.assumingMemoryBound(to: UInt8.self)
        let out = diff.base.assumingMemoryBound(to: UInt8.self)
        for y in 0..<height {
            let row = (base + y * rowBytes).assumingMemoryBound(to: UInt8.self)
            let prevRow = prevBytes + y * width
            let outRow = out + y * width
            for x in 0..<width {
                let current = row[x]
                outRow[x] = current &- prevRow[x]
                prevRow[x] = current
            }
        }
        ring.append(diff.base, count: pixels)
        diff.wipe()
    }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        try ring.read(into: base, count: buffer.count, timeout: timeout, stalled: "the camera stopped delivering frames")
    }

    public func discardBuffered() { ring.drain() }
}
