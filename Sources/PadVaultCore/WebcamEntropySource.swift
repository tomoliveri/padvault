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
/// Toeplitz extractor. **Nothing here is hashed.**
///
/// Caveats (see docs/ENTROPY.md):
/// - The camera's image processor applies temporal noise reduction before
///   macOS sees a frame, which destroys some of the very noise we want.
/// - With the lens covered, black-level clamping can leave almost nothing.
///   The estimate catches this and refuses to run.
/// - Camera firmware has to be trusted, and min-entropy estimation can't see
///   every correlation. Use it as an *additional* XOR input, not on its own.
/// - Frames are never stored. Only difference bytes enter a locked ring
///   buffer, and they are wiped as they are consumed.
public final class WebcamEntropySource: NSObject, EntropySource, AVCaptureVideoDataOutputSampleBufferDelegate,
    @unchecked Sendable
{
    /// Upper bound credited per difference byte before measurement and margin.
    public static let claimedEntropyPerByte = 1.0
    static let capacity = 8 << 20

    public let name = "Webcam sensor noise"
    public let isPhysical = true

    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "padvault.webcam-entropy")
    private let condition = NSCondition()
    private let ring = SecureBuffer(count: WebcamEntropySource.capacity)
    private var head = 0  // guarded by `condition`
    private var count = 0  // guarded by `condition`
    private var previous: SecureBuffer?  // touched only on `queue`
    private let timeout: TimeInterval

    public init(timeout: TimeInterval = 10) throws {
        self.timeout = timeout
        super.init()
        try Self.requestAccess()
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

    /// Blocks the calling (background) thread while macOS asks for camera access.
    static func requestAccess() throws {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            return
        case .notDetermined:
            let done = DispatchSemaphore(value: 0)
            let granted = FlagBox()
            AVCaptureDevice.requestAccess(for: .video) { ok in
                granted.set(ok)
                done.signal()
            }
            done.wait()
            guard granted.value else { throw PadVaultError.entropyFailure("camera access was denied") }
        default:
            throw PadVaultError.entropyFailure(
                "camera access is off. Enable it in System Settings → Privacy & Security → Camera")
        }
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

        guard let prev = previous, prev.count == pixels else {
            let fresh = SecureBuffer(count: pixels)
            for y in 0..<height { (fresh.base + y * width).copyMemory(from: base + y * rowBytes, byteCount: width) }
            previous = fresh
            return
        }

        condition.lock()
        defer { condition.unlock() }
        var free = Self.capacity - count
        let ringBytes = ring.base.assumingMemoryBound(to: UInt8.self)
        let prevBytes = prev.base.assumingMemoryBound(to: UInt8.self)
        var write = (head + count) % Self.capacity
        for y in 0..<height {
            let row = (base + y * rowBytes).assumingMemoryBound(to: UInt8.self)
            let prevRow = prevBytes + y * width
            for x in 0..<width {
                let current = row[x]
                if free > 0 {
                    ringBytes[write] = current &- prevRow[x]
                    write = write + 1 == Self.capacity ? 0 : write + 1
                    free -= 1
                }
                prevRow[x] = current
            }
        }
        count = Self.capacity - free
        condition.broadcast()
    }

    public func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        condition.lock()
        defer { condition.unlock() }
        var done = 0
        while done < buffer.count {
            while count == 0 {
                guard condition.wait(until: Date().addingTimeInterval(timeout)) else {
                    throw PadVaultError.entropyFailure("the camera stopped delivering frames")
                }
            }
            let n = min(count, buffer.count - done, Self.capacity - head)
            (base + done).copyMemory(from: ring.base + head, byteCount: n)
            _ = memset_s(ring.base + head, n, 0, n)
            head = (head + n) % Self.capacity
            count -= n
            done += n
        }
    }
}

final class FlagBox: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    func set(_ v: Bool) { lock.lock(); flag = v; lock.unlock() }
    var value: Bool { lock.lock(); defer { lock.unlock() }; return flag }
}
