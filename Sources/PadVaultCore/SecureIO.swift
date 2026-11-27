import Darwin
public import Foundation

/// A page-locked (best-effort `mlock`) heap buffer that is zeroed with
/// `memset_s` (which the optimiser may not elide) when wiped or freed.
///
/// All key and plaintext chunks pass through these buffers rather than
/// `Data`/`Array`, so PadVault controls exactly when secrets are erased and
/// asks the kernel not to page them to (encrypted, computationally protected) swap.
public final class SecureBuffer {
    public let count: Int
    public let base: UnsafeMutableRawPointer
    private let locked: Bool

    public init(count: Int) {
        self.count = count
        let size = Swift.max(count, 1)
        base = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: 64)
        base.initializeMemory(as: UInt8.self, repeating: 0, count: size)
        locked = mlock(base, size) == 0
    }

    public var isLocked: Bool { locked }

    public var buffer: UnsafeMutableRawBufferPointer { UnsafeMutableRawBufferPointer(start: base, count: count) }

    public func wipe(_ prefix: Int? = nil) {
        let n = Swift.min(prefix ?? count, count)
        if n > 0 { _ = memset_s(base, count, 0, n) }
    }

    deinit {
        wipe()
        if locked { munlock(base, Swift.max(count, 1)) }
        base.deallocate()
    }
}

/// Thin POSIX helpers. `FileHandle` owns every descriptor's lifetime; reads and
/// writes go straight to the descriptor so data lands in `SecureBuffer`s with no
/// intermediate Foundation copies.
public enum RawIO {
    /// Reads until `count` bytes or EOF. Returns bytes read.
    public static func readFully(_ fd: Int32, into p: UnsafeMutableRawPointer, count: Int) throws -> Int {
        var done = 0
        while done < count {
            let r = Darwin.read(fd, p + done, count - done)
            if r > 0 {
                done += r
            } else if r == 0 {
                break
            } else if errno == EINTR || errno == EAGAIN {
                continue
            } else {
                throw PadVaultError.io("read", errno)
            }
        }
        return done
    }

    public static func writeFully(_ fd: Int32, from p: UnsafeRawPointer, count: Int) throws {
        var done = 0
        while done < count {
            let r = Darwin.write(fd, p + done, count - done)
            if r >= 0 {
                done += r
            } else if errno == EINTR || errno == EAGAIN {
                continue
            } else if errno == EPIPE {
                throw PadVaultError.brokenPipe
            } else {
                throw PadVaultError.io("write", errno)
            }
        }
    }

    public static func writeFully(_ fd: Int32, bytes: [UInt8]) throws {
        try bytes.withUnsafeBytes { try writeFully(fd, from: $0.baseAddress!, count: $0.count) }
    }

    public static func pwriteFully(_ fd: Int32, bytes: [UInt8], at offset: off_t) throws {
        try bytes.withUnsafeBytes { raw in
            var done = 0
            while done < raw.count {
                let r = Darwin.pwrite(fd, raw.baseAddress! + done, raw.count - done, offset + off_t(done))
                if r >= 0 { done += r } else if errno == EINTR { continue } else { throw PadVaultError.io("pwrite", errno) }
            }
        }
    }

    /// `F_FULLFSYNC` asks the drive to flush its own cache too (plain `fsync`
    /// on macOS does not). Falls back to `fsync` where unsupported.
    public static func fullSync(_ fd: Int32) {
        if fcntl(fd, F_FULLFSYNC) == -1 { fsync(fd) }
    }

    /// Creates a new file that must not already exist, mode 0600.
    public static func createExclusive(_ url: URL, mode: mode_t = 0o600) throws -> FileHandle {
        let fd = Darwin.open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode)
        guard fd >= 0 else { throw PadVaultError.io("create \(url.lastPathComponent)", errno) }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    public static func openForReading(_ url: URL) throws -> FileHandle {
        let fd = Darwin.open(url.path, O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { throw PadVaultError.io("open \(url.lastPathComponent)", errno) }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    public static func fileSize(_ fd: Int32) throws -> UInt64 {
        var st = stat()
        guard fstat(fd, &st) == 0 else { throw PadVaultError.io("fstat", errno) }
        return UInt64(st.st_size)
    }

    public static func fileSize(_ url: URL) throws -> UInt64 {
        var st = stat()
        guard stat(url.path, &st) == 0 else { throw PadVaultError.io("stat \(url.lastPathComponent)", errno) }
        return UInt64(st.st_size)
    }

    /// XOR `src` into `dst` (8 bytes at a time, then the tail).
    @inline(__always)
    public static func xorInPlace(_ dst: UnsafeMutableRawPointer, _ src: UnsafeRawPointer, count n: Int) {
        var i = 0
        while i + 8 <= n {
            let a = dst.loadUnaligned(fromByteOffset: i, as: UInt64.self)
            let b = src.loadUnaligned(fromByteOffset: i, as: UInt64.self)
            dst.storeBytes(of: a ^ b, toByteOffset: i, as: UInt64.self)
            i += 8
        }
        while i < n {
            let a = dst.load(fromByteOffset: i, as: UInt8.self)
            let b = src.load(fromByteOffset: i, as: UInt8.self)
            dst.storeBytes(of: a ^ b, toByteOffset: i, as: UInt8.self)
            i += 1
        }
    }
}

/// A sequential plaintext stream (a `tar` pipe, or in-memory data in tests).
/// `read` must fill `count` bytes unless the stream ends.
public protocol PlaintextSource: AnyObject {
    func read(into p: UnsafeMutableRawPointer, count: Int) throws -> Int
}

public final class FileDescriptorSource: PlaintextSource {
    let fd: Int32
    public init(fd: Int32) { self.fd = fd }
    public func read(into p: UnsafeMutableRawPointer, count: Int) throws -> Int {
        try RawIO.readFully(fd, into: p, count: count)
    }
}

public final class BytesSource: PlaintextSource {
    private let bytes: [UInt8]
    private var offset = 0
    public init(_ bytes: [UInt8]) { self.bytes = bytes }
    public func read(into p: UnsafeMutableRawPointer, count: Int) throws -> Int {
        let n = Swift.min(count, bytes.count - offset)
        if n > 0 {
            bytes.withUnsafeBytes { p.copyMemory(from: $0.baseAddress! + offset, byteCount: n) }
            offset += n
        }
        return n
    }
}

/// An empty archive: zero bytes. Zero padding is a valid empty tar stream.
public final class EmptySource: PlaintextSource {
    public init() {}
    public func read(into _: UnsafeMutableRawPointer, count _: Int) throws -> Int { 0 }
}
