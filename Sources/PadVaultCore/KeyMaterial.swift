import Darwin
public import Foundation

/// A sequential reader of pad bytes (after the key header).
public protocol PadReader: AnyObject {
    var keyID: KeyID { get }
    var padLength: UInt64 { get }
    /// Reads exactly `count` bytes or throws.
    func read(into p: UnsafeMutableRawPointer, count: Int) throws
}

/// Reads a single full `.key` file.
public final class KeyFileReader: PadReader {
    public let header: KeyFileHeader
    private let handle: FileHandle
    private var consumed: UInt64 = 0

    public var keyID: KeyID { header.keyID }
    public var padLength: UInt64 { header.padLength }

    public init(url: URL) throws {
        header = try KeyFileHeader.read(from: url)
        guard header.kind == .full else {
            throw PadVaultError.invalidFormat("\(url.lastPathComponent) is a Shamir share; select K shares instead")
        }
        handle = try RawIO.openForReading(url)
        guard lseek(handle.fileDescriptor, off_t(KeyFileHeader.size), SEEK_SET) >= 0 else {
            throw PadVaultError.io("seek", errno)
        }
    }

    public func read(into p: UnsafeMutableRawPointer, count: Int) throws {
        guard consumed + UInt64(count) <= padLength else {
            throw PadVaultError.keyTooSmall(required: consumed + UInt64(count), available: padLength)
        }
        guard try RawIO.readFully(handle.fileDescriptor, into: p, count: count) == count else {
            throw PadVaultError.invalidFormat("key file truncated")
        }
        consumed += UInt64(count)
    }

    deinit { try? handle.close() }
}

/// Reconstructs the pad on the fly from K Shamir shares. The full key is never
/// materialised anywhere — only one chunk at a time, in a locked buffer.
public final class ShamirCombinerReader: PadReader {
    public let keyID: KeyID
    public let padLength: UInt64
    private let handles: [FileHandle]
    private let combiner: ShamirSecretSharing.Combiner
    private let buffers: [SecureBuffer]
    private var consumed: UInt64 = 0

    public init(urls: [URL]) throws {
        let headers = try urls.map { try KeyFileHeader.read(from: $0) }
        guard let first = headers.first else { throw PadVaultError.shamir("no shares supplied") }
        guard headers.allSatisfy({ $0.kind == .share }) else {
            throw PadVaultError.shamir("a selected file is a full key, not a share")
        }
        guard
            headers.allSatisfy({
                $0.keyID == first.keyID && $0.padLength == first.padLength
                    && $0.threshold == first.threshold && $0.shareCount == first.shareCount
            })
        else {
            throw PadVaultError.shamir("shares belong to different keys")
        }
        // Use the first K distinct x-coordinates.
        var chosen: [(URL, KeyFileHeader)] = []
        var seen = Set<UInt8>()
        for (u, h) in zip(urls, headers) where !seen.contains(h.x) {
            seen.insert(h.x)
            chosen.append((u, h))
            if chosen.count == Int(first.threshold) { break }
        }
        guard chosen.count == Int(first.threshold) else {
            throw PadVaultError.shamir("need \(first.threshold) distinct shares, got \(chosen.count)")
        }
        keyID = first.keyID
        padLength = first.padLength
        combiner = try ShamirSecretSharing.Combiner(xs: chosen.map { $0.1.x })
        handles = try chosen.map { u, _ in
            let h = try RawIO.openForReading(u)
            guard lseek(h.fileDescriptor, off_t(KeyFileHeader.size), SEEK_SET) >= 0 else {
                throw PadVaultError.io("seek", errno)
            }
            return h
        }
        buffers = chosen.map { _ in SecureBuffer(count: OTPEngine.chunkSize) }
    }

    public func read(into p: UnsafeMutableRawPointer, count: Int) throws {
        guard consumed + UInt64(count) <= padLength else {
            throw PadVaultError.keyTooSmall(required: consumed + UInt64(count), available: padLength)
        }
        var done = 0
        while done < count {
            let n = min(OTPEngine.chunkSize, count - done)
            for (h, b) in zip(handles, buffers) {
                guard try RawIO.readFully(h.fileDescriptor, into: b.base, count: n) == n else {
                    throw PadVaultError.invalidFormat("share file truncated")
                }
            }
            combiner.combine(inputs: buffers.map { UnsafeRawPointer($0.base) }, count: n, output: p + done)
            done += n
        }
        buffers.forEach { $0.wipe() }
        consumed += UInt64(count)
    }

    deinit { handles.forEach { try? $0.close() } }
}

/// What the user supplies to open a vault.
public enum KeyMaterial: Codable, Sendable, Equatable {
    case keyFile(URL)
    case shares([URL])

    public var files: [URL] {
        switch self {
        case let .keyFile(u): return [u]
        case let .shares(us): return us
        }
    }

    public func openReader() throws -> any PadReader {
        switch self {
        case let .keyFile(u): return try KeyFileReader(url: u)
        case let .shares(us): return try ShamirCombinerReader(urls: us)
        }
    }

    public func inspect() throws -> KeyMaterialInfo {
        let headers = try files.map { try KeyFileHeader.read(from: $0) }
        guard let h = headers.first else { throw PadVaultError.invalidRequest("No key selected.") }
        switch self {
        case .keyFile:
            guard h.kind == .full else { throw PadVaultError.invalidFormat("that file is a Shamir share") }
            return KeyMaterialInfo(keyID: h.keyID, padLength: h.padLength, threshold: 0, shareCount: 0, xs: [])
        case .shares:
            guard headers.allSatisfy({ $0.kind == .share && $0.keyID == h.keyID }) else {
                throw PadVaultError.shamir("selected shares do not all belong to the same key")
            }
            return KeyMaterialInfo(
                keyID: h.keyID, padLength: h.padLength, threshold: Int(h.threshold),
                shareCount: Int(h.shareCount), xs: headers.map(\.x))
        }
    }
}

public struct KeyMaterialInfo: Codable, Sendable, Equatable {
    public var keyID: KeyID
    public var padLength: UInt64
    /// 0 for a full key file.
    public var threshold: Int
    public var shareCount: Int
    public var xs: [UInt8]

    public var isShares: Bool { threshold > 0 }
    public var hasEnoughShares: Bool { !isShares || Set(xs).count >= threshold }
}

/// Where a freshly generated key goes.
public enum KeyDestination: Codable, Sendable, Equatable {
    case keyFile(URL)
    /// `urls[i]` receives the share with x = i + 1.
    case shares(threshold: Int, urls: [URL])

    public var files: [URL] {
        switch self {
        case let .keyFile(u): return [u]
        case let .shares(_, us): return us
        }
    }

    /// Key material using the first (or last) K shares — create/lock encrypt
    /// with one subset and verify with another, exercising more shares.
    public func material(lastSubset: Bool = false) -> KeyMaterial {
        switch self {
        case let .keyFile(u): return .keyFile(u)
        case let .shares(k, us): return .shares(lastSubset ? Array(us.suffix(k)) : Array(us.prefix(k)))
        }
    }

    public func renamed(_ transform: (URL) -> URL) -> KeyDestination {
        switch self {
        case let .keyFile(u): return .keyFile(transform(u))
        case let .shares(k, us): return .shares(threshold: k, urls: us.map(transform))
        }
    }

    /// Entropy bytes needed: the pad itself plus K−1 coefficient streams.
    public func entropyCost(padLength: UInt64) -> UInt64 {
        switch self {
        case .keyFile: return padLength
        case let .shares(k, _): return padLength * UInt64(k)
        }
    }
}

/// Writes a brand-new key (or N shares) straight from the entropy source.
public enum KeyGenerator {
    /// Returns the new key's ID. On failure every created file is overwritten and removed.
    public static func generate(
        destination: KeyDestination, padLength: UInt64,
        entropy: any EntropySource, createdAt: Date = Date(),
        progress: ProgressHandler? = nil
    ) throws -> KeyID {
        if case let .shares(k, urls) = destination {
            try ShamirSecretSharing.validate(threshold: k, shares: urls.count)
        }
        guard Set(destination.files.map(\.standardizedFileURL.path)).count == destination.files.count else {
            throw PadVaultError.invalidRequest("Each key or share needs its own file path.")
        }

        var idBytes = [UInt8](repeating: 0, count: KeyID.byteCount)
        try idBytes.withUnsafeMutableBytes { try entropy.fill($0) }
        let keyID = KeyID(bytes: idBytes)
        let stamp = UInt64(max(0, createdAt.timeIntervalSince1970))

        var handles: [FileHandle] = []
        var created: [URL] = []
        var success = false
        defer {
            if !success {
                handles.forEach { try? $0.close() }
                for u in created { _ = try? SecureErase.overwriteAndUnlink(u) }
            }
        }

        let headers: [KeyFileHeader]
        let splitter: ShamirSecretSharing.Splitter?
        switch destination {
        case .keyFile:
            headers = [KeyFileHeader(kind: .full, keyID: keyID, padLength: padLength, createdAt: stamp)]
            splitter = nil
        case let .shares(k, urls):
            headers = (1...urls.count).map {
                KeyFileHeader(
                    kind: .share, threshold: UInt8(k), shareCount: UInt8(urls.count), x: UInt8($0),
                    keyID: keyID, padLength: padLength, createdAt: stamp)
            }
            splitter = try ShamirSecretSharing.Splitter(threshold: k, xs: headers.map(\.x))
        }

        for (url, header) in zip(destination.files, headers) {
            let h = try RawIO.createExclusive(url)
            handles.append(h)
            created.append(url)
            try RawIO.writeFully(h.fileDescriptor, bytes: header.encoded())
        }

        let chunk = OTPEngine.chunkSize
        let secret = SecureBuffer(count: chunk)
        let coeffs = (0..<((splitter?.threshold ?? 1) - 1)).map { _ in SecureBuffer(count: chunk) }
        let outs = splitter == nil ? [] : handles.map { _ in SecureBuffer(count: chunk) }
        let total = destination.entropyCost(padLength: padLength)
        var entropyBytes: UInt64 = 0
        var written: UInt64 = 0

        // Entropy can be slow (tens of KB/s from sensors), so draw it in small
        // pieces: progress stays live and Cancel responds within a second or so.
        let phase = "Generating key from \(entropy.name)"
        func draw(into buffer: SecureBuffer, count n: Int) throws {
            var done = 0
            while done < n {
                try Task.checkCancellation()
                let piece = min(64 * 1024, n - done)
                try entropy.fill(UnsafeMutableRawBufferPointer(start: buffer.base + done, count: piece))
                done += piece
                entropyBytes += UInt64(piece)
                progress?(ProgressUpdate(phase: phase, completed: entropyBytes, total: total))
            }
        }
        progress?(ProgressUpdate(phase: phase, completed: 0, total: total))

        while written < padLength {
            try Task.checkCancellation()
            let n = Int(min(UInt64(chunk), padLength - written))
            try draw(into: secret, count: n)
            if let splitter {
                for c in coeffs { try draw(into: c, count: n) }
                splitter.split(
                    secret: secret.base, coefficients: coeffs.map { UnsafeRawPointer($0.base) },
                    count: n, outputs: outs.map(\.base))
                for (h, o) in zip(handles, outs) { try RawIO.writeFully(h.fileDescriptor, from: o.base, count: n) }
            } else {
                try RawIO.writeFully(handles[0].fileDescriptor, from: secret.base, count: n)
            }
            written += UInt64(n)
        }
        secret.wipe()
        coeffs.forEach { $0.wipe() }
        outs.forEach { $0.wipe() }

        // Byte-count verification: entropy delivered and bytes on media both match.
        guard entropyBytes == total else {
            throw PadVaultError.entropyFailure("expected \(total) entropy bytes, received \(entropyBytes)")
        }
        for h in handles {
            RawIO.fullSync(h.fileDescriptor)
            let size = try RawIO.fileSize(h.fileDescriptor)
            guard size == UInt64(KeyFileHeader.size) + padLength else {
                throw PadVaultError.io("key size verification (\(size) bytes on disk)", EIO)
            }
            try h.close()
        }
        handles.removeAll()
        success = true
        return keyID
    }
}
