import Darwin
public import Foundation

/// Streaming One-Time Pad encryption with one-time Wegman–Carter authentication.
///
/// Pad layout (bytes of the key *after* its 64-byte header):
///
///     pad[0  ..< 64]            ciphertext MAC (4 lane keys + 4 masks)
///     pad[64 ..< 128]           plaintext MAC  (4 lane keys + 4 masks)
///     pad[128 ..< 128+capacity] XOR keystream
///
/// The engine never holds more than two `chunkSize` buffers, so multi-gigabyte
/// vaults stream in constant memory. Every encryption first *claims* the key in
/// the `KeyLedger`; a key ID that was ever claimed is refused forever.
public final class OTPEngine {
    public static let chunkSize = 4 * 1024 * 1024
    public static let macPadBytes = 2 * PolyMAC.keyMaterialSize

    public static func requiredPadLength(forCapacity capacity: UInt64) -> UInt64 {
        capacity + UInt64(macPadBytes)
    }

    public static func vaultFileSize(forCapacity capacity: UInt64) -> UInt64 {
        UInt64(VaultHeader.size) + capacity
    }

    public let ledger: KeyLedger
    private let chunkSize: Int

    public init(ledger: KeyLedger, chunkSize: Int = OTPEngine.chunkSize) {
        precondition(chunkSize > 0)
        self.ledger = ledger
        self.chunkSize = chunkSize
    }

    // MARK: - Pure XOR (used by tests and as the reference definition)

    /// `data ⊕ key[0..<data.count]`. Throws if the key is shorter than the data.
    public static func xor(_ data: [UInt8], key: [UInt8]) throws -> [UInt8] {
        guard key.count >= data.count else {
            throw PadVaultError.keyTooSmall(required: UInt64(data.count), available: UInt64(key.count))
        }
        var out = data
        out.withUnsafeMutableBytes { o in
            key.withUnsafeBytes { k in
                if o.count > 0 { RawIO.xorInPlace(o.baseAddress!, k.baseAddress!, count: o.count) }
            }
        }
        return out
    }

    // MARK: - Encrypt

    /// Encrypts `source` (zero-padded to `capacity`) into a new vault file.
    /// The vault must not already exist. On any failure the partial vault is removed.
    @discardableResult
    public func encrypt(
        source: any PlaintextSource, capacity: UInt64, pad: any PadReader,
        to output: URL, createdAt: Date = Date(),
        progress: ProgressHandler? = nil
    ) throws -> VaultHeader {
        let required = Self.requiredPadLength(forCapacity: capacity)
        guard pad.padLength >= required else {
            throw PadVaultError.keyTooSmall(required: required, available: pad.padLength)
        }
        // One-time rule: claim before a single ciphertext byte exists.
        try ledger.claim(pad.keyID, note: "encrypt \(output.lastPathComponent)")

        let handle = try RawIO.createExclusive(output)
        var committed = false
        defer {
            if !committed {
                try? handle.close()
                unlink(output.path)
            }
        }
        let fd = handle.fileDescriptor

        var header = VaultHeader(
            keyID: pad.keyID, capacity: capacity,
            createdAt: UInt64(max(0, createdAt.timeIntervalSince1970)))
        try RawIO.writeFully(fd, bytes: header.encoded())

        var (ctMAC, ptMAC) = try readMACs(pad)
        var prefix = header.authenticatedPrefix
        ctMAC.update(prefix)
        prefix.removeAll()

        let data = SecureBuffer(count: chunkSize)
        let keystream = SecureBuffer(count: chunkSize)
        var remaining = capacity
        var processed: UInt64 = 0
        var sourceDone = false

        while remaining > 0 {
            try Task.checkCancellation()
            let n = Int(min(UInt64(chunkSize), remaining))
            var got = 0
            if !sourceDone {
                got = try source.read(into: data.base, count: n)
                if got < n { sourceDone = true }
            }
            if got < n { memset(data.base + got, 0, n - got) }

            let plain = UnsafeRawBufferPointer(start: data.base, count: n)
            ptMAC.update(plain)
            try pad.read(into: keystream.base, count: n)
            RawIO.xorInPlace(data.base, keystream.base, count: n)
            ctMAC.update(plain)  // now ciphertext, in place
            try RawIO.writeFully(fd, from: data.base, count: n)

            remaining -= UInt64(n)
            processed += UInt64(n)
            progress?(ProgressUpdate(phase: "Encrypting", completed: processed, total: capacity))
        }
        data.wipe()
        keystream.wipe()

        if !sourceDone {
            var probe: UInt8 = 0
            if try source.read(into: &probe, count: 1) > 0 {
                throw PadVaultError.payloadExceedsCapacity(capacity: capacity)
            }
        }

        header.ciphertextTag = ctMAC.finalize()
        header.plaintextTag = ptMAC.finalize()
        try RawIO.pwriteFully(
            fd, bytes: Array(header.encoded()[VaultHeader.authenticatedPrefixSize...]),
            at: off_t(VaultHeader.authenticatedPrefixSize))
        RawIO.fullSync(fd)
        try handle.close()
        committed = true
        return header
    }

    // MARK: - Read / verify / decrypt

    public func readHeader(_ vault: URL) throws -> VaultHeader {
        let handle = try RawIO.openForReading(vault)
        defer { try? handle.close() }
        return try readHeader(handle.fileDescriptor, name: vault.lastPathComponent)
    }

    private func readHeader(_ fd: Int32, name: String) throws -> VaultHeader {
        var b = [UInt8](repeating: 0, count: VaultHeader.size)
        let n = try b.withUnsafeMutableBytes { try RawIO.readFully(fd, into: $0.baseAddress!, count: VaultHeader.size) }
        guard n == VaultHeader.size else { throw PadVaultError.invalidFormat("\(name): header truncated") }
        let header = try VaultHeader.decode(b)
        let size = try RawIO.fileSize(fd)
        guard size == Self.vaultFileSize(forCapacity: header.capacity) else {
            throw PadVaultError.invalidFormat(
                "\(name): \(size) bytes, header declares \(Self.vaultFileSize(forCapacity: header.capacity))")
        }
        return header
    }

    private func check(_ header: VaultHeader, against pad: any PadReader) throws {
        guard pad.keyID == header.keyID else {
            throw PadVaultError.keyMismatch(expected: header.keyID, found: pad.keyID)
        }
        let required = Self.requiredPadLength(forCapacity: header.capacity)
        guard pad.padLength >= required else {
            throw PadVaultError.keyTooSmall(required: required, available: pad.padLength)
        }
    }

    private func readMACs(_ pad: any PadReader) throws -> (PolyMAC, PolyMAC) {
        let keys = SecureBuffer(count: Self.macPadBytes)
        defer { keys.wipe() }
        try pad.read(into: keys.base, count: Self.macPadBytes)
        let ct = PolyMAC(keyMaterial: UnsafeRawBufferPointer(start: keys.base, count: PolyMAC.keyMaterialSize))
        let pt = PolyMAC(
            keyMaterial: UnsafeRawBufferPointer(
                start: keys.base + PolyMAC.keyMaterialSize,
                count: PolyMAC.keyMaterialSize))
        return (ct, pt)
    }

    /// Authenticates the ciphertext **without decrypting anything**. Reads only
    /// the first 64 pad bytes. Run this before any plaintext is produced.
    @discardableResult
    public func verifyCiphertext(
        _ vault: URL, pad: any PadReader,
        progress: ProgressHandler? = nil
    ) throws -> VaultHeader {
        let handle = try RawIO.openForReading(vault)
        defer { try? handle.close() }
        let fd = handle.fileDescriptor
        let header = try readHeader(fd, name: vault.lastPathComponent)
        try check(header, against: pad)
        var (ctMAC, _) = try readMACs(pad)
        ctMAC.update(header.authenticatedPrefix)

        let buf = SecureBuffer(count: chunkSize)
        var remaining = header.capacity
        var done: UInt64 = 0
        while remaining > 0 {
            try Task.checkCancellation()
            let n = Int(min(UInt64(chunkSize), remaining))
            guard try RawIO.readFully(fd, into: buf.base, count: n) == n else {
                throw PadVaultError.invalidFormat("vault truncated")
            }
            ctMAC.update(UnsafeRawBufferPointer(start: buf.base, count: n))
            remaining -= UInt64(n)
            done += UInt64(n)
            progress?(ProgressUpdate(phase: "Authenticating ciphertext", completed: done, total: header.capacity))
        }
        guard ctMAC.finalize() == header.ciphertextTag else {
            throw PadVaultError.authenticationFailed("ciphertext tag mismatch")
        }
        return header
    }

    /// Decrypts the full payload, handing each plaintext chunk to `sink`
    /// (which must not retain the pointer). Verifies both tags at the end and
    /// throws `authenticationFailed` if either mismatches — callers must
    /// discard everything the sink received in that case.
    @discardableResult
    public func decrypt(
        _ vault: URL, pad: any PadReader, progress: ProgressHandler? = nil,
        phase: String = "Decrypting",
        sink: (UnsafeRawBufferPointer) throws -> Void
    ) throws -> VaultHeader {
        let handle = try RawIO.openForReading(vault)
        defer { try? handle.close() }
        let fd = handle.fileDescriptor
        let header = try readHeader(fd, name: vault.lastPathComponent)
        try check(header, against: pad)
        var (ctMAC, ptMAC) = try readMACs(pad)
        ctMAC.update(header.authenticatedPrefix)

        let data = SecureBuffer(count: chunkSize)
        let keystream = SecureBuffer(count: chunkSize)
        defer { data.wipe(); keystream.wipe() }
        var remaining = header.capacity
        var done: UInt64 = 0
        while remaining > 0 {
            try Task.checkCancellation()
            let n = Int(min(UInt64(chunkSize), remaining))
            guard try RawIO.readFully(fd, into: data.base, count: n) == n else {
                throw PadVaultError.invalidFormat("vault truncated")
            }
            let chunk = UnsafeRawBufferPointer(start: data.base, count: n)
            ctMAC.update(chunk)
            try pad.read(into: keystream.base, count: n)
            RawIO.xorInPlace(data.base, keystream.base, count: n)
            ptMAC.update(chunk)
            try sink(chunk)
            remaining -= UInt64(n)
            done += UInt64(n)
            progress?(ProgressUpdate(phase: phase, completed: done, total: header.capacity))
        }
        guard ctMAC.finalize() == header.ciphertextTag else {
            throw PadVaultError.authenticationFailed("ciphertext tag mismatch")
        }
        guard ptMAC.finalize() == header.plaintextTag else {
            throw PadVaultError.authenticationFailed("plaintext tag mismatch — wrong or corrupted key")
        }
        return header
    }
}
