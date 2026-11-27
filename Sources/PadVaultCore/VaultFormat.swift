public import Foundation

/// `.otp` vault header (128 bytes, little-endian). See docs/FILE_FORMAT.md.
///
///     0   8  magic "PADVAULT"
///     8   2  format version (1)
///    10   2  flags (0)
///    12   4  reserved (0)
///    16  16  key ID
///    32   8  capacity (payload bytes that follow the header)
///    40   8  created-at (unix seconds)
///    48  16  reserved (0)
///    --- bytes 0..<64 are authenticated by the ciphertext tag ---
///    64  32  ciphertext tag (Wegman–Carter over header[0..<64] ‖ ciphertext)
///    96  32  plaintext tag  (Wegman–Carter over the padded plaintext)
public struct VaultHeader: Sendable, Equatable {
    public static let size = 128
    public static let authenticatedPrefixSize = 64
    public static let magic = Array("PADVAULT".utf8)
    public static let version: UInt16 = 1

    public var keyID: KeyID
    public var capacity: UInt64
    public var createdAt: UInt64
    public var ciphertextTag: MACTag
    public var plaintextTag: MACTag

    public init(
        keyID: KeyID, capacity: UInt64, createdAt: UInt64,
        ciphertextTag: MACTag = .zero, plaintextTag: MACTag = .zero
    ) {
        self.keyID = keyID
        self.capacity = capacity
        self.createdAt = createdAt
        self.ciphertextTag = ciphertextTag
        self.plaintextTag = plaintextTag
    }

    public func encoded() -> [UInt8] {
        var b = [UInt8](repeating: 0, count: Self.size)
        b.replaceSubrange(0..<8, with: Self.magic)
        LE.put(Self.version, into: &b, at: 8)
        b.replaceSubrange(16..<32, with: keyID.bytes)
        LE.put(capacity, into: &b, at: 32)
        LE.put(createdAt, into: &b, at: 40)
        ciphertextTag.write(into: &b, at: 64)
        plaintextTag.write(into: &b, at: 96)
        return b
    }

    public var authenticatedPrefix: [UInt8] { Array(encoded()[0..<Self.authenticatedPrefixSize]) }

    public static func decode(_ b: [UInt8]) throws -> VaultHeader {
        guard b.count >= size else { throw PadVaultError.invalidFormat("vault header truncated") }
        guard Array(b[0..<8]) == magic else { throw PadVaultError.invalidFormat("not a PadVault .otp file") }
        let v = LE.get(UInt16.self, from: b, at: 8)
        guard v == version else { throw PadVaultError.invalidFormat("unsupported vault format version \(v)") }
        return VaultHeader(
            keyID: KeyID(bytes: Array(b[16..<32])),
            capacity: LE.get(UInt64.self, from: b, at: 32),
            createdAt: LE.get(UInt64.self, from: b, at: 40),
            ciphertextTag: MACTag(bytes: b, at: 64),
            plaintextTag: MACTag(bytes: b, at: 96)
        )
    }
}

/// `.key` / share header (64 bytes, little-endian).
///
///     0   8  magic "PADVKEY1"
///     8   1  kind: 0 = full key, 1 = Shamir share
///     9   1  threshold K (shares only)
///    10   1  share count N (shares only)
///    11   1  share x-coordinate 1...255 (shares only)
///    12   4  reserved (0)
///    16  16  key ID
///    32   8  pad length (bytes that follow the header)
///    40   8  created-at (unix seconds)
///    48  16  reserved (0)
public struct KeyFileHeader: Sendable, Equatable {
    public enum Kind: UInt8, Sendable, Codable { case full = 0, share = 1 }

    public static let size = 64
    public static let magic = Array("PADVKEY1".utf8)

    public var kind: Kind
    public var threshold: UInt8
    public var shareCount: UInt8
    public var x: UInt8
    public var keyID: KeyID
    public var padLength: UInt64
    public var createdAt: UInt64

    public init(
        kind: Kind, threshold: UInt8 = 0, shareCount: UInt8 = 0, x: UInt8 = 0,
        keyID: KeyID, padLength: UInt64, createdAt: UInt64
    ) {
        self.kind = kind
        self.threshold = threshold
        self.shareCount = shareCount
        self.x = x
        self.keyID = keyID
        self.padLength = padLength
        self.createdAt = createdAt
    }

    public func encoded() -> [UInt8] {
        var b = [UInt8](repeating: 0, count: Self.size)
        b.replaceSubrange(0..<8, with: Self.magic)
        b[8] = kind.rawValue
        b[9] = threshold
        b[10] = shareCount
        b[11] = x
        b.replaceSubrange(16..<32, with: keyID.bytes)
        LE.put(padLength, into: &b, at: 32)
        LE.put(createdAt, into: &b, at: 40)
        return b
    }

    public static func decode(_ b: [UInt8]) throws -> KeyFileHeader {
        guard b.count >= size else { throw PadVaultError.invalidFormat("key header truncated") }
        guard Array(b[0..<8]) == magic else { throw PadVaultError.invalidFormat("not a PadVault key or share file") }
        guard let kind = Kind(rawValue: b[8]) else { throw PadVaultError.invalidFormat("unknown key kind \(b[8])") }
        let h = KeyFileHeader(
            kind: kind, threshold: b[9], shareCount: b[10], x: b[11],
            keyID: KeyID(bytes: Array(b[16..<32])),
            padLength: LE.get(UInt64.self, from: b, at: 32),
            createdAt: LE.get(UInt64.self, from: b, at: 40))
        if kind == .share {
            guard h.x != 0, h.threshold >= 2, h.shareCount >= h.threshold else {
                throw PadVaultError.invalidFormat("malformed Shamir share header")
            }
        }
        return h
    }

    public static func read(from url: URL) throws -> KeyFileHeader {
        let handle = try RawIO.openForReading(url)
        defer { try? handle.close() }
        var b = [UInt8](repeating: 0, count: size)
        let n = try b.withUnsafeMutableBytes { try RawIO.readFully(handle.fileDescriptor, into: $0.baseAddress!, count: size) }
        guard n == size else { throw PadVaultError.invalidFormat("\(url.lastPathComponent): header truncated") }
        let h = try decode(b)
        let actual = try RawIO.fileSize(handle.fileDescriptor)
        guard actual == UInt64(size) + h.padLength else {
            throw PadVaultError.invalidFormat(
                "\(url.lastPathComponent): file is \(actual) bytes, header says \(UInt64(size) + h.padLength)")
        }
        return h
    }
}
