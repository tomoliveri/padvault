public import Foundation

/// Every failure PadVault can report. All engine paths fail closed: on any
/// error, partially written outputs are removed and nothing is half-committed.
public enum PadVaultError: Error, LocalizedError, Equatable, Sendable {
    case io(String, Int32)
    case brokenPipe
    case keyTooSmall(required: UInt64, available: UInt64)
    case keyAlreadyUsed(KeyID)
    case keyMismatch(expected: KeyID, found: KeyID)
    case invalidFormat(String)
    case authenticationFailed(String)
    case payloadExceedsCapacity(capacity: UInt64)
    case entropyFailure(String)
    case shamir(String)
    case process(String, Int32, String)
    case ramDisk(String)
    case invalidRequest(String)
    case computationalEntropyOnly(String)

    public var errorDescription: String? {
        switch self {
        case let .io(what, code):
            return "\(what) failed: \(String(cString: strerror(code))) (errno \(code))"
        case .brokenPipe:
            return "The archive process closed its input unexpectedly."
        case let .keyTooSmall(required, available):
            return
                "Key is too small: \(available) pad bytes available, \(required) required. A One-Time Pad key must be at least as long as the data it protects."
        case let .keyAlreadyUsed(id):
            return
                "Key \(id.short) has already been used for encryption (recorded in the key ledger). One-Time Pad keys must never be reused."
        case let .keyMismatch(expected, found):
            return "Wrong key: the vault expects key \(expected.short) but the supplied key is \(found.short)."
        case let .invalidFormat(why):
            return "Invalid file: \(why)"
        case let .authenticationFailed(what):
            return
                "Authentication failed (\(what)). The vault or key is corrupted or has been tampered with. Nothing was extracted."
        case let .payloadExceedsCapacity(capacity):
            return
                "Contents exceed the vault capacity of \(ByteCountFormatter.string(fromByteCount: Int64(capacity), countStyle: .binary))."
        case let .entropyFailure(why):
            return "Entropy source failure: \(why)"
        case let .shamir(why):
            return "Shamir secret sharing: \(why)"
        case let .process(cmd, status, stderr):
            let tail = stderr.split(separator: "\n").suffix(4).joined(separator: "\n")
            return "\(cmd) exited with status \(status). \(tail)"
        case let .ramDisk(why):
            return "RAM disk: \(why)"
        case let .invalidRequest(why):
            return why
        case let .computationalEntropyOnly(sources):
            return
                "No physical entropy source is available (using: \(sources)). Keys would be only computationally secure, which is the very assumption PadVault exists to avoid. Connect a hardware TRNG, or explicitly allow computational-only keys."
        }
    }
}

/// A random 128-bit identifier stored in key, share and vault headers.
///
/// It is drawn from the entropy source *independently* of the pad, so it
/// reveals nothing about key material. We deliberately do not identify keys by
/// a hash of their contents: under the threat model (P = NP / broken one-way
/// functions) a hash is a 256-bit leak of the pad.
public struct KeyID: Hashable, Sendable, Codable, CustomStringConvertible {
    public static let byteCount = 16
    public let bytes: [UInt8]

    public init(bytes: [UInt8]) {
        precondition(bytes.count == Self.byteCount, "KeyID must be 16 bytes")
        self.bytes = bytes
    }

    public init?(hex: String) {
        guard hex.count == Self.byteCount * 2 else { return nil }
        var out: [UInt8] = []
        var idx = hex.startIndex
        for _ in 0..<Self.byteCount {
            let next = hex.index(idx, offsetBy: 2)
            guard let b = UInt8(hex[idx..<next], radix: 16) else { return nil }
            out.append(b)
            idx = next
        }
        self.bytes = out
    }

    public var hex: String { bytes.map { String(format: "%02x", $0) }.joined() }
    public var short: String { String(hex.prefix(8)) }
    public var description: String { hex }

    public init(from decoder: any Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let id = KeyID(hex: s) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "bad KeyID"))
        }
        self = id
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(hex)
    }
}

/// Progress reported by long-running operations.
public struct ProgressUpdate: Sendable, Equatable {
    public var phase: String
    public var completed: UInt64
    /// 0 when the total is unknown (e.g. measuring an archive).
    public var total: UInt64

    public init(phase: String, completed: UInt64, total: UInt64) {
        self.phase = phase
        self.completed = completed
        self.total = total
    }

    public var fraction: Double? { total > 0 ? min(1, Double(completed) / Double(total)) : nil }
}

public typealias ProgressHandler = @Sendable (ProgressUpdate) -> Void

enum LE {
    static func put<T: FixedWidthInteger>(_ value: T, into bytes: inout [UInt8], at offset: Int) {
        var v = value.littleEndian
        withUnsafeBytes(of: &v) { raw in
            for i in 0..<MemoryLayout<T>.size { bytes[offset + i] = raw[i] }
        }
    }

    static func get<T: FixedWidthInteger>(_: T.Type, from bytes: [UInt8], at offset: Int) -> T {
        var v: T = 0
        withUnsafeMutableBytes(of: &v) { raw in
            for i in 0..<MemoryLayout<T>.size { raw[i] = bytes[offset + i] }
        }
        return T(littleEndian: v)
    }
}

/// Where PadVault keeps its (non-secret) local state: the key ledger and the
/// active-session record. Neither file ever contains key material or plaintext.
public enum PadVaultPaths {
    public static var supportDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("PadVault", isDirectory: true)
    }

    static func ensureDirectory(_ url: URL) throws {
        try FileManager.default.createDirectory(
            at: url, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
    }
}
