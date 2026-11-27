import Darwin
public import Foundation

/// Append-only local log of every key ID ever used for encryption.
///
/// The ledger is the enforcement point for the one-time rule: `claim` refuses
/// any ID already present, even if the key file was copied, restored from a
/// backup, or its shares re-assembled. It stores only random key IDs and
/// timestamps — never key material or hashes of it.
///
/// Format: JSON Lines at `~/Library/Application Support/PadVault/key-ledger.jsonl`, mode 0600.
public final class KeyLedger: @unchecked Sendable {
    public struct Entry: Codable, Sendable, Equatable {
        public enum Event: String, Codable, Sendable { case consumed, destroyed }
        public var keyID: KeyID
        public var event: Event
        public var date: Date
        public var note: String
    }

    public let url: URL
    private let lock = NSLock()
    private var consumed = Set<KeyID>()
    private var destroyed = Set<KeyID>()
    private var count = 0

    public static var defaultURL: URL { PadVaultPaths.supportDirectory.appendingPathComponent("key-ledger.jsonl") }

    /// Loads the ledger. A malformed ledger is an error (fail closed) rather
    /// than silently treated as empty.
    public init(url: URL = KeyLedger.defaultURL) throws {
        self.url = url
        try PadVaultPaths.ensureDirectory(url.deletingLastPathComponent())
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        let text = try String(contentsOf: url, encoding: .utf8)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        for (n, line) in text.split(separator: "\n", omittingEmptySubsequences: true).enumerated() {
            guard let e = try? decoder.decode(Entry.self, from: Data(line.utf8)) else {
                throw PadVaultError.invalidFormat("key ledger line \(n + 1) is corrupt (\(url.path)); refusing to continue")
            }
            switch e.event {
            case .consumed: consumed.insert(e.keyID)
            case .destroyed: destroyed.insert(e.keyID)
            }
            count += 1
        }
    }

    public func isConsumed(_ id: KeyID) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return consumed.contains(id)
    }

    public func isDestroyed(_ id: KeyID) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return destroyed.contains(id)
    }

    public var entryCount: Int {
        lock.lock(); defer { lock.unlock() }
        return count
    }

    /// Marks `id` as used for encryption. Throws `keyAlreadyUsed` if it ever was.
    public func claim(_ id: KeyID, note: String) throws {
        lock.lock(); defer { lock.unlock() }
        guard !consumed.contains(id) else { throw PadVaultError.keyAlreadyUsed(id) }
        try append(Entry(keyID: id, event: .consumed, date: Date(), note: note))
        consumed.insert(id)
    }

    public func recordDestroyed(_ id: KeyID, note: String) throws {
        lock.lock(); defer { lock.unlock() }
        try append(Entry(keyID: id, event: .destroyed, date: Date(), note: note))
        destroyed.insert(id)
    }

    private func append(_ entry: Entry) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        var data = try encoder.encode(entry)
        data.append(0x0A)
        let fd = Darwin.open(url.path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw PadVaultError.io("open key ledger", errno) }
        defer { close(fd) }
        try data.withUnsafeBytes { try RawIO.writeFully(fd, from: $0.baseAddress!, count: $0.count) }
        RawIO.fullSync(fd)
        count += 1
    }
}
