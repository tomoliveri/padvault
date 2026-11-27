import Darwin
public import Foundation

/// An unlocked vault: plaintext lives only on `disk` (RAM).
public struct Session: Codable, Sendable, Equatable {
    public var vaultURL: URL
    public var key: KeyMaterial
    public var keyInfo: KeyMaterialInfo
    public var capacity: UInt64
    public var disk: RAMDisk
    public var unlockedAt: Date
    public var hardeningNotes: [String]
}

public struct CreateVaultRequest: Sendable {
    public enum Contents: Sendable, Equatable {
        case folder(URL)
        case empty
    }

    public var contents: Contents
    /// nil = automatic (payload + 25%, at least +16 MiB).
    public var capacity: UInt64?
    public var vaultURL: URL
    public var keyDestination: KeyDestination
    public var entropy: EntropyConfiguration

    public init(
        contents: Contents, capacity: UInt64?, vaultURL: URL,
        keyDestination: KeyDestination, entropy: EntropyConfiguration
    ) {
        self.contents = contents
        self.capacity = capacity
        self.vaultURL = vaultURL
        self.keyDestination = keyDestination
        self.entropy = entropy
    }
}

public struct CreateVaultResult: Sendable {
    public var keyID: KeyID
    public var capacity: UInt64
    public var payloadBytes: UInt64
    public var keyFiles: [URL]
    public var notes: [String]
}

public struct UnlockRequest: Sendable {
    public var vaultURL: URL
    public var key: KeyMaterial
    /// Free space on the RAM disk beyond the vault's capacity, for editing.
    public var workspaceBytes: UInt64

    public init(vaultURL: URL, key: KeyMaterial, workspaceBytes: UInt64) {
        self.vaultURL = vaultURL
        self.key = key
        self.workspaceBytes = workspaceBytes
    }
}

public struct LockRequest: Sendable {
    public var session: Session
    public var destination: KeyDestination
    public var entropy: EntropyConfiguration

    public init(
        session: Session, destination: KeyDestination, entropy: EntropyConfiguration
    ) {
        self.session = session
        self.destination = destination
        self.entropy = entropy
    }
}

public struct LockResult: Sendable {
    public var newKeyID: KeyID
    public var capacity: UInt64
    public var destroyedKeyFiles: [URL]
    public var newKeyFiles: [URL]
    public var notes: [String]
}

/// Orchestrates the strict lifecycle:
///
///     create:  tar → fresh key → XOR → .otp → verify
///     unlock:  authenticate ciphertext → RAM disk → XOR → untar (RAM only)
///     lock:    tar RAM disk → NEW key → NEW .otp → verify → swap in →
///              overwrite+unlink OLD key → scrub + eject RAM disk
///     burn:    scrub + eject RAM disk (old vault + key remain valid, unchanged)
public final class VaultService: @unchecked Sendable {
    public static let tempSuffix = ".padvault-new"
    static let MiB: UInt64 = 1 << 20

    public let ledger: KeyLedger
    public let sessionURL: URL

    public init(supportDirectory: URL = PadVaultPaths.supportDirectory) throws {
        try PadVaultPaths.ensureDirectory(supportDirectory)
        ledger = try KeyLedger(url: supportDirectory.appendingPathComponent("key-ledger.jsonl"))
        sessionURL = supportDirectory.appendingPathComponent("session.json")
        signal(SIGPIPE, SIG_IGN)
    }

    public static func autoCapacity(forPayload payload: UInt64) -> UInt64 {
        roundUpMiB(payload + max(payload / 4, 16 * MiB))
    }

    static func roundUpMiB(_ v: UInt64) -> UInt64 { (v + MiB - 1) / MiB * MiB }

    /// RAM disk size: capacity + 12.5% filesystem overhead + workspace + 64 MiB APFS floor.
    public static func ramDiskSize(capacity: UInt64, workspace: UInt64) -> UInt64 {
        roundUpMiB(capacity + capacity / 8 + workspace + 64 * MiB)
    }

    // MARK: - Create

    public func createVault(_ req: CreateVaultRequest, progress: @escaping ProgressHandler) throws -> CreateVaultResult {
        let entropyConfig = try checkedEntropy(req.entropy)
        let fm = FileManager.default
        guard !fm.fileExists(atPath: req.vaultURL.path) else {
            throw PadVaultError.invalidRequest("\(req.vaultURL.lastPathComponent) already exists.")
        }
        for f in req.keyDestination.files where fm.fileExists(atPath: f.path) {
            throw PadVaultError.invalidRequest("\(f.lastPathComponent) already exists. PadVault never overwrites keys.")
        }

        let payload: UInt64
        switch req.contents {
        case let .folder(dir): payload = try Tar.measureArchiveSize(directory: dir, progress: progress)
        case .empty: payload = 0
        }
        let capacity = req.capacity ?? Self.autoCapacity(forPayload: payload)
        guard payload <= capacity else { throw PadVaultError.payloadExceedsCapacity(capacity: capacity) }
        let padLength = OTPEngine.requiredPadLength(forCapacity: capacity)
        try checkFreeSpace(req.vaultURL, OTPEngine.vaultFileSize(forCapacity: capacity))
        for f in req.keyDestination.files { try checkFreeSpace(f, UInt64(KeyFileHeader.size) + padLength) }

        var notes = notesFor(entropy: entropyConfig, vault: req.vaultURL, keys: req.keyDestination.files)
        progress(
            ProgressUpdate(
                phase:
                    "Measuring entropy sources (\(entropyConfig.title)). This takes a few seconds and may ask for camera or microphone access.",
                completed: 0, total: 0))
        let entropy = try entropyConfig.makeSource(allowComputational: allowComputationalEntropyForTesting)
        notes += entropy.skipped
        let engine = OTPEngine(ledger: ledger)
        var keyCreated = false
        do {
            let keyID = try KeyGenerator.generate(
                destination: req.keyDestination, padLength: padLength,
                entropy: entropy, progress: progress)
            keyCreated = true
            notes += entropy.runtimeNotes
            let pad = try req.keyDestination.material().openReader()
            switch req.contents {
            case let .folder(dir):
                let tar = try Tar.startCreate(directory: dir)
                do {
                    try engine.encrypt(
                        source: FileDescriptorSource(fd: tar.fd), capacity: capacity, pad: pad,
                        to: req.vaultURL, progress: progress)
                    try tar.finish()
                } catch {
                    tar.abort()
                    throw error
                }
            case .empty:
                try engine.encrypt(source: EmptySource(), capacity: capacity, pad: pad, to: req.vaultURL, progress: progress)
            }
            try verify(req.vaultURL, key: req.keyDestination.material(lastSubset: true), engine: engine, progress: progress)
            notes.append("Verified: the vault decrypts and authenticates with the new key.")
            return CreateVaultResult(
                keyID: keyID, capacity: capacity, payloadBytes: payload,
                keyFiles: req.keyDestination.files, notes: notes)
        } catch {
            unlink(req.vaultURL.path)
            if keyCreated {
                for f in req.keyDestination.files { _ = try? SecureErase.overwriteAndUnlink(f) }
            }
            throw error
        }
    }

    /// Full decrypt pass to nowhere: proves both media are readable and both tags verify.
    private func verify(_ vault: URL, key: KeyMaterial, engine: OTPEngine, progress: @escaping ProgressHandler) throws {
        try engine.decrypt(vault, pad: try key.openReader(), progress: progress, phase: "Verifying") { _ in }
    }

    // MARK: - Unlock

    public func unlock(_ req: UnlockRequest, progress: @escaping ProgressHandler) throws -> Session {
        let engine = OTPEngine(ledger: ledger)
        let header = try engine.readHeader(req.vaultURL)
        let info = try req.key.inspect()
        guard info.keyID == header.keyID else { throw PadVaultError.keyMismatch(expected: header.keyID, found: info.keyID) }
        guard info.hasEnoughShares else {
            throw PadVaultError.shamir("\(info.threshold) shares are required, \(Set(info.xs).count) supplied")
        }
        let required = OTPEngine.requiredPadLength(forCapacity: header.capacity)
        guard info.padLength >= required else { throw PadVaultError.keyTooSmall(required: required, available: info.padLength) }

        // Authenticate before a single plaintext byte exists.
        try engine.verifyCiphertext(req.vaultURL, pad: try req.key.openReader(), progress: progress)

        progress(ProgressUpdate(phase: "Creating RAM disk", completed: 0, total: 0))
        let size = Self.ramDiskSize(capacity: header.capacity, workspace: req.workspaceBytes)
        let (disk, notes) = try RAMDiskManager.create(sizeBytes: size, volumeName: Self.volumeName())
        do {
            let tar = try Tar.startExtract(into: URL(fileURLWithPath: disk.mountPoint))
            do {
                var forwarding = true
                try engine.decrypt(req.vaultURL, pad: try req.key.openReader(), progress: progress) { chunk in
                    guard forwarding else { return }
                    do {
                        try RawIO.writeFully(tar.fd, from: chunk.baseAddress!, count: chunk.count)
                    } catch PadVaultError.brokenPipe {
                        // tar stops reading after the end-of-archive marker; the
                        // rest is zero padding, still decrypted for the tag check.
                        forwarding = false
                    }
                }
                try tar.finish()
            } catch {
                tar.abort()
                throw error
            }
            let session = Session(
                vaultURL: req.vaultURL, key: req.key, keyInfo: info, capacity: header.capacity,
                disk: disk, unlockedAt: Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down)),
                hardeningNotes: notes)
            try saveSession(session)
            return session
        } catch {
            _ = try? RAMDiskManager.destroy(disk, scrub: true)
            throw error
        }
    }

    // MARK: - Lock & Re-key

    public func lock(_ req: LockRequest, progress: @escaping ProgressHandler) throws -> LockResult {
        let entropyConfig = try checkedEntropy(req.entropy)
        let s = req.session
        let mount = URL(fileURLWithPath: s.disk.mountPoint)
        guard RAMDiskManager.isAttached(s.disk) else {
            throw PadVaultError.ramDisk("the session's RAM disk is no longer mounted — its contents are gone")
        }
        let fm = FileManager.default
        // Old key material to destroy: what the user supplied, plus any other
        // share of the same (retiring) key that sits at a destination path.
        var retiring = s.key.files
        for f in req.destination.files where fm.fileExists(atPath: f.path) {
            let p = f.standardizedFileURL.path
            if retiring.contains(where: { $0.standardizedFileURL.path == p }) { continue }
            guard let h = try? KeyFileHeader.read(from: f), h.keyID == s.keyInfo.keyID else {
                throw PadVaultError.invalidRequest(
                    "\(f.lastPathComponent) already exists and is not part of the key being retired.")
            }
            retiring.append(f)
        }

        let payload = try Tar.measureArchiveSize(directory: mount, progress: progress)
        // Keep the old capacity when contents still fit (hides shrinkage); grow otherwise.
        let capacity = payload + Self.MiB <= s.capacity ? s.capacity : Self.autoCapacity(forPayload: payload)
        let padLength = OTPEngine.requiredPadLength(forCapacity: capacity)

        let tempVault = s.vaultURL.deletingLastPathComponent()
            .appendingPathComponent("." + s.vaultURL.lastPathComponent + Self.tempSuffix)
        let tempKeys = req.destination.renamed {
            $0.deletingLastPathComponent()
                .appendingPathComponent("." + $0.lastPathComponent + Self.tempSuffix)
        }
        for t in [tempVault] + tempKeys.files where fm.fileExists(atPath: t.path) {
            // Leftover from an interrupted lock: never contains plaintext, safe to wipe.
            try SecureErase.overwriteAndUnlink(t)
        }
        try checkFreeSpace(tempVault, OTPEngine.vaultFileSize(forCapacity: capacity))
        for f in tempKeys.files { try checkFreeSpace(f, UInt64(KeyFileHeader.size) + padLength) }

        var notes = notesFor(entropy: entropyConfig, vault: s.vaultURL, keys: req.destination.files)
        let engine = OTPEngine(ledger: ledger)
        progress(
            ProgressUpdate(
                phase:
                    "Measuring entropy sources (\(entropyConfig.title)). This takes a few seconds and may ask for camera or microphone access.",
                completed: 0, total: 0))
        let entropy = try entropyConfig.makeSource(allowComputational: allowComputationalEntropyForTesting)
        notes += entropy.skipped
        let newKeyID: KeyID
        do {
            newKeyID = try KeyGenerator.generate(
                destination: tempKeys, padLength: padLength,
                entropy: entropy, progress: progress)
            notes += entropy.runtimeNotes
            let tar = try Tar.startCreate(directory: mount)
            do {
                try engine.encrypt(
                    source: FileDescriptorSource(fd: tar.fd), capacity: capacity,
                    pad: try tempKeys.material().openReader(), to: tempVault, progress: progress)
                try tar.finish()
            } catch {
                tar.abort()
                throw error
            }
            try verify(tempVault, key: tempKeys.material(lastSubset: true), engine: engine, progress: progress)
        } catch {
            unlink(tempVault.path)
            for f in tempKeys.files where fm.fileExists(atPath: f.path) { _ = try? SecureErase.overwriteAndUnlink(f) }
            throw error
        }

        // ---- Commit point. New vault + key are verified on their media. ----
        progress(ProgressUpdate(phase: "Replacing vault", completed: 0, total: 0))
        guard rename(tempVault.path, s.vaultURL.path) == 0 else {
            throw PadVaultError.io(
                "replace \(s.vaultURL.lastPathComponent) (new key and vault left as \(Self.tempSuffix) files)", errno)
        }

        progress(ProgressUpdate(phase: "Destroying old key", completed: 0, total: 0))
        var destroyed: [URL] = []
        for f in retiring {
            if let warning = MediaInspector.inspect(f)?.erasureWarning, !notes.contains(warning) { notes.append(warning) }
            do {
                try SecureErase.overwriteAndUnlink(f)
                destroyed.append(f)
            } catch {
                notes.append("Could not erase old key \(f.path): \(error.localizedDescription). Destroy it manually.")
            }
        }
        try? ledger.recordDestroyed(s.keyInfo.keyID, note: "re-keyed \(s.vaultURL.lastPathComponent)")
        if s.keyInfo.isShares, s.keyInfo.shareCount > retiring.count {
            notes.append(
                "Only \(retiring.count) of \(s.keyInfo.shareCount) old shares were available to erase. Destroy the remaining old shares (key \(s.keyInfo.keyID.short)) wherever they are stored."
            )
        }

        for (temp, final) in zip(tempKeys.files, req.destination.files) {
            guard rename(temp.path, final.path) == 0 else {
                notes.append("New key left at \(temp.path) — rename it to \(final.lastPathComponent).")
                continue
            }
        }

        progress(ProgressUpdate(phase: "Scrubbing RAM disk", completed: 0, total: 0))
        notes += (try? RAMDiskManager.destroy(s.disk, scrub: true)) ?? ["Eject failed — eject \(s.disk.volumeName) manually."]
        clearSession()
        return LockResult(
            newKeyID: newKeyID, capacity: capacity, destroyedKeyFiles: destroyed,
            newKeyFiles: req.destination.files, notes: notes)
    }

    // MARK: - Burn

    /// Discards all changes. The vault and its key are untouched and remain a valid pair.
    @discardableResult
    public func burn(_ s: Session) throws -> [String] {
        let notes = try RAMDiskManager.destroy(s.disk, scrub: true)
        clearSession()
        return notes
    }

    // MARK: - Session persistence (paths only — no secrets)

    public func restoreSession() -> Session? {
        guard let data = try? Data(contentsOf: sessionURL) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let s = try? decoder.decode(Session.self, from: data), RAMDiskManager.isAttached(s.disk) else {
            clearSession()
            return nil
        }
        return s
    }

    func saveSession(_ s: Session) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(s).write(to: sessionURL, options: [.atomic])
        chmod(sessionURL.path, 0o600)
    }

    func clearSession() { try? FileManager.default.removeItem(at: sessionURL) }

    // MARK: - Helpers

    static func volumeName() -> String {
        let f = DateFormatter()
        f.dateFormat = "HHmmss"
        return "PadVault-" + f.string(from: Date())
    }

    private func checkFreeSpace(_ file: URL, _ bytes: UInt64) throws {
        let dir = file.deletingLastPathComponent()
        guard let v = try? dir.resourceValues(forKeys: [.volumeAvailableCapacityKey]).volumeAvailableCapacity else { return }
        guard UInt64(v) > bytes + 16 * Self.MiB else {
            throw PadVaultError.invalidRequest(
                "Not enough space on the volume for \(file.lastPathComponent): need \(ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .binary))."
            )
        }
    }

    /// Test-suite-only bypass (internal): lets tests make keys from
    /// `/dev/random` alone, since CI machines have no camera or TRNG.
    var allowComputationalEntropyForTesting = false

    /// Resolves auto-detection and enforces the physical-entropy requirement.
    private func checkedEntropy(_ config: EntropyConfiguration) throws -> EntropyConfiguration {
        let resolved = config.resolved()
        guard resolved.isInformationTheoretic || allowComputationalEntropyForTesting else {
            throw PadVaultError.computationalEntropyOnly(resolved.title)
        }
        return resolved
    }

    private func notesFor(entropy: EntropyConfiguration, vault: URL, keys: [URL]) -> [String] {
        var notes: [String] = []
        if !entropy.isInformationTheoretic {
            notes.append(
                "Key generated from macOS /dev/random, a kernel CSPRNG: secure only computationally. Use a hardware TRNG for information-theoretic security."
            )
        }
        if keys.contains(where: { MediaInspector.sameVolume($0, vault) }) {
            notes.append(
                "A key is stored on the same volume as the vault. Anyone who copies that volume gets both — store keys on separate removable media."
            )
        }
        return notes
    }
}
