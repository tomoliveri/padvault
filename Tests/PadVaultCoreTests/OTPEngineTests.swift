import Foundation
import Testing

@testable import PadVaultCore

@Suite("OTP engine")
struct OTPEngineTests {
    // (a) XOR(XOR(data, key), key) == data
    @Test("XOR is its own inverse", arguments: [0, 1, 7, 8, 9, 4095, 65_537])
    func xorInvolution(size: Int) throws {
        let data = try randomBytes(size)
        let key = try randomBytes(size + 3)
        let ct = try OTPEngine.xor(data, key: key)
        if size >= 16 { #expect(ct != data) }
        #expect(try OTPEngine.xor(ct, key: key) == data)
    }

    // (a) end to end through files, with chunk boundaries that don't align with anything.
    @Test("Encrypt → decrypt round trip through files", arguments: [0, 1, 1000, 10_007, 100_000])
    func fileRoundTrip(payload: Int) throws {
        let dir = try TempDir()
        let ledger = try KeyLedger(url: dir.file("ledger.jsonl"))
        let engine = OTPEngine(ledger: ledger, chunkSize: 1_031)
        let plaintext = try randomBytes(payload)
        let capacity = UInt64(payload + 513)
        let keyURL = dir.file("v.key")
        let dest = KeyDestination.keyFile(keyURL)
        _ = try KeyGenerator.generate(
            destination: dest, padLength: OTPEngine.requiredPadLength(forCapacity: capacity),
            entropy: systemEntropy())
        let vault = dir.file("v.otp")
        try engine.encrypt(
            source: BytesSource(plaintext), capacity: capacity,
            pad: dest.material().openReader(), to: vault)

        #expect(try RawIO.fileSize(vault) == OTPEngine.vaultFileSize(forCapacity: capacity))
        try engine.verifyCiphertext(vault, pad: dest.material().openReader())
        let out = try decryptToMemory(engine, vault, dest.material())
        #expect(out.count == Int(capacity))
        #expect(Array(out.prefix(payload)) == plaintext)
        #expect(out.dropFirst(payload).allSatisfy { $0 == 0 }, "padding must be zeros")
    }

    // (b) keys smaller than the plaintext are rejected.
    @Test("Rejects keys smaller than the data")
    func rejectsShortKeys() throws {
        #expect(throws: PadVaultError.keyTooSmall(required: 10, available: 9)) {
            try OTPEngine.xor([UInt8](repeating: 1, count: 10), key: [UInt8](repeating: 2, count: 9))
        }

        let dir = try TempDir()
        let ledger = try KeyLedger(url: dir.file("ledger.jsonl"))
        let engine = OTPEngine(ledger: ledger)
        let capacity: UInt64 = 4096
        let short = KeyDestination.keyFile(dir.file("short.key"))
        _ = try KeyGenerator.generate(
            destination: short,
            padLength: OTPEngine.requiredPadLength(forCapacity: capacity) - 1,
            entropy: systemEntropy())
        let required = OTPEngine.requiredPadLength(forCapacity: capacity)
        #expect(throws: PadVaultError.keyTooSmall(required: required, available: required - 1)) {
            try engine.encrypt(
                source: BytesSource([1, 2, 3]), capacity: capacity,
                pad: short.material().openReader(), to: dir.file("x.otp"))
        }
        #expect(!FileManager.default.fileExists(atPath: dir.file("x.otp").path), "no partial vault left behind")
        #expect(ledger.entryCount == 0, "a rejected key is not consumed")
    }

    @Test("Decrypt rejects a key that is too short for the vault")
    func decryptRejectsShortKey() throws {
        let dir = try TempDir()
        let ledger = try KeyLedger(url: dir.file("ledger.jsonl"))
        let engine = OTPEngine(ledger: ledger)
        let good = KeyDestination.keyFile(dir.file("good.key"))
        let keyID = try KeyGenerator.generate(
            destination: good, padLength: OTPEngine.requiredPadLength(forCapacity: 100),
            entropy: systemEntropy())
        let vault = dir.file("v.otp")
        try engine.encrypt(source: BytesSource([9, 9, 9]), capacity: 100, pad: good.material().openReader(), to: vault)

        // Forge a truncated key with the same ID.
        let truncated = dir.file("trunc.key")
        var bytes = try readAll(dir.file("good.key"))
        let header = KeyFileHeader(kind: .full, keyID: keyID, padLength: 50, createdAt: 0)
        bytes = header.encoded() + bytes[KeyFileHeader.size..<(KeyFileHeader.size + 50)]
        try Data(bytes).write(to: truncated)
        #expect(throws: PadVaultError.self) {
            try engine.verifyCiphertext(vault, pad: KeyMaterial.keyFile(truncated).openReader())
        }
    }

    @Test("Tampered ciphertext fails authentication before decryption")
    func tamperDetected() throws {
        let dir = try TempDir()
        let engine = OTPEngine(ledger: try KeyLedger(url: dir.file("ledger.jsonl")))
        let dest = KeyDestination.keyFile(dir.file("k.key"))
        _ = try KeyGenerator.generate(
            destination: dest, padLength: OTPEngine.requiredPadLength(forCapacity: 5000),
            entropy: systemEntropy())
        let vault = dir.file("v.otp")
        try engine.encrypt(
            source: BytesSource(try randomBytes(4000)), capacity: 5000,
            pad: dest.material().openReader(), to: vault)

        // OTP is malleable: flipping a ciphertext bit flips the same plaintext bit.
        // The Wegman–Carter tag must catch it.
        var bytes = try readAll(vault)
        bytes[VaultHeader.size + 1234] ^= 0x01
        try Data(bytes).write(to: vault)
        #expect(throws: PadVaultError.authenticationFailed("ciphertext tag mismatch")) {
            try engine.verifyCiphertext(vault, pad: dest.material().openReader())
        }
        #expect(throws: PadVaultError.self) { _ = try decryptToMemory(engine, vault, dest.material()) }
    }

    @Test("Tampered header (capacity/key ID) is detected")
    func headerTamper() throws {
        let dir = try TempDir()
        let engine = OTPEngine(ledger: try KeyLedger(url: dir.file("ledger.jsonl")))
        let dest = KeyDestination.keyFile(dir.file("k.key"))
        _ = try KeyGenerator.generate(
            destination: dest, padLength: OTPEngine.requiredPadLength(forCapacity: 64),
            entropy: systemEntropy())
        let vault = dir.file("v.otp")
        try engine.encrypt(source: BytesSource([1]), capacity: 64, pad: dest.material().openReader(), to: vault)
        var bytes = try readAll(vault)
        bytes[40] ^= 0xFF  // created-at, inside the authenticated prefix
        try Data(bytes).write(to: vault)
        #expect(throws: PadVaultError.authenticationFailed("ciphertext tag mismatch")) {
            try engine.verifyCiphertext(vault, pad: dest.material().openReader())
        }
    }

    @Test("Wrong key is rejected by ID")
    func wrongKey() throws {
        let dir = try TempDir()
        let engine = OTPEngine(ledger: try KeyLedger(url: dir.file("ledger.jsonl")))
        let a = KeyDestination.keyFile(dir.file("a.key"))
        let b = KeyDestination.keyFile(dir.file("b.key"))
        for d in [a, b] {
            _ = try KeyGenerator.generate(
                destination: d, padLength: OTPEngine.requiredPadLength(forCapacity: 64),
                entropy: systemEntropy())
        }
        let vault = dir.file("v.otp")
        try engine.encrypt(source: BytesSource([1, 2]), capacity: 64, pad: a.material().openReader(), to: vault)
        #expect(throws: PadVaultError.self) { try engine.verifyCiphertext(vault, pad: b.material().openReader()) }
    }

    @Test("Payload larger than capacity is refused and cleaned up")
    func overCapacity() throws {
        let dir = try TempDir()
        let engine = OTPEngine(ledger: try KeyLedger(url: dir.file("ledger.jsonl")), chunkSize: 16)
        let dest = KeyDestination.keyFile(dir.file("k.key"))
        _ = try KeyGenerator.generate(
            destination: dest, padLength: OTPEngine.requiredPadLength(forCapacity: 32),
            entropy: systemEntropy())
        #expect(throws: PadVaultError.payloadExceedsCapacity(capacity: 32)) {
            try engine.encrypt(
                source: BytesSource(try randomBytes(33)), capacity: 32,
                pad: dest.material().openReader(), to: dir.file("v.otp"))
        }
        #expect(!FileManager.default.fileExists(atPath: dir.file("v.otp").path))
    }

    @Test("Key generation never overwrites an existing file")
    func noOverwrite() throws {
        let dir = try TempDir()
        let url = dir.file("k.key")
        try Data([1, 2, 3]).write(to: url)
        #expect(throws: PadVaultError.self) {
            _ = try KeyGenerator.generate(destination: .keyFile(url), padLength: 10, entropy: systemEntropy())
        }
        #expect(try readAll(url) == [1, 2, 3])
    }

    @Test("Secure erase overwrites then unlinks")
    func secureErase() throws {
        let dir = try TempDir()
        let url = dir.file("old.key")
        try Data(repeating: 0xAB, count: 9000).write(to: url)
        #expect(try SecureErase.overwriteAndUnlink(url) == 9000)
        #expect(!FileManager.default.fileExists(atPath: url.path))
    }

    @Test("Auto capacity leaves headroom and rounds to MiB")
    func autoCapacity() {
        let mib: UInt64 = 1 << 20
        #expect(VaultService.autoCapacity(forPayload: 0) == 16 * mib)
        #expect(VaultService.autoCapacity(forPayload: 100 * mib) == 125 * mib)
        #expect(VaultService.autoCapacity(forPayload: 1) % mib == 0)
    }

    @Test("Key generation reports progress in small steps, not per 4 MiB chunk")
    func fineGrainedProgress() throws {
        let dir = try TempDir()
        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var values: [UInt64] = []
            func add(_ v: UInt64) { lock.lock(); values.append(v); lock.unlock() }
            var all: [UInt64] { lock.lock(); defer { lock.unlock() }; return values }
        }
        let counter = Counter()
        _ = try KeyGenerator.generate(
            destination: .keyFile(dir.file("k.key")), padLength: 640 * 1024, entropy: systemEntropy()
        ) { counter.add($0.completed) }
        let updates = counter.all
        #expect(updates.first == 0)
        #expect(updates.count >= 11)
        #expect(updates.last == 640 * 1024)
    }
}
