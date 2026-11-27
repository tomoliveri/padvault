import Foundation
import Testing

@testable import PadVaultCore

// (c) previously used key identifiers are rejected.
@Suite("Key ledger (one-time enforcement)")
struct KeyLedgerTests {
    @Test("Claiming the same key ID twice is refused")
    func doubleClaim() throws {
        let dir = try TempDir()
        let ledger = try KeyLedger(url: dir.file("ledger.jsonl"))
        let id = KeyID(bytes: try randomBytes(16))
        try ledger.claim(id, note: "first")
        #expect(ledger.isConsumed(id))
        #expect(throws: PadVaultError.keyAlreadyUsed(id)) { try ledger.claim(id, note: "second") }
    }

    @Test("Ledger persists across restarts")
    func persists() throws {
        let dir = try TempDir()
        let url = dir.file("ledger.jsonl")
        let id = KeyID(bytes: try randomBytes(16))
        try KeyLedger(url: url).claim(id, note: "x")
        let reloaded = try KeyLedger(url: url)
        #expect(reloaded.isConsumed(id))
        #expect(throws: PadVaultError.keyAlreadyUsed(id)) { try reloaded.claim(id, note: "again") }
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        #expect((attrs[.posixPermissions] as? Int) == 0o600)
    }

    @Test("Re-encrypting with a used key is refused, even from a copied key file")
    func engineRefusesReuse() throws {
        let dir = try TempDir()
        let engine = OTPEngine(ledger: try KeyLedger(url: dir.file("ledger.jsonl")))
        let key = dir.file("k.key")
        let id = try KeyGenerator.generate(
            destination: .keyFile(key), padLength: OTPEngine.requiredPadLength(forCapacity: 256),
            entropy: systemEntropy())
        try engine.encrypt(
            source: BytesSource([1, 2, 3]), capacity: 256,
            pad: KeyMaterial.keyFile(key).openReader(), to: dir.file("a.otp"))

        let copy = dir.file("copy.key")
        try FileManager.default.copyItem(at: key, to: copy)
        #expect(throws: PadVaultError.keyAlreadyUsed(id)) {
            try engine.encrypt(
                source: BytesSource([4, 5, 6]), capacity: 256,
                pad: KeyMaterial.keyFile(copy).openReader(), to: dir.file("b.otp"))
        }
        #expect(!FileManager.default.fileExists(atPath: dir.file("b.otp").path))
    }

    @Test("Ledger stores only random IDs, never key material")
    func noKeyMaterial() throws {
        let dir = try TempDir()
        let ledgerURL = dir.file("ledger.jsonl")
        let engine = OTPEngine(ledger: try KeyLedger(url: ledgerURL))
        let key = dir.file("k.key")
        try KeyGenerator.generate(
            destination: .keyFile(key), padLength: OTPEngine.requiredPadLength(forCapacity: 64),
            entropy: systemEntropy())
        try engine.encrypt(
            source: BytesSource([7]), capacity: 64, pad: KeyMaterial.keyFile(key).openReader(),
            to: dir.file("v.otp"))
        let text = try String(contentsOf: ledgerURL, encoding: .utf8)
        let pad = try readAll(key).dropFirst(KeyFileHeader.size)
        let padHex = pad.prefix(16).map { String(format: "%02x", $0) }.joined()
        #expect(!text.contains(padHex))
    }

    @Test("A corrupt ledger fails closed")
    func corrupt() throws {
        let dir = try TempDir()
        let url = dir.file("ledger.jsonl")
        try Data("{not json}\n".utf8).write(to: url)
        #expect(throws: PadVaultError.self) { _ = try KeyLedger(url: url) }
    }
}
