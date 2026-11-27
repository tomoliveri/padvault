import Foundation
import Testing

@testable import PadVaultCore

/// Exercises real RAM disks, tar and diskutil. Opt-in because it mounts
/// volumes on the host:   PADVAULT_INTEGRATION=1 swift test
@Suite(
    "Full lifecycle (RAM disk)", .serialized,
    .enabled(if: ProcessInfo.processInfo.environment["PADVAULT_INTEGRATION"] == "1"))
struct LifecycleIntegrationTests {
    @Test("Create → unlock → edit → lock & re-key → unlock again → burn")
    func lifecycle() throws {
        let dir = try TempDir()
        let service = try VaultService(supportDirectory: dir.file("support"))
        service.allowComputationalEntropyForTesting = true  // CI has no camera or TRNG
        let src = dir.file("src")
        try FileManager.default.createDirectory(at: src.appendingPathComponent("nested"), withIntermediateDirectories: true)
        try Data("hello pad".utf8).write(to: src.appendingPathComponent("nested/note.txt"))
        try Data(try randomBytes(300_000)).write(to: src.appendingPathComponent("blob.bin"))
        try Data([1]).write(to: src.appendingPathComponent(".DS_Store"))

        let vault = dir.file("test.otp"), key = dir.file("test.key")
        let created = try service.createVault(
            .init(
                contents: .folder(src), capacity: nil, vaultURL: vault,
                keyDestination: .keyFile(key), entropy: .testingSystemOnly)
        ) { _ in }
        #expect(service.ledger.isConsumed(created.keyID))

        var session = try service.unlock(.init(vaultURL: vault, key: .keyFile(key), workspaceBytes: 16 << 20)) { _ in }
        let mount = URL(fileURLWithPath: session.disk.mountPoint)
        #expect(try String(contentsOf: mount.appendingPathComponent("nested/note.txt"), encoding: .utf8) == "hello pad")
        #expect(!FileManager.default.fileExists(atPath: mount.appendingPathComponent(".DS_Store").path), "metadata excluded")
        #expect(service.restoreSession()?.disk == session.disk)
        #expect(service.restoreSession()?.keyInfo == session.keyInfo)

        try Data("edited in RAM".utf8).write(to: mount.appendingPathComponent("nested/note.txt"))
        try Data("new".utf8).write(to: mount.appendingPathComponent("added.txt"))

        let oldKeyBytes = try readAll(key)
        let locked = try service.lock(
            .init(session: session, destination: .keyFile(key), entropy: .testingSystemOnly)
        ) { _ in }
        #expect(locked.newKeyID != created.keyID)
        #expect(service.ledger.isDestroyed(created.keyID))
        #expect(try readAll(key) != oldKeyBytes, "old key replaced")
        #expect(try KeyFileHeader.read(from: key).keyID == locked.newKeyID)
        #expect(!FileManager.default.fileExists(atPath: session.disk.mountPoint), "RAM disk gone")
        #expect(service.restoreSession() == nil)

        session = try service.unlock(.init(vaultURL: vault, key: .keyFile(key), workspaceBytes: 0)) { _ in }
        let m2 = URL(fileURLWithPath: session.disk.mountPoint)
        #expect(try String(contentsOf: m2.appendingPathComponent("nested/note.txt"), encoding: .utf8) == "edited in RAM")
        #expect(FileManager.default.fileExists(atPath: m2.appendingPathComponent("added.txt").path))
        try service.burn(session)
        #expect(!FileManager.default.fileExists(atPath: session.disk.mountPoint))

        // Burning changes nothing: same key still opens the same vault.
        session = try service.unlock(.init(vaultURL: vault, key: .keyFile(key), workspaceBytes: 0)) { _ in }
        try service.burn(session)
    }

    @Test("Shamir 2-of-3 vault: create, unlock with shares 2+3, re-key to new shares")
    func shamirLifecycle() throws {
        let dir = try TempDir()
        let service = try VaultService(supportDirectory: dir.file("support"))
        service.allowComputationalEntropyForTesting = true  // CI has no camera or TRNG
        let shares = (1...3).map { dir.file("s\($0).key") }
        let vault = dir.file("s.otp")
        _ = try service.createVault(
            .init(
                contents: .empty, capacity: 2 << 20, vaultURL: vault,
                keyDestination: .shares(threshold: 2, urls: shares), entropy: .testingSystemOnly)
        ) { _ in }
        let session = try service.unlock(.init(vaultURL: vault, key: .shares([shares[1], shares[2]]), workspaceBytes: 0)) { _ in }
        try Data("x".utf8).write(to: URL(fileURLWithPath: session.disk.mountPoint).appendingPathComponent("x.txt"))
        let result = try service.lock(
            .init(
                session: session, destination: .shares(threshold: 2, urls: shares),
                entropy: .testingSystemOnly)
        ) { _ in }
        // Share 1 was not supplied but sits at a destination path with the same key ID,
        // so it is retired too: all three old shares are erased, none left behind.
        #expect(result.destroyedKeyFiles.count == 3)
        #expect(!result.notes.contains { $0.contains("old shares") })
        let again = try service.unlock(.init(vaultURL: vault, key: .shares([shares[0], shares[2]]), workspaceBytes: 0)) { _ in }
        #expect(FileManager.default.fileExists(atPath: again.disk.mountPoint + "/x.txt"))
        try service.burn(again)
    }
}
