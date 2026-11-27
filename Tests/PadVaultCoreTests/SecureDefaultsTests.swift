import Foundation
import Testing

@testable import PadVaultCore

@Suite("Secure defaults")
struct SecureDefaultsTests {
    @Test("Creating a vault with only /dev/random is refused unless explicitly allowed")
    func refusesComputationalOnly() throws {
        let dir = try TempDir()
        let service = try VaultService(supportDirectory: dir.file("support"))
        let vault = dir.file("v.otp"), key = dir.file("v.key")
        let request = CreateVaultRequest(
            contents: .empty, capacity: 1 << 20, vaultURL: vault, keyDestination: .keyFile(key), entropy: .system)
        #expect(throws: PadVaultError.computationalEntropyOnly("System (/dev/random)")) {
            _ = try service.createVault(request) { _ in }
        }
        #expect(!FileManager.default.fileExists(atPath: key.path), "no key generated")
        #expect(!FileManager.default.fileExists(atPath: vault.path))
        #expect(service.ledger.entryCount == 0)

        var allowed = request
        allowed.allowComputationalEntropy = true
        _ = try service.createVault(allowed) { _ in }
        #expect(FileManager.default.fileExists(atPath: vault.path))
    }

    @Test("The recommended default auto-detects a TRNG and keeps /dev/random as a safety net")
    func recommendedResolution() {
        let rec = EntropyConfiguration.recommended
        #expect(rec.autoDetectHardware && rec.useSystem && !rec.useWebcam && rec.hardware == nil)

        let onerng = DetectedTRNG(devicePath: "/dev/cu.usbmodem1", model: "OneRNG", profile: .oneRNGRaw)
        let resolved = rec.resolved(detected: [onerng])
        #expect(resolved.hardware == .init(devicePath: "/dev/cu.usbmodem1", profile: .oneRNGRaw))
        #expect(resolved.isInformationTheoretic && resolved.useSystem)

        #expect(!rec.resolved(detected: []).isInformationTheoretic, "no device → not information-theoretic")
        #expect(EntropyConfiguration.system.resolved(detected: [onerng]).hardware == nil, "explicit opt-out respected")
    }

    @Test("A pinned device is never replaced by auto-detection")
    func pinnedWins() {
        let pinned = EntropyConfiguration.mixed(devicePath: "/dev/cu.mine", profile: .rawSerial)
        let other = DetectedTRNG(devicePath: "/dev/cu.other", model: "TrueRNG", profile: .conditioned)
        #expect(pinned.resolved(detected: [other]).hardware?.devicePath == "/dev/cu.mine")
    }

    @Test("TRNG detection runs safely on any machine")
    func detectorRuns() {
        for d in TRNGDetector.detect() { #expect(d.devicePath.hasPrefix("/dev/cu.")) }
    }
}
