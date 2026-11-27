import Foundation
import Testing

@testable import PadVaultCore

@Suite("Secure defaults")
struct SecureDefaultsTests {
    @Test("The default is webcam noise ⊕ auto-detected TRNG ⊕ /dev/random safety net")
    func defaults() {
        let rec = EntropyConfiguration.recommended
        #expect(rec.useWebcam && rec.useMicrophone && rec.useTimingJitter && rec.autoDetectHardware)
        #expect(rec.useSystem && rec.hardware == nil)
        #expect(rec.isValid)
        let resolved = rec.resolved(detected: [])
        #expect(resolved.isInformationTheoretic)
    }

    @Test("/dev/random alone is never a valid configuration")
    func systemAloneInvalid() {
        let systemOnly = EntropyConfiguration(
            useSystem: true, useWebcam: false, useMicrophone: false, useTimingJitter: false, autoDetectHardware: false)
        #expect(!systemOnly.isValid)
        #expect(!systemOnly.isInformationTheoretic)
        #expect(throws: PadVaultError.computationalEntropyOnly("/dev/random safety net")) {
            _ = try systemOnly.makeSource()
        }
    }

    @Test("Creating a vault without a physical source is refused, with no public override")
    func refusesComputationalOnly() throws {
        let dir = try TempDir()
        let service = try VaultService(supportDirectory: dir.file("support"))
        let vault = dir.file("v.otp"), key = dir.file("v.key")
        let request = CreateVaultRequest(
            contents: .empty, capacity: 1 << 20, vaultURL: vault, keyDestination: .keyFile(key),
            entropy: .testingSystemOnly)
        #expect(throws: PadVaultError.computationalEntropyOnly("/dev/random safety net")) {
            _ = try service.createVault(request) { _ in }
        }
        #expect(!FileManager.default.fileExists(atPath: key.path), "no key generated")
        #expect(!FileManager.default.fileExists(atPath: vault.path))
        #expect(service.ledger.entryCount == 0)
    }

    @Test("An auto-detected TRNG joins the default sources; a pinned device always wins")
    func resolution() {
        let onerng = DetectedTRNG(devicePath: "/dev/cu.usbmodem1", model: "OneRNG", profile: .oneRNGRaw)
        let resolved = EntropyConfiguration.recommended.resolved(detected: [onerng])
        #expect(resolved.hardware == .init(devicePath: "/dev/cu.usbmodem1", profile: .oneRNGRaw))
        #expect(resolved.useWebcam && resolved.useSystem)

        let pinned = EntropyConfiguration.mixed(devicePath: "/dev/cu.mine", profile: .rawSerial)
        let other = DetectedTRNG(devicePath: "/dev/cu.other", model: "TrueRNG", profile: .conditioned)
        #expect(pinned.resolved(detected: [other]).hardware?.devicePath == "/dev/cu.mine")
        #expect(EntropyConfiguration.testingSystemOnly.resolved(detected: [onerng]).hardware == nil)
    }

    @Test("TRNG detection runs safely on any machine")
    func detectorRuns() {
        for d in TRNGDetector.detect() { #expect(d.devicePath.hasPrefix("/dev/cu.")) }
    }
}
