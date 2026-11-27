import Foundation

@testable import PadVaultCore

/// A throwaway directory under the system temp dir, removed on deinit.
final class TempDir {
    let url: URL
    init() throws {
        url = FileManager.default.temporaryDirectory
            .appendingPathComponent("padvault-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    }
    func file(_ name: String) -> URL { url.appendingPathComponent(name) }
    deinit { try? FileManager.default.removeItem(at: url) }
}

/// Test randomness comes from the same place as production keys: /dev/random.
/// (No seeded PRNG anywhere, even in tests.)
func randomBytes(_ n: Int) throws -> [UInt8] {
    let src = try DeviceEntropySource(path: "/dev/random", isPhysical: false)
    var b = [UInt8](repeating: 0, count: n)
    try b.withUnsafeMutableBytes { try src.fill($0) }
    return b
}

func systemEntropy() throws -> any EntropySource {
    try EntropyConfiguration.testingSystemOnly.makeSource(allowComputational: true)
}

func readAll(_ url: URL) throws -> [UInt8] { Array(try Data(contentsOf: url)) }

/// Decrypts a vault fully into memory (tests only).
func decryptToMemory(_ engine: OTPEngine, _ vault: URL, _ key: KeyMaterial) throws -> [UInt8] {
    var out: [UInt8] = []
    try engine.decrypt(vault, pad: key.openReader()) { out.append(contentsOf: $0) }
    return out
}
