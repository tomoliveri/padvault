import Darwin
import Foundation

/// A mounted, RAM-backed APFS volume holding an unlocked vault's plaintext.
public struct RAMDisk: Codable, Sendable, Equatable {
    /// Whole RAM device, e.g. `/dev/disk4`.
    public var deviceNode: String
    /// APFS volume, e.g. `disk5s1`.
    public var volumeDevice: String
    public var mountPoint: String
    public var volumeName: String
    public var sizeBytes: UInt64
}

public struct RAMDiskUsage: Sendable, Equatable {
    public var used: UInt64
    public var total: UInt64
}

/// Creates and destroys RAM disks so decrypted data never touches the internal SSD.
///
/// Uses `diskutil image attach --noMount ram://<sectors>` (macOS 26+), falling
/// back to `hdiutil attach -nomount ram://<sectors>` on older systems, then
/// `diskutil apfs create`. Ejection prefers `diskutil eject force`, falling back
/// to `hdiutil detach -force`.
public enum RAMDiskManager {
    static let diskutil = "/usr/sbin/diskutil"
    static let hdiutil = "/usr/bin/hdiutil"
    static let mdutil = "/usr/bin/mdutil"

    public static func create(sizeBytes: UInt64, volumeName: String) throws -> (disk: RAMDisk, notes: [String]) {
        let sectors = (sizeBytes + 511) / 512
        let device = try attach(sectors: sectors)
        do {
            let r = try ProcessRunner.check(diskutil, ["apfs", "create", device, volumeName])
            guard let volume = firstMatch(#"Disk from APFS operation: (disk\d+s\d+)"#, in: r.stdout) else {
                throw PadVaultError.ramDisk("could not identify the new APFS volume")
            }
            let info = try plist(try ProcessRunner.check(diskutil, ["info", "-plist", volume]).stdout)
            guard let mount = info["MountPoint"] as? String, !mount.isEmpty else {
                throw PadVaultError.ramDisk("APFS volume did not mount")
            }
            let disk = RAMDisk(
                deviceNode: device, volumeDevice: volume, mountPoint: mount,
                volumeName: volumeName, sizeBytes: sectors * 512)
            return (disk, harden(mountPoint: mount))
        } catch {
            _ = try? eject(device)
            throw error
        }
    }

    private static func attach(sectors: UInt64) throws -> String {
        let url = "ram://\(sectors)"
        var r = try ProcessRunner.run(diskutil, ["image", "attach", "--noMount", url])
        if r.status != 0 {
            r = try ProcessRunner.run(hdiutil, ["attach", "-nomount", url])
        }
        guard r.status == 0, let dev = firstMatch(#"(/dev/disk\d+)\b"#, in: r.stdout) else {
            throw PadVaultError.ramDisk("could not attach a \(sectors * 512)-byte RAM disk: \(r.stderr)")
        }
        return dev
    }

    /// Minimise metadata the OS writes about the plaintext.
    static func harden(mountPoint: String) -> [String] {
        var notes: [String] = []
        let fm = FileManager.default
        if chmod(mountPoint, 0o700) != 0 { notes.append("Could not restrict volume permissions to owner-only.") }
        // Spotlight: disable indexing + legacy marker file.
        if let r = try? ProcessRunner.run(mdutil, ["-i", "off", mountPoint]), r.status == 0 {
            notes.append("Spotlight indexing disabled (mdutil -i off).")
        } else {
            notes.append("mdutil -i off failed; relying on .metadata_never_index.")
        }
        fm.createFile(atPath: mountPoint + "/.metadata_never_index", contents: nil)
        // FSEvents: ask fseventsd not to keep a persistent log for this volume.
        let fse = mountPoint + "/.fseventsd"
        try? fm.createDirectory(atPath: fse, withIntermediateDirectories: true)
        if fm.createFile(atPath: fse + "/no_log", contents: nil) {
            notes.append("FSEvents logging disabled for the volume.")
        }
        // .DS_Store: macOS has no supported per-volume switch for local volumes.
        // Any .DS_Store lives only on this RAM disk and is excluded at lock time.
        notes.append(".DS_Store files stay in RAM and are excluded from the re-keyed archive.")
        return notes
    }

    public static func usage(_ disk: RAMDisk) -> RAMDiskUsage? {
        var st = statfs()
        guard statfs(disk.mountPoint, &st) == 0 else { return nil }
        let bs = UInt64(st.f_bsize)
        let total = UInt64(st.f_blocks) * bs
        let free = UInt64(st.f_bavail) * bs
        return RAMDiskUsage(used: total > free ? total - free : 0, total: total)
    }

    public static func isAttached(_ disk: RAMDisk) -> Bool {
        guard FileManager.default.fileExists(atPath: disk.mountPoint),
            let r = try? ProcessRunner.run(diskutil, ["info", "-plist", disk.volumeDevice]), r.status == 0,
            let info = try? plist(r.stdout)
        else { return false }
        return (info["MountPoint"] as? String) == disk.mountPoint
    }

    /// Unmounts, optionally overwrites the raw RAM device with zeros, then
    /// force-ejects so the kernel releases the memory.
    @discardableResult
    public static func destroy(_ disk: RAMDisk, scrub: Bool = true) throws -> [String] {
        var notes: [String] = []
        _ = try? ProcessRunner.run(diskutil, ["unmountDisk", "force", disk.deviceNode])
        if scrub {
            notes.append(scrubDevice(disk))
        }
        try eject(disk.deviceNode)
        notes.append("RAM disk \(disk.volumeName) ejected; its memory has been released.")
        return notes
    }

    private static func scrubDevice(_ disk: RAMDisk) -> String {
        let raw = disk.deviceNode.replacingOccurrences(of: "/dev/disk", with: "/dev/rdisk")
        let fd = Darwin.open(raw, O_WRONLY | O_CLOEXEC)
        guard fd >= 0 else { return "Could not open \(raw) to zero it (errno \(errno)); relying on eject." }
        defer { close(fd) }
        let zeros = SecureBuffer(count: 1 << 20)
        var written: UInt64 = 0
        while written < disk.sizeBytes {
            let n = Int(min(UInt64(zeros.count), disk.sizeBytes - written))
            let r = Darwin.write(fd, zeros.base, n)
            if r <= 0 { break }
            written += UInt64(r)
        }
        return
            "Zeroed \(ByteCountFormatter.string(fromByteCount: Int64(written), countStyle: .binary)) of RAM disk contents before eject."
    }

    static func eject(_ device: String) throws {
        if let r = try? ProcessRunner.run(diskutil, ["eject", "force", device]), r.status == 0 { return }
        try ProcessRunner.check(hdiutil, ["detach", "-force", device])
    }

    // MARK: helpers

    static func plist(_ text: String) throws -> [String: Any] {
        guard let obj = try PropertyListSerialization.propertyList(from: Data(text.utf8), format: nil) as? [String: Any] else {
            throw PadVaultError.ramDisk("unexpected diskutil output")
        }
        return obj
    }

    static func firstMatch(_ pattern: String, in text: String) -> String? {
        guard let re = try? NSRegularExpression(pattern: pattern),
            let m = re.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
            m.numberOfRanges > 1, let r = Range(m.range(at: 1), in: text)
        else { return nil }
        return String(text[r])
    }
}
