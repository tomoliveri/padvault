import Darwin
public import Foundation

/// Overwrite-then-unlink for retired keys.
///
/// On spinning disks this destroys the data. On **flash** (SSDs, USB sticks,
/// SD cards) the controller remaps writes for wear-levelling, so the old
/// physical blocks may survive until garbage-collected; APFS copy-on-write
/// snapshots and Time Machine local snapshots can also retain them. PadVault
/// warns about this — see `MediaInspector` and docs/THREAT_MODEL.md.
public enum SecureErase {
    /// Overwrites the whole file in place with random bytes (from
    /// `/dev/random` — wiping needs unpredictability, not information-theoretic
    /// quality), flushes to the device, then unlinks. Returns bytes overwritten.
    @discardableResult
    public static func overwriteAndUnlink(_ url: URL) throws -> UInt64 {
        let fd = Darwin.open(url.path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { throw PadVaultError.io("open \(url.lastPathComponent) for erasure", errno) }
        let size: UInt64
        do {
            defer { close(fd) }
            size = try RawIO.fileSize(fd)
            let random = try DeviceEntropySource(path: EntropyConfiguration.systemDevicePath, isPhysical: false)
            let buf = SecureBuffer(count: OTPEngine.chunkSize)
            var done: UInt64 = 0
            while done < size {
                let n = Int(min(UInt64(buf.count), size - done))
                try random.fill(UnsafeMutableRawBufferPointer(start: buf.base, count: n))
                try RawIO.writeFully(fd, from: buf.base, count: n)
                done += UInt64(n)
            }
            buf.wipe()
            RawIO.fullSync(fd)
        }
        guard unlink(url.path) == 0 else { throw PadVaultError.io("unlink \(url.lastPathComponent)", errno) }
        return size
    }
}

/// What PadVault can learn about the medium a key lives on.
public struct MediaInfo: Sendable, Equatable {
    public var volumeName: String
    /// nil when macOS cannot tell (common for USB bridges) — treated as flash.
    public var solidState: Bool?
    public var isInternal: Bool?
    public var removable: Bool?
    public var busProtocol: String?

    public var mayRetainErasedData: Bool { solidState != false }

    public var erasureWarning: String? {
        guard mayRetainErasedData else { return nil }
        let kind = solidState == true ? "flash/SSD" : "possibly flash"
        return
            "\(volumeName) is \(kind) media. Wear-levelling means overwriting cannot guarantee the old key is physically erased. For guaranteed destruction, physically destroy the medium (or keep keys only on media you will destroy)."
    }
}

public enum MediaInspector {
    public static func inspect(_ url: URL) -> MediaInfo? {
        let path = url.hasDirectoryPath ? url.path : url.deletingLastPathComponent().path
        guard let info = diskInfo(path) else { return nil }
        var media = MediaInfo(
            volumeName: (info["VolumeName"] as? String) ?? (path as NSString).lastPathComponent,
            solidState: info["SolidState"] as? Bool,
            isInternal: info["Internal"] as? Bool,
            removable: (info["RemovableMedia"] as? Bool) ?? (info["Removable"] as? Bool),
            busProtocol: info["BusProtocol"] as? String
        )
        if media.solidState == nil,
            let stores = info["APFSPhysicalStores"] as? [[String: Any]],
            let store = stores.first?["APFSPhysicalStore"] as? String,
            let physical = diskInfo(store)
        {
            media.solidState = physical["SolidState"] as? Bool
            media.busProtocol = media.busProtocol ?? physical["BusProtocol"] as? String
        }
        return media
    }

    /// Same physical volume? (Keys should live apart from the vault.)
    public static func sameVolume(_ a: URL, _ b: URL) -> Bool {
        func vol(_ u: URL) -> String? {
            let dir = u.hasDirectoryPath ? u : u.deletingLastPathComponent()
            return try? dir.resourceValues(forKeys: [.volumeUUIDStringKey]).volumeUUIDString
        }
        guard let x = vol(a), let y = vol(b) else { return false }
        return x == y
    }

    private static func diskInfo(_ target: String) -> [String: Any]? {
        guard let r = try? ProcessRunner.run(RAMDiskManager.diskutil, ["info", "-plist", target]), r.status == 0 else {
            return nil
        }
        return try? RAMDiskManager.plist(r.stdout)
    }
}
