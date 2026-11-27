import Foundation
import IOKit
import IOKit.serial

/// A recognised USB hardware TRNG and the profile PadVault uses for it.
public struct DetectedTRNG: Sendable, Equatable, Hashable {
    public var devicePath: String
    public var model: String
    public var profile: HardwareProfile
}

/// Finds known hardware TRNGs among the Mac's serial devices by USB
/// vendor/product ID, so a plugged-in device is used without any configuration.
public enum TRNGDetector {
    struct Known {
        let vendor: Int
        let product: Int
        let model: String
        let profile: HardwareProfile
    }

    /// Ordered by preference: open hardware first, and raw + extractor over
    /// vendor conditioning.
    static let known: [Known] = [
        Known(vendor: 0x1D50, product: 0x6086, model: "OneRNG", profile: .oneRNGRaw),
        Known(vendor: 0x04D8, product: 0xF5FE, model: "TrueRNG", profile: .conditioned),
        Known(vendor: 0x16D0, product: 0x0AA0, model: "TrueRNGpro", profile: .conditioned),
    ]

    public static func detect() -> [DetectedTRNG] {
        guard let matching = IOServiceMatching(kIOSerialBSDServiceValue) else { return [] }
        var iterator: io_iterator_t = 0
        guard IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iterator) == KERN_SUCCESS else { return [] }
        defer { IOObjectRelease(iterator) }
        var found: [DetectedTRNG] = []
        while case let service = IOIteratorNext(iterator), service != 0 {
            defer { IOObjectRelease(service) }
            guard
                let path = IORegistryEntryCreateCFProperty(
                    service, kIOCalloutDeviceKey as CFString, kCFAllocatorDefault, 0)?
                    .takeRetainedValue() as? String
            else { continue }
            let options = IOOptionBits(kIORegistryIterateRecursively | kIORegistryIterateParents)
            func number(_ key: String) -> Int? {
                IORegistryEntrySearchCFProperty(service, kIOServicePlane, key as CFString, kCFAllocatorDefault, options)
                    as? Int
            }
            guard let vendor = number("idVendor"), let product = number("idProduct"),
                let match = known.first(where: { $0.vendor == vendor && $0.product == product })
            else { continue }
            found.append(DetectedTRNG(devicePath: path, model: match.model, profile: match.profile))
        }
        let rank = Dictionary(uniqueKeysWithValues: known.enumerated().map { ($1.model, $0) })
        return found.sorted { (rank[$0.model] ?? 99, $0.devicePath) < (rank[$1.model] ?? 99, $1.devicePath) }
    }
}
