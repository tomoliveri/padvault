/// A 256-bit tag: four independent 61-bit polynomial-MAC lanes.
public struct MACTag: Sendable, Equatable, CustomStringConvertible {
    public static let byteCount = 32
    public let lanes: [UInt64]

    public static let zero = MACTag(lanes: [0, 0, 0, 0])

    public init(lanes: [UInt64]) {
        precondition(lanes.count == 4)
        self.lanes = lanes
    }

    public init(bytes: [UInt8], at offset: Int) {
        lanes = (0..<4).map { LE.get(UInt64.self, from: bytes, at: offset + $0 * 8) }
    }

    public func write(into bytes: inout [UInt8], at offset: Int) {
        for (i, lane) in lanes.enumerated() { LE.put(lane, into: &bytes, at: offset + i * 8) }
    }

    /// Branch-free comparison of all lanes.
    public static func == (a: MACTag, b: MACTag) -> Bool {
        var diff: UInt64 = 0
        for i in 0..<4 { diff |= a.lanes[i] ^ b.lanes[i] }
        return diff == 0
    }

    public var description: String { lanes.map { String($0, radix: 16) }.joined(separator: ":") }
}

/// Wegman–Carter one-time message authentication with **information-theoretic**
/// security — no hash functions, no computational assumptions.
///
/// Each lane evaluates a polynomial over GF(p), p = 2^61 − 1, at a secret
/// point `k` taken from the one-time pad, then masks the result with a second
/// one-time pad value `s`:
///
///     tag = s + Σ m_i · k^(n+2−i)   (mod p)
///
/// where m_i are 7-byte little-endian blocks (last block zero-padded) followed
/// by a final block holding the total byte length. For two distinct messages of
/// at most n blocks, the probability that an unbounded adversary forges a lane
/// is ≤ (n+1)/p. Four independent lanes give ≤ ((n+1)/p)^4, e.g. < 2^-119 for
/// a 16 GiB vault. Keys and masks are used once and discarded with the pad.
public struct PolyMAC {
    public static let prime: UInt64 = (1 << 61) - 1
    /// Pad bytes consumed per MAC instance: 4 lane keys + 4 lane masks.
    public static let keyMaterialSize = 64

    private var k0, k1, k2, k3: UInt64
    private var s0, s1, s2, s3: UInt64
    private var h0: UInt64 = 0, h1: UInt64 = 0, h2: UInt64 = 0, h3: UInt64 = 0
    private var pending: UInt64 = 0
    private var pendingCount = 0
    private var total: UInt64 = 0

    public init(keyMaterial: UnsafeRawBufferPointer) {
        precondition(keyMaterial.count >= Self.keyMaterialSize)
        func word(_ i: Int) -> UInt64 {
            // 61 uniformly random bits. The single value equal to p reduces to 0;
            // the resulting 2^-61 bias is accounted for in the forgery bound.
            UInt64(littleEndian: keyMaterial.loadUnaligned(fromByteOffset: i * 8, as: UInt64.self)) & Self.prime
        }
        k0 = word(0); k1 = word(1); k2 = word(2); k3 = word(3)
        s0 = word(4); s1 = word(5); s2 = word(6); s3 = word(7)
        s0 = s0 == Self.prime ? 0 : s0
        s1 = s1 == Self.prime ? 0 : s1
        s2 = s2 == Self.prime ? 0 : s2
        s3 = s3 == Self.prime ? 0 : s3
        k0 = k0 == Self.prime ? 0 : k0
        k1 = k1 == Self.prime ? 0 : k1
        k2 = k2 == Self.prime ? 0 : k2
        k3 = k3 == Self.prime ? 0 : k3
    }

    @inline(__always)
    static func mulmod(_ a: UInt64, _ b: UInt64) -> UInt64 {
        // a, b < 2^61  ⇒  product < 2^122, hi < 2^58.  2^61 ≡ 1 (mod p).
        let (hi, lo) = a.multipliedFullWidth(by: b)
        var r = (lo & prime) &+ (lo >> 61) &+ (hi << 3)
        r = (r & prime) &+ (r >> 61)
        return r >= prime ? r &- prime : r
    }

    @inline(__always)
    static func addmod(_ a: UInt64, _ b: UInt64) -> UInt64 {
        let r = a &+ b
        return r >= prime ? r &- prime : r
    }

    @inline(__always)
    private mutating func absorb(_ m: UInt64) {
        h0 = Self.mulmod(Self.addmod(h0, m), k0)
        h1 = Self.mulmod(Self.addmod(h1, m), k1)
        h2 = Self.mulmod(Self.addmod(h2, m), k2)
        h3 = Self.mulmod(Self.addmod(h3, m), k3)
    }

    public mutating func update(_ bytes: UnsafeRawBufferPointer) {
        guard let base = bytes.baseAddress, bytes.count > 0 else { return }
        let n = bytes.count
        total &+= UInt64(n)
        var i = 0
        if pendingCount > 0 {
            while pendingCount < 7, i < n {
                pending |= UInt64(base.load(fromByteOffset: i, as: UInt8.self)) << (8 * pendingCount)
                pendingCount += 1
                i += 1
            }
            if pendingCount == 7 {
                absorb(pending)
                pending = 0
                pendingCount = 0
            }
        }
        while i + 8 <= n {
            let v = UInt64(littleEndian: base.loadUnaligned(fromByteOffset: i, as: UInt64.self)) & 0x00FF_FFFF_FFFF_FFFF
            absorb(v)
            i += 7
        }
        while i < n {
            pending |= UInt64(base.load(fromByteOffset: i, as: UInt8.self)) << (8 * pendingCount)
            pendingCount += 1
            i += 1
            if pendingCount == 7 {
                absorb(pending)
                pending = 0
                pendingCount = 0
            }
        }
    }

    public mutating func update(_ bytes: [UInt8]) {
        bytes.withUnsafeBytes { update($0) }
    }

    public mutating func finalize() -> MACTag {
        if pendingCount > 0 {
            absorb(pending)
            pending = 0
            pendingCount = 0
        }
        absorb(total % Self.prime)
        let tag = MACTag(lanes: [
            Self.addmod(h0, s0), Self.addmod(h1, s1), Self.addmod(h2, s2), Self.addmod(h3, s3),
        ])
        k0 = 0; k1 = 0; k2 = 0; k3 = 0
        s0 = 0; s1 = 0; s2 = 0; s3 = 0
        return tag
    }
}
