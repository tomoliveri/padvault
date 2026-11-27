/// Arithmetic in GF(2^8) with the AES reduction polynomial x^8+x^4+x^3+x+1 (0x11B).
public enum GF256 {
    static let tables: (exp: [UInt8], log: [UInt8]) = {
        var exp = [UInt8](repeating: 0, count: 512)
        var log = [UInt8](repeating: 0, count: 256)
        var x: UInt8 = 1
        for i in 0..<255 {
            exp[i] = x
            log[Int(x)] = UInt8(i)
            // x *= 3  (generator), i.e. x ^ xtime(x)
            let xtime = (x << 1) ^ ((x & 0x80) != 0 ? 0x1B : 0)
            x ^= xtime
        }
        for i in 255..<512 { exp[i] = exp[i - 255] }
        return (exp, log)
    }()

    @inline(__always)
    public static func mul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        if a == 0 || b == 0 { return 0 }
        return tables.exp[Int(tables.log[Int(a)]) + Int(tables.log[Int(b)])]
    }

    public static func inv(_ a: UInt8) -> UInt8 {
        precondition(a != 0, "0 has no inverse in GF(256)")
        return tables.exp[255 - Int(tables.log[Int(a)])]
    }

    public static func div(_ a: UInt8, _ b: UInt8) -> UInt8 { mul(a, inv(b)) }

    public static func pow(_ a: UInt8, _ e: Int) -> UInt8 {
        var r: UInt8 = 1
        for _ in 0..<e { r = mul(r, a) }
        return r
    }

    /// 256-entry table t[v] = v · c, so streaming loops are a single lookup.
    static func mulTable(_ c: UInt8) -> [UInt8] { (0..<256).map { mul(UInt8($0), c) } }
}

/// Shamir's (K, N) threshold scheme, applied independently to every byte of
/// the pad over GF(2^8). Any K shares reconstruct the key exactly; any K−1
/// shares are statistically independent of it (perfect, information-theoretic
/// secrecy) — provided the K−1 polynomial coefficients per byte are uniformly
/// random, which is why splitting consumes K× the key length in entropy.
///
/// No hashes, no checksums inside shares: integrity of the *reconstructed* key
/// is established by the vault's Wegman–Carter tags.
public enum ShamirSecretSharing {
    public struct Share: Equatable, Sendable {
        public let x: UInt8
        public let y: [UInt8]
        public init(x: UInt8, y: [UInt8]) { self.x = x; self.y = y }
    }

    public static func validate(threshold: Int, shares: Int) throws {
        guard threshold >= 2 else { throw PadVaultError.shamir("threshold K must be at least 2") }
        guard shares >= threshold else { throw PadVaultError.shamir("share count N must be ≥ K") }
        guard shares <= 255 else { throw PadVaultError.shamir("at most 255 shares over GF(256)") }
    }

    /// Streaming splitter. `xs` are the share x-coordinates (distinct, non-zero).
    public struct Splitter {
        public let threshold: Int
        public let xs: [UInt8]
        /// tables[share][degree-1] : v ↦ v · x_share^degree
        private let tables: [[[UInt8]]]

        public init(threshold: Int, xs: [UInt8]) throws {
            try ShamirSecretSharing.validate(threshold: threshold, shares: xs.count)
            guard Set(xs).count == xs.count, !xs.contains(0) else {
                throw PadVaultError.shamir("share x-coordinates must be distinct and non-zero")
            }
            self.threshold = threshold
            self.xs = xs
            tables = xs.map { x in (1..<threshold).map { d in GF256.mulTable(GF256.pow(x, d)) } }
        }

        /// share_i[j] = secret[j] ⊕ Σ_d coeff_d[j] · x_i^d
        public func split(
            secret: UnsafeRawPointer, coefficients: [UnsafeRawPointer], count: Int,
            outputs: [UnsafeMutableRawPointer]
        ) {
            precondition(coefficients.count == threshold - 1 && outputs.count == xs.count)
            let s = secret.assumingMemoryBound(to: UInt8.self)
            for (i, out) in outputs.enumerated() {
                let o = out.assumingMemoryBound(to: UInt8.self)
                o.update(from: s, count: count)
                for d in 0..<(threshold - 1) {
                    let c = coefficients[d].assumingMemoryBound(to: UInt8.self)
                    tables[i][d].withUnsafeBufferPointer { t in
                        for j in 0..<count { o[j] ^= t[Int(c[j])] }
                    }
                }
            }
        }
    }

    /// Streaming combiner: Lagrange interpolation at x = 0 with precomputed basis tables.
    public struct Combiner {
        public let xs: [UInt8]
        private let tables: [[UInt8]]

        public init(xs: [UInt8]) throws {
            guard xs.count >= 2 else { throw PadVaultError.shamir("need at least 2 shares") }
            guard Set(xs).count == xs.count, !xs.contains(0) else {
                throw PadVaultError.shamir("duplicate or zero share x-coordinate")
            }
            self.xs = xs
            var t: [[UInt8]] = []
            for (i, xi) in xs.enumerated() {
                // λ_i = Π_{j≠i} x_j / (x_j − x_i);  subtraction is XOR in GF(2^8).
                var lambda: UInt8 = 1
                for (j, xj) in xs.enumerated() where j != i {
                    lambda = GF256.mul(lambda, GF256.div(xj, xj ^ xi))
                }
                t.append(GF256.mulTable(lambda))
            }
            tables = t
        }

        public func combine(inputs: [UnsafeRawPointer], count: Int, output: UnsafeMutableRawPointer) {
            precondition(inputs.count == xs.count)
            let o = output.assumingMemoryBound(to: UInt8.self)
            o.initialize(repeating: 0, count: count)
            for (i, input) in inputs.enumerated() {
                let y = input.assumingMemoryBound(to: UInt8.self)
                tables[i].withUnsafeBufferPointer { t in
                    for j in 0..<count { o[j] ^= t[Int(y[j])] }
                }
            }
        }
    }

    /// Convenience split of an in-memory secret. `randomBytes(n)` must return n
    /// uniformly random bytes from a true entropy source.
    public static func split(
        secret: [UInt8], threshold: Int, shares: Int,
        randomBytes: (Int) throws -> [UInt8]
    ) throws -> [Share] {
        let xs = (1...shares).map { UInt8($0) }
        let splitter = try Splitter(threshold: threshold, xs: xs)
        let coeffs = try (0..<(threshold - 1)).map { _ -> [UInt8] in
            let r = try randomBytes(secret.count)
            guard r.count == secret.count else { throw PadVaultError.shamir("short randomness") }
            return r
        }
        var outs = [[UInt8]](repeating: [UInt8](repeating: 0, count: secret.count), count: shares)
        guard !secret.isEmpty else { return xs.map { Share(x: $0, y: []) } }
        secret.withUnsafeBytes { s in
            withPointers(coeffs) { cps in
                withMutablePointers(&outs) { ops in
                    splitter.split(secret: s.baseAddress!, coefficients: cps, count: secret.count, outputs: ops)
                }
            }
        }
        return zip(xs, outs).map { Share(x: $0, y: $1) }
    }

    /// Reconstructs from ≥ K shares (uses all supplied; any K suffice).
    public static func combine(_ shares: [Share]) throws -> [UInt8] {
        guard let len = shares.first?.y.count else { throw PadVaultError.shamir("no shares") }
        guard shares.allSatisfy({ $0.y.count == len }) else { throw PadVaultError.shamir("share lengths differ") }
        let combiner = try Combiner(xs: shares.map(\.x))
        var out = [UInt8](repeating: 0, count: len)
        guard len > 0 else { return out }
        withPointers(shares.map(\.y)) { ips in
            out.withUnsafeMutableBytes { combiner.combine(inputs: ips, count: len, output: $0.baseAddress!) }
        }
        return out
    }

    private static func withPointers<R>(_ arrays: [[UInt8]], _ body: ([UnsafeRawPointer]) -> R) -> R {
        var ptrs: [UnsafeRawPointer] = []
        func recurse(_ i: Int) -> R {
            if i == arrays.count { return body(ptrs) }
            return arrays[i].withUnsafeBytes { raw in
                ptrs.append(raw.baseAddress ?? UnsafeRawPointer(bitPattern: 1)!)
                return recurse(i + 1)
            }
        }
        return recurse(0)
    }

    private static func withMutablePointers<R>(_ arrays: inout [[UInt8]], _ body: ([UnsafeMutableRawPointer]) -> R) -> R {
        // Copy out to stable heap storage, run, copy back.
        let bufs = arrays.map { a -> UnsafeMutableRawPointer in
            let p = UnsafeMutableRawPointer.allocate(byteCount: max(a.count, 1), alignment: 16)
            a.withUnsafeBytes { if $0.count > 0 { p.copyMemory(from: $0.baseAddress!, byteCount: $0.count) } }
            return p
        }
        defer { bufs.forEach { $0.deallocate() } }
        let r = body(bufs)
        for i in arrays.indices {
            let n = arrays[i].count
            arrays[i] = Array(UnsafeRawBufferPointer(start: bufs[i], count: n))
        }
        return r
    }
}
