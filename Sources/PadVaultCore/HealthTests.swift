import Foundation

/// NIST SP 800-90B §4.4 continuous health tests, plus coarse per-megabyte
/// statistics. These detect *gross* failure (a stuck, disconnected, biased or
/// looping source). **No statistical test can prove that bytes are truly
/// random** — see docs/ENTROPY.md. They are a tripwire, not a certificate.
///
/// PadVault requires full-entropy output (H = 8 bits/byte). Cut-offs use a
/// false-alarm rate α = 2^-50 per sample/window, chosen so that generating
/// multi-gigabyte keys essentially never trips spuriously.
public enum HealthTests {
    public static let assumedEntropyPerByte = 8.0
    public static let alphaLog2 = -50.0
    public static let aptWindow = 512

    /// RCT cutoff C = 1 + ⌈−log2(α) / H⌉.
    public static var repetitionCutoff: Int { 1 + Int((-alphaLog2 / assumedEntropyPerByte).rounded(.up)) }

    /// APT cutoff C = 1 + CRITBINOM(W, 2^-H, 1 − α), computed from the binomial upper tail.
    public static let adaptiveProportionCutoff: Int = {
        let w = aptWindow
        let p = pow(2.0, -assumedEntropyPerByte)
        let alpha = pow(2.0, alphaLog2)
        func logPMF(_ k: Int) -> Double {
            lgamma(Double(w + 1)) - lgamma(Double(k + 1)) - lgamma(Double(w - k + 1))
                + Double(k) * log(p) + Double(w - k) * log1p(-p)
        }
        // Smallest k with P(X > k) ≤ α.
        var tail = 0.0
        var k = w
        while k > 0 {
            let next = tail + exp(logPMF(k))
            if next > alpha { break }
            tail = next
            k -= 1
        }
        return 1 + k
    }()

    public struct RepetitionCount {
        public let cutoff: Int
        private var last: Int = -1
        private var run = 0
        public init(cutoff: Int = HealthTests.repetitionCutoff) { self.cutoff = cutoff }
        /// Returns false on failure.
        @inline(__always)
        public mutating func feed(_ b: UInt8) -> Bool {
            if Int(b) == last { run += 1 } else { last = Int(b); run = 1 }
            return run < cutoff
        }
    }

    public struct AdaptiveProportion {
        public let window: Int
        public let cutoff: Int
        private var first: UInt8 = 0
        private var count = 0
        private var index = 0
        public init(window: Int = HealthTests.aptWindow, cutoff: Int = HealthTests.adaptiveProportionCutoff) {
            self.window = window
            self.cutoff = cutoff
        }
        @inline(__always)
        public mutating func feed(_ b: UInt8) -> Bool {
            if index == 0 {
                first = b
                count = 1
            } else if b == first {
                count += 1
                if count >= cutoff { return false }
            }
            index += 1
            if index == window { index = 0 }
            return true
        }
    }

    /// Pearson χ² over byte frequencies (255 d.o.f.).
    public static func chiSquare(_ counts: [Int]) -> Double {
        let n = counts.reduce(0, +)
        guard n > 0 else { return 0 }
        let e = Double(n) / 256
        return counts.reduce(0.0) { $0 + pow(Double($1) - e, 2) / e }
    }

    /// Wilson–Hilferty normal approximation of a χ² statistic. Both tails
    /// matter: too large = biased, too small = suspiciously regular (e.g. a counter).
    public static func chiSquareZ(_ chi2: Double, degreesOfFreedom k: Double = 255) -> Double {
        let a = 2 / (9 * k)
        return (pow(chi2 / k, 1.0 / 3.0) - (1 - a)) / a.squareRoot()
    }

    /// Monobit frequency test z-score.
    public static func monobitZ(ones: Int, bits: Int) -> Double {
        guard bits > 0 else { return 0 }
        return (Double(ones) - Double(bits) / 2) / (Double(bits) / 4).squareRoot()
    }

    /// Generous bound: |z| > 6.5 has probability ≈ 8e-11 for a true random source.
    public static let zLimit = 6.5
}

/// Summary of a source's most recent statistics window.
public struct EntropyReport: Sendable, Equatable {
    public var source: String
    public var samples: Int
    public var chiSquare: Double
    public var chiSquareZ: Double
    public var monobitZ: Double
    public var repetitionCutoff: Int
    public var adaptiveProportionCutoff: Int
    public var bytesPerSecond: Double
    public var passed: Bool
}
