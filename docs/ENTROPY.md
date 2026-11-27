# Entropy

A One-Time Pad is exactly as secure as its key is random. This is the weakest and most important link.

## Sources

### macOS `/dev/random` (System)

On macOS, `/dev/random` and `/dev/urandom` are the same device: the kernel's cryptographically secure PRNG, seeded and reseeded from hardware noise (on Apple silicon this includes the Secure Enclave TRNG). It never blocks and is fast (hundreds of MB/s).

It is still a **deterministic algorithm** stretching a seed. Its unpredictability is *computational*: if P = NP, an adversary could in principle recover its state from enough output. Pads made from it are therefore **not information-theoretically secure**. PadVault labels them that way everywhere.

### USB hardware TRNG (Hardware)

A dedicated device that digitises a physical noise source (avalanche or Zener diode noise, ring-oscillator jitter) and presents it as a USB CDC serial port, `/dev/cu.usbmodem*`. PadVault opens the device in raw mode with a 5 s read timeout, so a stalled device fails instead of hanging.

Requirements:

- The device must emit **full-entropy bytes** (8 bits of entropy per byte). Most devices have a "whitened" or "conditioned" mode. Raw-noise modes will (correctly) fail the health tests.
- It must start streaming as soon as it's opened. Devices that need an init command first are not yet supported.
- Typical throughput is **50–400 KB/s**. At 100 KB/s a 1 GiB key takes about 3 hours, and K-of-N Shamir multiplies the entropy needed by K.

Note on conditioning: some devices condition their raw noise with a hash function. Strictly, that conditioning is itself computational. If that worries you, prefer devices whose conditioning is a simple linear extractor (such as XOR or von Neumann), or use XOR mixing.

### Hardware TRNG ⊕ System (recommended)

Every key byte is `TRNG ⊕ /dev/random`. If either input is uniformly random and independent of the other, the output is uniformly random. So:

- an honest TRNG gives information-theoretic keys, and
- a faulty or back-doored TRNG still gives CSPRNG-strength keys, never worse than System mode.

Each source has its own health tests before mixing.

## Health tests

PadVault assumes full entropy (H = 8 bits/byte) and runs these on **every byte** of each raw source:

| Test | Source | Cut-off (α = 2⁻⁵⁰) | Catches |
|---|---|---|---|
| Repetition Count | NIST SP 800-90B §4.4.1 | 8 identical bytes in a row | stuck output, disconnected device |
| Adaptive Proportion | NIST SP 800-90B §4.4.2 | ≥ 22 of the same byte in a 512-byte window | heavy bias toward one value |
| χ² byte frequency (per MiB) | Pearson, Wilson–Hilferty z | \|z\| ≤ 6.5 | bias (high z) and over-regular output like counters (low z) |
| Monobit (per MiB) | frequency test | \|z\| ≤ 6.5 | bit bias |

Before each use, a **start-up test** draws 64 KiB, runs all four tests, and discards it.

The false-alarm rate is set very low (2⁻⁵⁰ per sample, about 10⁻¹⁰ per MiB window) because a single spurious failure would abort a multi-hour key generation.

When any test fails, generation aborts, and every partially written key or share file is overwritten and removed.

### What the tests can't do

**No statistical test can certify randomness.** The output of a good CSPRNG, or of a TRNG with a backdoor that replays a CSPRNG stream, passes every test ever devised. The tests catch broken hardware. They don't detect malice. Your trust in a TRNG comes from its design and provenance, and from the XOR-mixing safety net, not from these numbers.

## Self-test

Entropy & Ledger → **Run Health Tests** draws 1 MiB from each configured source, shows the χ² and monobit statistics, cut-offs and throughput, then discards the bytes. Use it to check a device before starting a large vault.
