# Entropy

A One-Time Pad is exactly as secure as its key is random. This is the weakest and most important link.

PadVault combines several sources. **Every enabled source is XORed together**, so the result is at least as unpredictable as the best one.

| Source | Default | Physical? | Path to the pad |
|---|---|---|---|
| Webcam sensor noise | **on** | yes | entropy estimate → health tests → **Toeplitz extractor** → health tests → XOR |
| USB TRNG, raw (OneRNG or other) | auto-detected | yes | entropy estimate → health tests → **Toeplitz extractor** → health tests → XOR |
| USB TRNG, conditioned output | auto-detected | yes | health tests (H = 8) → XOR |
| macOS `/dev/random` | on, safety net only | **no** (CSPRNG) | health tests (H = 8) → XOR, **never alone** |

Pads are information-theoretically secure only if at least one *physical* source is enabled and its entropy is correctly estimated. No hash function appears anywhere in this chain.

## Defaults and rules

- **The webcam is the default physical source.** Most users have no hardware TRNG, but every Mac has a camera.
- **Hardware TRNGs are auto-detected** by USB vendor/product ID and added: OneRNG `1d50:6086` (raw mode + extractor), TrueRNG `04d8:f5fe` and TrueRNGpro `16d0:0aa0` (conditioned). A device you pin manually always wins over auto-detection.
- **`/dev/random` is never used alone.** It's XORed underneath the physical sources as a safety net. That can't weaken a key, but if the webcam's entropy were ever overestimated (or its firmware misbehaved), keys stay as hard to guess as the kernel CSPRNG instead of becoming weak. A configuration with no physical source is invalid, and key generation is refused in the engine (`computationalEntropyOnly`), with **no override**. The only bypass is internal to the test suite, because CI has no camera.
- *Entropy & Ledger → Restore Secure Defaults* returns to this configuration. Settings saved by earlier versions are reset on upgrade.

## Why not an online randomness service?

Services such as random.org, the ANU quantum RNG, the NIST Randomness Beacon and drand are deliberately unsupported:

- **The pad must be secret.** A remote service has seen the bytes and could log them. Beacons publish theirs by design.
- **Transport is TLS**, which is computational cryptography. Under PadVault's threat model, anyone recording the connection could read the key.

## Sources

### macOS `/dev/random` (System)

On macOS, `/dev/random` and `/dev/urandom` are the same device: the kernel's CSPRNG, seeded and reseeded from hardware noise (on Apple silicon this includes the Secure Enclave TRNG). It never blocks and is fast. It's still a deterministic algorithm stretching a seed, so its unpredictability is *computational*. If P = NP, its state could in principle be recovered from enough output. Keep it enabled as a safety net, but on its own it gives **no** information-theoretic security.

### USB hardware TRNG

PadVault opens the device in raw serial mode with a 5 s read timeout, so a stalled device fails instead of hanging. Choose how its output is treated:

**Conditioned output (TrueRNG-class).** The device's bytes are assumed to be full-entropy and are health-tested at 8 bits/byte. Many devices condition with a hash or other computational step, so you're trusting the vendor's design.

**OneRNG, raw avalanche → extractor (recommended open hardware).** [OneRNG](https://onerng.info) is open hardware with an avalanche-diode noise source. Its built-in "whitener" is a CRC, and the stock Linux script adds OpenSSL on top. PadVault uses neither. On open it sends:

```
cmdo   output off
cmd4   avalanche noise, no whitening
cmdW   flush the device's entropy pool
cmdO   output on
```

It then discards the first 4 KiB, measures the raw stream's min-entropy, and runs it through the Toeplitz extractor. On close it sends `cmdo`. The commands follow OneRNG's published `onerng.sh`. They're tested against an emulated device but **not yet against real hardware**, so please report results.

**Other raw-noise device → extractor.** For any serial device that streams raw noise as soon as it's opened. It gets the same estimate-and-extract pipeline.

Throughput is limited by the device. Expect roughly 10–50 KB/s of *extracted* output from a OneRNG, so a 100 MiB key takes about an hour or more.

### Webcam sensor noise (default)

Each sample is the per-pixel temporal difference of the camera's luma plane between consecutive frames, `(Yₜ − Yₜ₋₁) mod 256`. That cancels the static scene and leaves mostly shot, thermal and read noise. Frames are never stored. Only the difference bytes enter a page-locked ring buffer, and they are wiped as they're consumed. The camera light is on while keys are generated.

Practical notes:

- **Point the camera at a dim, static scene** such as a blank wall. With the lens fully covered, many cameras clamp to black, the estimate comes out too low, and PadVault refuses to use the camera.
- The camera's image processor applies **temporal noise reduction** before macOS sees a frame, which removes some of the very noise being harvested. The entropy estimate measures what's actually left.
- Neighbouring pixels and consecutive frames are correlated in ways a simple estimator can't fully see. That's why a 2× safety margin is applied and `/dev/random` stays XORed underneath. **A hardware TRNG is stronger; add one if you can.**
- Camera firmware has to be trusted.
- macOS asks for camera permission the first time.

## The raw-source pipeline

```
raw device
  │  draw 128 KiB, compute the most-common-value min-entropy estimate (SP 800-90B §6.3.1), discard
  │  H_eff = min(claimed cap, ½ × estimate)     (cap: 2 bits/byte for raw TRNGs, 1 for the webcam)
  │  refuse if H_eff < 0.25 bits/byte
  ▼
health tests tuned to H_eff      RCT/APT cut-offs from H_eff; each window's estimate must stay ≥ H_eff
  ▼
Toeplitz extractor               1024-byte blocks → m = ⌊1024·H_eff⌋ − 128 bits
  ▼
health tests at H = 8            RCT/APT + χ² + monobit on the extracted output
  ▼
XOR with the other enabled sources
```

### Toeplitz extractor

Each 1024-byte raw block is multiplied over GF(2) by a random Toeplitz matrix. Toeplitz hashing is a 2-universal family, so the **Leftover Hash Lemma** applies, with no hardness assumption. If a block's min-entropy is at least k bits, then the m = k − 2s output bits are within statistical distance 2⁻ˢ of uniform, **even to someone who knows the seed**. PadVault uses s = 64.

- The **seed** (about 1–2 KiB) is drawn from `/dev/random` once per session. It only has to be independent of the device, not secret, and it is never sent to the device.
- **Errors add up across blocks.** A key built from B blocks is within B·2⁻⁶⁴ of uniform, about 2⁻⁴² for a 1 GiB key. That's statistical, still information-theoretic security, just no longer *perfect*.
- **Everything depends on the min-entropy estimate.** If the true entropy is lower than credited, the guarantee is void. That's why the cap, the ½ margin, and the continuous per-window check exist. They make an overestimate less likely but can't rule it out.
- The extractor is linear and is tested bit-for-bit against a reference implementation.

Example: a raw source estimated at 4 bits/byte is credited 2 bits/byte, and each 1024-byte block yields (2048 − 128)/8 = 240 bytes.

## Health tests

| Test | Source | Full-entropy stage (H = 8) | Raw stage (H = H_eff) | Catches |
|---|---|---|---|---|
| Repetition Count | SP 800-90B §4.4.1 | 8 identical bytes | 1 + ⌈50/H⌉ | stuck output, disconnection |
| Adaptive Proportion | SP 800-90B §4.4.2 | ≥ 22 of the same byte in 512 | binomial cut-off for 2^-H | heavy bias |
| Min-entropy estimate (per MiB) | SP 800-90B §6.3.1 | reported only | must stay ≥ H_eff | the source degrading |
| χ² byte frequency (per MiB) | Pearson, Wilson–Hilferty | \|z\| ≤ 6.5 | reported only | bias, over-regular output |
| Monobit (per MiB) | frequency test | \|z\| ≤ 6.5 | reported only | bit bias |

All false-alarm rates are set to α = 2⁻⁵⁰ per sample (about 10⁻¹⁰ per window), so a multi-hour key generation doesn't abort spuriously. Every stage also runs a 64 KiB start-up test that is discarded. On any failure, generation aborts, and partially written key or share files are overwritten and removed.

### What the tests can't do

**No statistical test can certify randomness.** A good CSPRNG, or a TRNG with a backdoor that replays one, passes every test ever devised. The tests catch broken hardware. They don't detect malice. Your trust comes from the device's design and provenance (open hardware helps), and from the XOR safety net.

## Self-test

Entropy & Ledger → **Run Health Tests** builds the full pipeline from your current selection, draws 1 MiB of output, shows every stage's statistics, then discards everything. Raw stages show the min-entropy estimate and the credited value. Use it before starting a large vault, and whenever you connect a new device or move the camera.
