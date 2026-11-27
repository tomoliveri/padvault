# PadVault

**One-Time Pad vaults for macOS, built as insurance against an unlikely worst case: that the hardness assumptions behind modern cryptography fail.**

[![CI](https://github.com/tomoliveri/padvault/actions/workflows/ci.yml/badge.svg)](https://github.com/tomoliveri/padvault/actions/workflows/ci.yml)
![Platform](https://img.shields.io/badge/platform-macOS%2014%2B-lightgrey)
![Swift](https://img.shields.io/badge/Swift-6-orange)
![License](https://img.shields.io/badge/license-MIT-blue)

> [!IMPORTANT]
> **You almost certainly do not need this.** For everyday protection use FileVault, an encrypted APFS disk image, or a well-reviewed tool like `age`. They are faster, easier and, as far as anyone knows, secure.
>
> PadVault is for one narrow case: a **small amount of data that must stay secret for decades, even if P = NP, or if someone finds a practical way to break the problems that AES, RSA, elliptic curves and SHA-2 depend on.** Most experts think that is very unlikely. PadVault is a hedge against it, not a prediction.

> [!WARNING]
> PadVault has **not been independently audited**. Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before trusting it with anything.

---

## Why this exists: the P vs NP worst case

Almost all cryptography in use today is *computationally* secure. It is not proven unbreakable. It is believed to be infeasible to break with realistic computing power, because certain problems (finding a key, inverting a hash, factoring, discrete logarithms) are assumed to be hard.

That assumption has never been proven. The open problem at its centre is **P vs NP**:

| If… | Then… |
|---|---|
| **P ≠ NP** (what most researchers expect) | Hard problems can exist, but even this does not *prove* that any particular cipher is secure. Modern crypto stays a well-founded, well-tested bet. |
| **P = NP, with a practical algorithm** | One-way functions cannot exist. In principle every block cipher, hash, signature, key-exchange and password-hashing scheme becomes breakable. So do pseudo-random generators: **including the CSPRNG behind macOS `/dev/random`**. |
| **P = NP, but only in theory** (huge constants or exponents) | Nothing practical changes, but the safety margin is gone. |
| **P ≠ NP, but a specific problem falls** (better algorithms, quantum computers for RSA/ECC) | Some schemes break while others survive. This has happened before, and it's the most realistic version of the risk. |

The danger is **harvest now, decrypt later**. Ciphertext that someone copies today can be stored indefinitely and read when the maths changes.

### What survives that scenario

A **One-Time Pad** (Vernam cipher, with Shannon's 1949 proof) is *information-theoretically* secure. If the key is:

1. **truly random** (physical randomness, not a PRNG),
2. **at least as long as the message**,
3. **kept secret**, and
4. **never reused**,

then the ciphertext reveals nothing about the plaintext except its length, **even to an adversary with unlimited computing power**. No assumption about P vs NP is involved.

PadVault uses only information-theoretic constructions:

| Purpose | Construction | Assumption |
|---|---|---|
| Confidentiality | One-Time Pad (XOR) | none (needs a truly random key) |
| Integrity / authenticity | Wegman–Carter one-time polynomial MAC over GF(2⁶¹−1), 4 lanes | none: forgery probability is bounded mathematically |
| Splitting keys | Shamir's secret sharing over GF(2⁸) | none: K−1 shares reveal nothing |
| Turning raw physical noise into key bytes | Toeplitz-matrix extractor (Leftover Hash Lemma) | none: needs a correct min-entropy estimate |
| Key reuse prevention | Local ledger of random key IDs | none: no hashes of key material |

There are **no** block ciphers, stream ciphers, hashes, KDFs or software PRNGs anywhere in the key or data path.

### The price

- **Keys are as big as the data.** A 10 GB vault needs a 10 GB key, kept on separate media.
- **Every save needs a new key.** Re-using pad bytes is catastrophic: two ciphertexts XOR to the XOR of the two plaintexts. So PadVault never edits a vault in place. It decrypts to RAM, you edit, and it **re-keys**.
- **True randomness is slow.** USB hardware TRNGs typically produce 50–400 KB/s, so a 1 GB key can take **hours**.
- **Key handling is physical.** Security comes down to who can get at the USB stick.

---

## How it works

```
 Create        folder ──tar (pipe)──► XOR ◄── new key (TRNG) ──► vault.otp   +   vault.key (USB)
                                        └─ verified by full decrypt pass

 Unlock        vault.otp ──authenticate (no decryption)──► XOR ◄── key ──tar -x──► RAM disk (APFS)
                                                                                    └─ opened in Finder

 Lock & Re-Key RAM disk ──tar──► XOR ◄── BRAND-NEW key ──► new vault.otp ── verify ── swap in
               old key: overwritten with random bytes + unlinked          RAM disk: zeroed + ejected

 Burn          RAM disk zeroed + ejected. Vault and key untouched (still a valid pair).
```

- **Plaintext never touches the internal SSD.** Archives stream through kernel pipes. Unlocked files live on a RAM-backed APFS volume with Spotlight and FSEvents logging disabled. The source folder you create a vault *from* is, of course, already on disk. PadVault leaves it alone.
- **Strict one-time keys.** Every encryption first *claims* the key's random 128-bit ID in an append-only ledger. A claimed ID is refused forever, even from a copied key file.
- **Authenticate before decrypting.** The ciphertext tag is checked before a single plaintext byte is produced. OTP alone is malleable: flipping a ciphertext bit flips the same plaintext bit.
- **Length hiding.** Vaults are zero-padded to a fixed *capacity*, so file size reveals only the capacity.
- **Shamir K-of-N.** Optionally split the key into N shares on N USB sticks. Any K reconstruct it on the fly, chunk by chunk, and the full key is never written anywhere.
- **Entropy health tests.** NIST SP 800-90B repetition-count and adaptive-proportion tests run on every byte, plus per-MiB χ² and monobit checks. A failing source aborts key generation.
- **Constant memory.** 4 MiB chunked streaming, so multi-gigabyte vaults don't exhaust RAM. Key and plaintext buffers are `mlock`ed and wiped with `memset_s`.

## Entropy: where the key comes from

**By default, keys come from your Mac's own physical noise**, so no special hardware is needed:

| Source | Default | Notes |
|---|---|---|
| **Cameras** (all: built-in, USB, iPhone) | on | Frame-to-frame luma + chroma differences with exposure lock and brightness-shift removal. Frames are never stored. Camera lights are on while keys are made. |
| **Audio inputs** (all: mics, USB interfaces) | on | Low bits of converter noise, all channels, native rate. Audio is never recorded. A $50 USB audio interface is a fast source. |
| **CPU timing jitter** | on | jitterentropy-style memory-walk timing. No permission needed. Credited very conservatively. |
| **Hardware TRNG** (OneRNG, TrueRNG, other) | auto-detected | The strongest option, kept as its own XOR input. OneRNG runs raw through PadVault's extractor. |
| macOS `/dev/random` | **safety net only** | Never used alone. XORed underneath; it can't weaken a key. |

How the Mac sensors become key bytes:

1. **Measure.** Each sensor's min-entropy is estimated from its *worst* 4 KB stretch (NIST SP 800-90B most-common-value), and only **half** is credited.
2. **Skip what's weak.** A sensor that's unavailable, denied permission, or below 0.01 bits/byte is skipped, with a note saying why. Key generation fails only if no physical source works.
3. **Pool.** The surviving sensors feed **one Toeplitz extractor**. Each block takes a slice from every sensor sized to its measured data rate, and their credited entropy adds up (they're physically independent). Weak sensors make blocks bigger (up to 64 KB), not invalid.
4. **XOR** the pooled output with any hardware TRNG and the `/dev/random` safety net.

Raw noise is never hashed. The extractor's guarantee (the Leftover Hash Lemma) is information-theoretic, *provided the entropy estimates are right*, and that's the honest weak point of consumer sensors. Hence the worst-window estimate, the 2× margin, continuous re-checking, and the safety net. **A hardware TRNG is still the strongest option.** Online randomness services are deliberately unsupported.

> [!CAUTION]
> **PadVault never makes keys from `/dev/random` alone.** On macOS, `/dev/random` and `/dev/urandom` are the same kernel CSPRNG, only *computationally* unpredictable. With no physical source available, key generation is refused, and there is no override.

**Speed:** generation is limited by how much real noise your Mac produces. Measured on an Apple-silicon MacBook Air, CPU jitter alone gives ~16 KB/s. Camera and microphone add to that, and the progress bar shows the live rate and ETA. Hence the 16 MB default capacity for empty vaults. See [docs/ENTROPY.md](docs/ENTROPY.md).

## Requirements

- macOS 14 Sonoma or later (developed on macOS 27).
- Swift 6 toolchain: Xcode 16+ or the Command Line Tools.
- Enough free RAM for the unlocked vault plus workspace. RAM-disk pages are only allocated as they're used.
- Nothing extra for entropy: the built-in camera, microphone and CPU are used (each optional). A USB hardware TRNG is better.
- Separate removable media for keys.

## Build and run

```sh
make test          # unit tests (no system changes)
make integration   # + full lifecycle tests: mounts/ejects small RAM disks
make app           # build/PadVault.app (release, ad-hoc signed, Hardened Runtime)
make run           # build and open
```

You can also open `Package.swift` in Xcode and run the `PadVault` scheme.

PadVault is **deliberately not sandboxed**. It runs `diskutil`/`hdiutil`/`tar`, reads `/dev/random` and serial TRNG devices, and writes to removable volumes. For distribution, sign with a Developer ID (`SIGN_IDENTITY=… scripts/build-app.sh`) and notarize.

## Repository layout

```
Sources/PadVaultCore/      engine: no third-party dependencies (system frameworks only)
  OTPEngine.swift            streaming XOR + tags, ledger-enforced one-time use
  PolyMAC.swift              Wegman–Carter MAC over GF(2^61−1)
  ShamirSecretSharing.swift  GF(2^8) split/combine (streaming)
  KeyMaterial.swift          key/share readers, key generator
  Entropy.swift              sources (/dev/random, serial TRNG, OneRNG), XOR mix, raw pipeline, config
  ToeplitzExtractor.swift    information-theoretic randomness extractor
  WebcamEntropySource.swift  camera sensor-noise source
  SensorEntropySources.swift microphone noise floor, CPU timing jitter
  TRNGDetector.swift         USB hardware-TRNG auto-detection
  HealthTests.swift          SP 800-90B RCT/APT, χ², monobit
  KeyLedger.swift            append-only used-key log
  RAMDiskManager.swift       RAM-backed APFS volumes, hardening, scrub + eject
  SecureErase.swift          overwrite+unlink, flash-media detection
  Processes.swift            tar/diskutil process plumbing (pipes only)
  VaultService.swift         create / unlock / lock & re-key / burn
Sources/PadVault/          SwiftUI app
Tests/PadVaultCoreTests/   Swift Testing suites
docs/                      threat model, file format, entropy, operations
```

## Changes from the original brief

| Brief | PadVault | Why |
|---|---|---|
| "`/dev/random` (hardware entropy)" | **Pooled Mac sensors by default** (webcam, microphone, CPU jitter), auto-detected hardware TRNGs, and `/dev/random` only as an XOR safety net (never alone) | On macOS `/dev/random` is a CSPRNG and isn't information-theoretic. Raw sources use a Toeplitz extractor, never a hash. |
| Track "used key hashes" | Track **random key IDs** | Under the threat model a hash of the key leaks up to 256 bits of the pad. |
| No integrity mentioned | **Wegman–Carter one-time MAC** (ciphertext + plaintext tags) | OTP is malleable. Without authentication, tampered vaults would be extracted. |
| Vault size = data size | **Fixed-capacity padding** | OTP reveals message length. Padding limits that to the chosen capacity. |
| Reconstruct the key from shares | **Stream-combine** shares per chunk | The full key never exists on disk. |
| `hdiutil attach -nomount` / `detach -force` | `diskutil image attach --noMount` / `diskutil eject force`, falling back to `hdiutil` | The `hdiutil` forms are deprecated on current macOS. |
| Disable `.DS_Store` on the RAM disk | `.DS_Store` & co. **excluded from the archive** at lock | macOS has no supported per-volume switch for local volumes. They only ever exist in RAM. |

## Documentation

- [Threat model and limitations](docs/THREAT_MODEL.md): **read before use**
- [File formats](docs/FILE_FORMAT.md)
- [Entropy sources and health tests](docs/ENTROPY.md)
- [Operations, recovery and hardening checklist](docs/OPERATIONS.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE).
