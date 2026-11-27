# Threat model

PadVault aims for **information-theoretic confidentiality and integrity of data at rest**, meaning security that does not depend on any computational hardness assumption. This document says exactly what that covers and, more importantly, what it doesn't.

## Scenario

PadVault is designed for the worst case where:

- **P = NP** (with a practical algorithm), or the specific problems behind deployed cryptography fall (factoring, discrete logs, lattice problems, preimages of hash functions).
- An adversary has **unlimited computation**, now or in the future.
- The adversary has **already copied your ciphertext** ("harvest now, decrypt later") and can wait.

In that world every computationally secure scheme can fail, including AES-encrypted disks, TLS, password hashing, CSPRNG output, and the encrypted swap and hibernation files macOS writes.

## What PadVault protects

| Asset | Protection | Assumptions |
|---|---|---|
| Vault contents at rest (`.otp`) | One-Time Pad | Key is truly random, secret, as long as the capacity, used once |
| Vault integrity | Wegman–Carter one-time MAC (4 × GF(2⁶¹−1) lanes) | MAC keys are pad bytes, used once. Forgery ≤ ((n+1)/p)⁴, below 2⁻¹¹⁹ for 16 GiB. |
| Key shares | Shamir (K, N) over GF(2⁸) | Coefficients are truly random. K−1 shares are independent of the key. |
| One-time key use | Ledger of random key IDs, checked before every encryption | Ledger not deleted or rolled back |
| Vault size | Zero-padding to a fixed capacity | Capacity chosen independently of contents |

Two tags are stored per vault:

1. **Ciphertext tag** over the header prefix and ciphertext. It is verified *before any decryption*, so a tampered vault is never extracted.
2. **Plaintext tag** over the padded plaintext. It is verified at the end of decryption and catches a corrupted key file that still has the right ID.

## What PadVault does NOT protect against

Be honest with yourself about these. Most are inherent to any software running on a general-purpose computer.

### Entropy

- **`/dev/random` on macOS is a CSPRNG.** If P = NP, its output may be predictable from its internal state or seed. PadVault therefore never uses it alone, only as an XOR safety net beneath a physical source (webcam by default, or a hardware TRNG).
- **A malicious or broken TRNG** can produce predictable bytes that pass every statistical test. The health tests catch gross failures (stuck, disconnected, biased, looping), **not** a clever backdoor. XOR mixing with `/dev/random` limits the damage to CSPRNG-strength.
- **Statistical tests cannot prove randomness.** See [ENTROPY.md](ENTROPY.md).
- **Raw sources depend on the min-entropy estimate.** The Toeplitz extractor's guarantee holds only if each raw block really has the entropy credited to it. PadVault caps the credit, halves the measured estimate, and checks it continuously, but an estimator can't see every correlation. Extracted keys are *statistically* close to uniform (B·2⁻⁶⁴ for B blocks), not perfectly uniform.
- **Consumer sensors (the default) are hard to estimate.** Camera noise reduction, microphone processing and CPU timing behaviour are outside PadVault's control. Pooling makes the guarantee depend on the *sum* of the estimates being right. If they're too optimistic, the `/dev/random` safety net is all that stands between you and a weak key, and that net is only computationally secure. CPU jitter is partly microarchitectural state rather than pure physics. A hardware TRNG avoids all of this.

### While a vault is unlocked

- Plaintext is in **RAM**, readable by anything running as you or as root, and by debuggers, malware and kernel extensions.
- **Swap.** macOS may page memory to disk. Swap is encrypted with an ephemeral key, which is *computational* protection. PadVault `mlock`s its own buffers, but Finder, editors and Quick Look work on the RAM disk's files with their own memory.
- **Hibernation / safe sleep** writes RAM to disk, encrypted computationally. See the hardening checklist in [OPERATIONS.md](OPERATIONS.md).
- **Application caches.** Apps that open files from the RAM disk may write thumbnails, previews, autosave versions, recent-file lists or crash reports to your home folder on the SSD (for example the Quick Look thumbnail cache or `~/Library/Containers/*`). PadVault can't stop other apps doing this.
- **Spotlight / FSEvents.** These are disabled for the RAM volume (`mdutil -i off`, `.metadata_never_index`, `.fseventsd/no_log`). File *names* may still briefly reach system daemons.
- **Freed RAM.** On lock or burn, PadVault overwrites the raw RAM device with zeros before ejecting. If that isn't permitted, it relies on the kernel releasing the pages, and their contents can linger until reused. Cold-boot attacks remain possible.

### Key handling and destruction

- **Flash media can't be reliably erased.** SSDs, USB sticks and SD cards remap writes for wear-levelling. Overwriting a key file may leave the old pad in physical cells that are no longer mapped. PadVault warns when a key is on flash, which is nearly always. The only certain destruction is **physical destruction of the medium**.
- **APFS snapshots, Time Machine and backups** may keep copies of old keys. Keep key media out of backups and snapshots.
- **Copies you made.** PadVault can only wipe the files it's given. In Shamir mode, any old shares that weren't connected during re-keying must be destroyed by hand. PadVault lists them.
- **Key and vault on the same medium** defeats the separation. PadVault warns about this.
- **An attacker who gets the key and the matching vault** reads the vault. That's the whole security model: protect the keys physically.

### Metadata

- File system timestamps, file sizes (up to the capacity), and the vault's existence are visible.
- Header fields are plaintext but authenticated: key ID, capacity, creation time.
- The ledger and session files reveal *that* you used PadVault, *when*, and vault and key paths. They contain no key material.

### Platform

- The OS, firmware, hardware, Swift runtime, `tar`, `diskutil` and this app must all be trustworthy. A compromised machine can capture plaintext or keys directly.
- Side channels (timing, cache, power, EM) aren't in scope. Shamir combining uses table lookups.
- The code is **unaudited**. Reports are welcome; see [SECURITY.md](../SECURITY.md).

## Why not hash-based key IDs?

The original design called for tracking "previously used key hashes". Under this threat model, a hash of the key is a deterministic 256-bit function of the pad. An unbounded adversary could use it to learn up to 256 bits about the key, which breaks perfect secrecy for short vaults. PadVault instead stores a **random 128-bit ID drawn independently of the pad**, which reveals nothing.

## Why fixed capacity?

A One-Time Pad hides everything *except length*. A vault that exactly matches its contents leaks their size, and changes in size across re-keys leak how much you added or removed. PadVault pads to a capacity you choose, or to an automatic size with 25% headroom. It keeps the old capacity on re-key unless the contents outgrow it.
