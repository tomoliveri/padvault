# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Microphone noise-floor** and **CPU timing-jitter** entropy sources, both on by default.
- **Pooled extraction:** the Mac's sensors feed one Toeplitz extractor with throughput-proportional slices, so speeds add instead of the slowest source setting the pace.
- **Adaptive extractor block size** (1–64 KB): weak-but-real sources are used down to 0.01 bits/byte (previously 0.25).
- Worst-window min-entropy estimation for drifting sources.
- Best-effort sources: unavailable or too-weak sensors are skipped with a reported reason.
- Webcam sampling now uses luma + chroma differences in a frame-spanning scattered order and drops duplicate frames. Previously, raster order let flat image regions fail the worst-window estimate.
- Live key-generation progress (every 64 KiB) with sources-in-use and skipped list.
- **All cameras and audio inputs** are used, each as an independent pooled source (built-in, USB, iPhone via Continuity Camera; USB audio interfaces), all channels at native rate.
- **Camera reliability:** best format (≤ 1080p, highest fps, 10-bit when offered), 1.5 s warm-up, exposure/white-balance/focus lock, per-plane global-shift removal (fixes "too similar data" after exposure changes), duplicate-frame dropping.
- **Self-healing generation:** a sensor that fails its health test mid-stream is dropped and the pool re-plans from the remaining sources; optional XOR parts are dropped likewise. Previously one failing source aborted the whole key. Drops are reported in the result.
- Parallel Toeplitz extraction across cores (up to 8 blocks per batch): ~2× faster extraction, so extraction no longer limits camera throughput.

### Changed
- Default empty-vault capacity lowered to 16 MB, since key generation is entropy-limited.
- **The webcam is now the default entropy source**, since most users have no hardware TRNG. Hardware TRNGs are still auto-detected and added, and can be pinned.
- **`/dev/random` is never used on its own.** It's only XORed underneath a physical source as a safety net. A configuration without a physical source is invalid, and key generation is refused with no override (the "use /dev/random anyway" prompt is gone).
- Saved entropy settings from earlier versions are reset to the new default.

## [0.2.0] - 2026-11-27

### Security
- **Secure by default:** known hardware TRNGs (OneRNG, TrueRNG, TrueRNGpro) are auto-detected by USB ID and XORed with `/dev/random`.
- Vault creation and re-keying are **refused without a physical entropy source** unless computational-only keys are explicitly allowed. This is enforced in the engine; the app asks each time and defaults to Cancel.

### Added
- Toeplitz-matrix randomness extractor (information-theoretic, via the Leftover Hash Lemma) and a raw-source pipeline: min-entropy estimate with a 2× margin, health tests tuned to the credited entropy, extraction, then full-entropy health tests.
- OneRNG support in raw avalanche mode (`cmd4`), bypassing the device's CRC whitener.
- Generic raw-noise serial device profile.
- Experimental webcam sensor-noise entropy source (temporal luma differences; frames never stored).
- Entropy sources can now be combined freely; every enabled source is XORed.
- "Restore Secure Defaults" in Entropy & Ledger.

### Changed
- `EntropyConfiguration` is now a struct (hardware + profile, auto-detect, system, webcam). Settings saved by 0.1.0 are ignored; every install starts from the recommended configuration.
- Health-test cut-offs scale with the credited entropy; raw stages check the min-entropy estimate continuously.

## [0.1.0] - 2026-11-27

### Added
- Streaming One-Time Pad engine (4 MiB chunks) with fixed-capacity padding.
- Wegman–Carter one-time MAC (4 lanes over GF(2⁶¹−1)): a ciphertext tag checked before decryption, and a plaintext tag.
- Append-only key ledger of random key IDs that enforces one-time key use.
- Shamir K-of-N key splitting over GF(2⁸), streamed. The full key is never materialised.
- Entropy sources: `/dev/random`, USB serial hardware TRNG, and TRNG ⊕ system, with SP 800-90B repetition-count and adaptive-proportion tests plus χ² and monobit checks.
- RAM-disk unlock (APFS, Spotlight and FSEvents logging disabled), Lock & Re-Key with overwrite+unlink of the old key, Burn Session, and raw-device zeroing before eject.
- SwiftUI app: Create, Unlock, session banner, Entropy & Ledger, and the threat-model explainer.
- Swift Testing suites plus an opt-in RAM-disk lifecycle integration suite.

[Unreleased]: https://github.com/tomoliveri/padvault/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/tomoliveri/padvault/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/tomoliveri/padvault/releases/tag/v0.1.0
