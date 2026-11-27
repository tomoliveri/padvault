# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
