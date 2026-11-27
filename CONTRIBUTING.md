# Contributing

Thanks for helping. Because this is security software, the bar for changes to the engine is high.

## Ground rules

1. **No computational cryptography in the key or data path.** No block or stream ciphers, hashes, KDFs or user-space PRNGs (`arc4random`, `SystemRandomNumberGenerator`, `random()`, seeded generators), and that includes tests. Test randomness comes from `/dev/random`.
2. **Pad bytes are used exactly once.** Every encryption path must go through `OTPEngine.encrypt`, which claims the key in the `KeyLedger` first.
3. **Fail closed.** On error, remove partial outputs. Never leave a half-written key or vault, and never extract unauthenticated plaintext.
4. **Plaintext never touches persistent storage** through PadVault's code: pipes and RAM disks only, no temp files.
5. **Secrets live in `SecureBuffer`s** and are wiped once they're no longer needed.
6. **Zero third-party dependencies** in `PadVaultCore` (system frameworks only). This is deliberate, to keep the audit surface small.
7. **Raw physical noise is never hashed.** It goes through `RawSourcePipeline` (estimate → health tests → Toeplitz extractor).

## Workflow

```sh
make test          # unit tests
make integration   # also mounts/ejects RAM disks
make lint          # swift-format
make app           # build the .app bundle
```

- Branch from `main`. Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `security:`).
- Every behaviour change needs a test. Changes to formats need a `docs/FILE_FORMAT.md` update and a format-version bump.
- Update `CHANGELOG.md` under **Unreleased**.
- Security-relevant PRs get two reviews.

## Toolchain notes

- Builds with Xcode 16+ or just the Command Line Tools (Swift 6).
- With the macOS 27 SDK and only the CLT, SwiftUI's `@State` macro plugin is missing. The app uses `@ViewState` (a typealias to the property wrapper) so it builds either way.
- With only the CLT, `plugin for module 'TestingMacros' not found` usually hides a real compile error in the tests. Filter it out to see the actual error (`swift test 2>&1 | grep error: | grep -v TestingMacros`).

## Code of conduct

Be kind and assume good faith. Harassment isn't tolerated. Maintainers may remove content or contributors who don't follow this.
