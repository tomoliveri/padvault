# Security policy

PadVault is security software that has **not been independently audited**. Reports are very welcome.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting instead: **Security → Report a vulnerability** on this repository.

Include:

- the affected version or commit,
- what an attacker can achieve (read plaintext, forge or tamper without detection, cause key reuse, leak plaintext to persistent storage, …),
- steps or a proof of concept.

You should get an acknowledgement within 7 days. Fixes are released as soon as practical and credited unless you'd rather stay anonymous.

## In scope

- Any path where pad bytes could be **reused** across two encryptions.
- Plaintext or key material reaching **persistent storage** through PadVault's own code.
- MAC bypass: a modified vault that is accepted and extracted.
- Weaknesses in the Shamir, MAC or health-test implementations.
- Failures to clean up partial keys or vaults on error.

## Out of scope (documented limitations)

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). These include: macOS `/dev/random` being a CSPRNG, flash wear-levelling defeating overwrite, other applications caching files they opened from the RAM disk, swap and hibernation encryption being computational, a compromised OS, and physical or side-channel attacks.

## Supported versions

Only the latest release on `main` gets security fixes while the project is pre-1.0.
