## What & why

## Security checklist
- [ ] No computational crypto or user-space PRNG added to the key/data path
- [ ] Pad bytes cannot be reused (encryption still goes through `OTPEngine.encrypt` + ledger)
- [ ] No plaintext or key material written to persistent storage by PadVault
- [ ] Failure paths remove partial outputs
- [ ] File format unchanged, or `docs/FILE_FORMAT.md` + version bumped

## Testing
- [ ] `make test`
- [ ] `make integration` (if RAM disk / lifecycle code changed)
- [ ] Tests added for new behaviour
- [ ] `CHANGELOG.md` updated
