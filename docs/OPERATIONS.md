# Operations

## Recommended setup

1. **Two or more USB sticks** for keys (or N for Shamir shares), kept apart from the machine and from each other.
2. **A hardware TRNG**, used in *Hardware TRNG ⊕ System* mode.
3. Vaults stored anywhere (cloud, NAS, internal disk). They are useless without the key.
4. Key media **excluded from Time Machine and backups**, and never on an APFS volume with snapshots you don't control.
5. A **backup of the key ledger** (`~/Library/Application Support/PadVault/key-ledger.jsonl`). It holds no secrets.

## Hardening checklist for the machine

These narrow the "while unlocked" exposure described in [THREAT_MODEL.md](THREAT_MODEL.md).

- [ ] **Disable hibernation images**: `sudo pmset -a hibernatemode 0` and remove `/var/vm/sleepimage`. On Apple silicon, check `pmset -g` for `standby`/`autopoweroff`.
- [ ] **FileVault on.** It doesn't help in the P = NP case, but it covers everything else.
- [ ] **Turn off Quick Look thumbnail generation** for the session, or avoid previewing vault files in Finder.
- [ ] Open vault files only in apps that don't autosave versions or sync to iCloud. Turn off "Recent items".
- [ ] Close the apps that used vault files **before** Lock & Re-Key so nothing holds files open.
- [ ] Don't unlock vaults on machines you don't control.

## Lifecycle

### Create

Choose a folder, or an empty capacity. Choose the vault path, and the key path or N share folders. PadVault then:

1. measures the tar stream (`tar -c | count`),
2. generates `capacity + 128` pad bytes from the entropy source,
3. streams `tar -c` → XOR → `.otp`,
4. **verifies** with a full decrypt pass (with shares, it uses a *different* K-subset than it encrypted with).

PadVault never deletes your source folder. Dispose of the plaintext original yourself. On an SSD that has the same wear-levelling caveats as keys.

### Unlock

Authenticate ciphertext → create RAM disk → XOR → `tar -x` straight onto the RAM disk → open in Finder. Only one session at a time.

### Lock & Re-Key

1. Measure the RAM disk's tar size. Keep the old capacity if it fits, otherwise grow.
2. Generate a **new** key, written to `.<name>.key.padvault-new` beside each destination.
3. Encrypt to `.<vault>.otp.padvault-new`, then verify.
4. **Commit:** atomically rename the new vault over the old one.
5. Overwrite every retiring key or share file with random bytes, `F_FULLFSYNC`, then unlink.
6. Rename the new key files into place.
7. Zero the raw RAM device, then force-eject it.

If anything fails before step 4, the new files are wiped and the old vault and key stay valid.

### Burn

Zero and eject the RAM disk. Nothing else changes. The vault and its key are still a valid pair, and burning does **not** count as a use of the key.

## Recovery

| Situation | What to do |
|---|---|
| App quit or crashed while unlocked | Relaunch. PadVault reattaches the session if the RAM disk is still mounted, or forgets it if the disk is gone. Nothing on disk changed. |
| Machine lost power while unlocked | The RAM disk is gone and so are unsaved edits. The vault and key are unchanged. |
| Crash between steps 4 and 6 of a lock | The vault is the **new** one. The new key is at `.<name>.key.padvault-new`. Rename it to `<name>.key`. Destroy any old key that is still present (it no longer opens anything). |
| "Key already used" | A key ID in the ledger was offered for encryption again. That's working as designed. Generate a new key. |
| "Authentication failed" | The vault or key is corrupted or was tampered with. Nothing was extracted. Try another copy of the vault, or other shares. |
| Corrupt ledger | PadVault refuses to start. Restore the ledger from backup. Don't delete it: that removes reuse protection. |
| Old Shamir shares not connected during re-key | PadVault lists how many old shares were not erased. Find and destroy them, because any K old shares plus an old copy of the vault reveal the old contents. |
