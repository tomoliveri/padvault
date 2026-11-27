# File formats (version 1)

All integers are little-endian. Reserved bytes must be zero.

## Vault: `.otp`

```
offset size  field
0      8     magic "PADVAULT"
8      2     format version = 1
10     2     flags = 0
12     4     reserved
16     16    key ID
32     8     capacity C (bytes of ciphertext that follow the header)
40     8     created-at (unix seconds)
48     16    reserved
---- bytes [0, 64) are the authenticated prefix ----
64     32    ciphertext tag  (4 × u64)
96     32    plaintext tag   (4 × u64)
128    C     ciphertext
```

File size must equal exactly `128 + C`.

**Plaintext** is an uncompressed tar stream (bsdtar, `--no-mac-metadata`) followed by zero bytes up to `C`. Zero blocks are a valid tar end-of-archive, so an empty vault is all zeros.

## Key: `.key` (full key or Shamir share)

```
offset size  field
0      8     magic "PADVKEY1"
8      1     kind: 0 = full key, 1 = Shamir share
9      1     threshold K   (shares; else 0)
10     1     share count N (shares; else 0)
11     1     x-coordinate 1…255 (shares; else 0)
12     4     reserved
16     16    key ID (identical in the key, every share, and the vault)
32     8     pad length L
40     8     created-at (unix seconds)
48     16    reserved
64     L     pad bytes (or share bytes)
```

File size must equal exactly `64 + L`. Keys are written with mode `0600`.

## Pad layout

A vault of capacity `C` needs `L ≥ C + 128`:

```
pad[0   ..  64)        ciphertext MAC: k0..k3 (4 × u64), s0..s3 (4 × u64)
pad[64  .. 128)        plaintext  MAC: k0..k3, s0..s3
pad[128 .. 128 + C)    XOR keystream
pad[128 + C .. L)      unused (destroyed with the key)
```

Each MAC word is `u64 & (2⁶¹ − 1)`. The value `2⁶¹ − 1` itself is reduced to 0, a 2⁻⁶¹ bias that is included in the bound.

## Tags: Wegman–Carter polynomial MAC

Let `p = 2⁶¹ − 1`. The message is split into 7-byte little-endian blocks `m₁…mₙ`, with the last block zero-padded, and then one final block `m₍ₙ₊₁₎ = total byte length`. For each lane `i ∈ {0,1,2,3}`:

```
h = 0
for each block m:  h = (h + m) · kᵢ  mod p
tagᵢ = (h + sᵢ) mod p
```

- **Ciphertext tag** input: `header[0..64) ‖ ciphertext`.
- **Plaintext tag** input: the padded plaintext (all `C` bytes).

Forgery probability per vault is at most `((n+1)/p)⁴`, independent of the adversary's computing power.

## Shamir shares

Each pad byte `s` is shared independently. Fresh uniformly random coefficients `a₁…a₍K−1₎` are drawn from the entropy source, and share `x` holds `f(x) = s ⊕ a₁x ⊕ … ⊕ a₍K−1₎x^(K−1)` in GF(2⁸) with polynomial `0x11B`. Reconstruction is Lagrange interpolation at 0 using any K shares with distinct `x`. The MAC bytes and the keystream are both shared, since they are all just pad bytes.

## Key ledger: `~/Library/Application Support/PadVault/key-ledger.jsonl`

One JSON object per line, append-only, mode `0600`:

```json
{"date":"2026-11-27T01:23:45Z","event":"consumed","keyID":"<32 hex>","note":"encrypt Private.otp"}
{"date":"2026-11-28T09:00:00Z","event":"destroyed","keyID":"<32 hex>","note":"re-keyed Private.otp"}
```

A malformed line is fatal (fail closed).

## Session record: `~/Library/Application Support/PadVault/session.json`

Paths of the vault, key files and RAM disk for the single active session, so a relaunched app can reattach or burn. It contains no secrets and is deleted on lock or burn.
