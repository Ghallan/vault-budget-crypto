# Cryptographic Invariants

These are the contractual choices baked into every Vault-Budget
platform's crypto layer. If you find any code in `web/` or `backend/`
that disagrees with this file, that's a bug — please report it via
`SECURITY.md`.

## Argon2id parameters

| Parameter   | Value      | Notes                                         |
|-------------|------------|-----------------------------------------------|
| Algorithm   | `Argon2id` | Hybrid resistant to side-channel + GPU attacks |
| Memory cost | `65536`    | KiB — i.e. 64 MiB. Strong, browser-affordable |
| Time cost   | `3`        | Iterations                                    |
| Parallelism | `1`        | Single-thread to remain portable cross-stack  |
| Hash length | `32`       | Bytes — yields a 256-bit MasterKey            |
| Salt length | `16`       | Bytes — generated server-side at signup       |

These values must be **identical** across Web / Node / iOS / Android.
Test vectors in `vectors/crypto-vectors.json` cross-check this.

## HKDF-SHA256 sub-key domains

Each sub-key is derived as `HKDF-SHA256(IKM=MasterKey, salt="", info=<domain>, length=32)`.

Currently allocated `info` strings:

| Domain string         | Purpose                                                    |
|-----------------------|------------------------------------------------------------|
| `sqlcipher`           | Encryption key for the local SQLite database (sql.js WASM) |
| `vault-sync`          | Encryption key for sync blobs uploaded to the backend      |
| `hmac-integrity`      | HMAC-SHA256 key for mutation event integrity               |
| `attachment`          | Encryption key for receipts and other binary attachments   |
| (additional product domains exist in the production codebase and are added the same way) |

**Rule** — adding a feature that needs a key:
* Pick a *new* `info` string that does not collide with any in this
  table or any other in the production codebase.
* Add a unit test that derives the new key and proves it differs from
  every existing sub-key for the same MasterKey.
* Never reuse a sub-key across domains.

## AES-256-GCM parameters

| Parameter      | Value         | Notes                                       |
|----------------|---------------|---------------------------------------------|
| Algorithm      | `AES-256-GCM` | Authenticated encryption                    |
| Key length     | 32 bytes      | 256 bits                                    |
| IV / nonce     | 12 bytes      | CSPRNG, fresh per encryption                |
| Tag length     | 16 bytes      | 128 bits                                    |
| AAD            | (unused at this layer) | HMAC handles integrity on a higher layer |

**Rules**
* IV is **always** generated via `crypto.getRandomValues` (Web) or
  `randomBytes` (Node). Never sequential, never reused under the same
  key.
* The blob layout `IV ‖ ciphertext ‖ tag` is fixed and identical
  cross-platform. Don't introduce alternative layouts.

## HMAC-SHA256

* The single implementation lives in `web/hmac-core.ts` (`computeHmacHex`
  / `verifyHmacHex`). Every per-feature integrity file delegates here.
* Verify is constant-time:
  - Node path uses `node:crypto.timingSafeEqual`.
  - Browser fallback uses an explicit `for`-loop XOR-fold that does not
    short-circuit. **Do not "optimise" this loop.**
* Strings are compared as their hex representation (lowercase). Length
  mismatch returns `false` without leaking which side was longer.

## BIP39 mnemonic

* Wordlist: English (BIP39 reference).
* Word count: **12** words → 128 bits of entropy.
* Entropy source: the first 16 bytes of the MasterKey (not random!).
  This means: same passphrase + same salt → same mnemonic. Designed so
  the user's recovery kit is reproducible if they remember their
  passphrase and the salt is still on the server.

## What MUST NOT be in logs

* Passphrase, MasterKey, any derived sub-key.
* Plaintext payloads (operations, accounts, attachments, etc.).
* User PII inferred from vault content (counterparty names, amounts).

Acceptable to log: error categories, request paths, opaque ids, IP and
user-agent (server logs only, with retention ≤ 30 days).

A static check exists in the production repo
(`tests/unit/sync/wire-format-no-plaintext.test.ts`) that decodes sample
sync events and greps for sensitive strings. Any new sensitive string
must be added to its guard list.

## Versioning

The vector file `vectors/crypto-vectors.json` carries a `version` field.
If the crypto core ever changes in a backward-incompatible way (e.g.
Argon2 cost bump that forces a re-derivation flow), the version is
incremented and a migration is shipped. **Do not** silently change
parameters without bumping the version, even if "you're sure nothing
depends on it".
