# Zero-Knowledge Design — Vault-Budget

> **Important terminology** — Vault-Budget uses **two distinct user
> credentials**. The audit-blocking confusion in earlier versions of
> this document came from blurring them, so we'll start there.
>
> | Credential | Where it lives | Purpose | Server-visible? |
> |---|---|---|---|
> | **Account password** | Server-side as `bcrypt(password)` | Logging into the account (billing, device list, support, sync session start) | Yes, in hashed form |
> | **Vault passphrase** | Client only; never leaves the device | Deriving the MasterKey that encrypts vault data | **No** — server never receives it in any form |
>
> Throughout this document, "passphrase" refers exclusively to the
> **vault passphrase**. The account password is a separate, ordinary
> bcrypt-hashed credential that grants access to user-account
> management endpoints, **not to the user's encrypted vault content**.
> Compromising the account password lets an attacker log in and see
> what the server already sees (opaque ciphertexts, sync metadata,
> billing data); it does **not** let them decrypt the vault.

---

## 1. What the server can see, what it can't

### Server CAN see

* **Account identity**: e-mail, `bcrypt(account_password)`, locale.
* **Subscription metadata**: Stripe customer id, plan, invoice metadata
  (delegated to Stripe).
* **Vault unlock metadata** (cryptographic, but public-by-design):
  * `vault_salt` — 16 random bytes, generated server-side at signup.
  * `vault_key_check` — a one-way fingerprint of the derived MasterKey
    (see §4). Tells the unlock UI "this is the right passphrase" without
    decrypting anything.
* **Vault content blobs** as opaque `BYTEA`: sizes, timestamps, HLC
  vectors. **No plaintext**, no key material.
* **Server logs** (request paths, IP, user-agent) — retention ≤ 30
  days, used for abuse detection and incident forensics, never
  cross-referenced with vault content.
* **Feature requests and contact-form messages** — intentionally
  plaintext because the team needs to read them.
* **Signature-share envelope** (B2B): an opaque AES-GCM ciphertext, an
  opaque public token, the expiry timestamp, and (optionally) the
  SHA-256 hash of an OTP. As of May 2026: **no plaintext metadata** is
  persisted (`consent_text`, `signer_email_hint`, `viewer_ip`,
  `viewer_user_agent` were removed; the legacy rows were NULL-ed out by
  migration 030).

### Server CANNOT see

* **The vault passphrase.** It is processed only on the device, by
  Argon2id (`argon2-browser` in the browser, `argon2` in Node, native
  on iOS / Android). The salt is fetched from the server before
  derivation; the passphrase itself never goes near the network.
* **The MasterKey** (32 bytes). It exists only client-side and only
  while the vault is unlocked.
* **Any vault content**: transactions, amounts, labels, categories,
  budgets, goals, simulations, attachments, B2B invoices, B2B clients.
* **The contents of a signature-share envelope.** The AES key is in
  the URL fragment, which never reaches our server.
* **The OTP value itself** when one is configured for a signature
  share. Only `SHA-256(otp)` reaches the server.

---

## 2. Key derivation chain

```
vault_passphrase
   │
   │  + vault_salt (16 random bytes, server-stored, fetched at unlock)
   ▼
Argon2id(memory=64 MiB, t=3, p=1, hashLen=32)
   │
   ▼
MasterKey  (32 bytes / 256 bits)
   │
   ├── SHA-256(.)[:16] hex ─────────────► keyCheck    (server-stored, public)
   │
   ├── HKDF-SHA256(info="sqlcipher",      length=32) ► SQLCipherKey  (local DB)
   ├── HKDF-SHA256(info="vault-sync",     length=32) ► VaultSyncKey  (sync blobs)
   ├── HKDF-SHA256(info="sync-event-key", length=32) ► EventKey      (sync events)
   ├── HKDF-SHA256(info="hmac-integrity", length=32) ► HMACKey       (event integrity)
   ├── HKDF-SHA256(info="attachment",     length=32) ► AttachmentKey (receipts)
   ├── HKDF-SHA256(info="vault-export",   length=32) ► ExportKey     (.vault-budget files)
   └── HKDF-SHA256(info="<other domain>", length=32) ► …
```

The `info` strings define **disjoint cryptographic domains**: a key
recovered (e.g. via misuse) in one domain cannot be substituted into
another. Adding a new sub-key for a new feature requires a new
domain string — never reuse one. The list of currently allocated
`info` strings is in `docs/INVARIANTS.md` and the code definitions
live in `web/crypto-abstraction-layer.ts`, `web/sync-crypto.ts`, and
`web/vault-export-crypto.ts`.

### HKDF salt — empty vs zero bytes

The audit-attentive reader will notice that the public files spell the
HKDF salt two ways:

* `new Uint8Array(0)` (empty Uint8Array) in
  `web/crypto-abstraction-layer.ts` and `web/vault-export-crypto.ts`.
* `new Uint8Array(32)` (32 zero bytes) in `web/sync-crypto.ts`.

Per RFC 5869 §2.2, when no salt is supplied HKDF-Extract uses a string
of HashLen zeros (32 bytes for SHA-256). HMAC then pads any key
shorter than the block size (64 bytes) with zeros. The two spellings
above are therefore **equivalent inputs to HKDF-Extract** and produce
the same sub-key bytes. The cross-platform test vectors in
`vectors/crypto-vectors.json` exercise this equivalence — both forms
must give identical output to be considered a passing implementation.

The "explicit 32 zeros" form was introduced when adding the sync
sub-key because a former implementation of WebCrypto in one browser
rejected the empty-salt form; the two forms have since been
documented as interchangeable to avoid that lurking pitfall.

---

## 3. AES-256-GCM envelope

Every encrypted blob in Vault-Budget follows the same layout:

```
| 12 bytes IV (nonce, random per encryption) | ciphertext | 16 bytes tag |
```

* IV: `crypto.getRandomValues(new Uint8Array(12))` (Web) /
  `randomBytes(12)` (Node). **Never reused** with the same key.
* AAD (additional authenticated data): not used by this framework
  today. HMAC integrity is enforced at a higher layer (see §5).
* Tag length: 128 bits — the standard, and the only value WebCrypto
  exposes.

`web/attachment-crypto.ts` is a notable exception in that it exposes
the ciphertext, nonce and tag as separate fields (because attachments
are stored chunked in IndexedDB and the nonce / tag travel as
hex-encoded metadata). The cryptographic content is the same; only
the on-the-wire packaging differs.

---

## 4. KeyCheck — fast-fail unlock without decryption

When the user enters their passphrase to unlock the vault, the client:

1. Fetches `vault_salt` from the server (a public 16-byte value).
2. Derives `MasterKey = Argon2id(passphrase, salt)`.
3. Computes `keyCheck = SHA-256(MasterKey)[:16]` (hex-encoded, 32 chars).
4. Compares it to the `vault_key_check` stored on the server.

If the comparison fails, the client knows immediately the passphrase
is wrong; if it passes, the client proceeds with sub-key derivation
and SQLCipher unlock.

`computeKeyCheck` is published in full at `web/keycheck.ts`. The
comparison is **not constant-time** — the keyCheck is a public value
by design, so a timing leak between two public quantities reveals
nothing useful to an attacker.

What the keyCheck **does not** do:
* It does not authenticate vault ciphertext. Tampering with sync
  blobs is caught by HMAC-SHA256 over a per-feature canonical form
  (see §5), not by the keyCheck.
* It does not let the server reverse-engineer the MasterKey. SHA-256
  truncated to 128 bits is one-way; the keyCheck only acts as an
  oracle once an Argon2id derivation has been *attempted* with a
  candidate passphrase. The cost remains the cost of brute-forcing
  Argon2id over a sufficiently strong passphrase, which is what the
  zero-knowledge guarantee rests on.

---

## 5. HMAC integrity (per-feature canonical form)

For every mutation event that travels through the sync protocol, the
framework adds an HMAC-SHA256 signature using the dedicated
`hmac-integrity` sub-key:

```
sig = HMAC-SHA256(HMACKey, canonical_bytes(payload))
```

* `canonical_bytes` is a per-feature deterministic encoding. Each
  business entity (Operation, Account, Budget, …) defines its own
  `canonicalize<X>(x)` function in a `<feature>-integrity.ts` file
  inside the production codebase. `web/integrity/integrity-helpers-operation-example.ts`
  is published here as a worked example for `Operation`:

  ```
  id|compte_id|montant_centimes|libelle|date_operation|type|statut|beneficiaire_id[|quantity]
  ```

  Fields are pipe-joined and UTF-8 encoded; the optional `quantity`
  is appended only when non-null so legacy rows hash identically to
  before its migration.

* The HMAC compute / verify primitives live exactly once in
  `web/hmac-core.ts`. Verify uses `timingSafeEqual` in Node and a
  pure-JS constant-time XOR-fold fallback in the browser path. **Both
  paths must be constant time** — the most common DIY-HMAC mistake.

* The other `<feature>-integrity.ts` files (Account, Budget, Goal,
  Category, Client, …) are not republished here for two reasons:
  (1) they would expose the full product data schema, which is an
  internal product detail rather than a cryptographic invariant; (2)
  they all follow the exact same `pipe-joined canonical form +
  computeHmacHex` pattern as the published example. If you have a
  legitimate audit need to see them, the team will share them under
  the disclosure procedure in `SECURITY.md`.

---

## 6. BIP39 backup phrase

The first **128 bits** of the MasterKey are encoded as a 12-word
BIP39 English mnemonic. This is shown once during onboarding, in a
"recovery kit" screen, and the user is asked to write it down.

**Important: this is currently a backup phrase, not a self-service
recovery mechanism.** The production codebase exports
`toMnemonic(masterKey)` (used to display the words) but **no
production code path ingests `fromMnemonic(words)`**. The reason it's
exported is historical (cross-platform parity tests still exercise
the inverse direction); a future self-service "I forgot my
passphrase, here's my words" recovery flow is on the roadmap but
not shipped.

In other words, today:
* If you forget your passphrase but kept the words: you can still
  prove to support that the vault is yours (the words encode the
  first 16 bytes of the same MasterKey the new device would derive),
  but there's no in-app button that walks you through automated
  recovery.
* The effective entropy floor for **brute-forcing the vault**
  remains the passphrase entropy bounded by Argon2id cost, *not*
  128 bits — because the attacker would still need to convert any
  candidate to a full 32-byte MasterKey, and the second 16 bytes
  are not encoded in the mnemonic.

If we ship a self-service recovery flow that consumes
`fromMnemonic(words)`, the effective recovery-path entropy will be
exactly 128 bits and we will say so loudly in the UI; until then the
mnemonic is a **backup-by-witnessing** artefact, not a recovery key.

---

## 7. Threat model — what we defend against

* **Curious server operator / database breach.** Can read account
  email, bcrypt hash, salt, keyCheck, opaque blobs, sync metadata.
  **Cannot** decrypt vault content without the user's vault
  passphrase.
* **Network adversary on a TLS path.** TLS terminates at the Caddy
  edge. Application-layer ciphertext continues past TLS: even if TLS
  were broken, vault content remains opaque.
* **Compromised peer device.** If a user has multiple devices and
  one is fully compromised, the attacker holds the MasterKey and can
  read all vault content **on that device**. Device revocation does
  NOT retroactively re-encrypt past blobs; that's an explicit
  limitation, consistent with all multi-device E2EE systems. A
  device that hasn't pulled the post-revocation key-rotation event
  is effectively "frozen" at its current snapshot.

## 8. Threat model — what we do NOT defend against

* A user picking a weak / guessable vault passphrase. Argon2id raises
  the cost of brute force but cannot rescue a 4-character passphrase.
  Vault-Budget enforces a minimum entropy target client-side
  (passphrase-strength meter) but cannot reach into the user's head.
* Malware on the user's device that can keylog or screen-record
  while the vault is unlocked. Vault-Budget is a userland
  application; it cannot enforce hardware-level isolation.
* Coercion of the user. Out of scope.
* Side-channel attacks on Argon2id from a malicious co-tenant on
  the user's hardware (e.g. timing in a shared browser process).
  Also out of scope.

## 9. Things you might expect to find here that you won't

* No HKDF salt that varies per-user. We use the empty-salt HKDF
  variant (whose two spellings are documented in §2) because the
  per-user randomness already comes from the Argon2id-derived
  MasterKey. This matches RFC 5869's documented usage.
* No password-equivalent token sent to the server during vault
  unlock. The vault passphrase never leaves the device. The
  account-password bcrypt hash is **only** used to authenticate the
  HTTP session for account management endpoints (billing, device
  list); it does not participate in vault decryption at any point.
* No "escrow" key, no "company unlock" key. The server has no
  capability to decrypt your vault, even with a court order. This is
  the *technical* meaning of zero-knowledge for this product, and
  the audit material in this repository exists so the claim can be
  checked rather than taken on trust.

---

If anything above reads differently from what the code does, that's
either documentation drift (please tell us) or a bug we want to fix
(please tell us). Either way: `contact@vault-budget.com`.
