# Audit Response Log

This file records, finding by finding, how each external audit's
concerns have been addressed. Each finding is reproduced verbatim
(where the audit text is shareable), then mapped to a concrete change
in this repository or to a documented rationale.

---

## Audit #1 — May 2026, first-pass review

The audit refused a favourable signature on three blocking points
(C1+H5, C2, C3+H6) and asked for additional cleanup (C4, M6). All
five are addressed below.

### C1 + H5 — "256-bit" claim incompatible with the mnemonic mechanics, keyCheck not published

**Finding (paraphrased):** the README claimed 256-bit security while
the BIP39 mnemonic encodes only the first 128 bits of the MasterKey;
the keyCheck design was referenced but not published. As written,
the audit could not bound the effective security floor above 128 bits.

**Resolution:**

1. **`docs/ZERO-KNOWLEDGE.md` §4** now publishes the full keyCheck
   contract: `keyCheck = SHA-256(MasterKey)[:16]` hex, server-stored
   alongside the salt, used for fast-fail unlock without decrypting
   any vault content. The matching implementation is now in
   `web/keycheck.ts`.

2. **`docs/ZERO-KNOWLEDGE.md` §6** rewrites the BIP39 section to
   stop conflating "MasterKey bit length" with "recovery-path
   entropy floor":
   * The MasterKey is 256 bits derived by Argon2id from the
     passphrase; this is what the brute-force cost rests on.
   * The 12-word BIP39 mnemonic encodes only the *first 128 bits*
     of the MasterKey and is currently **display-only**: nothing in
     the production codebase ingests `fromMnemonic(words)` as a
     recovery input. It is a write-once backup artefact that the
     user is asked to keep.
   * If we ever ship a self-service "I forgot my passphrase, here
     are my words" flow that *consumes* `fromMnemonic`, the
     effective recovery-path entropy will be exactly 128 bits and
     the UI will say so explicitly. Until then, the threat-model
     floor remains the Argon2id-cost on the passphrase, not the
     mnemonic.

### C2 — "zero-knowledge" claim contradicted by `bcrypt(password)`

**Finding (paraphrased):** the top-of-README zero-knowledge claim is
contradicted by the design doc's mention of `bcrypt(password)`
stored server-side.

**Resolution:** the underlying product was already correct (two
distinct credentials, see source comments in
`src/messages/*.json` and the auth module). What was wrong was the
documentation conflating them. We have:

* **Restructured the README and `docs/ZERO-KNOWLEDGE.md`** to open
  on the "two credentials" table:
  * **Account password** — bcrypt-hashed, server-visible, grants
    login to account-management endpoints.
  * **Vault passphrase** — never leaves the device, used only to
    derive the MasterKey for vault encryption.
  Every other mention of "passphrase" now refers exclusively to the
  vault passphrase.
* Added explicit copy stating that compromising the account
  password gives an attacker the same view as the server already
  has (opaque ciphertexts, sync metadata, billing data) and does
  **not** decrypt the vault.

### C3 + H6 — published surface is a fraction of the crypto code that actually runs in production

**Finding (paraphrased):** the README's "every cryptographic
primitive used" claim is false. The published files are the
abstraction layer + HMAC core only; the integrity higher layer and
the Argon2 worker are not present.

**Resolution:**

1. **Added the missing primitive files** to `web/`:
   * `sync-crypto.ts` — sync-layer HKDF sub-key + AES-256-GCM
     payload / blob encryption (the helpers `deriveEventKey`,
     `encryptPayload`, `decryptPayload`, `encryptBlob`,
     `decryptBlob`).
   * `vault-export-crypto.ts` — portable `.vault-budget` AES-256-GCM
     envelope with its own HKDF sub-key (`info="vault-export"`).
   * `attachment-crypto.ts` — AES-256-GCM helpers for receipts /
     file attachments, with the chunked ciphertext / nonce / tag
     layout the IndexedDB store expects.
   * `signature-share-crypto.ts` — AES-256-GCM helpers for B2B
     signature-share envelopes plus the URL-fragment-key
     capability-URL builders / parsers.
   * `keycheck.ts` — `computeKeyCheck(masterKey)` (see C1).
   * `integrity/integrity-helpers-operation-example.ts` — a worked
     example of the per-feature canonical form HMAC covers.

2. **Adjusted the README claim**. "Every cryptographic primitive
   used" → "the cryptographic primitives that compose the
   zero-knowledge boundary" + an explicit "What's NOT in this repo,
   and why" section. The other `<entity>-integrity.ts` files are
   listed there as "available under the disclosure procedure", with
   the rationale: republishing them all would leak the product data
   schema for no incremental audit benefit, since they all follow
   the same `pipe-joined canonical form + computeHmacHex` pattern as
   the published example.

3. **The crypto Web Worker scaffold** (`src/workers/crypto-worker.ts`
   in the Web repo) is currently a placeholder — Argon2id runs in
   the main thread via `argon2-browser`. Once the worker becomes the
   actual execution path, it will be added here. The README now
   says so explicitly rather than implying the worker is already
   carrying production traffic.

### C4 — cleanup

We do not have the audit's full text for C4 yet, only the summary
("nettoyer C4/M6"). If C4 referred to:

* **Inconsistent HKDF salt spelling** (`new Uint8Array(0)` vs
  `new Uint8Array(32)`): `docs/ZERO-KNOWLEDGE.md` §2 now documents
  the RFC 5869 equivalence and the vector file covers both forms.
* **Dead `fromMnemonic` export with no consumer**: documented in §6
  of the ZK doc and in C1+H5 above; the export remains for cross-
  platform vector tests, the absence of a recovery-flow consumer
  is called out explicitly.

If C4 referred to something else, please send details — we will
log them here.

### M6 — minor parameter or doc concerns

Same caveat as C4: we'd like the specific text. Probable candidates
based on the summary:

* `tagLength` consistency across the helpers: all four AES-GCM
  call-sites use the WebCrypto default (128 bits) explicitly or
  implicitly. `docs/INVARIANTS.md` codifies this.
* `Uint8Array(0)` vs `Uint8Array(32)` for HKDF salt: see C4.

If M6 referred to something else, please send details — we will
log them here.

---

## How we'll handle subsequent audits

Each future audit gets a new top-level section in this file
following the same pattern: finding (paraphrased or quoted with
permission), resolution, link to the commit / file. We keep the
running log here rather than burying it in commit messages, so a
future auditor can see at a glance what has and hasn't already
been raised.

For all communications: `contact@vault-budget.com`. The disclosure
procedure is in `SECURITY.md`.
